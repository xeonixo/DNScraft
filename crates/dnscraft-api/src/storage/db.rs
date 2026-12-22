//! SQLite connection wrapper (single writer; every call runs via `spawn_blocking`).

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::db_err;
use super::migrations::{migrate, schema_version};
use crate::error::ControlApiError;
use dnscraft_common::clock::Clock;
use dnscraft_common::clock::unix_seconds;

/// A handle to the control-api SQLite database.
///
/// A single writer [`Connection`] is shared behind a `Mutex`; every operation
/// runs on the blocking pool so the async runtime is never blocked on SQLite.
/// Timestamps come from an injected [`Clock`] (ADR-0005), never from
/// [`std::time::SystemTime::now`] directly.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    /// Read-only connections (WAL readers run beside the writer); empty for in-memory databases.
    readers: Arc<Vec<Mutex<Connection>>>,
    next_reader: Arc<AtomicUsize>,
    clock: Arc<dyn Clock>,
    /// File path of a file-backed database; `None` for in-memory databases.
    /// Used to open side connections (backups) that never touch the writer.
    path: Option<Arc<PathBuf>>,
}

/// Read-only connections kept next to the writer, so dashboard queries neither queue behind each
/// other nor block the query-log writer.
const READ_CONNECTIONS: usize = 6;

impl Db {
    /// Opens (and migrates) a database file at `path`.
    pub async fn open(path: &Path, clock: Arc<dyn Clock>) -> Result<Self, ControlApiError> {
        let path = path.to_owned();
        let path_for_handle = Arc::new(path.clone());
        let (conn, readers) = tokio::task::spawn_blocking(move || -> Result<_, ControlApiError> {
            let existed = path.exists();
            prepare_path(&path).map_err(io_err)?;
            if !existed {
                // Create 0600 before SQLite opens it, so a fresh file is never
                // visible with the umask-derived (wider) mode.
                create_file_0600(&path).map_err(io_err)?;
            }
            let mut conn = Connection::open(&path).map_err(db_err)?;
            // 0600 before WAL so the -wal/-shm sidecars inherit the same mode.
            tighten_file(&path, existed).map_err(io_err)?;
            apply_pragmas(&mut conn, true)?;
            crate::query_log::register_sql_functions(&conn).map_err(db_err)?;
            tighten_sidecars(&path).map_err(io_err)?;
            migrate(&mut conn)?;
            let mut readers = Vec::with_capacity(READ_CONNECTIONS);
            for _ in 0..READ_CONNECTIONS {
                let reader = Connection::open_with_flags(
                    &path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(db_err)?;
                reader
                    .execute_batch(
                        "PRAGMA busy_timeout = 5000;
                         PRAGMA query_only = ON;
                         PRAGMA cache_size = -8192;",
                    )
                    .map_err(db_err)?;
                crate::query_log::register_sql_functions(&reader).map_err(db_err)?;
                readers.push(Mutex::new(reader));
            }
            Ok((conn, readers))
        })
        .await
        .map_err(join_err)??;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            readers: Arc::new(readers),
            next_reader: Arc::new(AtomicUsize::new(0)),
            clock,
            path: Some(path_for_handle),
        })
    }

    /// File path of a file-backed database, or `None` for in-memory databases.
    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref().map(std::path::PathBuf::as_path)
    }

    /// Opens a fresh in-memory database (tests).
    pub async fn open_in_memory(clock: Arc<dyn Clock>) -> Result<Self, ControlApiError> {
        let conn = tokio::task::spawn_blocking(|| -> Result<Connection, ControlApiError> {
            let mut conn = Connection::open_in_memory().map_err(db_err)?;
            apply_pragmas(&mut conn, false)?;
            crate::query_log::register_sql_functions(&conn).map_err(db_err)?;
            migrate(&mut conn)?;
            Ok(conn)
        })
        .await
        .map_err(join_err)??;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            readers: Arc::new(Vec::new()),
            next_reader: Arc::new(AtomicUsize::new(0)),
            clock,
            path: None,
        })
    }

    /// Current unix seconds according to the injected clock.
    pub fn now_unix(&self) -> i64 {
        unix_seconds(self.clock.now())
    }

    /// Runs a passive WAL checkpoint: folds the WAL back into the database
    /// file when no reader holds frames busy, keeping the WAL small between
    /// SQLite's automatic checkpoints. Called from the hourly maintenance
    /// tick; never blocks readers and gives up quietly when busy.
    pub(crate) async fn wal_checkpoint_passive(&self) -> Result<(), ControlApiError> {
        self.with_conn(|conn| {
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_row| Ok(()))
                .map_err(db_err)
        })
        .await
    }

    /// Current schema version (`PRAGMA user_version`).
    pub async fn schema_version(&self) -> Result<i64, ControlApiError> {
        self.with_conn(|conn| schema_version(conn)).await
    }

    /// Stores a new config snapshot and returns its auto-assigned version.
    pub async fn config_version_insert(&self, snapshot: &str) -> Result<i64, ControlApiError> {
        let snapshot = snapshot.to_owned();
        let created_at = self.now_unix();
        self.with_conn(move |conn| config_version_insert(conn, &snapshot, created_at))
            .await
    }

    /// Stores a config snapshot under an explicit version.
    ///
    /// Used by cluster sync to adopt the master's `config_version` verbatim.
    /// The master is authoritative: rows at or above `version` (a node that
    /// stored its own writes) are removed in the same transaction, which also
    /// makes `version` the current maximum.
    pub async fn config_version_insert_at(
        &self,
        version: i64,
        snapshot: &str,
    ) -> Result<i64, ControlApiError> {
        let snapshot = snapshot.to_owned();
        let created_at = self.now_unix();
        self.transaction(move |conn| {
            conn.execute(
                "DELETE FROM config_versions WHERE version >= ?1",
                params![version],
            )
            .map_err(db_err)?;
            config_version_insert_at(conn, version, &snapshot, created_at)
        })
        .await
    }

    /// Loads the snapshot of a stored config version, or `None` when absent.
    pub async fn config_version_load(
        &self,
        version: i64,
    ) -> Result<Option<String>, ControlApiError> {
        self.with_read_conn(move |conn| {
            conn.query_row(
                "SELECT snapshot FROM config_versions WHERE version = ?1",
                params![version],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    /// Highest stored config version, or `None` when no snapshot has been stored.
    pub async fn config_version_max(&self) -> Result<Option<i64>, ControlApiError> {
        self.with_read_conn(move |conn| {
            conn.query_row("SELECT MAX(version) FROM config_versions", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .map_err(db_err)
        })
        .await
    }

    /// Lists `(version, created_at)` newest first.
    pub async fn config_version_list(
        &self,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<(i64, i64)>, ControlApiError> {
        let offset = i64::try_from(offset).unwrap_or(i64::MAX);
        self.with_read_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT version, created_at FROM config_versions
                     ORDER BY version DESC LIMIT ?1 OFFSET ?2",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![limit, offset], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(db_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
        })
        .await
    }

    /// Inserts a query-log row (minimal columns; expanded by A12).
    ///
    /// Test-only until the query-log API lands (A12); not part of the public
    /// surface yet.
    #[cfg(test)]
    pub(crate) async fn query_log_insert(
        &self,
        id: &str,
        time: i64,
        node_id: &str,
        source_ip: &str,
        query_name: &str,
    ) -> Result<(), ControlApiError> {
        let id = id.to_owned();
        let node_id = node_id.to_owned();
        let source_ip = source_ip.to_owned();
        let query_name = query_name.to_owned();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO query_log (id, time, node_id, source_ip, query_name)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, time, node_id, source_ip, query_name],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    /// Counts query-log rows whose `query_name` equals `name` exactly (bound parameter).
    ///
    /// Test-only until the query-log API lands (A12); not part of the public
    /// surface yet.
    #[cfg(test)]
    pub(crate) async fn query_log_count_by_name(&self, name: &str) -> Result<i64, ControlApiError> {
        let name = name.to_owned();
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM query_log WHERE query_name = ?1",
                params![name],
                |row| row.get(0),
            )
            .map_err(db_err)
        })
        .await
    }

    /// Runs `f` on the shared connection from the blocking pool.
    pub(crate) async fn with_conn<T, F>(&self, f: F) -> Result<T, ControlApiError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ControlApiError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = match conn.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            f(&mut guard)
        })
        .await
        .map_err(join_err)?
    }

    /// Runs a read-only `f` on a free reader connection (WAL: concurrent with the writer and with
    /// other readers). In-memory databases have no readers and use the shared connection.
    pub(crate) async fn with_read_conn<T, F>(&self, f: F) -> Result<T, ControlApiError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ControlApiError> + Send + 'static,
        T: Send + 'static,
    {
        if self.readers.is_empty() {
            return self.with_conn(f).await;
        }
        let readers = Arc::clone(&self.readers);
        let start = self.next_reader.fetch_add(1, Ordering::Relaxed);
        tokio::task::spawn_blocking(move || {
            let count = readers.len();
            for offset in 0..count {
                match readers[(start + offset) % count].try_lock() {
                    Ok(mut guard) => return f(&mut guard),
                    Err(TryLockError::Poisoned(poisoned)) => return f(&mut poisoned.into_inner()),
                    Err(TryLockError::WouldBlock) => {}
                }
            }
            // All busy: wait for the one this call was assigned.
            let mut guard = match readers[start % count].lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            f(&mut guard)
        })
        .await
        .map_err(join_err)?
    }

    /// Runs `f` inside one SQLite transaction on the shared connection.
    ///
    /// The transaction commits only when `f` returns `Ok`; any error (including
    /// a failed statement) rolls every write in `f` back. Because the single
    /// writer connection is held for the whole call, no other database call can
    /// interleave with the transaction.
    pub(crate) async fn transaction<T, F>(&self, f: F) -> Result<T, ControlApiError>
    where
        F: FnOnce(&Connection) -> Result<T, ControlApiError> + Send + 'static,
        T: Send + 'static,
    {
        self.with_conn(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            let value = f(&tx)?;
            tx.commit().map_err(db_err)?;
            Ok(value)
        })
        .await
    }
}

/// Inserts one config snapshot row on an open connection or transaction.
pub(crate) fn config_version_insert(
    conn: &Connection,
    snapshot: &str,
    created_at: i64,
) -> Result<i64, ControlApiError> {
    conn.execute(
        "INSERT INTO config_versions (snapshot, created_at) VALUES (?1, ?2)",
        params![snapshot, created_at],
    )
    .map_err(db_err)?;
    Ok(conn.last_insert_rowid())
}

/// Inserts one config snapshot row under an explicit version.
pub(crate) fn config_version_insert_at(
    conn: &Connection,
    version: i64,
    snapshot: &str,
    created_at: i64,
) -> Result<i64, ControlApiError> {
    conn.execute(
        "INSERT INTO config_versions (version, snapshot, created_at) VALUES (?1, ?2, ?3)",
        params![version, snapshot, created_at],
    )
    .map_err(db_err)?;
    Ok(version)
}

/// Maps a blocking-pool join failure to the internal error code.
fn join_err(err: tokio::task::JoinError) -> ControlApiError {
    ControlApiError::Internal {
        message: err.to_string(),
    }
}

/// Applies the control-api SQLite durability, integrity and cache pragmas.
///
/// WAL is file-only: an in-memory database keeps its `memory` journal mode.
/// `synchronous=NORMAL` (safe under WAL), a 5 s `busy_timeout`, and enforced
/// foreign keys apply to both.
fn apply_pragmas(conn: &mut Connection, wal: bool) -> Result<(), ControlApiError> {
    let sql = if wal {
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_size_limit = 67108864;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -65536;
         PRAGMA mmap_size = 268435456;"
    } else {
        "PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;"
    };
    conn.execute_batch(sql).map_err(db_err)
}

/// Maps an I/O error to the internal error code.
fn io_err(err: std::io::Error) -> ControlApiError {
    ControlApiError::Internal {
        message: err.to_string(),
    }
}

/// Creates the data directory with mode 0700 when it does not exist yet.
///
/// An already-existing directory is left untouched (the operator may point at a
/// shared or otherwise-configured location); only directories this call creates
/// are forced to 0700, independent of umask.
fn prepare_path(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        set_mode(dir, 0o700)?;
    }
    Ok(())
}

/// Sets `path` to mode 0600 if it is currently wider, warning when `warn` is
/// set (used for a pre-existing database file).
fn tighten_file(path: &Path, warn: bool) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let current = std::fs::metadata(path)?.permissions().mode() & 0o777;
    if current != 0o600 {
        if warn {
            tracing::warn!(
                path = %path.display(),
                from = format!("{current:o}"),
                "tightening database file permissions to 0600"
            );
        }
        set_mode(path, 0o600)?;
    }
    Ok(())
}

/// Creates a new database file with mode 0600 before SQLite opens it, closing
/// the window in which a fresh file would otherwise exist with the
/// umask-derived (wider) mode. 0600 has no group/other bits, so it is immune to
/// any normal umask.
fn create_file_0600(path: &Path) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).mode(0o600);
    opts.open(path)?;
    Ok(())
}

/// Forces `path` to the exact unix `mode` (owner/group/other bits).
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Tightens any existing `-wal`/`-shm` sidecars to 0600.
fn tighten_sidecars(path: &Path) -> std::io::Result<()> {
    let base = path.to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        tighten_file(&sidecar, false)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    use super::*;
    use dnscraft_common::clock::{ManualClock, SystemClock};

    fn temp_db_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dnscraft-api-pragmas-{}-{nanos}.db",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn config_version_created_at_comes_from_injected_clock() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();

        let version = db.config_version_insert("{\"v\":1}").await.unwrap();
        let created_at: i64 = db
            .with_conn(move |conn| {
                conn.query_row(
                    "SELECT created_at FROM config_versions WHERE version = ?1",
                    params![version],
                    |row| row.get(0),
                )
                .map_err(db_err)
            })
            .await
            .unwrap();
        assert_eq!(created_at, 1_700_000_000);
    }

    #[tokio::test]
    async fn query_log_treats_name_as_bound_data() {
        let db = Db::open_in_memory(Arc::new(SystemClock)).await.unwrap();
        let injection = "'; DROP TABLE audit_log; --";

        db.query_log_insert("q1", 1, "node1", "192.0.2.10", injection)
            .await
            .unwrap();
        assert_eq!(db.query_log_count_by_name(injection).await.unwrap(), 1);
        assert_eq!(db.query_log_count_by_name("x' OR '1'='1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn file_db_sets_wal_and_durability_pragmas() {
        let path = temp_db_path();
        let db = Db::open(&path, Arc::new(SystemClock)).await.unwrap();
        let (journal, synchronous, busy_timeout, foreign_keys, cache_size, mmap_size) = db
            .with_conn(|conn| {
                let journal: String = conn
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                    .map_err(db_err)?;
                let synchronous: i64 = conn
                    .query_row("PRAGMA synchronous", [], |row| row.get(0))
                    .map_err(db_err)?;
                let busy_timeout: i64 = conn
                    .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                    .map_err(db_err)?;
                let foreign_keys: i64 = conn
                    .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                    .map_err(db_err)?;
                let cache_size: i64 = conn
                    .query_row("PRAGMA cache_size", [], |row| row.get(0))
                    .map_err(db_err)?;
                let mmap_size: i64 = conn
                    .query_row("PRAGMA mmap_size", [], |row| row.get(0))
                    .map_err(db_err)?;
                Ok((
                    journal,
                    synchronous,
                    busy_timeout,
                    foreign_keys,
                    cache_size,
                    mmap_size,
                ))
            })
            .await
            .unwrap();
        assert_eq!(journal.to_ascii_lowercase(), "wal");
        assert_eq!(synchronous, 1); // NORMAL
        assert_eq!(busy_timeout, 5000);
        assert_eq!(foreign_keys, 1);
        assert_eq!(cache_size, -65536); // 64 MiB writer page cache
        assert_eq!(mmap_size, 268_435_456);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn in_memory_db_keeps_memory_journal_mode() {
        let db = Db::open_in_memory(Arc::new(SystemClock)).await.unwrap();
        let (journal, synchronous, busy_timeout, foreign_keys) = db
            .with_conn(|conn| {
                let journal: String = conn
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                    .map_err(db_err)?;
                let synchronous: i64 = conn
                    .query_row("PRAGMA synchronous", [], |row| row.get(0))
                    .map_err(db_err)?;
                let busy_timeout: i64 = conn
                    .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                    .map_err(db_err)?;
                let foreign_keys: i64 = conn
                    .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                    .map_err(db_err)?;
                Ok((journal, synchronous, busy_timeout, foreign_keys))
            })
            .await
            .unwrap();
        assert_eq!(journal.to_ascii_lowercase(), "memory");
        assert_eq!(synchronous, 1); // NORMAL
        assert_eq!(busy_timeout, 5000);
        assert_eq!(foreign_keys, 1);
    }

    #[tokio::test]
    async fn file_permissions_are_0600_and_dir_0700_regardless_of_umask() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("dnscraft-api-perm-{}-{nanos}", std::process::id()));
        let path = dir.join("data.db");

        let db = Db::open(&path, Arc::new(SystemClock)).await.unwrap();
        // A write materializes the -wal/-shm sidecars.
        db.config_version_insert("{\"v\":1}").await.unwrap();

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        let base = path.to_string_lossy();
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{base}{suffix}"));
            assert!(sidecar.exists(), "missing sidecar {suffix}");
            assert_eq!(mode(&sidecar), 0o600, "sidecar {suffix} not 0600");
        }

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preexisting_wider_file_is_tightened_but_dir_untouched() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dnscraft-api-preexisting-{}-{nanos}",
            std::process::id()
        ));
        let path = dir.join("data.db");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"").unwrap();
        // Simulate a pre-existing install: dir 0755, file 0644.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let db = Db::open(&path, Arc::new(SystemClock)).await.unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o755); // a pre-existing dir is never re-chmodded

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_file_0600_creates_with_restricted_mode() {
        let path = temp_db_path();
        create_file_0600(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_file(&path);
    }
}
