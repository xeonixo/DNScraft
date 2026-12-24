//! The rollup engine: folding the raw query log into the hourly/daily rollup
//! tables, and reading them back for the dashboard aggregations.

use std::collections::{BTreeMap, HashMap};

use rusqlite::params;
use serde::Serialize;

use super::{
    HOURS_PER_DAY, MICROS_PER_DAY, MICROS_PER_HOUR, ROLLUP_RETENTION_DAYS, SECONDS_PER_DAY,
    SECONDS_PER_HOUR, Scope, StatsOverview, TimeSeriesBucket, TopBy, TopClient, TopDomain,
    cache_stats_raw, format_micros, ranked_clients_raw, ranked_domains_raw, ratio, timeseries_raw,
};
use crate::error::ControlApiError;
use crate::query_log::QueryLog;
use crate::storage::{Db, db_err};

/// Hours re-read after the watermark for late cluster arrivals.
///
/// Normal shipping (and a reconnecting node's backfill) lands within minutes,
/// so two hours cover routine lateness. A backfill older than this window
/// rolls the watermark back instead ([`lower_rollup_watermark`]), so no
/// arrived row is ever skipped by the rollup.
const ROLLUP_LATE_HOURS: i64 = 2;
/// Domains kept per hour/day and node in the top-N rollup tables.
const ROLLUP_DOMAIN_TOP_K: i64 = 200;
/// Clients kept per hour/day and node in the top-N rollup tables.
const ROLLUP_CLIENT_TOP_K: i64 = 100;
/// Hours folded per chunk while seeding (or after a large late rollback).
const SEED_CHUNK_HOURS: i64 = 24;
/// `kv` key: last closed unix hour fully folded into the rollups.
const ROLLUP_THROUGH_HOUR_KEY: &str = "stats.rollup.through_hour";

/// Which rollup table to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollupWindow {
    /// Hourly rollups (`stats_hourly`).
    Hourly,
    /// Daily rollups (`stats_daily`).
    Daily,
}

impl RollupWindow {
    /// Returns `(table, bucket expression)` for this window.
    fn sql(self) -> (&'static str, &'static str) {
        match self {
            Self::Hourly => ("stats_hourly", "hour"),
            Self::Daily => ("stats_daily", "day"),
        }
    }
}

/// One stored rollup row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RollupRow {
    /// Unix hour for [`RollupWindow::Hourly`], unix day for [`RollupWindow::Daily`].
    pub bucket: i64,
    /// Originating node id (`""` for rows written before the dimension existed).
    pub node_id: String,
    /// Policy profile id.
    pub profile_id: String,
    /// Transport (`udp53`, `tcp53`, `dot`, `doh`, `doq`).
    pub protocol: String,
    /// Decision answer origin (`resolver`, `filter_block`, …).
    pub answer_source: String,
    /// Queries counted in this bucket.
    pub query_count: i64,
}

type NameBucket = (i64, String, String, i64, i64);
type ClientBucket = (i64, String, String, String, i64, i64);

/// Top-N domains (or similar name keys) per hour and node from the raw log.
fn top_n_name_buckets(
    conn: &rusqlite::Connection,
    since_us: i64,
    until_us: i64,
    top_k: i64,
) -> Result<Vec<NameBucket>, ControlApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT hour, node_id, domain, queries, blocked FROM (
                 SELECT time / ?2 AS hour, node_id, query_name AS domain,
                        COUNT(*) AS queries,
                        COALESCE(SUM(CASE WHEN status = 2 THEN 1 ELSE 0 END), 0) AS blocked,
                        ROW_NUMBER() OVER (
                            PARTITION BY time / ?2, node_id
                            ORDER BY COUNT(*) DESC, query_name ASC
                        ) AS rn
                 FROM query_log
                 WHERE time >= ?1 AND time < ?3
                 GROUP BY 1, 2, 3
             ) WHERE rn <= ?4",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![since_us, MICROS_PER_HOUR, until_us, top_k], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .map_err(db_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
}

/// Top-N clients per hour and node from the raw log.
fn top_n_client_buckets(
    conn: &rusqlite::Connection,
    since_us: i64,
    until_us: i64,
    top_k: i64,
) -> Result<Vec<ClientBucket>, ControlApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT hour, node_id, client_key, client_name, queries, blocked FROM (
                 SELECT time / ?2 AS hour, node_id,
                        COALESCE(device_id, client_id, client_name, source_ip) AS client_key,
                        COALESCE(MAX(client_name), '') AS client_name,
                        COUNT(*) AS queries,
                        COALESCE(SUM(CASE WHEN status = 2 THEN 1 ELSE 0 END), 0) AS blocked,
                        ROW_NUMBER() OVER (
                            PARTITION BY time / ?2, node_id
                            ORDER BY COUNT(*) DESC,
                                     COALESCE(device_id, client_id, client_name, source_ip) ASC
                        ) AS rn
                 FROM query_log
                 WHERE time >= ?1 AND time < ?3
                 GROUP BY 1, 2, 3
             ) WHERE rn <= ?4",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![since_us, MICROS_PER_HOUR, until_us, top_k], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .map_err(db_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
}

fn prune_rollups(
    tx: &rusqlite::Transaction<'_>,
    hour_cutoff: i64,
    day_cutoff: i64,
) -> Result<(), ControlApiError> {
    for (sql, cutoff) in [
        ("DELETE FROM stats_hourly WHERE hour < ?1", hour_cutoff),
        ("DELETE FROM stats_daily WHERE day < ?1", day_cutoff),
        (
            "DELETE FROM stats_domain_hourly WHERE hour < ?1",
            hour_cutoff,
        ),
        ("DELETE FROM stats_domain_daily WHERE day < ?1", day_cutoff),
        (
            "DELETE FROM stats_client_hourly WHERE hour < ?1",
            hour_cutoff,
        ),
        ("DELETE FROM stats_client_daily WHERE day < ?1", day_cutoff),
    ] {
        tx.execute(sql, params![cutoff]).map_err(db_err)?;
    }
    Ok(())
}

/// Rebuild daily dimensional buckets for `[from_day, to_day]` from hourly rows.
fn rebuild_daily_dimensional(
    tx: &rusqlite::Transaction<'_>,
    from_day: i64,
    to_day: i64,
) -> Result<(), ControlApiError> {
    tx.execute(
        "DELETE FROM stats_daily WHERE day >= ?1 AND day <= ?2",
        params![from_day, to_day],
    )
    .map_err(db_err)?;
    tx.execute(
        "INSERT INTO stats_daily (
             day, node_id, profile_id, protocol, answer_source,
             query_count, blocked_count, cache_hits, cache_misses
         )
         SELECT hour / ?3, node_id, profile_id, protocol, answer_source,
                SUM(query_count), SUM(blocked_count), SUM(cache_hits), SUM(cache_misses)
         FROM stats_hourly
         WHERE hour >= ?1 * ?3 AND hour < (?2 + 1) * ?3
         GROUP BY 1, 2, 3, 4, 5",
        params![from_day, to_day, HOURS_PER_DAY],
    )
    .map_err(db_err)?;
    Ok(())
}

fn rebuild_daily_domains(
    tx: &rusqlite::Transaction<'_>,
    from_day: i64,
    to_day: i64,
) -> Result<(), ControlApiError> {
    tx.execute(
        "DELETE FROM stats_domain_daily WHERE day >= ?1 AND day <= ?2",
        params![from_day, to_day],
    )
    .map_err(db_err)?;
    tx.execute(
        "INSERT INTO stats_domain_daily (day, node_id, domain, queries, blocked)
         SELECT day, node_id, domain, queries, blocked FROM (
             SELECT hour / ?3 AS day, node_id, domain,
                    SUM(queries) AS queries, SUM(blocked) AS blocked,
                    ROW_NUMBER() OVER (
                        PARTITION BY hour / ?3, node_id
                        ORDER BY SUM(queries) DESC, domain ASC
                    ) AS rn
             FROM stats_domain_hourly
             WHERE hour >= ?1 * ?3 AND hour < (?2 + 1) * ?3
             GROUP BY 1, 2, 3
         ) WHERE rn <= ?4",
        params![from_day, to_day, HOURS_PER_DAY, ROLLUP_DOMAIN_TOP_K],
    )
    .map_err(db_err)?;
    Ok(())
}

fn rebuild_daily_clients(
    tx: &rusqlite::Transaction<'_>,
    from_day: i64,
    to_day: i64,
) -> Result<(), ControlApiError> {
    tx.execute(
        "DELETE FROM stats_client_daily WHERE day >= ?1 AND day <= ?2",
        params![from_day, to_day],
    )
    .map_err(db_err)?;
    tx.execute(
        "INSERT INTO stats_client_daily (day, node_id, client_key, client_name, queries, blocked)
         SELECT day, node_id, client_key, client_name, queries, blocked FROM (
             SELECT hour / ?3 AS day, node_id, client_key,
                    MAX(client_name) AS client_name,
                    SUM(queries) AS queries, SUM(blocked) AS blocked,
                    ROW_NUMBER() OVER (
                        PARTITION BY hour / ?3, node_id
                        ORDER BY SUM(queries) DESC, client_key ASC
                    ) AS rn
             FROM stats_client_hourly
             WHERE hour >= ?1 * ?3 AND hour < (?2 + 1) * ?3
             GROUP BY 1, 2, 3
         ) WHERE rn <= ?4",
        params![from_day, to_day, HOURS_PER_DAY, ROLLUP_CLIENT_TOP_K],
    )
    .map_err(db_err)?;
    Ok(())
}

impl QueryLog {
    /// Folds the raw query log into the hourly and daily rollup tables and
    /// prunes rollups older than [`ROLLUP_RETENTION_DAYS`].
    ///
    /// Idempotent: counts are the maximum of the stored and recomputed value,
    /// so running the pass again never double-counts. Callers trigger it on a
    /// schedule; tests drive it after inserting fixed-time events.
    ///
    /// After the first seed, only closed hours since the watermark (plus a
    /// [`ROLLUP_LATE_HOURS`] late-arrival window) are re-read. Daily buckets are
    /// derived from hourly rows so the raw log is scanned once. Top-N domain and
    /// client tables are rewritten for the same hour range. A first seed (or a
    /// large late rollback) folds in [`SEED_CHUNK_HOURS`]-sized chunks, each
    /// committed separately, so no single transaction holds the writer for the
    /// whole raw log.
    pub async fn run_rollup(&self) -> Result<(), ControlApiError> {
        let now = self.db().now_unix();
        // Include the still-open hour: MAX upserts refresh it each pass. Dashboard
        // reads still use closed hours from rollups plus a raw open-hour tail.
        let open_hour = now.div_euclid(SECONDS_PER_HOUR);
        let until_hour = open_hour;
        let cutoff_seconds = now.saturating_sub(ROLLUP_RETENTION_DAYS * SECONDS_PER_DAY);
        let hour_cutoff = cutoff_seconds.div_euclid(SECONDS_PER_HOUR);
        let day_cutoff = cutoff_seconds.div_euclid(SECONDS_PER_DAY);

        // Decide the raw window on a reader; scans stay off the writer.
        // Seeding is decided by the watermark, never by stats_hourly rows: a
        // crash mid-seed leaves partial rows but no watermark, and the next
        // pass must restart the (idempotent) seed instead of continuing from
        // the partial state and skipping uncovered hours forever.
        let (raw_since_hour, scan_since_hour) = self
            .db()
            .with_read_conn(move |conn| {
                let through: Option<i64> = crate::storage::kv_get(conn, ROLLUP_THROUGH_HOUR_KEY)?
                    .and_then(|value| value.parse().ok());
                let raw_since_hour = match through {
                    Some(through) => through.saturating_sub(ROLLUP_LATE_HOURS),
                    None => 0,
                };
                // Floor the scan window at the oldest raw row: a seed must not
                // walk thousands of empty hours before the first logged
                // query, and hours whose raw rows are retention-deleted cannot
                // be re-folded anyway. An empty log folds nothing.
                let oldest: Option<i64> = conn
                    .query_row("SELECT MIN(time) FROM query_log", [], |row| {
                        row.get::<_, Option<i64>>(0)
                    })
                    .map_err(db_err)?;
                let scan_since_hour = match oldest {
                    Some(time) => raw_since_hour
                        .max(time.div_euclid(MICROS_PER_HOUR))
                        .min(until_hour),
                    None => until_hour,
                };
                Ok((raw_since_hour, scan_since_hour))
            })
            .await?;

        let mut hour = scan_since_hour;
        while hour <= until_hour {
            let chunk_end = (hour.saturating_add(SEED_CHUNK_HOURS))
                .saturating_sub(1)
                .min(until_hour);
            self.fold_hours(hour, chunk_end).await?;
            hour = chunk_end.saturating_add(1);
        }

        // Pruning and the watermark advance: one short writer transaction at
        // the end. The clamp compares against the *unfloored* window: a
        // rollback below the raw horizon must not freeze the watermark when
        // the scan was floored at the oldest surviving raw row.
        self.db()
            .with_conn(move |conn| {
                let tx = conn.transaction().map_err(db_err)?;
                prune_rollups(&tx, hour_cutoff, day_cutoff)?;
                let stored: Option<i64> = crate::storage::kv_get(&tx, ROLLUP_THROUGH_HOUR_KEY)?
                    .and_then(|value| value.parse().ok());
                let next = advance_watermark(stored, raw_since_hour, until_hour);
                crate::storage::kv_set(&tx, ROLLUP_THROUGH_HOUR_KEY, &next.to_string())?;
                tx.commit().map_err(db_err)?;
                Ok(())
            })
            .await
    }

    /// Folds the raw log for the hour range `[since_hour, until_hour]` into
    /// the rollup tables: one reader scan (dimensions plus the top-N domain
    /// and client buckets) and one writer transaction.
    ///
    /// The watermark and pruning stay with the caller; the MAX upserts make a
    /// chunk-by-chunk fold idempotent, so an interrupted seed simply restarts
    /// from the beginning.
    async fn fold_hours(&self, since_hour: i64, until_hour: i64) -> Result<(), ControlApiError> {
        let since_us = since_hour.saturating_mul(MICROS_PER_HOUR);

        type DimBucket = (i64, String, String, String, String, i64, i64, i64, i64);

        let (hourly, domains, clients) = self
            .db()
            .with_read_conn(move |conn| {
                // One dimensional scan for closed-hour stats (incl. cache counters).
                let mut dim_stmt = conn
                    .prepare(
                        "SELECT time / ?2, node_id, profile_id,
                                CASE protocol
                                    WHEN 1 THEN 'udp53' WHEN 2 THEN 'tcp53' WHEN 3 THEN 'dot'
                                    WHEN 4 THEN 'doh' WHEN 5 THEN 'doq'
                                    ELSE CAST(protocol AS TEXT)
                                END,
                                CASE answer_source
                                    WHEN 1 THEN 'resolver' WHEN 2 THEN 'synth_any'
                                    WHEN 3 THEN 'resolve_error' WHEN 4 THEN 'local_view'
                                    WHEN 5 THEN 'local_client' WHEN 6 THEN 'bypass'
                                    WHEN 7 THEN 'filter_block' WHEN 8 THEN 'listener_ddr'
                                    ELSE CAST(answer_source AS TEXT)
                                END,
                                COUNT(*),
                                COALESCE(SUM(CASE WHEN status = 2 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN cached = 1 THEN 1 ELSE 0 END), 0),
                                COALESCE(SUM(CASE WHEN cached = 0 AND status = 1
                                                   THEN 1 ELSE 0 END), 0)
                         FROM query_log
                         WHERE time >= ?1 AND time < ?3
                         GROUP BY 1, 2, 3, 4, 5",
                    )
                    .map_err(db_err)?;
                let until_us = until_hour.saturating_add(1).saturating_mul(MICROS_PER_HOUR);
                let hourly: Vec<DimBucket> = dim_stmt
                    .query_map(params![since_us, MICROS_PER_HOUR, until_us], |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                            row.get(8)?,
                        ))
                    })
                    .map_err(db_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(db_err)?;

                let domains = top_n_name_buckets(conn, since_us, until_us, ROLLUP_DOMAIN_TOP_K)?;
                let clients = top_n_client_buckets(conn, since_us, until_us, ROLLUP_CLIENT_TOP_K)?;
                Ok((hourly, domains, clients))
            })
            .await?;

        let from_day = since_hour.div_euclid(HOURS_PER_DAY);
        let to_day = until_hour.div_euclid(HOURS_PER_DAY);

        self.db()
            .with_conn(move |conn| {
                let tx = conn.transaction().map_err(db_err)?;

                let mut dim_ins = tx
                    .prepare(
                        "INSERT INTO stats_hourly (
                             hour, node_id, profile_id, protocol, answer_source,
                             query_count, blocked_count, cache_hits, cache_misses
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(hour, node_id, profile_id, protocol, answer_source)
                         DO UPDATE SET
                             query_count = MAX(query_count, excluded.query_count),
                             blocked_count = MAX(blocked_count, excluded.blocked_count),
                             cache_hits = MAX(cache_hits, excluded.cache_hits),
                             cache_misses = MAX(cache_misses, excluded.cache_misses)",
                    )
                    .map_err(db_err)?;
                for (hour, node, profile, protocol, source, count, blocked, hits, misses) in &hourly
                {
                    dim_ins
                        .execute(params![
                            hour, node, profile, protocol, source, count, blocked, hits, misses
                        ])
                        .map_err(db_err)?;
                }
                drop(dim_ins);

                // Top-N tables: replace the recomputed hours so fallen-out keys
                // disappear — but only hours the raw log can still answer for.
                // A late backfill rolled the scan window back beyond the raw
                // retention window; deleting top-N rows for hours whose raw
                // rows are gone would lose data no rebuild can restore.
                let oldest_raw_hour: Option<i64> = tx
                    .query_row("SELECT MIN(time) FROM query_log", [], |row| {
                        row.get::<_, Option<i64>>(0)
                    })
                    .map_err(db_err)?
                    .map(|time| time.div_euclid(MICROS_PER_HOUR));
                let delete_from = match oldest_raw_hour {
                    Some(hour) => since_hour.max(hour),
                    // No raw rows at all: rewrite nothing (an empty scan has
                    // nothing to replace the deleted rows with).
                    None => until_hour.saturating_add(1),
                };
                tx.execute(
                    "DELETE FROM stats_domain_hourly WHERE hour >= ?1 AND hour <= ?2",
                    params![delete_from, until_hour],
                )
                .map_err(db_err)?;
                tx.execute(
                    "DELETE FROM stats_client_hourly WHERE hour >= ?1 AND hour <= ?2",
                    params![delete_from, until_hour],
                )
                .map_err(db_err)?;

                let mut domain_ins = tx
                    .prepare(
                        "INSERT INTO stats_domain_hourly (hour, node_id, domain, queries, blocked)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )
                    .map_err(db_err)?;
                for (hour, node, domain, queries, blocked) in &domains {
                    domain_ins
                        .execute(params![hour, node, domain, queries, blocked])
                        .map_err(db_err)?;
                }
                drop(domain_ins);

                let mut client_ins = tx
                    .prepare(
                        "INSERT INTO stats_client_hourly
                             (hour, node_id, client_key, client_name, queries, blocked)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .map_err(db_err)?;
                for (hour, node, key, name, queries, blocked) in &clients {
                    client_ins
                        .execute(params![hour, node, key, name, queries, blocked])
                        .map_err(db_err)?;
                }
                drop(client_ins);

                // Daily dimensional rows: rebuild affected days from all hourly rows.
                rebuild_daily_dimensional(&tx, from_day, to_day)?;
                rebuild_daily_domains(&tx, from_day, to_day)?;
                rebuild_daily_clients(&tx, from_day, to_day)?;

                tx.commit().map_err(db_err)?;
                Ok(())
            })
            .await
    }

    /// Returns every stored rollup row for `window`, ordered by bucket.
    pub async fn rollup_rows(
        &self,
        window: RollupWindow,
    ) -> Result<Vec<RollupRow>, ControlApiError> {
        let (table, bucket) = window.sql();
        // `table`/`bucket` are fixed constants, never user input.
        let sql = format!(
            "SELECT {bucket}, node_id, profile_id, protocol, answer_source, query_count
             FROM {table} ORDER BY {bucket}, node_id, profile_id, protocol, answer_source"
        );
        self.db()
            .with_read_conn(move |conn| {
                let mut stmt = conn.prepare(&sql).map_err(db_err)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(RollupRow {
                            bucket: row.get(0)?,
                            node_id: row.get(1)?,
                            profile_id: row.get(2)?,
                            protocol: row.get(3)?,
                            answer_source: row.get(4)?,
                            query_count: row.get(5)?,
                        })
                    })
                    .map_err(db_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
            })
            .await
    }
}

#[derive(Default)]
pub(super) struct HourlyParts {
    pub(super) total: i64,
    pub(super) blocked: i64,
    pub(super) by_protocol: BTreeMap<String, i64>,
    pub(super) by_profile: BTreeMap<String, i64>,
    pub(super) by_answer_source: BTreeMap<String, i64>,
}

pub(super) async fn hourly_rollup_parts(
    db: &Db,
    from_hour: i64,
    to_hour: i64,
    scope: &Scope,
) -> Result<HourlyParts, ControlApiError> {
    let (total, blocked) = db
        .with_read_conn({
            let scope = scope.clone();
            move |conn| {
                conn.query_row(
                    "SELECT COALESCE(SUM(query_count), 0),
                            COALESCE(SUM(CASE WHEN answer_source = 'filter_block'
                                              THEN query_count ELSE 0 END), 0)
                     FROM stats_hourly
                     WHERE hour >= ?1 AND hour <= ?2
                       AND (?3 IS NULL OR node_id = ?3)
                       AND (?4 IS NULL OR profile_id = ?4)",
                    params![from_hour, to_hour, scope.node_id, scope.profile_id],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .map_err(db_err)
            }
        })
        .await?;
    Ok(HourlyParts {
        total,
        blocked,
        by_protocol: hourly_counts_by(db, "protocol", from_hour, to_hour, scope).await?,
        by_profile: hourly_counts_by(db, "profile_id", from_hour, to_hour, scope).await?,
        by_answer_source: hourly_counts_by(db, "answer_source", from_hour, to_hour, scope).await?,
    })
}

async fn hourly_counts_by(
    db: &Db,
    expr: &'static str,
    from_hour: i64,
    to_hour: i64,
    scope: &Scope,
) -> Result<BTreeMap<String, i64>, ControlApiError> {
    let scope = scope.clone();
    db.with_read_conn(move |conn| {
        let sql = format!(
            "SELECT {expr}, COALESCE(SUM(query_count), 0) FROM stats_hourly
             WHERE hour >= ?1 AND hour <= ?2
               AND (?3 IS NULL OR node_id = ?3)
               AND (?4 IS NULL OR profile_id = ?4) GROUP BY 1"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![from_hour, to_hour, scope.node_id, scope.profile_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(db_err)?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let (key, count) = row.map_err(db_err)?;
            counts.insert(key, count);
        }
        Ok(counts)
    })
    .await
}

/// Whether the hourly domain rollups have been seeded.
async fn domain_rollups_seeded(db: &Db) -> Result<bool, ControlApiError> {
    db.with_read_conn(|conn| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM stats_domain_hourly)",
            [],
            |row| row.get(0),
        )
        .map_err(db_err)
    })
    .await
}

/// Whether the hourly client rollups have been seeded.
async fn client_rollups_seeded(db: &Db) -> Result<bool, ControlApiError> {
    db.with_read_conn(|conn| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM stats_client_hourly)",
            [],
            |row| row.get(0),
        )
        .map_err(db_err)
    })
    .await
}

/// Whether at least one `stats_hourly` row exists (the rollup pass has run).
pub(super) async fn hourly_rollups_seeded(db: &Db) -> Result<bool, ControlApiError> {
    db.with_read_conn(|conn| {
        conn.query_row("SELECT EXISTS(SELECT 1 FROM stats_hourly)", [], |row| {
            row.get(0)
        })
        .map_err(db_err)
    })
    .await
}

/// Timeseries buckets from the rollups: closed buckets pre-aggregated from
/// `stats_hourly`/`stats_daily`, the still-open bucket from the raw log.
pub(super) async fn timeseries_with_rollups(
    db: &Db,
    from: i64,
    to: i64,
    scope: &Scope,
    width: i64,
) -> Result<Vec<TimeSeriesBucket>, ControlApiError> {
    let (bucket_col, bucket_width) = if width == MICROS_PER_DAY {
        ("day", MICROS_PER_DAY)
    } else {
        ("hour", MICROS_PER_HOUR)
    };
    let table = if bucket_col == "day" {
        "stats_daily"
    } else {
        "stats_hourly"
    };
    let from_bucket = from.div_euclid(bucket_width);
    let open_bucket = to.div_euclid(bucket_width);
    let closed = if from_bucket < open_bucket {
        let scope = scope.clone();
        db.with_read_conn(move |conn| {
            // Only constant table/column names are interpolated.
            let sql = format!(
                "SELECT {bucket_col},
                        COALESCE(SUM(query_count), 0),
                        COALESCE(SUM(blocked_count), 0)
                 FROM {table}
                 WHERE {bucket_col} >= ?1 AND {bucket_col} <= ?2
                   AND (?3 IS NULL OR node_id = ?3)
                   AND (?4 IS NULL OR profile_id = ?4)
                 GROUP BY {bucket_col}
                 ORDER BY 1"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map(
                    params![
                        from_bucket,
                        open_bucket - 1,
                        scope.node_id,
                        scope.profile_id
                    ],
                    |row| {
                        let bucket: i64 = row.get(0)?;
                        Ok(TimeSeriesBucket {
                            bucket_start: format_micros(bucket.saturating_mul(bucket_width)),
                            total: row.get(1)?,
                            blocked: row.get(2)?,
                        })
                    },
                )
                .map_err(db_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
        })
        .await?
    } else {
        Vec::new()
    };
    let tail_from = (open_bucket.saturating_mul(bucket_width)).max(from);
    let tail = if tail_from <= to {
        timeseries_raw(db, tail_from, to, scope, width).await?
    } else {
        Vec::new()
    };
    Ok(closed.into_iter().chain(tail).collect())
}

/// Rolls the rollup watermark back to cover a late cluster backfill.
///
/// `ingest_remote` calls this when it inserts rows older than the
/// late-arrival window; the next [`QueryLog::run_rollup`] then re-folds those
/// hours (the MAX upserts keep a re-fold idempotent). A missing watermark
/// means the rollup is unseeded and the next pass scans from hour 0 anyway,
/// so nothing is done then. `now_us` (the caller's clock) floors the rollback
/// at the rollup retention window, so a sub-node with a broken clock cannot
/// force unbounded re-scan passes. Runs inside the caller's transaction.
pub(crate) fn lower_rollup_watermark(
    conn: &rusqlite::Connection,
    min_time_us: i64,
    now_us: i64,
) -> Result<(), ControlApiError> {
    let through: Option<i64> =
        crate::storage::kv_get(conn, ROLLUP_THROUGH_HOUR_KEY)?.and_then(|value| value.parse().ok());
    let Some(through) = through else {
        return Ok(());
    };
    let floor_us = now_us.saturating_sub(ROLLUP_RETENTION_DAYS * SECONDS_PER_DAY * 1_000_000);
    let min_hour = min_time_us.max(floor_us).div_euclid(MICROS_PER_HOUR);
    if min_hour < through.saturating_sub(ROLLUP_LATE_HOURS) {
        crate::storage::kv_set(conn, ROLLUP_THROUGH_HOUR_KEY, &min_hour.to_string())?;
    }
    Ok(())
}

/// The watermark value a finished pass stores.
///
/// Normally the pass's `until_hour`, but a watermark lowered below the pass's
/// scan window (a late backfill committed between the pass's read phase and
/// its write phase) stays put: those hours were not part of this pass's scan
/// and must remain behind the watermark so the next pass re-reads them.
fn advance_watermark(stored: Option<i64>, since_hour: i64, until_hour: i64) -> i64 {
    match stored {
        Some(stored) if stored < since_hour => stored,
        _ => until_hour,
    }
}

/// Merge rollup domain rows with an optional open-hour raw tail, then re-rank.
fn merge_domain_ranks(
    closed: Vec<TopDomain>,
    tail: Vec<TopDomain>,
    limit: u32,
    by_blocked: bool,
) -> Vec<TopDomain> {
    let mut map: HashMap<String, TopDomain> = HashMap::new();
    for row in closed.into_iter().chain(tail) {
        let entry = map.entry(row.domain.clone()).or_insert(TopDomain {
            domain: row.domain.clone(),
            queries: 0,
            blocked: 0,
        });
        entry.queries += row.queries;
        entry.blocked += row.blocked;
    }
    let mut rows: Vec<TopDomain> = map.into_values().collect();
    if by_blocked {
        rows.sort_by(|a, b| {
            b.blocked
                .cmp(&a.blocked)
                .then(b.queries.cmp(&a.queries))
                .then(a.domain.cmp(&b.domain))
        });
    } else {
        rows.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.domain.cmp(&b.domain)));
    }
    rows.truncate(limit as usize);
    rows
}

fn merge_client_ranks(
    closed: Vec<TopClient>,
    tail: Vec<TopClient>,
    limit: u32,
    by: TopBy,
) -> Vec<TopClient> {
    let mut map: HashMap<String, TopClient> = HashMap::new();
    for row in closed.into_iter().chain(tail) {
        let entry = map.entry(row.client_id.clone()).or_insert(TopClient {
            client_id: row.client_id.clone(),
            client_name: row.client_name.clone(),
            queries: 0,
            blocked: 0,
        });
        entry.queries += row.queries;
        entry.blocked += row.blocked;
        if entry.client_name.is_empty() && !row.client_name.is_empty() {
            entry.client_name = row.client_name;
        }
    }
    let mut rows: Vec<TopClient> = map.into_values().collect();
    match by {
        TopBy::Queries => {
            rows.sort_by(|a, b| {
                b.queries
                    .cmp(&a.queries)
                    .then(a.client_id.cmp(&b.client_id))
            });
        }
        TopBy::Blocked => {
            rows.sort_by(|a, b| {
                b.blocked
                    .cmp(&a.blocked)
                    .then(b.queries.cmp(&a.queries))
                    .then(a.client_id.cmp(&b.client_id))
            });
        }
    }
    rows.truncate(limit as usize);
    rows
}

struct RollupLoad<'a> {
    table: &'static str,
    bucket_col: &'static str,
    from_bucket: i64,
    to_bucket: i64,
    node_id: Option<&'a str>,
    limit: u32,
}

async fn load_domain_rollups(
    db: &Db,
    load: RollupLoad<'_>,
    by_blocked: bool,
) -> Result<Vec<TopDomain>, ControlApiError> {
    // Fetch more than `limit` so merging hours still yields a stable top-N.
    // The cap only bounds the *over-fetch*: a `limit` above it still fetches
    // `limit` rows (`clamp` here would panic for min > max).
    let cap = ROLLUP_DOMAIN_TOP_K.max(i64::from(load.limit));
    let fetch = i64::from(load.limit).saturating_mul(20).min(cap);
    let order = if by_blocked {
        "blocked DESC, queries DESC, domain ASC"
    } else {
        "queries DESC, domain ASC"
    };
    let table = load.table;
    let bucket_col = load.bucket_col;
    let from_bucket = load.from_bucket;
    let to_bucket = load.to_bucket;
    let node_id = load.node_id.map(str::to_owned);
    db.with_read_conn(move |conn| {
        let sql = format!(
            "SELECT domain, SUM(queries) AS queries, SUM(blocked) AS blocked
             FROM {table}
             WHERE {bucket_col} >= ?1 AND {bucket_col} <= ?2
               AND (?4 IS NULL OR node_id = ?4)
             GROUP BY domain
             ORDER BY {order}
             LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(params![from_bucket, to_bucket, fetch, node_id], |row| {
                Ok(TopDomain {
                    domain: row.get(0)?,
                    queries: row.get(1)?,
                    blocked: row.get(2)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    })
    .await
}

async fn load_client_rollups(
    db: &Db,
    load: RollupLoad<'_>,
    by: TopBy,
) -> Result<Vec<TopClient>, ControlApiError> {
    let fetch = i64::from(load.limit)
        .saturating_mul(20)
        .min(ROLLUP_CLIENT_TOP_K.max(i64::from(load.limit)));
    let order = match by {
        TopBy::Queries => "queries DESC, client_key ASC",
        TopBy::Blocked => "blocked DESC, queries DESC, client_key ASC",
    };
    let table = load.table;
    let bucket_col = load.bucket_col;
    let from_bucket = load.from_bucket;
    let to_bucket = load.to_bucket;
    let node_id = load.node_id.map(str::to_owned);
    db.with_read_conn(move |conn| {
        let sql = format!(
            "SELECT client_key, MAX(client_name), SUM(queries) AS queries, SUM(blocked) AS blocked
             FROM {table}
             WHERE {bucket_col} >= ?1 AND {bucket_col} <= ?2
               AND (?4 IS NULL OR node_id = ?4)
             GROUP BY client_key
             ORDER BY {order}
             LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(params![from_bucket, to_bucket, fetch, node_id], |row| {
                Ok(TopClient {
                    client_id: row.get(0)?,
                    client_name: row.get(1)?,
                    queries: row.get(2)?,
                    blocked: row.get(3)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    })
    .await
}

/// Prefer hourly domain rollups for closed hours; fall back to raw when unseeded
/// or when a profile filter is active (domain tables have no profile dimension).
pub(super) async fn ranked_domains_with_rollups(
    db: &Db,
    from: i64,
    to: i64,
    scope: &Scope,
    limit: u32,
    by_blocked: bool,
) -> Result<Vec<TopDomain>, ControlApiError> {
    if scope.profile_id.is_some() || !domain_rollups_seeded(db).await? {
        return ranked_domains_raw(db, from, to, scope, limit, by_blocked).await;
    }

    let from_hour = from.div_euclid(MICROS_PER_HOUR);
    let open_hour = to.div_euclid(MICROS_PER_HOUR);

    // Long windows: merge daily buckets, then stitch the open day from raw
    // (the open day's daily rows include the still-open hour, so an
    // open-hour tail would count that hour twice — same shape as the
    // day-bucket timeseries).
    let use_daily = (open_hour - from_hour) >= HOURS_PER_DAY * 2;
    if use_daily {
        let open_day = open_hour.div_euclid(HOURS_PER_DAY);
        let closed = load_domain_rollups(
            db,
            RollupLoad {
                table: "stats_domain_daily",
                bucket_col: "day",
                from_bucket: from.div_euclid(MICROS_PER_DAY),
                to_bucket: open_day - 1,
                node_id: scope.node_id.as_deref(),
                limit,
            },
            by_blocked,
        )
        .await?;
        let tail_from = (open_day.saturating_mul(MICROS_PER_DAY)).max(from);
        let tail = if tail_from <= to {
            ranked_domains_raw(db, tail_from, to, scope, limit, by_blocked).await?
        } else {
            Vec::new()
        };
        return Ok(merge_domain_ranks(closed, tail, limit, by_blocked));
    }

    let closed = if from_hour < open_hour {
        load_domain_rollups(
            db,
            RollupLoad {
                table: "stats_domain_hourly",
                bucket_col: "hour",
                from_bucket: from_hour,
                to_bucket: open_hour - 1,
                node_id: scope.node_id.as_deref(),
                limit,
            },
            by_blocked,
        )
        .await?
    } else {
        Vec::new()
    };
    let tail_from = (open_hour.saturating_mul(MICROS_PER_HOUR)).max(from);
    let tail = if tail_from <= to {
        ranked_domains_raw(db, tail_from, to, scope, limit, by_blocked).await?
    } else {
        Vec::new()
    };
    Ok(merge_domain_ranks(closed, tail, limit, by_blocked))
}

pub(super) async fn ranked_clients_with_rollups(
    db: &Db,
    from: i64,
    to: i64,
    scope: &Scope,
    limit: u32,
    by: TopBy,
) -> Result<Vec<TopClient>, ControlApiError> {
    if scope.profile_id.is_some() || !client_rollups_seeded(db).await? {
        return ranked_clients_raw(db, from, to, scope, limit, by).await;
    }

    let from_hour = from.div_euclid(MICROS_PER_HOUR);
    let open_hour = to.div_euclid(MICROS_PER_HOUR);
    let use_daily = (open_hour - from_hour) >= HOURS_PER_DAY * 2;
    if use_daily {
        // Same shape as the domain branch: the open day's daily rows include
        // the still-open hour, so the whole open day comes from raw.
        let open_day = open_hour.div_euclid(HOURS_PER_DAY);
        let closed = load_client_rollups(
            db,
            RollupLoad {
                table: "stats_client_daily",
                bucket_col: "day",
                from_bucket: from.div_euclid(MICROS_PER_DAY),
                to_bucket: open_day - 1,
                node_id: scope.node_id.as_deref(),
                limit,
            },
            by,
        )
        .await?;
        let tail_from = (open_day.saturating_mul(MICROS_PER_DAY)).max(from);
        let tail = if tail_from <= to {
            ranked_clients_raw(db, tail_from, to, scope, limit, by).await?
        } else {
            Vec::new()
        };
        return Ok(merge_client_ranks(closed, tail, limit, by));
    }

    let closed = if from_hour < open_hour {
        load_client_rollups(
            db,
            RollupLoad {
                table: "stats_client_hourly",
                bucket_col: "hour",
                from_bucket: from_hour,
                to_bucket: open_hour - 1,
                node_id: scope.node_id.as_deref(),
                limit,
            },
            by,
        )
        .await?
    } else {
        Vec::new()
    };
    let tail_from = (open_hour.saturating_mul(MICROS_PER_HOUR)).max(from);
    let tail = if tail_from <= to {
        ranked_clients_raw(db, tail_from, to, scope, limit, by).await?
    } else {
        Vec::new()
    };
    Ok(merge_client_ranks(closed, tail, limit, by))
}

pub(super) async fn cache_stats_with_rollups(
    db: &Db,
    from: i64,
    to: i64,
    scope: &Scope,
) -> Result<(i64, i64), ControlApiError> {
    let seeded: bool = db
        .with_read_conn(|conn| {
            conn.query_row("SELECT EXISTS(SELECT 1 FROM stats_hourly)", [], |row| {
                row.get(0)
            })
            .map_err(db_err)
        })
        .await?;
    if !seeded {
        return cache_stats_raw(db, from, to, scope).await;
    }

    let from_hour = from.div_euclid(MICROS_PER_HOUR);
    let open_hour = to.div_euclid(MICROS_PER_HOUR);
    let scope_c = scope.clone();
    let closed = if from_hour < open_hour {
        db.with_read_conn(move |conn| {
            conn.query_row(
                "SELECT COALESCE(SUM(cache_hits), 0), COALESCE(SUM(cache_misses), 0)
                 FROM stats_hourly
                 WHERE hour >= ?1 AND hour <= ?2
                   AND (?3 IS NULL OR node_id = ?3)
                   AND (?4 IS NULL OR profile_id = ?4)",
                params![
                    from_hour,
                    open_hour - 1,
                    scope_c.node_id,
                    scope_c.profile_id
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(db_err)
        })
        .await?
    } else {
        (0, 0)
    };

    let tail_from = (open_hour.saturating_mul(MICROS_PER_HOUR)).max(from);
    let tail = if tail_from <= to {
        cache_stats_raw(db, tail_from, to, scope).await?
    } else {
        (0, 0)
    };
    Ok((closed.0 + tail.0, closed.1 + tail.1))
}
/// Overview answered from the daily rollups (see [`StatsOverview`]).
pub(super) async fn rollup_overview(
    db: &Db,
    from: i64,
    to: i64,
    scope: Scope,
    dropped: u64,
    stream_dropped: u64,
) -> Result<StatsOverview, ControlApiError> {
    let from_day = from.div_euclid(MICROS_PER_DAY);
    let to_day = to.div_euclid(MICROS_PER_DAY);
    let (total, blocked) = db
        .with_read_conn({
            let scope = scope.clone();
            move |conn| {
                conn.query_row(
                    "SELECT COALESCE(SUM(query_count), 0),
                            COALESCE(SUM(CASE WHEN answer_source = 'filter_block'
                                              THEN query_count ELSE 0 END), 0)
                     FROM stats_daily
                     WHERE day >= ?1 AND day <= ?2
                       AND (?3 IS NULL OR node_id = ?3)
                       AND (?4 IS NULL OR profile_id = ?4)",
                    params![from_day, to_day, scope.node_id, scope.profile_id],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .map_err(db_err)
            }
        })
        .await?;
    let by_protocol = rollup_counts_by(db, "protocol", from_day, to_day, &scope).await?;
    let by_profile = rollup_counts_by(db, "profile_id", from_day, to_day, &scope).await?;
    let by_answer_source = rollup_counts_by(db, "answer_source", from_day, to_day, &scope).await?;
    Ok(StatsOverview {
        source: "rollup",
        from: format_micros(from),
        to: format_micros(to),
        total,
        allowed: total - blocked,
        blocked,
        allowed_ratio: ratio(total - blocked, total),
        active_clients: None,
        query_log_dropped: dropped,
        query_log_stream_dropped: stream_dropped,
        filter_hits: None,
        response_time_ms: None,
        by_protocol,
        by_view: BTreeMap::new(),
        by_profile,
        by_answer_source,
        by_rcode: BTreeMap::new(),
        dnssec: BTreeMap::new(),
    })
}

/// Sums rollup `query_count` per the fixed column `expr` over whole days.
async fn rollup_counts_by(
    db: &Db,
    expr: &'static str,
    from_day: i64,
    to_day: i64,
    scope: &Scope,
) -> Result<BTreeMap<String, i64>, ControlApiError> {
    let scope = scope.clone();
    db.with_read_conn(move |conn| {
        // `expr` is always a constant from this module, never user input.
        let sql = format!(
            "SELECT {expr}, COALESCE(SUM(query_count), 0) FROM stats_daily
             WHERE day >= ?1 AND day <= ?2
               AND (?3 IS NULL OR node_id = ?3)
               AND (?4 IS NULL OR profile_id = ?4) GROUP BY 1"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(
                params![from_day, to_day, scope.node_id, scope.profile_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(db_err)?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let (key, count) = row.map_err(db_err)?;
            counts.insert(key, count);
        }
        Ok(counts)
    })
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn advance_watermark_keeps_a_rollback_below_the_scan_window() {
        // Normal pass: the watermark moves up to the scanned hour.
        assert_eq!(advance_watermark(Some(100), 98, 102), 102);
        assert_eq!(advance_watermark(None, 98, 102), 102);
        // A concurrent late ingest lowered the watermark below this pass's
        // scan window: those hours were not scanned, so the rollback stands.
        assert_eq!(advance_watermark(Some(40), 98, 102), 40);
        // A watermark inside or at the edge of the scan window is advanced:
        // the pass re-reads [since, until] and covers it.
        assert_eq!(advance_watermark(Some(98), 98, 102), 102);
    }
}
