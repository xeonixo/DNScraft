//! Bearer API tokens: generation, hashed storage, validation and revocation.
//!
//! A token is 32 random bytes (`ring::rand`) rendered as lowercase hex. The
//! plaintext is returned exactly once by [`TokenStore::create`] (wrapped in a
//! [`Secret`]) and only its SHA-256 hash is persisted; that hash doubles as the
//! token id used by token-management calls. Revocation deletes the hash, so it
//! takes effect on the next request. Expiry is optional and evaluated on the
//! injected [`Clock`](crate::Clock) held by the [`Db`].
//!
//! Token material never appears in logs, audit records or serialized config:
//! [`Secret`] redacts `Debug` and `Serialize`, and the one-time plaintext is
//! emitted only by the creation handler below.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::watch;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::response::{IntoResponse, Response};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::Authenticated;
use super::hex;
use super::roles::Scope;
use crate::Secret;
use crate::api::response::unix_rfc3339;
use crate::audit::sha256_hex;
use crate::error::ControlApiError;
use crate::server::AppState;
use crate::storage::{Db, db_err};
use crate::tls::TlsMode;

/// The one-time result of issuing a token.
#[derive(Debug)]
pub struct CreatedToken {
    plaintext: Secret,
    id: String,
    name: String,
    scope: Scope,
    actor_id: String,
    created_at: i64,
    expires_at: Option<i64>,
}

impl CreatedToken {
    /// The plaintext token. Returned to the caller exactly once; never stored.
    pub fn plaintext(&self) -> &Secret {
        &self.plaintext
    }

    /// The persisted SHA-256 hash, also used as the token id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Human-readable token name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The token's fixed scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The actor that created the token.
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    /// Creation time (unix seconds, from the injected clock).
    pub fn created_at(&self) -> i64 {
        self.created_at
    }

    /// Expiry time (unix seconds), or `None` for a non-expiring token.
    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }
}

/// An authenticated bearer token: its owner, scope and non-secret id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenPrincipal {
    actor_id: String,
    scope: Scope,
    id: String,
}

impl TokenPrincipal {
    /// The actor that owns the token.
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    /// The token's fixed scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The persisted hash (the token id used by token-management calls).
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// One token row as replicated to a sub-node.
///
/// The persisted hash is the only token form that ever leaves the database;
/// the plaintext is never stored and never part of a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSnapshot {
    /// SHA-256 hash of the plaintext token (also the token id).
    pub id_hash: String,
    /// Human-readable token name.
    pub name: String,
    /// The token's fixed scope wire name (`viewer` | `admin` | ...).
    pub scope: String,
    /// The actor that owns the token.
    pub actor_id: String,
    /// Creation time (unix seconds).
    pub created_at: i64,
    /// Expiry time (unix seconds), or `None` for a non-expiring token.
    pub expires_at: Option<i64>,
}

/// Issues and validates bearer tokens against the SQLite `tokens` table.
#[derive(Clone)]
pub struct TokenStore {
    db: Db,
    max_ttl: Duration,
    epoch: Arc<AtomicU64>,
    /// Set by [`AuthState`](super::AuthState) so mutations wake the master's
    /// auth-snapshot push task.
    notifier: Option<watch::Sender<u64>>,
}

/// Hash prefix that keeps refresh tokens apart from bearer tokens.
const REFRESH_DOMAIN: &str = "dnscraft-refresh-v1\0";

impl TokenStore {
    /// Creates a store whose issued tokens may live at most `max_ttl`.
    pub fn new(db: Db, max_ttl: Duration) -> Self {
        Self {
            db,
            max_ttl,
            epoch: Arc::new(AtomicU64::new(0)),
            notifier: None,
        }
    }

    /// Shares the session-invalidation epoch owned by the surrounding
    /// [`AuthState`](super::AuthState).
    pub(crate) fn set_epoch(&mut self, epoch: Arc<AtomicU64>) {
        self.epoch = epoch;
    }

    /// Shares the surrounding auth-change notifier.
    pub(crate) fn set_notifier(&mut self, notifier: watch::Sender<u64>) {
        self.notifier = Some(notifier);
    }

    fn notify(&self) {
        if let Some(notifier) = &self.notifier {
            // Drop the read guard before taking the write lock in
            // `send_replace`; holding both deadlocks the watch.
            let next = notifier.borrow().wrapping_add(1);
            notifier.send_replace(next);
        }
    }

    /// Issues a token for `actor_id` with `scope`.
    ///
    /// `ttl` is optional: `None` creates a non-expiring token, `Some(_)` must be
    /// within `1..=max_ttl`. Only the SHA-256 hash is persisted.
    pub async fn create(
        &self,
        actor_id: String,
        name: String,
        scope: Scope,
        ttl: Option<Duration>,
    ) -> Result<CreatedToken, ControlApiError> {
        self.create_kind(actor_id, name, scope, ttl, "").await
    }

    /// Issues an OAuth refresh token. [`Self::authenticate`] never accepts it,
    /// and [`Self::authenticate_refresh`] accepts nothing else.
    pub(crate) async fn create_refresh(
        &self,
        actor_id: String,
        name: String,
        scope: Scope,
        ttl: Duration,
    ) -> Result<CreatedToken, ControlApiError> {
        self.create_kind(
            actor_id,
            name,
            scope,
            Some(ttl.min(self.max_ttl)),
            REFRESH_DOMAIN,
        )
        .await
    }

    async fn create_kind(
        &self,
        actor_id: String,
        name: String,
        scope: Scope,
        ttl: Option<Duration>,
        domain: &str,
    ) -> Result<CreatedToken, ControlApiError> {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(ControlApiError::config("token name must not be empty"));
        }
        if let Some(ttl) = ttl
            && (ttl.is_zero() || ttl > self.max_ttl)
        {
            return Err(ControlApiError::config(format!(
                "token ttl must be within 1..={} seconds",
                self.max_ttl.as_secs()
            )));
        }

        let plaintext = random_token()?;
        // `ring` hashes are lowercase hex; the hash is the only stored form.
        let id = sha256_hex(format!("{domain}{}", plaintext.expose()).as_bytes());
        let scope_str = scope.as_str().to_owned();
        let created_at = self.db.now_unix();
        let expires_at = ttl.map(|ttl| created_at.saturating_add(ttl.as_secs() as i64));

        let id_for_db = id.clone();
        let name_for_db = name.clone();
        let actor_for_db = actor_id.clone();
        self.db
            .with_conn(move |conn| {
                // Clients refresh hourly and never present the old token again.
                conn.execute(
                    "DELETE FROM tokens WHERE expires_at <= ?1",
                    params![created_at],
                )
                .map_err(db_err)?;
                conn.execute(
                    "INSERT INTO tokens (id_hash, name, scope, actor_id, created_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id_for_db,
                        name_for_db,
                        scope_str,
                        actor_for_db,
                        created_at,
                        expires_at
                    ],
                )
                .map_err(db_err)?;
                Ok(())
            })
            .await?;

        self.notify();
        Ok(CreatedToken {
            plaintext,
            id,
            name,
            scope,
            actor_id,
            created_at,
            expires_at,
        })
    }

    /// Validates a plaintext token, returning its principal.
    ///
    /// A missing hash, a revoked token and an expired token all yield
    /// [`ControlApiError::AuthUnauthenticated`]; the lookup runs on a reader
    /// connection and only an expired row touches the writer, to delete it.
    pub async fn authenticate(&self, plaintext: &str) -> Result<TokenPrincipal, ControlApiError> {
        // A refresh token's hash input holds a NUL; a bearer header cannot, but
        // other callers could pass one.
        if plaintext.contains('\0') {
            return Err(ControlApiError::AuthUnauthenticated);
        }
        self.authenticate_hash(sha256_hex(plaintext.as_bytes()))
            .await
    }

    /// Validates an OAuth refresh token (see [`Self::create_refresh`]).
    pub(crate) async fn authenticate_refresh(
        &self,
        plaintext: &str,
    ) -> Result<TokenPrincipal, ControlApiError> {
        self.authenticate_hash(sha256_hex(
            format!("{REFRESH_DOMAIN}{plaintext}").as_bytes(),
        ))
        .await
    }

    async fn authenticate_hash(&self, id: String) -> Result<TokenPrincipal, ControlApiError> {
        let now = self.db.now_unix();
        let id_for_read = id.clone();
        let row = self
            .db
            .with_read_conn(move |conn| {
                // Hot path: prepared once per connection, reused by every
                // token-authenticated request.
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT actor_id, scope, expires_at FROM tokens WHERE id_hash = ?1",
                    )
                    .map_err(db_err)?;
                stmt.query_row(params![id_for_read], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .optional()
                .map_err(db_err)
            })
            .await?;
        let Some((actor_id, scope_str, expires_at)) = row else {
            return Err(ControlApiError::AuthUnauthenticated);
        };
        if expires_at.is_some_and(|expires| now >= expires) {
            self.db
                .with_conn(move |conn| {
                    conn.prepare_cached("DELETE FROM tokens WHERE id_hash = ?1")
                        .map_err(db_err)?
                        .execute(params![id])
                        .map_err(db_err)?;
                    Ok(())
                })
                .await?;
            return Err(ControlApiError::AuthUnauthenticated);
        }
        let scope = Scope::parse(&scope_str).ok_or_else(|| ControlApiError::Internal {
            message: format!("unknown token scope in storage: {scope_str}"),
        })?;
        Ok(TokenPrincipal {
            actor_id,
            scope,
            id,
        })
    }

    /// Whether a token row for `(actor_id, scope)` exists.
    ///
    /// Point check for relayed cluster writes: revocation deletes the row, so
    /// existence is the liveness test. Never loads the token table.
    pub async fn actor_scope_exists(
        &self,
        actor_id: &str,
        scope: &str,
    ) -> Result<bool, ControlApiError> {
        let actor_id = actor_id.to_owned();
        let scope = scope.to_owned();
        self.db
            .with_read_conn(move |conn| {
                conn.query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM tokens WHERE actor_id = ?1 AND scope = ?2
                     )",
                    params![actor_id, scope],
                    |row| row.get(0),
                )
                .map_err(db_err)
            })
            .await
    }

    /// Lists every stored token (hash and metadata, never plaintext) for an
    /// [`AuthSnapshot`](super::AuthSnapshot).
    pub async fn snapshot_entries(&self) -> Result<Vec<TokenSnapshot>, ControlApiError> {
        self.db
            .with_read_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id_hash, name, scope, actor_id, created_at, expires_at
                         FROM tokens ORDER BY id_hash",
                    )
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok(TokenSnapshot {
                            id_hash: row.get(0)?,
                            name: row.get(1)?,
                            scope: row.get(2)?,
                            actor_id: row.get(3)?,
                            created_at: row.get(4)?,
                            expires_at: row.get(5)?,
                        })
                    })
                    .map_err(db_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
            })
            .await
    }

    /// Replaces every token row with `entries` (sub-node auth replication).
    ///
    /// Only stored hashes and metadata are written; plaintext token material
    /// never exists in an [`AuthSnapshot`](super::AuthSnapshot).
    pub async fn replace_all(&self, entries: &[TokenSnapshot]) -> Result<(), ControlApiError> {
        let entries = entries.to_vec();
        self.db
            .transaction(move |conn| {
                conn.execute("DELETE FROM tokens", []).map_err(db_err)?;
                for entry in &entries {
                    conn.execute(
                        "INSERT INTO tokens (id_hash, name, scope, actor_id, created_at, expires_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            entry.id_hash,
                            entry.name,
                            entry.scope,
                            entry.actor_id,
                            entry.created_at,
                            entry.expires_at,
                        ],
                    )
                    .map_err(db_err)?;
                }
                Ok(())
            })
            .await
    }

    /// Revokes a token by its id (the stored hash). Unknown ids yield
    /// [`ControlApiError::AuthUnknownToken`].
    ///
    /// A successful revocation bumps the session-invalidation epoch so the
    /// change is visible in the next [`AuthSnapshot`](super::AuthSnapshot).
    pub async fn revoke(&self, id: &str) -> Result<(), ControlApiError> {
        let id = id.to_owned();
        let deleted = self
            .db
            .with_conn(move |conn| {
                conn.execute("DELETE FROM tokens WHERE id_hash = ?1", params![id])
                    .map_err(db_err)
            })
            .await?;
        if deleted == 0 {
            return Err(ControlApiError::AuthUnknownToken);
        }
        self.epoch.fetch_add(1, Ordering::Relaxed);
        self.notify();
        Ok(())
    }
}

/// `POST /api/v1/auth/tokens` request body.
#[derive(Debug, Deserialize)]
pub(crate) struct CreateTokenRequest {
    name: String,
    scope: String,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

/// `POST /api/v1/auth/tokens`: issue a bearer token.
///
/// The RBAC middleware restricts this route to `admin` principals. The response
/// carries the plaintext token exactly once and, while the bootstrap
/// self-signed certificate is served, the `control_api.tls.self_signed`
/// warning.
pub(crate) async fn create_token(
    State(state): State<AppState>,
    Extension(principal): Extension<Authenticated>,
    Json(req): Json<CreateTokenRequest>,
) -> Result<Response, ControlApiError> {
    let tokens = token_store(&state)?;
    let scope = Scope::parse(&req.scope).ok_or_else(|| {
        ControlApiError::config(format!(
            "scope must be one of viewer, admin, mcp:read, mcp:write; got `{}`",
            req.scope
        ))
    })?;
    let ttl = req.ttl_seconds.map(Duration::from_secs);
    let created = tokens
        .create(principal.actor_id().to_owned(), req.name, scope, ttl)
        .await?;
    crate::audit::record_auth_event(
        state.db(),
        principal.actor_id(),
        "user",
        "auth.token.create",
        created.id(),
        "ok",
        None,
    )
    .await;

    let mut warnings: Vec<&str> = Vec::new();
    if state
        .tls_status()
        .is_some_and(|status| status.mode == TlsMode::SelfSigned)
    {
        warnings.push("control_api.tls.self_signed");
    }

    Ok(crate::api::response::success(json!({
        "id": created.id(),
        "name": created.name(),
        "scope": created.scope().as_str(),
        "actor_id": created.actor_id(),
        "created_at": unix_rfc3339(created.created_at()),
        "expires_at": created.expires_at().map(unix_rfc3339),
        "token": created.plaintext().expose(),
        "warnings": warnings,
    }))
    .into_response())
}

/// `GET /api/v1/auth/tokens`: list stored tokens (hash and metadata only).
///
/// The RBAC middleware restricts this route to `admin` principals. The
/// persisted SHA-256 id and metadata are returned; plaintext token material
/// never leaves [`TokenStore::create`].
pub(crate) async fn list_tokens(
    State(state): State<AppState>,
) -> Result<Response, ControlApiError> {
    let entries = token_store(&state)?.snapshot_entries().await?;
    let tokens: Vec<_> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "id": entry.id_hash,
                "name": entry.name,
                "scope": entry.scope,
                "actor_id": entry.actor_id,
                "created_at": unix_rfc3339(entry.created_at),
                "expires_at": entry.expires_at.map(unix_rfc3339),
            })
        })
        .collect();
    Ok(crate::api::response::success(json!({ "tokens": tokens })).into_response())
}

/// `DELETE /api/v1/auth/tokens/{id}`: revoke a token by its stored id.
///
/// The RBAC middleware restricts this route to `admin` principals. An unknown
/// id yields `control_api.auth.unknown_token` (404); revocation takes effect
/// on the next request.
pub(crate) async fn delete_token(
    State(state): State<AppState>,
    auth: Option<Extension<Authenticated>>,
    Path(id): Path<String>,
) -> Result<Response, ControlApiError> {
    let result = token_store(&state)?.revoke(&id).await;
    let (actor_id, actor_type) = auth
        .map(|Extension(a)| (a.actor_id().to_owned(), a.actor_type().as_str().to_owned()))
        .unwrap_or_else(|| ("local".to_owned(), "user".to_owned()));
    crate::audit::record_auth_event(
        state.db(),
        &actor_id,
        &actor_type,
        "auth.token.revoke",
        &id,
        if result.is_ok() { "ok" } else { "error" },
        result.as_ref().err().map(ControlApiError::code),
    )
    .await;
    result?;
    Ok(crate::api::response::success(json!({ "deleted": true })).into_response())
}

/// The configured token store; the auth routes are only mounted with auth.
fn token_store(state: &AppState) -> Result<TokenStore, ControlApiError> {
    state
        .auth_state()
        .map(|auth| auth.tokens().clone())
        .ok_or_else(|| ControlApiError::Internal {
            message: "token authentication is not configured".to_owned(),
        })
}

/// Generates a 256-bit random token as lowercase hex.
fn random_token() -> Result<Secret, ControlApiError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| ControlApiError::Internal {
            message: "failed to generate API token".to_owned(),
        })?;
    Ok(Secret::new(hex(&bytes)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::time::SystemTime;

    use super::*;
    use dnscraft_common::clock::ManualClock;

    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH))
    }

    async fn store() -> TokenStore {
        let db = Db::open_in_memory(clock()).await.unwrap();
        TokenStore::new(db, Duration::from_secs(365 * 24 * 3600))
    }

    #[tokio::test]
    async fn token_plaintext_is_hashed_and_never_persisted() {
        let store = store().await;
        let created = store
            .create("u1".into(), "ci".into(), Scope::Admin, None)
            .await
            .unwrap();
        let plaintext = created.plaintext().expose().to_owned();

        // The id is the SHA-256 hash of the plaintext, never the plaintext.
        assert_eq!(created.id(), sha256_hex(plaintext.as_bytes()));
        assert_ne!(created.id(), plaintext);
        assert_eq!(plaintext.len(), 64);

        let rows: Vec<(String, String, Option<i64>)> = store
            .db
            .with_conn(|conn| {
                let mut stmt = conn
                    .prepare("SELECT id_hash, scope, expires_at FROM tokens")
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                        ))
                    })
                    .map_err(db_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, created.id());
        assert_eq!(rows[0].1, "admin");
        assert_eq!(rows[0].2, None);
        assert!(!format!("{rows:?}").contains(&plaintext));
    }

    #[tokio::test]
    async fn revoked_token_fails_unauthenticated() {
        let store = store().await;
        let created = store
            .create("u1".into(), "ci".into(), Scope::Viewer, None)
            .await
            .unwrap();
        let plaintext = created.plaintext().expose().to_owned();
        assert!(store.authenticate(&plaintext).await.is_ok());

        store.revoke(created.id()).await.unwrap();
        assert_eq!(
            store.authenticate(&plaintext).await.unwrap_err().code(),
            "control_api.auth.unauthenticated"
        );
    }

    #[tokio::test]
    async fn expired_token_fails_unauthenticated_on_manual_clock() {
        let clock = clock();
        let db = Db::open_in_memory(clock.clone()).await.unwrap();
        let store = TokenStore::new(db, Duration::from_secs(3600));
        let created = store
            .create(
                "u1".into(),
                "short".into(),
                Scope::Viewer,
                Some(Duration::from_secs(60)),
            )
            .await
            .unwrap();
        let plaintext = created.plaintext().expose().to_owned();

        assert!(store.authenticate(&plaintext).await.is_ok());
        clock.advance(Duration::from_secs(61));
        assert_eq!(
            store.authenticate(&plaintext).await.unwrap_err().code(),
            "control_api.auth.unauthenticated"
        );
        // The expired row is deleted.
        assert_eq!(
            store.revoke(created.id()).await.unwrap_err().code(),
            "control_api.auth.unknown_token"
        );
    }

    #[tokio::test]
    async fn ttl_above_maximum_is_rejected() {
        let store = store().await;
        let err = store
            .create(
                "u1".into(),
                "long".into(),
                Scope::Admin,
                Some(Duration::from_secs(366 * 24 * 3600)),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "control_api.config.invalid");
    }
}
