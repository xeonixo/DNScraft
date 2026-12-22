//! Cookie-session authentication and CSRF for the internal API.
//!
//! Cookie sessions authorize `/api/v1` only. The [`auth_middleware`] validates
//! the session cookie against the [`SessionStore`] (idle + absolute expiry on
//! the injected clock), requires a synchronizer CSRF token on mutating methods,
//! and inserts the authenticated [`Principal`] into request extensions for
//! downstream role checks. Bearer-token requests (A7) are exempt from CSRF and
//! from cookie sessions; requests with no credentials pass through untouched so
//! A7 owns the final `401`/role decisions.

pub(crate) mod csrf;
pub(crate) mod local;
pub(crate) mod oidc;
pub(crate) mod roles;
pub(crate) mod session_routes;
mod sessions;
pub(crate) mod tokens;

pub(crate) use csrf::{csrf_matches, csrf_token_for};
pub use local::{LocalAccountSnapshot, LocalAccountStore};
pub use oidc::{OidcSettings, OidcState};
pub use roles::{
    ActorType, Authenticated, EndpointFamily, Requirement, Scope, authorize, rbac_middleware,
    requirement,
};
pub use sessions::{
    CreatedSession, Principal, Role, SessionMeta, SessionStore, secure_cookie, session_set_cookie,
};
pub use tokens::{CreatedToken, TokenPrincipal, TokenSnapshot, TokenStore};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::error::ControlApiError;
use crate::server::AppState;

/// Name of the session cookie.
pub(crate) const SESSION_COOKIE: &str = "dnscraft_session";

/// Request header carrying the CSRF token.
pub(crate) const CSRF_HEADER: &str = "x-csrf-token";

/// Lowercase hex encoding (used for session ids and their SHA-256 hashes).
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// The auth state a sub-node needs to authenticate bearer tokens offline.
///
/// This is the payload of the cluster stream's `auth_snapshot` record. It
/// carries only persisted credential material (hashes, never plaintext token,
/// password or OIDC client secret); the transport is the already-encrypted
/// mTLS channel, so encryption-at-rest is a separate, later concern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSnapshot {
    /// Issued token hashes and their non-secret metadata.
    pub tokens: Vec<TokenSnapshot>,
    /// Local break-glass accounts (Argon2id PHC hashes and roles).
    pub local_accounts: Vec<LocalAccountSnapshot>,
    /// Non-secret OIDC settings, or `None` when OIDC is not configured.
    pub oidc: Option<OidcSettings>,
    /// Monotonic epoch incremented whenever cookie sessions are invalidated
    /// (account change, explicit session invalidation). A token revocation
    /// leaves it alone: the token's row is missing from `tokens`.
    pub session_epoch: u64,
}

/// Session + token stores backing the authentication middleware.
///
/// Build once at startup from the shared [`Db`](crate::Db) and attach to
/// [`AppState`](crate::AppState) with
/// [`AppState::with_auth`](crate::AppState::with_auth). Local accounts and OIDC
/// settings are optional handles used only to build an [`AuthSnapshot`].
#[derive(Clone)]
pub struct AuthState {
    sessions: SessionStore,
    tokens: TokenStore,
    local_accounts: Option<LocalAccountStore>,
    oidc: Arc<RwLock<Option<OidcSettings>>>,
    epoch: Arc<AtomicU64>,
    /// Wake-up counter signalled by token/account mutations. The cluster
    /// master watches this to push a fresh snapshot to sub-nodes.
    changes: watch::Sender<u64>,
}

impl AuthState {
    /// Bundles the cookie-session and bearer-token stores.
    pub fn new(mut sessions: SessionStore, mut tokens: TokenStore) -> Self {
        let epoch = Arc::new(AtomicU64::new(0));
        sessions.set_epoch(epoch.clone());
        let (changes, _) = watch::channel(0);
        tokens.set_notifier(changes.clone());
        Self {
            sessions,
            tokens,
            local_accounts: None,
            oidc: Arc::new(RwLock::new(None)),
            epoch,
            changes,
        }
    }

    /// Attaches the local-account store so [`AuthState::auth_snapshot`]
    /// includes its hashes.
    pub fn with_local_accounts(mut self, mut store: LocalAccountStore) -> Self {
        store.set_epoch(self.epoch.clone());
        store.set_notifier(self.changes.clone());
        self.local_accounts = Some(store);
        self
    }

    /// Attaches the OIDC settings so [`AuthState::auth_snapshot`] includes its
    /// non-secret fields.
    pub fn with_oidc(self, oidc: &OidcState) -> Self {
        self.set_oidc_settings(Some(oidc.settings()));
        self
    }

    /// Replaces the non-secret OIDC settings (WebUI / runtime apply).
    ///
    /// Bumps the change notifier so a cluster master pushes a fresh auth
    /// snapshot to sub-nodes.
    pub fn set_oidc_settings(&self, settings: Option<OidcSettings>) {
        *self
            .oidc
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
        let next = self.changes.borrow().saturating_add(1);
        let _ = self.changes.send(next);
    }

    /// The cookie-session middleware state.
    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    /// The bearer-token store.
    pub fn tokens(&self) -> &TokenStore {
        &self.tokens
    }

    /// Subscribes to token/account change notifications.
    ///
    /// Each mutation sends a new counter value. The value is only a wake-up
    /// signal; the current snapshot is read with [`Self::auth_snapshot`].
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Gathers the auth state a sub-node needs to authenticate bearer tokens
    /// offline.
    ///
    /// Local-account changes and explicit
    /// [`invalidate_sessions`](Self::invalidate_sessions) calls bump the
    /// `session_epoch`; the mTLS transport and encryption at rest are handled
    /// by the cluster layer.
    pub async fn auth_snapshot(&self) -> Result<AuthSnapshot, ControlApiError> {
        let local_accounts = match &self.local_accounts {
            Some(store) => store.snapshot_entries().await?,
            None => Vec::new(),
        };
        Ok(AuthSnapshot {
            tokens: self.tokens.snapshot_entries().await?,
            local_accounts,
            oidc: self
                .oidc
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            session_epoch: self.epoch.load(Ordering::Relaxed),
        })
    }

    /// Replaces the local auth state with a snapshot pushed by the master.
    ///
    /// Token and local-account rows are swapped in one transaction each;
    /// OIDC settings are adopted verbatim. The session-invalidation epoch only
    /// moves forward: a stale or replayed snapshot cannot lower it.
    /// Only hashes and non-secret OIDC fields are ever carried, so no
    /// plaintext credential is written here.
    pub async fn apply_auth_snapshot(
        &self,
        snapshot: &AuthSnapshot,
    ) -> Result<(), ControlApiError> {
        self.tokens.replace_all(&snapshot.tokens).await?;
        if let Some(local) = &self.local_accounts {
            local.replace_all(&snapshot.local_accounts).await?;
        } else if !snapshot.local_accounts.is_empty() {
            return Err(ControlApiError::Internal {
                message: "local-account store is not configured; cannot apply auth snapshot"
                    .to_owned(),
            });
        }
        *self
            .oidc
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snapshot.oidc.clone();
        self.epoch
            .fetch_max(snapshot.session_epoch, Ordering::Relaxed);
        Ok(())
    }

    /// Whether a relayed actor still resolves to a live local credential.
    ///
    /// Used by the sub-node before replaying a buffered write. Tokens are
    /// checked against the replicated token rows: revocation deletes the row,
    /// so a revoked token no longer matches its owner/scope. Cookie and OIDC
    /// sessions are not replicated, so `user` actors cannot be checked locally
    /// and are accepted; the master still re-checks their claimed scope.
    /// Unknown actor kinds are rejected.
    pub async fn relayed_actor_is_current(
        &self,
        actor_type: &str,
        actor_id: &str,
        scope: &str,
    ) -> Result<bool, ControlApiError> {
        match actor_type {
            "token" => self.tokens.actor_scope_exists(actor_id, scope).await,
            "user" => Ok(true),
            _ => Ok(false),
        }
    }

    /// Invalidates every session derived from this auth state by advancing the
    /// monotonic epoch (for example after a global sign-out).
    pub fn invalidate_sessions(&self) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
    }
}

/// Middleware enforcing cookie-session authentication and CSRF on `/api/v1`.
///
/// Mount with `axum::middleware::from_fn_with_state(auth, auth_middleware)`.
/// On `/api/v1` a valid session cookie authenticates the request (inserting a
/// [`Principal`]) and mutating methods additionally require a matching CSRF
/// token. Cookie sessions never authenticate any other path family (for
/// example `/mcp/v1`), and bearer-token requests are passed through untouched.
pub async fn auth_middleware(
    State(auth): State<SessionStore>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    if !is_api_path(&path) {
        // Cookie sessions never authorize other path families (e.g. /mcp/v1).
        return next.run(req).await;
    }
    // Bearer-token requests are exempt from CSRF and from cookie sessions.
    if has_bearer(req.headers()) {
        return next.run(req).await;
    }
    let Some(cookie) = session_cookie_value(req.headers()) else {
        // No credentials: A7 owns the 401 decision.
        return next.run(req).await;
    };
    let principal = match auth.validate(&cookie).await {
        Ok(principal) => principal,
        Err(ControlApiError::AuthSessionExpired) => {
            // Public sign-in/out routes treat a stale cookie as anonymous so
            // the user can log in again; still clear it so the browser stops
            // sending the dead session. Everything else is rejected and
            // cleared the same way.
            if is_public_auth_path(&path) {
                let mut response = next.run(req).await;
                append_clear_cookie(&mut response);
                return response;
            }
            let mut response = ControlApiError::AuthSessionExpired.into_response();
            append_clear_cookie(&mut response);
            return response;
        }
        Err(err) => return err.into_response(),
    };
    if csrf::is_mutating(req.method()) {
        let submitted = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !csrf::csrf_matches(&cookie, submitted) {
            return ControlApiError::AuthCsrf.into_response();
        }
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// Sign-in/out routes that must work with an invalid session cookie.
fn is_public_auth_path(path: &str) -> bool {
    path == "/api/v1/auth/local/login"
        || path == "/api/v1/auth/logout"
        || path == "/api/v1/auth/oidc/authorize-url"
        || path == "/api/v1/auth/oidc/callback"
        || path == "/api/v1/auth/oidc/status"
}

/// Adds a `Set-Cookie` that clears the session cookie.
fn append_clear_cookie(response: &mut Response) {
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    )) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// Whether `path` belongs to the cookie-session family (`/api/v1`).
fn is_api_path(path: &str) -> bool {
    path == "/api/v1" || path.starts_with("/api/v1/")
}

/// Splits an `Authorization` header into a non-empty bearer token.
///
/// The scheme is matched case-insensitively (RFC 7235). Shared by A6's CSRF
/// exemption and A7's bearer authentication so both agree on what counts as a
/// bearer request.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Whether the request carries a bearer `Authorization` scheme (CSRF exempt).
///
/// Unlike [`bearer_token`] this is true even for an empty/malformed token, so
/// the request is never subjected to CSRF checks; A7 then returns the
/// documented `401 control_api.auth.unauthenticated`.
fn has_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
}

/// Extracts the session cookie value from the request cookies, if present.
pub(crate) fn session_cookie_value(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, SESSION_COOKIE)
}

/// The value of the first cookie called `name`. HTTP/2 clients may split the
/// cookies over several `Cookie` headers (RFC 9113 section 8.2.3).
pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|raw| raw.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim().to_owned())
}

/// Rejects a cross-site `Origin` on the public cookie-setting endpoints (login
/// CSRF). `SameSite=Lax` stops the browser from *sending* the session cookie
/// cross-site, but not from *accepting* a `Set-Cookie` in a cross-site
/// response, so an attacker's page could log the victim into the attacker's
/// account. A same-origin request and a non-browser client both pass (matching
/// authority, or no `Origin` header at all).
pub(crate) fn ensure_same_origin(headers: &HeaderMap) -> Result<(), ControlApiError> {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(());
    };
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin)
        .trim_end_matches('/');
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if !authority.is_empty() && authority.eq_ignore_ascii_case(host) {
        Ok(())
    } else {
        Err(ControlApiError::AuthInvalidOrigin)
    }
}

/// `POST /api/v1/auth/logout`: revokes the cookie session server-side and
/// clears the browser cookie. A missing or already-invalid cookie is a no-op,
/// so logout stays idempotent even after the session has expired.
pub(crate) async fn logout(
    State(state): State<AppState>,
    authenticated: Option<Extension<Authenticated>>,
    headers: HeaderMap,
) -> Result<Response, ControlApiError> {
    if let Some(auth) = state.auth_state()
        && let Some(cookie) = session_cookie_value(&headers)
    {
        auth.sessions().logout(&cookie).await?;
        if let Some(Extension(who)) = &authenticated {
            crate::audit::record_auth_event(
                state.db(),
                who.actor_id(),
                who.actor_type().as_str(),
                "auth.logout",
                who.actor_id(),
                "ok",
                None,
            )
            .await;
        }
    }

    let mut response = crate::api::response::success(json!({})).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    )) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// `GET /api/v1/auth/me`: the authenticated principal for the current request.
///
/// RBAC has already authenticated the request (`Requirement::Api`), so this
/// handler only reports the resolved identity. The CSRF token is recomputed from
/// the session cookie so the SPA can echo it on mutations; a bearer-token
/// principal has no session and therefore no CSRF token.
pub(crate) async fn auth_me(
    Extension(principal): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Response, ControlApiError> {
    let csrf_token = session_cookie_value(&headers)
        .map(|cookie| csrf::csrf_token_for(&cookie).expose().to_owned());

    Ok(crate::api::response::success(json!({
        "role": principal.scope().as_str(),
        "actor_id": principal.actor_id(),
        "actor_type": principal.actor_type().as_str(),
        "csrf_token": csrf_token,
    }))
    .into_response())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::Secret;
    use crate::config::AuthConfig;
    use crate::storage::Db;
    use dnscraft_common::clock::ManualClock;

    async fn auth_state() -> (AuthState, CreatedToken, OidcState) {
        let clock: Arc<ManualClock> = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH));
        let db = Db::open_in_memory(clock.clone()).await.unwrap();
        let tokens = TokenStore::new(db.clone(), Duration::from_secs(365 * 24 * 3600));
        let created = tokens
            .create("alice".into(), "ci".into(), Scope::Admin, None)
            .await
            .unwrap();

        let local = LocalAccountStore::new(db.clone(), 5, Duration::from_secs(15 * 60));
        local
            .upsert("break-glass", "hunter2", Role::Admin)
            .await
            .unwrap();

        let config = AuthConfig {
            oidc_enabled: true,
            oidc_issuer: "https://id.example.com".into(),
            oidc_client_id: "dnscraft".into(),
            oidc_client_secret: Secret::new("super-secret-client"),
            ..AuthConfig::default()
        };
        let oidc = OidcState::from_config_with_clock(&config, clock)
            .unwrap()
            .unwrap();

        let auth = AuthState::new(
            SessionStore::new(
                db,
                Duration::from_secs(3600),
                Duration::from_secs(12 * 3600),
            ),
            tokens,
        )
        .with_local_accounts(local)
        .with_oidc(&oidc);
        (auth, created, oidc)
    }

    #[tokio::test]
    async fn auth_snapshot_carries_hashes_never_plaintext() {
        let (auth, created, oidc) = auth_state().await;
        let snapshot = auth.auth_snapshot().await.unwrap();

        assert_eq!(snapshot.tokens.len(), 1);
        assert_eq!(snapshot.tokens[0].id_hash, created.id());
        assert_eq!(snapshot.tokens[0].scope, "admin");
        assert_eq!(snapshot.tokens[0].actor_id, "alice");

        assert_eq!(snapshot.local_accounts.len(), 1);
        assert_eq!(snapshot.local_accounts[0].username, "break-glass");
        assert_eq!(snapshot.local_accounts[0].role, "admin");
        assert!(
            snapshot.local_accounts[0]
                .password_hash
                .starts_with("$argon2id$")
        );

        let settings = snapshot.oidc.as_ref().unwrap();
        assert!(settings.issuer.starts_with("https://id.example.com"));
        assert_eq!(settings.client_id, "dnscraft");
        assert_eq!(settings.admin_group, oidc.settings().admin_group);
        assert_eq!(snapshot.session_epoch, 0);

        // No plaintext token, password or OIDC client secret in the wire form.
        let serialized = serde_json::to_string(&snapshot).unwrap();
        assert!(!serialized.contains(created.plaintext().expose()));
        assert!(!serialized.contains("hunter2"));
        assert!(!serialized.contains("super-secret-client"));
        assert!(!format!("{snapshot:?}").contains("hunter2"));
    }

    #[tokio::test]
    async fn token_revocation_drops_the_token_and_keeps_sessions() {
        let (auth, created, _) = auth_state().await;
        let session = auth
            .sessions()
            .create("alice".to_owned(), Role::Admin)
            .await
            .unwrap();
        let mut changes = auth.subscribe_changes();
        changes.mark_unchanged();
        auth.tokens().revoke(created.id()).await.unwrap();

        // Sub-nodes are pushed a snapshot without the token.
        assert!(changes.has_changed().unwrap());
        let snapshot = auth.auth_snapshot().await.unwrap();
        assert!(snapshot.tokens.is_empty());
        assert_eq!(snapshot.session_epoch, 0);
        let plaintext = created.plaintext().expose();
        assert!(auth.tokens().authenticate(plaintext).await.is_err());
        let cookie = session.cookie().expose();
        assert!(auth.sessions().validate(cookie).await.is_ok());

        auth.invalidate_sessions();
        assert_eq!(auth.auth_snapshot().await.unwrap().session_epoch, 1);
    }

    #[test]
    fn session_cookie_is_found_in_any_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("theme=dark"));
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("lang=de; dnscraft_session=abc"),
        );
        assert_eq!(session_cookie_value(&headers).as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn session_epoch_invalidation_rejects_existing_sessions_and_never_decreases() {
        let (auth, _created, _) = auth_state().await;
        let session = auth
            .sessions()
            .create("alice".to_owned(), Role::Admin)
            .await
            .unwrap();
        assert!(
            auth.sessions()
                .validate(session.cookie().expose())
                .await
                .is_ok()
        );

        // Bumping the epoch invalidates every session created before it.
        auth.invalidate_sessions();
        let error = auth
            .sessions()
            .validate(session.cookie().expose())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "control_api.auth.session_expired");

        // A stale/replayed snapshot must not lower the local epoch.
        let mut stale = auth.auth_snapshot().await.unwrap();
        stale.session_epoch = 0;
        auth.apply_auth_snapshot(&stale).await.unwrap();
        assert_eq!(auth.auth_snapshot().await.unwrap().session_epoch, 1);
    }
}
