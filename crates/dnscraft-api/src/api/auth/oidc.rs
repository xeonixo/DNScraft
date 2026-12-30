//! OIDC Authorization Code flow with PKCE (S256) and nonce.
//!
//! The control API is an OpenID Connect relying party. [`OidcState`] performs
//! discovery, builds the authorization URL (PKCE S256 + nonce + state), and
//! exchanges the one-time authorization code for an ID token. The ID token is
//! verified against the provider JWKS and the configured issuer, audience,
//! nonce, `exp` (with the configured skew), `iat` and `at_hash`. Only
//! asymmetric signatures are accepted: `alg=none` and HMAC algorithms (an
//! `alg`-confusion attempt with the client secret) are rejected.
//!
//! Pending logins are keyed by the random `state` value, expire after ten
//! minutes on the injected [`Clock`] (ADR-0005), and are removed when the
//! callback arrives, so a `state` is single-use whether or not the exchange
//! succeeds. Each source address may hold at most ten pending logins, so an
//! unauthenticated flood of the public authorize route cannot lock out other
//! users. The client secret lives in the crate's [`ClientSecret`] (its
//! `Debug` is redacted) and is never logged or serialized.
//!
//! Authorization requests ask for `openid profile email` so Authentik's default
//! `profile` scope mapping includes the `groups` claim in the ID token
//! (https://docs.goauthentik.io/add-secure-apps/providers/oauth2/).
//!
//! [`Clock`]: crate::Clock

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AccessTokenHash, AdditionalClaims, AsyncHttpClient, AuthorizationCode, Client, ClientId,
    ClientSecret, CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    HttpClientError, HttpRequest, HttpResponse, IdTokenFields, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    StandardErrorResponse, StandardTokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::Role;
use super::roles::Authenticated;
use super::sessions::{secure_cookie, session_set_cookie};
use super::{cookie_value, ensure_same_origin};
use crate::api::config_routes::sub_node_local_only;
use crate::config::AuthConfig;
use crate::error::ControlApiError;
use crate::oidc_secrets;
use crate::server::AppState;
use dnscraft_common::clock::unix_seconds;
use dnscraft_common::clock::{Clock, SystemClock};

/// Callback for the authorization URL endpoint.
const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";
/// Default SPA path after a successful OIDC login.
const DEFAULT_RETURN_TO: &str = "/dashboard";
/// Login page path used when the IdP or token exchange fails.
const LOGIN_ERROR_PATH: &str = "/login?oidc=error";
/// How long an initiated login may wait for the provider callback.
const PENDING_TTL_SECS: i64 = 10 * 60;
/// Most logins that may be awaiting a callback at once (bounds memory against
/// an unauthenticated flood of `authorization_url` calls).
const MAX_PENDING_LOGINS: usize = 1024;
/// Most logins one source address may hold at once. The public
/// `authorization_url` route lets an unauthenticated caller occupy pending
/// slots, so the per-peer cap keeps one attacker from locking everyone out;
/// [`MAX_PENDING_LOGINS`] stays as a global backstop. The peer address uses
/// the trusted-proxy rule of the rate limiter, so a spoofed
/// `X-Forwarded-For` can neither evade nor weaponize the cap.
const MAX_PENDING_LOGINS_PER_PEER: usize = 10;
/// Scopes requested for Authentik compatibility (`profile` carries `groups`).
const OIDC_SCOPES: [&str; 2] = ["profile", "email"];
/// JWS algorithms accepted for ID tokens. Deliberately asymmetric-only, so an
/// attacker cannot switch `alg` to `none` or to an HMAC keyed with a value the
/// client knows.
const ASYMMETRIC_SIGNING_ALGS: [CoreJwsSigningAlgorithm; 10] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EcdsaP521Sha512,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// The provider-specific claims this API reads: every top-level claim is kept
/// so the configured groups claim (GA12) can be looked up by name. Only that
/// claim is consumed; email and profile claims are never read.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct OidcAdditionalClaims {
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl OidcAdditionalClaims {
    /// The string array under `claim`, or `None` when absent or not all strings.
    fn groups(&self, claim: &str) -> Option<Vec<String>> {
        self.extra
            .get(claim)?
            .as_array()?
            .iter()
            .map(|group| group.as_str().map(str::to_owned))
            .collect()
    }
}

impl AdditionalClaims for OidcAdditionalClaims {}

type OidcIdTokenFields = IdTokenFields<
    OidcAdditionalClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

type OidcTokenResponse = StandardTokenResponse<OidcIdTokenFields, CoreTokenType>;

type OidcClient = Client<
    OidcAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    OidcTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// One in-flight authorization request, keyed by its CSRF `state`.
struct PendingAuth {
    nonce: Nonce,
    code_verifier: PkceCodeVerifier,
    redirect_url: RedirectUrl,
    /// Validated same-origin SPA path to open after login.
    return_to: String,
    /// Source address that started the login (per-peer cap).
    source: IpAddr,
    expires_at: i64,
}

/// An HTTP client for the openidconnect/oauth2 machinery, backed by the shared
/// ring-only reqwest client (ADR-0002: no native-tls, aws-lc or OpenSSL).
#[derive(Clone)]
struct OidcHttpClient {
    client: reqwest::Client,
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = HttpClientError<reqwest::Error>;
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self
                .client
                .execute(request.try_into().map_err(Box::new)?)
                .await
                .map_err(Box::new)?;
            let mut builder = openidconnect::http::Response::builder()
                .status(response.status())
                .version(response.version());
            for (name, value) in response.headers().iter() {
                builder = builder.header(name, value);
            }
            builder
                .body(response.bytes().await.map_err(Box::new)?.to_vec())
                .map_err(HttpClientError::Http)
        })
    }
}

/// OIDC relying-party state: configured provider, pending logins and clock.
///
/// Construct it at startup from the validated [`AuthConfig`] with
/// [`OidcState::from_config`] (production: [`SystemClock`]) or
/// [`OidcState::from_config_with_clock`] (tests), then attach it to
/// [`AppState::with_oidc`](crate::AppState::with_oidc) together with the
/// session store. When OIDC is disabled or both issuer and client id are
/// empty, construction returns `None` and the routes are not mounted.
pub struct OidcState {
    issuer: IssuerUrl,
    client_id: ClientId,
    client_secret: Option<ClientSecret>,
    admin_group: String,
    groups_claim: String,
    token_skew: Duration,
    clock: Arc<dyn Clock>,
    http: OidcHttpClient,
    pending: Mutex<HashMap<String, PendingAuth>>,
    /// Last discovery probe: `(unix seconds, reachable)`.
    probe: Mutex<Option<(i64, bool)>>,
    /// Cached discovery document: `(fetched at, metadata)`.
    discovery: Mutex<Option<(i64, Arc<CoreProviderMetadata>)>>,
}

/// How long a discovery probe result is reused (bounds outbound calls from the public status route).
const PROBE_TTL_SECS: i64 = 30;
/// Upper bound for one discovery probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a discovered provider document is reused. authorize/callback are
/// public routes; without a cache each one performs an unauthenticated
/// outbound discovery call.
const DISCOVERY_TTL_SECS: i64 = 5 * 60;

impl fmt::Debug for OidcState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcState")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("admin_group", &self.admin_group)
            .field("token_skew", &self.token_skew)
            .finish_non_exhaustive()
    }
}

/// Non-secret OIDC settings replicated to sub-nodes in an
/// [`AuthSnapshot`](super::AuthSnapshot).
///
/// The client secret is deliberately absent: it stays on the master inside the
/// [`ClientSecret`] wrapper and is never serialized or logged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSettings {
    /// OIDC issuer URL (discovery base).
    pub issuer: String,
    /// OIDC client id.
    pub client_id: String,
    /// Group name that maps to the `admin` role.
    pub admin_group: String,
    /// ID-token claim that lists groups. Absent in older snapshots: `groups`.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Allowed clock skew when validating `iat`/`exp`, in seconds.
    pub token_skew_secs: u64,
}

fn default_groups_claim() -> String {
    "groups".to_owned()
}

impl OidcState {
    /// The non-secret settings sub-nodes need to validate OIDC logins.
    pub fn settings(&self) -> OidcSettings {
        OidcSettings {
            issuer: self.issuer.as_str().to_owned(),
            client_id: self.client_id.as_str().to_owned(),
            admin_group: self.admin_group.clone(),
            groups_claim: self.groups_claim.clone(),
            token_skew_secs: self.token_skew.as_secs(),
        }
    }

    /// Builds the OIDC state from `auth` using the real system clock.
    ///
    /// Returns `Ok(None)` when `oidc_enabled` is false or when neither an
    /// issuer nor a client id is configured.
    pub fn from_config(auth: &AuthConfig) -> Result<Option<Self>, ControlApiError> {
        Self::from_config_with_clock(auth, Arc::new(SystemClock))
    }

    /// Builds the OIDC state against an injected [`Clock`] (ADR-0005).
    pub fn from_config_with_clock(
        auth: &AuthConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Option<Self>, ControlApiError> {
        if !auth.oidc_enabled {
            return Ok(None);
        }
        let issuer = auth.oidc_issuer.trim();
        let client_id = auth.oidc_client_id.trim();
        if issuer.is_empty() && client_id.is_empty() {
            return Ok(None);
        }
        if issuer.is_empty() || client_id.is_empty() {
            return Err(ControlApiError::config(
                "OIDC requires both oidc_issuer and oidc_client_id",
            ));
        }
        let issuer = IssuerUrl::new(issuer.to_owned())
            .map_err(|err| oidc_error(format!("invalid OIDC issuer: {err}")))?;
        let client_secret = auth.oidc_client_secret.expose();
        Ok(Some(Self {
            issuer,
            client_id: ClientId::new(client_id.to_owned()),
            client_secret: (!client_secret.is_empty())
                .then(|| ClientSecret::new(client_secret.to_owned())),
            admin_group: auth.oidc_admin_group.clone(),
            groups_claim: auth.oidc_groups_claim.clone(),
            token_skew: auth.oidc_token_skew,
            clock,
            http: OidcHttpClient {
                client: build_http_client()?,
            },
            pending: Mutex::new(HashMap::new()),
            probe: Mutex::new(None),
            discovery: Mutex::new(None),
        }))
    }

    /// Whether the provider's discovery document is currently reachable.
    ///
    /// The result is cached for [`PROBE_TTL_SECS`], so anonymous callers cannot
    /// make the server hit the identity provider more than about every 30 s.
    pub async fn reachable(&self) -> bool {
        let now = unix_seconds(self.clock.now());
        if let Some((at, ok)) = *self.probe.lock().unwrap_or_else(PoisonError::into_inner)
            && now.saturating_sub(at) < PROBE_TTL_SECS
        {
            return ok;
        }
        let discovery = CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http);
        let ok = matches!(
            tokio::time::timeout(PROBE_TIMEOUT, discovery).await,
            Ok(Ok(_))
        );
        *self.probe.lock().unwrap_or_else(PoisonError::into_inner) = Some((now, ok));
        ok
    }

    /// Starts a login: reuses (or fetches) the discovered provider metadata,
    /// builds the authorization URL with a fresh state, nonce and PKCE S256
    /// challenge, records the pending login (capped per `source`), and returns
    /// `(authorization_url, state)`.
    pub async fn authorization_url(
        &self,
        redirect_url: RedirectUrl,
        return_to: String,
        source: IpAddr,
    ) -> Result<(String, String), ControlApiError> {
        let client = self.discovered_client(redirect_url.clone()).await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        );
        request = request.set_pkce_challenge(challenge);
        for scope in OIDC_SCOPES {
            request = request.add_scope(Scope::new(scope.to_owned()));
        }
        let (url, state, nonce) = request.url();

        let now = unix_seconds(self.clock.now());
        let state_value = state.secret().clone();
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        insert_pending(
            &mut pending,
            state_value.clone(),
            PendingAuth {
                nonce,
                code_verifier: verifier,
                redirect_url,
                return_to,
                source,
                expires_at: now.saturating_add(PENDING_TTL_SECS),
            },
            now,
        )?;
        drop(pending);
        Ok((url.to_string(), state_value))
    }

    /// Completes a login: consumes the pending `state` (single-use), exchanges
    /// `code` at the token endpoint, and verifies the ID token. On success
    /// returns the OIDC `sub`, the mapped role (`admin` when the configured
    /// admin group is present, otherwise `viewer`), and the stored `return_to`.
    pub async fn complete_login(
        &self,
        code: String,
        state: &str,
    ) -> Result<(String, Role, String), ControlApiError> {
        let pending = {
            let now = unix_seconds(self.clock.now());
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let auth = pending
                .remove(state)
                .ok_or_else(|| oidc_error("unknown or already-used OIDC state"))?;
            if auth.expires_at <= now {
                return Err(oidc_error("expired OIDC login state"));
            }
            auth
        };
        let PendingAuth {
            nonce,
            code_verifier,
            redirect_url,
            return_to,
            ..
        } = pending;
        let client = self.discovered_client(redirect_url).await?;
        let token_request = client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|err| oidc_error(format!("OIDC token request failed: {err}")))?;
        let token_response = token_request
            .set_pkce_verifier(code_verifier)
            .request_async(&self.http)
            .await
            .map_err(|err| oidc_error(format!("OIDC token exchange failed: {err}")))?;
        let id_token = token_response
            .extra_fields()
            .id_token()
            .ok_or_else(|| oidc_error("OIDC token response has no ID token"))?;

        let time_clock = self.clock.clone();
        let iat_clock = self.clock.clone();
        let skew = self.token_skew;
        let skew_secs = i64::try_from(skew.as_secs()).unwrap_or(i64::MAX);
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs(ASYMMETRIC_SIGNING_ALGS.iter().cloned())
            .set_time_fn(move || {
                let now = time_clock.now();
                // Validate `exp` against now minus the allowed skew, so a
                // token expiring up to `skew` ago is still accepted.
                now.checked_sub(skew).unwrap_or(now).into()
            })
            .set_issue_time_verifier_fn(move |issued| {
                if issued.timestamp() > unix_seconds(iat_clock.now()).saturating_add(skew_secs) {
                    Err("ID token issued in the future".to_owned())
                } else {
                    Ok(())
                }
            });
        let claims = id_token
            .claims(&verifier, &nonce)
            .map_err(|err| oidc_error(format!("ID token validation failed: {err}")))?;

        // `at_hash` binds the ID token to this access token. Verify it only
        // when the provider sent one, as the spec allows.
        if let Some(expected) = claims.access_token_hash() {
            let alg = id_token
                .signing_alg()
                .map_err(|err| oidc_error(format!("ID token algorithm error: {err}")))?;
            let key = id_token
                .signing_key(&verifier)
                .map_err(|err| oidc_error(format!("ID token key error: {err}")))?;
            let actual = AccessTokenHash::from_token(token_response.access_token(), alg, key)
                .map_err(|err| oidc_error(format!("ID token at_hash error: {err}")))?;
            // Compare digests rather than the raw values: fixed-length and
            // non-short-circuiting enough for a non-secret derived claim.
            let actual_digest = ring::digest::digest(&ring::digest::SHA256, actual.as_bytes());
            let expected_digest = ring::digest::digest(&ring::digest::SHA256, expected.as_bytes());
            if actual_digest.as_ref() != expected_digest.as_ref() {
                return Err(oidc_error(
                    "ID token at_hash does not match the access token",
                ));
            }
        }

        let role = match claims
            .additional_claims()
            .groups(&self.groups_claim)
            .as_deref()
        {
            Some(groups) if groups.iter().any(|group| group == &self.admin_group) => Role::Admin,
            _ => Role::Viewer,
        };
        Ok((claims.subject().to_string(), role, return_to))
    }

    /// Returns the discovered provider metadata, cached per issuer for
    /// [`DISCOVERY_TTL_SECS`] on the injected [`Clock`].
    ///
    /// A refresh failure falls back to the last cached document — a provider
    /// hiccup within the cache window must not wedge login — and only fails
    /// when no document has ever been fetched.
    async fn discovered_metadata(&self) -> Result<Arc<CoreProviderMetadata>, ControlApiError> {
        let now = unix_seconds(self.clock.now());
        let cached = self
            .discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some((at, metadata)) = cached.as_ref()
            && now.saturating_sub(*at) < DISCOVERY_TTL_SECS
        {
            return Ok(metadata.clone());
        }
        match CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http).await {
            Ok(metadata) => {
                let metadata = Arc::new(metadata);
                *self
                    .discovery
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some((now, metadata.clone()));
                Ok(metadata)
            }
            Err(err) => match cached {
                Some((_, metadata)) => {
                    tracing::warn!(error = %err, "OIDC discovery refresh failed; using cached metadata");
                    Ok(metadata)
                }
                None => Err(oidc_error(format!("OIDC discovery failed: {err}"))),
            },
        }
    }

    /// Builds a client for one redirect URI from the cached provider metadata.
    async fn discovered_client(
        &self,
        redirect_url: RedirectUrl,
    ) -> Result<OidcClient, ControlApiError> {
        let metadata = self.discovered_metadata().await?;
        Ok(OidcClient::from_provider_metadata(
            (*metadata).clone(),
            self.client_id.clone(),
            self.client_secret.clone(),
        )
        .set_redirect_uri(redirect_url))
    }
}

/// Query parameters for starting an OIDC login.
#[derive(Deserialize)]
pub(crate) struct OidcAuthorizeQuery {
    /// Same-origin SPA path restored after login (validated server-side).
    return_to: Option<String>,
}

/// `GET /api/v1/auth/oidc/authorize-url`: public endpoint returning the
/// provider authorization URL and the matching `state` value.
pub(crate) async fn oidc_authorize_url(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<OidcAuthorizeQuery>,
) -> Result<Response, ControlApiError> {
    ensure_same_origin(&headers)?;
    let oidc = state
        .oidc_state()
        .ok_or_else(|| ControlApiError::Internal {
            message: "OIDC login is not configured".to_owned(),
        })?;
    let return_to = validate_return_to(query.return_to.as_deref())
        .unwrap_or_else(|| DEFAULT_RETURN_TO.to_owned());
    let redirect_url = callback_url(&state, &headers)?;
    // Same trusted-proxy rule as the rate limiter, so XFF spoofing cannot
    // evade or weaponize the per-peer pending-login cap.
    let source = crate::api::rate_limit::client_source(&state, peer.ip().to_canonical(), &headers);
    let (authorization_url, csrf_state) = oidc
        .authorization_url(redirect_url, return_to, source)
        .await?;
    let cookie = state_cookie(&state, &headers, &csrf_state, &csrf_state, PENDING_TTL_SECS)?;
    let mut response = crate::api::response::success(json!({
        "authorization_url": authorization_url,
        "state": csrf_state,
    }))
    .into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(response)
}

/// Name of the cookie that binds the login `state` to the browser that started
/// it. The name depends on the state, so parallel logins do not overwrite each
/// other's cookie.
fn state_cookie_name(login_state: &str) -> String {
    let digest = crate::audit::sha256_hex(login_state.as_bytes());
    format!("dnscraft_oidc_{}", &digest[..16])
}

/// `Set-Cookie` value for the state cookie of `login_state`; an empty `value`
/// with `max_age` 0 clears it. `SameSite=Lax` still sends it on the provider's
/// redirect back to the callback.
fn state_cookie(
    state: &AppState,
    headers: &HeaderMap,
    login_state: &str,
    value: &str,
    max_age: i64,
) -> Result<HeaderValue, ControlApiError> {
    let name = state_cookie_name(login_state);
    let secure = if request_is_secure(state, headers) {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; SameSite=Lax; Path={CALLBACK_PATH}; Max-Age={max_age}{secure}"
    ))
    .map_err(|err| ControlApiError::Internal {
        message: format!("build OIDC state cookie: {err}"),
    })
}

/// Whether cookies set on this request carry `Secure`.
fn request_is_secure(state: &AppState, headers: &HeaderMap) -> bool {
    secure_cookie(
        state.tls_status().is_some(),
        headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok()),
    )
}

/// Query parameters of the authorization response.
#[derive(Deserialize)]
pub(crate) struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Body of `PUT /api/v1/auth/oidc/client-secret` (write-only).
#[derive(Deserialize)]
pub(crate) struct OidcClientSecretBody {
    /// New secret, or `null` to clear the stored value.
    client_secret: Option<String>,
}

/// `GET /api/v1/auth/oidc/status`: public `{ enabled }`; admins also see
/// non-secret live settings and whether a client secret is stored.
pub(crate) async fn oidc_status(
    State(state): State<AppState>,
    authenticated: Option<Extension<Authenticated>>,
) -> Result<Response, ControlApiError> {
    let configured = state.oidc_state();
    let enabled = configured.is_some();
    // The sign-in page shows the SSO button only while the provider answers.
    let reachable = match &configured {
        Some(oidc) => oidc.reachable().await,
        None => false,
    };
    let mut body = json!({ "enabled": reachable });
    let is_admin = authenticated
        .as_ref()
        .is_some_and(|auth| auth.0.scope().is_admin());
    if is_admin {
        let has_client_secret = match state.db() {
            Some(db) => oidc_secrets::has_client_secret(db).await?,
            None => false,
        };
        let settings = state.oidc_state().map(|oidc| oidc.settings());
        body = json!({
            "enabled": enabled,
            "reachable": reachable,
            "has_client_secret": has_client_secret,
            "issuer": settings.as_ref().map(|s| s.issuer.as_str()).unwrap_or(""),
            "client_id": settings.as_ref().map(|s| s.client_id.as_str()).unwrap_or(""),
            "admin_group": settings.as_ref().map(|s| s.admin_group.as_str()).unwrap_or(""),
            "groups_claim": settings.as_ref().map(|s| s.groups_claim.as_str()).unwrap_or("groups"),
            "token_skew_seconds": settings.as_ref().map(|s| s.token_skew_secs).unwrap_or(30),
            "callback_path": CALLBACK_PATH,
        });
    }
    Ok(crate::api::response::success(body).into_response())
}

/// `PUT /api/v1/auth/oidc/client-secret`: write-only secret (admin).
pub(crate) async fn put_oidc_client_secret(
    State(state): State<AppState>,
    Extension(actor): Extension<Authenticated>,
    axum::Json(body): axum::Json<OidcClientSecretBody>,
) -> Result<Response, ControlApiError> {
    if !actor.scope().is_admin() {
        return Err(ControlApiError::AuthInsufficientScope {
            required: "admin".to_owned(),
        });
    }
    if state.is_cluster_sub_node() {
        return Err(sub_node_local_only("PUT /api/v1/auth/oidc/client-secret"));
    }
    let db = state.db().ok_or_else(|| ControlApiError::Internal {
        message: "database is not configured".to_owned(),
    })?;
    match body.client_secret.as_deref() {
        None => {
            oidc_secrets::set_client_secret(db, None).await?;
            crate::audit::record_auth_event(
                Some(db),
                actor.actor_id(),
                actor.actor_type().as_str(),
                "auth.oidc.client_secret.clear",
                actor.actor_id(),
                "ok",
                None,
            )
            .await;
        }
        Some(value) => {
            oidc_secrets::set_client_secret(db, Some(value)).await?;
            crate::audit::record_auth_event(
                Some(db),
                actor.actor_id(),
                actor.actor_type().as_str(),
                "auth.oidc.client_secret.set",
                actor.actor_id(),
                "ok",
                None,
            )
            .await;
        }
    }
    if let Some(runtime) = state.oidc_runtime() {
        runtime.rebuild().await?;
    }
    Ok(crate::api::response::success(json!({
        "updated": true,
        "has_client_secret": oidc_secrets::has_client_secret(db).await?,
        "enabled": state.oidc_state().is_some(),
    }))
    .into_response())
}

/// `GET /api/v1/auth/oidc/callback`: completes the login, sets the session
/// cookie, and redirects the browser to the SPA (`return_to`). The state cookie
/// is cleared whatever the outcome.
pub(crate) async fn oidc_callback(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, ControlApiError> {
    ensure_same_origin(&headers)?;
    let clear = match query.state.as_deref() {
        Some(login_state) if cookie_value(&headers, &state_cookie_name(login_state)).is_some() => {
            Some(state_cookie(&state, &headers, login_state, "", 0)?)
        }
        _ => None,
    };
    let mut response = finish_login(state, peer, headers, query).await?;
    if let Some(clear) = clear {
        response.headers_mut().append(header::SET_COOKIE, clear);
    }
    Ok(response)
}

async fn finish_login(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
    query: OidcCallbackQuery,
) -> Result<Response, ControlApiError> {
    let oidc = match state.oidc_state() {
        Some(oidc) => oidc,
        None => return redirect_response(LOGIN_ERROR_PATH, None),
    };
    if let Some(error) = query.error {
        let description = query.error_description.unwrap_or_default();
        tracing::warn!(error, description = %description, "OIDC provider returned an error");
        crate::audit::record_auth_event(
            state.db(),
            "oidc",
            "user",
            "auth.oidc.login",
            "unknown",
            "error",
            Some("control_api.auth.oidc"),
        )
        .await;
        return redirect_response(LOGIN_ERROR_PATH, None);
    }
    let code = match query.code {
        Some(code) => code,
        None => return redirect_response(LOGIN_ERROR_PATH, None),
    };
    let csrf_state = match query.state {
        Some(state) => state,
        None => return redirect_response(LOGIN_ERROR_PATH, None),
    };
    // Login CSRF: only the browser that started this login may finish it. The
    // pending login stays usable for that browser.
    let same_browser =
        cookie_value(&headers, &state_cookie_name(&csrf_state)).as_deref() == Some(&csrf_state);
    let login = if same_browser {
        oidc.complete_login(code, &csrf_state).await
    } else {
        Err(oidc_error("OIDC state was not issued to this browser"))
    };
    let (actor_id, role, return_to) = match login {
        Ok(login) => login,
        Err(err) => {
            crate::audit::record_auth_event(
                state.db(),
                "oidc",
                "user",
                "auth.oidc.login",
                "unknown",
                "error",
                Some(err.code()),
            )
            .await;
            return redirect_response(LOGIN_ERROR_PATH, None);
        }
    };

    let sessions = state
        .auth_state()
        .map(|auth| auth.sessions().clone())
        .ok_or_else(|| ControlApiError::Internal {
            message: "session authentication is not configured".to_owned(),
        })?;
    let truncate = state
        .query_log()
        .map(|log| log.config().ip_truncate)
        .unwrap_or_default();
    let source = crate::api::rate_limit::client_source(&state, peer.ip().to_canonical(), &headers);
    let meta = super::session_routes::session_meta(source, &headers, truncate);
    let created = sessions
        .create_with_meta(actor_id.clone(), role, meta)
        .await?;
    crate::audit::record_auth_event(
        state.db(),
        &actor_id,
        "user",
        "auth.oidc.login",
        &actor_id,
        "ok",
        None,
    )
    .await;
    let cookie = session_set_cookie(
        created.cookie().expose(),
        request_is_secure(&state, &headers),
        sessions.absolute(),
    );
    let cookie = HeaderValue::from_str(&cookie).map_err(|err| ControlApiError::Internal {
        message: format!("build session cookie: {err}"),
    })?;
    redirect_response(&return_to, Some(cookie))
}

/// Accepts a same-origin absolute path (optional query), rejecting open redirects.
fn validate_return_to(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim();
    if value.is_empty() || !value.starts_with('/') || value.starts_with("//") {
        return None;
    }
    if value.contains('\\') || value.contains('\0') || value.contains("://") {
        return None;
    }
    let path = value.split_once('?').map(|(path, _)| path).unwrap_or(value);
    if path.starts_with("/api") || path.starts_with("/mcp") || path == "/login" {
        return None;
    }
    Some(value.to_owned())
}

fn redirect_response(
    location: &str,
    cookie: Option<HeaderValue>,
) -> Result<Response, ControlApiError> {
    let location = HeaderValue::from_str(location).map_err(|err| ControlApiError::Internal {
        message: format!("build OIDC redirect: {err}"),
    })?;
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    response.headers_mut().insert(header::LOCATION, location);
    if let Some(cookie) = cookie {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

/// Derives the callback URL from the request. Direct TLS wins; otherwise an
/// `X-Forwarded-Proto: https` from a terminating proxy keeps the redirect URI
/// on https. A mismatched host produces a redirect URI the provider rejects
/// (the client is registered with one exact callback), so this cannot redirect
/// credentials elsewhere.
fn callback_url(state: &AppState, headers: &HeaderMap) -> Result<RedirectUrl, ControlApiError> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| oidc_error("OIDC login requires a Host header"))?;
    let forwarded_https = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
    let scheme = if state.tls_status().is_some() || forwarded_https {
        "https"
    } else {
        "http"
    };
    RedirectUrl::new(format!("{scheme}://{host}{CALLBACK_PATH}"))
        .map_err(|err| oidc_error(format!("invalid OIDC redirect URL: {err}")))
}

/// Builds the ring-only reqwest client used for discovery and the token
/// endpoint, trusting the bundled Mozilla roots.
fn build_http_client() -> Result<reqwest::Client, ControlApiError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| oidc_error(format!("build OIDC TLS config: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        // Discovery/token endpoints never legitimately redirect; refusing
        // redirects avoids SSRF pivots from a compromised discovery document.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| oidc_error(format!("build OIDC HTTP client: {err}")))
}

/// The documented OIDC error: `control_api.auth.oidc` (HTTP 502).
fn oidc_error(message: impl Into<String>) -> ControlApiError {
    ControlApiError::AuthOidc {
        message: message.into(),
    }
}

/// Records a pending login after pruning expired ones. Each source address
/// may hold at most [`MAX_PENDING_LOGINS_PER_PEER`] live logins and the map at
/// most [`MAX_PENDING_LOGINS`]; a refused login never evicts a live one.
fn insert_pending(
    pending: &mut HashMap<String, PendingAuth>,
    state: String,
    mut auth: PendingAuth,
    now: i64,
) -> Result<(), ControlApiError> {
    pending.retain(|_, entry| entry.expires_at > now);
    // Canonical form collapses IPv4-mapped IPv6 onto the IPv4 address, so a
    // peer cannot double its budget by alternating address spellings.
    auth.source = auth.source.to_canonical();
    let per_peer = pending
        .values()
        .filter(|entry| entry.source == auth.source)
        .count();
    if per_peer >= MAX_PENDING_LOGINS_PER_PEER {
        return Err(oidc_error(
            "too many pending OIDC logins from this address; retry shortly",
        ));
    }
    if pending.len() >= MAX_PENDING_LOGINS {
        return Err(oidc_error("too many pending OIDC logins; retry shortly"));
    }
    pending.insert(state, auth);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pending_logins_are_capped_until_they_expire() {
        let auth = |expires_at, source| PendingAuth {
            nonce: Nonce::new("n".to_owned()),
            code_verifier: PkceCodeChallenge::new_random_sha256().1,
            redirect_url: RedirectUrl::new("https://dns.example/cb".to_owned()).unwrap(),
            return_to: "/".to_owned(),
            source,
            expires_at,
        };
        let mut pending = HashMap::new();
        // Distinct sources, so only the global backstop can refuse these.
        for i in 0..MAX_PENDING_LOGINS {
            let source = IpAddr::from([10, (i >> 8) as u8, (i & 0xff) as u8, 1]);
            insert_pending(&mut pending, format!("s{i}"), auth(100, source), 0).unwrap();
        }
        assert!(
            insert_pending(
                &mut pending,
                "extra".into(),
                auth(100, IpAddr::from([10, 1, 0, 2])),
                0
            )
            .is_err()
        );
        assert_eq!(pending.len(), MAX_PENDING_LOGINS);
        // Once the live entries expire they are pruned and a login is accepted.
        insert_pending(
            &mut pending,
            "extra".into(),
            auth(200, IpAddr::from([10, 1, 0, 3])),
            100,
        )
        .unwrap();
        assert_eq!(pending.len(), 1);
    }

    /// One flooding peer must not lock out everyone else: the per-peer cap
    /// refuses the flood while a different source address still logs in, and
    /// the global cap stays as a memory backstop.
    #[test]
    fn pending_login_cap_is_per_peer_with_a_global_backstop() {
        let auth = |source| PendingAuth {
            nonce: Nonce::new("n".to_owned()),
            code_verifier: PkceCodeChallenge::new_random_sha256().1,
            redirect_url: RedirectUrl::new("https://dns.example/cb".to_owned()).unwrap(),
            return_to: "/".to_owned(),
            source,
            expires_at: 100,
        };
        let flood = IpAddr::from([10, 0, 0, 1]);
        let other = IpAddr::from([10, 0, 0, 2]);
        let mut pending = HashMap::new();
        for i in 0..MAX_PENDING_LOGINS_PER_PEER {
            insert_pending(&mut pending, format!("flood{i}"), auth(flood), 0).unwrap();
        }
        // The flooding peer is refused, another peer is unaffected.
        assert!(insert_pending(&mut pending, "flood-extra".into(), auth(flood), 0).is_err());
        insert_pending(&mut pending, "other".into(), auth(other), 0).unwrap();
        assert_eq!(pending.len(), MAX_PENDING_LOGINS_PER_PEER + 1);
        // IPv4-mapped IPv6 cannot double a peer's budget.
        assert!(
            insert_pending(
                &mut pending,
                "flood-v6".into(),
                auth(IpAddr::from([
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1
                ])),
                0
            )
            .is_err()
        );
    }

    /// Threat model: `alg=none` and HMAC algorithms (alg-confusion) must never
    /// be accepted for an ID token. The integration suite proves rejection
    /// end to end; this pins the allow-list that causes it.
    #[test]
    fn alg_confusion_allow_list_is_asymmetric_only() {
        assert!(!ASYMMETRIC_SIGNING_ALGS.is_empty());
        for algorithm in ASYMMETRIC_SIGNING_ALGS.iter().cloned() {
            assert!(
                !matches!(
                    algorithm,
                    CoreJwsSigningAlgorithm::None
                        | CoreJwsSigningAlgorithm::HmacSha256
                        | CoreJwsSigningAlgorithm::HmacSha384
                        | CoreJwsSigningAlgorithm::HmacSha512
                ),
                "ID-token algorithm list must not accept {algorithm:?}"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod claim_tests {
    use super::*;

    #[test]
    fn groups_are_read_from_the_configured_claim_only() {
        let claims: OidcAdditionalClaims = serde_json::from_value(json!({
            "roles": ["dnscraft-admin"],
            "groups": "not-an-array",
            "email": "a@example.net",
        }))
        .unwrap();
        assert_eq!(
            claims.groups("roles"),
            Some(vec!["dnscraft-admin".to_owned()])
        );
        assert_eq!(claims.groups("groups"), None, "non-array claim is ignored");
        assert_eq!(claims.groups("missing"), None);
    }

    #[test]
    fn a_non_string_entry_voids_the_whole_claim() {
        let claims: OidcAdditionalClaims =
            serde_json::from_value(json!({ "groups": ["ok", 7] })).unwrap();
        assert_eq!(claims.groups("groups"), None);
    }
}
