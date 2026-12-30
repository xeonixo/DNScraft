//! Runtime-only writes are refused on a cluster sub-node.
//!
//! Temporary allows, pause/resume, the OIDC client secret and the UniFi API
//! key only change this node's engines or database: none of them is relayed to
//! the master. A sub-node must answer `cluster.sub_node_local_only` instead of
//! reporting a success that only this node would ever see.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use dnscraft_api::{
    AppState, Audit, AuthState, Clock, ConfigActor, ConfigService, ConfigStore, Db, ModuleAppliers,
    Scope, SessionStore, TokenStore, get_api_key,
};
use dnscraft_cluster::Role;
use dnscraft_filtering::{
    Clock as FilterClock, DomainName, FilterEngine, SetId, TempAllow, Verdict,
};

mod support;
use support::{BridgeClock, FilterApplier, NOW, TempDir, at, build_engine, seed_config, snapshot};

const IDLE: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const ABSOLUTE: std::time::Duration = std::time::Duration::from_secs(12 * 3600);
const MAX_TTL: std::time::Duration = std::time::Duration::from_secs(365 * 24 * 3600);

const LOCAL_ONLY: &str = "cluster.sub_node_local_only";

struct Harness {
    state: AppState,
    filter: Arc<FilterEngine>,
    db: Db,
    admin: String,
    _temp: TempDir,
}

/// Builds the harness; `sub_node` attaches the sub-node cluster role last, so
/// the config service is seeded exactly as on a real sub-node (from the store).
async fn harness(sub_node: bool) -> Harness {
    let temp = TempDir::new("sub-node-local-only");
    let clock = BridgeClock::new(at(NOW));
    let db = Db::open_in_memory(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .unwrap();
    let filter_clock: Arc<dyn FilterClock> = Arc::clone(&clock) as Arc<dyn FilterClock>;
    let filter = build_engine(&temp, seed_config(), filter_clock);
    let service = Arc::new(ConfigService::new(
        ConfigStore::new(db.clone()),
        Audit::new(db.clone()),
        ModuleAppliers {
            filtering: Some(FilterApplier::new(Arc::clone(&filter))),
            ..ModuleAppliers::default()
        },
        "node-a",
    ));
    service
        .replace(
            snapshot(None, "||ads.example.com^"),
            &ConfigActor::local(),
            None,
        )
        .await
        .unwrap();
    let auth = AuthState::new(
        SessionStore::new(db.clone(), IDLE, ABSOLUTE),
        TokenStore::new(db.clone(), MAX_TTL),
    );
    let admin = TokenStore::new(db.clone(), MAX_TTL)
        .create("admin-a".to_owned(), "admin".to_owned(), Scope::Admin, None)
        .await
        .unwrap()
        .plaintext()
        .expose()
        .to_owned();
    let state = AppState::new()
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_auth(auth)
        .with_db(db.clone())
        .with_config_service(Arc::clone(&service))
        .with_filter_engine(Arc::clone(&filter));
    let state = if sub_node {
        state.with_cluster_role(Role::SubNode)
    } else {
        state
    };
    Harness {
        state,
        filter,
        db,
        admin,
        _temp: temp,
    }
}

async fn send(
    state: &AppState,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let router = state
        .clone()
        .router()
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn default_set() -> SetId {
    SetId::new("default").unwrap()
}

fn verify(filter: &FilterEngine, name: &str) -> Verdict {
    filter
        .match_name(
            &default_set(),
            &DomainName::parse(name).unwrap(),
            1,
            at(NOW),
        )
        .unwrap()
}

#[tokio::test]
async fn pause_and_resume_are_refused_without_touching_the_engine() {
    let h = harness(true).await;
    let until = at(NOW + 600);
    h.filter
        .set_paused_until(&default_set(), Some(until))
        .unwrap();

    let (status, response) = send(
        &h.state,
        &h.admin,
        "POST",
        "/api/v1/filtering/resume",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);
    assert_eq!(
        h.filter.paused_until(&default_set()),
        Some(until),
        "resume must not clear a pause on a sub-node"
    );

    let (status, response) = send(
        &h.state,
        &h.admin,
        "POST",
        "/api/v1/filtering/pause",
        Some(json!({ "duration": "PT15M" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);
    assert_eq!(
        h.filter.paused_until(&default_set()),
        Some(until),
        "pause must not replace the existing pause on a sub-node"
    );

    // The read endpoint stays available: the guard covers writes only.
    let (status, response) = send(&h.state, &h.admin, "GET", "/api/v1/filtering/pause", None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert!(response["data"]["paused_until"].is_string());
}

#[tokio::test]
async fn temporary_allows_are_refused_without_touching_the_engine() {
    let h = harness(true).await;

    let (status, response) = send(
        &h.state,
        &h.admin,
        "POST",
        "/api/v1/filtering/temporary-allows",
        Some(json!({
            "domain": "ads.example.com",
            "include_subdomains": true,
            "duration": "PT15M"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);
    assert!(
        matches!(verify(&h.filter, "ads.example.com"), Verdict::Blocked(_)),
        "a refused allow must not unblock the domain"
    );

    // An allow that exists already stays: the delete is refused too.
    h.filter
        .allow_temporarily(
            &default_set(),
            TempAllow {
                domain: DomainName::parse("ads.example.com").unwrap(),
                include_subdomains: true,
                until: at(NOW + 600),
                created_at: at(NOW),
            },
        )
        .unwrap();
    let (status, response) = send(
        &h.state,
        &h.admin,
        "DELETE",
        "/api/v1/filtering/temporary-allows?domain=ads.example.com",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);
    assert!(
        matches!(verify(&h.filter, "ads.example.com"), Verdict::Allowed(_)),
        "a refused delete must not remove the existing allow"
    );
}

#[tokio::test]
async fn oidc_client_secret_is_refused_without_storing_anything() {
    let h = harness(true).await;

    let (status, response) = send(
        &h.state,
        &h.admin,
        "PUT",
        "/api/v1/auth/oidc/client-secret",
        Some(json!({ "client_secret": "s3cret" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);

    // The secret live in the kv store; nothing may be written there.
    assert_eq!(
        h.db.kv_get("auth.oidc.client_secret").await.unwrap(),
        None,
        "a refused write must not store the client secret"
    );

    let actions: Vec<String> =
        h.db.audit_list(20, 0)
            .await
            .unwrap()
            .into_iter()
            .map(|record| record.action)
            .collect();
    assert!(
        !actions
            .iter()
            .any(|action| action.starts_with("auth.oidc.client_secret")),
        "a refused write must not be audited as done: {actions:?}"
    );
}

#[tokio::test]
async fn unifi_api_key_is_refused_without_storing_anything() {
    let h = harness(true).await;

    let (status, response) = send(
        &h.state,
        &h.admin,
        "PUT",
        "/api/v1/clients/unifi-profiles/profile-a/api-key",
        Some(json!({ "api_key": "key-material" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], LOCAL_ONLY);
    assert_eq!(get_api_key(&h.db, "profile-a").await.unwrap(), None);
}

#[tokio::test]
async fn a_standalone_node_keeps_the_whole_surface() {
    let h = harness(false).await;
    let (status, response) = send(
        &h.state,
        &h.admin,
        "POST",
        "/api/v1/filtering/pause",
        Some(json!({ "duration": "PT15M" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(h.filter.paused_until(&default_set()), Some(at(NOW + 900)));

    let (status, response) = send(
        &h.state,
        &h.admin,
        "PUT",
        "/api/v1/auth/oidc/client-secret",
        Some(json!({ "client_secret": "s3cret" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["data"]["has_client_secret"], true);
}
