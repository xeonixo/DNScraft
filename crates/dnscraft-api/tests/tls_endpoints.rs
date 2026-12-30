//! `/api/v1/tls/*` admin endpoints against a fake engine.
//!
//! The fake [`TlsAdmin`] records each action and can fail with a stable
//! `tls.*` code, so the tests exercise the HTTP contract, the audit path and
//! secret hygiene without a real ACME/Cloudflare network.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use dnscraft_api::{
    AppState, Audit, CertSource, ConfigService, ConfigStore, ControlApiError, Db, ManualClock,
    ModuleAppliers, Secret, TlsActionFuture, TlsAdmin, TlsMode, TlsStatus, TlsStatusProvider,
    TlsValueFuture,
};

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 24 * 3600;

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn rfc3339(seconds: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// A fixed status provider.
struct StaticStatus(TlsStatus);

impl TlsStatusProvider for StaticStatus {
    fn status(&self) -> TlsStatus {
        self.0.clone()
    }
}

/// A recording fake engine.
struct FakeAdmin {
    calls: Arc<Mutex<Vec<String>>>,
    fail: Option<&'static str>,
}

impl FakeAdmin {
    fn record(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }

    fn action(&self, name: &str) -> TlsActionFuture<'_> {
        self.record(name);
        let fail = self.fail;
        Box::pin(async move {
            match fail {
                Some(code) => Err(ControlApiError::Module { code, params: None }),
                None => Ok(()),
            }
        })
    }

    fn value(&self, name: &str, value: Value) -> TlsValueFuture<'_> {
        self.record(name);
        let fail = self.fail;
        Box::pin(async move {
            match fail {
                Some(code) => Err(ControlApiError::Module { code, params: None }),
                None => Ok(value),
            }
        })
    }
}

impl TlsAdmin for FakeAdmin {
    fn upload_manual_cert(
        &self,
        cert_pem: &str,
        key_pem: &Secret,
        chain_pem: Option<&str>,
    ) -> TlsActionFuture<'_> {
        // Record only whether the key looks like a key; the secret itself must
        // never be retained by the fake.
        self.record(format!(
            "upload:cert={}:key={}:chain={}",
            cert_pem.contains("BEGIN CERTIFICATE"),
            key_pem.expose().contains("PRIVATE KEY"),
            chain_pem.is_some(),
        ));
        let fail = self.fail;
        Box::pin(async move {
            match fail {
                Some(code) => Err(ControlApiError::Module { code, params: None }),
                None => Ok(()),
            }
        })
    }

    fn revoke(&self, reason: &str) -> TlsActionFuture<'_> {
        self.record(format!("revoke:{reason}"));
        let fail = self.fail;
        Box::pin(async move {
            match fail {
                Some(code) => Err(ControlApiError::Module { code, params: None }),
                None => Ok(()),
            }
        })
    }

    fn rotate_key(&self) -> TlsActionFuture<'_> {
        self.action("rotate")
    }

    fn renew_now(&self) -> TlsActionFuture<'_> {
        self.action("renew")
    }

    fn dyndns_now(&self) -> TlsValueFuture<'_> {
        self.value("dyndns", json!({ "changed": true }))
    }

    fn preflight(&self) -> TlsValueFuture<'_> {
        self.value("preflight", json!({ "ok": true, "checks": [] }))
    }

    fn export_cert(&self) -> Result<String, ControlApiError> {
        self.record("export");
        Ok("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned())
    }

    fn account_status(&self) -> TlsValueFuture<'_> {
        self.value(
            "account",
            json!({ "account_url": "https://acme.example/acct/1" }),
        )
    }

    fn order_status(&self) -> Result<Value, ControlApiError> {
        self.record("order");
        Ok(json!({ "status": "valid" }))
    }

    fn record_inventory(&self) -> TlsValueFuture<'_> {
        self.value("records", json!({ "records": [] }))
    }

    fn dyndns_audit(&self) -> TlsValueFuture<'_> {
        self.value("audit", json!({ "entries": [] }))
    }

    fn set_cloudflare_token(&self, token: Option<Secret>) -> TlsActionFuture<'_> {
        self.record(format!(
            "cloudflare_token:{}",
            token
                .as_ref()
                .map(|t| !t.expose().is_empty())
                .unwrap_or(false)
        ));
        let fail = self.fail;
        Box::pin(async move {
            match fail {
                Some(code) => Err(ControlApiError::Module { code, params: None }),
                None => Ok(()),
            }
        })
    }

    fn has_cloudflare_token(&self) -> TlsValueFuture<'_> {
        self.value(
            "has_cloudflare_token",
            json!({ "has_cloudflare_token": false }),
        )
    }

    fn attached_domain_zones(&self) -> TlsValueFuture<'_> {
        self.value("attached_domain_zones", json!({ "zones": [] }))
    }

    fn discover_domain_zones(&self) -> TlsValueFuture<'_> {
        self.value("discover_domain_zones", json!({ "zones": [] }))
    }

    fn domain_zone_records(
        &self,
        zone_id: &str,
        page: u32,
        per_page: u32,
        name_substr: Option<String>,
    ) -> TlsValueFuture<'_> {
        self.value(
            "domain_zone_records",
            json!({
                "records": [],
                "page": page,
                "per_page": per_page,
                "total_count": 0,
                "total_pages": 0,
                "zone_id": zone_id,
                "name_substr": name_substr,
            }),
        )
    }

    fn create_domain_zone_record(&self, zone_id: &str, record: Value) -> TlsValueFuture<'_> {
        self.record(format!("create_domain_zone_record:{zone_id}"));
        self.value(
            "create_domain_zone_record",
            json!({
                "id": "rec-fake",
                "name": record.get("name").cloned().unwrap_or(json!("")),
                "record_type": record.get("type").or_else(|| record.get("record_type")).cloned().unwrap_or(json!("A")),
                "content": record.get("content").cloned().unwrap_or(json!("")),
                "ttl": record.get("ttl").cloned().unwrap_or(json!(1)),
                "proxied": record.get("proxied").cloned().unwrap_or(json!(false)),
            }),
        )
    }

    fn update_domain_zone_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record: Value,
    ) -> TlsValueFuture<'_> {
        self.record(format!("update_domain_zone_record:{zone_id}:{record_id}"));
        self.value(
            "update_domain_zone_record",
            json!({
                "id": record_id,
                "name": record.get("name").cloned().unwrap_or(json!("")),
                "record_type": record.get("type").or_else(|| record.get("record_type")).cloned().unwrap_or(json!("A")),
                "content": record.get("content").cloned().unwrap_or(json!("")),
                "ttl": record.get("ttl").cloned().unwrap_or(json!(1)),
                "proxied": record.get("proxied").cloned().unwrap_or(json!(false)),
            }),
        )
    }

    fn delete_domain_zone_record(&self, zone_id: &str, record_id: &str) -> TlsActionFuture<'_> {
        self.record(format!("delete_domain_zone_record:{zone_id}:{record_id}"));
        self.action("delete_domain_zone_record")
    }

    fn attach_domain_zone(&self, name: &str, zone_id: Option<String>) -> TlsValueFuture<'_> {
        self.record(format!(
            "attach_domain_zone:{name}:{}",
            zone_id.as_deref().unwrap_or("-")
        ));
        self.value(
            "attach_domain_zone",
            json!({
                "id": zone_id,
                "name": name,
                "status": "active",
                "name_servers": [],
                "source": "dns_provider",
            }),
        )
    }

    fn detach_domain_zone(&self, apex: &str) -> TlsActionFuture<'_> {
        self.record(format!("detach_domain_zone:{apex}"));
        self.action("detach_domain_zone")
    }

    fn domain_zone_configs(&self) -> TlsValueFuture<'_> {
        self.value("domain_zone_configs", json!({ "zones": [] }))
    }

    fn public_domain(&self) -> TlsValueFuture<'_> {
        self.value("public_domain", json!({ "public_domain": "example.com" }))
    }
}

struct Harness {
    router: Router,
    db: Db,
    calls: Arc<Mutex<Vec<String>>>,
}

async fn harness_with(status: TlsStatus, fail: Option<&'static str>) -> Harness {
    harness_with_role(status, fail, None).await
}

async fn harness_with_role(
    status: TlsStatus,
    fail: Option<&'static str>,
    role: Option<dnscraft_cluster::Role>,
) -> Harness {
    let clock = Arc::new(ManualClock::new(at(NOW)));
    let db = Db::open_in_memory(clock).await.unwrap();
    let service = Arc::new(ConfigService::new(
        ConfigStore::new(db.clone()),
        Audit::new(db.clone()),
        ModuleAppliers::default(),
        "node-a",
    ));
    let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let state = AppState::new()
        .with_config_service(service)
        .with_tls(Arc::new(StaticStatus(status)))
        .with_tls_admin(Arc::new(FakeAdmin {
            calls: Arc::clone(&calls),
            fail,
        }));
    let state = match role {
        Some(role) => state.with_cluster_role(role),
        None => state,
    };
    let router = state
        .router()
        // The rate-limiter middleware extracts the peer address; without a
        // ConnectInfo the request would fail before reaching the handler.
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    Harness { router, db, calls }
}

async fn harness() -> Harness {
    harness_with(TlsStatus::new(TlsMode::SelfSigned, "fp"), None).await
}

async fn request(
    router: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn calls(harness: &Harness) -> Vec<String> {
    harness.calls.lock().unwrap().clone()
}

#[tokio::test]
async fn status_returns_the_typed_dto_with_rfc3339_times() {
    let mut status = TlsStatus::new(TlsMode::Manual, "leaf-fp");
    status.source = CertSource::Manual;
    status.not_after = Some(at(NOW + DAY));
    status.chain = vec!["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into()];
    status.key_usage = vec!["digitalSignature".into()];
    let harness = harness_with(status, None).await;

    let (code, body) = request(&harness.router, Method::GET, "/api/v1/tls/status", None).await;

    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["data"]["mode"], "manual");
    assert_eq!(body["data"]["source"], "manual");
    assert_eq!(body["data"]["fingerprint"], "leaf-fp");
    assert_eq!(body["data"]["not_after"], rfc3339(NOW + DAY));
    assert_eq!(body["data"]["key_usage"][0], "digitalSignature");
    assert!(
        body["data"]["chain"][0]
            .as_str()
            .unwrap()
            .contains("CERTIFICATE")
    );
    assert!(!body.to_string().contains("PRIVATE KEY"));
}

#[tokio::test]
async fn manual_certificate_upload_switches_to_manual_and_audits_without_echoing_the_key() {
    let harness = harness().await;
    let (code, body) = request(
        &harness.router,
        Method::PUT,
        "/api/v1/tls/certificate",
        Some(json!({
            "cert_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n",
        })),
    )
    .await;

    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["data"]["mode"], "manual");
    let text = body.to_string();
    assert!(!text.contains("PRIVATE KEY") && !text.contains("MIIEvQ"));

    assert_eq!(
        calls(&harness),
        vec!["upload:cert=true:key=true:chain=false"]
    );
    let records = harness.db.audit_list(10, 0).await.unwrap();
    assert!(
        records
            .iter()
            .any(|record| record.action == "tls.certificate.upload" && record.result == "ok")
    );
}

#[tokio::test]
async fn manual_certificate_upload_rejects_non_pem_material() {
    let harness = harness().await;
    let (code, body) = request(
        &harness.router,
        Method::PUT,
        "/api/v1/tls/certificate",
        Some(json!({ "cert_pem": "not a cert", "key_pem": "not a key" })),
    )
    .await;

    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "tls.cert.manual.invalid");
    assert!(calls(&harness).is_empty());
}

#[tokio::test]
async fn manual_certificate_upload_rejects_key_material_in_certificate_fields() {
    // GA25: a private key appended to the certificate or chain is refused.
    let harness = harness().await;
    let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let smuggled = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    for body in [
        json!({ "cert_pem": format!("{cert}{smuggled}"), "key_pem": smuggled }),
        json!({ "cert_pem": cert, "key_pem": smuggled, "chain_pem": smuggled }),
    ] {
        let (code, reply) = request(
            &harness.router,
            Method::PUT,
            "/api/v1/tls/certificate",
            Some(body),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(reply["error"]["code"], "tls.cert.manual.invalid");
    }
    assert!(calls(&harness).is_empty());
}

#[tokio::test]
async fn certificate_export_returns_a_fullchain_pem_envelope() {
    let harness = harness().await;
    let (code, body) = request(
        &harness.router,
        Method::GET,
        "/api/v1/tls/certificate",
        None,
    )
    .await;

    assert_eq!(code, StatusCode::OK);
    assert!(
        body["data"]["fullchain_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(!body.to_string().contains("PRIVATE KEY"));
}

#[tokio::test]
async fn renew_rotate_preflight_and_dyndns_delegate_and_audit_mutations() {
    let harness = harness().await;

    for (method, path, action) in [
        (Method::POST, "/api/v1/tls/renew", "tls.cert.renew"),
        (Method::POST, "/api/v1/tls/rotate", "tls.cert.rotate"),
        (Method::POST, "/api/v1/tls/dyndns", "tls.dyndns.update"),
    ] {
        let (code, _) = request(&harness.router, method, path, None).await;
        assert_eq!(code, StatusCode::OK, "{path}");
        let records = harness.db.audit_list(20, 0).await.unwrap();
        assert!(
            records.iter().any(|record| record.action == action),
            "missing audit action {action}"
        );
    }

    let (code, body) = request(&harness.router, Method::POST, "/api/v1/tls/preflight", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body["data"]["ok"].as_bool().unwrap());
}

#[tokio::test]
async fn revoke_requires_a_reason_and_records_it() {
    let harness = harness().await;

    let (code, body) = request(
        &harness.router,
        Method::POST,
        "/api/v1/tls/revoke",
        Some(json!({ "reason": "key compromise" })),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert!(body["data"]["revoked"].as_bool().unwrap());
    assert_eq!(calls(&harness), vec!["revoke:key compromise"]);

    let (code, body) = request(
        &harness.router,
        Method::POST,
        "/api/v1/tls/revoke",
        Some(json!({ "reason": "  " })),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "tls.config.invalid");
}

#[tokio::test]
async fn read_reports_are_mounted_and_return_the_engine_payload() {
    let harness = harness().await;

    for (path, key) in [
        ("/api/v1/tls/records", "records"),
        ("/api/v1/tls/account", "account_url"),
        ("/api/v1/tls/order", "status"),
        ("/api/v1/tls/audit", "entries"),
    ] {
        let (code, body) = request(&harness.router, Method::GET, path, None).await;
        assert_eq!(code, StatusCode::OK, "{path}");
        assert!(body["data"].get(key).is_some(), "{path} missing {key}");
    }
}

#[tokio::test]
async fn engine_tls_errors_are_forwarded_unchanged_and_audited_as_failures() {
    let harness = harness_with(
        TlsStatus::new(TlsMode::SelfSigned, "fp"),
        Some("tls.acme.order_pending"),
    )
    .await;

    let (code, body) = request(&harness.router, Method::POST, "/api/v1/tls/renew", None).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "tls.acme.order_pending");

    let records = harness.db.audit_list(10, 0).await.unwrap();
    assert!(records.iter().any(|record| {
        record.action == "tls.cert.renew"
            && record.result == "error"
            && record.error_code.as_deref() == Some("tls.acme.order_pending")
    }));
}

/// A manual certificate upload only changes the certificate this node serves;
/// it is never relayed, so a sub-node refuses it instead of reporting success.
#[tokio::test]
async fn sub_node_refuses_a_manual_certificate_upload() {
    let harness = harness_with_role(
        TlsStatus::new(TlsMode::SelfSigned, "fp"),
        None,
        Some(dnscraft_cluster::Role::SubNode),
    )
    .await;

    let (code, body) = request(
        &harness.router,
        Method::PUT,
        "/api/v1/tls/certificate",
        Some(json!({
            "cert_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n",
        })),
    )
    .await;

    assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "cluster.sub_node_local_only");
    assert!(
        calls(&harness).is_empty(),
        "no certificate may be installed"
    );
    assert!(harness.db.audit_list(10, 0).await.unwrap().is_empty());
}
