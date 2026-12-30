//! Regression tests for the MCP backend adapter: directory-id search, zone
//! record writes, test-query source selection and blocked-service writes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnscraft_mcp::backend::McpBackend;
use dnscraft_mcp::dto::{QType, QueryLogSearch, TestQueryParams, ZoneRecordWriteParams};
use dnscraft_policy::{
    AnswerOrigin, DecisionRecord, DecisionStep, DecisionTimings, DnsProtocol, ListenerId,
    ProfileId, SelectionCause, ViewId,
};
use dnscraft_proto::{Class, Name, Rcode, RecordType};
use dnscraft_resolver::Query;
use serde_json::{Value, json};

use super::{ControlMcpBackend, McpBackendInner, mcp_backend_for_test_wired};
use crate::api::clients_routes::{ClientDirectory, DirectoryClient, SyncSummary};
use crate::api::filter_routes::ServiceCatalogProvider;
use crate::config::QueryLogConfig;
use crate::query_log::{ClientEnricher, ClientView, QueryLog};
use crate::tls::{TlsActionFuture, TlsAdmin, TlsValueFuture};
use crate::{Audit, ConfigActor, ConfigService, ConfigStore, ControlApiError, Db, ManualClock};

const BASE_SECS: u64 = 1_700_000_000;

fn base_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(BASE_SECS)
}

/// Fixed client directory.
struct Directory(Vec<DirectoryClient>);

#[async_trait::async_trait]
impl ClientDirectory for Directory {
    fn clients(&self) -> Vec<DirectoryClient> {
        self.0.clone()
    }

    async fn sync(&self) -> Result<SyncSummary, ControlApiError> {
        unimplemented!("not used by the MCP read path")
    }
}

fn directory_client(id: &str, ips: Vec<IpAddr>) -> DirectoryClient {
    DirectoryClient {
        id: id.into(),
        name: "Kids iPad".into(),
        dns_label: "kids-ipad".into(),
        local_domain: "lan".into(),
        source: "unifi",
        ips,
        macs: Vec::new(),
        vlan: None,
        online: true,
        last_seen: None,
    }
}

/// Stamps every query from the sample source with one unifi directory client.
struct OneClient;

impl ClientEnricher for OneClient {
    fn by_ip(&self, _ip: IpAddr) -> Option<ClientView> {
        Some(ClientView {
            id: "ipad-1".into(),
            display_name: "Kids iPad".into(),
            source: "unifi".into(),
            macs: Vec::new(),
            vlan_id: None,
            vlan_name: None,
            local_domain: None,
        })
    }
}

fn query_event(secs: u64, domain: &str) -> dnscraft_listeners::QueryEvent {
    let selection = SelectionCause::Subnet {
        network: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
        prefix_len: 24,
    };
    dnscraft_listeners::QueryEvent {
        time: UNIX_EPOCH + Duration::from_secs(secs),
        protocol: DnsProtocol::Udp53,
        listener_id: ListenerId::new("lan-udp").unwrap(),
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        peer_ip: None,
        client_id: None,
        query: Query {
            name: Name::from_ascii(&format!("{domain}.")).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        },
        rcode: Rcode::NOERROR,
        answer_size: 128,
        answers: Vec::new(),
        duration: Duration::from_millis(1),
        decision: DecisionRecord {
            view_id: ViewId::new("lan").unwrap(),
            profile_id: ProfileId::new("default").unwrap(),
            selection,
            client_id: None,
            client_label: None,
            client_device: None,
            filter_set: dnscraft_filtering::SetId::new("default").unwrap(),
            steps: vec![DecisionStep::Selected { cause: selection }],
            filter: None,
            forward_zone: None,
            dnssec: None,
            answer_source: AnswerOrigin::Resolver,
            timings: DecisionTimings {
                select_us: 2,
                filter_us: 0,
                resolve_us: 940,
                total_us: 950,
            },
            rcode: Rcode::NOERROR,
        },
        loggable: true,
    }
}

/// TLS admin fake: a fixed zone with one stored record, and a log of updates.
#[derive(Default)]
struct FakeTls {
    records: Vec<Value>,
    updates: Mutex<Vec<Value>>,
}

impl TlsAdmin for FakeTls {
    fn upload_manual_cert(
        &self,
        _: &str,
        _: &crate::Secret,
        _: Option<&str>,
    ) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn revoke(&self, _: &str) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn rotate_key(&self) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn renew_now(&self) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn dyndns_now(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn preflight(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn export_cert(&self) -> Result<String, ControlApiError> {
        unimplemented!()
    }
    fn account_status(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn order_status(&self) -> Result<Value, ControlApiError> {
        unimplemented!()
    }
    fn record_inventory(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn dyndns_audit(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn set_cloudflare_token(&self, _: Option<crate::Secret>) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn has_cloudflare_token(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn attached_domain_zones(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn discover_domain_zones(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn domain_zone_records(
        &self,
        _zone_id: &str,
        page: u32,
        per_page: u32,
        _name_substr: Option<String>,
    ) -> TlsValueFuture<'_> {
        // Same row shape as the TLS adapter: the type key is `record_type`.
        let records = self.records.clone();
        Box::pin(async move {
            Ok(json!({
                "records": records,
                "page": page,
                "per_page": per_page,
                "total_count": records.len(),
                "total_pages": 1,
            }))
        })
    }
    fn create_domain_zone_record(&self, _: &str, _: Value) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn update_domain_zone_record(
        &self,
        _zone_id: &str,
        record_id: &str,
        record: Value,
    ) -> TlsValueFuture<'_> {
        self.updates.lock().unwrap().push(record.clone());
        let out = json!({
            "id": record_id,
            "name": record["name"],
            "record_type": record["type"],
            "content": record["content"],
            "ttl": record["ttl"],
            "proxied": record["proxied"],
        });
        Box::pin(async move { Ok(out) })
    }
    fn delete_domain_zone_record(&self, _: &str, _: &str) -> TlsActionFuture<'_> {
        Box::pin(async { Ok(()) })
    }
    fn attach_domain_zone(&self, _: &str, _: Option<String>) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn detach_domain_zone(&self, _: &str) -> TlsActionFuture<'_> {
        unimplemented!()
    }
    fn domain_zone_configs(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
    fn public_domain(&self) -> TlsValueFuture<'_> {
        unimplemented!()
    }
}

fn stored_record() -> Value {
    json!({
        "id": "r1",
        "name": "www.example.com",
        "record_type": "A",
        "content": "192.0.2.1",
        "ttl": 300,
        "proxied": true,
    })
}

fn zone_backend(tls: Arc<FakeTls>) -> Arc<dyn McpBackend> {
    mcp_backend_for_test_wired(None, None, Some(tls), None, None, None)
}

fn update_params(record_id: &str) -> ZoneRecordWriteParams {
    ZoneRecordWriteParams {
        zone_id: "z1".into(),
        name: "www.example.com".into(),
        r#type: "A".into(),
        content: "192.0.2.2".into(),
        proxied: None,
        ttl: None,
        record_id: Some(record_id.into()),
    }
}

#[tokio::test]
async fn zone_update_keeps_the_stored_proxied_and_ttl_when_omitted() {
    let tls = Arc::new(FakeTls {
        records: vec![stored_record()],
        ..Default::default()
    });
    let backend = zone_backend(tls.clone());
    let result = backend
        .update_zone_record(update_params("r1"))
        .await
        .unwrap();

    let sent = tls.updates.lock().unwrap().pop().expect("update sent");
    assert_eq!(
        sent["proxied"], true,
        "omitted proxied keeps the stored value"
    );
    assert_eq!(sent["ttl"], 300, "omitted ttl keeps the stored value");
    assert_eq!(sent["content"], "192.0.2.2");
    // The old record is returned so the tool can audit it.
    let before = result.before.expect("update returns the old record");
    assert_eq!(before.content, "192.0.2.1");
    assert_eq!(before.r#type, "A");
}

#[tokio::test]
async fn zone_update_refuses_a_record_that_does_not_exist() {
    let tls = Arc::new(FakeTls {
        records: vec![stored_record()],
        ..Default::default()
    });
    let backend = zone_backend(tls.clone());
    let err = backend
        .update_zone_record(update_params("missing"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "control_api.not_found");
    assert!(tls.updates.lock().unwrap().is_empty(), "nothing is sent");
}

#[tokio::test]
async fn zone_list_reads_the_record_type_and_reports_paging() {
    let tls = Arc::new(FakeTls {
        records: vec![stored_record()],
        ..Default::default()
    });
    let backend = zone_backend(tls);
    let page = backend.list_zone_records("z1", 1).await.unwrap();
    assert_eq!(
        page.records.len(),
        1,
        "rows with record_type are not dropped"
    );
    assert_eq!(page.records[0].r#type, "A");
    assert_eq!(page.page, 1);
    assert_eq!(page.total_count, 1);
    assert_eq!(page.total_pages, 1);
}

#[tokio::test]
async fn test_query_refuses_a_directory_client_without_an_address() {
    let directory = Arc::new(Directory(vec![directory_client("ipad-1", Vec::new())]));
    let backend = mcp_backend_for_test_wired(None, Some(directory), None, None, None, None);
    let err = backend
        .test_query(TestQueryParams {
            domain: "example.com".into(),
            qtype: QType::A,
            client_id: Some("ipad-1".into()),
            source_ip: None,
            protocol: "udp53".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "mcp.invalid_input");
}

#[tokio::test]
async fn directory_client_id_search_matches_the_stored_device_id() {
    let clock = Arc::new(ManualClock::new(base_time()));
    let db = Db::open_in_memory(clock).await.unwrap();
    let log = Arc::new(
        QueryLog::new(db, QueryLogConfig::default(), "node-a")
            .with_client_enricher(Arc::new(OneClient)),
    );
    log.insert_batch(vec![query_event(BASE_SECS - 1, "ok.example.com")])
        .await
        .unwrap();
    let directory = Arc::new(Directory(vec![directory_client("ipad-1", Vec::new())]));
    let backend = mcp_backend_for_test_wired(Some(log), Some(directory), None, None, None, None);

    let found = backend
        .search_query_log(QueryLogSearch {
            limit: 10,
            client_id: Some("ipad-1".into()),
            ..QueryLogSearch::default()
        })
        .await
        .unwrap();
    assert_eq!(
        found.queries.len(),
        1,
        "a directory id is matched on device_id"
    );
}

/// Catalog with one known service.
struct Catalog(Arc<dnscraft_filtering::ServiceCatalog>);

impl ServiceCatalogProvider for Catalog {
    fn catalog(&self) -> Option<Arc<dnscraft_filtering::ServiceCatalog>> {
        Some(self.0.clone())
    }

    fn updated_at(&self) -> Option<u64> {
        Some(BASE_SECS)
    }
}

async fn config_backend() -> (Arc<dyn McpBackend>, Db) {
    let clock = Arc::new(ManualClock::new(base_time()));
    let db = Db::open_in_memory(clock).await.unwrap();
    let service = Arc::new(ConfigService::new(
        ConfigStore::new(db.clone()),
        Audit::new(db.clone()),
        crate::ModuleAppliers::default(),
        "node-a",
    ));
    service
        .mutate(
            &ConfigActor::new("seed", "system"),
            "test.seed",
            None,
            |value| {
                *value = json!({ "filtering": { "sets": [{ "id": "default", "services": [] }] } });
                Ok(true)
            },
        )
        .await
        .expect("seed config");
    let catalog = dnscraft_filtering::ServiceCatalog::parse(
        r#"{"blocked_services":[{"id":"video","name":"Video","group":"social","rules":["||video.example^"]}],"groups":[{"id":"social"}]}"#,
        None,
    )
    .unwrap();
    let provider: Arc<dyn ServiceCatalogProvider> = Arc::new(Catalog(Arc::new(catalog)));
    let backend = mcp_backend_for_test_wired(
        None,
        None,
        None,
        Some(provider),
        Some(service),
        Some(Arc::new(Audit::new(db.clone()))),
    );
    (backend, db)
}

#[tokio::test]
async fn set_blocked_service_rejects_ids_outside_the_catalog() {
    let (backend, _db) = config_backend().await;
    let err = backend
        .set_blocked_service(dnscraft_mcp::dto::SetBlockedServiceParams {
            service_id: "not-a-service".into(),
            enabled: true,
            filter_set_id: None,
            token_id: "tok-1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "filtering.service.unknown");
}

#[tokio::test]
async fn set_blocked_service_audits_the_token_as_actor() {
    let (backend, db) = config_backend().await;
    backend
        .set_blocked_service(dnscraft_mcp::dto::SetBlockedServiceParams {
            service_id: "video".into(),
            enabled: true,
            filter_set_id: None,
            token_id: "tok-1".into(),
        })
        .await
        .unwrap();
    let rows = db.audit_list(10, 0).await.unwrap();
    let row = rows
        .iter()
        .find(|row| row.action == "mcp.set_blocked_service")
        .expect("audit row written");
    assert_eq!(row.actor_id, "tok-1");
}

/// A backend with nothing wired: every write below would fail on its missing
/// engine, so the error that comes back names the guard that fired first.
fn bare_backend() -> ControlMcpBackend {
    ControlMcpBackend::new(Arc::new(McpBackendInner {
        policy: None,
        filter: None,
        query_log: None,
        tokens: None,
        audit: None,
        config: None,
        clock: Arc::new(ManualClock::new(base_time())),
        tls: None,
        resolver: None,
        clients: None,
        listeners: None,
        node_id: "node-a".into(),
        version: "0.0.0".into(),
        start_time: std::time::Instant::now(),
        mcp_config: dnscraft_mcp::McpConfig::default(),
        oidc_issuer: None,
        cluster_broadcast: Arc::new(Mutex::new(None)),
        list_alerts: None,
        tls_admin: None,
        service_catalog: None,
    }))
}

/// The MCP write tools bypass the HTTP handlers, so the sub-node refusal has to
/// live in the backend too: these four only change this node's engines.
#[tokio::test]
async fn sub_node_backend_refuses_runtime_only_writes() {
    use dnscraft_mcp::dto::{CancelTempAllowParams, PauseParams, TempAllowParams};

    let backend = bare_backend().with_sub_node(true);
    let errors = [
        backend
            .allow_temporarily(TempAllowParams::default())
            .await
            .unwrap_err(),
        backend
            .pause_filter_set(PauseParams::default())
            .await
            .unwrap_err(),
        backend.resume_filter_set(None).await.unwrap_err(),
        backend
            .cancel_temporary_allow(CancelTempAllowParams::default())
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.code(), "cluster.sub_node_local_only");
        assert!(
            error.params().is_some_and(|params| params["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("cluster master"))),
            "{error:?}"
        );
    }

    // On a master or a standalone node the same calls reach the engine lookup.
    let master = bare_backend();
    let error = master
        .pause_filter_set(PauseParams::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "control_api.internal");
}
