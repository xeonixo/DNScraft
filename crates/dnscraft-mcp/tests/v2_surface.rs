//! MCP v2 surface: classify, clarify, new writes, prompts and resources.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use dnscraft_mcp::{
    BackendError, CancelTempAllowResult, ClassifyDomainResult, ClientInfo, ListAlertsResult,
    McpConfig, TempAllowResult,
};
use serde_json::{Value, json};
use support::harness::{self, TestServer};

fn read_config() -> McpConfig {
    support::high_rate_config(McpConfig::default())
}

fn write_config() -> McpConfig {
    support::high_rate_config(McpConfig {
        write_tools_enabled: true,
        ..McpConfig::default()
    })
}

async fn spawn_read() -> TestServer {
    harness::spawn_with(read_config(), support::read_token()).await
}

async fn spawn_write() -> TestServer {
    harness::spawn_with(write_config(), support::write_token()).await
}

async fn call(server: &TestServer, name: &str, arguments: Value) -> Value {
    let client = reqwest::Client::new();
    let (status, body) = harness::tool_call(&client, server, name, arguments.clone()).await;
    assert_eq!(status, 200, "{name} {arguments}: {body}");
    body
}

#[tokio::test]
async fn classify_domain_returns_tracker_kind() {
    let server = spawn_read().await;
    server.backend.set_classify(ClassifyDomainResult {
        domain: "ads.example.com".into(),
        kind: "tracking".into(),
        category: Some("advertising".into()),
        name: Some("Example Ads".into()),
        source: "trackers_db".into(),
    });
    let body = call(
        &server,
        "classify_domain",
        json!({ "domain": "ads.example.com" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let out = harness::tool_output(&body);
    assert_eq!(out["kind"], "tracking");
    assert_eq!(out["category"], "advertising");
    assert_eq!(out["source"], "trackers_db");
}

#[tokio::test]
async fn list_alerts_returns_active_items() {
    let server = spawn_read().await;
    server.backend.set_alerts(ListAlertsResult {
        active_count: 1,
        items: vec![json!({
            "id": "system.not_ready",
            "severity": "critical",
            "module": "system",
        })],
    });
    let body = call(&server, "list_alerts", json!({})).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let out = harness::tool_output(&body);
    assert_eq!(out["active_count"], 1);
    assert_eq!(out["items"][0]["id"], "system.not_ready");
}

#[tokio::test]
async fn resolve_client_returns_single_match() {
    let server = spawn_read().await;
    server.backend.set_clients(vec![ClientInfo {
        id: "phone".into(),
        display_name: "Malte Phone".into(),
        source: "unifi".into(),
        addresses: vec!["192.0.2.10".into()],
        ..Default::default()
    }]);
    let body = call(&server, "resolve_client", json!({ "query": "Malte Phone" })).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let out = harness::tool_output(&body);
    assert_eq!(out["clients"].as_array().unwrap().len(), 1);
    assert_eq!(out["clients"][0]["id"], "phone");
}

#[tokio::test]
async fn resolve_client_reports_ambiguous_matches() {
    let server = spawn_read().await;
    server.backend.set_clients(vec![
        ClientInfo {
            id: "a".into(),
            display_name: "Living Room".into(),
            source: "unifi".into(),
            addresses: vec!["192.0.2.1".into()],
            ..Default::default()
        },
        ClientInfo {
            id: "b".into(),
            display_name: "Living Room".into(),
            source: "manual".into(),
            addresses: vec!["192.0.2.2".into()],
            ..Default::default()
        },
    ]);
    let body = call(&server, "resolve_client", json!({ "query": "Living Room" })).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(harness::error_code(&body), "mcp.ambiguous_client");
    assert_eq!(
        body["result"]["structuredContent"]["error"]["params"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn cancel_temporary_allow_succeeds_and_audits() {
    let server = spawn_write().await;
    server.backend.set_cancel(Ok(CancelTempAllowResult {
        removed: true,
        filter_set_id: "kids".into(),
    }));
    let body = call(
        &server,
        "cancel_temporary_allow",
        json!({ "domain": "blocked.example", "filter_set_id": "kids" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(server.backend.cancel_calls(), 1);
    let out = harness::tool_output(&body);
    assert_eq!(out["removed"], true);
    assert_eq!(out["filter_set_id"], "kids");
    let audits = server.backend.audits();
    assert!(
        audits
            .iter()
            .any(|entry| entry.action == "mcp.cancel_temporary_allow"),
        "{audits:?}"
    );
}

#[tokio::test]
async fn cancel_temporary_allow_forwards_needs_clarification() {
    let server = spawn_write().await;
    server.backend.set_cancel(Err(BackendError::Coded {
        code: "mcp.needs_clarification".into(),
        params: Some(json!({
            "reason": "multiple filter sets; specify filter_set_id",
            "candidates": [
                { "filter_set_id": "default" },
                { "filter_set_id": "kids" }
            ],
        })),
    }));
    let body = call(
        &server,
        "cancel_temporary_allow",
        json!({ "domain": "blocked.example" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(harness::error_code(&body), "mcp.needs_clarification");
    assert_eq!(
        body["result"]["structuredContent"]["error"]["params"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn flush_cache_full_and_domain_scoped() {
    let server = spawn_write().await;
    let body = call(&server, "flush_cache", json!({})).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(harness::tool_output(&body)["flushed"], true);
    assert_eq!(server.backend.flush_calls(), 1);

    let body = call(
        &server,
        "flush_cache",
        json!({ "domain": "cdn.example.com" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(harness::tool_output(&body)["domain"], "cdn.example.com");
    assert_eq!(server.backend.flush_calls(), 2);
}

#[tokio::test]
async fn set_blocked_service_toggles_and_records_params() {
    let server = spawn_write().await;
    let body = call(
        &server,
        "set_blocked_service",
        json!({
            "service_id": "youtube",
            "enabled": true,
            "filter_set_id": "kids"
        }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let params = server.backend.last_blocked_service().unwrap();
    assert_eq!(params.service_id, "youtube");
    assert!(params.enabled);
    assert_eq!(params.filter_set_id.as_deref(), Some("kids"));
}

#[tokio::test]
async fn propose_exception_refuses_tracking_without_acknowledge() {
    let server = spawn_write().await;
    server.backend.set_classify(ClassifyDomainResult {
        domain: "tracker.example".into(),
        kind: "tracking".into(),
        category: Some("site_analytics".into()),
        name: Some("Analytics Co".into()),
        source: "trackers_db".into(),
    });
    let body = call(
        &server,
        "propose_exception",
        json!({ "domain": "tracker.example", "reason": "site broken" }),
    )
    .await;
    assert_eq!(harness::error_code(&body), "mcp.tracking_domain_refused");
}

#[tokio::test]
async fn allow_temporarily_allows_functional_without_acknowledge() {
    let server = spawn_write().await;
    server.backend.set_classify(ClassifyDomainResult {
        domain: "cdn.example".into(),
        kind: "functional".into(),
        category: Some("cdn".into()),
        name: Some("CDN".into()),
        source: "trackers_db".into(),
    });
    server.backend.set_allow(Ok(TempAllowResult {
        created_at: "2026-11-02T12:00:00Z".into(),
        expires_at: "2026-11-02T12:05:00Z".into(),
        filter_set_id: "default".into(),
    }));
    let body = call(
        &server,
        "allow_temporarily",
        json!({ "domain": "cdn.example", "duration": "PT5M" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(server.backend.allow_calls(), 1);
}

#[tokio::test]
async fn prompts_list_and_get_expose_clarify_workflows() {
    let server = spawn_read().await;
    let client = reqwest::Client::new();
    let (status, body) = harness::rpc(&client, &server, "prompts/list", None, json!({})).await;
    assert_eq!(status, 200, "{body}");
    let prompts = body["result"]["prompts"].as_array().expect("prompts");
    let names: Vec<&str> = prompts
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"diagnose_block"));
    assert!(names.contains(&"network_health_check"));
    assert!(names.contains(&"temporary_access"));

    let (status, body) = harness::rpc(
        &client,
        &server,
        "prompts/get",
        Some("temporary_access"),
        json!({ "name": "temporary_access" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let blob = body.to_string();
    assert!(
        blob.contains("diagnose") && blob.contains("acknowledge_tracking"),
        "{body}"
    );
}

#[tokio::test]
async fn resources_list_and_read_safe_catalogs() {
    let server = spawn_read().await;
    server.backend.set_alerts(ListAlertsResult {
        active_count: 0,
        items: vec![],
    });
    let client = reqwest::Client::new();
    let (status, body) = harness::rpc(&client, &server, "resources/list", None, json!({})).await;
    assert_eq!(status, 200, "{body}");
    let uris: Vec<&str> = body["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert!(uris.contains(&"dnscraft://status"));
    assert!(uris.contains(&"dnscraft://alerts"));
    assert!(uris.contains(&"dnscraft://filter-lists"));
    assert!(uris.contains(&"dnscraft://policy/map"));

    let (status, body) = harness::rpc(
        &client,
        &server,
        "resources/read",
        Some("dnscraft://alerts"),
        json!({ "uri": "dnscraft://alerts" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let text = body["result"]["contents"][0]["text"]
        .as_str()
        .expect("resource text");
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["active_count"], 0);

    let (status, body) = harness::rpc(
        &client,
        &server,
        "resources/read",
        Some("dnscraft://query-log"),
        json!({ "uri": "dnscraft://query-log" }),
    )
    .await;
    // Unknown resource is a JSON-RPC/params error, not tool content.
    assert!(
        status == 200 && body["error"].is_object()
            || body["result"]["isError"] == true
            || body["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("unknown")),
        "query-log must not be a resource: {body}"
    );
}

#[tokio::test]
async fn v2_read_tools_accept_empty_inventory_calls() {
    let server = spawn_read().await;
    for name in [
        "list_filter_lists",
        "list_filter_sets",
        "list_policy_views",
        "list_resolver_upstreams",
        "list_domain_zones",
        "list_listeners",
        "list_policy_records",
        "list_blocked_services",
    ] {
        let body = call(&server, name, json!({})).await;
        assert_eq!(body["result"]["isError"], false, "{name}: {body}");
    }
}

#[tokio::test]
async fn zone_record_writes_require_write_scope_and_gate() {
    let read_only = harness::spawn_with(write_config(), support::read_token()).await;
    let body = call(
        &read_only,
        "create_zone_record",
        json!({
            "zone_id": "zone-1",
            "name": "www",
            "type": "A",
            "content": "192.0.2.1"
        }),
    )
    .await;
    assert_eq!(
        harness::error_code(&body),
        "control_api.auth.insufficient_scope"
    );

    let gated = harness::spawn_with(read_config(), support::write_token()).await;
    let body = call(&gated, "flush_cache", json!({})).await;
    assert_eq!(harness::error_code(&body), "mcp.write_tools_disabled");
}

#[tokio::test]
async fn flush_cache_rejects_bad_arguments_instead_of_flushing_everything() {
    let server = spawn_write().await;
    // A misspelled scope must not turn into a full flush.
    let body = call(
        &server,
        "flush_cache",
        json!({ "domian": "typo.example.com" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    let body = call(&server, "flush_cache", json!({ "domain": 42 })).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(server.backend.flush_calls(), 0);
}

#[tokio::test]
async fn flush_cache_output_says_only_this_node_was_flushed() {
    let server = spawn_write().await;
    let body = call(&server, "flush_cache", json!({})).await;
    let out = harness::tool_output(&body);
    assert_eq!(out["scope"], "this_node");
    assert!(out["note"].as_str().unwrap().contains("this node"));
}

fn zone_record(content: &str, proxied: bool) -> dnscraft_mcp::dto::ZoneRecord {
    dnscraft_mcp::dto::ZoneRecord {
        id: "r1".into(),
        name: "www.example.com".into(),
        r#type: "A".into(),
        content: content.into(),
        proxied,
        ttl: 300,
    }
}

#[tokio::test]
async fn list_zone_records_keeps_full_content_and_reports_paging() {
    let server = spawn_read().await;
    let long = format!("v=spf1 {}-all", "include:mail.example.net ".repeat(8));
    server
        .backend
        .set_zone_records(vec![zone_record(&long, false)], None);
    let body = call(
        &server,
        "list_zone_records",
        json!({ "zone_id": "z1", "page": 2 }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let out = harness::tool_output(&body);
    assert_eq!(out["records"][0]["content"], long.as_str());
    assert_eq!(out["page"], 2);
    assert_eq!(out["total_count"], 1);
    assert_eq!(out["total_pages"], 3);

    let body = call(
        &server,
        "list_zone_records",
        json!({ "zone_id": "z1", "page": 0 }),
    )
    .await;
    assert_eq!(body["result"]["isError"], true, "{body}");
}

#[tokio::test]
async fn update_zone_record_audits_the_old_value_and_failures() {
    let server = spawn_write().await;
    server
        .backend
        .set_zone_records(vec![], Some(zone_record("192.0.2.1", true)));
    let args = json!({
        "zone_id": "z1",
        "record_id": "r1",
        "name": "www.example.com",
        "type": "A",
        "content": "192.0.2.2"
    });
    let body = call(&server, "update_zone_record", args.clone()).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let audit = server.backend.audits().last().cloned().unwrap();
    assert_eq!(audit.action, "mcp.update_zone_record");
    let before = audit.before.expect("update audits the old value");
    assert_eq!(before["content"], "192.0.2.1");
    assert_eq!(before["proxied"], true);

    server.backend.set_zone_error(BackendError::NotFound {
        what: "record r1".into(),
    });
    let body = call(&server, "update_zone_record", args).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    let audit = server.backend.audits().last().cloned().unwrap();
    assert!(matches!(
        audit.result,
        dnscraft_mcp::dto::AuditResult::Error
    ));
    assert_eq!(audit.error_code.as_deref(), Some("control_api.not_found"));
}

#[tokio::test]
async fn delete_zone_record_audits_the_deleted_value() {
    let server = spawn_write().await;
    server
        .backend
        .set_zone_records(vec![], Some(zone_record("192.0.2.1", false)));
    let body = call(
        &server,
        "delete_zone_record",
        json!({ "zone_id": "z1", "record_id": "r1" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let audit = server.backend.audits().last().cloned().unwrap();
    assert_eq!(audit.action, "mcp.delete_zone_record");
    assert_eq!(
        audit.before.expect("delete audits the old value")["content"],
        "192.0.2.1"
    );
}

#[tokio::test]
async fn set_blocked_service_passes_the_token_as_audit_actor() {
    let server = spawn_write().await;
    let body = call(
        &server,
        "set_blocked_service",
        json!({ "service_id": "youtube", "enabled": true }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let params = server.backend.last_blocked_service().unwrap();
    assert_eq!(params.token_id, support::write_token().token_id);
}

#[tokio::test]
async fn get_domain_stats_names_the_fixed_window_and_rejects_range_arguments() {
    let server = spawn_read().await;
    server.backend.set_domain_stats(json!({
        "domain": "ads.example.com",
        "top_clients": [{ "client": "Kids\u{0007}iPad", "queries": 3 }]
    }));
    let body = call(
        &server,
        "get_domain_stats",
        json!({ "domain": "ads.example.com" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    let out = harness::tool_output(&body);
    assert_eq!(out["period"], "last 7 days");
    assert_eq!(out["top_clients"][0]["client"], "Kids\u{FFFD}iPad");

    let body = call(
        &server,
        "get_domain_stats",
        json!({ "domain": "ads.example.com", "from": "2026-01-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], true, "{body}");
}

#[tokio::test]
async fn inventory_outputs_strip_control_characters() {
    let server = spawn_read().await;
    server.backend.set_alerts(ListAlertsResult {
        active_count: 1,
        items: vec![json!({ "id": "a\u{0001}b" })],
    });
    server
        .backend
        .set_listeners(vec![json!({ "id": "lan\u{0000}udp" })]);
    server.backend.set_policy_records(vec![
        json!({ "name": "host.lan", "rdata": "line1\nline2 é" }),
    ]);
    server
        .backend
        .set_blocked_services(dnscraft_mcp::dto::ListBlockedServicesResult {
            available: true,
            items: vec![json!({ "id": "ins", "name": "Ins\u{0007}ta" })],
        });

    let out = harness::tool_output(&call(&server, "list_alerts", json!({})).await);
    assert_eq!(out["items"][0]["id"], "a\u{FFFD}b");
    let out = harness::tool_output(&call(&server, "list_listeners", json!({})).await);
    assert_eq!(out["listeners"][0]["id"], "lan\u{FFFD}udp");
    let out = harness::tool_output(&call(&server, "list_policy_records", json!({})).await);
    // Policy values may be written back: only control characters change.
    assert_eq!(out["records"][0]["rdata"], "line1\u{FFFD}line2 é");
    assert_eq!(out["records"][0]["name"], "host.lan");
    let out = harness::tool_output(&call(&server, "list_blocked_services", json!({})).await);
    assert_eq!(out["items"][0]["name"], "Ins\u{FFFD}ta");
}

#[tokio::test]
async fn get_stats_reports_null_dnssec_for_rollup_windows() {
    let server = spawn_read().await;
    server.backend.set_stats(Ok(dnscraft_mcp::dto::StatsResult {
        dnssec: None,
        ..Default::default()
    }));
    let body = call(&server, "get_stats", json!({})).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert!(harness::tool_output(&body)["dnssec"].is_null());
}
