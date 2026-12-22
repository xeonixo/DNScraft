//! Shared test backend.
//!
//! An in-memory [`McpBackend`] whose success/error responses and blocking
//! behaviour are configurable per test. It never touches the network.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dnscraft_mcp::McpConfig;
use dnscraft_mcp::backend::{BackendError, McpBackend};
use dnscraft_mcp::dto::{
    AddRuleParams, AddRuleResult, AuditEntry, CancelTempAllowParams, CancelTempAllowResult,
    ClassifyDomainResult, ClientInfo, ClientListParams, ClientListResult, DeletePolicyRecordParams,
    DeletePolicyRecordResult, DeleteZoneRecordParams, DeleteZoneRecordResult, DomainStatsParams,
    ExplainBlockResult, FlushCacheParams, FlushCacheResult, ListAlertsResult,
    ListBlockedServicesResult, ListDomainZonesResult, ListFilterListsResult, ListFilterSetsResult,
    ListListenersResult, ListMcpProposalsResult, ListPolicyRecordsResult, ListPolicyViewsResult,
    ListResolverUpstreamsResult, ListRulesParams, ListRulesResult, ListZoneRecordsResult,
    McpRuleInfo, NodeStatus, PauseInfo, PauseParams, PauseResult, ProposeExceptionParams,
    ProposeExceptionResult, QType, QueryDetail, QueryLogEntry, QueryLogResult, QueryLogSearch,
    RemoveRuleParams, RemoveRuleResult, ResolveClientParams, ResumeResult, SetBlockedServiceParams,
    SetBlockedServiceResult, StatsParams, StatsResult, StatsTimeseriesParams, TempAllowInfo,
    TempAllowParams, TempAllowResult, TestQueryParams, TestQueryResult, TokenInfo, TokenScope,
    UpsertPolicyRecordParams, UpsertPolicyRecordResult, UpstreamStatusItem, ZoneRecord,
    ZoneRecordWriteParams, ZoneRecordWriteResult,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Notify;

fn slot<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether `timestamp` is after the mock's `now`.
fn active_after(timestamp: &str, now: &str) -> bool {
    match (
        OffsetDateTime::parse(timestamp, &Rfc3339),
        OffsetDateTime::parse(now, &Rfc3339),
    ) {
        (Ok(timestamp), Ok(now)) => timestamp > now,
        _ => false,
    }
}

/// One paginated page.
struct Page<T> {
    items: Vec<T>,
    has_more: bool,
    next_offset: Option<u32>,
}

fn paginate<T: Clone>(items: &[T], offset: u32, limit: u32) -> Page<T> {
    let page: Vec<T> = items
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .cloned()
        .collect();
    let next = offset.saturating_add(page.len() as u32);
    let has_more = (next as usize) < items.len();
    Page {
        items: page,
        has_more,
        next_offset: has_more.then_some(next),
    }
}

/// Configurable in-memory backend.
#[derive(Default)]
pub struct MockBackend {
    status: Mutex<Option<Result<NodeStatus, BackendError>>>,
    token: Mutex<Option<Result<TokenInfo, BackendError>>>,
    /// Per-secret results keyed by the raw bearer token, checked first.
    tokens_by_secret: Mutex<HashMap<String, TokenInfo>>,
    status_delay: Mutex<Option<Arc<Notify>>>,
    /// Number of `get_status` calls started.
    pub status_calls: AtomicUsize,
    /// Number of `get_status` calls still running.
    status_active: AtomicUsize,
    /// Number of `validate_token` calls.
    pub token_calls: AtomicUsize,
    query_rows: Mutex<Vec<QueryLogEntry>>,
    query_log_error: Mutex<Option<BackendError>>,
    /// Parameters of the most recent `search_query_log` call.
    pub last_search: Mutex<Option<QueryLogSearch>>,
    /// Number of `search_query_log` calls.
    pub search_calls: AtomicUsize,
    query_detail: Mutex<Option<Result<QueryDetail, BackendError>>>,
    /// Id of the most recent `get_query` call.
    pub last_query_id: Mutex<Option<String>>,
    explain_result: Mutex<Option<Result<ExplainBlockResult, BackendError>>>,
    /// Arguments of the most recent `explain_block` call.
    pub last_explain: Mutex<Option<(String, Option<String>, QType)>>,
    test_query_result: Mutex<Option<Result<TestQueryResult, BackendError>>>,
    /// Parameters of the most recent `test_query` call.
    pub last_test_query: Mutex<Option<TestQueryParams>>,
    stats_result: Mutex<Option<Result<StatsResult, BackendError>>>,
    /// Parameters of the most recent `get_stats` call.
    pub last_stats: Mutex<Option<StatsParams>>,
    client_rows: Mutex<Vec<ClientInfo>>,
    client_error: Mutex<Option<BackendError>>,
    /// Parameters of the most recent `list_clients` call.
    pub last_clients: Mutex<Option<ClientListParams>>,
    rules_filter_set: Mutex<String>,
    rules_rules: Mutex<Vec<McpRuleInfo>>,
    rules_allows: Mutex<Vec<TempAllowInfo>>,
    rules_pauses: Mutex<Vec<PauseInfo>>,
    rules_now: Mutex<String>,
    rules_error: Mutex<Option<BackendError>>,
    /// Parameters of the most recent `list_mcp_rules` call.
    pub last_rules: Mutex<Option<ListRulesParams>>,
    allow_result: Mutex<Option<Result<TempAllowResult, BackendError>>>,
    /// Parameters of the most recent `allow_temporarily` call.
    pub last_allow: Mutex<Option<TempAllowParams>>,
    /// Number of `allow_temporarily` calls.
    pub allow_calls: AtomicUsize,
    add_result: Mutex<Option<Result<AddRuleResult, BackendError>>>,
    /// Parameters of the most recent `add_custom_rule` call.
    pub last_add: Mutex<Option<AddRuleParams>>,
    /// Number of `add_custom_rule` calls.
    pub add_calls: AtomicUsize,
    find_result: Mutex<Option<Result<Option<McpRuleInfo>, BackendError>>>,
    /// Arguments of the most recent `find_mcp_rule` call.
    pub last_find: Mutex<Option<(String, Option<String>)>>,
    /// Number of `find_mcp_rule` calls.
    pub find_calls: AtomicUsize,
    remove_result: Mutex<Option<Result<RemoveRuleResult, BackendError>>>,
    /// Parameters of the most recent `remove_custom_rule` call.
    pub last_remove: Mutex<Option<RemoveRuleParams>>,
    /// Number of `remove_custom_rule` calls.
    pub remove_calls: AtomicUsize,
    pause_result: Mutex<Option<Result<PauseResult, BackendError>>>,
    /// Parameters of the most recent `pause_filter_set` call.
    pub last_pause: Mutex<Option<PauseParams>>,
    /// Number of `pause_filter_set` calls.
    pub pause_calls: AtomicUsize,
    resume_result: Mutex<Option<Result<ResumeResult, BackendError>>>,
    /// Arguments of the most recent `resume_filter_set` call.
    pub last_resume: Mutex<Option<Option<String>>>,
    /// Number of `resume_filter_set` calls.
    pub resume_calls: AtomicUsize,
    audits: Mutex<Vec<AuditEntry>>,
    audit_error: Mutex<Option<BackendError>>,
    classify_result: Mutex<Option<ClassifyDomainResult>>,
    alerts_result: Mutex<Option<ListAlertsResult>>,
    resolve_error: Mutex<Option<BackendError>>,
    cancel_result: Mutex<Option<Result<CancelTempAllowResult, BackendError>>>,
    /// Most recent `cancel_temporary_allow` params.
    pub last_cancel: Mutex<Option<CancelTempAllowParams>>,
    /// Number of `cancel_temporary_allow` calls.
    pub cancel_calls: AtomicUsize,
    flush_result: Mutex<Option<Result<FlushCacheResult, BackendError>>>,
    /// Most recent `flush_cache` params.
    pub last_flush: Mutex<Option<FlushCacheParams>>,
    /// Number of `flush_cache` calls.
    pub flush_calls: AtomicUsize,
    /// Most recent `set_blocked_service` params.
    pub last_blocked_service: Mutex<Option<SetBlockedServiceParams>>,
    blocked_services: Mutex<ListBlockedServicesResult>,
    proposals: Mutex<ListMcpProposalsResult>,
    query_timed_out: Mutex<bool>,
    zone_records: Mutex<Vec<ZoneRecord>>,
    /// Record returned as `before` by update/delete.
    zone_before: Mutex<Option<ZoneRecord>>,
    /// Error returned by create/update/delete when set.
    zone_error: Mutex<Option<BackendError>>,
    domain_stats: Mutex<Value>,
    listeners: Mutex<Vec<Value>>,
    policy_records: Mutex<Vec<Value>>,
    upstreams: Mutex<Vec<UpstreamStatusItem>>,
}

/// Decrements the active counter even when the tool future is cancelled.
struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl MockBackend {
    /// A backend that accepts `token` and returns `status`.
    pub fn new(status: NodeStatus, token: TokenInfo) -> Self {
        let backend = Self::default();
        backend.set_status(Ok(status));
        backend.set_token(Ok(token));
        backend
    }

    /// Set the `get_status` result.
    pub fn set_status(&self, value: Result<NodeStatus, BackendError>) {
        if let Ok(mut slot) = self.status.lock() {
            *slot = Some(value);
        }
    }

    /// Set the `validate_token` result.
    pub fn set_token(&self, value: Result<TokenInfo, BackendError>) {
        if let Ok(mut slot) = self.token.lock() {
            *slot = Some(value);
        }
    }

    /// Answer `validate_token` for one raw bearer secret.
    pub fn set_token_for(&self, secret: &str, info: TokenInfo) {
        slot(&self.tokens_by_secret).insert(secret.to_owned(), info);
    }

    /// Wake one waiting `get_status` (a `Notify` stores at most one permit).
    pub fn release_status(&self) {
        if let Some(gate) = self.delay() {
            gate.notify_one();
        }
    }

    /// Make `get_status` wait on `gate` before returning.
    pub fn delay_status_until(&self, gate: Arc<Notify>) {
        if let Ok(mut slot) = self.status_delay.lock() {
            *slot = Some(gate);
        }
    }

    /// Number of `get_status` calls currently running (cancellation drops this).
    pub fn active_status_calls(&self) -> usize {
        self.status_active.load(Ordering::SeqCst)
    }

    /// Seed the rows returned by `search_query_log` (paginated by the mock).
    pub fn set_query_log(&self, rows: Vec<QueryLogEntry>) {
        *slot(&self.query_rows) = rows;
    }

    /// Make `search_query_log` fail with `error`.
    pub fn set_query_log_error(&self, error: BackendError) {
        *slot(&self.query_log_error) = Some(error);
    }

    /// Set the `get_query` result.
    pub fn set_query_detail(&self, value: Result<QueryDetail, BackendError>) {
        *slot(&self.query_detail) = Some(value);
    }

    /// Parameters of the most recent `search_query_log` call.
    pub fn last_search(&self) -> Option<QueryLogSearch> {
        slot(&self.last_search).clone()
    }

    /// Id of the most recent `get_query` call.
    pub fn last_query_id(&self) -> Option<String> {
        slot(&self.last_query_id).clone()
    }

    /// Set the `explain_block` result.
    pub fn set_explain(&self, value: Result<ExplainBlockResult, BackendError>) {
        *slot(&self.explain_result) = Some(value);
    }

    /// Seed the blocked-services catalog returned by `list_blocked_services`.
    pub fn set_blocked_services(&self, value: ListBlockedServicesResult) {
        *slot(&self.blocked_services) = value;
    }

    /// Seed pending MCP proposals.
    /// Marks the next query-log searches as timed out.
    pub fn set_query_timed_out(&self, value: bool) {
        *slot(&self.query_timed_out) = value;
    }

    /// Records returned by `list_zone_records`, plus the `before` returned by writes.
    pub fn set_zone_records(&self, rows: Vec<ZoneRecord>, before: Option<ZoneRecord>) {
        *slot(&self.zone_records) = rows;
        *slot(&self.zone_before) = before;
    }

    /// Makes create/update/delete of zone records fail with `error`.
    pub fn set_zone_error(&self, error: BackendError) {
        *slot(&self.zone_error) = Some(error);
    }

    pub fn set_domain_stats(&self, value: Value) {
        *slot(&self.domain_stats) = value;
    }

    pub fn set_listeners(&self, rows: Vec<Value>) {
        *slot(&self.listeners) = rows;
    }

    pub fn set_upstreams(&self, rows: Vec<UpstreamStatusItem>) {
        *slot(&self.upstreams) = rows;
    }

    pub fn set_policy_records(&self, rows: Vec<Value>) {
        *slot(&self.policy_records) = rows;
    }

    pub fn set_proposals(&self, value: ListMcpProposalsResult) {
        *slot(&self.proposals) = value;
    }

    /// Arguments of the most recent `explain_block` call.
    pub fn last_explain(&self) -> Option<(String, Option<String>, QType)> {
        slot(&self.last_explain).clone()
    }

    /// Set the `test_query` result.
    pub fn set_test_query(&self, value: Result<TestQueryResult, BackendError>) {
        *slot(&self.test_query_result) = Some(value);
    }

    /// Parameters of the most recent `test_query` call.
    pub fn last_test_query(&self) -> Option<TestQueryParams> {
        slot(&self.last_test_query).clone()
    }

    /// Set the `get_stats` result.
    pub fn set_stats(&self, value: Result<StatsResult, BackendError>) {
        *slot(&self.stats_result) = Some(value);
    }

    /// Parameters of the most recent `get_stats` call.
    pub fn last_stats(&self) -> Option<StatsParams> {
        slot(&self.last_stats).clone()
    }

    /// Seed the rows returned by `list_clients` (paginated by the mock).
    pub fn set_clients(&self, rows: Vec<ClientInfo>) {
        *slot(&self.client_rows) = rows;
    }

    /// Make `list_clients` fail with `error`.
    pub fn set_clients_error(&self, error: BackendError) {
        *slot(&self.client_error) = Some(error);
    }

    /// Parameters of the most recent `list_clients` call.
    pub fn last_clients(&self) -> Option<ClientListParams> {
        slot(&self.last_clients).clone()
    }

    /// Seed the MCP-managed entries the mock can return.
    pub fn set_rules(
        &self,
        filter_set_id: &str,
        rules: Vec<McpRuleInfo>,
        allows: Vec<TempAllowInfo>,
        pauses: Vec<PauseInfo>,
    ) {
        *slot(&self.rules_filter_set) = filter_set_id.to_owned();
        *slot(&self.rules_rules) = rules;
        *slot(&self.rules_allows) = allows;
        *slot(&self.rules_pauses) = pauses;
    }

    /// Set the instant used to drop expired MCP-managed entries.
    pub fn set_rules_now(&self, now: &str) {
        *slot(&self.rules_now) = now.to_owned();
    }

    /// Make `list_mcp_rules` fail with `error`.
    pub fn set_rules_error(&self, error: BackendError) {
        *slot(&self.rules_error) = Some(error);
    }

    /// Parameters of the most recent `list_mcp_rules` call.
    pub fn last_rules(&self) -> Option<ListRulesParams> {
        slot(&self.last_rules).clone()
    }

    /// Set the `allow_temporarily` result.
    pub fn set_allow(&self, value: Result<TempAllowResult, BackendError>) {
        *slot(&self.allow_result) = Some(value);
    }

    /// Parameters of the most recent `allow_temporarily` call.
    pub fn last_allow(&self) -> Option<TempAllowParams> {
        slot(&self.last_allow).clone()
    }

    /// Number of `allow_temporarily` calls.
    pub fn allow_calls(&self) -> usize {
        self.allow_calls.load(Ordering::SeqCst)
    }

    /// Set the `add_custom_rule` result.
    pub fn set_add(&self, value: Result<AddRuleResult, BackendError>) {
        *slot(&self.add_result) = Some(value);
    }

    /// Parameters of the most recent `add_custom_rule` call.
    pub fn last_add(&self) -> Option<AddRuleParams> {
        slot(&self.last_add).clone()
    }

    /// Number of `add_custom_rule` calls.
    pub fn add_calls(&self) -> usize {
        self.add_calls.load(Ordering::SeqCst)
    }

    /// Set the `find_mcp_rule` result.
    pub fn set_find(&self, value: Result<Option<McpRuleInfo>, BackendError>) {
        *slot(&self.find_result) = Some(value);
    }

    /// Arguments of the most recent `find_mcp_rule` call.
    pub fn last_find(&self) -> Option<(String, Option<String>)> {
        slot(&self.last_find).clone()
    }

    /// Number of `find_mcp_rule` calls.
    pub fn find_calls(&self) -> usize {
        self.find_calls.load(Ordering::SeqCst)
    }

    /// Set the `remove_custom_rule` result.
    pub fn set_remove(&self, value: Result<RemoveRuleResult, BackendError>) {
        *slot(&self.remove_result) = Some(value);
    }

    /// Parameters of the most recent `remove_custom_rule` call.
    pub fn last_remove(&self) -> Option<RemoveRuleParams> {
        slot(&self.last_remove).clone()
    }

    /// Number of `remove_custom_rule` calls.
    pub fn remove_calls(&self) -> usize {
        self.remove_calls.load(Ordering::SeqCst)
    }

    /// Set the `pause_filter_set` result.
    pub fn set_pause(&self, value: Result<PauseResult, BackendError>) {
        *slot(&self.pause_result) = Some(value);
    }

    /// Parameters of the most recent `pause_filter_set` call.
    pub fn last_pause(&self) -> Option<PauseParams> {
        slot(&self.last_pause).clone()
    }

    /// Number of `pause_filter_set` calls.
    pub fn pause_calls(&self) -> usize {
        self.pause_calls.load(Ordering::SeqCst)
    }

    /// Set the `resume_filter_set` result.
    pub fn set_resume(&self, value: Result<ResumeResult, BackendError>) {
        *slot(&self.resume_result) = Some(value);
    }

    /// Arguments of the most recent `resume_filter_set` call.
    pub fn last_resume(&self) -> Option<Option<String>> {
        slot(&self.last_resume).clone()
    }

    /// Number of `resume_filter_set` calls.
    pub fn resume_calls(&self) -> usize {
        self.resume_calls.load(Ordering::SeqCst)
    }

    /// Audit entries recorded so far.
    pub fn audits(&self) -> Vec<AuditEntry> {
        slot(&self.audits).clone()
    }

    /// Make `record_audit` fail with `error`.
    /// Set the next `classify_domain` result (defaults to `unknown` / `none`).
    pub fn set_classify(&self, value: ClassifyDomainResult) {
        *slot(&self.classify_result) = Some(value);
    }

    /// Set the `list_alerts` payload.
    pub fn set_alerts(&self, value: ListAlertsResult) {
        *slot(&self.alerts_result) = Some(value);
    }

    /// Force `resolve_client` to fail with a coded error (e.g. ambiguous).
    pub fn set_resolve_error(&self, error: BackendError) {
        *slot(&self.resolve_error) = Some(error);
    }

    /// Set the `cancel_temporary_allow` result.
    pub fn set_cancel(&self, value: Result<CancelTempAllowResult, BackendError>) {
        *slot(&self.cancel_result) = Some(value);
    }

    /// Number of `cancel_temporary_allow` calls.
    pub fn cancel_calls(&self) -> usize {
        self.cancel_calls.load(Ordering::SeqCst)
    }

    /// Set the `flush_cache` result.
    pub fn set_flush(&self, value: Result<FlushCacheResult, BackendError>) {
        *slot(&self.flush_result) = Some(value);
    }

    /// Number of `flush_cache` calls.
    pub fn flush_calls(&self) -> usize {
        self.flush_calls.load(Ordering::SeqCst)
    }

    /// Most recent `set_blocked_service` params.
    pub fn last_blocked_service(&self) -> Option<SetBlockedServiceParams> {
        slot(&self.last_blocked_service).clone()
    }

    pub fn set_audit_error(&self, error: BackendError) {
        *slot(&self.audit_error) = Some(error);
    }

    fn status_result(&self) -> Result<NodeStatus, BackendError> {
        match self.status.lock() {
            Ok(slot) => slot.clone().unwrap_or_else(|| Ok(NodeStatus::default())),
            Err(poisoned) => poisoned
                .into_inner()
                .clone()
                .unwrap_or_else(|| Ok(NodeStatus::default())),
        }
    }

    fn token_result(&self) -> Result<TokenInfo, BackendError> {
        match self.token.lock() {
            Ok(slot) => slot.clone().unwrap_or_else(|| {
                Ok(TokenInfo {
                    token_id: "tok-test".into(),
                    scope: TokenScope::McpWrite,
                    actor_id: "actor-test".into(),
                })
            }),
            Err(poisoned) => poisoned.into_inner().clone().unwrap_or_else(|| {
                Ok(TokenInfo {
                    token_id: "tok-test".into(),
                    scope: TokenScope::McpWrite,
                    actor_id: "actor-test".into(),
                })
            }),
        }
    }

    fn delay(&self) -> Option<Arc<Notify>> {
        match self.status_delay.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

#[async_trait::async_trait]
impl McpBackend for MockBackend {
    async fn validate_token(&self, token: &str) -> Result<TokenInfo, BackendError> {
        self.token_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(info) = slot(&self.tokens_by_secret).get(token) {
            return Ok(info.clone());
        }
        self.token_result()
    }

    async fn search_query_log(
        &self,
        params: QueryLogSearch,
    ) -> Result<QueryLogResult, BackendError> {
        *slot(&self.last_search) = Some(params.clone());
        self.search_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = slot(&self.query_log_error).clone() {
            return Err(error);
        }
        let rows = slot(&self.query_rows);
        let queries: Vec<QueryLogEntry> = rows
            .iter()
            .skip(params.offset as usize)
            .take(params.limit as usize)
            .cloned()
            .collect();
        let next = params.offset.saturating_add(queries.len() as u32);
        let has_more = (next as usize) < rows.len();
        Ok(QueryLogResult {
            queries,
            has_more,
            next_offset: has_more.then_some(next),
            timed_out: *slot(&self.query_timed_out),
        })
    }

    async fn get_query(&self, id: &str) -> Result<QueryDetail, BackendError> {
        *slot(&self.last_query_id) = Some(id.to_owned());
        slot(&self.query_detail)
            .clone()
            .unwrap_or_else(|| Ok(QueryDetail::default()))
    }

    async fn explain_block(
        &self,
        domain: &str,
        profile_id: Option<&str>,
        qtype: QType,
    ) -> Result<ExplainBlockResult, BackendError> {
        *slot(&self.last_explain) = Some((domain.to_owned(), profile_id.map(str::to_owned), qtype));
        slot(&self.explain_result)
            .clone()
            .unwrap_or_else(|| Ok(ExplainBlockResult::default()))
    }

    async fn test_query(&self, params: TestQueryParams) -> Result<TestQueryResult, BackendError> {
        *slot(&self.last_test_query) = Some(params);
        slot(&self.test_query_result)
            .clone()
            .unwrap_or_else(|| Ok(TestQueryResult::default()))
    }

    async fn get_stats(&self, params: StatsParams) -> Result<StatsResult, BackendError> {
        *slot(&self.last_stats) = Some(params);
        slot(&self.stats_result)
            .clone()
            .unwrap_or_else(|| Ok(StatsResult::default()))
    }

    async fn list_clients(
        &self,
        params: ClientListParams,
    ) -> Result<ClientListResult, BackendError> {
        *slot(&self.last_clients) = Some(params.clone());
        if let Some(error) = slot(&self.client_error).clone() {
            return Err(error);
        }
        let rows = slot(&self.client_rows);
        let clients: Vec<ClientInfo> = rows
            .iter()
            .skip(params.offset as usize)
            .take(params.limit as usize)
            .cloned()
            .collect();
        let next = params.offset.saturating_add(clients.len() as u32);
        let has_more = (next as usize) < rows.len();
        Ok(ClientListResult {
            clients,
            has_more,
            next_offset: has_more.then_some(next),
        })
    }

    async fn get_status(&self) -> Result<NodeStatus, BackendError> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        self.status_active.fetch_add(1, Ordering::SeqCst);
        let _guard = ActiveGuard(&self.status_active);
        if let Some(gate) = self.delay() {
            gate.notified().await;
        }
        self.status_result()
    }

    async fn list_mcp_rules(
        &self,
        params: ListRulesParams,
    ) -> Result<ListRulesResult, BackendError> {
        *slot(&self.last_rules) = Some(params.clone());
        if let Some(error) = slot(&self.rules_error).clone() {
            return Err(error);
        }
        let now = slot(&self.rules_now).clone();
        let now = if now.is_empty() {
            "2026-10-26T12:00:00Z".to_owned()
        } else {
            now
        };
        let filter_set_id = slot(&self.rules_filter_set).clone();
        let mut result = ListRulesResult {
            filter_set_id,
            kind: params.kind.clone(),
            ..ListRulesResult::default()
        };
        match params.kind.as_str() {
            "temporary_allows" => {
                let allows: Vec<TempAllowInfo> = slot(&self.rules_allows)
                    .iter()
                    .filter(|allow| active_after(&allow.expires_at, &now))
                    .cloned()
                    .collect();
                let page = paginate(&allows, params.offset, params.limit);
                result.temporary_allows = page.items;
                result.has_more = page.has_more;
                result.next_offset = page.next_offset;
            }
            "pauses" => {
                let pauses: Vec<PauseInfo> = slot(&self.rules_pauses)
                    .iter()
                    .filter(|pause| active_after(&pause.paused_until, &now))
                    .cloned()
                    .collect();
                let page = paginate(&pauses, params.offset, params.limit);
                result.pauses = page.items;
                result.has_more = page.has_more;
                result.next_offset = page.next_offset;
            }
            _ => {
                let rules: Vec<McpRuleInfo> = slot(&self.rules_rules)
                    .iter()
                    .filter(|rule| active_after(&rule.expires_at, &now))
                    .cloned()
                    .collect();
                let page = paginate(&rules, params.offset, params.limit);
                result.rules = page.items;
                result.has_more = page.has_more;
                result.next_offset = page.next_offset;
            }
        }
        Ok(result)
    }

    async fn allow_temporarily(
        &self,
        params: TempAllowParams,
    ) -> Result<TempAllowResult, BackendError> {
        *slot(&self.last_allow) = Some(params);
        self.allow_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.allow_result)
            .clone()
            .unwrap_or_else(|| Ok(TempAllowResult::default()))
    }

    async fn add_custom_rule(&self, params: AddRuleParams) -> Result<AddRuleResult, BackendError> {
        *slot(&self.last_add) = Some(params);
        self.add_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.add_result)
            .clone()
            .unwrap_or_else(|| Ok(AddRuleResult::default()))
    }

    async fn propose_exception(
        &self,
        _params: ProposeExceptionParams,
    ) -> Result<ProposeExceptionResult, BackendError> {
        Ok(ProposeExceptionResult::default())
    }

    async fn find_mcp_rule(
        &self,
        domain: &str,
        filter_set_id: Option<&str>,
    ) -> Result<Option<McpRuleInfo>, BackendError> {
        *slot(&self.last_find) = Some((domain.to_owned(), filter_set_id.map(str::to_owned)));
        self.find_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.find_result).clone().unwrap_or(Ok(None))
    }

    async fn remove_custom_rule(
        &self,
        params: RemoveRuleParams,
    ) -> Result<RemoveRuleResult, BackendError> {
        *slot(&self.last_remove) = Some(params);
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.remove_result)
            .clone()
            .unwrap_or_else(|| Ok(RemoveRuleResult::default()))
    }

    async fn pause_filter_set(&self, params: PauseParams) -> Result<PauseResult, BackendError> {
        *slot(&self.last_pause) = Some(params);
        self.pause_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.pause_result)
            .clone()
            .unwrap_or_else(|| Ok(PauseResult::default()))
    }

    async fn resume_filter_set(
        &self,
        filter_set_id: Option<&str>,
    ) -> Result<ResumeResult, BackendError> {
        *slot(&self.last_resume) = Some(filter_set_id.map(str::to_owned));
        self.resume_calls.fetch_add(1, Ordering::SeqCst);
        slot(&self.resume_result)
            .clone()
            .unwrap_or_else(|| Ok(ResumeResult::default()))
    }

    async fn classify_domain(&self, domain: &str) -> Result<ClassifyDomainResult, BackendError> {
        if let Some(mut result) = slot(&self.classify_result).clone() {
            if result.domain.is_empty() {
                result.domain = domain.to_owned();
            }
            return Ok(result);
        }
        Ok(ClassifyDomainResult {
            domain: domain.to_owned(),
            kind: "unknown".into(),
            source: "none".into(),
            ..Default::default()
        })
    }

    async fn list_alerts(&self) -> Result<ListAlertsResult, BackendError> {
        Ok(slot(&self.alerts_result).clone().unwrap_or_default())
    }

    async fn list_filter_lists(&self) -> Result<ListFilterListsResult, BackendError> {
        Ok(ListFilterListsResult::default())
    }

    async fn list_filter_sets(&self) -> Result<ListFilterSetsResult, BackendError> {
        Ok(ListFilterSetsResult::default())
    }

    async fn list_policy_views(&self) -> Result<ListPolicyViewsResult, BackendError> {
        Ok(ListPolicyViewsResult::default())
    }

    async fn list_resolver_upstreams(&self) -> Result<ListResolverUpstreamsResult, BackendError> {
        Ok(ListResolverUpstreamsResult {
            items: slot(&self.upstreams).clone(),
        })
    }

    async fn list_blocked_services(
        &self,
        _locale: Option<&str>,
    ) -> Result<ListBlockedServicesResult, BackendError> {
        Ok(slot(&self.blocked_services).clone())
    }

    async fn list_mcp_proposals(&self) -> Result<ListMcpProposalsResult, BackendError> {
        Ok(slot(&self.proposals).clone())
    }

    async fn list_domain_zones(&self) -> Result<ListDomainZonesResult, BackendError> {
        Ok(ListDomainZonesResult::default())
    }

    async fn list_zone_records(
        &self,
        zone_id: &str,
        page: u32,
    ) -> Result<ListZoneRecordsResult, BackendError> {
        let records = slot(&self.zone_records).clone();
        Ok(ListZoneRecordsResult {
            zone_id: zone_id.to_owned(),
            total_count: records.len() as u32,
            records,
            page,
            total_pages: 3,
        })
    }

    async fn list_listeners(&self) -> Result<ListListenersResult, BackendError> {
        Ok(ListListenersResult {
            listeners: slot(&self.listeners).clone(),
        })
    }

    async fn list_policy_records(&self) -> Result<ListPolicyRecordsResult, BackendError> {
        Ok(ListPolicyRecordsResult {
            records: slot(&self.policy_records).clone(),
        })
    }

    async fn upsert_policy_record(
        &self,
        params: UpsertPolicyRecordParams,
    ) -> Result<UpsertPolicyRecordResult, BackendError> {
        Ok(UpsertPolicyRecordResult {
            version: 1,
            record: json!({
                "name": params.name,
                "type": params.r#type,
                "ttl": params.ttl.unwrap_or(60),
                "rdata": params.rdata,
                "overrides": params.overrides.unwrap_or_default(),
                "comment": params.comment.unwrap_or_default(),
                "tags": params.tags.unwrap_or_default(),
            }),
        })
    }

    async fn delete_policy_record(
        &self,
        params: DeletePolicyRecordParams,
    ) -> Result<DeletePolicyRecordResult, BackendError> {
        Ok(DeletePolicyRecordResult {
            deleted: true,
            version: 1,
            name: params.name,
            r#type: params.r#type,
        })
    }

    async fn get_domain_stats(&self, _params: DomainStatsParams) -> Result<Value, BackendError> {
        Ok(slot(&self.domain_stats).clone())
    }

    async fn get_stats_timeseries(
        &self,
        _params: StatsTimeseriesParams,
    ) -> Result<Value, BackendError> {
        Ok(json!({ "buckets": [] }))
    }

    async fn resolve_client(
        &self,
        params: ResolveClientParams,
    ) -> Result<ClientListResult, BackendError> {
        if let Some(error) = slot(&self.resolve_error).clone() {
            return Err(error);
        }
        let query = params.query.trim();
        let matches: Vec<ClientInfo> = slot(&self.client_rows)
            .iter()
            .filter(|client| {
                client.display_name.eq_ignore_ascii_case(query)
                    || client.addresses.iter().any(|addr| addr == query)
            })
            .cloned()
            .collect();
        if matches.len() > 1 {
            return Err(BackendError::Coded {
                code: "mcp.ambiguous_client".into(),
                params: Some(json!({
                    "query": query,
                    "candidates": matches.iter().map(|c| json!({
                        "id": c.id,
                        "display_name": c.display_name,
                    })).collect::<Vec<_>>(),
                })),
            });
        }
        Ok(ClientListResult {
            clients: matches,
            has_more: false,
            next_offset: None,
        })
    }

    async fn cancel_temporary_allow(
        &self,
        params: CancelTempAllowParams,
    ) -> Result<CancelTempAllowResult, BackendError> {
        *slot(&self.last_cancel) = Some(params.clone());
        self.cancel_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(result) = slot(&self.cancel_result).clone() {
            return result;
        }
        Ok(CancelTempAllowResult {
            removed: true,
            filter_set_id: params.filter_set_id.unwrap_or_else(|| "default".into()),
        })
    }

    async fn flush_cache(
        &self,
        params: FlushCacheParams,
    ) -> Result<FlushCacheResult, BackendError> {
        *slot(&self.last_flush) = Some(params.clone());
        self.flush_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(result) = slot(&self.flush_result).clone() {
            return result;
        }
        Ok(FlushCacheResult {
            flushed: true,
            domain: params.domain,
        })
    }

    async fn set_blocked_service(
        &self,
        params: SetBlockedServiceParams,
    ) -> Result<SetBlockedServiceResult, BackendError> {
        *slot(&self.last_blocked_service) = Some(params.clone());
        Ok(SetBlockedServiceResult {
            service_id: params.service_id,
            filter_set_id: params.filter_set_id.unwrap_or_else(|| "default".into()),
            enabled: params.enabled,
            ..Default::default()
        })
    }

    async fn create_zone_record(
        &self,
        params: ZoneRecordWriteParams,
    ) -> Result<ZoneRecordWriteResult, BackendError> {
        if let Some(error) = slot(&self.zone_error).clone() {
            return Err(error);
        }
        Ok(ZoneRecordWriteResult {
            zone_id: params.zone_id,
            ..Default::default()
        })
    }

    async fn update_zone_record(
        &self,
        params: ZoneRecordWriteParams,
    ) -> Result<ZoneRecordWriteResult, BackendError> {
        if let Some(error) = slot(&self.zone_error).clone() {
            return Err(error);
        }
        Ok(ZoneRecordWriteResult {
            zone_id: params.zone_id,
            before: slot(&self.zone_before).clone(),
            ..Default::default()
        })
    }

    async fn delete_zone_record(
        &self,
        params: DeleteZoneRecordParams,
    ) -> Result<DeleteZoneRecordResult, BackendError> {
        if let Some(error) = slot(&self.zone_error).clone() {
            return Err(error);
        }
        Ok(DeleteZoneRecordResult {
            deleted: true,
            zone_id: params.zone_id,
            record_id: params.record_id,
            before: slot(&self.zone_before).clone(),
        })
    }

    async fn record_audit(&self, entry: AuditEntry) -> Result<(), BackendError> {
        if let Some(error) = slot(&self.audit_error).clone() {
            return Err(error);
        }
        slot(&self.audits).push(entry);
        Ok(())
    }
}

/// Raise every rate limit to its maximum.
///
/// Tests that are not about rate limiting issue bursts far above the
/// production defaults; the dedicated rate-limit tests configure low rates.
pub fn high_rate_config(mut config: McpConfig) -> McpConfig {
    let max = dnscraft_mcp::config::MAX_PER_SECOND;
    config.read_per_second = max;
    config.write_per_second = max;
    config.auth_per_second = max;
    config
}

/// A write-scope token used by most tests.
pub fn write_token() -> TokenInfo {
    TokenInfo {
        token_id: "tok-write".into(),
        scope: TokenScope::McpWrite,
        actor_id: "actor".into(),
    }
}

/// A read-scope token.
pub fn read_token() -> TokenInfo {
    TokenInfo {
        token_id: "tok-read".into(),
        scope: TokenScope::McpRead,
        actor_id: "actor".into(),
    }
}

/// Real-HTTP harness shared by the read-tool tests.
pub mod harness {
    use std::net::SocketAddr;
    use std::sync::{Arc, Once};

    use axum::Router;
    use dnscraft_mcp::{McpConfig, TokenInfo};
    use serde_json::{Value, json};

    use super::MockBackend;

    /// Protocol revision sent by every request.
    pub const VERSION: &str = "2026-07-28";
    /// Raw bearer token used by every request.
    pub const TOKEN: &str = "test-token";

    fn install_crypto() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    /// A running server and its backend.
    pub struct TestServer {
        /// Endpoint URL.
        pub url: String,
        /// The shared mock backend.
        pub backend: Arc<MockBackend>,
    }

    /// Spawn a server with `config` that accepts `token`.
    pub async fn spawn_with(config: McpConfig, token: TokenInfo) -> TestServer {
        install_crypto();
        let backend = Arc::new(MockBackend::default());
        backend.set_token(Ok(token));
        let router =
            Router::new().nest_service("/mcp/v1", dnscraft_mcp::service(backend.clone(), config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        TestServer {
            url: format!("http://{address}/mcp/v1"),
            backend,
        }
    }

    /// Spawn a default-config server with a read-scope token.
    pub async fn spawn(config: McpConfig) -> TestServer {
        spawn_with(config, super::read_token()).await
    }

    fn meta() -> Value {
        json!({
            "io.modelcontextprotocol/protocolVersion": VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        })
    }

    async fn call(
        client: &reqwest::Client,
        url: &str,
        method: &str,
        name: Option<&str>,
        mut params: Value,
    ) -> (reqwest::StatusCode, Value) {
        if let Value::Object(map) = &mut params {
            map.insert("_meta".into(), meta());
        }
        let mut request = client
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", VERSION)
            .header("Mcp-Method", method)
            .header("Authorization", format!("Bearer {TOKEN}"))
            .body(
                json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
                    .to_string(),
            );
        if let Some(name) = name {
            request = request.header("Mcp-Name", name);
        }
        let response = request.send().await.expect("request should be sent");
        let status = response.status();
        let text = response.text().await.expect("response should have a body");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Call a tool and return the HTTP status and JSON-RPC body.
    pub async fn tool_call(
        client: &reqwest::Client,
        server: &TestServer,
        name: &str,
        arguments: Value,
    ) -> (reqwest::StatusCode, Value) {
        call(
            client,
            &server.url,
            "tools/call",
            Some(name),
            json!({ "name": name, "arguments": arguments }),
        )
        .await
    }

    /// List the tools the server exposes.
    pub async fn list_tools(client: &reqwest::Client, server: &TestServer) -> Value {
        let (_, body) = call(client, &server.url, "tools/list", None, json!({})).await;
        body
    }

    /// Call an arbitrary MCP JSON-RPC method (prompts/resources/…).
    ///
    /// For `prompts/get` / `resources/read`, pass `mcp_name` (prompt name or
    /// resource URI) — SEP-2243 requires the `Mcp-Name` header.
    pub async fn rpc(
        client: &reqwest::Client,
        server: &TestServer,
        method: &str,
        mcp_name: Option<&str>,
        params: Value,
    ) -> (reqwest::StatusCode, Value) {
        call(client, &server.url, method, mcp_name, params).await
    }

    /// Parse the JSON payload carried by a successful tool result.
    pub fn tool_output(body: &Value) -> Value {
        let text = body["result"]["content"][0]["text"]
            .as_str()
            .expect("tool content should be one text item");
        serde_json::from_str(text).expect("tool text should be JSON")
    }

    /// The stable code of a failed tool call.
    pub fn error_code(body: &Value) -> &str {
        body["result"]["structuredContent"]["error"]["code"]
            .as_str()
            .expect("tool error should carry a code")
    }
}
