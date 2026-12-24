//! The master-side write-relay executor: RBAC re-check, canonical config
//! handler dispatch for relayed writes, and idempotent answer caching.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::http::Method;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use dnscraft_cluster::{ClusterError, ClusterStore, RelayResponse, RelayedActor, WriteExecutor};
use dnscraft_common::clock::Clock;

use crate::api::auth::{Scope, authorize, requirement};
use crate::api::clients_routes::{ManualEntryBody, add_manual, remove_manual, save_manual};
use crate::api::config_routes::{
    ProfileBody, ViewBody, clear_pause, delete_by_id, module_error, remove_view, save_pause,
    save_profile, save_view,
};
use crate::api::domain_zones_routes::{ZoneChange, change_zones};
use crate::api::filter_routes::{
    FilterListBody, FilterSetBody, ServiceToggleBody, save_filter_list, save_filter_set,
    set_service,
};
use crate::api::listener_routes::{ListenerBody, save_listener};
use crate::api::mcp_endpoints::{
    CustomRuleBody, RemoveRuleBody, add_rule, decide_proposal, remove_rule,
};
use crate::api::notifications_routes::save_notifications;
use crate::api::policy_routes::{
    ClientIdBody, RecordBody, RecordKey, add_client_id, parse_client_patch, patch_client_id,
    remove_client_id, remove_record, save_record,
};
use crate::api::system_routes::{
    BackupSettingsBody, WebAccessBody, save_backup_settings, save_web_access,
};
use crate::api::tls_routes::{clear_tls, save_tls};
use crate::config_apply::{ConfigActor, ConfigService};
use crate::error::ControlApiError;
use crate::server::AppState;

/// How long a relayed write's response is kept for `Idempotency-Key` replay.
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Master hook: RBAC re-check + canonical config handler for a relayed write.
///
/// The actor is *claimed* by the sub-node and never re-authenticated here: the
/// master sees no credential, only the actor id/type/scope. A compromised
/// sub-node can assert any actor for its own relayed writes; this is accepted
/// by SPEC-cluster § Security considerations and contained by revocation. The
/// executor still enforces the claimed scope and audits the write with the
/// originating `node_id`.
#[derive(Clone)]
pub struct ConfigWriteExecutor {
    service: Arc<ConfigService>,
    /// What the canonical handlers need besides the config service.
    state: AppState,
    clock: Arc<dyn Clock>,
    /// Durable answers (`relay_responses`), so a retry that spans a master
    /// restart returns the stored answer instead of applying again.
    store: Option<ClusterStore>,
    // In-memory fallback when no store is given (tests and standalone helpers).
    idempotency: Arc<Mutex<HashMap<String, (RelayResponse, SystemTime)>>>,
    /// Held across check, run and remember, so a redelivery that overlaps the
    /// first delivery waits for its answer.
    // ponytail: one lock for all nodes; config writes are serialized anyway.
    running: Arc<tokio::sync::Mutex<()>>,
}

impl ConfigWriteExecutor {
    /// Wraps the master's config service with an in-memory answer cache.
    pub fn new(service: Arc<ConfigService>, clock: Arc<dyn Clock>) -> Self {
        Self {
            state: AppState::new().with_config_service(Arc::clone(&service)),
            service,
            clock,
            store: None,
            idempotency: Arc::default(),
            running: Arc::default(),
        }
    }

    /// Runs relayed writes against the master's full state (service catalog,
    /// TLS engine, auth, database) instead of the config service alone.
    pub(crate) fn with_state(mut self, state: AppState) -> Self {
        self.state = state;
        self
    }

    /// Wraps the master's config service and keeps answers in `store`, so
    /// they survive a master restart for [`IDEMPOTENCY_TTL`].
    pub fn with_store(
        service: Arc<ConfigService>,
        clock: Arc<dyn Clock>,
        store: ClusterStore,
    ) -> Self {
        Self {
            store: Some(store),
            ..Self::new(service, clock)
        }
    }

    async fn cached(&self, key: &str) -> Result<Option<RelayResponse>, ClusterError> {
        if let Some(store) = &self.store {
            return Ok(store
                .recall_relay_response(key, IDEMPOTENCY_TTL)
                .await?
                .map(|(status, body)| RelayResponse { status, body }));
        }
        let now = self.clock.now();
        let mut cache = self
            .idempotency
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (_, at)| {
            now.duration_since(*at)
                .map_or(true, |age| age < IDEMPOTENCY_TTL)
        });
        Ok(cache.get(key).map(|(response, _)| response.clone()))
    }

    async fn remember(&self, key: &str, response: &RelayResponse) {
        if let Some(store) = &self.store {
            // The write has already been applied, so a storage failure here
            // cannot change the answer; it is logged, not returned.
            if let Err(error) = store
                .remember_relay_response(key, response.status, &response.body, IDEMPOTENCY_TTL)
                .await
            {
                tracing::warn!(error = %error, "relay answer not stored for idempotent retry");
            }
            return;
        }
        self.idempotency
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), (response.clone(), self.clock.now()));
    }

    async fn run(
        &self,
        node_id: &str,
        actor: RelayedActor,
        method: &str,
        path: &str,
        body: Value,
        if_match: Option<&str>,
    ) -> RelayResponse {
        // The actor type is copied into the audit row, so only the two known
        // credential kinds are accepted; an arbitrary claim must not persist.
        if !actor.has_known_type() {
            return error_response(ControlApiError::AuthInvalidScope);
        }
        let Some(scope) = Scope::parse(&actor.scope) else {
            return error_response(ControlApiError::AuthInvalidScope);
        };
        let Ok(http_method) = Method::from_bytes(method.as_bytes()) else {
            return RelayResponse {
                status: 405,
                body: json!({
                    "error": {
                        "code": "control_api.method_not_allowed",
                        "params": { "method": method, "path": path },
                    }
                }),
            };
        };
        let path = path.trim_end_matches('/');
        if let Err(error) = authorize(requirement(&http_method, path), scope) {
            return error_response(error);
        }

        let config_actor = ConfigActor::new(actor.actor_id, actor.actor_type).on_node(node_id);
        let result = match (http_method.as_str(), path) {
            ("PUT", "/api/v1/config") => self
                .service
                .replace(body, &config_actor, if_match)
                .await
                .map(|version| json!({ "version": version })),
            ("POST", _) if rollback_version(path).is_some() => {
                let target = rollback_version(path).unwrap_or(0);
                self.service
                    .rollback(target, &config_actor, if_match)
                    .await
                    .map(|outcome| {
                        json!({
                            "version": outcome.version,
                            "restored_from": outcome.restored_from,
                        })
                    })
            }
            _ => {
                self.module_write(http_method.as_str(), path, body, &config_actor, if_match)
                    .await
            }
        };
        match result {
            Ok(data) => RelayResponse {
                status: 200,
                body: json!({ "data": data }),
            },
            Err(error) => error_response(error),
        }
    }

    /// Dispatches a config-family write other than the full replace/rollback.
    ///
    /// Every arm runs the function behind the canonical route handler, so both
    /// answer alike. Routes that are not config writes (auth, TLS engine
    /// actions, runtime commands, reads) remain unmapped and return
    /// `control_api.not_found`.
    async fn module_write(
        &self,
        method: &str,
        path: &str,
        body: Value,
        actor: &ConfigActor,
        if_match: Option<&str>,
    ) -> Result<Value, ControlApiError> {
        let service = self.service.as_ref();
        let state = &self.state;
        match (method, path) {
            ("POST" | "PUT", "/api/v1/filter-sets") => {
                let set =
                    parse_body::<FilterSetBody>(body, "filtering.config.invalid")?.into_json()?;
                save_filter_set(service, actor, if_match, set).await
            }
            ("DELETE", "/api/v1/filter-sets") => {
                let id = required_str(&body, "id", "filtering.config.invalid")?;
                let entry = ("filtering", "sets");
                delete_by_id(service, actor, if_match, entry, "filter set", &id).await
            }
            ("POST" | "PUT", "/api/v1/filter-lists") => {
                let list =
                    parse_body::<FilterListBody>(body, "filtering.config.invalid")?.into_json()?;
                save_filter_list(service, actor, if_match, list).await
            }
            ("DELETE", "/api/v1/filter-lists") => {
                let id = required_str(&body, "id", "filtering.config.invalid")?;
                let entry = ("filtering", "lists");
                delete_by_id(service, actor, if_match, entry, "filter list", &id).await
            }
            ("POST" | "PUT", "/api/v1/listeners") => {
                let listener =
                    parse_body::<ListenerBody>(body, "listeners.config.invalid")?.into_json()?;
                save_listener(service, actor, if_match, listener).await
            }
            ("DELETE", "/api/v1/listeners") => {
                let id = required_str(&body, "id", "listeners.config.invalid")?;
                let entry = ("listeners", "listeners");
                delete_by_id(service, actor, if_match, entry, "listener", &id).await
            }
            ("POST" | "PUT", "/api/v1/tls") => save_tls(service, actor, if_match, body).await,
            ("DELETE", "/api/v1/tls") => clear_tls(service, actor, if_match).await,
            ("POST", "/api/v1/clients/manual") => {
                let entry =
                    parse_body::<ManualEntryBody>(body, "clients.config.invalid")?.into_json()?;
                add_manual(service, actor, if_match, entry).await
            }
            ("PUT", "/api/v1/clients/manual") => {
                let entry =
                    parse_body::<ManualEntryBody>(body, "clients.config.invalid")?.into_json()?;
                save_manual(service, actor, if_match, entry).await
            }
            ("DELETE", "/api/v1/clients/manual") => {
                let name = required_str(&body, "name", "clients.config.invalid")?;
                remove_manual(service, actor, if_match, &name).await
            }
            ("POST" | "PUT", "/api/v1/policy/records") => {
                let body = parse_body::<RecordBody>(body, "policy.config.invalid")?;
                save_record(service, actor, if_match, body).await
            }
            ("DELETE", "/api/v1/policy/records") => {
                let key = parse_body::<RecordKey>(body, "policy.config.invalid")?;
                remove_record(service, actor, if_match, key).await
            }
            ("POST", "/api/v1/policy/client-ids") => {
                let body = parse_body::<ClientIdBody>(body, "policy.config.invalid")?;
                add_client_id(service, actor, if_match, body).await
            }
            ("POST" | "PUT", "/api/v1/policy/pause") => {
                save_pause(service, actor, if_match, body).await
            }
            ("DELETE", "/api/v1/policy/pause") => clear_pause(service, actor, if_match).await,
            ("PUT", "/api/v1/notifications") => {
                save_notifications(state, actor, if_match, body).await
            }
            ("PUT", "/api/v1/web-access") => {
                let body = parse_body::<WebAccessBody>(body, "control_api.web_access.invalid")?;
                save_web_access(state, actor, if_match, body).await
            }
            ("PUT", "/api/v1/backups/settings") => {
                let body = parse_body::<BackupSettingsBody>(body, "control_api.backups.invalid")?;
                save_backup_settings(state, actor, if_match, body).await
            }
            ("POST", "/api/v1/filtering/custom-rules") => {
                let body = parse_body::<CustomRuleBody>(body, "mcp.invalid_input")?;
                add_rule(state, actor, if_match, body).await
            }
            ("DELETE", "/api/v1/filtering/custom-rules") => {
                let body = parse_body::<RemoveRuleBody>(body, "mcp.invalid_input")?;
                remove_rule(state, actor, if_match, body).await
            }
            ("POST", "/api/v1/domain-zones/attach") => {
                let change = ZoneChange::Attach {
                    name: required_str(&body, "name", "tls.config.invalid")?,
                    zone_id: body["zone_id"].as_str().map(str::to_owned),
                };
                change_zones(state, actor, if_match, change).await
            }
            _ => self.entry_write(method, path, body, actor, if_match).await,
        }
    }

    /// The part of [`Self::module_write`] whose paths end in an entry id.
    async fn entry_write(
        &self,
        method: &str,
        path: &str,
        body: Value,
        actor: &ConfigActor,
        if_match: Option<&str>,
    ) -> Result<Value, ControlApiError> {
        let service = self.service.as_ref();
        let state = &self.state;
        if let Some(id) = sub_path(path, "/api/v1/policy/views/") {
            return match method {
                "POST" | "PUT" => {
                    let view =
                        parse_body::<ViewBody>(body, "policy.config.invalid")?.into_json(&id)?;
                    save_view(service, actor, if_match, &id, view).await
                }
                "DELETE" => remove_view(service, actor, if_match, &id).await,
                _ => Err(method_not_allowed(method, path)),
            };
        }
        if let Some(id) = sub_path(path, "/api/v1/policy/profiles/") {
            return match method {
                "POST" | "PUT" => {
                    let profile =
                        parse_body::<ProfileBody>(body, "policy.config.invalid")?.into_json(&id)?;
                    save_profile(service, actor, if_match, &id, profile).await
                }
                "DELETE" => {
                    let entry = ("policy", "profiles");
                    delete_by_id(service, actor, if_match, entry, "profile", &id).await
                }
                _ => Err(method_not_allowed(method, path)),
            };
        }
        if let Some(id) = sub_path(path, "/api/v1/policy/client-ids/") {
            return match method {
                "PUT" => {
                    let patch = parse_client_patch(&body)?;
                    patch_client_id(service, actor, if_match, &id, patch).await
                }
                "DELETE" => remove_client_id(service, actor, if_match, &id).await,
                _ => Err(method_not_allowed(method, path)),
            };
        }
        if let ("PUT", Some(id)) = (method, sub_path(path, "/api/v1/filtering/services/")) {
            let body = parse_body::<ServiceToggleBody>(body, "filtering.service.invalid")?;
            return set_service(state, actor, if_match, &id, body).await;
        }
        if let ("DELETE", Some(apex)) = (method, sub_path(path, "/api/v1/domain-zones/attach/")) {
            return change_zones(state, actor, if_match, ZoneChange::Detach { apex }).await;
        }
        if let ("POST", Some((id, decision))) = (
            method,
            path.strip_prefix("/api/v1/filtering/mcp-proposals/")
                .and_then(|rest| rest.split_once('/')),
        ) && matches!(decision, "confirm" | "reject")
        {
            let confirm = decision == "confirm";
            return decide_proposal(state, actor, if_match, id.to_owned(), confirm).await;
        }
        const COLLECTIONS: [&str; 8] = [
            "/api/v1/filter-sets",
            "/api/v1/filter-lists",
            "/api/v1/listeners",
            "/api/v1/tls",
            "/api/v1/clients/manual",
            "/api/v1/policy/records",
            "/api/v1/policy/client-ids",
            "/api/v1/policy/pause",
        ];
        if COLLECTIONS.contains(&path) {
            return Err(method_not_allowed(method, path));
        }
        Err(ControlApiError::NotFound {
            what: path.to_owned(),
        })
    }
}

/// Parses a relayed JSON body as the canonical handler's typed body.
fn parse_body<T: DeserializeOwned>(body: Value, code: &'static str) -> Result<T, ControlApiError> {
    serde_json::from_value(body).map_err(|error| module_error(code, &error.to_string()))
}

/// Reads a required string field from a small JSON body.
fn required_str(body: &Value, field: &str, code: &'static str) -> Result<String, ControlApiError> {
    body.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| module_error(code, &format!("`{field}` is required")))
}

/// The single path segment following `prefix`, if it is exactly one segment.
fn sub_path(path: &str, prefix: &str) -> Option<String> {
    let id = path.strip_prefix(prefix)?;
    (!id.is_empty() && !id.contains('/')).then(|| id.to_owned())
}

fn method_not_allowed(method: &str, path: &str) -> ControlApiError {
    ControlApiError::MethodNotAllowed {
        method: method.to_owned(),
        path: path.to_owned(),
    }
}

#[async_trait]
impl WriteExecutor for ConfigWriteExecutor {
    async fn execute(
        &self,
        node_id: &str,
        request_id: &str,
        actor: RelayedActor,
        method: String,
        path: String,
        body: Value,
        if_match: Option<String>,
        idempotency_key: Option<String>,
    ) -> Result<RelayResponse, ClusterError> {
        // Its own task: a sub-node that disconnects between the write and its
        // remembered answer must not make the retry apply it again.
        let running = Arc::clone(&self.running).lock_owned().await;
        let executor = self.clone();
        let (node_id, request_id) = (node_id.to_owned(), request_id.to_owned());
        tokio::spawn(async move {
            let _running = running;
            // `request_id` is always present and stable across retries (including
            // keyless ones), so it is the primary dedupe key; the optional
            // `Idempotency-Key` is kept for callers that reuse it across requests.
            // Both are scoped to the authenticated node (a DNS label, so `/` ends
            // it unambiguously) and kept in separate namespaces.
            let request_key = format!("{node_id}/request/{request_id}");
            let idempotency_key = idempotency_key.map(|key| format!("{node_id}/idempotency/{key}"));
            if let Some(response) = executor.cached(&request_key).await? {
                return Ok(response);
            }
            if let Some(key) = idempotency_key.as_deref()
                && let Some(response) = executor.cached(key).await?
            {
                return Ok(response);
            }
            let response = executor
                .run(&node_id, actor, &method, &path, body, if_match.as_deref())
                .await;
            // A 5xx is transient: remembering it would answer every retry with it.
            if response.status >= 500 {
                return Ok(response);
            }
            executor.remember(&request_key, &response).await;
            if let Some(key) = idempotency_key {
                executor.remember(&key, &response).await;
            }
            Ok(response)
        })
        .await
        .map_err(|error| ClusterError::Internal {
            message: format!("relayed write task: {error}"),
        })?
    }
}

/// Parses `/api/v1/config/versions/{version}/rollback`.
fn rollback_version(path: &str) -> Option<u64> {
    let rest = path
        .strip_prefix("/api/v1/config/versions/")?
        .strip_suffix("/rollback")?;
    rest.parse().ok()
}

fn error_response(error: ControlApiError) -> RelayResponse {
    let mut body = json!({ "error": { "code": error.code() } });
    if let Some(params) = error.params() {
        body["error"]["params"] = params;
    }
    RelayResponse {
        status: error.status().as_u16(),
        body,
    }
}
