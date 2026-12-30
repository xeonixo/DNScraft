//! Cluster runtime wiring: the `dnscraft-cluster` hook implementations and the
//! master/sub-node startup entry point.
//!
//! The cluster crate owns the transport, snapshot digests, ack/lag tracking and
//! the offline queue. This module supplies the control-api side of each trait:
//!
//! - [`SyncedConfigApplier`] — applies a pushed snapshot through
//!   [`ConfigService::apply_synced_config`](crate::ConfigService::apply_synced_config),
//!   filtering node-scoped policy views first.
//! - TLS: only the master talks to ACME. It pushes the same certificate
//!   (chain + key) to every sub-node over the mTLS channel
//!   (`tls_certificate_push`); a sub-node validates and installs it through
//!   the TLS engine. No CSR relay, no order on a sub-node's behalf.
//! - [`StateAuthApplier`] — replaces local auth state with a pushed
//!   [`AuthSnapshot`](crate::AuthSnapshot).
//! - [`StateRuntimeApplier`] — applies a volatile runtime command to the local
//!   filter engine.
//! - [`ConfigWriteExecutor`] — re-checks RBAC and executes a relayed config
//!   write on the master, with `Idempotency-Key` deduplication.
//! - [`QueryLogOutbox`] / [`QueryLogIngest`] — the sub-node log cursor and the
//!   master's deduplicating ingest.
//!
//! [`ClusterRuntime::start`] switches on [`Role`](dnscraft_cluster::Role) and starts the mTLS listener
//! (master) or the reconnect/apply loop plus log-streamer and offline-replay
//! tasks (sub-node). It never opens a connection from the master to a sub-node.

mod log_bridge;
mod relay_exec;
mod runtime;

pub use log_bridge::{QueryLogIngest, QueryLogOutbox, backfill_logs};
pub use relay_exec::ConfigWriteExecutor;
#[doc(hidden)]
pub use runtime::handle_reverse_rpc;
pub use runtime::{ClusterRuntime, ClusterRuntimeOptions};

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use dnscraft_cluster::{
    ActorValidator, AuthSnapshotApplier, AuthSnapshotSource, ClusterError, ConfigApplier,
    RelayedActor, RuntimeCommandApplier, TlsCertificateSource,
};
use dnscraft_common::clock::Clock;
use dnscraft_common::secret::Secret;
use dnscraft_tls::TlsEngine;

use crate::api::auth::{AuthSnapshot, AuthState};
use crate::cluster_status::ClusterStatusHandle;
use crate::config_apply::ConfigService;
use crate::error::ControlApiError;
use crate::server::AppState;

/// Sub-node applier: node-scoped views → `apply_synced_config`.
pub struct SyncedConfigApplier {
    service: Arc<ConfigService>,
    node_id: String,
    status: Option<Arc<ClusterStatusHandle>>,
    clock: Option<Arc<dyn Clock>>,
}

impl SyncedConfigApplier {
    /// Applies pushed snapshots for `node_id`.
    pub fn new(service: Arc<ConfigService>, node_id: impl Into<String>) -> Self {
        Self {
            service,
            node_id: node_id.into(),
            status: None,
            clock: None,
        }
    }

    /// Publishes `cluster.applied_version` as soon as the snapshot is stored.
    ///
    /// [`ClusterClient::apply_push`](dnscraft_cluster::ClusterClient::apply_push)
    /// posts the config ack over HTTP after apply;
    /// without an early status update, `GET /api/v1/status` can briefly (or, on
    /// a slow master, for a long time) report a stale `applied_version` while
    /// module state already reflects the new snapshot.
    pub fn with_cluster_status(
        mut self,
        status: Arc<ClusterStatusHandle>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        self.status = Some(status);
        self.clock = Some(clock);
        self
    }
}

#[async_trait]
impl ConfigApplier for SyncedConfigApplier {
    async fn apply(&self, version: i64, snapshot: &Value) -> Result<i64, ClusterError> {
        let snapshot = node_scoped_views(snapshot, &self.node_id)?;
        let applied = self
            .service
            .apply_synced_config(snapshot, version)
            .await
            .map_err(|error| ClusterError::ConfigApply {
                message: format!("{}: {error}", error.code()),
            })?;
        if let (Some(status), Some(clock)) = (&self.status, &self.clock) {
            status.update(|cluster| {
                cluster.applied_version = Some(applied);
                cluster.lag = (version - applied).max(0);
                cluster.last_sync = Some(clock.now());
            });
        }
        Ok(applied)
    }
}

/// Filters `policy.views` to those valid on `node_id`.
///
/// A view is valid when its `nodes` list is absent, `null` or empty, or
/// contains `node_id`. A node that would lose its default view is rejected
/// (`policy.config.invalid`) so every node keeps a reachable default. The rest
/// of the snapshot is untouched.
///
/// Filters node-scoped policy views and DNS listeners for `node_id`.
///
/// Empty / missing `nodes` means every node. Used by sub-node (and callers that
/// want the same semantics) before leaf-order apply.
pub fn node_scoped_views(snapshot: &Value, node_id: &str) -> Result<Value, ClusterError> {
    node_scoped_snapshot(snapshot, node_id)
}

/// Filters node-scoped entries in a config snapshot for `node_id`.
pub fn node_scoped_snapshot(snapshot: &Value, node_id: &str) -> Result<Value, ClusterError> {
    let snapshot_before = snapshot;
    let mut snapshot = snapshot.clone();
    if let Some(views) = snapshot
        .get_mut("policy")
        .and_then(|policy| policy.get_mut("views"))
        .and_then(Value::as_array_mut)
    {
        let mut default_removed = false;
        views.retain(|view| {
            let valid = nodes_include(view.get("nodes"), node_id);
            if !valid && view.get("is_default").and_then(Value::as_bool) == Some(true) {
                default_removed = true;
            }
            valid
        });
        if default_removed {
            return Err(ClusterError::ConfigApply {
                message: format!(
                    "policy.config.invalid: default view is not valid on node {node_id}"
                ),
            });
        }
    }
    // Views dropped for this node must also disappear from everything that
    // references them, or the policy build rejects the snapshot
    // (`record override references unknown view`).
    let dropped: Vec<String> = snapshot_views_dropped(snapshot_before, &snapshot);
    if !dropped.is_empty()
        && let Some(policy) = snapshot.get_mut("policy")
    {
        if let Some(records) = policy.get_mut("records").and_then(Value::as_array_mut) {
            for overrides in records
                .iter_mut()
                .filter_map(|record| record.get_mut("overrides").and_then(Value::as_object_mut))
            {
                overrides.retain(|view, _| !dropped.contains(view));
            }
        }
        if let Some(ids) = policy.get_mut("client_ids").and_then(Value::as_array_mut) {
            for entry in ids.iter_mut().filter_map(Value::as_object_mut) {
                if entry
                    .get("view")
                    .and_then(Value::as_str)
                    .is_some_and(|view| dropped.iter().any(|d| d == view))
                {
                    entry.remove("view");
                }
            }
        }
    }
    if let Some(listeners) = snapshot
        .get_mut("listeners")
        .and_then(|section| section.get_mut("listeners"))
        .and_then(Value::as_array_mut)
    {
        listeners.retain(|listener| nodes_include(listener.get("nodes"), node_id));
    }
    Ok(snapshot)
}

/// Ids of the policy views present in `before` but not in `after`.
fn snapshot_views_dropped(before: &Value, after: &Value) -> Vec<String> {
    let ids = |snapshot: &Value| -> Vec<String> {
        snapshot
            .pointer("/policy/views")
            .and_then(Value::as_array)
            .map(|views| {
                views
                    .iter()
                    .filter_map(|view| view.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let kept = ids(after);
    ids(before)
        .into_iter()
        .filter(|id| !kept.contains(id))
        .collect()
}

fn nodes_include(nodes: Option<&Value>, node_id: &str) -> bool {
    match nodes {
        None | Some(Value::Null) => true,
        Some(Value::Array(nodes)) => {
            nodes.is_empty() || nodes.iter().any(|node| node.as_str() == Some(node_id))
        }
        Some(_) => false,
    }
}

/// Master source of the certificate pushed to capable sub-nodes (connect time).
///
/// The master is the only node that talks to ACME; sub-nodes get the same
/// chain and key over the mTLS channel. Nothing is ordered on a sub-node's
/// behalf.
struct EngineCertSource(Arc<TlsEngine>);

#[async_trait]
impl TlsCertificateSource for EngineCertSource {
    async fn certificate(&self) -> Option<(String, String)> {
        engine_certificate(&self.0)
    }
}

/// The engine's current `(chain, key)` for a push; a read failure is logged
/// (without key material) and treated as "no certificate".
fn engine_certificate(engine: &TlsEngine) -> Option<(String, String)> {
    match engine.cluster_certificate() {
        Ok(cert) => cert.map(|(chain, key)| (chain, key.expose().to_owned())),
        Err(error) => {
            tracing::warn!(
                code = error.code(),
                "cluster certificate unavailable for push"
            );
            None
        }
    }
}

/// Sub-node: validates and installs a pushed certificate into the live
/// resolver and the engine's store. A rejected push is logged without the key.
async fn apply_pushed_certificate(engine: &TlsEngine, push: dnscraft_cluster::TlsCertificatePush) {
    let key = Secret::new(push.key_pem);
    match engine
        .install_cluster_certificate(&push.chain_pem, &key)
        .await
    {
        Ok(true) => tracing::info!("installed TLS certificate pushed by the cluster master"),
        Ok(false) => tracing::debug!("pushed TLS certificate is not newer; ignored"),
        Err(error) => tracing::warn!(
            code = error.code(),
            "pushed TLS certificate rejected: {error}"
        ),
    }
}

/// Sub-node applier: replaces local auth state with a pushed snapshot.
pub struct StateAuthApplier {
    auth: Arc<AuthState>,
}

impl StateAuthApplier {
    /// Wraps the node's auth state.
    pub fn new(auth: Arc<AuthState>) -> Self {
        Self { auth }
    }
}

#[async_trait]
impl AuthSnapshotApplier for StateAuthApplier {
    async fn apply(&self, snapshot: &Value) -> Result<(), ClusterError> {
        let snapshot: AuthSnapshot =
            serde_json::from_value(snapshot.clone()).map_err(|error| ClusterError::Internal {
                message: format!("invalid auth snapshot: {error}"),
            })?;
        self.auth
            .apply_auth_snapshot(&snapshot)
            .await
            .map_err(|error| ClusterError::Internal {
                message: format!("{}: {error}", error.code()),
            })
    }
}

/// Sub-node applier: applies a volatile runtime command locally.
pub struct StateRuntimeApplier {
    state: AppState,
}

impl StateRuntimeApplier {
    /// Wraps the node's shared state.
    pub fn new(state: AppState) -> Self {
        Self { state }
    }
}

#[async_trait]
impl RuntimeCommandApplier for StateRuntimeApplier {
    async fn apply_runtime_command(&self, kind: &str, payload: &Value) -> Result<(), ClusterError> {
        self.state
            .apply_runtime_command(kind, payload)
            .await
            .map_err(|error| ClusterError::RuntimeCommandFailed {
                message: format!("{}: {error}", error.code()),
            })
    }
}

/// Sub-node hook: rejects a queued write whose actor is no longer valid.
///
/// A token revoked on the master disappears from the replicated snapshot, so a
/// write queued under it must not replay after reconnect.
pub struct StateActorValidator {
    auth: Arc<AuthState>,
}

impl StateActorValidator {
    /// Wraps the sub-node's replicated auth state.
    pub fn new(auth: Arc<AuthState>) -> Self {
        Self { auth }
    }
}

#[async_trait]
impl ActorValidator for StateActorValidator {
    async fn is_valid(&self, actor: &RelayedActor) -> Result<bool, ClusterError> {
        self.auth
            .relayed_actor_is_current(&actor.actor_type, &actor.actor_id, &actor.scope)
            .await
            .map_err(internal)
    }
}

/// Master hook: serializes the current auth state for a connecting node.
pub struct StateAuthSnapshotSource {
    auth: Arc<AuthState>,
}

impl StateAuthSnapshotSource {
    /// Wraps the master's authoritative auth state.
    pub fn new(auth: Arc<AuthState>) -> Self {
        Self { auth }
    }
}

#[async_trait]
impl AuthSnapshotSource for StateAuthSnapshotSource {
    async fn snapshot(&self) -> Result<Value, ClusterError> {
        let snapshot = self.auth.auth_snapshot().await.map_err(internal)?;
        serde_json::to_value(snapshot).map_err(|error| ClusterError::Internal {
            message: format!("encode auth snapshot: {error}"),
        })
    }
}

fn internal(error: ControlApiError) -> ClusterError {
    ClusterError::Internal {
        message: format!("{}: {error}", error.code()),
    }
}
