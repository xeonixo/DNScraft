//! Cloneable handle for the master's volatile pushes to connected sub-nodes.

use std::sync::Arc;
use std::time::Duration;

use dnscraft_common::clock::Clock;

use super::rfc3339;
use crate::enroll::PROTOCOL_VERSION;
use crate::error::ClusterError;
use crate::relay::RuntimeCommand;
use crate::rpc::{RpcRequest, RpcResponse, SharedRpcPending, wait_rpc};
use crate::sync::{
    AuthSnapshotPush, ClientsDirectoryPush, ConfigSync, SecretPush, StreamRecord, TlsRenewed,
};

/// A cheaply cloneable handle to the master's volatile broadcast channel.
///
/// Obtained from [`crate::server::ClusterServer::broadcast_handle`] so a caller (for example
/// the control-api cluster runtime) can push runtime commands, certificates and
/// auth snapshots after the server has been moved into its owning runtime.
#[derive(Clone)]
pub struct ClusterBroadcast {
    pub(super) config_sync: Arc<ConfigSync>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) rpc_pending: SharedRpcPending,
}

impl ClusterBroadcast {
    /// Broadcasts a volatile runtime command to every connected node.
    ///
    /// Nothing is persisted or retried; nodes connecting later do not see it.
    pub fn broadcast_runtime_command(&self, kind: &str, payload: &serde_json::Value) {
        let command = RuntimeCommand {
            kind: kind.to_owned(),
            filter_set_id: None,
            payload: payload.clone(),
            issued_at: rfc3339(self.clock.now()),
        };
        self.config_sync
            .broadcast(StreamRecord::RuntimeCommand(command));
    }

    /// Tells every connected node that the TLS certificate was renewed for
    /// `names`. Carries no key material: each node requests its own certificate.
    ///
    /// Best-effort: an offline node asks for its certificate when it next
    /// receives a notice, so the caller re-sends after a reconnect if needed.
    pub fn notify_tls_renewed(&self, names: &[String]) {
        self.config_sync
            .broadcast(StreamRecord::TlsRenewed(TlsRenewed {
                protocol: PROTOCOL_VERSION,
                names: names.to_vec(),
            }));
    }

    /// Pushes the TLS certificate (chain + key) to every connected node that
    /// advertised [`crate::sync::CAP_TLS_CERTIFICATE`]; older nodes never receive it.
    /// Returns how many nodes it was queued for.
    pub fn push_tls_certificate(&self, chain_pem: &str, key_pem: &str) -> usize {
        self.config_sync
            .broadcast_tls_certificate(chain_pem, key_pem)
    }

    /// Broadcasts an auth snapshot to every connected node.
    ///
    /// Best-effort: a full per-node queue drops the push, and offline nodes
    /// reconcile from the snapshot the master sends when they reconnect.
    pub fn push_auth_snapshot(&self, snapshot: &serde_json::Value) {
        self.config_sync
            .broadcast(StreamRecord::AuthSnapshotPush(AuthSnapshotPush {
                protocol: PROTOCOL_VERSION,
                snapshot: snapshot.clone(),
            }));
    }

    /// Ends a node's live downstream stream by dropping its sender.
    ///
    /// The stream task sees the closed channel, ends the NDJSON response, and
    /// unregisters itself. Called after a node is revoked so a compromised
    /// node stops receiving config, auth and certificate pushes immediately.
    pub fn disconnect(&self, node_id: &str) {
        self.config_sync.remove(node_id);
    }

    /// `node_id`s with an open downstream stream, sorted for stable responses.
    pub fn connected_node_ids(&self) -> Vec<String> {
        self.config_sync
            .lag()
            .into_iter()
            .map(|lag| lag.node_id)
            .collect()
    }

    /// Live stream transport (`quic` / `h2`) a connected node advertised, if any.
    pub fn stream_transport(&self, node_id: &str) -> Option<&'static str> {
        self.config_sync.stream_transport(node_id)
    }

    /// Invokes a reverse RPC on a connected protocol-v2 node and waits for the reply.
    pub async fn invoke_rpc(
        &self,
        node_id: &str,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<RpcResponse, ClusterError> {
        let request_id = format!(
            "rpc-{}-{}",
            self.clock
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            node_id
        );
        let request = RpcRequest {
            request_id: request_id.clone(),
            method: method.to_owned(),
            params,
            timeout_ms: Some(timeout.as_millis() as u64),
        };
        let rx = self.rpc_pending.register(request_id.clone());
        self.config_sync
            .send_to(node_id, StreamRecord::RpcRequest(request));
        wait_rpc(&self.rpc_pending, &request_id, rx, timeout).await
    }

    /// Shared pending-RPC registry (also used by `/cluster/v1/rpc-reply`).
    pub fn rpc_pending(&self) -> SharedRpcPending {
        Arc::clone(&self.rpc_pending)
    }

    /// Pushes a UniFi API key to the profile's `sync_owner` only.
    pub fn push_unifi_secret(&self, node_id: &str, profile_id: &str, api_key: Option<&str>) {
        self.config_sync.send_to(
            node_id,
            StreamRecord::SecretPush(SecretPush {
                protocol: PROTOCOL_VERSION,
                profile_id: profile_id.to_owned(),
                api_key: api_key.map(str::to_owned),
            }),
        );
    }

    /// Pushes (`Some`) or clears (`None`) the Cloudflare token on one node.
    ///
    /// Only nodes that advertised [`crate::sync::CAP_CLOUDFLARE_TOKEN`] get it (an older
    /// node would drop the stream on the unknown record); a clear only reaches
    /// nodes that were sent a token. Returns whether a record was queued.
    pub fn push_cloudflare_token(&self, node_id: &str, token: Option<&str>) -> bool {
        self.config_sync.send_cloudflare_token(node_id, token)
    }

    /// Fans a UniFi directory snapshot to every connected node.
    ///
    /// Receivers ignore profiles they are not bound to.
    pub fn push_clients_directory(
        &self,
        profile_id: &str,
        generation: u64,
        observations: &serde_json::Value,
        networks: &serde_json::Value,
    ) {
        self.config_sync
            .broadcast(StreamRecord::ClientsDirectoryPush(ClientsDirectoryPush {
                protocol: PROTOCOL_VERSION,
                profile_id: profile_id.to_owned(),
                generation,
                observations: observations.clone(),
                networks: networks.clone(),
            }));
    }
}
