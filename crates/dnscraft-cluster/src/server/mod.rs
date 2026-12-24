//! Master-side mTLS listener for the cluster control plane.
//!
//! A second internal listener (separate from control-api) serves
//! `/cluster/v1/*` over TLS 1.3 + HTTP/2, with the same routes on UDP + QUIC
//! (HTTP/3, ALPN `h3`) when the listener binds successfully. Every presented
//! client certificate
//! must chain to the dedicated cluster CA; after the handshake the leaf's
//! `node_id` SAN and SHA-256 fingerprint are checked against the durable node
//! registry before any protected route runs. `node_id` is therefore always the
//! authenticated certificate identity, never a request field.
//!
//! `POST /cluster/v1/enroll` is the bootstrap exception: enrollment happens
//! before the node has a certificate, so its trust comes from the one-time,
//! `node_id`-bound join token and the CSR binding ([`crate::enroll`]). A client
//! certificate presented to the enroll route, if any, is still chain-validated
//! by rustls.
//!
//! Version negotiation uses the `x-cluster-protocol` request header on the
//! stream; a mismatch yields one `error` record carrying
//! `cluster.protocol.version` and closes the stream.

mod broadcast;
mod routes;
mod tls_setup;

pub use broadcast::ClusterBroadcast;
use routes::{cluster_router, router};
use tls_setup::{issue_server_certificate, server_tls_config};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Extension;
use axum::response::Response;
use dnscraft_common::clock::Clock;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::ca::{ClusterCa, cert_fingerprint, node_id_from_der};
use crate::config::{ListenConfig, QuotaConfig, TimingConfig};
use crate::error::ClusterError;
use crate::log::LogIngest;
use crate::quota::QuotaLimiter;
use crate::relay::WriteExecutor;
use crate::rpc::{RpcPending, SharedRpcPending};
use crate::store::ClusterStore;
use crate::sync::ConfigSync;

/// Request header carrying the sub-node's cluster protocol version.
pub(crate) const PROTOCOL_HEADER: &str = "x-cluster-protocol";

/// Concurrent cluster connections (handshaking, idle or streaming) the master
/// accepts. One sub-node holds about one stream plus short uploads, so this is
/// far above a fleet's size. Per-node caps are in [`MAX_CONNECTIONS_PER_NODE`].
pub(crate) const MAX_CONNECTIONS: usize = 128;

/// Concurrent connections one authenticated node may hold: its downstream
/// stream plus a few short uploads (heartbeat, ack, logs, relay). Connections
/// beyond it are dropped after the handshake.
pub(crate) const MAX_CONNECTIONS_PER_NODE: usize = 8;

/// Time allowed for the mTLS handshake, so a silent peer cannot hold a slot.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Master hook that signs a sub-node's TLS certificate request.
///
/// The master owns the ACME account and the wildcard order. For a node it
/// finalizes an order with the node's CSR, so the node's private key never
/// reaches the master. The implementation checks that the CSR names only the
/// names the master may issue for.
#[async_trait::async_trait]
pub trait TlsCsrSigner: Send + Sync {
    /// Returns the PEM chain (leaf first) that certifies `csr_pem` for
    /// `node_id`.
    async fn sign(&self, node_id: &str, csr_pem: &str) -> Result<String, ClusterError>;
}

/// `POST /cluster/v1/tls/certificate` request body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TlsCsrRequest {
    /// Cluster protocol version; must equal [`crate::enroll::PROTOCOL_VERSION`].
    pub protocol: u32,
    /// PEM PKCS #10 request; the key it carries stays on the node.
    pub csr_pem: String,
}

impl TlsCsrRequest {
    /// Rejects a request from an incompatible cluster protocol version.
    pub fn check_protocol(&self) -> Result<(), ClusterError> {
        if crate::enroll::protocol_supported(self.protocol) {
            Ok(())
        } else {
            Err(ClusterError::ProtocolVersion)
        }
    }
}

/// `POST /cluster/v1/tls/certificate` response body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TlsCsrResponse {
    /// Certificate chain (PEM), leaf first.
    pub chain_pem: String,
}

/// Master hook that produces the current auth snapshot for a connecting node.
///
/// The stream handler calls this once per (re)connection, after `hello`, so a
/// node that was offline across a revocation reconciles before it replays any
/// buffered write. The snapshot is opaque to this crate.
#[async_trait::async_trait]
pub trait AuthSnapshotSource: Send + Sync {
    /// Returns the serialized [`crate::AuthSnapshotPush`] payload.
    async fn snapshot(&self) -> Result<serde_json::Value, ClusterError>;
}

/// Master hook that yields the Cloudflare API token a connecting node should
/// hold. `None` when the node must not get one (no enabled DynDNS profile for
/// it, DynDNS off, or no token set).
#[async_trait::async_trait]
pub trait CloudflareTokenSource: Send + Sync {
    /// The token for `node_id`, if it is entitled to one.
    async fn token_for(&self, node_id: &str) -> Option<String>;
}

/// Master hook that yields the TLS certificate (chain PEM, private key PEM)
/// pushed to a connecting sub-node. `None` when the master has none.
#[async_trait::async_trait]
pub trait TlsCertificateSource: Send + Sync {
    /// The current `(chain_pem, key_pem)`, if any. Callers must not log it.
    async fn certificate(&self) -> Option<(String, String)>;
}

/// Bootstrap configuration for the master's cluster listener.
#[derive(Debug, Clone)]
pub struct ClusterServerConfig {
    /// Address to bind. Only loopback/private/ULA addresses are valid
    /// (`[cluster.listen]`).
    pub listen: ListenConfig,
    /// SAN placed on the master's server certificate. Must match the host in
    /// the sub-node's `master_url` (a DNS name or an IP address).
    pub server_name: String,
    /// Lifetime of certificates issued to joining nodes (`[cluster.join]`).
    pub node_cert_ttl: Duration,
    /// Per-node quotas enforced by the master (`[cluster.quota]`).
    pub quota: QuotaConfig,
    /// Timing (`[cluster.timing]`); `config_apply_timeout` decides when a node
    /// without an acknowledgement is reported degraded.
    pub timing: TimingConfig,
}

/// `POST /cluster/v1/heartbeat` request body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HeartbeatRequest {
    /// Cluster protocol version; must equal [`crate::enroll::PROTOCOL_VERSION`].
    pub protocol: u32,
    /// Last config version the node applied, if it has one.
    pub applied_version: Option<i64>,
    /// Local queue depth reported for status.
    pub queue_depth: u32,
    /// Node wall-clock time when the heartbeat was sent (RFC 3339).
    ///
    /// Used only for the `cluster.clock_skew` status warning; absent or
    /// malformed values are accepted without a skew check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// Running software version of the node (crate version), when known.
    ///
    /// Optional so older peers keep working; ignored when empty or overlong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

/// A non-fatal condition reported alongside a successful heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StatusWarning {
    /// Stable `cluster.<area>.<reason>` code.
    pub code: String,
    /// Structured context (thresholds, counts); never secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// `POST /cluster/v1/heartbeat` response body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HeartbeatResponse {
    /// Always `true` on success.
    pub ok: bool,
    /// Master clock time the heartbeat was processed (RFC 3339).
    pub received_at: String,
    /// Non-fatal status warnings (`cluster.clock_skew`, queue over cap).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<StatusWarning>,
}

/// Material for attaching the cluster control plane to a shared DoH `:443` listener.
#[derive(Clone)]
pub struct ClusterColocation {
    /// SNI that selects the cluster server certificate.
    pub cluster_sni: String,
    /// Cluster CA PEM.
    pub ca_cert_pem: String,
    /// Cluster server certificate PEM.
    pub server_cert_pem: String,
    /// Cluster server private key PEM.
    pub server_key_pem: String,
}

/// A running master cluster listener.
///
/// The server owns its own master certificate (issued by the cluster CA) so a
/// sub-node can pin its fingerprint for the bootstrap enroll.
pub struct ClusterServer {
    addr: SocketAddr,
    ca_cert_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    server_name: String,
    state: Arc<ServerState>,
    config_sync: Arc<ConfigSync>,
    clock: Arc<dyn Clock>,
    config_apply_timeout: Duration,
    tls_signer: Arc<OnceLock<Arc<dyn TlsCsrSigner>>>,
    cloudflare_source: Arc<OnceLock<Arc<dyn CloudflareTokenSource>>>,
    tls_source: Arc<OnceLock<Arc<dyn TlsCertificateSource>>>,
    shutdown: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
    quic_endpoint: Option<quinn::Endpoint>,
    quic_handle: Option<tokio::task::JoinHandle<()>>,
    rpc_pending: SharedRpcPending,
}

impl ClusterServer {
    /// Binds the cluster listener and starts accepting mTLS HTTP/2 connections.
    ///
    /// `store` is shared with the caller (`ClusterStore` is cheaply cloneable)
    /// so the admin surface can read the registry. `write_executor` runs
    /// relayed writes after re-checking RBAC, `log_ingest` stores query
    /// logs streamed by sub-nodes, and `auth_snapshot` (when wired) is pushed
    /// to every node as it (re)connects. The master certificate is issued by
    /// `ca` for `config.server_name`; its fingerprint is exposed by
    /// [`Self::server_cert_pem`] for bootstrap pinning.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        config: ClusterServerConfig,
        ca: ClusterCa,
        store: ClusterStore,
        clock: Arc<dyn Clock>,
        write_executor: Arc<dyn WriteExecutor>,
        log_ingest: Arc<dyn LogIngest>,
        auth_snapshot: Option<Arc<dyn AuthSnapshotSource>>,
    ) -> Result<Self, ClusterError> {
        // Defence in depth: the cluster listener is never exposed publicly.
        if config.listen.bind.is_unspecified()
            || !dnscraft_common::net::is_private(config.listen.bind)
        {
            return Err(ClusterError::RoleInvalid {
                reason: "cluster.listen.bind must be a loopback or private/ULA address".to_owned(),
            });
        }
        let bind = SocketAddr::new(config.listen.bind, config.listen.port);
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|error| ClusterError::Internal {
                message: format!("bind cluster listener {bind}: {error}"),
            })?;
        let addr = listener
            .local_addr()
            .map_err(|error| ClusterError::Internal {
                message: format!("read cluster listener address: {error}"),
            })?;

        let (server_cert_pem, server_key_pem) = issue_server_certificate(
            &ca,
            &config.server_name,
            config.node_cert_ttl,
            clock.as_ref(),
        )?;
        let tls = server_tls_config(ca.cert_pem(), &server_cert_pem, &server_key_pem)?;
        let acceptor = TlsAcceptor::from(Arc::new(tls));

        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let config_sync = ConfigSync::start(clock.clone(), shutdown_rx.clone());
        let config_apply_timeout = config.timing.config_apply_timeout;
        let tls_signer: Arc<OnceLock<Arc<dyn TlsCsrSigner>>> = Arc::new(OnceLock::new());
        let cloudflare_source: Arc<OnceLock<Arc<dyn CloudflareTokenSource>>> =
            Arc::new(OnceLock::new());
        let tls_source: Arc<OnceLock<Arc<dyn TlsCertificateSource>>> = Arc::new(OnceLock::new());

        let rpc_pending: SharedRpcPending = Arc::new(RpcPending::new());
        let state = Arc::new(ServerState {
            ca,
            store,
            clock: Arc::clone(&clock),
            node_cert_ttl: config.node_cert_ttl,
            config_apply_timeout,
            tls_signer: Arc::clone(&tls_signer),
            cloudflare_source: Arc::clone(&cloudflare_source),
            tls_source: Arc::clone(&tls_source),
            config_sync: Arc::clone(&config_sync),
            quotas: QuotaLimiter::new(config.quota),
            write_executor,
            log_ingest,
            auth_snapshot,
            rpc_pending: Arc::clone(&rpc_pending),
        });
        let router = router(Arc::clone(&state));
        let server_name = config.server_name.clone();

        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let node_slots: NodeSlots = Arc::new(Mutex::new(HashMap::new()));
        let quic_tls = crate::quic::quic_server_tls_config(
            state.ca.cert_pem(),
            &server_cert_pem,
            &server_key_pem,
        )?;
        let mut quic_endpoint = None;
        let mut quic_handle = None;
        match crate::quic::bind_quic_endpoint(addr, quic_tls).await {
            Ok(endpoint) => {
                let loop_params = crate::quic::QuicAcceptLoop {
                    endpoint: endpoint.clone(),
                    router: cluster_router(Arc::clone(&state)),
                    slots: Arc::clone(&slots),
                    node_slots: Arc::clone(&node_slots),
                    shutdown: shutdown_rx.clone(),
                };
                quic_handle = Some(tokio::spawn(async move {
                    crate::quic::run_quic_accept_loop(loop_params).await;
                }));
                quic_endpoint = Some(endpoint);
            }
            Err(ClusterError::TransportQuic { message }) => {
                tracing::warn!(
                    error = %message,
                    "cluster QUIC listener failed to bind; Prefer-QUIC peers will fall back to HTTP/2"
                );
            }
            Err(error) => return Err(error),
        }

        let handle = tokio::spawn(async move {
            loop {
                // Take a slot before accepting: connections beyond the cap wait
                // in the kernel backlog instead of holding a socket and TLS state.
                let permit = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    permit = Arc::clone(&slots).acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                let accepted = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => accepted,
                };
                let Ok((stream, peer_addr)) = accepted else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                let node_slots = Arc::clone(&node_slots);
                tokio::spawn(async move {
                    // Held for the whole connection; dropping it frees the slot.
                    let _permit = permit;
                    let handshake =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                    let Ok(Ok(tls)) = handshake.await else {
                        // Handshake failure or timeout (for example a client
                        // certificate signed by another CA). The documented
                        // `cluster.transport.tls` code cannot be delivered once
                        // the handshake is rejected; there is no HTTP channel left.
                        return;
                    };
                    let peer = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .map(|der| PeerIdentity::from_der(der.as_ref()));
                    // A node over its connection cap is dropped without an HTTP
                    // answer. Connections without a node certificate (enroll)
                    // are bounded by the global cap and the enroll bucket.
                    let _node_slot = match peer.as_ref().and_then(|peer| peer.node_id.clone()) {
                        Some(node_id) => match NodeSlot::acquire(&node_slots, node_id) {
                            Some(slot) => Some(slot),
                            None => return,
                        },
                        None => None,
                    };
                    let io = TokioIo::new(tls);
                    let service = TowerToHyperService::new(
                        router
                            .layer(Extension(peer))
                            .layer(Extension(PeerSocketAddr(peer_addr))),
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Ok(Self {
            addr,
            ca_cert_pem: state.ca.cert_pem().to_owned(),
            server_cert_pem,
            server_key_pem,
            server_name,
            state,
            config_sync,
            clock,
            config_apply_timeout,
            tls_signer,
            cloudflare_source,
            tls_source,
            shutdown,
            handle: Some(handle),
            quic_endpoint,
            quic_handle,
            rpc_pending,
        })
    }

    /// Starts the cluster control plane **without** binding a socket, for
    /// colocation on a shared DoH `:443` listener (SNI + `/cluster/v1` mux).
    ///
    /// Prefer-QUIC uses HTTP/2 on the shared TCP listener when UDP is owned by DoH-h3.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_colocated(
        config: ClusterServerConfig,
        ca: ClusterCa,
        store: ClusterStore,
        clock: Arc<dyn Clock>,
        write_executor: Arc<dyn WriteExecutor>,
        log_ingest: Arc<dyn LogIngest>,
        auth_snapshot: Option<Arc<dyn AuthSnapshotSource>>,
    ) -> Result<Self, ClusterError> {
        if config.listen.bind.is_unspecified()
            || !dnscraft_common::net::is_private(config.listen.bind)
        {
            return Err(ClusterError::RoleInvalid {
                reason: "cluster.listen.bind must be a loopback or private/ULA address".to_owned(),
            });
        }
        let addr = SocketAddr::new(config.listen.bind, config.listen.port);
        let (server_cert_pem, server_key_pem) = issue_server_certificate(
            &ca,
            &config.server_name,
            config.node_cert_ttl,
            clock.as_ref(),
        )?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let config_sync = ConfigSync::start(clock.clone(), shutdown_rx);
        let config_apply_timeout = config.timing.config_apply_timeout;
        let tls_signer: Arc<OnceLock<Arc<dyn TlsCsrSigner>>> = Arc::new(OnceLock::new());
        let cloudflare_source: Arc<OnceLock<Arc<dyn CloudflareTokenSource>>> =
            Arc::new(OnceLock::new());
        let tls_source: Arc<OnceLock<Arc<dyn TlsCertificateSource>>> = Arc::new(OnceLock::new());
        let rpc_pending: SharedRpcPending = Arc::new(RpcPending::new());
        let state = Arc::new(ServerState {
            ca,
            store,
            clock: Arc::clone(&clock),
            node_cert_ttl: config.node_cert_ttl,
            config_apply_timeout,
            tls_signer: Arc::clone(&tls_signer),
            cloudflare_source: Arc::clone(&cloudflare_source),
            tls_source: Arc::clone(&tls_source),
            config_sync: Arc::clone(&config_sync),
            quotas: QuotaLimiter::new(config.quota),
            write_executor,
            log_ingest,
            auth_snapshot,
            rpc_pending: Arc::clone(&rpc_pending),
        });
        tracing::info!(
            %addr,
            sni = %config.server_name,
            "cluster control plane colocated on shared DoH listener (TCP/HTTP/2); UDP/443 remains DoH-h3"
        );
        Ok(Self {
            addr,
            ca_cert_pem: state.ca.cert_pem().to_owned(),
            server_cert_pem,
            server_key_pem,
            server_name: config.server_name,
            state,
            config_sync,
            clock,
            config_apply_timeout,
            tls_signer,
            cloudflare_source,
            tls_source,
            shutdown,
            handle: None,
            quic_endpoint: None,
            quic_handle: None,
            rpc_pending,
        })
    }

    /// PEM/SNI material for attaching to a DoH listener's [`ClusterSlot`].
    pub fn colocation(&self) -> ClusterColocation {
        ClusterColocation {
            cluster_sni: self.server_name.clone(),
            ca_cert_pem: self.ca_cert_pem.clone(),
            server_cert_pem: self.server_cert_pem.clone(),
            server_key_pem: self.server_key_pem.clone(),
        }
    }

    /// Serves one `/cluster/v1/*` request on a connection owned by the DoH listener.
    pub async fn handle_colocated_request(
        &self,
        peer: SocketAddr,
        peer_cert: Option<Vec<u8>>,
        req: http::Request<Bytes>,
    ) -> Response {
        use tower_service::Service as _;

        let peer_identity = peer_cert.as_deref().map(PeerIdentity::from_der);
        let (parts, body) = req.into_parts();
        let req = http::Request::from_parts(parts, Body::from(body));
        let mut router = router(Arc::clone(&self.state))
            .layer(Extension(peer_identity))
            .layer(Extension(PeerSocketAddr(peer)));
        match router.call(req).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }

    /// The bound listener address (useful when the configured port was `0`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The cluster CA certificate (PEM), for distributing to joined nodes.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// The master's own server certificate (PEM), for bootstrap pinning.
    pub fn server_cert_pem(&self) -> &str {
        &self.server_cert_pem
    }

    /// The master-side config broadcast/lag registry.
    ///
    /// Call [`ConfigSync::publish`](crate::ConfigSync::publish) after every
    /// successful local config apply or rollback.
    pub fn config_sync(&self) -> &ConfigSync {
        self.config_sync.as_ref()
    }

    /// A cheaply cloneable handle to the config broadcast registry.
    ///
    /// Lets a caller (for example the control-api cluster runtime) publish from
    /// a spawned task without borrowing the server.
    pub fn config_sync_handle(&self) -> Arc<ConfigSync> {
        Arc::clone(&self.config_sync)
    }

    /// Connected nodes that have not acknowledged a push within
    /// `config_apply_timeout` (`cluster.config.apply` / `cluster.config.stale`).
    pub fn degraded_nodes(&self) -> Vec<String> {
        self.config_sync.degraded_nodes(self.config_apply_timeout)
    }

    /// A cloneable broadcast handle for the master's volatile pushes.
    pub fn broadcast_handle(&self) -> ClusterBroadcast {
        ClusterBroadcast {
            config_sync: Arc::clone(&self.config_sync),
            clock: Arc::clone(&self.clock),
            rpc_pending: Arc::clone(&self.rpc_pending),
        }
    }

    /// Broadcasts a volatile runtime command to every connected node.
    ///
    /// Nothing is persisted or retried: nodes connect later do not see the
    /// command, and a command sent while a node is offline is lost (the
    /// caller re-issues it when needed).
    pub fn broadcast_runtime_command(&self, kind: &str, payload: &serde_json::Value) {
        self.broadcast_handle()
            .broadcast_runtime_command(kind, payload);
    }

    /// Tells every connected node that the TLS certificate was renewed for
    /// `names`; see [`ClusterBroadcast::notify_tls_renewed`].
    pub fn notify_tls_renewed(&self, names: &[String]) {
        self.broadcast_handle().notify_tls_renewed(names);
    }

    /// Attaches a CSR signer for `POST /cluster/v1/tls/certificate`.
    ///
    /// Production wiring never calls this: the master only pushes its own
    /// certificate (see [`TlsCertificateSource`]) and never orders one because
    /// a sub-node asked, so the endpoint answers `cluster.internal`.
    pub fn attach_tls_signer(&self, signer: Arc<dyn TlsCsrSigner>) {
        // A second attach keeps the first signer; the runtime attaches once.
        let _ = self.tls_signer.set(signer);
    }

    /// Attaches the source consulted when a capable node (re)connects.
    pub fn attach_cloudflare_source(&self, source: Arc<dyn CloudflareTokenSource>) {
        let _ = self.cloudflare_source.set(source);
    }

    /// Attaches the source of the certificate sent to a capable sub-node when
    /// it (re)connects. Later renewals go through
    /// [`ClusterBroadcast::push_tls_certificate`].
    pub fn attach_tls_source(&self, source: Arc<dyn TlsCertificateSource>) {
        let _ = self.tls_source.set(source);
    }

    /// Broadcasts an encrypted auth snapshot to every connected node.
    ///
    /// Best-effort: offline nodes reconcile from the master's next snapshot.
    pub fn push_auth_snapshot(&self, snapshot: &serde_json::Value) {
        self.broadcast_handle().push_auth_snapshot(snapshot);
    }

    /// Stops accepting new connections and waits for the accept loop to exit.
    ///
    /// Established connections finish on their own; dropping the server also
    /// signals shutdown.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(endpoint) = self.quic_endpoint.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
        }
        if let Some(handle) = self.quic_handle.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ClusterServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// State shared by every route.
struct ServerState {
    ca: ClusterCa,
    store: ClusterStore,
    clock: Arc<dyn Clock>,
    node_cert_ttl: Duration,
    config_apply_timeout: Duration,
    tls_signer: Arc<OnceLock<Arc<dyn TlsCsrSigner>>>,
    cloudflare_source: Arc<OnceLock<Arc<dyn CloudflareTokenSource>>>,
    tls_source: Arc<OnceLock<Arc<dyn TlsCertificateSource>>>,
    config_sync: Arc<ConfigSync>,
    quotas: QuotaLimiter,
    write_executor: Arc<dyn WriteExecutor>,
    log_ingest: Arc<dyn LogIngest>,
    auth_snapshot: Option<Arc<dyn AuthSnapshotSource>>,
    rpc_pending: SharedRpcPending,
}

/// Authenticated peer identity extracted from the client certificate chain.
#[derive(Clone, Debug)]
pub(crate) struct PeerIdentity {
    fingerprint: String,
    pub(crate) node_id: Option<String>,
}

impl PeerIdentity {
    pub(crate) fn from_der(der: &[u8]) -> Self {
        Self {
            fingerprint: cert_fingerprint(der),
            node_id: node_id_from_der(der),
        }
    }
}

/// Connections currently open per authenticated `node_id`.
pub(crate) type NodeSlots = Arc<Mutex<HashMap<String, usize>>>;

/// One of a node's connection slots, released when the connection ends.
pub(crate) struct NodeSlot {
    slots: NodeSlots,
    node_id: String,
}

impl NodeSlot {
    /// Takes a slot for `node_id`, or `None` when it is at its cap.
    pub(crate) fn acquire(slots: &NodeSlots, node_id: String) -> Option<Self> {
        let mut map = slots.lock().unwrap_or_else(PoisonError::into_inner);
        let count = map.entry(node_id.clone()).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_NODE {
            return None;
        }
        *count += 1;
        Some(Self {
            slots: Arc::clone(slots),
            node_id,
        })
    }
}

impl Drop for NodeSlot {
    fn drop(&mut self) {
        let mut map = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.node_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.node_id);
            }
        }
    }
}

/// TCP peer address of the current cluster connection (from `TcpListener::accept`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerSocketAddr(pub SocketAddr);

/// Cluster axum router (TCP/HTTP/2 and QUIC/HTTP/3).
pub(crate) type ClusterRouter = Router;

pub(crate) fn rfc3339(time: SystemTime) -> String {
    dnscraft_common::time_fmt::rfc3339(time)
}
