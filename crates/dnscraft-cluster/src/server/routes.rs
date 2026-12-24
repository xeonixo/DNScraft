//! Axum route handlers for the cluster control plane (`/cluster/v1/*`).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use dnscraft_common::net::{MAX_CLUSTER_BODY_BYTES, MAX_CLUSTER_ENROLL_BODY_BYTES};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::{
    ClusterRouter, HeartbeatRequest, HeartbeatResponse, PROTOCOL_HEADER, PeerIdentity,
    PeerSocketAddr, ServerState, StatusWarning, TlsCsrRequest, TlsCsrResponse, rfc3339,
};
use crate::compress::{CAP_COMPRESS_ZSTD, maybe_decompress_body};
use crate::enroll::{PROTOCOL_VERSION, RenewRequest, enroll as run_enroll, renew as run_renew};
use crate::error::ClusterError;
use crate::log::{LogAck, LogBatch};
use crate::relay::WriteRelay;
use crate::rpc::RpcResponse;
use crate::sync::{
    AuthSnapshotPush, CAP_CLOUDFLARE_TOKEN, CAP_TLS_CERTIFICATE, ClientsDirectoryPush, ConfigAck,
    Hello, StreamError, StreamRecord,
};

const NDJSON: &str = "application/x-ndjson";

/// `node_id` proven by the authenticated client certificate for one request.
#[derive(Clone, Debug)]
struct AuthenticatedNode(String);

#[allow(private_interfaces)]
pub(super) fn cluster_router(state: Arc<ServerState>) -> ClusterRouter {
    router(state)
}

pub(super) fn router(state: Arc<ServerState>) -> Router {
    let protected = Router::new()
        .route("/cluster/v1/stream", get(stream))
        .route("/cluster/v1/ack", post(config_ack))
        .route("/cluster/v1/heartbeat", post(heartbeat))
        .route("/cluster/v1/logs", post(log_batch))
        .route("/cluster/v1/writes", post(write_relay))
        .route("/cluster/v1/renew", post(renew))
        .route("/cluster/v1/tls/certificate", post(tls_certificate))
        .route("/cluster/v1/clients-directory", post(clients_directory))
        .route("/cluster/v1/rpc-reply", post(rpc_reply))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            authenticate,
        ));

    Router::new()
        .route(
            "/cluster/v1/enroll",
            post(enroll).layer(DefaultBodyLimit::max(MAX_CLUSTER_ENROLL_BODY_BYTES)),
        )
        .merge(protected.layer(DefaultBodyLimit::max(MAX_CLUSTER_BODY_BYTES)))
        .fallback(not_found)
        .with_state(state)
}

/// Binds every protected request to a registered, non-revoked certificate.
///
/// `node_id` comes from the certificate SAN; the registry is queried by that
/// id and its stored fingerprint must equal the presented certificate's
/// fingerprint. A request payload is never consulted.
async fn authenticate(
    State(state): State<Arc<ServerState>>,
    mut request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<Option<PeerIdentity>>()
        .cloned()
        .flatten();
    let Some(peer) = peer else {
        return error_response(&ClusterError::TransportTls {
            message: "client certificate required".to_owned(),
        });
    };
    let Some(node_id) = peer.node_id else {
        return error_response(&ClusterError::TransportTls {
            message: "client certificate has no node_id DNS SAN".to_owned(),
        });
    };

    let node = match state.store.get_node(&node_id).await {
        Ok(Some(node)) => node,
        Ok(None) => return error_response(&ClusterError::NodeUnknown { node_id }),
        Err(error) => return error_response(&error),
    };
    if node.revoked {
        return error_response(&ClusterError::NodeRevoked { node_id });
    }
    if node.fingerprint != peer.fingerprint {
        // A certificate the node held before its last renewal stays valid
        // until it expires; anything else is not this node's certificate.
        match state
            .store
            .is_superseded_certificate(&node_id, &peer.fingerprint)
            .await
        {
            Ok(true) => {}
            Ok(false) => return error_response(&ClusterError::NodeUnknown { node_id }),
            Err(error) => return error_response(&error),
        }
    }
    request.extensions_mut().insert(AuthenticatedNode(node_id));
    next.run(request).await
}

async fn enroll(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<crate::enroll::EnrollRequest>,
) -> Response {
    // Unauthenticated: limited by one listener-wide bucket, not per node.
    if !state.quotas.allow_enroll(state.clock.now()) {
        return error_response(&quota_exceeded("", "enroll"));
    }
    match run_enroll(
        &state.ca,
        &state.store,
        state.clock.as_ref(),
        state.node_cert_ttl,
        request,
    )
    .await
    {
        Ok(response) => Json(response).into_response(),
        Err(error) => error_response(&error),
    }
}

async fn heartbeat(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    peer_addr: Option<Extension<PeerSocketAddr>>,
    Json(request): Json<HeartbeatRequest>,
) -> Response {
    if !crate::enroll::protocol_supported(request.protocol) {
        return error_response(&ClusterError::ProtocolVersion);
    }
    if !state.quotas.allow_heartbeat(&auth.0, state.clock.now()) {
        return error_response(&quota_exceeded(&auth.0, "heartbeat"));
    }
    let remote = peer_addr.map(|Extension(PeerSocketAddr(addr))| addr.to_string());
    if let Err(error) = state.store.mark_seen(&auth.0, remote.as_deref()).await {
        return error_response(&error);
    }
    if let Some(version) = request.applied_version
        && let Err(error) = state
            .store
            .set_applied_config_version(&auth.0, version)
            .await
    {
        return error_response(&error);
    }
    if let Some(version) = request
        .software_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.chars().count() <= 64 && !v.chars().any(char::is_control))
        && let Err(error) = state.store.set_software_version(&auth.0, version).await
    {
        return error_response(&error);
    }
    let now = state.clock.now();
    let mut warnings = Vec::new();
    if let Some(warning) = clock_skew_warning(
        request.time.as_deref(),
        now,
        state.quotas.limits().clock_skew_warning,
    ) {
        warnings.push(warning);
    }
    // A node that reports a version the master never published has diverged.
    // Master-wins still applies on its next Hello; this is only a warning.
    if let Some(applied) = request.applied_version
        && applied > state.config_sync.current_version().unwrap_or(0)
    {
        warnings.push(StatusWarning {
            code: ClusterError::MasterConflict.code().to_owned(),
            params: Some(json!({ "applied_version": applied })),
        });
    }
    if state
        .config_sync
        .degraded_nodes(state.config_apply_timeout)
        .contains(&auth.0)
    {
        warnings.push(StatusWarning {
            code: ClusterError::ConfigStale.code().to_owned(),
            params: Some(
                json!({ "config_apply_timeout_seconds": state.config_apply_timeout.as_secs() }),
            ),
        });
    }
    let queue_cap = state.quotas.limits().max_queued_offline_writes;
    if request.queue_depth > queue_cap {
        warnings.push(StatusWarning {
            code: ClusterError::OfflineWriteQueueFull.code().to_owned(),
            params: Some(json!({
                "queue_depth": request.queue_depth,
                "max_queued_offline_writes": queue_cap,
            })),
        });
    }
    Json(HeartbeatResponse {
        ok: true,
        received_at: rfc3339(now),
        warnings,
    })
    .into_response()
}

/// Warns when the node's reported clock differs from the master's by more than
/// `threshold`. A missing or unparseable timestamp is not fatal.
fn clock_skew_warning(
    reported: Option<&str>,
    now: SystemTime,
    threshold: Duration,
) -> Option<StatusWarning> {
    let reported = OffsetDateTime::parse(reported?, &Rfc3339).ok()?;
    let reported = SystemTime::from(reported);
    let skew = now
        .duration_since(reported)
        .unwrap_or_else(|error| error.duration());
    (skew > threshold).then(|| StatusWarning {
        code: ClusterError::ClockSkew.code().to_owned(),
        params: Some(json!({ "skew_seconds": skew.as_secs() })),
    })
}

/// Long-lived NDJSON downstream channel.
///
/// The sub-node may send its [`Hello`] as the GET request body; the header is
/// kept as a fallback for older peers. A protocol mismatch ends the stream with
/// a single `error` record. On success the master sends its `hello`, registers
/// the node for config pushes, and reconciles the node's `applied_version`
/// (master-wins on divergence).
async fn stream(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    peer_addr: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let hello = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<StreamRecord>(&body) {
            Ok(StreamRecord::Hello(hello)) => Some(hello),
            _ => return error_record(&ClusterError::ProtocolVersion),
        }
    };
    let peer_protocol = hello.as_ref().map(|hello| hello.protocol).or_else(|| {
        headers
            .get(PROTOCOL_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u32>().ok())
    });
    if peer_protocol.is_some_and(|version| !crate::enroll::protocol_supported(version)) {
        return error_record(&ClusterError::ProtocolVersion);
    }

    let remote = peer_addr.map(|Extension(PeerSocketAddr(addr))| addr.to_string());
    if let Err(error) = state.store.mark_seen(&auth.0, remote.as_deref()).await {
        return error_response(&error);
    }

    let last_applied_version = hello.as_ref().and_then(|hello| hello.last_applied_version);
    let capabilities = hello
        .as_ref()
        .map(|hello| hello.capabilities.clone())
        .unwrap_or_default();
    let wants_cloudflare = capabilities.iter().any(|c| c == CAP_CLOUDFLARE_TOKEN);
    let wants_tls = capabilities.iter().any(|c| c == CAP_TLS_CERTIFICATE);
    let (records, mut record_rx) = mpsc::channel::<StreamRecord>(8);
    // Backfill cursor: the sub-node resumes logging from this + 1.
    let master_highest_log_seq = state
        .log_ingest
        .highest_seq(&auth.0)
        .await
        .unwrap_or_default();
    let _ = records.try_send(StreamRecord::Hello(Hello {
        protocol: PROTOCOL_VERSION,
        node_id: auth.0.clone(),
        last_applied_version: state.config_sync.current_version(),
        last_acked_log_seq: Some(master_highest_log_seq),
        capabilities: vec![
            CAP_COMPRESS_ZSTD.to_owned(),
            CAP_CLOUDFLARE_TOKEN.to_owned(),
            crate::rpc::CAP_REVERSE_RPC.to_owned(),
        ],
    }));
    // Reconcile auth on every (re)connection: the change watcher alone means a
    // node that was offline across a revocation would keep the stale snapshot.
    // The channel is empty here, so this cannot be dropped by backpressure.
    if let Some(source) = &state.auth_snapshot
        && let Ok(snapshot) = source.snapshot().await
    {
        let _ = records.try_send(StreamRecord::AuthSnapshotPush(AuthSnapshotPush {
            protocol: PROTOCOL_VERSION,
            snapshot,
        }));
    }
    let generation =
        state
            .config_sync
            .register(&auth.0, last_applied_version, capabilities, records);
    if wants_cloudflare
        && let Some(source) = state.cloudflare_source.get()
        && let Some(token) = source.token_for(&auth.0).await
    {
        state
            .config_sync
            .send_cloudflare_token(&auth.0, Some(&token));
    }
    if wants_tls
        && let Some(source) = state.tls_source.get()
        && let Some((chain_pem, key_pem)) = source.certificate().await
    {
        state
            .config_sync
            .send_tls_certificate(&auth.0, &chain_pem, &key_pem);
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(8);
    let config_sync = Arc::clone(&state.config_sync);
    let store = state.store.clone();
    let node_id = auth.0.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                record = record_rx.recv() => {
                    let Some(record) = record else { break };
                    // Defence in depth: a revoke that did not go through the
                    // admin disconnect path still terminates the stream before
                    // the next push is delivered.
                    if let Ok(Some(node)) = store.get_node(&node_id).await
                        && node.revoked
                    {
                        let error = StreamRecord::Error {
                            error: StreamError {
                                code: ClusterError::NodeRevoked {
                                    node_id: node_id.clone(),
                                }
                                .code()
                                .to_owned(),
                                params: Some(json!({ "node_id": &node_id })),
                            },
                        };
                        if let Ok(line) = serde_json::to_string(&error) {
                            let mut bytes = line.into_bytes();
                            bytes.push(b'\n');
                            let _ = tx.send(Ok(Bytes::from(bytes))).await;
                        }
                        break;
                    }
                    let Ok(line) = serde_json::to_string(&record) else { continue };
                    let mut bytes = line.into_bytes();
                    bytes.push(b'\n');
                    if tx.send(Ok(Bytes::from(bytes))).await.is_err() {
                        break;
                    }
                }
                () = tx.closed() => break,
            }
        }
        config_sync.unregister(&node_id, generation);
    });

    let mut response = Body::from_stream(ReceiverStream::new(rx)).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(NDJSON));
    response
}

/// `POST /cluster/v1/clients-directory` body from a UniFi sync_owner.
#[derive(Debug, Deserialize)]
struct ClientsDirectoryBody {
    profile_id: String,
    generation: u64,
    observations: serde_json::Value,
    networks: serde_json::Value,
}

/// `POST /cluster/v1/clients-directory` — fan-out a UniFi directory snapshot.
///
/// The authenticated node is the sync_owner; the master does not re-validate
/// ownership here (config replication already agreed the binding). Receivers
/// ignore profiles they are not bound to.
async fn clients_directory(
    State(state): State<Arc<ServerState>>,
    Extension(_auth): Extension<AuthenticatedNode>,
    body: Bytes,
) -> Response {
    let Ok(body) = serde_json::from_slice::<ClientsDirectoryBody>(&body) else {
        return error_response(&ClusterError::Internal {
            message: "clients-directory body invalid".to_owned(),
        });
    };
    if body.profile_id.trim().is_empty() {
        return error_response(&ClusterError::Internal {
            message: "clients-directory profile_id required".to_owned(),
        });
    }
    state
        .config_sync
        .broadcast(StreamRecord::ClientsDirectoryPush(ClientsDirectoryPush {
            protocol: PROTOCOL_VERSION,
            profile_id: body.profile_id,
            generation: body.generation,
            observations: body.observations,
            networks: body.networks,
        }));
    Json(json!({ "ok": true })).into_response()
}

/// `POST /cluster/v1/ack` — records a sub-node's applied config version.
async fn config_ack(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    Json(ack): Json<ConfigAck>,
) -> Response {
    if ack.applied_version < 0 {
        return error_response(&ClusterError::ConfigApply {
            message: "applied_version must not be negative".to_owned(),
        });
    }
    state.config_sync.ack(&auth.0, ack.applied_version);
    match state
        .store
        .set_applied_config_version(&auth.0, ack.applied_version)
        .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(error) => error_response(&error),
    }
}

/// `POST /cluster/v1/rpc-reply` — completes a reverse RPC waiter on the master.
async fn rpc_reply(
    State(state): State<Arc<ServerState>>,
    Extension(_auth): Extension<AuthenticatedNode>,
    Json(response): Json<RpcResponse>,
) -> Response {
    if state.rpc_pending.complete(response) {
        Json(json!({ "ok": true })).into_response()
    } else {
        error_response(&ClusterError::RpcUnavailable {
            reason: "no waiter for request_id".to_owned(),
        })
    }
}

/// `POST /cluster/v1/logs` — ingests one contiguous query-log batch.
///
/// The body is parsed by hand so a malformed batch yields
/// `cluster.log_stream.invalid` rather than axum's rejection. `node_id` is
/// taken from the certificate; the payload copy must match it. The ingest hook
/// owns deduplication and gap recording.
async fn log_batch(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    body: Bytes,
) -> Response {
    // Charge the raw payload before parsing, so malformed floods are bounded
    // too. Exceeding the per-node byte budget rejects the batch; the node keeps
    // its contiguous sequence and can retry after the bucket refills.
    if !state
        .quotas
        .allow_log_bytes(&auth.0, body.len() as u64, state.clock.now())
    {
        return error_response(&quota_exceeded(&auth.0, "log byte"));
    }
    let plain = match maybe_decompress_body(&body) {
        Ok(plain) => plain,
        Err(error) => return error_response(&error),
    };
    let batch: LogBatch = match serde_json::from_slice(&plain) {
        Ok(batch) => batch,
        Err(_) => {
            return error_response(&ClusterError::LogStreamInvalid {
                reason: "malformed log batch".to_owned(),
            });
        }
    };
    if let Err(error) = batch.validate(&auth.0) {
        return error_response(&error);
    }
    match state
        .log_ingest
        .ingest(&auth.0, batch.first_seq, batch.last_seq, &batch.records)
        .await
    {
        Ok(acked_seq) => Json(LogAck { acked_seq }).into_response(),
        Err(error) => error_response(&error),
    }
}

/// `POST /cluster/v1/writes` — executes a write relayed by a sub-node.
///
/// The same status and body the canonical handler produced are returned, so
/// the sub-node can relay them verbatim. RBAC re-check, persistence, apply and
/// idempotency belong to the [`crate::relay::WriteExecutor`].
async fn write_relay(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    Json(relay): Json<WriteRelay>,
) -> Response {
    if !state.quotas.allow_relay(&auth.0, state.clock.now()) {
        return error_response(&quota_exceeded(&auth.0, "relay request"));
    }
    match state
        .write_executor
        .execute(
            &auth.0,
            &relay.request_id,
            relay.actor,
            relay.method,
            relay.path,
            relay.body,
            relay.if_match,
            relay.idempotency_key,
        )
        .await
    {
        Ok(response) => {
            let status =
                StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(response.body)).into_response()
        }
        Err(error) => error_response(&error),
    }
}

/// `POST /cluster/v1/tls/certificate` — signs a sub-node's TLS certificate
/// request through the master's signer. The response is the chain only; the
/// key in the CSR never leaves the node.
async fn tls_certificate(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    Json(request): Json<TlsCsrRequest>,
) -> Response {
    if let Err(error) = request.check_protocol() {
        return error_response(&error);
    }
    let Some(signer) = state.tls_signer.get() else {
        return error_response(&ClusterError::Internal {
            message: "certificate relay disabled; certificates are pushed".to_owned(),
        });
    };
    match signer.sign(&auth.0, &request.csr_pem).await {
        Ok(chain_pem) => Json(TlsCsrResponse { chain_pem }).into_response(),
        Err(error) => error_response(&error),
    }
}

/// `POST /cluster/v1/renew` — signs a fresh certificate for the authenticated
/// node and makes it current. The previous certificate stays accepted until it
/// expires.
async fn renew(
    State(state): State<Arc<ServerState>>,
    Extension(auth): Extension<AuthenticatedNode>,
    Json(request): Json<RenewRequest>,
) -> Response {
    match run_renew(
        &state.ca,
        &state.store,
        state.clock.as_ref(),
        state.node_cert_ttl,
        &auth.0,
        request,
    )
    .await
    {
        Ok(response) => Json(response).into_response(),
        Err(error) => error_response(&error),
    }
}

/// A node exceeded one of its `[cluster.quota]` rate limits (HTTP 429).
fn quota_exceeded(node_id: &str, what: &str) -> ClusterError {
    ClusterError::QuotaExceeded {
        node_id: node_id.to_owned(),
        what: what.to_owned(),
    }
}

/// A stream terminated by one `error` record.
fn error_record(error: &ClusterError) -> Response {
    let record = StreamRecord::Error {
        error: StreamError {
            code: error.code().to_owned(),
            params: None,
        },
    };
    let line = serde_json::to_string(&record).unwrap_or_default();
    let mut response = Body::from(format!("{line}\n")).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(NDJSON));
    response
}

/// Phase 4/5 routes exist but are not served yet.
async fn not_found(uri: Uri) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "error": {
                "code": "control_api.not_found",
                "params": { "what": uri.path() },
            },
        })),
    )
        .into_response()
}

fn error_response(error: &ClusterError) -> Response {
    let status = match error {
        ClusterError::TransportTls { .. }
        | ClusterError::NodeUnknown { .. }
        | ClusterError::NodeRevoked { .. }
        | ClusterError::JoinTokenInvalid
        | ClusterError::JoinTokenExpired => StatusCode::FORBIDDEN,
        ClusterError::NodeAlreadyJoined { .. } | ClusterError::NodeNotRevoked { .. } => {
            StatusCode::CONFLICT
        }
        ClusterError::ProtocolVersion
        | ClusterError::RoleInvalid { .. }
        | ClusterError::LogStreamInvalid { .. }
        | ClusterError::LogGap { .. } => StatusCode::BAD_REQUEST,
        ClusterError::MasterUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        ClusterError::QuotaExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let mut body = json!({ "error": { "code": error.code() } });
    match error {
        ClusterError::NodeUnknown { node_id } | ClusterError::NodeRevoked { node_id } => {
            body["error"]["params"] = json!({ "node_id": node_id });
        }
        ClusterError::NodeAlreadyJoined { node_id } | ClusterError::NodeNotRevoked { node_id } => {
            body["error"]["params"] = json!({ "node_id": node_id });
        }
        ClusterError::RoleInvalid { reason } | ClusterError::LogStreamInvalid { reason } => {
            body["error"]["params"] = json!({ "reason": reason });
        }
        ClusterError::LogGap { missing } => {
            body["error"]["params"] = json!({ "missing": missing });
        }
        ClusterError::QuotaExceeded { node_id, what } => {
            body["error"]["params"] = json!({ "node_id": node_id, "what": what });
        }
        _ => {}
    }
    (status, Json(body)).into_response()
}
