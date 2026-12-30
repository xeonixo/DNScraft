//! N8: DoH HTTP/2 + HTTP/1.1 tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use dnscraft_listeners::{
    DNS_MESSAGE_TYPE, DohPath, DohServeParams, DohStats, DohWireError, Exposure, FakeHandler,
    Limits, ListenerConfig, MAX_DOH_PAYLOAD, PAD_BLOCK, PolicyClientIds, Protocol, PublicConfig,
    QueryHandler, SniGate, SystemClock, TcpServeParams, TcpStats, TlsStats, WebSlot, cache_max_age,
    extract_wire, parse_doh_path, read_frame, serve_doh, serve_tcp, write_frame,
};
use dnscraft_policy::ListenerId;
use dnscraft_policy::{PolicyAnswer, PolicyError, RequestContext};
use dnscraft_proto::{Class, Message, Name, RData, Rcode, Record, RecordType};
use dnscraft_tls::{CertResolver, ReservedLabels};
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use support::certs::example_dns_cert;
use support::{
    encode_a_query, encode_a_query_edns, fake_a_answer, policy_engine_with_client_ids, poll_until,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot, watch};
use tokio_rustls::TlsConnector;

const DOMAIN: &str = "example.com";

fn install_ring() {
    let _ = default_provider().install_default();
}

fn listener_doh(addr: SocketAddr, exposure: Exposure) -> ListenerConfig {
    ListenerConfig {
        node_id: None,
        nodes: Vec::new(),
        id: ListenerId::new("test-doh").unwrap(),
        protocol: Protocol::Doh,
        address: addr,
        exposure,
        h3: false,
        tls_policy: None,
    }
}

#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn connector(alpn: &[&[u8]]) -> TlsConnector {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    cfg.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(cfg))
}

struct DohHarness {
    addr: SocketAddr,
    stats: Arc<DohStats>,
    shutdown: watch::Sender<bool>,
    join: tokio::task::JoinHandle<Result<(), dnscraft_listeners::ListenersError>>,
}

impl DohHarness {
    async fn spawn(
        exposure: Exposure,
        limits: Limits,
        gate: SniGate,
        certs: Arc<CertResolver>,
        answer_ttl: u32,
    ) -> Self {
        let mut answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
        if let Some(rr) = answer.message.answers.first_mut() {
            rr.ttl = answer_ttl;
        }
        Self::spawn_with(
            exposure,
            limits,
            gate,
            certs,
            Arc::new(FakeHandler::new(answer)),
        )
        .await
    }

    async fn spawn_with<H: QueryHandler + 'static>(
        exposure: Exposure,
        limits: Limits,
        gate: SniGate,
        certs: Arc<CertResolver>,
        handler: Arc<H>,
    ) -> Self {
        Self::spawn_web(
            exposure,
            limits,
            gate,
            certs,
            handler,
            Arc::default(),
            exposure == Exposure::Public,
        )
        .await
    }

    async fn spawn_web<H: QueryHandler + 'static>(
        exposure: Exposure,
        limits: Limits,
        gate: SniGate,
        certs: Arc<CertResolver>,
        handler: Arc<H>,
        web: Arc<WebSlot>,
        loopback_is_public: bool,
    ) -> Self {
        Self::spawn_web_proxies(
            exposure,
            limits,
            gate,
            certs,
            handler,
            web,
            loopback_is_public,
            Vec::new(),
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_web_proxies<H: QueryHandler + 'static>(
        exposure: Exposure,
        limits: Limits,
        gate: SniGate,
        certs: Arc<CertResolver>,
        handler: Arc<H>,
        web: Arc<WebSlot>,
        loopback_is_public: bool,
        trusted_proxies: Vec<std::net::IpAddr>,
        event_sink: Option<Arc<dyn dnscraft_listeners::QueryEventSink>>,
    ) -> Self {
        let stats = Arc::new(DohStats::default());
        let tls_stats = Arc::new(TlsStats::default());
        let (bound_tx, bound_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let public = PublicConfig {
            ban_strikes: 5,
            ..PublicConfig::default()
        };
        let admission = if loopback_is_public {
            support::public_test_admission(&limits, &public)
        } else {
            support::admission_for(&limits, &public)
        };
        let join = tokio::spawn(serve_doh(DohServeParams {
            listener: listener_doh(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), exposure),
            limits,
            admission,
            handler,
            clock: Arc::new(SystemClock),
            stats: Arc::clone(&stats),
            tls_stats,
            certs,
            sni_gate: Arc::new(gate),
            event_sink,
            alt_svc_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0)),
            web,
            cluster: std::sync::Arc::new(dnscraft_listeners::ClusterSlot::default()),
            bound: bound_tx,
            shutdown: shutdown_rx,
            trusted_proxies: std::sync::Arc::new(std::sync::RwLock::new(trusted_proxies)),
        }));
        let addr = tokio::time::timeout(Duration::from_secs(2), bound_rx)
            .await
            .unwrap()
            .unwrap();
        Self {
            addr,
            stats,
            shutdown: shutdown_tx,
            join,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

async fn doh_exchange_h1(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let connector = connector(&[b"http/1.1"]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn doh_exchange_h2(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let connector = connector(&[b"h2"]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

fn get_req(path_and_query: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .uri(format!("https://dns.example.com{path_and_query}"))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn post_req(path: &str, body: Bytes, content_type: Option<&str>) -> Request<Full<Bytes>> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(format!("https://dns.example.com{path}"));
    if let Some(ct) = content_type {
        b = b.header(header::CONTENT_TYPE, ct);
    }
    b.body(Full::new(body)).unwrap()
}

#[test]
fn path_and_wire_helpers() {
    assert_eq!(
        parse_doh_path("/dns-query/PHONE"),
        DohPath::ClientId("phone".into())
    );
    assert_eq!(
        extract_wire(
            &Method::DELETE,
            &"/dns-query".parse::<Uri>().unwrap(),
            None,
            b""
        ),
        Err(DohWireError::MethodNotAllowed)
    );
}

#[tokio::test]
async fn doh_follows_core_formerr_and_drop_rules() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let h = DohHarness::spawn(Exposure::Local, Limits::default(), gate, certs, 60).await;

    // Undecodable body with a parseable header → FORMERR (core rule).
    let mut hdr = Vec::new();
    dnscraft_proto::Header {
        id: 0,
        rd: true,
        ..dnscraft_proto::Header::default()
    }
    .encode(
        &mut hdr,
        dnscraft_proto::Counts {
            qd: 1,
            an: 0,
            ns: 0,
            ar: 0,
        },
    );
    let (status, _, body) = doh_exchange_h2(
        h.addr,
        post_req("/dns-query", Bytes::from(hdr), Some(DNS_MESSAGE_TYPE)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(Message::decode(&body).unwrap().rcode(), Rcode::FORMERR);

    // QR=1 → dropped silently: no DNS answer, HTTP 400.
    let mut q = Message::query(0, Name::from_ascii("example.com.").unwrap(), RecordType::A);
    q.header.qr = true;
    let (status, _, body) = doh_exchange_h2(
        h.addr,
        post_req(
            "/dns-query",
            Bytes::from(q.encode().unwrap()),
            Some(DNS_MESSAGE_TYPE),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.is_empty());

    h.stop().await;
}

#[tokio::test]
async fn get_post_match_do53_h2_and_h1() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
    let handler = Arc::new(FakeHandler::new(answer.clone()));

    // Do53 TCP baseline (no pad).
    let tcp_stats = Arc::new(TcpStats::default());
    let (tcp_tx, tcp_rx) = oneshot::channel();
    let (tcp_sd_tx, tcp_sd_rx) = watch::channel(false);
    let tcp_join = tokio::spawn(serve_tcp(TcpServeParams {
        listener: ListenerConfig {
            node_id: None,
            nodes: Vec::new(),
            id: ListenerId::new("tcp-base").unwrap(),
            protocol: Protocol::Tcp53,
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            exposure: Exposure::Local,
            h3: false,
            tls_policy: None,
        },
        limits: Limits::default(),
        admission: support::fresh_admission(),
        handler,
        clock: Arc::new(SystemClock),
        stats: tcp_stats,
        ddr: None,
        event_sink: None,
        bound: tcp_tx,
        shutdown: tcp_sd_rx,
    }));
    let tcp_addr = tokio::time::timeout(Duration::from_secs(2), tcp_rx)
        .await
        .unwrap()
        .unwrap();
    let q = encode_a_query_edns(99, "example.com.", 1232);
    let mut tcp_c = TcpStream::connect(tcp_addr).await.unwrap();
    write_frame(&mut tcp_c, &q).await.unwrap();
    let tcp_resp = read_frame(&mut tcp_c).await.unwrap();
    let _ = tcp_sd_tx.send(true);
    let _ = tcp_join.await;

    let h = DohHarness::spawn(Exposure::Local, Limits::default(), gate, certs, 60).await;
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let tcp_rdata = Message::decode(&tcp_resp).unwrap().answers[0].rdata.clone();

    let check = |label: &str, status: StatusCode, headers: &http::HeaderMap, body: &Bytes| {
        assert_eq!(status, StatusCode::OK, "{label}");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            DNS_MESSAGE_TYPE,
            "{label}"
        );
        let msg = Message::decode(body).unwrap();
        assert_eq!(msg.header.id, 0, "{label} id must be 0");
        assert_eq!(msg.rcode(), Rcode::NOERROR, "{label}");
        assert_eq!(msg.answers[0].rdata, tcp_rdata, "{label}");
        assert_eq!(body.len() % PAD_BLOCK, 0, "{label} padding");
        assert_eq!(
            headers.get(header::CACHE_CONTROL).unwrap(),
            "max-age=60",
            "{label}"
        );
    };

    let (s, hdr, body) = doh_exchange_h2(h.addr, get_req(&format!("/dns-query?dns={enc}"))).await;
    check("h2-get", s, &hdr, &body);
    let (s, hdr, body) = doh_exchange_h2(
        h.addr,
        post_req("/dns-query", Bytes::from(q.clone()), Some(DNS_MESSAGE_TYPE)),
    )
    .await;
    check("h2-post", s, &hdr, &body);
    let (s, hdr, body) = doh_exchange_h1(h.addr, get_req(&format!("/dns-query?dns={enc}"))).await;
    check("h1-get", s, &hdr, &body);
    let (s, hdr, body) = doh_exchange_h1(
        h.addr,
        post_req("/dns-query", Bytes::from(q), Some(DNS_MESSAGE_TYPE)),
    )
    .await;
    check("h1-post", s, &hdr, &body);

    h.stop().await;
}

#[tokio::test]
async fn error_status_table() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(Arc::clone(&engine))),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    // Local: bare path OK for errors that don't need DNS.
    let local = DohHarness::spawn(
        Exposure::Local,
        Limits::default(),
        gate.clone(),
        Arc::clone(&certs),
        30,
    )
    .await;

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);

    // 405
    let put = Request::builder()
        .method(Method::PUT)
        .uri("https://dns.example.com/dns-query")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (s, _, _) = doh_exchange_h2(local.addr, put).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);

    // 415
    let (s, _, _) = doh_exchange_h2(
        local.addr,
        post_req("/dns-query", Bytes::from(q.clone()), Some("text/plain")),
    )
    .await;
    assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 400 padded base64
    let (s, _, _) = doh_exchange_h2(local.addr, get_req(&format!("/dns-query?dns={enc}="))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 413
    let big = vec![0u8; MAX_DOH_PAYLOAD + 1];
    let (s, _, _) = doh_exchange_h2(
        local.addr,
        post_req("/dns-query", Bytes::from(big), Some(DNS_MESSAGE_TYPE)),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);

    // 404 other path
    let (s, _, _) = doh_exchange_h2(local.addr, get_req(&format!("/nope?dns={enc}"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    local.stop().await;

    // Public path rules
    let public = DohHarness::spawn(
        Exposure::Public,
        Limits {
            rate_per_source: dnscraft_listeners::TokenRate {
                per_second: 1,
                burst: 1,
            },
            ..Limits::default()
        },
        gate,
        certs,
        30,
    )
    .await;

    // bare path on public → 404 no strike
    let (s, _, _) = doh_exchange_h2(public.addr, get_req(&format!("/dns-query?dns={enc}"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(public.stats.path_strikes.load(Ordering::Relaxed), 0);

    // unknown id → 404 + strike
    let (s, _, _) = doh_exchange_h2(
        public.addr,
        get_req(&format!("/dns-query/unknown?dns={enc}")),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    poll_until(
        || public.stats.path_strikes.load(Ordering::Relaxed) >= 1,
        Duration::from_secs(2),
    )
    .await;

    // registered + rate limit → 429 (burst 1: first OK, second 429)
    let (s1, _, _) =
        doh_exchange_h2(public.addr, get_req(&format!("/dns-query/phone?dns={enc}"))).await;
    assert_eq!(s1, StatusCode::OK);
    let (s2, _, _) =
        doh_exchange_h2(public.addr, get_req(&format!("/dns-query/phone?dns={enc}"))).await;
    assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);

    public.stop().await;
}

#[test]
fn cache_max_age_min_ttl() {
    let q = Message::query(1, Name::from_ascii("example.com.").unwrap(), RecordType::A);
    let mut resp = Message::response_to(&q);
    resp.answers.push(Record::new(
        Name::from_ascii("example.com.").unwrap(),
        Class::IN,
        120,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    resp.answers.push(Record::new(
        Name::from_ascii("example.com.").unwrap(),
        Class::IN,
        45,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    ));
    let wire = resp.encode().unwrap();
    assert_eq!(cache_max_age(&wire), Some(45));
}

struct HangHandler {
    release: Arc<Notify>,
    answer: PolicyAnswer,
}

impl QueryHandler for HangHandler {
    async fn handle(&self, _ctx: RequestContext) -> Result<PolicyAnswer, PolicyError> {
        self.release.notified().await;
        Ok(self.answer.clone())
    }
}

/// Handler that signals entry and stays blocked until `open` becomes `true`
/// (a watch gate lets every already-entered and later request through).
struct GatedDohHandler {
    count: Arc<AtomicUsize>,
    open: watch::Receiver<bool>,
    answer: PolicyAnswer,
}

impl QueryHandler for GatedDohHandler {
    async fn handle(&self, _ctx: RequestContext) -> Result<PolicyAnswer, PolicyError> {
        self.count.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.clone();
        while !*open.borrow() {
            if open.changed().await.is_err() {
                break;
            }
        }
        Ok(self.answer.clone())
    }
}

#[tokio::test(start_paused = true)]
async fn doh_partial_headers_closed() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let idle = Duration::from_secs(5);
    let h = DohHarness::spawn(
        Exposure::Local,
        Limits {
            tcp_idle_timeout: idle,
            ..Limits::default()
        },
        gate,
        certs,
        60,
    )
    .await;

    let connector = connector(&[b"http/1.1"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    // Incomplete request-line / headers — header_read_timeout should close.
    tls.write_all(b"GET /dns-query HTTP/1.1\r\nHost: dns.example.com\r\n")
        .await
        .unwrap();
    tokio::time::advance(idle + Duration::from_secs(1)).await;
    let mut buf = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(1), tls.read(&mut buf)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
        "partial headers must close the connection: {closed:?}"
    );
    h.stop().await;
}

/// A POST that sends complete headers and then stalls mid-body must get `408` once the
/// read budget (`tcp_idle_timeout`) elapses, and the connection must close with it.
#[tokio::test]
async fn doh_slow_body_gets_408_and_closes() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    // Real time: the body deadline is measured by the system clock.
    let idle = Duration::from_millis(300);
    let h = DohHarness::spawn(
        Exposure::Local,
        Limits {
            tcp_idle_timeout: idle,
            ..Limits::default()
        },
        gate,
        certs,
        60,
    )
    .await;

    let connector = connector(&[b"http/1.1"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    // Promise 64 body bytes, send 3, then stall.
    tls.write_all(
        b"POST /dns-query HTTP/1.1\r\nHost: dns.example.com\r\n\
          Content-Type: application/dns-message\r\nContent-Length: 64\r\n\r\nabc",
    )
    .await
    .unwrap();

    let mut buf = Vec::new();
    // Ends when the server closes the connection; a timeout here is also a failure below.
    let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("HTTP/1.1 408"),
        "expected 408, got: {text:?}"
    );
    assert_eq!(h.stats.request_timeouts.load(Ordering::Relaxed), 1);
    poll_until(
        || h.stats.closed.load(Ordering::Relaxed) >= 1,
        Duration::from_secs(3),
    )
    .await;
    h.stop().await;
}

#[tokio::test]
async fn doh_idle_h1_keepalive_closed() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    // Real time (not start_paused): paused auto-advance races header_read_timeout.
    let idle = Duration::from_millis(300);
    let h = DohHarness::spawn(
        Exposure::Local,
        Limits {
            tcp_idle_timeout: idle,
            ..Limits::default()
        },
        gate,
        certs,
        60,
    )
    .await;

    let connector = connector(&[b"http/1.1"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    let conn_task = tokio::spawn(conn);

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let resp = sender
        .send_request(get_req(&format!("/dns-query?dns={enc}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();

    poll_until(
        || h.stats.closed.load(Ordering::Relaxed) >= 1,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(h.stats.closed.load(Ordering::Relaxed), 1);
    let next = sender
        .send_request(get_req(&format!("/dns-query?dns={enc}")))
        .await;
    assert!(next.is_err(), "idle h1 keep-alive must close: {next:?}");
    let _ = conn_task.await;
    h.stop().await;
}

#[tokio::test]
async fn doh_idle_h2_ping_keepalive_closed() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let idle = Duration::from_millis(400);
    let h = DohHarness::spawn(
        Exposure::Local,
        Limits {
            tcp_idle_timeout: idle,
            ..Limits::default()
        },
        gate,
        certs,
        60,
    )
    .await;

    let connector = connector(&[b"h2"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    // Client sends PINGs while idle — must not count as application activity.
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(Duration::from_millis(50))
        .keep_alive_while_idle(true)
        .handshake(io)
        .await
        .unwrap();
    let conn_task = tokio::spawn(conn);

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let resp = sender
        .send_request(get_req(&format!("/dns-query?dns={enc}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();

    poll_until(
        || h.stats.closed.load(Ordering::Relaxed) >= 1,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        h.stats.closed.load(Ordering::Relaxed),
        1,
        "h2 PING keep-alive must not prevent application idle close"
    );
    let _ = conn_task.await;
    h.stop().await;
}

/// A dead peer — e.g. a phone that lost connectivity mid-drive — never closes
/// its connection and never reacts to the server's close request. After the
/// idle close request the server must not wait for the peer forever: the
/// shutdown grace closes the connection and frees the per-source slot, so the
/// next connection from the same source is admitted.
#[tokio::test]
async fn doh_idle_dead_peer_grace_frees_per_source_slot() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let idle = Duration::from_millis(300);
    let h = DohHarness::spawn(
        Exposure::Local,
        Limits {
            tcp_idle_timeout: idle,
            max_connections_per_source: 1,
            ..Limits::default()
        },
        gate,
        certs,
        60,
    )
    .await;

    // Frozen-path proxy: relays until told to freeze, then holds both sockets
    // open without relaying a single byte — the server-side view of a peer
    // that silently vanished (no FIN, no RST, no h2 frames).
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let server_addr = h.addr;
    let (freeze_tx, freeze_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        let server = TcpStream::connect(server_addr).await.unwrap();
        let (mut client_r, mut client_w) = client.into_split();
        let (mut server_r, mut server_w) = server.into_split();
        let mut freeze = freeze_rx;
        tokio::select! {
            r = tokio::io::copy(&mut client_r, &mut server_w) => { let _ = r; }
            r = tokio::io::copy(&mut server_r, &mut client_w) => { let _ = r; }
            _ = async {
                loop {
                    if *freeze.borrow() {
                        return;
                    }
                    if freeze.changed().await.is_err() {
                        return;
                    }
                }
            } => {
                // Frozen mid-path: park holding both sockets, close nothing.
                std::future::pending::<()>().await;
            }
        }
    });

    let connector = connector(&[b"h2"]);
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(hyper_util::rt::TokioTimer::new())
        .handshake(io)
        .await
        .unwrap();
    let _conn_task = tokio::spawn(conn);

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let resp = sender
        .send_request(get_req(&format!("/dns-query?dns={enc}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();

    // Vanish mid-path: the peer stops reacting to anything.
    freeze_tx.send(true).unwrap();

    // Idle (300 ms) -> close request -> grace (5 s) -> close despite silence.
    poll_until(
        || h.stats.closed.load(Ordering::Relaxed) >= 1,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(
        h.stats.closed.load(Ordering::Relaxed),
        1,
        "dead peer must be closed by the shutdown grace"
    );

    // The per-source slot must be free again (limit is 1): a fresh connection
    // from the same source is admitted and answers.
    let (status, _, _) = doh_exchange_h1(h.addr, get_req(&format!("/dns-query?dns={enc}"))).await;
    assert_eq!(status, StatusCode::OK, "slot must be released after grace");

    h.stop().await;
}

#[tokio::test]
async fn doh_h2_stream_cap() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let release = Arc::new(Notify::new());
    let h = DohHarness::spawn_with(
        Exposure::Local,
        Limits {
            max_queries_per_connection: 2,
            ..Limits::default()
        },
        gate,
        certs,
        Arc::new(HangHandler {
            release: Arc::clone(&release),
            answer: fake_a_answer(Ipv4Addr::new(192, 0, 2, 44)),
        }),
    )
    .await;

    let connector = connector(&[b"h2"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let r1 = sender.send_request(get_req(&format!("/dns-query?dns={enc}")));
    let r2 = sender.send_request(get_req(&format!("/dns-query?dns={enc}")));
    tokio::pin!(r1);
    tokio::pin!(r2);
    // Drive the two hanging streams far enough to occupy the cap.
    let _ = tokio::time::timeout(Duration::from_millis(100), async {
        tokio::select! {
            biased;
            _ = &mut r1 => {}
            _ = &mut r2 => {}
            () = tokio::task::yield_now() => {}
        }
    })
    .await;

    let third = tokio::time::timeout(
        Duration::from_millis(300),
        sender.send_request(get_req(&format!("/dns-query?dns={enc}"))),
    )
    .await;
    assert!(
        third.is_err() || third.as_ref().ok().is_some_and(|r| r.is_err()),
        "third concurrent h2 stream must be blocked by max_concurrent_streams"
    );

    release.notify_waiters();
    h.stop().await;
}

/// GL5: malformed DoH framing (bad method/content-type/base64/oversized body)
/// records `StrikeReason::MalformedFraming`, so repeated abuse bans the source.
#[tokio::test]
async fn malformed_doh_requests_record_ban_strikes() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    // Public listener: loopback counts as public; harness threshold is 5.
    let h = DohHarness::spawn(Exposure::Public, Limits::default(), gate, certs, 30).await;

    for _ in 0..5 {
        let (status, _, _) = doh_exchange_h2(
            h.addr,
            post_req(
                "/dns-query/phone",
                Bytes::from_static(b"not-dns"),
                Some("text/plain"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // Five malformed requests reached the strike threshold: the next
    // connection is dropped before the TLS handshake.
    let connector = connector(&[b"h2"]);
    let tcp = TcpStream::connect(h.addr).await.unwrap();
    let name = ServerName::try_from("dns.example.com").unwrap();
    assert!(
        connector.connect(name, tcp).await.is_err(),
        "malformed DoH requests must accumulate ban strikes"
    );

    h.stop().await;
}

/// GL3: `max_inflight_per_listener` caps concurrent DoH requests across
/// connections (in addition to the per-connection HTTP/2 stream cap).
#[tokio::test]
async fn listener_inflight_cap_applies_to_doh() {
    install_ring();
    let engine = policy_engine_with_client_ids(&[]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let (open_tx, open_rx) = watch::channel(false);
    let count = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(GatedDohHandler {
        count: Arc::clone(&count),
        open: open_rx,
        answer: fake_a_answer(Ipv4Addr::new(192, 0, 2, 67)),
    });
    let h = DohHarness::spawn_with(
        Exposure::Local,
        Limits {
            max_inflight_per_listener: 1,
            ..Limits::default()
        },
        gate,
        certs,
        handler,
    )
    .await;

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let addr = h.addr;
    let first = {
        let enc = enc.clone();
        tokio::spawn(async move {
            doh_exchange_h1(addr, get_req(&format!("/dns-query?dns={enc}"))).await
        })
    };
    let second = tokio::spawn(async move {
        doh_exchange_h1(addr, get_req(&format!("/dns-query?dns={enc}"))).await
    });

    poll_until(|| count.load(Ordering::SeqCst) >= 1, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "second DoH request must wait for the listener in-flight cap"
    );

    open_tx.send(true).unwrap();
    let (s1, _, _) = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first request")
        .unwrap();
    let (s2, _, _) = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second request")
        .unwrap();
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(count.load(Ordering::SeqCst), 2);

    h.stop().await;
}

/// GL4: DoH shutdown waits for an in-flight request (up to the grace period)
/// instead of dropping the connection immediately.
#[tokio::test]
async fn shutdown_drains_inflight_doh_request() {
    install_ring();
    let engine = policy_engine_with_client_ids(&[]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let (open_tx, open_rx) = watch::channel(false);
    let count = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(GatedDohHandler {
        count: Arc::clone(&count),
        open: open_rx,
        answer: fake_a_answer(Ipv4Addr::new(192, 0, 2, 68)),
    });
    let mut h =
        DohHarness::spawn_with(Exposure::Local, Limits::default(), gate, certs, handler).await;

    let q = encode_a_query(1, "example.com.");
    let enc = URL_SAFE_NO_PAD.encode(&q);
    let addr = h.addr;
    let request = tokio::spawn(async move {
        doh_exchange_h1(addr, get_req(&format!("/dns-query?dns={enc}"))).await
    });

    poll_until(|| count.load(Ordering::SeqCst) >= 1, Duration::from_secs(2)).await;

    let _ = h.shutdown.send(true);
    // The serve loop must not finish while the request is in flight.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut h.join)
            .await
            .is_err(),
        "shutdown must wait for the in-flight DoH request"
    );

    open_tx.send(true).unwrap();
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(2), request)
        .await
        .expect("drained request")
        .unwrap();
    assert_eq!(status, StatusCode::OK);

    tokio::time::timeout(Duration::from_secs(2), h.join)
        .await
        .expect("serve loop joins after drain")
        .unwrap()
        .unwrap();
}

/// Serves `web` for every request it receives.
fn web_slot() -> Arc<WebSlot> {
    let slot = Arc::new(WebSlot::default());
    assert!(slot.set(Arc::new(|_peer, _req| {
        Box::pin(async {
            http::Response::new(
                Full::new(Bytes::from_static(b"web"))
                    .map_err(|n| match n {})
                    .boxed_unsync(),
            )
        })
    })));
    slot
}

async fn web_harness(exposure: Exposure, web: Arc<WebSlot>) -> DohHarness {
    web_harness_for(exposure, web, false).await
}

/// `loopback_is_public`: classify the test client (loopback) as a public source.
async fn web_harness_for(
    exposure: Exposure,
    web: Arc<WebSlot>,
    loopback_is_public: bool,
) -> DohHarness {
    install_ring();
    let engine = policy_engine_with_client_ids(&["phone"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    let answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
    DohHarness::spawn_web(
        exposure,
        Limits::default(),
        gate,
        certs,
        Arc::new(FakeHandler::new(answer)),
        web,
        loopback_is_public,
    )
    .await
}

#[tokio::test]
async fn local_listener_hands_non_doh_paths_to_the_web_handler_over_h1_and_h2() {
    let h = web_harness(Exposure::Local, web_slot()).await;
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    let (status, _, body) = doh_exchange_h2(h.addr, get_req("/api/v1/overview")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    // DoH paths stay DNS: a GET without `dns=` is a DoH error, never the web handler.
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/dns-query")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_ne!(&body[..], b"web");
    h.stop().await;
}

#[tokio::test]
async fn without_a_web_handler_non_doh_paths_stay_404() {
    let h = web_harness(Exposure::Local, Arc::default()).await;
    let (status, _, _) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.stop().await;
}

#[tokio::test]
async fn public_listener_routes_the_web_handler_for_private_sources_only() {
    let h = web_harness_for(Exposure::Public, web_slot(), false).await;
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    h.stop().await;

    let h = web_harness_for(Exposure::Public, web_slot(), true).await;
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(&body[..], b"web");
    h.stop().await;
}

#[tokio::test]
async fn public_source_gets_web_handler_only_while_public_access_is_enabled() {
    let web = web_slot();
    let h = web_harness_for(Exposure::Public, web.clone(), true).await;
    let (status, _, _) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    web.set_public(true);
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    web.set_public(false);
    let (status, _, _) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.stop().await;
}

#[tokio::test]
async fn public_web_cidr_allowlist_filters_public_sources_only() {
    let web = web_slot();
    web.set_public(true);
    let h = web_harness_for(Exposure::Public, web.clone(), true).await;
    // Empty allowlist: a public source is unrestricted.
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));

    web.set_public_cidrs(vec!["203.0.113.0/24".parse().unwrap()]);
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(&body[..], b"web");

    web.set_public_cidrs(vec!["127.0.0.0/8".parse().unwrap()]);
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    h.stop().await;

    // A private source is allowed even when it is outside the allowlist.
    let web = web_slot();
    web.set_public(true);
    web.set_public_cidrs(vec!["203.0.113.0/24".parse().unwrap()]);
    let h = web_harness_for(Exposure::Public, web, false).await;
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"web"[..]));
    h.stop().await;
}

/// Web handler that answers `status` for every request.
fn web_slot_status(status: StatusCode) -> Arc<WebSlot> {
    let slot = Arc::new(WebSlot::default());
    assert!(slot.set(Arc::new(move |_peer, _req| {
        Box::pin(async move {
            let mut response = http::Response::new(
                Full::new(Bytes::from_static(b"web"))
                    .map_err(|n| match n {})
                    .boxed_unsync(),
            );
            *response.status_mut() = status;
            response
        })
    })));
    slot.set_public(true);
    slot
}

#[tokio::test]
async fn failed_web_logins_from_a_public_source_ban_it_and_close_the_web_path() {
    let web = web_slot_status(StatusCode::UNAUTHORIZED);
    let h = web_harness_for(Exposure::Public, web, true).await;
    let login = || post_req("/api/v1/auth/local/login", Bytes::new(), None);
    for _ in 0..5 {
        let (status, _, _) = doh_exchange_h1(h.addr, login()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Banned: the listener drops the connection (the helper panics on the reset), so the web
    // handler is never reached again.
    let addr = h.addr;
    let banned = tokio::spawn(async move { doh_exchange_h1(addr, get_req("/")).await }).await;
    assert!(banned.is_err(), "banned source must not get a response");
    h.stop().await;
}

#[tokio::test]
async fn plain_401s_on_public_web_paths_do_not_ban() {
    // The SPA probes `/auth/me` on every page load; a logged-out visitor gets 401 each time.
    let web = web_slot_status(StatusCode::UNAUTHORIZED);
    let h = web_harness_for(Exposure::Public, web, true).await;
    for _ in 0..10 {
        let (status, _, _) = doh_exchange_h1(h.addr, get_req("/api/v1/auth/me")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    h.stop().await;
}

#[tokio::test]
async fn public_flag_never_opens_a_local_listener() {
    let web = web_slot();
    web.set_public(true);
    let h = web_harness_for(Exposure::Local, web, true).await;
    let (status, _, _) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.stop().await;
}

#[tokio::test]
async fn local_listener_never_routes_the_web_handler_for_public_sources() {
    let h = web_harness_for(Exposure::Local, web_slot(), true).await;
    let (status, _, body) = doh_exchange_h1(h.addr, get_req("/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(&body[..], b"web");
    h.stop().await;
}

#[tokio::test]
async fn doh_honours_xff_from_trusted_proxy_for_source_and_peer_ip() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["goup-monitor"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
    let handler = Arc::new(FakeHandler::new(answer));
    let (sink, mut rx) = dnscraft_listeners::ChannelSink::new(8);
    let h = DohHarness::spawn_web_proxies(
        Exposure::Local,
        Limits::default(),
        gate,
        certs,
        Arc::clone(&handler),
        Arc::default(),
        false,
        vec![Ipv4Addr::LOCALHOST.into()],
        Some(sink),
    )
    .await;

    let q = encode_a_query(7, "example.com.");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query/goup-monitor")
        .header(header::CONTENT_TYPE, DNS_MESSAGE_TYPE)
        .header(header::HOST, "dns.example.com")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Full::new(Bytes::from(q)))
        .unwrap();
    let (status, _, _) = doh_exchange_h1(h.addr, req).await;
    assert_eq!(status, StatusCode::OK);

    let recorded = handler.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].source_ip,
        "198.51.100.7".parse::<std::net::IpAddr>().unwrap()
    );

    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        event.source,
        "198.51.100.7".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(event.peer_ip, Some(Ipv4Addr::LOCALHOST.into()));
    assert_eq!(
        event.client_id.as_ref().map(|id| id.as_str()),
        Some("goup-monitor")
    );
    h.stop().await;
}

#[tokio::test]
async fn doh_ignores_xff_from_untrusted_peer() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["goup-monitor"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
    let handler = Arc::new(FakeHandler::new(answer));
    let h = DohHarness::spawn_web_proxies(
        Exposure::Local,
        Limits::default(),
        gate,
        certs,
        Arc::clone(&handler),
        Arc::default(),
        false,
        Vec::new(),
        None,
    )
    .await;

    let q = encode_a_query(8, "example.com.");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query/goup-monitor")
        .header(header::CONTENT_TYPE, DNS_MESSAGE_TYPE)
        .header(header::HOST, "dns.example.com")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Full::new(Bytes::from(q)))
        .unwrap();
    let (status, _, _) = doh_exchange_h1(h.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    let recorded = handler.recorded();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].source_ip.is_loopback());
    h.stop().await;
}

#[tokio::test]
async fn doh_requires_client_id_when_xff_makes_source_public() {
    install_ring();
    let engine = policy_engine_with_client_ids(&["goup-monitor"]).await;
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(engine)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();

    let answer = fake_a_answer(Ipv4Addr::new(192, 0, 2, 44));
    let handler = Arc::new(FakeHandler::new(answer));
    // Public listener; TCP peer is loopback (private) but trusted + XFF → public client.
    let h = DohHarness::spawn_web_proxies(
        Exposure::Public,
        Limits::default(),
        gate,
        certs,
        handler,
        Arc::default(),
        false,
        vec![Ipv4Addr::LOCALHOST.into()],
        None,
    )
    .await;

    let q = encode_a_query(9, "example.com.");
    let bare = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(header::CONTENT_TYPE, DNS_MESSAGE_TYPE)
        .header(header::HOST, "dns.example.com")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Full::new(Bytes::from(q.clone())))
        .unwrap();
    let (status, _, _) = doh_exchange_h1(h.addr, bare).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let with_id = Request::builder()
        .method(Method::POST)
        .uri("/dns-query/goup-monitor")
        .header(header::CONTENT_TYPE, DNS_MESSAGE_TYPE)
        .header(header::HOST, "dns.example.com")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Full::new(Bytes::from(q)))
        .unwrap();
    let (status, _, _) = doh_exchange_h1(h.addr, with_id).await;
    assert_eq!(status, StatusCode::OK);
    h.stop().await;
}

/// Public listener behind a trusted proxy on loopback (itself a private source).
async fn proxied_web_harness(web: Arc<WebSlot>) -> DohHarness {
    install_ring();
    let gate = SniGate {
        public_domain: DOMAIN.into(),
        reserved: Arc::new(std::sync::RwLock::new(ReservedLabels::new(
            ["node1".into()],
        ))),
        registry: Arc::new(PolicyClientIds(policy_engine_with_client_ids(&[]).await)),
    };
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    DohHarness::spawn_web_proxies(
        Exposure::Public,
        Limits::default(),
        gate,
        certs,
        Arc::new(FakeHandler::new(fake_a_answer(Ipv4Addr::new(
            192, 0, 2, 44,
        )))),
        web,
        false,
        vec![Ipv4Addr::LOCALHOST.into()],
        None,
    )
    .await
}

/// Sends `req` with one `X-Forwarded-For` header line per entry of `lines`.
async fn forwarded(
    h: &DohHarness,
    mut req: Request<Full<Bytes>>,
    lines: &[&'static str],
) -> StatusCode {
    for line in lines {
        req.headers_mut()
            .append("x-forwarded-for", header::HeaderValue::from_static(line));
    }
    doh_exchange_h1(h.addr, req).await.0
}

#[tokio::test]
async fn web_access_follows_the_client_behind_a_trusted_proxy() {
    let web = web_slot();
    let h = proxied_web_harness(web.clone()).await;
    let private = ["192.168.1.2"];
    let public = ["198.51.100.7"];
    // The client sent the first line itself; the proxy appended the second.
    let spoofed = ["192.168.1.2", "198.51.100.7"];

    assert_eq!(forwarded(&h, get_req("/"), &private).await, StatusCode::OK);
    for lines in [&public[..], &spoofed[..]] {
        let status = forwarded(&h, get_req("/"), lines).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{lines:?}");
    }

    web.set_public(true);
    assert_eq!(forwarded(&h, get_req("/"), &public).await, StatusCode::OK);
    web.set_public_cidrs(vec!["203.0.113.0/24".parse().unwrap()]);
    let status = forwarded(&h, get_req("/"), &spoofed).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let status = forwarded(&h, get_req("/"), &["203.0.113.9"]).await;
    assert_eq!(status, StatusCode::OK);
    h.stop().await;
}

#[tokio::test]
async fn failed_web_logins_ban_the_client_behind_a_trusted_proxy() {
    let h = proxied_web_harness(web_slot_status(StatusCode::UNAUTHORIZED)).await;
    let login = || post_req("/api/v1/auth/local/login", Bytes::new(), None);
    for _ in 0..5 {
        let status = forwarded(&h, login(), &["198.51.100.7"]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let status = forwarded(&h, get_req("/"), &["198.51.100.7"]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the client is banned");
    // The proxy and its other clients are not.
    let status = forwarded(&h, get_req("/"), &["198.51.100.8"]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    h.stop().await;
}

/// A client that breaks off its request body cancels a request; it does not
/// violate the protocol. An over-length body does.
#[tokio::test]
async fn aborted_doh_bodies_do_not_ban_but_oversized_ones_do() {
    let h = web_harness_for(Exposure::Public, Arc::default(), true).await;
    for _ in 0..6 {
        let tcp = TcpStream::connect(h.addr).await.unwrap();
        let name = ServerName::try_from("dns.example.com").unwrap();
        let mut tls = connector(&[b"http/1.1"]).connect(name, tcp).await.unwrap();
        tls.write_all(
            b"POST /dns-query/phone HTTP/1.1\r\nhost: dns.example.com\r\n\
              content-type: application/dns-message\r\ncontent-length: 100\r\n\r\nshort",
        )
        .await
        .unwrap();
        tls.shutdown().await.unwrap();
        // Returns once the server is done with the request.
        let _ = tls.read_to_end(&mut Vec::new()).await;
    }
    let oversized = || {
        post_req(
            "/dns-query/phone",
            Bytes::from(vec![0; 70_000]),
            Some(DNS_MESSAGE_TYPE),
        )
    };
    for _ in 0..5 {
        let (status, _, _) = doh_exchange_h2(h.addr, oversized()).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
    let addr = h.addr;
    let banned = tokio::spawn(async move { doh_exchange_h2(addr, get_req("/")).await }).await;
    assert!(banned.is_err(), "over-length bodies must still ban");
    h.stop().await;
}

fn cpu_secs() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "cputime=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    s.trim()
        .split(':')
        .fold(0.0, |a, p| a * 60.0 + p.parse::<f64>().unwrap())
}

async fn proof_b2(drop_sender: bool) -> (f64, u64) {
    install_ring();
    let h = web_harness(Exposure::Local, web_slot()).await;
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let paddr = proxy.local_addr().unwrap();
    let saddr = h.addr;
    let (freeze_tx, mut freeze) = watch::channel(false);
    tokio::spawn(async move {
        let (mut c, _) = proxy.accept().await.unwrap();
        let mut s = TcpStream::connect(saddr).await.unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut c, &mut s) => {},
            _ = freeze.changed() => { std::future::pending::<()>().await; }
        }
    });
    let tcp = TcpStream::connect(paddr).await.unwrap();
    let tls = connector(&[b"h2"])
        .connect(ServerName::try_from("dns.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let _c = tokio::spawn(conn);
    let _ = sender
        .send_request(get_req("/"))
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    freeze_tx.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // same steps as ListenerSet::stop_one
    let DohHarness {
        stats, shutdown, mut join, ..
    } = h;
    let _ = shutdown.send(true);
    if tokio::time::timeout(Duration::from_secs(2), &mut join)
        .await
        .is_err()
    {
        join.abort();
        let _ = join.await;
    }
    let keep = if drop_sender {
        drop(shutdown);
        None
    } else {
        Some(shutdown)
    };
    let c0 = cpu_secs();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let used = cpu_secs() - c0;
    drop(keep);
    (used, stats.closed.load(Ordering::Relaxed))
}

#[tokio::test(flavor = "multi_thread")]
async fn proof_b2_control_sender_alive() {
    let r = proof_b2(false).await;
    println!(
        "control: cpu {:.2}s of 10s, closed={}",
        r.0, r.1
    );
    assert!(r.0 < 2.0, "control should not spin: cpu {:.2}s", r.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn proof_b2_after_reload() {
    let r = proof_b2(true).await;
    println!(
        "after reload: cpu {:.2}s of 10s, closed={}",
        r.0, r.1
    );
    assert!(
        r.0 < 2.0,
        "after reload should not spin on dropped shutdown sender: cpu {:.2}s",
        r.0
    );
}

struct Ticks(tokio::time::Interval);
impl hyper::body::Body for Ticks {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0.poll_tick(cx).map(|_| {
            Some(Ok(hyper::body::Frame::data(Bytes::from_static(
                b"data: x\n\n",
            ))))
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proof_b3_live_stream() {
    install_ring();
    let slot = Arc::new(WebSlot::default());
    assert!(slot.set(Arc::new(|_p, _r| {
        Box::pin(async {
            http::Response::new(
                Ticks(tokio::time::interval(Duration::from_millis(500))).boxed_unsync(),
            )
        })
    })));
    let h = web_harness(Exposure::Local, slot).await;
    for alpn in [&b"h2"[..], &b"http/1.1"[..]] {
        let tcp = TcpStream::connect(h.addr).await.unwrap();
        let tls = connector(&[alpn])
            .connect(ServerName::try_from("dns.example.com").unwrap(), tcp)
            .await
            .unwrap();
        let resp = if alpn == b"h2" {
            let (mut s, c) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(c);
            let r = s.send_request(get_req("/live")).await.unwrap();
            std::mem::forget(s);
            r
        } else {
            let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(c);
            let r = s.send_request(get_req("/live")).await.unwrap();
            std::mem::forget(s);
            r
        };
        let mut body = resp.into_body();
        let t = std::time::Instant::now();
        let mut frames = 0usize;
        let end = tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                match body.frame().await {
                    Some(Ok(_)) => frames += 1,
                    other => break format!("{other:?}"),
                }
            }
        })
        .await;
        println!(
            "{}: ended after {:.1}s after {} frames: {end:?}",
            String::from_utf8_lossy(alpn),
            t.elapsed().as_secs_f32(),
            frames
        );
        assert!(
            end.is_err(),
            "{} stream closed early after {:.1}s: {end:?}",
            String::from_utf8_lossy(alpn),
            t.elapsed().as_secs_f32()
        );
        assert!(
            frames >= 20,
            "{} stream delivered too few frames in 40s: {frames}",
            String::from_utf8_lossy(alpn)
        );
    }
    h.stop().await;
}
