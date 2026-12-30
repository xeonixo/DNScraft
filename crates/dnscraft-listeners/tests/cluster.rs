#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
mod support;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use bytes::Bytes;
use dnscraft_listeners::*;
use dnscraft_policy::ListenerId;
use dnscraft_tls::CertResolver;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use support::certs::{example_dns_cert, self_signed};
use support::fake_a_answer;

#[derive(Debug)]
struct TrustAny;
impl ServerCertVerifier for TrustAny {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> { Ok(ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes() }
}

fn client() -> quinn::Endpoint {
    let mut tls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(TrustAny)).with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(1)));
    cfg.transport_config(Arc::new(t));
    let mut ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    ep.set_default_client_config(cfg);
    ep
}

async fn run(sni: &str) -> (Option<SocketAddr>, Option<SocketAddr>, bool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (pem, key, _) = example_dns_cert();
    let certs = Arc::new(CertResolver::new());
    certs.install(&pem, &key).unwrap();
    // fixed port, as in production
    let probe = bind_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let cfg = ListenersConfig {
        listeners: vec![ListenerConfig { node_id: None, nodes: vec![], id: ListenerId::new("doh").unwrap(), protocol: Protocol::Doh, address: addr, exposure: Exposure::Local, h3: true, tls_policy: None }],
        ..ListenersConfig::default()
    };
    let (sink, _rx) = ChannelSink::new(64);
    let set = ListenerSet::start_with(ListenerSetParams {
        node_id: None, config: cfg.clone(), handler: Arc::new(FakeHandler::new(fake_a_answer(Ipv4Addr::new(192, 0, 2, 1)))),
        certs: Some(certs), sink, clock: Arc::new(SystemClock), public_domain: "example.com".into(),
        client_ids: Arc::new(EmptyClientIds), classify: default_classifier(), trusted_proxies: vec![],
    }).await.unwrap();
    let (cc, ck, _) = self_signed(&["127.0.0.1"]);
    assert!(set.cluster_slot().set(ClusterAttachment {
        cluster_sni: "127.0.0.1".into(),
        ca_cert_pem: String::from_utf8(cc.clone()).unwrap(), server_cert_pem: String::from_utf8(cc).unwrap(), server_key_pem: String::from_utf8(ck).unwrap(),
        handler: Arc::new(|_, _, _| Box::pin(async {
            http::Response::builder().status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"cluster")).map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { match e {} }).boxed_unsync()).unwrap()
        })),
    }));
    let ep = client();
    // first connection makes the endpoint pick up the cluster certificate
    if let Ok(c) = ep.connect(addr, "dns.example.com").unwrap().await { c.close(0u32.into(), b""); }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let conn = ep.connect(addr, sni).unwrap().await.unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await.unwrap();
    let _d = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut s = send.send_request(http::Request::get("https://127.0.0.1/cluster/v1/ping").body(()).unwrap()).await.unwrap();
    s.finish().await.unwrap();
    println!("[{sni}] status before reload: {}", s.recv_response().await.unwrap().status());

    let mut next = cfg;
    next.limits.max_connections_per_source += 1;
    let r = set.apply_config(next).await;
    let after = set.status().listeners[0].bound;
    println!("[{sni}] apply_config: {r:?}; bound after: {after:?}; error: {:?}", set.status().listeners[0].error);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        set.retry_failed_binds().await;
    }
    let later = set.status().listeners[0].bound;
    let tcp = tokio::net::TcpStream::connect(addr).await.is_ok();
    println!("[{sni}] bound after 3 retries: {later:?}; tcp reachable: {tcp}; client conn closed: {:?}", conn.close_reason());
    set.shutdown(Duration::from_secs(1)).await;
    (after, later, tcp)
}

#[tokio::test(flavor = "multi_thread")]
async fn proof_b1_control_plain_doh_h3_rebinds() { let r = run("dns.example.com").await; assert!(r.1.is_some() && r.2, "{r:?}"); }
#[tokio::test(flavor = "multi_thread")]
async fn proof_b1_cluster_h3_rebinds() { let r = run("127.0.0.1").await; assert!(r.1.is_some() && r.2, "{r:?}"); }
