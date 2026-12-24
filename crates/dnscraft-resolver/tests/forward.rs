//! Stub forwarding: targets only, failover, and forwarding loops.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dnscraft_proto::{Class, Edns, Message, Name, RData, Rcode, Record, RecordType};
use dnscraft_resolver::dnssec::TrustAnchors;
use dnscraft_resolver::{
    AnswerSource, DnssecStatus, ForwardZone, ForwardZoneId, ManualClock, Query, RequestFlags,
    ResolveError, Resolver, ResolverConfig, UpstreamState,
};
use dnscraft_testkit::{ChildVariant, Hierarchy};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}

fn query(text: &str, qtype: RecordType) -> Query {
    Query {
        name: name(text),
        qtype,
        qclass: Class::IN,
    }
}

fn config_for(h: &Hierarchy) -> ResolverConfig {
    let overrides = h
        .nameserver_addrs()
        .iter()
        .map(|(n, a)| (Name::from_ascii(&n.to_string()).unwrap(), *a))
        .collect();
    ResolverConfig {
        root_hints: h.root_hints(),
        query_timeout: Duration::from_millis(300),
        nameserver_addr_overrides: overrides,
        trust_anchors: TrustAnchors::empty(),
        prefetch: false,
        ..ResolverConfig::default()
    }
}

fn root_queries(h: &Hierarchy) -> Vec<(String, RecordType)> {
    h.server(".")
        .unwrap()
        .queries()
        .iter()
        .map(|q| {
            (
                q.name.to_string().to_lowercase(),
                RecordType(u16::from(q.query_type)),
            )
        })
        .collect()
}

/// UDP target that answers every query with one A record (or with `rcode`
/// and no records when that is not NOERROR), after an optional delay.
struct Target {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    rd: Arc<AtomicBool>,
    dnssec_ok: Arc<AtomicBool>,
    rcode: Arc<Mutex<Rcode>>,
    /// Receives queries but no longer answers (a silent outage).
    silent: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Target {
    async fn spawn(ip: Ipv4Addr) -> Self {
        Self::spawn_with(ip, 120, Duration::ZERO, Rcode::NOERROR).await
    }

    async fn spawn_with(ip: Ipv4Addr, ttl: u32, delay: Duration, rcode: Rcode) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let rd = Arc::new(AtomicBool::new(false));
        let dnssec_ok = Arc::new(AtomicBool::new(false));
        let rcode = Arc::new(Mutex::new(rcode));
        let hits_task = Arc::clone(&hits);
        let rd_task = Arc::clone(&rd);
        let do_task = Arc::clone(&dnssec_ok);
        let rcode_task = Arc::clone(&rcode);
        let silent = Arc::new(AtomicBool::new(false));
        let silent_task = Arc::clone(&silent);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(req) = Message::decode(&buf[..len]) else {
                    continue;
                };
                hits_task.fetch_add(1, Ordering::Relaxed);
                if silent_task.load(Ordering::Relaxed) {
                    continue;
                }
                rd_task.store(req.header.rd, Ordering::Relaxed);
                do_task.store(
                    req.edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
                    Ordering::Relaxed,
                );
                let qname = req
                    .questions
                    .first()
                    .map(|q| q.name.clone())
                    .unwrap_or_else(Name::root);
                let code = *rcode_task.lock().unwrap();
                let mut resp = Message::response_to(&req);
                resp.header.aa = true;
                resp.header.ra = true;
                if code == Rcode::NOERROR {
                    resp.answers.push(Record {
                        name: qname,
                        class: Class::IN,
                        ttl,
                        rdata: RData::A(ip),
                    });
                } else {
                    resp.set_rcode(code).unwrap();
                }
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    if let Ok(bytes) = resp.encode() {
                        let _ = socket.send_to(&bytes, peer).await;
                    }
                });
            }
        });
        Self {
            addr,
            hits,
            rd,
            dnssec_ok,
            rcode,
            silent,
            task,
        }
    }

    fn set_rcode(&self, code: Rcode) {
        *self.rcode.lock().unwrap() = code;
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}

/// Socket that receives queries and never answers.
async fn silent_addr() -> (SocketAddr, UdpSocket) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (socket.local_addr().unwrap(), socket)
}

impl Drop for Target {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn forward(zone: &str, targets: Vec<SocketAddr>) -> ForwardZone {
    let id = zone.trim_end_matches('.').replace('.', "-");
    ForwardZone {
        id: ForwardZoneId::new(&id).unwrap(),
        zone: name(zone),
        targets,
        validate: false,
    }
}

fn flags_allowing(ids: impl IntoIterator<Item = ForwardZoneId>) -> RequestFlags {
    let list: Vec<ForwardZoneId> = ids.into_iter().collect();
    RequestFlags {
        forward_zones: Some(Arc::from(list)),
        ..RequestFlags::default()
    }
}

fn flags_denying_forward() -> RequestFlags {
    flags_allowing(Vec::<ForwardZoneId>::new())
}

#[tokio::test]
async fn forward_zone_is_answered_by_targets_not_the_root() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 10)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    h.server(".").unwrap().clear_queries();

    let q = query("www.corp.internal.", RecordType::A);
    let answer = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(answer.source, AnswerSource::Recursion);
    assert_eq!(answer.dnssec, DnssecStatus::Insecure);
    assert!(!answer.message.header.aa);
    assert!(answer.message.header.ra);
    assert!(!answer.message.header.ad);
    assert_eq!(answer.message.rcode(), Rcode::NOERROR);
    assert_eq!(
        answer.forward_zone.as_ref().map(ForwardZoneId::as_str),
        Some("corp-internal")
    );
    assert_eq!(
        answer.message.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(target.hits(), 1);
    assert!(target.rd.load(Ordering::Relaxed));
    assert!(target.dnssec_ok.load(Ordering::Relaxed));
    // The fake root was primed, then cleared. The forwarded name never
    // reaches it; a name outside the zone still does.
    assert!(root_queries(&h).is_empty());

    let outside = resolver
        .resolve(
            &query("www.example.test.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert!(outside.forward_zone.is_none());
    assert_eq!(
        outside.message.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 1))
    );
    assert!(
        root_queries(&h)
            .iter()
            .any(|(n, t)| n == "test." && *t == RecordType::A)
    );
    assert!(
        root_queries(&h)
            .iter()
            .all(|(n, _)| !n.contains("corp.internal"))
    );
    assert_eq!(target.hits(), 1);

    let before = resolver.stats().outgoing_queries;
    let cached = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(cached.source, AnswerSource::Cache);
    assert_eq!(
        cached.forward_zone.as_ref().map(ForwardZoneId::as_str),
        Some("corp-internal")
    );
    assert_eq!(cached.dnssec, DnssecStatus::Insecure);
    assert_eq!(
        cached.message.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(target.hits(), 1);
    assert_eq!(resolver.stats().outgoing_queries, before);
}

#[tokio::test]
async fn forward_fails_over_when_the_first_target_is_down() {
    let h = Hierarchy::start().await.unwrap();
    let live = Target::spawn(Ipv4Addr::new(192, 0, 2, 20)).await;
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);

    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![dead_addr, live.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    h.server(".").unwrap().clear_queries();

    let answer = resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        answer.message.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 20))
    );
    assert!(answer.message.header.ra);
    assert!(!answer.message.header.aa);
    assert_eq!(answer.dnssec, DnssecStatus::Insecure);
    assert!(live.hits() >= 1);
    assert!(root_queries(&h).is_empty());
}

#[tokio::test]
async fn forward_loop_returns_servfail_without_hanging() {
    let h = Hierarchy::start().await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    h.server(".").unwrap().clear_queries();

    // Simulate the remote target forwarding the question back: the peer on
    // the re-entrant resolve is the forward target itself.
    let inner = Arc::clone(&resolver);
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let Ok(req) = Message::decode(&buf[..len]) else {
            return;
        };
        let question = &req.questions[0];
        let q = Query {
            name: question.name.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
        };
        let flags = RequestFlags {
            client: Some(addr),
            ..RequestFlags::default()
        };
        let code = match inner.resolve(&q, flags).await {
            Err(err) => err.code().to_owned(),
            Ok(_) => "ok".to_owned(),
        };
        let _ = tx.send(code);
        let mut resp = Message::response_to(&req);
        resp.set_rcode(Rcode::SERVFAIL).unwrap();
        if let Ok(bytes) = resp.encode() {
            let _ = socket.send_to(&bytes, peer).await;
        }
    });

    let q = query("www.corp.internal.", RecordType::A);
    let finished = tokio::time::timeout(
        Duration::from_secs(2),
        resolver.resolve(&q, RequestFlags::default()),
    )
    .await
    .expect("forward loop hung");
    let answer = finished.expect("outer forward failed");
    assert_eq!(answer.message.rcode(), Rcode::SERVFAIL);
    let code = tokio::time::timeout(Duration::from_secs(1), rx)
        .await
        .expect("re-entrant resolve hung")
        .unwrap();
    assert_eq!(code, "resolver.forward_loop");
    assert!(root_queries(&h).is_empty());
}

#[tokio::test]
async fn forward_loop_ignores_client_port() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 30)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    // Same IP as the target, ephemeral port (and port 0 as policy sends it).
    for port in [40000, 0] {
        let flags = RequestFlags {
            client: Some(SocketAddr::new(target.addr.ip(), port)),
            ..RequestFlags::default()
        };
        let err = resolver.resolve(&q, flags).await.unwrap_err();
        assert_eq!(err.code(), "resolver.forward_loop", "port {port}");
    }
    // IPv4-mapped IPv6 peer equals the IPv4 target.
    let mapped = match target.addr.ip() {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V6(v4.to_ipv6_mapped()),
        other => other,
    };
    let flags = RequestFlags {
        client: Some(SocketAddr::new(mapped, 40000)),
        ..RequestFlags::default()
    };
    let err = resolver.resolve(&q, flags).await.unwrap_err();
    assert_eq!(err.code(), "resolver.forward_loop");
}

#[tokio::test]
async fn forward_with_non_target_client_ip_still_forwards() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 30)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    let flags = RequestFlags {
        client: Some(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 40000)),
        ..RequestFlags::default()
    };
    let answer = resolver.resolve(&q, flags).await.unwrap();
    assert_eq!(answer.message.rcode(), Rcode::NOERROR);
    assert_eq!(target.hits(), 1);
}

#[tokio::test]
async fn concurrent_forwards_coalesce_on_one_target_query() {
    let h = Hierarchy::start().await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_task = Arc::clone(&hits);
    // Delay the answer so every concurrent resolve is in flight together.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            return;
        };
        hits_task.fetch_add(1, Ordering::Relaxed);
        let Ok(req) = Message::decode(&buf[..len]) else {
            return;
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let qname = req
            .questions
            .first()
            .map(|q| q.name.clone())
            .unwrap_or_else(Name::root);
        let mut resp = Message::response_to(&req);
        resp.header.aa = true;
        resp.header.ra = true;
        resp.answers.push(Record {
            name: qname,
            class: Class::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 30)),
        });
        if let Ok(bytes) = resp.encode() {
            let _ = socket.send_to(&bytes, peer).await;
        }
    });

    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.corp.internal.", RecordType::A);

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        tasks.push(tokio::spawn(async move {
            r.resolve(&q, RequestFlags::default()).await.unwrap()
        }));
    }
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    for answer in answers {
        assert_eq!(
            answer.message.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 30))
        );
    }
}

fn a_rdata(answer: &dnscraft_resolver::Answer) -> RData {
    answer.message.answers[0].rdata.clone()
}

/// Target order is randomised per resolver (server selection), so each
/// round uses a fresh resolver; across the rounds the failing target is
/// asked first with overwhelming probability.
async fn assert_fails_over(code: Rcode) {
    let h = Hierarchy::start().await.unwrap();
    let bad = Target::spawn_with(Ipv4Addr::new(192, 0, 2, 40), 120, Duration::ZERO, code).await;
    let live = Target::spawn(Ipv4Addr::new(192, 0, 2, 41)).await;
    for round in 0..16 {
        let mut config = config_for(&h);
        config.forward_zones = vec![forward("corp.internal.", vec![bad.addr, live.addr])];
        let resolver = Resolver::new(config).await.unwrap();
        let answer = resolver
            .resolve(
                &query("www.corp.internal.", RecordType::A),
                RequestFlags::default(),
            )
            .await
            .unwrap();
        assert_eq!(answer.message.rcode(), Rcode::NOERROR, "round {round}");
        assert_eq!(a_rdata(&answer), RData::A(Ipv4Addr::new(192, 0, 2, 41)));
    }
    assert!(bad.hits() > 0, "the failing target was never asked first");
    assert_eq!(live.hits(), 16);
}

#[tokio::test]
async fn forward_fails_over_when_the_first_target_answers_servfail() {
    assert_fails_over(Rcode::SERVFAIL).await;
}

#[tokio::test]
async fn forward_fails_over_on_refused_formerr_and_notimp() {
    for code in [Rcode::REFUSED, Rcode::FORMERR, Rcode::NOTIMP] {
        assert_fails_over(code).await;
    }
}

#[tokio::test]
async fn forward_passes_on_the_error_when_every_target_fails() {
    let h = Hierarchy::start().await.unwrap();
    let first = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 40),
        120,
        Duration::ZERO,
        Rcode::SERVFAIL,
    )
    .await;
    let second = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 41),
        120,
        Duration::ZERO,
        Rcode::REFUSED,
    )
    .await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![first.addr, second.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let answer = resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert_eq!(first.hits(), 1);
    assert_eq!(second.hits(), 1);
    assert_ne!(answer.message.rcode(), Rcode::NOERROR);
    assert!(answer.message.answers.is_empty());
}

#[tokio::test]
async fn cancelling_the_first_caller_does_not_fail_the_others() {
    let h = Hierarchy::start().await.unwrap();
    let slow = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 50),
        120,
        Duration::from_millis(400),
        Rcode::NOERROR,
    )
    .await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_secs(3);
    config.serve_stale = Duration::from_secs(86_400);
    config.forward_zones = vec![forward("corp.internal.", vec![slow.addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.corp.internal.", RecordType::A);

    let first = {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        tokio::spawn(async move { r.resolve(&q, RequestFlags::default()).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut followers = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        followers.push(tokio::spawn(async move {
            r.resolve(&q, RequestFlags::default()).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    first.abort();
    let _ = first.await;

    for follower in followers {
        let answer = tokio::time::timeout(Duration::from_secs(5), follower)
            .await
            .unwrap()
            .unwrap()
            .expect("followers must get the real answer");
        assert_eq!(answer.source, AnswerSource::Recursion);
        assert_eq!(a_rdata(&answer), RData::A(Ipv4Addr::new(192, 0, 2, 50)));
    }
    assert_eq!(slow.hits(), 1);
    // The result was published and cached by the task that owned it.
    let cached = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(cached.source, AnswerSource::Cache);
}

#[tokio::test]
async fn stale_answer_is_served_promptly_while_the_refresh_keeps_running() {
    let h = Hierarchy::start().await.unwrap();
    // The target answers once, then goes silent: the refresh times out slowly,
    // which is exactly the case where waiting for the full upstream attempt
    // would delay the client. (Swapping the zone's target instead would drop
    // the cached answer, see `Resolver::apply_forward_zones`.)
    let live = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 80),
        2,
        Duration::ZERO,
        Rcode::NOERROR,
    )
    .await;
    let clock = manual_clock();
    let mut config = config_for(&h);
    config.clock = clock.clone();
    config.query_timeout = Duration::from_secs(10);
    config.serve_stale = Duration::from_secs(86_400);
    config.stale_answer_timeout = Duration::from_millis(300);
    config.prefetch = false;
    config.forward_zones = vec![forward("corp.internal.", vec![live.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    let first = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(first.source, AnswerSource::Recursion);
    let rdata = a_rdata(&first);

    // Expired, but inside the serve-stale window.
    clock.advance(Duration::from_secs(3));
    live.silent.store(true, Ordering::Relaxed);

    let started = std::time::Instant::now();
    let stale = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    let waited = started.elapsed();
    assert_eq!(stale.source, AnswerSource::Stale);
    assert_eq!(a_rdata(&stale), rdata);
    let ede = stale.ede.expect("stale answer carries EDE");
    assert_eq!(ede.code, 3);
    assert_eq!(ede.text.as_deref(), Some("Stale Answer"));
    assert!(
        waited < Duration::from_secs(3),
        "stale answer was held back for the slow refresh: {waited:?}"
    );
}

#[tokio::test]
async fn flush_during_inflight_does_not_repopulate() {
    let h = Hierarchy::start().await.unwrap();
    let slow = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 60),
        120,
        Duration::from_millis(400),
        Rcode::NOERROR,
    )
    .await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_secs(3);
    config.forward_zones = vec![forward("corp.internal.", vec![slow.addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.corp.internal.", RecordType::A);

    let running = {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        tokio::spawn(async move { r.resolve(&q, RequestFlags::default()).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    resolver.flush(dnscraft_resolver::FlushScope::All);
    let answer = running.await.unwrap().unwrap();
    // The caller still gets its answer, with the TTL it would have been cached with.
    assert_eq!(a_rdata(&answer), RData::A(Ipv4Addr::new(192, 0, 2, 60)));
    assert_eq!(answer.message.answers[0].ttl, 120);
    resolver.wait_idle().await;
    assert_eq!(resolver.cached_bytes(), 0, "pre-flush result was stored");

    let again = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(again.source, AnswerSource::Recursion);
    assert_eq!(slow.hits(), 2);
    assert!(resolver.cached_bytes() > 0);
}

#[tokio::test]
async fn concurrency_cap_returns_overloaded_after_query_timeout_and_recovers() {
    let h = Hierarchy::start().await.unwrap();
    let (silent_a, _keep_a) = silent_addr().await;
    let (silent_b, _keep_b) = silent_addr().await;
    let live = Target::spawn(Ipv4Addr::new(192, 0, 2, 70)).await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_millis(300);
    config.max_concurrent_resolutions = 1;
    config.forward_zones = vec![
        // Two silent targets keep the single slot busy for two timeouts.
        forward("slow.internal.", vec![silent_a, silent_b]),
        forward("fast.internal.", vec![live.addr]),
    ];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());

    let busy = {
        let r = Arc::clone(&resolver);
        tokio::spawn(async move {
            r.resolve(
                &query("x.slow.internal.", RecordType::A),
                RequestFlags::default(),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = std::time::Instant::now();
    let err = resolver
        .resolve(
            &query("www.fast.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ResolveError::Overloaded), "{err:?}");
    assert_eq!(err.code(), "resolver.overloaded");
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert_eq!(live.hits(), 0, "an overloaded miss must not reach upstream");

    // Cache hits and local answers never wait for a slot: prime one first.
    let _ = busy.await.unwrap();
    let ok = resolver
        .resolve(
            &query("www.fast.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert_eq!(ok.source, AnswerSource::Recursion);
    assert_eq!(live.hits(), 1);
}

#[tokio::test]
async fn cache_hits_do_not_wait_for_a_resolution_slot() {
    let h = Hierarchy::start().await.unwrap();
    let (silent_a, _keep_a) = silent_addr().await;
    let (silent_b, _keep_b) = silent_addr().await;
    let live = Target::spawn(Ipv4Addr::new(192, 0, 2, 70)).await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_millis(300);
    config.max_concurrent_resolutions = 1;
    config.prefetch = false;
    config.forward_zones = vec![
        forward("slow.internal.", vec![silent_a, silent_b]),
        forward("fast.internal.", vec![live.addr]),
    ];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.fast.internal.", RecordType::A);
    resolver.resolve(&q, RequestFlags::default()).await.unwrap();

    let busy = {
        let r = Arc::clone(&resolver);
        tokio::spawn(async move {
            r.resolve(
                &query("x.slow.internal.", RecordType::A),
                RequestFlags::default(),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    let hit = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(hit.source, AnswerSource::Cache);
    assert!(started.elapsed() < Duration::from_millis(150));
    let _ = busy.await;
}

#[tokio::test]
async fn zero_concurrency_cap_is_rejected() {
    let h = Hierarchy::start().await.unwrap();
    let mut config = config_for(&h);
    config.max_concurrent_resolutions = 0;
    let err = Resolver::new(config).await.unwrap_err();
    assert_eq!(err.code(), "resolver.invalid_config");
}

fn prefetch_config(h: &Hierarchy, clock: &Arc<ManualClock>) -> ResolverConfig {
    let mut config = config_for(h);
    config.clock = clock.clone();
    config.prefetch = true;
    config.query_timeout = Duration::from_millis(300);
    config
}

fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(std::time::SystemTime::now()))
}

/// Resolves `q` until it is popular, then moves the clock into the prefetch
/// window of an entry stored with a 600 s TTL (window: 60 s).
async fn make_popular(resolver: &Resolver, clock: &ManualClock, q: &Query) {
    resolver.resolve(q, RequestFlags::default()).await.unwrap();
    for _ in 0..3 {
        let hit = resolver.resolve(q, RequestFlags::default()).await.unwrap();
        assert_eq!(hit.source, AnswerSource::Cache);
    }
    resolver.wait_idle().await;
    clock.advance(Duration::from_secs(545));
}

#[tokio::test]
async fn prefetch_is_skipped_when_no_resolution_slot_is_free() {
    let h = Hierarchy::start().await.unwrap();
    let (silent_a, _keep_a) = silent_addr().await;
    let (silent_b, _keep_b) = silent_addr().await;
    let pop = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 80),
        600,
        Duration::ZERO,
        Rcode::NOERROR,
    )
    .await;
    let clock = manual_clock();
    let mut config = prefetch_config(&h, &clock);
    config.max_concurrent_resolutions = 1;
    config.forward_zones = vec![
        forward("slow.internal.", vec![silent_a, silent_b]),
        forward("pop.internal.", vec![pop.addr]),
    ];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.pop.internal.", RecordType::A);
    make_popular(&resolver, &clock, &q).await;
    assert_eq!(pop.hits(), 1);

    // Occupy the only slot, then hit the popular entry inside its window.
    let busy = {
        let r = Arc::clone(&resolver);
        tokio::spawn(async move {
            r.resolve(
                &query("x.slow.internal.", RecordType::A),
                RequestFlags::default(),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let hit = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(hit.source, AnswerSource::Cache);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(pop.hits(), 1, "prefetch must not run without a free slot");
    let _ = busy.await;

    // With the slot free again the next hit prefetches.
    let hit = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(hit.source, AnswerSource::Cache);
    resolver.wait_idle().await;
    assert_eq!(pop.hits(), 2);
}

#[tokio::test]
async fn failed_prefetch_is_not_retried_for_thirty_seconds() {
    let h = Hierarchy::start().await.unwrap();
    let pop = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 80),
        600,
        Duration::ZERO,
        Rcode::NOERROR,
    )
    .await;
    let clock = manual_clock();
    let mut config = prefetch_config(&h, &clock);
    config.forward_zones = vec![forward("pop.internal.", vec![pop.addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.pop.internal.", RecordType::A);
    make_popular(&resolver, &clock, &q).await;
    assert_eq!(pop.hits(), 1);

    // The upstream breaks. The first hit in the window tries and fails.
    pop.set_rcode(Rcode::SERVFAIL);
    resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    resolver.wait_idle().await;
    assert_eq!(pop.hits(), 2);

    // Further hits inside the backoff do not query the upstream again.
    for _ in 0..3 {
        let hit = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
        assert_eq!(hit.source, AnswerSource::Cache);
        resolver.wait_idle().await;
    }
    assert_eq!(pop.hits(), 2, "retried inside the backoff window");
    clock.advance(Duration::from_secs(29));
    resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    resolver.wait_idle().await;
    assert_eq!(pop.hits(), 2);

    // After 30 s the key may be tried again, and a success clears the backoff.
    pop.set_rcode(Rcode::NOERROR);
    clock.advance(Duration::from_secs(2));
    resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    resolver.wait_idle().await;
    assert_eq!(pop.hits(), 3);
}

fn saw_root(h: &Hierarchy, qname: &str) -> bool {
    root_queries(h)
        .iter()
        .any(|(name, qtype)| name == qname && *qtype == RecordType::A)
}

#[tokio::test]
async fn allowed_zone_forwards_and_reports_its_id() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 10)).await;
    let zone = forward("corp.internal.", vec![target.addr]);
    let id = zone.id.clone();
    let mut config = config_for(&h);
    config.forward_zones = vec![zone];
    let resolver = Resolver::new(config).await.unwrap();
    h.server(".").unwrap().clear_queries();

    let answer = resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            flags_allowing([id.clone()]),
        )
        .await
        .unwrap();
    assert_eq!(answer.source, AnswerSource::Recursion);
    assert_eq!(answer.forward_zone.as_ref(), Some(&id));
    assert_eq!(a_rdata(&answer), RData::A(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(target.hits(), 1);
    assert!(root_queries(&h).is_empty());
}

#[tokio::test]
async fn disallowed_zone_is_resolved_from_the_root() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 10)).await;
    let mut config = config_for(&h);
    config.qname_minimisation = false;
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    h.server(".").unwrap().clear_queries();

    let answer = resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            flags_denying_forward(),
        )
        .await
        .unwrap();
    assert!(answer.forward_zone.is_none());
    assert_eq!(answer.message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(target.hits(), 0);
    assert!(saw_root(&h, "www.corp.internal."));
}

#[tokio::test]
async fn none_allow_list_applies_every_configured_zone() {
    let h = Hierarchy::start().await.unwrap();
    let corp = Target::spawn(Ipv4Addr::new(192, 0, 2, 11)).await;
    let other = Target::spawn(Ipv4Addr::new(192, 0, 2, 12)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![
        forward("corp.internal.", vec![corp.addr]),
        forward("other.internal.", vec![other.addr]),
    ];
    let resolver = Resolver::new(config).await.unwrap();
    let flags = RequestFlags {
        forward_zones: None,
        ..RequestFlags::default()
    };
    let corp_answer = resolver
        .resolve(&query("www.corp.internal.", RecordType::A), flags.clone())
        .await
        .unwrap();
    let other_answer = resolver
        .resolve(&query("www.other.internal.", RecordType::A), flags)
        .await
        .unwrap();
    assert_eq!(
        corp_answer.forward_zone.as_ref().map(ForwardZoneId::as_str),
        Some("corp-internal")
    );
    assert_eq!(
        other_answer
            .forward_zone
            .as_ref()
            .map(ForwardZoneId::as_str),
        Some("other-internal")
    );
    assert_eq!(
        a_rdata(&corp_answer),
        RData::A(Ipv4Addr::new(192, 0, 2, 11))
    );
    assert_eq!(
        a_rdata(&other_answer),
        RData::A(Ipv4Addr::new(192, 0, 2, 12))
    );
    assert_eq!(corp.hits(), 1);
    assert_eq!(other.hits(), 1);
}

#[tokio::test]
async fn forward_and_recursive_answers_do_not_share_a_cache_entry() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 13)).await;
    let zone = forward("corp.internal.", vec![target.addr]);
    let id = zone.id.clone();
    let mut config = config_for(&h);
    config.qname_minimisation = false;
    config.forward_zones = vec![zone];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);
    let allow = flags_allowing([id.clone()]);
    let deny = flags_denying_forward();

    let forwarded = resolver.resolve(&q, allow.clone()).await.unwrap();
    assert_eq!(a_rdata(&forwarded), RData::A(Ipv4Addr::new(192, 0, 2, 13)));
    assert_eq!(forwarded.forward_zone.as_ref(), Some(&id));
    h.server(".").unwrap().clear_queries();

    let recursive = resolver.resolve(&q, deny.clone()).await.unwrap();
    assert_eq!(recursive.source, AnswerSource::Recursion);
    assert!(recursive.forward_zone.is_none());
    assert_eq!(recursive.message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        target.hits(),
        1,
        "the forwarded answer must not satisfy the recursive query"
    );
    assert!(saw_root(&h, "www.corp.internal."));

    let again = resolver.resolve(&q, allow).await.unwrap();
    assert_eq!(again.source, AnswerSource::Cache);
    assert_eq!(again.forward_zone.as_ref(), Some(&id));
    assert_eq!(a_rdata(&again), RData::A(Ipv4Addr::new(192, 0, 2, 13)));
    assert_eq!(target.hits(), 1);

    let cached_recursive = resolver.resolve(&q, deny).await.unwrap();
    assert_eq!(cached_recursive.source, AnswerSource::Cache);
    assert!(cached_recursive.forward_zone.is_none());
    assert_eq!(cached_recursive.message.rcode(), Rcode::NXDOMAIN);
}

#[tokio::test]
async fn recursive_cache_entry_does_not_satisfy_a_forwarded_query() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 14)).await;
    let zone = forward("corp.internal.", vec![target.addr]);
    let id = zone.id.clone();
    let mut config = config_for(&h);
    config.qname_minimisation = false;
    config.forward_zones = vec![zone];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("mail.corp.internal.", RecordType::A);
    let deny = flags_denying_forward();

    let recursive = resolver.resolve(&q, deny.clone()).await.unwrap();
    assert!(recursive.forward_zone.is_none());
    assert_eq!(target.hits(), 0);

    let forwarded = resolver
        .resolve(&q, flags_allowing([id.clone()]))
        .await
        .unwrap();
    assert_eq!(forwarded.source, AnswerSource::Recursion);
    assert_eq!(forwarded.forward_zone.as_ref(), Some(&id));
    assert_eq!(a_rdata(&forwarded), RData::A(Ipv4Addr::new(192, 0, 2, 14)));
    assert_eq!(target.hits(), 1);

    let cached_recursive = resolver.resolve(&q, deny).await.unwrap();
    assert_eq!(cached_recursive.source, AnswerSource::Cache);
    assert!(cached_recursive.forward_zone.is_none());
    assert_eq!(target.hits(), 1);
}

#[tokio::test]
async fn different_allow_lists_do_not_share_one_flight() {
    let h = Hierarchy::start().await.unwrap();
    let slow = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 15),
        120,
        Duration::from_millis(400),
        Rcode::NOERROR,
    )
    .await;
    let zone = forward("corp.internal.", vec![slow.addr]);
    let id = zone.id.clone();
    let mut config = config_for(&h);
    config.qname_minimisation = false;
    config.query_timeout = Duration::from_secs(2);
    config.forward_zones = vec![zone];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    h.server(".").unwrap().clear_queries();
    let q = query("www.corp.internal.", RecordType::A);

    let allowed = {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        let flags = flags_allowing([id.clone()]);
        tokio::spawn(async move { r.resolve(&q, flags).await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let started = std::time::Instant::now();
    let denied = resolver.resolve(&q, flags_denying_forward()).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "a disallowed query joined the slow forward flight"
    );
    assert!(denied.forward_zone.is_none());
    assert_eq!(denied.message.rcode(), Rcode::NXDOMAIN);
    assert!(saw_root(&h, "www.corp.internal."));

    let forwarded = allowed.await.unwrap().unwrap();
    assert_eq!(forwarded.forward_zone.as_ref(), Some(&id));
    assert_eq!(a_rdata(&forwarded), RData::A(Ipv4Addr::new(192, 0, 2, 15)));
    assert_eq!(slow.hits(), 1);
}

#[tokio::test]
async fn disallowed_forward_zone_does_not_suppress_the_local_zone() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 16)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("10.in-addr.arpa.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    h.server(".").unwrap().clear_queries();

    let answer = resolver
        .resolve(
            &query("1.0.0.10.in-addr.arpa.", RecordType::PTR),
            flags_denying_forward(),
        )
        .await
        .unwrap();
    assert!(answer.message.header.aa);
    assert!(!answer.message.header.ra);
    assert!(answer.forward_zone.is_none());
    assert_eq!(target.hits(), 0);
    assert!(root_queries(&h).is_empty());
}

#[tokio::test]
async fn prefetch_follows_the_query_route() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 17)).await;
    let clock = manual_clock();
    let mut config = prefetch_config(&h, &clock);
    config.qname_minimisation = false;
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);
    let deny = flags_denying_forward();

    let first = resolver.resolve(&q, deny.clone()).await.unwrap();
    assert!(first.forward_zone.is_none());
    let ttl = first
        .message
        .authorities
        .iter()
        .chain(first.message.answers.iter())
        .map(|record| record.ttl)
        .min()
        .unwrap();
    for _ in 0..3 {
        let hit = resolver.resolve(&q, deny.clone()).await.unwrap();
        assert_eq!(hit.source, AnswerSource::Cache);
    }
    resolver.wait_idle().await;
    let window = (ttl / 10).max(2);
    clock.advance(Duration::from_secs(u64::from(ttl.saturating_sub(window))));
    h.server(".").unwrap().clear_queries();

    let hit = resolver.resolve(&q, deny).await.unwrap();
    assert_eq!(hit.source, AnswerSource::Cache);
    resolver.wait_idle().await;
    assert!(
        saw_root(&h, "www.corp.internal."),
        "prefetch must refresh the recursive route"
    );
    assert_eq!(target.hits(), 0);
}

#[tokio::test]
async fn duplicate_forward_zone_id_is_rejected() {
    let mut first = forward("a.internal.", vec!["192.0.2.1:53".parse().unwrap()]);
    let second = forward("b.internal.", vec!["192.0.2.2:53".parse().unwrap()]);
    first.id = second.id.clone();
    let err = Resolver::new(ResolverConfig {
        root_hints: vec!["127.0.0.1:9".parse().unwrap()],
        query_timeout: Duration::from_millis(50),
        forward_zones: vec![first, second],
        ..ResolverConfig::default()
    })
    .await
    .unwrap_err();
    assert_eq!(err.code(), "resolver.forward_zone.duplicate_id");
}

#[tokio::test]
async fn forward_zone_for_returns_most_specific_allowed_zone() {
    let h = Hierarchy::start().await.unwrap();
    let mut config = config_for(&h);
    let corp = forward("corp.internal.", vec!["192.0.2.1:53".parse().unwrap()]);
    let deep = forward("deep.corp.internal.", vec!["192.0.2.2:53".parse().unwrap()]);
    let corp_id = corp.id.clone();
    let deep_id = deep.id.clone();
    config.forward_zones = vec![corp, deep];
    let resolver = Resolver::new(config).await.unwrap();

    assert_eq!(
        resolver.forward_zone_for(&name("www.deep.corp.internal."), None),
        Some(deep_id.clone())
    );
    assert_eq!(
        resolver.forward_zone_for(&name("www.corp.internal."), None),
        Some(corp_id.clone())
    );
    assert_eq!(resolver.forward_zone_for(&name("example.com."), None), None);
    // Only `corp` allowed: deepest zone is skipped, parent still covers.
    assert_eq!(
        resolver.forward_zone_for(
            &name("www.deep.corp.internal."),
            Some(std::slice::from_ref(&corp_id))
        ),
        Some(corp_id)
    );
    assert_eq!(
        resolver.forward_zone_for(
            &name("www.deep.corp.internal."),
            Some(std::slice::from_ref(&deep_id))
        ),
        Some(deep_id)
    );
    let other = ForwardZoneId::new("other").unwrap();
    assert_eq!(
        resolver.forward_zone_for(
            &name("www.corp.internal."),
            Some(std::slice::from_ref(&other))
        ),
        None
    );
}

#[tokio::test]
async fn upstream_unknown_below_three_samples() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 70)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    for name in ["a.corp.internal.", "b.corp.internal."] {
        resolver
            .resolve(&query(name, RecordType::A), RequestFlags::default())
            .await
            .unwrap();
    }

    let upstreams = resolver.upstreams();
    let forward_row = &upstreams[0];
    assert_eq!(forward_row.kind, "forward_target");
    assert_eq!(forward_row.samples, 2);
    assert_eq!(forward_row.state, UpstreamState::Unknown);
    let recursion = upstreams.last().unwrap();
    assert_eq!(recursion.kind, "recursion");
    assert_eq!(recursion.zone, None);
}

#[tokio::test]
async fn upstream_down_when_success_below_half() {
    let h = Hierarchy::start().await.unwrap();
    let (silent, _socket) = silent_addr().await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_millis(50);
    config.forward_zones = vec![forward("corp.internal.", vec![silent])];
    let resolver = Resolver::new(config).await.unwrap();
    for i in 0..10 {
        let name = format!("n{i}.corp.internal.");
        assert!(
            resolver
                .resolve(&query(&name, RecordType::A), RequestFlags::default())
                .await
                .is_err()
        );
    }

    let row = &resolver.upstreams()[0];
    assert!(row.samples >= 10);
    assert_eq!(row.success_rate, Some(0.0));
    assert_eq!(row.state, UpstreamState::Down);
    assert_eq!(row.last_error, Some("upstream.timeout"));
}

#[tokio::test]
async fn upstream_samples_outside_window_ignored() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 71)).await;
    let clock = manual_clock();
    let mut config = config_for(&h);
    config.clock = clock.clone();
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    for name in ["a.corp.internal.", "b.corp.internal.", "c.corp.internal."] {
        resolver
            .resolve(&query(name, RecordType::A), RequestFlags::default())
            .await
            .unwrap();
    }
    assert_eq!(resolver.upstreams()[0].samples, 3);

    clock.advance(Duration::from_secs(301));
    assert_eq!(resolver.upstreams()[0].samples, 0);
    assert_eq!(resolver.upstreams()[0].state, UpstreamState::Unknown);
    for name in ["d.corp.internal.", "e.corp.internal.", "f.corp.internal."] {
        resolver
            .resolve(&query(name, RecordType::A), RequestFlags::default())
            .await
            .unwrap();
    }
    let row = &resolver.upstreams()[0];
    assert_eq!(row.samples, 3);
    assert_eq!(row.state, UpstreamState::Up);
}

#[tokio::test]
async fn upstream_last_error_is_stable_code() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 72),
        120,
        Duration::ZERO,
        Rcode::SERVFAIL,
    )
    .await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    for name in ["a.corp.internal.", "b.corp.internal.", "c.corp.internal."] {
        let _ = resolver
            .resolve(&query(name, RecordType::A), RequestFlags::default())
            .await;
    }

    let row = &resolver.upstreams()[0];
    assert_eq!(row.last_error, Some("upstream.servfail"));
    assert_eq!(row.state, UpstreamState::Degraded);
    assert!(row.last_checked.is_some());
}

#[tokio::test]
async fn upstream_health_sends_no_probe_queries() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 73)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert_eq!(target.hits(), 1);
    let sent = resolver.stats().outgoing_queries;

    for _ in 0..3 {
        let _ = resolver.upstreams();
    }
    assert_eq!(target.hits(), 1);
    assert_eq!(resolver.stats().outgoing_queries, sent);
}

/// Hot-applied forward zones take effect without rebuilding the resolver.
#[tokio::test]
async fn apply_forward_zones_switches_routing() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 81)).await;
    let config = config_for(&h);
    let resolver = Resolver::new(config).await.unwrap();
    assert!(resolver.forward_zone_ids().is_empty());
    assert!(
        resolver
            .forward_zone_for(&name("www.corp.internal."), None)
            .is_none()
    );

    resolver
        .apply_forward_zones(vec![forward("corp.internal.", vec![target.addr])])
        .unwrap();
    assert_eq!(
        resolver
            .forward_zone_for(&name("www.corp.internal."), None)
            .unwrap()
            .as_str(),
        "corp-internal"
    );
    resolver
        .resolve(
            &query("www.corp.internal.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap();
    assert_eq!(target.hits(), 1);
}

// ---------------------------------------------------------------------------
// DNSSEC validation of forwarded answers (forward zone with validate=true).
// ---------------------------------------------------------------------------

/// Sends one raw UDP query with DO set and returns the response.
async fn raw_query(server: SocketAddr, qname: &str, qtype: RecordType) -> Message {
    let mut q = Message::query(9, name(qname), qtype);
    q.header.rd = false;
    let mut edns = Edns::new(4096);
    edns.dnssec_ok = true;
    q.edns = Some(edns);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&q.encode().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::decode(&buf[..len]).unwrap()
}

/// Edits a response of the zone server in flight.
type Mutate = Arc<dyn Fn(&Name, RecordType, &mut Message) + Send + Sync>;

/// A UDP proxy in front of `upstream` that lets `mutate` forge each response.
async fn forge_proxy(upstream: SocketAddr, mutate: Mutate) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let q = Message::decode(&buf[..len]).unwrap();
            let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            up.send_to(&buf[..len], upstream).await.unwrap();
            let mut rbuf = vec![0u8; 8192];
            let Ok(Ok((rlen, _))) = timeout(Duration::from_secs(2), up.recv_from(&mut rbuf)).await
            else {
                continue;
            };
            let mut m = Message::decode(&rbuf[..rlen]).unwrap();
            mutate(&q.questions[0].name, q.questions[0].qtype, &mut m);
            if let Ok(bytes) = m.encode() {
                let _ = socket.send_to(&bytes, from).await;
            }
        }
    });
    addr
}

fn is_denial(r: &Record) -> bool {
    matches!(r.rtype(), RecordType::NSEC | RecordType::NSEC3)
        || matches!(&r.rdata, RData::RRSIG { type_covered, .. }
            if matches!(*type_covered, RecordType::NSEC | RecordType::NSEC3))
}

/// Removes every NSEC/NSEC3 record and its RRSIG from the authority section.
fn strip_denial() -> Mutate {
    Arc::new(|_, _, m: &mut Message| {
        m.authorities.retain(|r| !is_denial(r));
    })
}

/// Trust anchors for `zone` (a child of `test.`): its DS RRset from the parent.
async fn anchors_for_zone(h: &Hierarchy, zone: &str) -> TrustAnchors {
    let parent = h.server("test.").unwrap().addr();
    let msg = raw_query(parent, zone, RecordType::DS).await;
    let ds: Vec<Record> = msg
        .answers
        .iter()
        .filter(|r| r.rtype() == RecordType::DS)
        .cloned()
        .collect();
    assert!(!ds.is_empty(), "no DS for {zone} in the parent");
    TrustAnchors::from_records(&ds).unwrap()
}

fn validated_forward(zone: &str, targets: Vec<SocketAddr>) -> ForwardZone {
    ForwardZone {
        validate: true,
        ..forward(zone, targets)
    }
}

/// A resolver with a validate=true forward zone for `zone` whose targets
/// are `targets`, anchored at the zone's own DS.
async fn validating_forward_resolver(
    h: &Hierarchy,
    zone: &str,
    targets: Vec<SocketAddr>,
) -> Resolver {
    let mut config = config_for(h);
    config.trust_anchors = anchors_for_zone(h, zone).await;
    config.forward_zones = vec![validated_forward(zone, targets)];
    Resolver::new(config).await.unwrap()
}

fn do_flags() -> RequestFlags {
    RequestFlags {
        dnssec_ok: true,
        ..RequestFlags::default()
    }
}

fn count_type(ans: &dnscraft_resolver::Answer, t: RecordType) -> usize {
    ans.message
        .answers
        .iter()
        .filter(|r| r.rtype() == t)
        .count()
}

const SIGNED_ZONES: [(ChildVariant, &str); 2] = [
    (ChildVariant::Secure, "secure.test."),
    (ChildVariant::Nsec3, "nsec3.test."),
];

#[tokio::test]
async fn forwarded_plain_signed_answer_is_secure() {
    for (variant, zone) in SIGNED_ZONES {
        let h = Hierarchy::start_signed(&[variant]).await.unwrap();
        let upstream = h.server(zone).unwrap().addr();
        let r = validating_forward_resolver(&h, zone, vec![upstream]).await;
        let ans = r
            .resolve(&query(&format!("www.{zone}"), RecordType::A), do_flags())
            .await
            .unwrap();
        assert_eq!(ans.dnssec, DnssecStatus::Secure, "{zone}");
        assert!(ans.message.header.ad, "{zone}");
        assert_eq!(count_type(&ans, RecordType::A), 1, "{zone}");
    }
}

#[tokio::test]
async fn forwarded_wildcard_answer_with_proof_is_secure() {
    for (variant, zone) in SIGNED_ZONES {
        let h = Hierarchy::start_signed(&[variant]).await.unwrap();
        let upstream = h.server(zone).unwrap().addr();
        let r = validating_forward_resolver(&h, zone, vec![upstream]).await;
        let ans = r
            .resolve(&query(&format!("x.wild.{zone}"), RecordType::A), do_flags())
            .await
            .unwrap();
        assert_eq!(ans.dnssec, DnssecStatus::Secure, "{zone}");
        assert!(ans.message.header.ad, "{zone}");
        assert_eq!(count_type(&ans, RecordType::A), 1, "{zone}");
        assert_eq!(
            a_rdata(&ans),
            RData::A(Ipv4Addr::new(192, 0, 2, 99)),
            "{zone}"
        );
    }
}

#[tokio::test]
async fn forwarded_wildcard_answer_without_proof_is_bogus() {
    for (variant, zone) in SIGNED_ZONES {
        let h = Hierarchy::start_signed(&[variant]).await.unwrap();
        let upstream = h.server(zone).unwrap().addr();
        let proxy = forge_proxy(upstream, strip_denial()).await;
        let r = validating_forward_resolver(&h, zone, vec![proxy]).await;
        let ans = r
            .resolve(&query(&format!("x.wild.{zone}"), RecordType::A), do_flags())
            .await
            .unwrap();
        // RFC 4035 section 5.3.4: without proof that the name itself does not
        // exist, a wildcard expansion is not Secure.
        assert_eq!(ans.dnssec, DnssecStatus::Bogus, "{zone}");
        assert_eq!(ans.message.rcode(), Rcode::SERVFAIL, "{zone}");
        assert!(!ans.message.header.ad, "{zone}");
        assert_eq!(ans.ede.as_ref().unwrap().code, 12, "{zone}");
    }
}

#[tokio::test]
async fn forwarded_expanded_nsec_replay_as_nodata_is_bogus() {
    let zone = "secure.test.";
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let upstream = h.server(zone).unwrap().addr();
    // The wildcard's NSEC RRset, replayed under a name one label below the
    // wildcard's parent: its RRSIG (labels=3) still verifies there, but the
    // RRset is then a wildcard expansion, and a replay is not a proof.
    let donor = raw_query(upstream, "*.wild.secure.test.", RecordType::NSEC).await;
    let mut replay: Vec<Record> = donor
        .answers
        .iter()
        .filter(|r| r.rtype() == RecordType::NSEC || r.rtype() == RecordType::RRSIG)
        .cloned()
        .collect();
    assert!(
        replay.iter().any(|r| r.rtype() == RecordType::NSEC),
        "no NSEC at the wildcard: {:?}",
        donor
            .answers
            .iter()
            .map(|r| (r.name.to_string(), r.rtype()))
            .collect::<Vec<_>>()
    );
    let qname = name("x.wild.secure.test.");
    for r in &mut replay {
        r.name = qname.clone();
    }
    let proxy = forge_proxy(
        upstream,
        Arc::new(move |q, t, m: &mut Message| {
            if *q == qname && t == RecordType::AAAA {
                m.authorities.retain(|r| !is_denial(r));
                m.authorities.extend(replay.clone());
            }
        }),
    )
    .await;
    let r = validating_forward_resolver(&h, zone, vec![proxy]).await;
    let ans = r
        .resolve(&query("x.wild.secure.test.", RecordType::AAAA), do_flags())
        .await
        .unwrap();
    assert_eq!(ans.dnssec, DnssecStatus::Bogus);
    assert_eq!(ans.message.rcode(), Rcode::SERVFAIL);
    assert!(!ans.message.header.ad);
}

#[tokio::test]
async fn forwarded_positive_answer_ignores_unsigned_authority_ns() {
    let zone = "secure.test.";
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let upstream = h.server(zone).unwrap().addr();
    // An unneeded unsigned authority RRset (NS) must not turn a validated
    // positive answer bogus.
    let proxy = forge_proxy(
        upstream,
        Arc::new(|q, t, m: &mut Message| {
            if t == RecordType::A && m.rcode() == Rcode::NOERROR && !m.answers.is_empty() {
                let _ = q;
                m.authorities.push(Record {
                    name: name(zone),
                    class: Class::IN,
                    ttl: 60,
                    rdata: RData::NS(name("ns1.elsewhere.test.")),
                });
            }
        }),
    )
    .await;
    let r = validating_forward_resolver(&h, zone, vec![proxy]).await;
    let ans = r
        .resolve(&query(&format!("www.{zone}"), RecordType::A), do_flags())
        .await
        .unwrap();
    assert_eq!(ans.dnssec, DnssecStatus::Secure);
    assert!(ans.message.header.ad);
    assert_eq!(count_type(&ans, RecordType::A), 1);
}

// ---------------------------------------------------------------------------
// apply_forward_zones and the cache (entries keyed by Route::Forward(id)).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn apply_forward_zones_validate_change_drops_cached_answer() {
    let zone = "secure.test.";
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let target = h.server(zone).unwrap().addr();
    let mut config = config_for(&h);
    config.trust_anchors = anchors_for_zone(&h, zone).await;
    config.forward_zones = vec![forward(zone, vec![target])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query(&format!("www.{zone}"), RecordType::A);

    let first = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(first.dnssec, DnssecStatus::Insecure);
    assert!(!first.message.header.ad);
    let hits = h.server(zone).unwrap().queries().len();

    // The operator turns validation on for the same zone id.
    let mut on = forward(zone, vec![target]);
    on.validate = true;
    resolver.apply_forward_zones(vec![on]).unwrap();

    let second = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(
        second.source,
        AnswerSource::Recursion,
        "the pre-change answer was served from the cache"
    );
    assert_eq!(second.dnssec, DnssecStatus::Secure);
    assert!(second.message.header.ad);
    assert!(
        h.server(zone).unwrap().queries().len() > hits,
        "the answer was not re-resolved after validate flipped"
    );
}

#[tokio::test]
async fn apply_forward_zones_target_change_drops_cached_answer() {
    let h = Hierarchy::start().await.unwrap();
    let first = Target::spawn(Ipv4Addr::new(192, 0, 2, 91)).await;
    let second = Target::spawn(Ipv4Addr::new(192, 0, 2, 92)).await;
    let mut config = config_for(&h);
    config.forward_zones = vec![forward("corp.internal.", vec![first.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    let cached_in = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(a_rdata(&cached_in), RData::A(Ipv4Addr::new(192, 0, 2, 91)));
    assert_eq!(first.hits(), 1);

    resolver
        .apply_forward_zones(vec![forward("corp.internal.", vec![second.addr])])
        .unwrap();

    let moved = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(
        moved.source,
        AnswerSource::Recursion,
        "the old target's answer was served from the cache"
    );
    assert_eq!(a_rdata(&moved), RData::A(Ipv4Addr::new(192, 0, 2, 92)));
    assert_eq!(first.hits(), 1);
    assert_eq!(second.hits(), 1);
}

#[tokio::test]
async fn apply_forward_zones_removal_drops_cached_answer() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 93)).await;
    let mut config = config_for(&h);
    config.qname_minimisation = false;
    config.forward_zones = vec![forward("corp.internal.", vec![target.addr])];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    let cached_in = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(
        cached_in.forward_zone.as_ref().map(ForwardZoneId::as_str),
        Some("corp-internal")
    );

    resolver.apply_forward_zones(Vec::new()).unwrap();

    let gone = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(
        gone.source,
        AnswerSource::Recursion,
        "the removed zone's answer was served from the cache"
    );
    assert!(gone.forward_zone.is_none());
    assert_eq!(gone.message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(target.hits(), 1, "the removed zone was queried again");
}

#[tokio::test]
async fn apply_forward_zones_unchanged_keeps_the_cache() {
    let h = Hierarchy::start().await.unwrap();
    let target = Target::spawn(Ipv4Addr::new(192, 0, 2, 94)).await;
    let zone = forward("corp.internal.", vec![target.addr]);
    let mut config = config_for(&h);
    config.forward_zones = vec![zone.clone()];
    let resolver = Resolver::new(config).await.unwrap();
    let q = query("www.corp.internal.", RecordType::A);

    resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(target.hits(), 1);

    // The control API applies the config on every change; an identical zone
    // (plus an unrelated new one) must not touch the cache.
    let mut extra = forward("other.internal.", vec![target.addr]);
    extra.targets = vec![target.addr];
    resolver
        .apply_forward_zones(vec![zone.clone(), extra])
        .unwrap();

    let hit = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(
        hit.source,
        AnswerSource::Cache,
        "unchanged zone lost its cache"
    );
    assert_eq!(a_rdata(&hit), RData::A(Ipv4Addr::new(192, 0, 2, 94)));
    assert_eq!(target.hits(), 1);
}

#[tokio::test]
async fn apply_forward_zones_during_inflight_does_not_store() {
    let h = Hierarchy::start().await.unwrap();
    let slow = Target::spawn_with(
        Ipv4Addr::new(192, 0, 2, 95),
        120,
        Duration::from_millis(400),
        Rcode::NOERROR,
    )
    .await;
    let fast = Target::spawn(Ipv4Addr::new(192, 0, 2, 96)).await;
    let mut config = config_for(&h);
    config.query_timeout = Duration::from_secs(3);
    config.forward_zones = vec![forward("corp.internal.", vec![slow.addr])];
    let resolver = Arc::new(Resolver::new(config).await.unwrap());
    let q = query("www.corp.internal.", RecordType::A);

    let running = {
        let r = Arc::clone(&resolver);
        let q = q.clone();
        tokio::spawn(async move { r.resolve(&q, RequestFlags::default()).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The zone definition changes while the resolution is in flight.
    resolver
        .apply_forward_zones(vec![forward("corp.internal.", vec![fast.addr])])
        .unwrap();
    let answer = running.await.unwrap().unwrap();
    assert_eq!(a_rdata(&answer), RData::A(Ipv4Addr::new(192, 0, 2, 95)));

    resolver.wait_idle().await;
    assert_eq!(
        resolver.cached_bytes(),
        0,
        "an answer resolved under the old zone definition was stored"
    );

    let again = resolver.resolve(&q, RequestFlags::default()).await.unwrap();
    assert_eq!(again.source, AnswerSource::Recursion);
    assert_eq!(a_rdata(&again), RData::A(Ipv4Addr::new(192, 0, 2, 96)));
    assert_eq!(slow.hits(), 1);
    assert_eq!(fast.hits(), 1);
}
