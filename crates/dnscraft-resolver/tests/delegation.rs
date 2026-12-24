//! Cross-resolution delegation cache: later misses under a walked cut start
//! at its servers instead of walking down from the root again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use dnscraft_proto::{Class, Edns, Message, Name, RData, Rcode, Record, RecordType};
use dnscraft_resolver::dnssec::TrustAnchors;
use dnscraft_resolver::{
    AnswerSource, DnssecStatus, ManualClock, Query, RequestFlags, Resolver, ResolverConfig,
};
use dnscraft_testkit::{ChildVariant, DnssecScenario, Hierarchy};
use hickory_proto::serialize::binary::BinEncodable;
use tokio::net::UdpSocket;
use tokio::time::timeout;

fn clock() -> std::sync::Arc<ManualClock> {
    std::sync::Arc::new(ManualClock::new(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ))
}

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

fn overrides_of(h: &Hierarchy) -> HashMap<Name, SocketAddr> {
    h.nameserver_addrs()
        .iter()
        .map(|(n, a)| (name(&n.to_string()), *a))
        .collect()
}

fn unsigned_config(h: &Hierarchy) -> ResolverConfig {
    ResolverConfig {
        root_hints: h.root_hints(),
        nameserver_addr_overrides: overrides_of(h),
        trust_anchors: TrustAnchors::empty(),
        ..ResolverConfig::default()
    }
}

fn signed_config(h: &Hierarchy, anchors: TrustAnchors) -> ResolverConfig {
    ResolverConfig {
        root_hints: h.root_hints(),
        nameserver_addr_overrides: overrides_of(h),
        trust_anchors: anchors,
        ..ResolverConfig::default()
    }
}

fn anchors_of(h: &Hierarchy) -> TrustAnchors {
    let a = h.trust_anchor().unwrap();
    let rdata = |rtype, bytes: Vec<u8>| RData::decode(&bytes, rtype, 0, bytes.len()).unwrap();
    let ds = Record {
        name: Name::root(),
        class: Class::IN,
        ttl: 3600,
        rdata: rdata(RecordType::DS, a.ds.to_bytes().unwrap()),
    };
    TrustAnchors::from_records(&[ds]).unwrap()
}

async fn resolve(r: &Resolver, qname: &str) -> dnscraft_resolver::Answer {
    r.resolve(&query(qname, RecordType::A), RequestFlags::default())
        .await
        .unwrap()
}

fn walk_traffic(h: &Hierarchy) -> usize {
    // The servers above the walked cut: the root and the TLD.
    h.server(".").unwrap().queries().len() + h.server("test.").unwrap().queries().len()
}

/// A later miss under a zone the walk just passed starts at that zone's
/// servers: the root and TLD servers see no traffic for it.
/// A later miss under a zone the walk just passed starts at that zone's
/// servers: the root and TLD servers see no traffic for it.
#[tokio::test]
async fn dbg_walk() {
    let h = Hierarchy::start().await.unwrap();
    let clock = clock();
    let mut config = unsigned_config(&h);
    config.clock = clock.clone();
    let r = Resolver::new(config).await.unwrap();
    let first = resolve(&r, "www.example.test.").await;
    assert_eq!(first.source, AnswerSource::Recursion);
    for z in [".", "test.", "example.test."] {
        h.server(z).unwrap().clear_queries();
    }
    let second = r
        .resolve(
            &query("mail.example.test.", RecordType::A),
            RequestFlags::default(),
        )
        .await;
    println!("second = {second:?}");
    for z in [".", "test.", "example.test."] {
        let s = h.server(z).unwrap();
        for q in s.queries() {
            println!("{z} <- {:?} {:?}", q.name, q.query_type);
        }
    }
}

#[tokio::test]
async fn later_misses_start_at_the_walked_cut() {
    let h = Hierarchy::start().await.unwrap();
    let clock = clock();
    let mut config = unsigned_config(&h);
    config.clock = clock.clone();
    let r = Resolver::new(config).await.unwrap();

    let first = resolve(&r, "www.example.test.").await;
    assert_eq!(first.source, AnswerSource::Recursion);
    let before = walk_traffic(&h);

    // A different name in the same zone: an answer-cache miss, but the walk
    // must start at example.test's servers, not at the root.
    let second = resolve(&r, "mail.example.test.").await;
    assert_eq!(second.message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        walk_traffic(&h),
        before,
        "the second miss must not query the root or TLD servers"
    );
}

/// Once the remembered entry expires, the walk (and the traffic) returns.
#[tokio::test]
async fn expired_delegations_walk_from_the_root_again() {
    let h = Hierarchy::start().await.unwrap();
    let clock = clock();
    let mut config = unsigned_config(&h);
    config.clock = clock.clone();
    let r = Resolver::new(config).await.unwrap();

    let first = resolve(&r, "www.example.test.").await;
    assert_eq!(first.source, AnswerSource::Recursion);
    let before = walk_traffic(&h);

    // Zone TTLs are 300 s in the testkit; past that the entry is gone.
    clock.advance(Duration::from_secs(301));
    let second = resolve(&r, "mail.example.test.").await;
    assert_eq!(second.message.rcode(), Rcode::NXDOMAIN);
    assert!(
        walk_traffic(&h) > before,
        "an expired delegation must be walked again from the root"
    );
}

/// A remembered cut whose servers no longer answer is forgotten and the walk
/// restarts from the root; the resolution ends with the same result as
/// without the cache, and recovers once the servers are back.
#[tokio::test]
async fn unusable_delegation_falls_back_and_recovers() {
    let h = Hierarchy::start().await.unwrap();
    let clock = clock();
    let mut config = unsigned_config(&h);
    config.clock = clock.clone();
    let r = Resolver::new(config).await.unwrap();

    let first = resolve(&r, "www.example.test.").await;
    assert_eq!(first.source, AnswerSource::Recursion);

    h.server("example.test.").unwrap().stop().await;
    let err = r
        .resolve(
            &query("mail.example.test.", RecordType::A),
            RequestFlags::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "resolver.unreachable");

    h.server("example.test.").unwrap().start().await.unwrap();
    let back = resolve(&r, "other.example.test.").await;
    assert_eq!(back.message.rcode(), Rcode::NXDOMAIN);
}

/// With DNSSEC validation, a miss that starts at a remembered cut is
/// validated with the same result as a full walk: the answer stays Secure
/// and the root and TLD servers see no traffic for it.
#[tokio::test]
async fn validated_misses_stay_secure_at_the_cached_cut() {
    let scenario = DnssecScenario::new(&[ChildVariant::Secure]);
    let h = Hierarchy::start_scenario(&scenario).await.unwrap();
    let config = signed_config(&h, anchors_of(&h));
    let r = Resolver::new(config).await.unwrap();
    let flags = RequestFlags {
        dnssec_ok: true,
        ..RequestFlags::default()
    };

    let first = r
        .resolve(&query("www.secure.test.", RecordType::A), flags.clone())
        .await
        .unwrap();
    assert_eq!(first.dnssec, DnssecStatus::Secure);
    let before = walk_traffic(&h);

    // A negative miss under the same signed cut: it must validate (Secure)
    // while starting at secure.test's servers.
    let second = r
        .resolve(&query("other.secure.test.", RecordType::A), flags)
        .await
        .unwrap();
    assert_eq!(second.message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(second.dnssec, DnssecStatus::Secure);
    assert_eq!(
        walk_traffic(&h),
        before,
        "the validated miss must not query the root or TLD servers"
    );
}

// ---------------------------------------------------------------------------
// DNSSEC defects of the delegation cache (review 2026-12-24)
// ---------------------------------------------------------------------------

const DO: RequestFlags = RequestFlags {
    checking_disabled: false,
    dnssec_ok: true,
    client: None,
    forward_zones: None,
    no_cache_write: false,
};

const CD: RequestFlags = RequestFlags {
    checking_disabled: true,
    dnssec_ok: true,
    client: None,
    forward_zones: None,
    no_cache_write: false,
};

/// A validating config with the hierarchy's root anchor and short timeouts.
fn signed_status_config(h: &Hierarchy) -> ResolverConfig {
    ResolverConfig {
        root_hints: h.root_hints(),
        query_timeout: Duration::from_millis(500),
        nameserver_addr_overrides: overrides_of(h),
        trust_anchors: anchors_of(h),
        ..ResolverConfig::default()
    }
}

async fn ask_type(
    r: &Resolver,
    qname: &str,
    qtype: RecordType,
    flags: RequestFlags,
) -> dnscraft_resolver::Answer {
    r.resolve(&query(qname, qtype), flags).await.unwrap()
}

fn count_type(ans: &dnscraft_resolver::Answer, t: RecordType) -> usize {
    ans.message
        .answers
        .iter()
        .filter(|r| r.rtype() == t)
        .count()
}

/// Sends a DO query and returns (answer RRset of `qtype`, all answer RRSIGs).
async fn fetch(server: SocketAddr, qname: &str, qtype: RecordType) -> (Vec<Record>, Vec<Record>) {
    let mut q = Message::query(7, name(qname), qtype);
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
    let m = Message::decode(&buf[..len]).unwrap();
    let rrset = m
        .answers
        .iter()
        .filter(|r| r.rtype() == qtype)
        .cloned()
        .collect();
    let sigs = m
        .answers
        .iter()
        .filter(|r| r.rtype() == RecordType::RRSIG)
        .cloned()
        .collect();
    (rrset, sigs)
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
            socket.send_to(&m.encode().unwrap(), from).await.unwrap();
        }
    });
    addr
}

/// Whether the server of `zone` was asked for the DS of `qname`.
fn saw_ds_query(h: &Hierarchy, zone: &str, qname: &str) -> bool {
    h.server(zone).unwrap().queries().iter().any(|q| {
        q.name.to_string().eq_ignore_ascii_case(qname)
            && RecordType(u16::from(q.query_type)) == RecordType::DS
    })
}

fn clear_all(h: &Hierarchy) {
    for z in [".", "test.", "secure.test."] {
        h.server(z).unwrap().clear_queries();
    }
}

/// RFC 4035 section 3.1.4.1: a DS question is answered by the parent side of
/// the cut. Cold and warm cache, child of the TLD and the TLD itself.
#[tokio::test]
async fn ds_question_cold_and_warm_starts_at_the_parent() {
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();

    // Cold cache: no remembered cut, the walk starts at the root anyway.
    let cold_tld = Resolver::new(signed_status_config(&h)).await.unwrap();
    let ans = ask_type(&cold_tld, "test.", RecordType::DS, DO).await;
    assert_eq!(ans.dnssec, DnssecStatus::Secure, "cold TLD DS");
    assert_eq!(count_type(&ans, RecordType::DS), 1, "cold TLD DS");

    let cold_child = Resolver::new(signed_status_config(&h)).await.unwrap();
    let ans = ask_type(&cold_child, "secure.test.", RecordType::DS, DO).await;
    assert_eq!(ans.dnssec, DnssecStatus::Secure, "cold child DS");
    assert_eq!(count_type(&ans, RecordType::DS), 1, "cold child DS");

    // Warm the delegation cache with an ordinary lookup under secure.test.
    let r = Resolver::new(signed_status_config(&h)).await.unwrap();
    let w = ask_type(&r, "www.secure.test.", RecordType::A, DO).await;
    assert_eq!(w.dnssec, DnssecStatus::Secure);
    clear_all(&h);

    // Warm, child of the TLD: test. must serve the DS, secure.test. must not
    // be asked for its own DS.
    let ans = ask_type(&r, "secure.test.", RecordType::DS, DO).await;
    assert_eq!(
        ans.dnssec,
        DnssecStatus::Secure,
        "warm child DS: {:?}",
        ans.ede
    );
    assert_eq!(count_type(&ans, RecordType::DS), 1, "warm child DS");
    assert!(
        saw_ds_query(&h, "test.", "secure.test."),
        "the parent must serve the child's DS"
    );
    assert!(
        !saw_ds_query(&h, "secure.test.", "secure.test."),
        "the child must not be asked for its own DS"
    );

    // Warm, the TLD itself: the root must serve it.
    clear_all(&h);
    let ans = ask_type(&r, "test.", RecordType::DS, DO).await;
    assert_eq!(
        ans.dnssec,
        DnssecStatus::Secure,
        "warm TLD DS: {:?}",
        ans.ede
    );
    assert_eq!(count_type(&ans, RecordType::DS), 1, "warm TLD DS");
    assert!(
        saw_ds_query(&h, ".", "test."),
        "the root must serve the TLD's DS"
    );
    assert!(
        !saw_ds_query(&h, "test.", "test."),
        "the TLD must not be asked for its own DS"
    );
}

/// The CD=1 path must start a DS question at the parent cut as well.
#[tokio::test]
async fn ds_question_with_cd_also_starts_at_the_parent() {
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let r = Resolver::new(signed_status_config(&h)).await.unwrap();
    let w = ask_type(&r, "www.secure.test.", RecordType::A, DO).await;
    assert_eq!(w.dnssec, DnssecStatus::Secure);
    clear_all(&h);

    let ans = ask_type(&r, "secure.test.", RecordType::DS, CD).await;
    assert_eq!(ans.message.rcode(), Rcode::NOERROR);
    assert_eq!(count_type(&ans, RecordType::DS), 1, "CD child DS");
    assert!(saw_ds_query(&h, "test.", "secure.test."));
    assert!(!saw_ds_query(&h, "secure.test.", "secure.test."));

    clear_all(&h);
    let ans = ask_type(&r, "test.", RecordType::DS, CD).await;
    assert_eq!(ans.message.rcode(), Rcode::NOERROR);
    assert_eq!(count_type(&ans, RecordType::DS), 1, "CD TLD DS");
    assert!(saw_ds_query(&h, ".", "test."));
    assert!(!saw_ds_query(&h, "test.", "test."));
}

/// The full A1 attack: an on-path attacker without any key of the real tree
/// swaps the referral's DS for one of a second, unrelated hierarchy (its
/// RRSIG removed) and relays the genuine DNSKEYs, so the explicit DS probe
/// succeeds. The forged DS must not be remembered: the next query under that
/// cut must not accept the attacker's zone as Secure, and genuine answers
/// must still resolve afterwards.
#[tokio::test]
async fn forged_referral_ds_is_not_remembered() {
    let h = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let evil = Hierarchy::start_signed(&[ChildVariant::Secure])
        .await
        .unwrap();
    let (evil_ds, _) = fetch(
        evil.server("test.").unwrap().addr(),
        "secure.test.",
        RecordType::DS,
    )
    .await;
    let (real_ds, _) = fetch(
        h.server("test.").unwrap().addr(),
        "secure.test.",
        RecordType::DS,
    )
    .await;
    assert_ne!(evil_ds, real_ds, "the attacker's keys must differ");

    let forged_ds = evil_ds.clone();
    // The attacker relays the genuine, public DNSKEY RRset of the child.
    let (keys, key_sigs) = fetch(
        h.server("secure.test.").unwrap().addr(),
        "secure.test.",
        RecordType::DNSKEY,
    )
    .await;
    let tld = forge_proxy(
        h.server("test.").unwrap().addr(),
        Arc::new(move |qname: &Name, qtype, m: &mut Message| {
            if qtype == RecordType::DNSKEY && *qname == name("secure.test.") {
                m.answers = keys.iter().chain(&key_sigs).cloned().collect();
                m.authorities.clear();
                m.additionals.clear();
                m.header.aa = true;
                return;
            }
            let referral =
                m.answers.is_empty() && m.authorities.iter().any(|r| r.rtype() == RecordType::NS);
            if referral && qtype != RecordType::DS {
                m.authorities
                    .retain(|r| !matches!(r.rtype(), RecordType::DS | RecordType::RRSIG));
                m.authorities.extend(forged_ds.iter().cloned());
            }
        }),
    )
    .await;

    // Phase 1: genuine child; phase 2: the attacker's child server.
    let phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let good = h.server("secure.test.").unwrap().addr();
    let bad = evil.server("secure.test.").unwrap().addr();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let child = socket.local_addr().unwrap();
    let flag = phase.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let to = if flag.load(std::sync::atomic::Ordering::SeqCst) {
                bad
            } else {
                good
            };
            let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            up.send_to(&buf[..len], to).await.unwrap();
            let mut rbuf = vec![0u8; 8192];
            if let Ok(Ok((n, _))) = timeout(Duration::from_secs(2), up.recv_from(&mut rbuf)).await {
                socket.send_to(&rbuf[..n], from).await.unwrap();
            }
        }
    });

    let mut config = signed_status_config(&h);
    config
        .nameserver_addr_overrides
        .insert(name("ns1.test."), tld);
    config
        .nameserver_addr_overrides
        .insert(name("ns1.secure.test."), child);
    let r = Resolver::new(config).await.unwrap();

    let first = ask_type(&r, "www.secure.test.", RecordType::A, DO).await;
    assert_eq!(
        first.dnssec,
        DnssecStatus::Secure,
        "phase 1: {:?}",
        first.ede
    );

    phase.store(true, std::sync::atomic::Ordering::SeqCst);
    let second = ask_type(&r, "x.wild.secure.test.", RecordType::A, DO).await;
    assert_ne!(
        second.dnssec,
        DnssecStatus::Secure,
        "the forged DS was remembered and the attacker's zone accepted as Secure (ad={})",
        second.message.header.ad
    );

    // Genuine answers must still resolve afterwards.
    phase.store(false, std::sync::atomic::Ordering::SeqCst);
    let third = ask_type(&r, "z.wild.secure.test.", RecordType::A, DO).await;
    assert_eq!(
        third.dnssec,
        DnssecStatus::Secure,
        "genuine answers must still resolve: {:?}",
        third.ede
    );
    assert_eq!(count_type(&third, RecordType::A), 1);
}
