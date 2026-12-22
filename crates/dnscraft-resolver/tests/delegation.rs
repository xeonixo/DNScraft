//! Cross-resolution delegation cache: later misses under a walked cut start
//! at its servers instead of walking down from the root again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, UNIX_EPOCH};

use dnscraft_proto::{Class, Name, RData, Rcode, Record, RecordType};
use dnscraft_resolver::dnssec::TrustAnchors;
use dnscraft_resolver::{
    AnswerSource, DnssecStatus, ManualClock, Query, RequestFlags, Resolver, ResolverConfig,
};
use dnscraft_testkit::{ChildVariant, DnssecScenario, Hierarchy};
use hickory_proto::serialize::binary::BinEncodable;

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
