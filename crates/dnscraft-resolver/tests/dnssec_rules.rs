//! Rule-level DNSSEC validator tests (review 2026-12-24): each test pins
//! exactly one rule of the validator (`dnssec/verify.rs`, `chain.rs`,
//! `denial.rs`) so that deleting that check turns the test red. Cases 1-7
//! drive the pure validator API directly with locally signed records; cases
//! 8-10 go through the full `Resolver` against the testkit hierarchy.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnscraft_proto::dnssec::{DIGEST_SHA256, ds_digest, key_tag, rrsig_signing_input};
use dnscraft_proto::{Class, Name, RData, Rcode, Record, RecordType};
use dnscraft_resolver::dnssec::{
    ChainFailure, DelegationTrust, DsStatus, KeysOutcome, TrustAnchors, VerifyFailure, ds_status,
    validate_dnskey_rrset, verify_rrsig,
};
use dnscraft_resolver::{DnssecStatus, Query, RequestFlags, Resolver, ResolverConfig};
use dnscraft_testkit::{ChildVariant, DnssecScenario, Hierarchy, SigAlgorithm};
use hickory_proto::serialize::binary::BinEncodable;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

/// Fixed reference time for the pure-validator tests (2027-01-15).
const NOW: u64 = 1_800_000_000;

/// Zone flag and REVOKE bit of a DNSKEY (RFC 4034 section 2.1.1, RFC 5011
/// section 2.1).
const ZONE_FLAG: u16 = 0x0100;
const REVOKE_FLAG: u16 = 0x0080;

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn a_record(owner: &str, last: u8) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: 300,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, last)),
    }
}

/// A fresh ECDSA P-256 key (algorithm 13) held as PKCS#8, signed locally
/// with ring so the tests need no server.
struct P256 {
    der: Vec<u8>,
    /// X||Y without the 0x04 prefix: the DNSKEY public key for algorithm 13.
    pubkey: Vec<u8>,
}

impl P256 {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap()
            .as_ref()
            .to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).unwrap();
        Self {
            der,
            pubkey: pair.public_key().as_ref()[1..].to_vec(),
        }
    }

    fn tag(&self, flags: u16, protocol: u8) -> u16 {
        key_tag(flags, protocol, 13, &self.pubkey)
    }

    fn dnskey(&self, owner: &Name, flags: u16, protocol: u8) -> Record {
        Record {
            name: owner.clone(),
            class: Class::IN,
            ttl: 300,
            rdata: RData::DNSKEY {
                flags,
                protocol,
                algorithm: 13,
                public_key: self.pubkey.clone().into(),
            },
        }
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.der, &rng).unwrap();
        pair.sign(&rng, msg).unwrap().as_ref().to_vec()
    }
}

fn rrsig(
    owner: &Name,
    type_covered: RecordType,
    labels: u8,
    signer: &Name,
    key_tag: u16,
    signature: Vec<u8>,
) -> Record {
    Record {
        name: owner.clone(),
        class: Class::IN,
        ttl: 300,
        rdata: RData::RRSIG {
            type_covered,
            algorithm: 13,
            labels,
            original_ttl: 300,
            expiration: u32::try_from(NOW + 30 * 86400).unwrap(),
            inception: u32::try_from(NOW - 3600).unwrap(),
            key_tag,
            signer_name: signer.clone(),
            signature: signature.into(),
        },
    }
}

/// A real RRSIG over `rrset` (the signing input is computed exactly as the
/// validator computes it, RFC 4034 section 3.1.8.1 / 6.2).
fn sign(
    owner: &Name,
    rrset: &[Record],
    key: &P256,
    signer: &Name,
    labels: u8,
    type_covered: RecordType,
    tag: u16,
) -> Record {
    let mut sig = rrsig(owner, type_covered, labels, signer, tag, Vec::new());
    let msg = rrsig_signing_input(&sig.rdata, rrset).unwrap();
    let bytes = key.sign(&msg);
    let RData::RRSIG { signature, .. } = &mut sig.rdata else {
        unreachable!()
    };
    *signature = bytes.into();
    sig
}

/// The SHA-256 DS record for `key` at zone `zone`.
fn ds_record(zone: &Name, key: &P256, flags: u16) -> Record {
    let dnskey = key.dnskey(zone, flags, 3);
    let digest = ds_digest(zone, &dnskey.rdata, DIGEST_SHA256).unwrap();
    Record {
        name: zone.clone(),
        class: Class::IN,
        ttl: 300,
        rdata: RData::DS {
            key_tag: key.tag(flags, 3),
            algorithm: 13,
            digest_type: DIGEST_SHA256,
            digest: digest.into(),
        },
    }
}

/// A DS record with a supported algorithm and digest type but content that
/// matches no key.
fn unusable_ds(zone: &Name, algorithm: u8) -> Record {
    Record {
        name: zone.clone(),
        class: Class::IN,
        ttl: 300,
        rdata: RData::DS {
            key_tag: 4242,
            algorithm,
            digest_type: DIGEST_SHA256,
            digest: vec![0xAA; 32].into(),
        },
    }
}

// ---------------------------------------------------------------------------
// Rules 1-5: structural RRSIG checks in verify.rs
// ---------------------------------------------------------------------------

/// Rule 1 (verify.rs `SignerNotZone`): the RRSIG signer must be the DNSKEY
/// owner and a zone of (or equal to) the RRset owner, even when the key
/// bytes are exactly the right ones.
#[test]
fn rule_signer_must_be_dnskey_owner_and_zone_of_rrset() {
    let rrset = vec![a_record("www.secure.test.", 1)];
    let key = P256::new();
    // Same key bytes, but the DNSKEY lives in a different zone.
    let foreign = key.dnskey(&n("other.test."), ZONE_FLAG | 1, 3);
    let sig = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("other.test."),
        3,
        RecordType::A,
        key.tag(ZONE_FLAG | 1, 3),
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig, &foreign, at(NOW)),
        Err(VerifyFailure::SignerNotZone)
    );
    // The signer is a proper zone of the owner, but the DNSKEY's owner
    // differs from the signer name.
    let misowned = key.dnskey(&n("evil.test."), ZONE_FLAG | 1, 3);
    let sig2 = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("secure.test."),
        3,
        RecordType::A,
        key.tag(ZONE_FLAG | 1, 3),
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig2, &misowned, at(NOW)),
        Err(VerifyFailure::SignerNotZone)
    );
    // Control: key owned by the signer zone verifies fine.
    let own = key.dnskey(&n("secure.test."), ZONE_FLAG | 1, 3);
    assert_eq!(verify_rrsig(&rrset, &sig2, &own, at(NOW)), Ok(()));
}

/// Rule 2 (verify.rs `LabelsMismatch`): the RRSIG labels field must not
/// exceed the owner's label count (RFC 4034 section 3.1.3).
#[test]
fn rule_labels_must_not_exceed_owner_labels() {
    let rrset = vec![a_record("www.secure.test.", 1)];
    let key = P256::new();
    let dnskey = key.dnskey(&n("secure.test."), ZONE_FLAG | 1, 3);
    // 4 labels claimed for a 3-label owner; the structural check must fire
    // before any signature work.
    let sig = rrsig(
        &n("www.secure.test."),
        RecordType::A,
        4,
        &n("secure.test."),
        key.tag(ZONE_FLAG | 1, 3),
        vec![0; 64],
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig, &dnskey, at(NOW)),
        Err(VerifyFailure::LabelsMismatch)
    );
}

/// Rule 3 (verify.rs `TypeCoveredMismatch`): the RRSIG type covered must
/// equal the RRset's type (RFC 4034 section 3.1.2).
#[test]
fn rule_type_covered_must_match_rrset() {
    let rrset = vec![a_record("www.secure.test.", 1)];
    let key = P256::new();
    let dnskey = key.dnskey(&n("secure.test."), ZONE_FLAG | 1, 3);
    let sig = rrsig(
        &n("www.secure.test."),
        RecordType::AAAA,
        3,
        &n("secure.test."),
        key.tag(ZONE_FLAG | 1, 3),
        vec![0; 64],
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig, &dnskey, at(NOW)),
        Err(VerifyFailure::TypeCoveredMismatch)
    );
}

/// Rule 4 (verify.rs `KeyNotZoneKey`): a DNSKEY without the ZONE flag or
/// with protocol != 3 must not validate anything (RFC 4034 sections 2.1.1
/// and 2.2).
#[test]
fn rule_dnskey_must_be_zone_key_with_protocol_3() {
    let rrset = vec![a_record("www.secure.test.", 1)];
    let key = P256::new();
    let sig = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("secure.test."),
        3,
        RecordType::A,
        key.tag(ZONE_FLAG | 1, 3),
    );
    // No ZONE flag (flags 256): a valid signature, still rejected.
    let no_zone = key.dnskey(&n("secure.test."), 0x0001, 3);
    let sig_no_zone = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("secure.test."),
        3,
        RecordType::A,
        key.tag(0x0001, 3),
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig_no_zone, &no_zone, at(NOW)),
        Err(VerifyFailure::KeyNotZoneKey)
    );
    // Protocol 2 instead of 3.
    let proto2 = key.dnskey(&n("secure.test."), ZONE_FLAG | 1, 2);
    let sig_proto2 = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("secure.test."),
        3,
        RecordType::A,
        key.tag(ZONE_FLAG | 1, 2),
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig_proto2, &proto2, at(NOW)),
        Err(VerifyFailure::KeyNotZoneKey)
    );
    // Control: flags 257, protocol 3 verifies.
    assert_eq!(
        verify_rrsig(
            &rrset,
            &sig,
            &key.dnskey(&n("secure.test."), ZONE_FLAG | 1, 3),
            at(NOW)
        ),
        Ok(())
    );
}

/// Rule 5 (verify.rs `KeyNotZoneKey` revoke clause, RFC 5011 section 2.1):
/// a DNSKEY with the REVOKE bit set must never validate ordinary data; only
/// the revocation proof itself (anchors.rs) may use it.
#[test]
fn rule_revoked_key_never_validates() {
    let rrset = vec![a_record("www.secure.test.", 1)];
    let key = P256::new();
    let revoked = ZONE_FLAG | REVOKE_FLAG | 1;
    let dnskey = key.dnskey(&n("secure.test."), revoked, 3);
    let sig = sign(
        &n("www.secure.test."),
        &rrset,
        &key,
        &n("secure.test."),
        3,
        RecordType::A,
        key.tag(revoked, 3),
    );
    assert_eq!(
        verify_rrsig(&rrset, &sig, &dnskey, at(NOW)),
        Err(VerifyFailure::KeyNotZoneKey)
    );
}

/// Rule 5 at chain level: a revoked key that the DS points at must not make
/// the DNSKEY RRset Secure; the chain fails closed (Bogus), never Secure.
#[test]
fn rule_revoked_key_cannot_authenticate_dnskey_rrset() {
    let zone = n("secure.test.");
    let key = P256::new();
    let revoked = ZONE_FLAG | REVOKE_FLAG | 1;
    let dnskey = key.dnskey(&zone, revoked, 3);
    let rrset = vec![dnskey.clone()];
    let sig = sign(
        &zone,
        &rrset,
        &key,
        &zone,
        2,
        RecordType::DNSKEY,
        key.tag(revoked, 3),
    );
    let ds = ds_record(&zone, &key, revoked);
    let out = validate_dnskey_rrset(&zone, &rrset, &[sig], DelegationTrust::Ds(&[ds]), at(NOW));
    assert!(
        matches!(out, Err(ChainFailure::Verify(VerifyFailure::KeyNotZoneKey))),
        "revoked key must be bogus, not secure: {out:?}"
    );
}

// ---------------------------------------------------------------------------
// Rules 6-7: DS RRset classification and matching in chain.rs (RFC 4035
// section 5.2)
// ---------------------------------------------------------------------------

/// Rule 6a: a DS RRset mixing a usable DS with an unsupported one is still
/// usable; the good key makes the zone Secure.
#[test]
fn rule_mixed_ds_set_is_usable_and_secure_with_good_key() {
    let zone = n("secure.test.");
    let key = P256::new();
    let dnskey = key.dnskey(&zone, ZONE_FLAG | 1, 3);
    let rrset = vec![dnskey];
    let sig = sign(
        &zone,
        &rrset,
        &key,
        &zone,
        2,
        RecordType::DNSKEY,
        key.tag(ZONE_FLAG | 1, 3),
    );
    let set = vec![
        ds_record(&zone, &key, ZONE_FLAG | 1),
        unusable_ds(&zone, 99),
    ];
    assert_eq!(ds_status(&set), DsStatus::Usable);
    let out = validate_dnskey_rrset(&zone, &rrset, &[sig], DelegationTrust::Ds(&set), at(NOW));
    assert!(
        matches!(out, Ok(KeysOutcome::Secure(_))),
        "mixed DS set with one good key must be Secure: {out:?}"
    );
}

/// Rule 6b (RFC 4035 section 5.2): when the DS set holds a usable DS but none
/// of them matches a published key, the zone is Bogus (DsNoMatch), not
/// Insecure.
#[test]
fn rule_mixed_ds_set_with_unmatched_usable_ds_is_bogus_not_insecure() {
    let zone = n("secure.test.");
    let key = P256::new();
    let dnskey = key.dnskey(&zone, ZONE_FLAG | 1, 3);
    let rrset = vec![dnskey];
    let sig = sign(
        &zone,
        &rrset,
        &key,
        &zone,
        2,
        RecordType::DNSKEY,
        key.tag(ZONE_FLAG | 1, 3),
    );
    // Usable algorithm and digest type, but a digest that matches no key,
    // plus one DS with an unsupported algorithm.
    let mut wrong = ds_record(&zone, &key, ZONE_FLAG | 1);
    let RData::DS { digest, .. } = &mut wrong.rdata else {
        unreachable!()
    };
    *digest = vec![0xBB; 32].into();
    let set = vec![wrong, unusable_ds(&zone, 99)];
    assert_eq!(ds_status(&set), DsStatus::Usable);
    let out = validate_dnskey_rrset(&zone, &rrset, &[sig], DelegationTrust::Ds(&set), at(NOW));
    assert!(
        matches!(out, Err(ChainFailure::DsNoMatch)),
        "usable but unmatched DS must be Bogus (DsNoMatch), not Insecure: {out:?}"
    );
}

/// Rule 7: with two usable DS records, the DNSKEY RRset is Secure when only
/// the second DS's key signs it (every usable DS is a candidate entry key).
#[test]
fn rule_second_usable_ds_key_may_sign_the_dnskey_rrset() {
    let zone = n("secure.test.");
    let k1 = P256::new();
    let k2 = P256::new();
    let rrset = vec![
        k1.dnskey(&zone, ZONE_FLAG | 1, 3),
        k2.dnskey(&zone, ZONE_FLAG | 1, 3),
    ];
    // Only the second key signs.
    let sig = sign(
        &zone,
        &rrset,
        &k2,
        &zone,
        2,
        RecordType::DNSKEY,
        k2.tag(ZONE_FLAG | 1, 3),
    );
    let set = vec![
        ds_record(&zone, &k1, ZONE_FLAG | 1),
        ds_record(&zone, &k2, ZONE_FLAG | 1),
    ];
    assert_eq!(ds_status(&set), DsStatus::Usable);
    let out = validate_dnskey_rrset(&zone, &rrset, &[sig], DelegationTrust::Ds(&set), at(NOW));
    match out {
        Ok(KeysOutcome::Secure(k)) => assert_eq!(k.keys().len(), 2),
        other => panic!("second DS key must validate the RRset: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Rules 8-10: end to end through the full Resolver
// ---------------------------------------------------------------------------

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

fn rules_config(h: &Hierarchy) -> ResolverConfig {
    let overrides = h
        .nameserver_addrs()
        .iter()
        .map(|(n, a)| (Name::from_ascii(&n.to_string()).unwrap(), *a))
        .collect();
    ResolverConfig {
        root_hints: h.root_hints(),
        query_timeout: Duration::from_millis(500),
        nameserver_addr_overrides: overrides,
        trust_anchors: anchors_of(h),
        ..ResolverConfig::default()
    }
}

const DO: RequestFlags = RequestFlags {
    checking_disabled: false,
    dnssec_ok: true,
    client: None,
    forward_zones: None,
    no_cache_write: false,
};

async fn ask_type(
    r: &Resolver,
    qname: &str,
    qtype: RecordType,
    flags: RequestFlags,
) -> dnscraft_resolver::Answer {
    let q = Query {
        name: n(qname),
        qtype,
        qclass: Class::IN,
    };
    r.resolve(&q, flags).await.unwrap()
}

fn count_type(ans: &dnscraft_resolver::Answer, t: RecordType) -> usize {
    ans.message
        .answers
        .iter()
        .filter(|r| r.rtype() == t)
        .count()
}

/// Rule 8a: an NSEC3 zone with 12 iterations (below the RFC 9276 cap of the
/// validator) proves NXDOMAIN and NODATA Secure through the full Resolver.
#[tokio::test]
async fn rule_nsec3_iterations_12_denial_is_secure() {
    let s = DnssecScenario::new(&[ChildVariant::Nsec3]).with_nsec3_iterations(12);
    let h = Hierarchy::start_scenario(&s).await.unwrap();
    let r = Resolver::new(rules_config(&h)).await.unwrap();
    let nx = ask_type(&r, "nope.nsec3.test.", RecordType::A, DO).await;
    assert_eq!(nx.dnssec, DnssecStatus::Secure, "ede {:?}", nx.ede);
    assert!(nx.message.header.ad);
    assert_eq!(nx.message.rcode(), Rcode::NXDOMAIN);
    let nd = ask_type(&r, "www.nsec3.test.", RecordType::AAAA, DO).await;
    assert_eq!(nd.dnssec, DnssecStatus::Secure, "ede {:?}", nd.ede);
    assert!(nd.message.header.ad);
    assert_eq!(nd.message.rcode(), Rcode::NOERROR);
    assert!(nd.message.answers.is_empty());
}

/// Rule 8b: an NSEC3 zone with 500 iterations (above the validator's cap,
/// RFC 9276 section 3.2) proves nothing: denial answers are Insecure, never
/// Secure and never Bogus.
#[tokio::test]
async fn rule_nsec3_iterations_500_denial_is_insecure_not_bogus() {
    let s = DnssecScenario::new(&[ChildVariant::Nsec3]).with_nsec3_iterations(500);
    let h = Hierarchy::start_scenario(&s).await.unwrap();
    let r = Resolver::new(rules_config(&h)).await.unwrap();
    for (qname, qtype, rcode) in [
        ("nope.nsec3.test.", RecordType::A, Rcode::NXDOMAIN),
        ("www.nsec3.test.", RecordType::AAAA, Rcode::NOERROR),
    ] {
        let ans = ask_type(&r, qname, qtype, DO).await;
        assert_eq!(
            ans.dnssec,
            DnssecStatus::Insecure,
            "{qname} ede {:?}",
            ans.ede
        );
        assert_ne!(ans.dnssec, DnssecStatus::Bogus);
        assert_ne!(ans.dnssec, DnssecStatus::Secure);
        assert!(!ans.message.header.ad);
        assert_eq!(ans.message.rcode(), rcode);
    }
}

/// Rule 9a: ECDSA P-384 (algorithm 14) end to end.
#[tokio::test]
async fn rule_ecdsa_p384_end_to_end_is_secure() {
    rules_status_secure(SigAlgorithm::EcdsaP384Sha384).await;
}

/// Rule 9b: RSASHA512 (algorithm 10) end to end.
#[tokio::test]
async fn rule_rsasha512_end_to_end_is_secure() {
    rules_status_secure(SigAlgorithm::RsaSha512).await;
}

async fn rules_status_secure(alg: SigAlgorithm) {
    let s = DnssecScenario::new(&[ChildVariant::Secure]).with_algorithm(alg);
    let h = Hierarchy::start_scenario(&s).await.unwrap();
    let r = Resolver::new(rules_config(&h)).await.unwrap();
    let ans = ask_type(&r, "www.secure.test.", RecordType::A, DO).await;
    assert_eq!(ans.dnssec, DnssecStatus::Secure, "ede {:?}", ans.ede);
    assert!(ans.message.header.ad);
    assert_eq!(ans.message.rcode(), Rcode::NOERROR);
    assert_eq!(count_type(&ans, RecordType::A), 1);
    // Denial works with the new algorithm too.
    let nx = ask_type(&r, "nope.secure.test.", RecordType::A, DO).await;
    assert_eq!(nx.dnssec, DnssecStatus::Secure, "ede {:?}", nx.ede);
    assert_eq!(nx.message.rcode(), Rcode::NXDOMAIN);
}

/// Rule 10: upper-case letters in the query and in the zone data validate
/// through the canonical form (RFC 4034 section 6.2) and stay Secure.
#[tokio::test]
async fn rule_mixed_case_query_and_zone_data_is_secure() {
    let s = DnssecScenario::new(&[ChildVariant::Secure]).with_mixed_case(true);
    let h = Hierarchy::start_scenario(&s).await.unwrap();
    let r = Resolver::new(rules_config(&h)).await.unwrap();
    // Upper-case query for a lower-case zone name.
    let ans = ask_type(&r, "WwW.Secure.TEST.", RecordType::A, DO).await;
    assert_eq!(ans.dnssec, DnssecStatus::Secure, "ede {:?}", ans.ede);
    assert!(ans.message.header.ad);
    assert_eq!(count_type(&ans, RecordType::A), 1);
    // Different-case query for the mixed-case owner `MiXeD.secure.test.`.
    let ans = ask_type(&r, "mixed.SECURE.test.", RecordType::A, DO).await;
    assert_eq!(ans.dnssec, DnssecStatus::Secure, "ede {:?}", ans.ede);
    assert!(ans.message.header.ad);
    assert_eq!(count_type(&ans, RecordType::A), 1);
    // Upper-case NXDOMAIN inside the zone that holds a mixed-case name.
    let nx = ask_type(&r, "NoPe.SeCuRe.TeSt.", RecordType::A, DO).await;
    assert_eq!(nx.dnssec, DnssecStatus::Secure, "ede {:?}", nx.ede);
    assert_eq!(nx.message.rcode(), Rcode::NXDOMAIN);
}
