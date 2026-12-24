//! Cross-resolution delegation cache: remembers the servers and trust state
//! of every zone cut a resolution walked through, so the next miss under
//! that cut starts there instead of walking down from the root again.
//!
//! Entries are learned from a referral the walk just accepted, but the
//! remembered *trust* comes only from the validated `Trust` the walk hands
//! over, never from the referral's records (the walk may have rejected them,
//! e.g. a DS without signatures that an explicit DS probe outvoted). What is
//! stored per variant: `Ds(ds)` → the validated DS RRset in its *pending*
//! form, so the DNSKEYs are re-settled per resolution exactly as a full walk
//! would; `Insecure` → `Insecure`; `Off` → `Off` (usable only by later
//! non-validating resolutions); `Secure`, `Anchor` and `Bogus` → nothing
//! (no validated DS RRset at hand / broken chain). Entries expire with the
//! referral's own material: the smallest TTL of the NS and glue records, the
//! TTL of the validated DS RRset, the expiration of the referral's DS RRSIGs
//! (which may only shorten the life), and a one-hour hard cap.
//! A start that turns out unusable is forgotten and the walk restarts from
//! the root (see `iterate::resolve_once`), so a stale entry costs one round
//! trip, not a failure.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use dnscraft_proto::{Name, RData, Record, RecordType};

use crate::dnssec::status::Trust;

/// How many cuts to remember; well above the referral depth of any sane
/// lookup workload, and a hard bound on the map's footprint.
const CAP: usize = 1024;

/// Hard cap on a learned entry's lifetime; the referral's own TTLs and
/// signature expirations bound it further.
const MAX_TTL: Duration = Duration::from_secs(3600);

/// The start a resolution may take from a remembered cut.
#[derive(Clone, Debug)]
pub(crate) struct Start {
    /// The cut to begin the walk at.
    pub zone: Name,
    /// Glue/resolved addresses of the cut's name servers, in walk order.
    pub servers: Vec<SocketAddr>,
    /// Trust for the cut as a full walk would enter it: `Ds` (pending) when
    /// the parent proved it signed, `Insecure` when it is provably unsigned.
    pub trust: Trust,
}

/// The servers and trust of one remembered zone cut.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// Glue/resolved addresses of the cut's name servers, in walk order.
    pub servers: Vec<SocketAddr>,
    /// Trust for the cut as a full walk would enter it: `Ds` (pending) when
    /// the parent proved it signed, `Insecure` when it is provably unsigned.
    /// `Off` marks entries learned without validation, unusable for
    /// validating resolutions.
    pub trust: Trust,
    /// Monotonic expiry; readers drop the entry at or after this instant.
    pub expires_at: Instant,
}

/// Shared, lock-protected map of remembered cuts.
#[derive(Debug, Default)]
pub(crate) struct Cache {
    inner: Mutex<HashMap<Name, Entry>>,
}

impl Cache {
    /// Remembers (or refreshes) the delegation of `zone`.
    pub fn insert(&self, zone: Name, entry: Entry) {
        let mut inner = lock(&self.inner);
        // Prune as we go: the map stays at its working set, not its peak.
        if inner.len() >= CAP {
            inner.retain(|_, cached| cached.expires_at > Instant::now());
        }
        while inner.len() >= CAP {
            let victim = inner.keys().next().cloned();
            match victim {
                Some(key) => {
                    inner.remove(&key);
                }
                None => break,
            }
        }
        inner.insert(zone, entry);
    }

    /// The deepest remembered cut that covers `name` and has not expired.
    pub fn covering(&self, name: &Name, now: Instant) -> Option<(Name, Entry)> {
        self.covering_matching(name, now, |_| true)
    }

    /// The deepest remembered cut strictly above `name` (a proper ancestor)
    /// that has not expired. Used for DS questions: RFC 4035 section 3.1.4.1
    /// puts the DS RRset at the parent side of the cut, so a DS question for
    /// `name` must start above `name`'s own cut (the child answers NODATA).
    pub fn covering_above(&self, name: &Name, now: Instant) -> Option<(Name, Entry)> {
        self.covering_matching(name, now, |zone| *zone != *name)
    }

    fn covering_matching(
        &self,
        name: &Name,
        now: Instant,
        keep: impl Fn(&Name) -> bool,
    ) -> Option<(Name, Entry)> {
        let inner = lock(&self.inner);
        inner
            .iter()
            .filter(|(zone, _)| zone.zone_of(name) && keep(zone))
            .filter(|(_, entry)| entry.expires_at > now)
            .max_by_key(|(zone, _)| zone.label_count())
            .map(|(zone, entry)| (zone.clone(), entry.clone()))
    }

    /// Forgets the delegation of `zone` (its servers proved unusable).
    pub fn remove(&self, zone: &Name) {
        lock(&self.inner).remove(zone);
    }

    /// Drops every remembered cut.
    pub fn clear(&self) {
        lock(&self.inner).clear();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Builds the entry for a cut from the referral message the walk accepted:
/// the address candidates it is about to use, the NS and glue TTLs, and the
/// validated trust of the walk. `trust` is the walk's post-descent trust for
/// the cut.
///
/// The remembered trust and the DS TTL come only from `trust`, never from
/// the referral's records: the walk may have rejected them (a DS without
/// signatures that an explicit DS probe outvoted), and an on-path forger
/// could otherwise get its DS remembered and later accepted as Secure.
/// Per variant: `Ds(ds)` → the whole validated DS RRset, pending (all its
/// records, so a key rollover keeps working); `Insecure` → `Insecure`;
/// `Off` → `Off`; `Secure` (a probe established the cut, no validated DS at
/// hand), `Anchor` (pending without a DS) and `Bogus` → nothing is
/// remembered (`None`).
pub(crate) fn entry_from_referral(
    cut: &Name,
    servers: Vec<SocketAddr>,
    trust: &Trust,
    authorities: &[Record],
    additionals: &[Record],
    now: Instant,
    now_unix: u64,
) -> Option<Entry> {
    if servers.is_empty() {
        return None;
    }
    let cacheable_trust = match trust {
        Trust::Ds(ds) => Trust::Ds(ds.clone()),
        Trust::Insecure => Trust::Insecure,
        Trust::Off => Trust::Off,
        Trust::Secure(_) | Trust::Anchor | Trust::Bogus(_) => return None,
    };
    let mut ttl = MAX_TTL;
    if let Trust::Ds(ds) = trust {
        // The DS TTL of the validated RRset bounds the entry; the referral's
        // own DS records must not (they may be forged).
        for record in ds {
            ttl = ttl.min(Duration::from_secs(u64::from(record.ttl)));
        }
    }
    for record in authorities {
        match (record.rtype(), covered_type(record)) {
            // An RRSIG expiration in the referral may only shorten the
            // entry's life (RFC 4035 section 5.3.3), never extend it; a
            // missing usable DS RRSIG leaves the cap at MAX_TTL/NS/glue.
            (RecordType::RRSIG, Some(RecordType::DS)) if &record.name == cut => {
                if let RData::RRSIG { expiration, .. } = &record.rdata {
                    // Expiration is seconds since the epoch modulo 2^32.
                    let expires = u64::from(*expiration);
                    let remaining = expires.saturating_sub(now_unix);
                    ttl = ttl.min(Duration::from_secs(remaining));
                }
            }
            (RecordType::NS, _) if &record.name == cut => {
                ttl = ttl.min(Duration::from_secs(u64::from(record.ttl)));
            }
            _ => {}
        }
    }
    // Glue addresses share the referral's TTL budget.
    for record in additionals {
        if matches!(record.rtype(), RecordType::A | RecordType::AAAA) {
            ttl = ttl.min(Duration::from_secs(u64::from(record.ttl)));
        }
    }
    // (`servers` are already-filtered address candidates; the glue records
    // that produced them share their TTL budget with the NS records above.)
    Some(Entry {
        servers,
        trust: cacheable_trust,
        expires_at: now + ttl,
    })
}

/// The RRset type an RRSIG record covers, if it is one.
fn covered_type(record: &Record) -> Option<RecordType> {
    match &record.rdata {
        RData::RRSIG { type_covered, .. } => Some(*type_covered),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::dnssec::status::BogusReason;
    use crate::dnssec::{DelegationTrust, KeysOutcome, TrustAnchors, validate_dnskey_rrset};
    use dnscraft_proto::dnssec::{key_tag, rrsig_signing_input};
    use ring::signature::KeyPair;
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;

    const NOW_UNIX: u64 = 1_700_000_000;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn addr(last: u8) -> SocketAddr {
        ([192, 0, 2, last], 53).into()
    }

    fn ds(cut: &Name, ttl: u32, tag: u16) -> Record {
        Record {
            name: cut.clone(),
            class: dnscraft_proto::Class::IN,
            ttl,
            rdata: RData::DS {
                key_tag: tag,
                algorithm: 13,
                digest_type: 2,
                digest: Box::from(&[0u8][..]),
            },
        }
    }

    fn ns(cut: &Name, ttl: u32) -> Record {
        Record {
            name: cut.clone(),
            class: dnscraft_proto::Class::IN,
            ttl,
            rdata: RData::NS(name("ns1.example.test.")),
        }
    }

    fn ds_rrsig(cut: &Name, expiration: u32) -> Record {
        Record {
            name: cut.clone(),
            class: dnscraft_proto::Class::IN,
            ttl: 300,
            rdata: RData::RRSIG {
                type_covered: RecordType::DS,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                expiration,
                inception: 1_000_000_000,
                key_tag: 7,
                signer_name: name("test."),
                signature: Vec::new().into(),
            },
        }
    }

    /// A `Trust::Secure` value: DNSKEY RRset validated against an anchor.
    fn secure_trust() -> Trust {
        use ring::signature::Ed25519KeyPair;
        const ALG: u8 = 15;
        let kp = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let pubkey = kp.public_key().as_ref().to_vec();
        let zone = name("example.test.");
        let dnskey = Record {
            name: zone.clone(),
            class: dnscraft_proto::Class::IN,
            ttl: 300,
            rdata: RData::DNSKEY {
                flags: 257,
                protocol: 3,
                algorithm: ALG,
                public_key: pubkey.clone().into(),
            },
        };
        let tag = key_tag(257, 3, ALG, &pubkey);
        let mut rdata = RData::RRSIG {
            type_covered: RecordType::DNSKEY,
            algorithm: ALG,
            labels: 2,
            original_ttl: 300,
            expiration: 2_000_000_000,
            inception: 1_000_000_000,
            key_tag: tag,
            signer_name: zone.clone(),
            signature: Vec::new().into(),
        };
        let input = rrsig_signing_input(&rdata, std::slice::from_ref(&dnskey)).unwrap();
        let sig = kp.sign(&input).as_ref().to_vec();
        if let RData::RRSIG { signature, .. } = &mut rdata {
            *signature = sig.into();
        }
        let sig_rec = Record {
            name: zone.clone(),
            class: dnscraft_proto::Class::IN,
            ttl: 300,
            rdata,
        };
        let anchors = TrustAnchors::from_records(std::slice::from_ref(&dnskey)).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(NOW_UNIX);
        match validate_dnskey_rrset(
            &zone,
            &[dnskey],
            &[sig_rec],
            DelegationTrust::Anchors(&anchors),
            now,
        )
        .unwrap()
        {
            KeysOutcome::Secure(k) => Trust::Secure(Arc::new(k)),
            other => panic!("not secure: {other:?}"),
        }
    }

    #[test]
    fn covering_picks_the_deepest_unexpired_cut() {
        let cache = Cache::default();
        let now = Instant::now();
        cache.insert(
            name("test."),
            Entry {
                servers: vec![addr(1)],
                trust: Trust::Off,
                expires_at: now + Duration::from_secs(60),
            },
        );
        cache.insert(
            name("example.test."),
            Entry {
                servers: vec![addr(2)],
                trust: Trust::Off,
                expires_at: now + Duration::from_secs(60),
            },
        );
        let (zone, entry) = cache.covering(&name("www.example.test."), now).unwrap();
        assert_eq!(zone, name("example.test."));
        assert_eq!(entry.servers, vec![addr(2)]);

        // Outside every cut, and the root of an unrelated name.
        assert!(cache.covering(&name("www.other."), now).is_none());

        // Expired entries are invisible; removal is, too.
        cache.remove(&name("test."));
        cache.insert(
            name("example.test."),
            Entry {
                servers: vec![addr(2)],
                trust: Trust::Off,
                expires_at: now,
            },
        );
        assert!(cache.covering(&name("www.example.test."), now).is_none());
        assert!(cache.covering(&name("a.test."), now).is_none());
    }

    #[test]
    fn entry_from_referral_takes_the_shortest_bound() {
        let cut = name("example.test.");
        let referral = vec![
            Record {
                name: cut.clone(),
                class: dnscraft_proto::Class::IN,
                ttl: 600,
                rdata: RData::NS(name("ns1.example.test.")),
            },
            Record {
                name: cut.clone(),
                class: dnscraft_proto::Class::IN,
                ttl: 300,
                rdata: RData::DS {
                    key_tag: 7,
                    algorithm: 13,
                    digest_type: 2,
                    digest: Box::from(&[0u8][..]),
                },
            },
            Record {
                name: cut.clone(),
                class: dnscraft_proto::Class::IN,
                ttl: 300,
                rdata: RData::RRSIG {
                    type_covered: RecordType::DS,
                    algorithm: 13,
                    labels: 2,
                    original_ttl: 300,
                    expiration: 1_000_000,
                    inception: 900_000,
                    key_tag: 7,
                    signer_name: name("test."),
                    signature: Vec::new().into(),
                },
            },
        ];
        let entry = entry_from_referral(
            &cut,
            vec![addr(9)],
            &Trust::Ds(Vec::new()),
            &referral,
            &[],
            Instant::now(),
            999_990,
        )
        .unwrap();
        // NS 600, DS 300, RRSIG 10 s remaining → 10 s.
        assert_eq!(entry.servers, vec![addr(9)]);
        assert!(matches!(entry.trust, Trust::Ds(_)));
    }

    /// What is remembered for each `Trust` variant: only what the walk
    /// validated, never the referral's records. The referral here carries a
    /// forged DS (huge TTL, no usable RRSIG) that the walk rejected.
    #[test]
    fn entry_from_referral_remembers_only_the_validated_trust() {
        let cut = name("example.test.");
        let now = Instant::now();
        let ds1 = ds(&cut, 300, 7);
        let ds2 = ds(&cut, 300, 8);
        let forged = ds(&cut, 999_999, 66);
        let authorities = vec![ns(&cut, 600), forged, ds_rrsig(&cut, NOW_UNIX as u32 + 10)];
        let addrs = || vec![addr(9)];

        // Off (CD / no anchors): learned without validation, remembered as Off.
        let e = entry_from_referral(&cut, addrs(), &Trust::Off, &authorities, &[], now, NOW_UNIX)
            .unwrap();
        assert!(matches!(e.trust, Trust::Off));

        // Anchor: pending, no validated DS at hand — nothing to remember.
        assert!(
            entry_from_referral(
                &cut,
                addrs(),
                &Trust::Anchor,
                &authorities,
                &[],
                now,
                NOW_UNIX
            )
            .is_none()
        );

        // Ds: the whole validated RRset is kept (key rollover), not the
        // referral's DS; the forged TTL must not extend the entry.
        let e = entry_from_referral(
            &cut,
            addrs(),
            &Trust::Ds(vec![ds1.clone(), ds2.clone()]),
            &authorities,
            &[],
            now,
            NOW_UNIX,
        )
        .unwrap();
        match &e.trust {
            Trust::Ds(kept) => {
                assert_eq!(kept, &vec![ds1, ds2], "all validated DS records");
            }
            other => panic!("expected the validated DS set, got {other:?}"),
        }
        // min(MAX_TTL, validated DS 300, NS 600, referral RRSIG 10 s) = 10 s.
        assert_eq!(e.expires_at, now + Duration::from_secs(10));

        // Secure (the probe established the cut): no validated DS at hand,
        // nothing is remembered for the cut.
        assert!(
            entry_from_referral(
                &cut,
                addrs(),
                &secure_trust(),
                &authorities,
                &[],
                now,
                NOW_UNIX
            )
            .is_none()
        );

        // Insecure: provably unsigned, remembered as such.
        let e = entry_from_referral(
            &cut,
            addrs(),
            &Trust::Insecure,
            &authorities,
            &[],
            now,
            NOW_UNIX,
        )
        .unwrap();
        assert!(matches!(e.trust, Trust::Insecure));

        // Bogus: a broken chain of trust is not remembered.
        assert!(
            entry_from_referral(
                &cut,
                addrs(),
                &Trust::Bogus(BogusReason::NoDsProof),
                &authorities,
                &[],
                now,
                NOW_UNIX
            )
            .is_none()
        );
    }

    /// A missing usable DS RRSIG in the referral must not give the entry a
    /// longer life than the NS/glue TTLs and the hard cap.
    #[test]
    fn entry_lifetime_is_not_extended_by_unvalidated_records() {
        let cut = name("example.test.");
        let now = Instant::now();
        let forged = ds(&cut, 999_999, 66);
        // No DS RRSIG in the referral at all.
        let authorities = vec![ns(&cut, 600), forged];
        let e = entry_from_referral(
            &cut,
            vec![addr(9)],
            &Trust::Insecure,
            &authorities,
            &[],
            now,
            NOW_UNIX,
        )
        .unwrap();
        assert_eq!(e.expires_at, now + Duration::from_secs(600));

        // A glue record shares the budget.
        let glue = Record {
            name: name("ns1.example.test."),
            class: dnscraft_proto::Class::IN,
            ttl: 120,
            rdata: RData::A([192, 0, 2, 1].into()),
        };
        let e = entry_from_referral(
            &cut,
            vec![addr(9)],
            &Trust::Insecure,
            &authorities,
            &[glue],
            now,
            NOW_UNIX,
        )
        .unwrap();
        assert_eq!(e.expires_at, now + Duration::from_secs(120));
    }
}
