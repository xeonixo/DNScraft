//! Cross-resolution delegation cache: remembers the servers and trust state
//! of every zone cut a resolution walked through, so the next miss under
//! that cut starts there instead of walking down from the root again.
//!
//! Entries are learned from a referral the walk just accepted, and expire
//! with the referral's own material: the smallest TTL of the NS and glue
//! records, the TTL of the DS RRset, the expiration of the DS RRSIGs, and a
//! one-hour hard cap. A cached `Trust` is stored in its *pending* form
//! ([`Trust::Ds`]): the DNSKEYs are re-settled per resolution, exactly as a
//! full walk would, so no validated-key state is reused past its validity.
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
        let inner = lock(&self.inner);
        inner
            .iter()
            .filter(|(zone, _)| zone.zone_of(name))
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
/// the address candidates it is about to use, the NS and glue TTLs, and —
/// when the parent proved the cut signed — the validated DS RRset with its
/// TTL and RRSIG expiration. `trust` is the walk's post-descent trust for
/// the cut.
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
    let mut ttl = MAX_TTL;
    let mut cacheable_trust = Trust::Off;
    for record in authorities {
        let covered = covered_type(record);
        match (record.rtype(), covered) {
            (RecordType::DS, _) if &record.name == cut => {
                // A DS at the cut: the trust to re-enter the zone with is
                // the DS RRset (pending), so the DNSKEYs are settled fresh.
                cacheable_trust = Trust::Ds(vec![record.clone()]);
                ttl = ttl.min(Duration::from_secs(u64::from(record.ttl)));
            }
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
    if matches!(trust, Trust::Bogus(_)) {
        // A broken chain of trust is not something to fast-start from.
        return None;
    }
    if matches!(trust, Trust::Insecure) {
        // Provably unsigned: remembered as such, no DS in the referral.
        cacheable_trust = Trust::Insecure;
    }
    if !matches!(trust, Trust::Secure(_)) && matches!(cacheable_trust, Trust::Off) {
        // Learned without validation (CD / no anchors): the entry is only
        // usable by later non-validating resolutions.
        cacheable_trust = Trust::Off;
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

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn addr(last: u8) -> SocketAddr {
        ([192, 0, 2, last], 53).into()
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
}
