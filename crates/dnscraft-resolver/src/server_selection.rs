//! Server selection: smoothed RTT per address, exploration and IPv6
//! availability tracking.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use rand::RngExt;

use crate::health::{self, Rings, Sample, Target, UpstreamHealth};

/// Smoothing: `srtt = KEEP * old + (1 - KEEP) * sample`.
const KEEP: f64 = 0.7;
/// Penalty floor in ms, so that doubling a tiny srtt still matters. A failed
/// server must rank behind any healthy one (tens of ms) at once: with a small
/// floor a dead nameserver was tried first again and cost a full timeout per
/// query. ponytail: no time decay, a recovered server is only re-tried through
/// exploration; add expiry if that proves too slow.
const PENALTY_FLOOR_MS: f64 = 500.0;
/// Upper bound of any srtt in ms.
const SRTT_CAP_MS: f64 = 8000.0;
/// Unknown servers start with a random srtt in this range (ms); small, so
/// every server gets tried early.
const INITIAL_RANGE_MS: std::ops::Range<f64> = 1.0..10.0;
/// Default probability of putting a random candidate first.
const DEFAULT_EXPLORATION: f64 = 0.05;
/// Default time IPv6 stays disabled after a network-unreachable error.
pub const DEFAULT_IPV6_COOLDOWN: Duration = Duration::from_secs(60);

/// Successful lowercase-fallback exchanges after which DNS 0x20 case
/// randomization is probed again for a server that mangled the qname case
/// (see [`ServerStats::record_case_mangling`]). Count-based, like the srtt
/// state: in-memory per process, so a restart probes every server with 0x20
/// again.
const CASE20_REENABLE_SUCCESSES: u32 = 16;

/// Most servers whose srtt is remembered. Addresses come from delegations,
/// i.e. from the network, so an unbounded map would let a hostile zone grow
/// it without limit. Past the bound the least recently used address is
/// forgotten (it starts over with a random initial srtt if it is seen again).
pub const MAX_TRACKED_SERVERS: usize = 4096;

#[derive(Debug)]
struct Entry {
    ms: f64,
    /// Value of `Inner::tick` at the last use; the smallest is evicted first.
    used: u64,
    /// DNS 0x20 state (see [`Case20`]). Forgotten with the entry, so an
    /// evicted server starts over with 0x20 active.
    case20: Case20,
}

/// DNS 0x20 state of one server: whether outgoing queries are
/// case-randomized, and whether an unanswered randomized query is probed
/// once in canonical lowercase (see `transport::query_servers_observed`).
#[derive(Debug, Default, PartialEq, Eq)]
enum Case20 {
    /// 0x20 active: queries are case-randomized, and a timeout triggers one
    /// lowercase probe.
    #[default]
    Active,
    /// The server mangles the qname case: queries go out in canonical
    /// lowercase and replies are matched case-insensitively. The count of
    /// successful fallback exchanges re-enables [`Case20::Active`].
    Fallback(u32),
    /// The lowercase probe went unanswered too — the server is silent, not
    /// case-mangling. Queries stay randomized, but timeouts are not probed
    /// again until the server answers once (which clears this).
    Silent,
}

#[derive(Debug)]
struct Inner {
    srtt_ms: HashMap<SocketAddr, Entry>,
    tick: u64,
    ipv6_down_until: Option<Instant>,
    /// Passive health samples per upstream (see [`crate::health`]).
    samples: Rings,
}

impl Inner {
    /// The entry of `server`, created with a random initial srtt. Marks the
    /// server as used and keeps the map within [`MAX_TRACKED_SERVERS`].
    fn entry(&mut self, server: SocketAddr) -> &mut Entry {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        if !self.srtt_ms.contains_key(&server) && self.srtt_ms.len() >= MAX_TRACKED_SERVERS {
            let oldest = self
                .srtt_ms
                .iter()
                .min_by_key(|(_, e)| e.used)
                .map(|(addr, _)| *addr);
            if let Some(oldest) = oldest {
                self.srtt_ms.remove(&oldest);
            }
        }
        let entry = self.srtt_ms.entry(server).or_insert_with(|| Entry {
            ms: rand::rng().random_range(INITIAL_RANGE_MS),
            used: tick,
            case20: Case20::Active,
        });
        entry.used = tick;
        entry
    }

    /// The srtt slot of `server`, created with a random initial value.
    fn slot(&mut self, server: SocketAddr) -> &mut f64 {
        &mut self.entry(server).ms
    }
}

/// Shared per-server statistics. Cheap to clone (handles share state).
#[derive(Clone, Debug)]
pub struct ServerStats {
    inner: Arc<Mutex<Inner>>,
    exploration: f64,
    ipv6_cooldown: Duration,
}

impl Default for ServerStats {
    fn default() -> Self {
        Self::new(DEFAULT_IPV6_COOLDOWN)
    }
}

impl ServerStats {
    pub fn new(ipv6_cooldown: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                srtt_ms: HashMap::new(),
                tick: 0,
                ipv6_down_until: None,
                samples: Rings::new(),
            })),
            exploration: DEFAULT_EXPLORATION,
            ipv6_cooldown,
        }
    }

    /// Sets the probability (0.0..=1.0) that [`ServerStats::order`] moves a
    /// random candidate to the front. Tests use 0.0 for determinism.
    pub fn with_exploration(mut self, probability: f64) -> Self {
        self.exploration = probability.clamp(0.0, 1.0);
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Current smoothed RTT of `server`, `None` if it was never seen.
    pub fn srtt(&self, server: SocketAddr) -> Option<Duration> {
        self.lock()
            .srtt_ms
            .get(&server)
            .map(|e| Duration::from_secs_f64(e.ms / 1000.0))
    }

    /// Number of servers whose srtt is remembered (at most
    /// [`MAX_TRACKED_SERVERS`]).
    pub fn tracked_servers(&self) -> usize {
        self.lock().srtt_ms.len()
    }

    /// Whether IPv6 is currently considered usable.
    pub fn ipv6_available(&self) -> bool {
        self.lock()
            .ipv6_down_until
            .is_none_or(|until| Instant::now() >= until)
    }

    /// Marks IPv6 unusable for the cool-down period.
    pub fn mark_ipv6_unavailable(&self) {
        self.lock().ipv6_down_until = Some(Instant::now() + self.ipv6_cooldown);
    }

    /// Records a successful exchange.
    pub fn record_success(&self, server: SocketAddr, rtt: Duration) {
        let sample = (rtt.as_secs_f64() * 1000.0).min(SRTT_CAP_MS);
        let mut inner = self.lock();
        let slot = inner.slot(server);
        *slot = KEEP * *slot + (1.0 - KEEP) * sample;
    }

    /// Records a timeout or other failure: doubles the srtt (capped).
    pub fn record_failure(&self, server: SocketAddr) {
        let mut inner = self.lock();
        let slot = inner.slot(server);
        *slot = (slot.max(PENALTY_FLOOR_MS) * 2.0).min(SRTT_CAP_MS);
    }

    /// Records a socket error: penalises the server and, for IPv6 servers
    /// with a network-unreachable style error, disables IPv6 for a while.
    pub fn record_io_error(&self, server: SocketAddr, err: &std::io::Error) {
        if server.is_ipv6() && is_unreachable(err) {
            self.mark_ipv6_unavailable();
        }
        self.record_failure(server);
    }

    /// Whether the next query to `server` should be sent with DNS 0x20 case
    /// randomization. `false` while the server is in the lowercase fallback:
    /// it once left a case-randomized query unanswered, so queries go out in
    /// canonical lowercase and replies are matched case-insensitively (the
    /// pre-0x20 entropy: TXID + ephemeral port). The fallback is per server
    /// and temporary; see [`ServerStats::record_case_fallback_success`].
    pub fn uses_case_randomization(&self, server: SocketAddr) -> bool {
        self.lock()
            .srtt_ms
            .get(&server)
            .is_none_or(|e| matches!(e.case20, Case20::Active | Case20::Silent))
    }

    /// Whether an unanswered case-randomized query to `server` should be
    /// probed once in canonical lowercase: `false` once a probe went
    /// unanswered too (the server is silent, not case-mangling) until it
    /// answers again.
    pub fn probes_case_mangling(&self, server: SocketAddr) -> bool {
        self.lock()
            .srtt_ms
            .get(&server)
            .is_none_or(|e| e.case20 == Case20::Active)
    }

    /// Records that `server` left a case-randomized query unanswered but
    /// answered the same question in canonical lowercase: the server (or a
    /// middlebox on the path) mangles the qname case. Puts the server in the
    /// lowercase fallback.
    pub fn record_case_mangling(&self, server: SocketAddr) {
        self.lock().entry(server).case20 = Case20::Fallback(0);
    }

    /// Records one successful exchange in the lowercase fallback. After
    /// [`CASE20_REENABLE_SUCCESSES`] of them, 0x20 is active for the server
    /// again: the next query probes with a case-randomized qname.
    pub fn record_case_fallback_success(&self, server: SocketAddr) {
        let mut inner = self.lock();
        let entry = inner.entry(server);
        let mut reenable = false;
        if let Case20::Fallback(count) = &mut entry.case20 {
            *count += 1;
            reenable = *count >= CASE20_REENABLE_SUCCESSES;
        }
        if reenable {
            entry.case20 = Case20::Active;
        }
    }

    /// Records that the lowercase probe of `server` went unanswered too:
    /// the server is silent, not case-mangling, so later timeouts are not
    /// probed again until the server answers once.
    pub fn record_case_probe_failed(&self, server: SocketAddr) {
        let mut inner = self.lock();
        let entry = inner.entry(server);
        if entry.case20 == Case20::Active {
            entry.case20 = Case20::Silent;
        }
    }

    /// Records that `server` answered a case-randomized query: if probes
    /// were silenced for it, they are re-armed.
    pub fn record_case_randomized_success(&self, server: SocketAddr) {
        let mut inner = self.lock();
        let entry = inner.entry(server);
        if entry.case20 == Case20::Silent {
            entry.case20 = Case20::Active;
        }
    }

    /// Replaces the outcome of the sample taken at `at` for `target` with a
    /// failure. Used when a forwarded answer that was received fine turns out
    /// Bogus after validation (WX3). A sample already aged out is left alone.
    pub(crate) fn amend_sample(&self, target: &Target, at: Instant, code: &'static str) {
        let mut inner = self.lock();
        let Some(ring) = inner.samples.get_mut(target) else {
            return;
        };
        if let Some(sample) = ring.iter_mut().rev().find(|s| s.at == at) {
            sample.outcome = Err(code);
        }
    }

    /// Records the outcome of one real exchange with `target` (WX3).
    pub(crate) fn record_sample(
        &self,
        target: Target,
        at: Instant,
        wall: SystemTime,
        outcome: Result<Duration, &'static str>,
    ) {
        health::push(
            &mut self.lock().samples,
            target,
            Sample { at, wall, outcome },
        );
    }

    /// Health of `target` at `now`, with the given display fields (WX3).
    pub(crate) fn upstream_health(
        &self,
        target: &Target,
        name: String,
        kind: &'static str,
        zone: Option<String>,
        now: Instant,
    ) -> UpstreamHealth {
        let inner = self.lock();
        health::summarise(name, kind, zone, inner.samples.get(target), now)
    }

    /// Orders `candidates` best first: ascending srtt (unknown servers get a
    /// small random initial value). While IPv6 is marked unavailable, IPv6
    /// addresses go last (they stay in the list as a last resort). With the
    /// exploration probability a random candidate is moved to the front.
    pub fn order(&self, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
        let v6_ok = self.ipv6_available();
        let mut keyed: Vec<(bool, f64, SocketAddr)> = {
            let mut inner = self.lock();
            candidates
                .iter()
                .map(|&c| {
                    let srtt = *inner.slot(c);
                    (c.is_ipv6() && !v6_ok, srtt, c)
                })
                .collect()
        };
        keyed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        let mut out: Vec<SocketAddr> = keyed.into_iter().map(|(_, _, c)| c).collect();
        if out.len() > 1 && rand::rng().random_bool(self.exploration) {
            let usable = out.iter().filter(|c| !(c.is_ipv6() && !v6_ok)).count();
            if usable > 1 {
                let pick = rand::rng().random_range(1..usable);
                let chosen = out.remove(pick);
                out.insert(0, chosen);
            }
        }
        out
    }
}

fn is_unreachable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable
    ) || err.raw_os_error() == Some(97) // EAFNOSUPPORT on Linux: IPv6 disabled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(n: u32) -> SocketAddr {
        let [a, b, c, d] = (0x0A00_0000 + n).to_be_bytes();
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 53)
    }

    #[test]
    fn srtt_map_is_bounded_and_evicts_the_least_recently_used() {
        let stats = ServerStats::default();
        let keep = addr(0);
        stats.record_success(keep, Duration::from_millis(20));
        for n in 1..(MAX_TRACKED_SERVERS as u32 * 2) {
            stats.record_failure(addr(n));
            // `keep` stays in use, so it must survive the churn.
            if n % 100 == 0 {
                stats.record_success(keep, Duration::from_millis(20));
            }
            assert!(stats.tracked_servers() <= MAX_TRACKED_SERVERS);
        }
        assert_eq!(stats.tracked_servers(), MAX_TRACKED_SERVERS);
        assert!(stats.srtt(keep).is_some());
        assert!(stats.srtt(addr(1)).is_none());
        // order() creates entries too and respects the bound.
        let many: Vec<SocketAddr> = (50_000..50_000 + 2 * MAX_TRACKED_SERVERS as u32)
            .map(addr)
            .collect();
        let _ = stats.order(&many);
        assert!(stats.tracked_servers() <= MAX_TRACKED_SERVERS);
    }

    #[test]
    fn a_failed_server_ranks_behind_healthy_ones_at_once() {
        let stats = ServerStats::default().with_exploration(0.0);
        let (dead, ok1, ok2) = (addr(1), addr(2), addr(3));
        stats.record_success(ok1, Duration::from_millis(400));
        stats.record_success(ok2, Duration::from_millis(500));
        stats.record_failure(dead);
        for _ in 0..50 {
            assert_eq!(stats.order(&[dead, ok1, ok2]).last(), Some(&dead));
        }
    }

    #[test]
    fn case_randomization_fallback_engages_per_server_and_re_enables() {
        let stats = ServerStats::default();
        let (mangler, other) = (addr(1), addr(2));
        assert!(stats.uses_case_randomization(mangler), "0x20 by default");
        // A randomized exchange went unanswered, the lowercase probe answered.
        stats.record_case_mangling(mangler);
        assert!(!stats.uses_case_randomization(mangler), "fallback engaged");
        // The fallback is per server.
        assert!(stats.uses_case_randomization(other));
        // Successful fallback exchanges count toward re-enabling 0x20.
        for _ in 0..CASE20_REENABLE_SUCCESSES - 1 {
            stats.record_case_fallback_success(mangler);
            assert!(!stats.uses_case_randomization(mangler));
        }
        stats.record_case_fallback_success(mangler);
        assert!(stats.uses_case_randomization(mangler), "0x20 probed again");
        // Successes for a 0x20-active server change nothing.
        stats.record_case_fallback_success(other);
        assert!(stats.uses_case_randomization(other));
    }

    #[test]
    fn an_unanswered_probe_silences_further_probes_until_a_success() {
        let stats = ServerStats::default();
        let silent = addr(3);
        assert!(stats.probes_case_mangling(silent), "probing by default");
        // The lowercase probe went unanswered too: silent, not case-mangling.
        stats.record_case_probe_failed(silent);
        assert!(
            stats.uses_case_randomization(silent),
            "0x20 stays on for a silent server"
        );
        assert!(!stats.probes_case_mangling(silent), "no more probes");
        // A randomized success re-arms probing.
        stats.record_case_randomized_success(silent);
        assert!(stats.probes_case_mangling(silent), "probing re-armed");
        // A silenced state is not entered from the fallback.
        stats.record_case_mangling(silent);
        stats.record_case_probe_failed(silent);
        assert!(!stats.uses_case_randomization(silent), "still in fallback");
    }
}
