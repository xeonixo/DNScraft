//! DynDNS: discover public IPs and upsert Cloudflare records only on change.
//!
//! Each node publishes **A/AAAA** for its own hostname. The single public-entry
//! node also publishes **CNAME** for `dns.<domain>` and `*.dns.<domain>` → its
//! hostname (DoT Client-IDs resolve via the wildcard without duplicating IPs).
//!
//! Failures return [`TlsError::DyndnsEcho`] / [`TlsError::DyndnsUpdate`] and
//! never touch the certificate store.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use rand::{Rng, RngExt};
use reqwest::Client;
use tracing::debug;

use crate::cloudflare::{CloudflareClient, DnsRecord};
use crate::config::{DynDnsConfig, Ipv6IdentifierMode};
use crate::error::TlsError;
use crate::status::DynDnsAuditEntry;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ECHO_BYTES: usize = 64 * 1024;

/// Outcome of one [`dyndns_once`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DynDnsResult {
    /// Discovered IPv4, when requested and available.
    pub ipv4: Option<Ipv4Addr>,
    /// Discovered IPv6, when requested and available.
    pub ipv6: Option<Ipv6Addr>,
    /// Families that had no usable route (not an error).
    pub skipped_no_route: Vec<&'static str>,
    /// `true` when at least one Cloudflare write (POST/PUT) ran.
    pub changed: bool,
    /// Wall time of the last successful content change, if any this pass.
    pub last_change: Option<SystemTime>,
    /// Records written by this pass (audit trail).
    pub audit: Vec<DynDnsAuditEntry>,
}

/// One managed record as seen by the DNS provider (record inventory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryRecord {
    /// Record owner name.
    pub name: String,
    /// Record type (`A` / `AAAA` / `CNAME`).
    pub record_type: String,
    /// Record content.
    pub content: String,
    /// `true` when the name is one this node maintains.
    pub managed: bool,
    /// `true` when more than one record of this name+type exists.
    pub conflict: bool,
}

/// HTTP client pair for per-family public IP discovery.
///
/// Production uses sockets bound to `0.0.0.0` / `::` so each request forces
/// that family. Tests use [`EchoClient::unbound`] against a loopback mock.
#[derive(Clone, Debug)]
pub struct EchoClient {
    v4: Client,
    v6: Client,
}

impl EchoClient {
    /// Bound clients for production (IPv4 → `0.0.0.0`, IPv6 → `::`).
    pub fn new() -> Result<Self, TlsError> {
        Ok(Self {
            v4: build_client(Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))))?,
            v6: build_client(Some(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))))?,
        })
    }

    /// Unbound clients for loopback mocks (both families share one stack).
    pub fn unbound() -> Result<Self, TlsError> {
        let c = build_client(None)?;
        Ok(Self {
            v4: c.clone(),
            v6: c,
        })
    }

    /// Fetches `url` with the family-specific client and parses the `ip=` line.
    ///
    /// Returns `Ok(None)` only when the family genuinely has no route (e.g.
    /// `ENETUNREACH`). Any other transport failure is [`TlsError::DyndnsEcho`],
    /// so an unreachable echo never looks like a successful "no route" pass.
    /// Garbage body or wrong address family → [`TlsError::DyndnsEcho`].
    pub async fn discover(&self, url: &str, want_v4: bool) -> Result<Option<IpAddr>, TlsError> {
        let client = if want_v4 { &self.v4 } else { &self.v6 };
        let family = if want_v4 { "ipv4" } else { "ipv6" };

        let response = match client.get(url).send().await {
            Ok(r) => r,
            Err(e) if is_no_route(&e) => {
                debug!(family, "DynDNS echo: no route");
                return Ok(None);
            }
            Err(e) => {
                return Err(TlsError::DyndnsEcho {
                    message: format!("echo request failed ({family}): {e}"),
                });
            }
        };

        if !response.status().is_success() {
            return Err(TlsError::DyndnsEcho {
                message: format!("HTTP {} from echo ({family})", response.status()),
            });
        }

        let bytes = crate::cloudflare::read_capped(response, MAX_ECHO_BYTES)
            .await
            .map_err(|message| TlsError::DyndnsEcho { message })?;
        let body = String::from_utf8_lossy(&bytes);
        let ip = parse_trace_ip(&body).ok_or_else(|| TlsError::DyndnsEcho {
            message: format!("no ip= line in echo body ({family})"),
        })?;

        match (want_v4, ip) {
            (true, IpAddr::V4(v4)) => Ok(Some(IpAddr::V4(v4))),
            (false, IpAddr::V6(v6)) => Ok(Some(IpAddr::V6(v6))),
            (true, IpAddr::V6(_)) => Err(TlsError::DyndnsEcho {
                message: "echo returned IPv6 on IPv4 fetch".into(),
            }),
            (false, IpAddr::V4(_)) => Err(TlsError::DyndnsEcho {
                message: "echo returned IPv4 on IPv6 fetch".into(),
            }),
        }
    }
}

/// `true` when a reqwest error came from a missing route rather than an echo
/// outage. Walks the source chain for the underlying [`std::io::Error`] kind.
fn is_no_route(err: &reqwest::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::AddrNotAvailable
            )
        {
            return true;
        }
        source = e.source();
    }
    false
}

fn build_client(local: Option<SocketAddr>) -> Result<Client, TlsError> {
    let tls = crate::http_tls::client_config(&[]).map_err(|e| TlsError::DyndnsEcho {
        message: format!("build TLS config: {e}"),
    })?;
    let mut b = Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT);
    if let Some(addr) = local {
        b = b.local_address(addr.ip());
    }
    b.build().map_err(|e| TlsError::DyndnsEcho {
        message: format!("build HTTP client: {e}"),
    })
}

/// Parses the `ip=` line from a Cloudflare `cdn-cgi/trace` body.
pub fn parse_trace_ip(body: &str) -> Option<IpAddr> {
    for line in body.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("ip=") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Next DynDNS interval with ±10 % jitter (minimum 1 s).
pub fn dyndns_interval(base: Duration) -> Duration {
    dyndns_interval_with_rng(base, &mut rand::rng())
}

/// Like [`dyndns_interval`] with an injectable RNG.
pub fn dyndns_interval_with_rng(base: Duration, rng: &mut impl Rng) -> Duration {
    let secs = base.as_secs_f64().max(1.0);
    let jitter = secs * 0.1;
    let delta: f64 = rng.random_range(-jitter..=jitter);
    Duration::from_secs_f64((secs + delta).max(1.0))
}

/// Owner names that receive **A/AAAA** for this node (always the node hostname).
pub fn dyndns_address_names(cfg: &DynDnsConfig) -> Vec<String> {
    if cfg.hostname.is_empty() {
        Vec::new()
    } else {
        vec![cfg.hostname.clone()]
    }
}

/// Owner names that receive **CNAME → hostname** when this node is public entry.
///
/// Apex `dns.<domain>` and wildcard `*.dns.<domain>` point at the entry node's
/// hostname so DoT Client-IDs resolve without duplicating A/AAAA on every name.
pub fn dyndns_cname_names(cfg: &DynDnsConfig, public_domain: &str) -> Vec<String> {
    if !cfg.public_entry || cfg.hostname.is_empty() {
        return Vec::new();
    }
    vec![
        format!("*.dns.{public_domain}"),
        format!("dns.{public_domain}"),
    ]
}

/// All owner names this node maintains (address + CNAME targets).
///
/// Prefer [`dyndns_address_names`] / [`dyndns_cname_names`] when the record
/// type matters.
pub fn dyndns_names(cfg: &DynDnsConfig, public_domain: &str) -> Vec<String> {
    let mut names = dyndns_address_names(cfg);
    names.extend(dyndns_cname_names(cfg, public_domain));
    names
}

/// Reads the first global IPv6 address on one of `interfaces`.
///
/// Linux uses `/proc/net/if_inet6`; other platforms return `None` (echo
/// discovery remains the default there).
fn interface_ipv6(interfaces: &[String]) -> Option<Ipv6Addr> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
        parse_if_inet6(&text, interfaces)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interfaces;
        None
    }
}

/// Parses `/proc/net/if_inet6`, preferring the configured interface order.
///
/// Only global unicast (`2000::/3`) addresses are publishable: ULA has global
/// scope too, but nobody outside can reach it.
#[cfg(any(target_os = "linux", test))]
fn parse_if_inet6(text: &str, interfaces: &[String]) -> Option<Ipv6Addr> {
    for iface in interfaces {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 6 || !fields[5].eq_ignore_ascii_case(iface) {
                continue;
            }
            // temporary 0x01, DAD failed 0x08, deprecated 0x20, tentative 0x40
            let flags = u32::from_str_radix(fields[4], 16).unwrap_or(0);
            if flags & 0x69 != 0 {
                continue;
            }
            if let Some(addr) = parse_hex_ipv6(fields[0])
                && addr.segments()[0] & 0xe000 == 0x2000
            {
                return Some(addr);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, byte) in octets.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
}

/// Lists the A/AAAA records this node manages (record inventory).
///
/// Returns an empty list when `cfg.record_inventory` is false.
pub async fn record_inventory(
    cfg: &DynDnsConfig,
    public_domain: &str,
    cloudflare: &CloudflareClient,
) -> Result<Vec<InventoryRecord>, TlsError> {
    if !cfg.record_inventory {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for name in dyndns_address_names(cfg) {
        for record_type in ["A", "AAAA"] {
            let records = cloudflare.list_records(&name, record_type).await?;
            append_inventory(&mut out, records);
        }
    }
    for name in dyndns_cname_names(cfg, public_domain) {
        let records = cloudflare.list_records(&name, "CNAME").await?;
        append_inventory(&mut out, records);
    }
    Ok(out)
}

fn append_inventory(out: &mut Vec<InventoryRecord>, records: Vec<DnsRecord>) {
    let conflict = records.len() > 1;
    for record in records {
        out.push(InventoryRecord {
            name: record.name,
            record_type: record.record_type,
            content: record.content,
            managed: true,
            conflict,
        });
    }
}

/// One DynDNS pass: echo → compare → upsert under the Cloudflare writer mutex.
///
/// Does not touch certificates. When `cfg.enabled` is false, returns
/// [`DynDnsResult::default`] without network I/O.
pub async fn dyndns_once(
    cfg: &DynDnsConfig,
    public_domain: &str,
    echo: &EchoClient,
    cloudflare: &CloudflareClient,
) -> Result<DynDnsResult, TlsError> {
    let (result, outcome) = dyndns_pass(cfg, public_domain, echo, cloudflare).await;
    outcome.map(|()| result)
}

/// Like [`dyndns_once`] but keeps the partial [`DynDnsResult`] on failure, so
/// the audit trail of writes that did succeed is not lost.
pub(crate) async fn dyndns_pass(
    cfg: &DynDnsConfig,
    public_domain: &str,
    echo: &EchoClient,
    cloudflare: &CloudflareClient,
) -> (DynDnsResult, Result<(), TlsError>) {
    let mut result = DynDnsResult::default();
    if !cfg.enabled {
        return (result, Ok(()));
    }

    let outcome: Result<(), TlsError> = async {
        // One family failing must not keep the other one's record stale: note
        // the error, publish what was found, then report it.
        let mut failure = None;
        if cfg.ipv4 {
            match echo.discover(&cfg.echo_url, true).await {
                Ok(Some(IpAddr::V4(v4))) => result.ipv4 = Some(v4),
                Ok(Some(IpAddr::V6(_))) => unreachable!("discover validates family"),
                Ok(None) => result.skipped_no_route.push("ipv4"),
                Err(e) => failure = Some(e),
            }
        }
        if cfg.ipv6 {
            match discover_ipv6(cfg, echo).await {
                Ok(Some(v6)) => result.ipv6 = Some(v6),
                Ok(None) => result.skipped_no_route.push("ipv6"),
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }

        if result.ipv4.is_none() && result.ipv6.is_none() {
            // Without an error all enabled families were skipped (no route).
            return failure.map_or(Ok(()), Err);
        }

        let _guard = cloudflare.write_guard().await;

        // Per-node hostname: A/AAAA from the echo / interface discovery.
        for name in dyndns_address_names(cfg) {
            if let Some(v4) = result.ipv4 {
                ensure_address(cloudflare, &name, "A", &v4.to_string(), &mut result).await?;
            }
            if let Some(v6) = result.ipv6 {
                ensure_address(cloudflare, &name, "AAAA", &v6.to_string(), &mut result).await?;
            }
        }

        // Public entry: apex + wildcard CNAME → this node's hostname (DoT).
        for name in dyndns_cname_names(cfg, public_domain) {
            ensure_cname(cloudflare, &name, &cfg.hostname, &mut result).await?;
        }

        failure.map_or(Ok(()), Err)
    }
    .await;

    (result, outcome)
}

/// This node's public IPv6 address; `None` when the host has no IPv6 route.
async fn discover_ipv6(
    cfg: &DynDnsConfig,
    echo: &EchoClient,
) -> Result<Option<Ipv6Addr>, TlsError> {
    match cfg.ipv6_identifier.mode {
        Ipv6IdentifierMode::Static => cfg
            .ipv6_identifier
            .static_address
            .as_deref()
            .and_then(|s| s.trim().parse::<Ipv6Addr>().ok())
            .map(Some)
            .ok_or_else(|| TlsError::DyndnsIpv6 {
                message: "static IPv6 identifier is missing or invalid".into(),
            }),
        // Named interfaces: read the OS-assigned (EUI-64 / stable-privacy)
        // global address instead of asking the echo service.
        Ipv6IdentifierMode::Eui64 | Ipv6IdentifierMode::StablePrivacy
            if !cfg.interfaces.is_empty() =>
        {
            interface_ipv6(&cfg.interfaces)
                .map(Some)
                .ok_or_else(|| TlsError::DyndnsIpv6 {
                    message: format!("no global IPv6 address on interfaces {:?}", cfg.interfaces),
                })
        }
        Ipv6IdentifierMode::Eui64 | Ipv6IdentifierMode::StablePrivacy => {
            match echo.discover(&cfg.echo_url, false).await? {
                Some(IpAddr::V6(v6)) => Ok(Some(v6)),
                Some(IpAddr::V4(_)) => unreachable!("discover validates family"),
                None => Ok(None),
            }
        }
    }
}

async fn ensure_address(
    cloudflare: &CloudflareClient,
    name: &str,
    record_type: &str,
    content: &str,
    result: &mut DynDnsResult,
) -> Result<(), TlsError> {
    let existing = cloudflare
        .list_records(name, record_type)
        .await
        .map_err(map_update_err)?;
    if existing.iter().any(|r| r.content == content) {
        return Ok(());
    }
    cloudflare
        .upsert_address(name, record_type, content)
        .await
        .map_err(map_update_err)?;
    push_audit(result, name, record_type, content);
    Ok(())
}

async fn ensure_cname(
    cloudflare: &CloudflareClient,
    name: &str,
    target: &str,
    result: &mut DynDnsResult,
) -> Result<(), TlsError> {
    let existing = cloudflare
        .list_records(name, "CNAME")
        .await
        .map_err(map_update_err)?;
    if existing
        .iter()
        .any(|r| r.content.eq_ignore_ascii_case(target))
    {
        return Ok(());
    }
    cloudflare
        .upsert_cname(name, target)
        .await
        .map_err(map_update_err)?;
    push_audit(result, name, "CNAME", target);
    Ok(())
}

fn push_audit(result: &mut DynDnsResult, name: &str, record_type: &str, content: &str) {
    let now = SystemTime::now();
    result.changed = true;
    result.last_change = Some(now);
    result.audit.push(DynDnsAuditEntry {
        timestamp: now,
        name: name.to_owned(),
        record_type: record_type.to_owned(),
        content: content.to_owned(),
    });
}

fn map_update_err(err: TlsError) -> TlsError {
    match err {
        TlsError::CloudflareHttp { message, .. }
        | TlsError::CloudflareZone { message }
        | TlsError::DnsProviderZone { message } => TlsError::DyndnsUpdate { message },
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod unit {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn parse_trace_ip_happy_and_garbage() {
        let body = "fl=1\nh=cloudflare.com\nip=203.0.113.10\nts=1\n";
        assert_eq!(
            parse_trace_ip(body),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
        );
        let v6 = "ip=2001:db8::1\n";
        assert_eq!(
            parse_trace_ip(v6),
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(parse_trace_ip("nope\n"), None);
        assert_eq!(parse_trace_ip("ip=not-an-ip\n"), None);
    }

    #[test]
    fn names_respect_public_entry() {
        let mut cfg = DynDnsConfig {
            hostname: "node1.dns.example.com".into(),
            public_entry: false,
            ..DynDnsConfig::default()
        };
        assert_eq!(
            dyndns_address_names(&cfg),
            vec!["node1.dns.example.com".to_owned()]
        );
        assert!(dyndns_cname_names(&cfg, "example.com").is_empty());
        assert_eq!(
            dyndns_names(&cfg, "example.com"),
            vec!["node1.dns.example.com".to_owned()]
        );
        cfg.public_entry = true;
        assert_eq!(
            dyndns_cname_names(&cfg, "example.com"),
            vec!["*.dns.example.com".to_owned(), "dns.example.com".to_owned(),]
        );
        assert_eq!(
            dyndns_names(&cfg, "example.com"),
            vec![
                "node1.dns.example.com".to_owned(),
                "*.dns.example.com".to_owned(),
                "dns.example.com".to_owned(),
            ]
        );
    }

    #[test]
    fn interval_jitter_within_ten_percent() {
        let base = Duration::from_secs(300);
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..50 {
            let d = dyndns_interval_with_rng(base, &mut rng);
            assert!(d.as_secs() >= 270 && d.as_secs() <= 330, "{d:?}");
        }
    }

    #[test]
    fn parse_if_inet6_skips_link_local_and_prefers_configured_order() {
        // ifindex prefixlen scope flags name
        let text = "\
fe800000000000000020cafffe9f3f0a 02 40 20 80 eth1
20010db8000000000000000000000010 03 40 00 00 eth1
20010db8000000000000000000000020 02 40 00 00 eth0
";
        let addrs = vec!["eth0".to_owned(), "eth1".to_owned()];
        assert_eq!(
            parse_if_inet6(text, &addrs),
            Some("2001:db8::20".parse().unwrap())
        );
        // Only eth1 configured: link-local is skipped, global wins.
        assert_eq!(
            parse_if_inet6(text, &["eth1".to_owned()]),
            Some("2001:db8::10".parse().unwrap())
        );
        assert_eq!(parse_if_inet6(text, &["eth9".to_owned()]), None);
        // ULA, deprecated and temporary addresses are never published.
        let unusable = "\
fd000000000000000000000000000010 02 40 00 80 eth0
20010db8000000000000000000000030 02 40 00 20 eth0
20010db8000000000000000000000031 02 40 00 01 eth0
";
        assert_eq!(parse_if_inet6(unusable, &["eth0".to_owned()]), None);
        assert_eq!(parse_hex_ipv6("nothex"), None);
    }

    #[test]
    fn inventory_marks_duplicate_records_as_conflicts() {
        let record = |id: &str, content: &str| DnsRecord {
            id: id.into(),
            name: "node1.dns.example.com".into(),
            record_type: "A".into(),
            content: content.into(),
            ttl: 1,
            proxied: false,
        };
        let mut out = Vec::new();
        append_inventory(
            &mut out,
            vec![record("1", "203.0.113.1"), record("2", "203.0.113.2")],
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|r| r.managed && r.conflict));
    }
}
