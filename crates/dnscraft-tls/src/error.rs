//! Error types with stable, locale-neutral codes.
//!
//! Every error exposes a `code()` of the form `area.reason` for APIs and i18n.
//! Human-readable text is for logs, not for end users.
//!
//! Rate-limit hints live on [`TlsError::retry_after`] (structured
//! [`Duration`]), not buried in the message string.
//!
//! ## `TlsError` codes
//!
//! | Variant | Code |
//! |---|---|
//! | [`TlsError::ConfigInvalid`] | `tls.config.invalid` |
//! | [`TlsError::SecretMissing`] | `tls.secret.missing` |
//! | [`TlsError::AcmeAccount`] | `tls.acme.account` |
//! | [`TlsError::AcmeOrder`] | `tls.acme.order` |
//! | [`TlsError::AcmeChallenge`] | `tls.acme.challenge` |
//! | [`TlsError::AcmeRateLimited`] | `tls.acme.rate_limited` |
//! | [`TlsError::AcmePropagation`] | `tls.acme.propagation` |
//! | [`TlsError::CloudflareHttp`] | `tls.cloudflare.http` |
//! | [`TlsError::CloudflareZone`] | `tls.cloudflare.zone` |
//! | [`TlsError::StoreIo`] | `tls.store.io` |
//! | [`TlsError::StoreCorrupt`] | `tls.store.corrupt` |
//! | [`TlsError::StorePermissions`] | `tls.store.permissions` |
//! | [`TlsError::StoreUnhealthy`] | `tls.store.unhealthy` |
//! | [`TlsError::DyndnsEcho`] | `tls.dyndns.echo` |
//! | [`TlsError::DyndnsUpdate`] | `tls.dyndns.update` |
//! | [`TlsError::DyndnsEntryConflict`] | `tls.dyndns.entry_conflict` |
//! | [`TlsError::DyndnsIpv6`] | `tls.dyndns.ipv6` |
//! | [`TlsError::CertExpiring`] | `tls.cert.expiring` |
//! | [`TlsError::CertExpired`] | `tls.cert.expired` |
//! | [`TlsError::CertManualInvalid`] | `tls.cert.manual.invalid` |
//! | [`TlsError::CertRevoked`] | `tls.cert.revoked` |
//! | [`TlsError::CertRotateFailed`] | `tls.cert.rotate.failed` |
//! | [`TlsError::CertAbsent`] | `tls.cert.absent` |
//! | [`TlsError::AcmeAccountEab`] | `tls.acme.account.eab` |
//! | [`TlsError::AcmeAccountTos`] | `tls.acme.account.tos` |
//! | [`TlsError::AcmeAccountRollover`] | `tls.acme.account.rollover` |
//! | [`TlsError::AcmeOrderPending`] | `tls.acme.order_pending` |
//! | [`TlsError::AcmePreflightFailed`] | `tls.acme.preflight.failed` |
//! | [`TlsError::DnsProviderAuth`] | `tls.dns.provider.auth` |
//! | [`TlsError::DnsProviderZone`] | `tls.dns.provider.zone` |
//! | [`TlsError::DnsManual`] | `tls.dns.manual` |
//! | [`TlsError::PinMismatch`] | `tls.pin.mismatch` |
//! | [`TlsError::NotifyFailed`] | `tls.notify.failed` |

use std::time::Duration;

/// Top-level error of the TLS module.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]

pub enum TlsError {
    /// Configuration values are inconsistent or out of range.
    #[error("invalid TLS config: {reason}")]
    ConfigInvalid {
        /// Why validation failed.
        reason: String,
    },
    /// A required secret env var / `*_FILE` is absent or empty.
    #[error("secret {name} is missing")]
    SecretMissing {
        /// Environment variable name (not the secret value).
        name: String,
    },
    /// ACME account create or load failed.
    #[error("ACME account: {message}")]
    AcmeAccount {
        /// Detail for logs.
        message: String,
    },
    /// ACME new-order or finalize failed.
    #[error("ACME order: {message}")]
    AcmeOrder {
        /// Detail for logs.
        message: String,
    },
    /// DNS-01 challenge ready/validation failed.
    #[error("ACME challenge: {message}")]
    AcmeChallenge {
        /// Detail for logs.
        message: String,
    },
    /// Let's Encrypt rate limit or Retry-After.
    #[error("ACME rate limited: {message}")]
    AcmeRateLimited {
        /// Detail for logs.
        message: String,
        /// Parsed `Retry-After` delay when the CA provided one.
        retry_after: Option<Duration>,
    },
    /// Challenge TXT not visible on authoritative nameservers before timeout.
    #[error("ACME DNS-01 propagation timed out")]
    AcmePropagation,
    /// Cloudflare API non-success (including 401/403/429).
    #[error("Cloudflare API: {message}")]
    CloudflareHttp {
        /// Detail for logs (must not include the API token).
        message: String,
        /// Parsed `Retry-After` delay when the API provided one.
        retry_after: Option<Duration>,
        /// HTTP status when the response was received.
        status: Option<u16>,
    },
    /// Zone id / name resolution failed.
    #[error("Cloudflare zone not found: {message}")]
    CloudflareZone {
        /// Detail for logs.
        message: String,
    },
    /// Disk read/write/permissions for the certificate store.
    #[error("TLS store I/O: {message}")]
    StoreIo {
        /// Detail for logs.
        message: String,
    },
    /// PEM or metadata unreadable; previous material is kept when present.
    #[error("TLS store corrupt: {message}")]
    StoreCorrupt {
        /// Detail for logs.
        message: String,
    },
    /// `key.pem` or `account.json` is readable by group/other (expected `0600`).
    ///
    /// The message names the file and mode only — never key or account bytes.
    /// Files are left in place for the operator to `chmod`.
    #[error("TLS store file {file} mode {mode:04o} allows group/other access (expected 0600)")]
    StorePermissions {
        /// Basename only (`key.pem` / `account.json`).
        file: String,
        /// Permission bits (`mode & 0o777`).
        mode: u32,
    },
    /// Public IP echo failed or was unparseable.
    #[error("DynDNS echo: {message}")]
    DyndnsEcho {
        /// Detail for logs.
        message: String,
    },
    /// A/AAAA upsert failed (node, wildcard, or apex).
    #[error("DynDNS update: {message}")]
    DyndnsUpdate {
        /// Detail for logs.
        message: String,
    },
    /// More than one node claims `public_entry`.
    #[error("more than one node claims public_entry")]
    DyndnsEntryConflict,
    /// Status flag: days-to-expiry is below the warn threshold.
    #[error("certificate is expiring")]
    CertExpiring,
    /// Status flag: `not_after` is in the past.
    #[error("certificate has expired")]
    CertExpired,
    /// Manually uploaded certificate/key/chain is not valid or does not match.
    #[error("invalid manual certificate: {message}")]
    CertManualInvalid {
        /// Detail for logs; never key material.
        message: String,
    },
    /// The stored certificate has been revoked locally.
    #[error("certificate has been revoked")]
    CertRevoked,
    /// Forced certificate key rotation failed.
    #[error("certificate key rotation: {message}")]
    CertRotateFailed {
        /// Detail for logs.
        message: String,
    },
    /// No certificate is stored yet.
    #[error("no certificate is stored")]
    CertAbsent,
    /// External Account Binding is missing or rejected by the CA.
    #[error("ACME external account binding: {message}")]
    AcmeAccountEab {
        /// Detail for logs (no HMAC material).
        message: String,
    },
    /// The operator has not agreed to the CA terms of service.
    #[error("ACME terms of service not agreed: {message}")]
    AcmeAccountTos {
        /// Detail for logs.
        message: String,
    },
    /// ACME account key rollover failed or is unsupported by the CA.
    #[error("ACME account key rollover: {message}")]
    AcmeAccountRollover {
        /// Detail for logs.
        message: String,
    },
    /// An ACME order is already in flight.
    #[error("ACME order pending: {message}")]
    AcmeOrderPending {
        /// Detail for logs.
        message: String,
    },
    /// Preflight / dry-run found one or more failing checks.
    #[error("ACME preflight: {message}")]
    AcmePreflightFailed {
        /// Failed check names.
        message: String,
    },
    /// The certificate store is corrupt or not writable.
    #[error("TLS store unhealthy: {message}")]
    StoreUnhealthy {
        /// Detail for logs.
        message: String,
    },
    /// DNS provider credentials are missing or unusable.
    #[error("DNS provider auth: {message}")]
    DnsProviderAuth {
        /// Detail for logs (never the token).
        message: String,
    },
    /// No configured DNS zone matches the record name.
    #[error("DNS provider zone: {message}")]
    DnsProviderZone {
        /// Detail for logs.
        message: String,
    },
    /// Manual DNS-01 requires the operator to publish the challenge TXT.
    #[error("manual DNS-01: {message}")]
    DnsManual {
        /// Challenge names/values the operator must publish.
        message: String,
    },
    /// IPv6 stable-identifier / interface discovery failed.
    #[error("DynDNS IPv6: {message}")]
    DyndnsIpv6 {
        /// Detail for logs.
        message: String,
    },
    /// The leaf fingerprint does not match the configured trust pin.
    #[error("certificate fingerprint does not match trust pin")]
    PinMismatch,
    /// Webhook notification delivery failed.
    #[error("notification delivery: {message}")]
    NotifyFailed {
        /// Detail for logs.
        message: String,
    },
}

impl TlsError {
    /// Stable, locale-neutral code exposed through the API.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ConfigInvalid { .. } => "tls.config.invalid",
            Self::SecretMissing { .. } => "tls.secret.missing",
            Self::AcmeAccount { .. } => "tls.acme.account",
            Self::AcmeOrder { .. } => "tls.acme.order",
            Self::AcmeChallenge { .. } => "tls.acme.challenge",
            Self::AcmeRateLimited { .. } => "tls.acme.rate_limited",
            Self::AcmePropagation => "tls.acme.propagation",
            Self::CloudflareHttp { .. } => "tls.cloudflare.http",
            Self::CloudflareZone { .. } => "tls.cloudflare.zone",
            Self::StoreIo { .. } => "tls.store.io",
            Self::StoreCorrupt { .. } => "tls.store.corrupt",
            Self::StorePermissions { .. } => "tls.store.permissions",
            Self::DyndnsEcho { .. } => "tls.dyndns.echo",
            Self::DyndnsUpdate { .. } => "tls.dyndns.update",
            Self::DyndnsEntryConflict => "tls.dyndns.entry_conflict",
            Self::CertExpiring => "tls.cert.expiring",
            Self::CertExpired => "tls.cert.expired",
            Self::CertManualInvalid { .. } => "tls.cert.manual.invalid",
            Self::CertRevoked => "tls.cert.revoked",
            Self::CertRotateFailed { .. } => "tls.cert.rotate.failed",
            Self::CertAbsent => "tls.cert.absent",
            Self::AcmeAccountEab { .. } => "tls.acme.account.eab",
            Self::AcmeAccountTos { .. } => "tls.acme.account.tos",
            Self::AcmeAccountRollover { .. } => "tls.acme.account.rollover",
            Self::AcmeOrderPending { .. } => "tls.acme.order_pending",
            Self::AcmePreflightFailed { .. } => "tls.acme.preflight.failed",
            Self::StoreUnhealthy { .. } => "tls.store.unhealthy",
            Self::DnsProviderAuth { .. } => "tls.dns.provider.auth",
            Self::DnsProviderZone { .. } => "tls.dns.provider.zone",
            Self::DnsManual { .. } => "tls.dns.manual",
            Self::DyndnsIpv6 { .. } => "tls.dyndns.ipv6",
            Self::PinMismatch => "tls.pin.mismatch",
            Self::NotifyFailed { .. } => "tls.notify.failed",
        }
    }

    /// Convenience constructor for [`TlsError::ConfigInvalid`].
    pub(crate) fn config(reason: impl Into<String>) -> Self {
        Self::ConfigInvalid {
            reason: reason.into(),
        }
    }

    /// Cloudflare HTTP error without a Retry-After hint or status.
    pub(crate) fn cloudflare_http(message: impl Into<String>) -> Self {
        Self::CloudflareHttp {
            message: message.into(),
            retry_after: None,
            status: None,
        }
    }

    /// Cloudflare HTTP error with a known status (and optional Retry-After).
    pub(crate) fn cloudflare_http_status(
        message: impl Into<String>,
        status: u16,
        retry_after: Option<Duration>,
    ) -> Self {
        Self::CloudflareHttp {
            message: message.into(),
            retry_after,
            status: Some(status),
        }
    }

    /// Structured `Retry-After` delay, when the upstream provided one.
    ///
    /// Prefer this over scraping [`Display`] / message text.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::CloudflareHttp { retry_after, .. }
            | Self::AcmeRateLimited { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Maximum accepted length of a `Retry-After` header value.
const RETRY_AFTER_MAX_LEN: usize = 64;

/// IMF-fixdate (RFC 9110 §5.6.7), e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// Fixed format only — no RFC 2822 comments or obsolete forms (avoids the
/// RUSTSEC-2026-0009 `Rfc2822` parser entirely).
const IMF_FIXDATE: &[time::format_description::BorrowedFormatItem<'static>] = time::macros::format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

/// `2026-10-30 06:32:15` as Let's Encrypt writes it in rate-limit details.
const ACME_RETRY_STAMP: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");

/// Delay until the `retry after <UTC timestamp>` named in an ACME rate-limit
/// message, for when the CA sent no `Retry-After` header.
pub(crate) fn parse_retry_after_message(msg: &str) -> Option<Duration> {
    let (_, rest) = msg.split_once("retry after ")?;
    let stamp = rest.get(..19)?;
    let then = time::PrimitiveDateTime::parse(stamp, &ACME_RETRY_STAMP)
        .ok()?
        .assume_utc();
    let secs = (then - time::OffsetDateTime::now_utc()).whole_seconds();
    Some(Duration::from_secs(secs.max(0) as u64))
}

/// Parses an HTTP `Retry-After` header (RFC 9110 §10.2.3).
///
/// Accepts delta-seconds and HTTP-date as IMF-fixdate. Past dates yield a zero
/// delay. Values longer than [`RETRY_AFTER_MAX_LEN`], RFC 2822 comment forms,
/// and other non-IMF dates are rejected.
pub fn parse_retry_after_header(value: &str) -> Option<Duration> {
    let value = value.trim();
    if value.len() > RETRY_AFTER_MAX_LEN {
        return None;
    }
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    // IMF-fixdate has no numeric offset; "GMT" is a literal meaning UTC.
    let then = time::PrimitiveDateTime::parse(value, &IMF_FIXDATE)
        .ok()?
        .assume_utc();
    let now = time::OffsetDateTime::now_utc();
    let secs = (then - now).whole_seconds();
    if secs <= 0 {
        Some(Duration::from_secs(0))
    } else {
        Some(Duration::from_secs(secs as u64))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_message_parses_le_timestamp() {
        let d = parse_retry_after_message(
            "too many certificates, retry after 2999-01-01 00:00:00 UTC: see https://x",
        )
        .unwrap();
        assert!(d.as_secs() > 365 * 86400);
        let past = parse_retry_after_message("retry after 2000-01-01 00:00:00 UTC").unwrap();
        assert_eq!(past, Duration::ZERO);
        assert_eq!(parse_retry_after_message("no hint here"), None);
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        let all: Vec<TlsError> = vec![
            TlsError::config("x"),
            TlsError::SecretMissing { name: "X".into() },
            TlsError::AcmeAccount {
                message: "x".into(),
            },
            TlsError::AcmeOrder {
                message: "x".into(),
            },
            TlsError::AcmeChallenge {
                message: "x".into(),
            },
            TlsError::AcmeRateLimited {
                message: "x".into(),
                retry_after: Some(Duration::from_secs(12)),
            },
            TlsError::AcmePropagation,
            TlsError::CloudflareHttp {
                message: "x".into(),
                retry_after: Some(Duration::from_secs(30)),
                status: Some(429),
            },
            TlsError::CloudflareZone {
                message: "x".into(),
            },
            TlsError::StoreIo {
                message: "x".into(),
            },
            TlsError::StoreCorrupt {
                message: "x".into(),
            },
            TlsError::StorePermissions {
                file: "key.pem".into(),
                mode: 0o644,
            },
            TlsError::DyndnsEcho {
                message: "x".into(),
            },
            TlsError::DyndnsUpdate {
                message: "x".into(),
            },
            TlsError::DyndnsEntryConflict,
            TlsError::CertExpiring,
            TlsError::CertExpired,
            TlsError::CertManualInvalid {
                message: "x".into(),
            },
            TlsError::CertRevoked,
            TlsError::CertRotateFailed {
                message: "x".into(),
            },
            TlsError::CertAbsent,
            TlsError::AcmeAccountEab {
                message: "x".into(),
            },
            TlsError::AcmeAccountTos {
                message: "x".into(),
            },
            TlsError::AcmeAccountRollover {
                message: "x".into(),
            },
            TlsError::AcmeOrderPending {
                message: "x".into(),
            },
            TlsError::AcmePreflightFailed {
                message: "x".into(),
            },
            TlsError::StoreUnhealthy {
                message: "x".into(),
            },
            TlsError::DnsProviderAuth {
                message: "x".into(),
            },
            TlsError::DnsProviderZone {
                message: "x".into(),
            },
            TlsError::DnsManual {
                message: "x".into(),
            },
            TlsError::DyndnsIpv6 {
                message: "x".into(),
            },
            TlsError::PinMismatch,
            TlsError::NotifyFailed {
                message: "x".into(),
            },
        ];
        let mut seen = std::collections::HashSet::new();
        for err in &all {
            let code = err.code();
            assert!(seen.insert(code), "duplicate code {code}");
            let (area, reason) = code.split_once('.').expect("area.reason");
            assert_eq!(area, "tls");
            let ok = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            };
            // reason may contain a further dot (e.g. config.invalid)
            for part in reason.split('.') {
                assert!(ok(part), "{code}");
            }
            assert!(!err.to_string().is_empty());
        }
        assert_eq!(seen.len(), 33);
        assert_eq!(
            TlsError::CloudflareHttp {
                message: "x".into(),
                retry_after: Some(Duration::from_secs(30)),
                status: Some(429),
            }
            .retry_after(),
            Some(Duration::from_secs(30))
        );
        assert_eq!(TlsError::AcmePropagation.retry_after(), None);
    }

    #[test]
    fn retry_after_delta_seconds() {
        assert_eq!(
            parse_retry_after_header(" 45 "),
            Some(Duration::from_secs(45))
        );
        assert_eq!(parse_retry_after_header("0"), Some(Duration::from_secs(0)));
    }

    #[test]
    fn retry_after_imf_fixdate_past_is_zero() {
        assert_eq!(
            parse_retry_after_header("Wed, 01 Jan 2020 00:00:00 GMT"),
            Some(Duration::from_secs(0))
        );
    }

    #[test]
    fn retry_after_imf_fixdate_future_is_positive() {
        let delay =
            parse_retry_after_header("Wed, 01 Jan 2098 00:00:00 GMT").expect("future IMF-fixdate");
        assert!(
            delay > Duration::from_secs(3600),
            "expected multi-hour delay, got {delay:?}"
        );
    }

    #[test]
    fn retry_after_rejects_rfc2822_comments_and_overlong() {
        // Nested comments are valid RFC 2822 but not IMF-fixdate — must not parse.
        assert_eq!(parse_retry_after_header("(a(b(c)))"), None);
        assert_eq!(
            parse_retry_after_header("Wed, 01 Jan 2020 00:00:00 GMT (comment)"),
            None
        );
        let overlong = "x".repeat(RETRY_AFTER_MAX_LEN + 1);
        assert_eq!(parse_retry_after_header(&overlong), None);
    }
}
