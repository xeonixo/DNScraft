//! Stats-reading MCP tools: overview, per-domain detail and timeseries.

use dnscraft_filtering::DomainName;
use dnscraft_mcp::backend::BackendError;
use dnscraft_mcp::dto::{
    DnssecCounts, DomainStatsParams, StatsParams, StatsPeriod, StatsResult, StatsTimeseriesParams,
};
use serde_json::{Value, json};

use crate::error::ControlApiError;
use crate::stats::{StatsScope, TopBy};

use super::ControlMcpBackend;
use super::shared::{backend_error, parse_time};
use super::snapshot::mcp_error;

pub(super) async fn get_stats(
    backend: &ControlMcpBackend,
    params: StatsParams,
) -> Result<StatsResult, BackendError> {
    let log = backend
        .inner
        .query_log
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "query log not configured".into(),
        })?;
    let from_us = parse_time(params.from.as_deref(), "from")?;
    // The MCP bound is exclusive; the stats window is inclusive.
    let to_us = parse_time(params.to.as_deref(), "to")?.map(|to| to.saturating_sub(1));
    let stats_err = |what: &str, e: ControlApiError| BackendError::Internal {
        message: format!("{what}: {}", e.code()),
    };
    // GM6: the optional profile filter scopes every stats block.
    let scope = StatsScope {
        node_id: None,
        profile_id: params.profile_id.as_deref(),
    };
    let overview = log
        .stats_overview_scoped(from_us, to_us, scope)
        .await
        .map_err(|e| stats_err("stats overview", e))?;
    let top_clients = log
        .top_clients_scoped(from_us, to_us, scope, 10, TopBy::Queries)
        .await
        .map_err(|e| stats_err("stats top clients", e))?;
    let top_blocked = log
        .top_blocked_domains_scoped(from_us, to_us, scope, 10)
        .await
        .map_err(|e| stats_err("stats top blocked domains", e))?;
    let cache = log
        .cache_stats_scoped(from_us, to_us, scope)
        .await
        .map_err(|e| stats_err("stats cache", e))?;
    let count = |key: &str| overview.dnssec.get(key).copied().unwrap_or(0).max(0) as u64;
    Ok(StatsResult {
        period: StatsPeriod {
            from: overview.from.clone(),
            to: overview.to.clone(),
        },
        total_queries: overview.total.max(0) as u64,
        blocked_queries: overview.blocked.max(0) as u64,
        allowed_queries: overview.allowed.max(0) as u64,
        blocked_ratio: if overview.total <= 0 {
            0.0
        } else {
            overview.blocked as f64 / overview.total as f64
        },
        top_blocked_domains: top_blocked
            .domains
            .into_iter()
            .map(|domain| dnscraft_mcp::dto::TopDomain {
                domain: domain.domain,
                count: domain.blocked.max(0) as u64,
            })
            .collect(),
        top_clients: top_clients
            .clients
            .into_iter()
            .map(|client| dnscraft_mcp::dto::TopClient {
                client_name: client.client_name,
                queries: client.queries.max(0) as u64,
            })
            .collect(),
        cache_hit_ratio: cache.hit_ratio,
        // Rollups keep no DNSSEC outcomes: unknown (None), not zero.
        dnssec: (overview.source == "raw").then(|| DnssecCounts {
            secure: count("secure"),
            insecure: count("insecure"),
            bogus: count("bogus"),
        }),
    })
}

pub(super) async fn get_domain_stats(
    backend: &ControlMcpBackend,
    params: DomainStatsParams,
) -> Result<Value, BackendError> {
    let log = backend
        .inner
        .query_log
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "query log not configured".into(),
        })?;
    let domain = DomainName::parse(&params.domain).map_err(|_| {
        backend_error(mcp_error(
            "control_api.stats.invalid_domain",
            json!({ "domain": params.domain }),
        ))
    })?;
    let days = 7_u32;
    let detail = log
        .domain_detail(domain.as_str(), days)
        .await
        .map_err(|e| BackendError::Internal {
            message: e.code().to_owned(),
        })?;
    detail.ok_or(BackendError::NotFound {
        what: format!("domain {}", domain.as_str()),
    })
}

pub(super) async fn get_stats_timeseries(
    backend: &ControlMcpBackend,
    params: StatsTimeseriesParams,
) -> Result<Value, BackendError> {
    let log = backend
        .inner
        .query_log
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "query log not configured".into(),
        })?;
    let from_us = parse_time(params.from.as_deref(), "from")?;
    let to_us = parse_time(params.to.as_deref(), "to")?.map(|to| to.saturating_sub(1));
    let scope = StatsScope {
        node_id: None,
        profile_id: params.profile_id.as_deref(),
    };
    log.timeseries_scoped(from_us, to_us, scope, "hour")
        .await
        .map_err(|e| BackendError::Internal {
            message: e.code().to_owned(),
        })
        .map(|series| serde_json::to_value(series).unwrap_or(Value::Null))
}
