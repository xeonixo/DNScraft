//! Local ingestion: turning listener query events into stored query-log
//! rows (id generation, IP truncation, client enrichment, retention churn).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use dnscraft_listeners::QueryEvent;
use dnscraft_policy::DecisionStep;
use dnscraft_resolver::AnswerSource;
use rusqlite::params;
use serde_json::json;

use crate::config::{IpTruncate, QueryLogConfig};
use crate::error::ControlApiError;
use crate::query_log_codec::{AnswerSourceCode, ProtocolCode, StatusCode, split_record};
use crate::query_log_wire::{
    client_json, dnssec_str, filter_json, format_rfc3339_micros, selection_json, status_str,
    step_json, system_time_micros,
};
use crate::storage::{db_err, kv_set};

use super::QueryLog;
use super::{
    ClientEnricher, MICROS_PER_DAY, SEQ_ALLOC_PREFIX, delete_expired_batch, format_uuid,
    normalize_name, outbox_key, random_bytes, read_counter, resolve_client,
};

/// Smallest expired-row delete one insert performs (see `insert_batch`).
const RETENTION_MIN_BUDGET: usize = 1_000;

impl QueryLog {
    /// Batch-inserts `events`, applying IP truncation, client enrichment and
    /// retention. Non-loggable events are skipped.
    pub async fn insert_batch(&self, events: Vec<QueryEvent>) -> Result<usize, ControlApiError> {
        let db = self.db.clone();
        let config = self.config();
        let node_id = self.node_id.clone();
        let enricher = self.enricher.clone();
        let now_us = self.db.now_unix().saturating_mul(1_000_000);
        // Row preparation (enrichment lookup, JSON build, two serializations per
        // row) is pure CPU work: run it before taking the writer mutex, so the
        // lock only covers SQL.
        let mut rows = Vec::with_capacity(events.len());
        for event in &events {
            if event.loggable {
                rows.push(prepare_row(event, &node_id, &config, enricher.as_deref())?);
            }
        }
        let cutoff =
            now_us.saturating_sub(i64::from(config.retention_days).saturating_mul(MICROS_PER_DAY));
        let seq_key = outbox_key(SEQ_ALLOC_PREFIX, &node_id);
        // One bounded delete per insert: it must outpace inflow (ingest batches are
        // up to 500 rows) without holding the writer for the whole backlog.
        let retention_budget = (4 * rows.len()).max(RETENTION_MIN_BUDGET);
        let ids = db
            .with_conn(move |conn| {
                // Retention keeps the window bounded without an extra timer task.
                // It stays driven from `query_log(time)` (an EXISTS probe per
                // detail row once scanned the whole detail table, 11 s on 190k
                // rows) and deletes in bounded chunks, each in its own
                // transaction, so no single commit grows the WAL by the whole
                // expired window at once.
                delete_expired_batch(conn, cutoff, retention_budget)?;
                let tx = conn.transaction().map_err(db_err)?;
                // The per-node `seq` is allocated in this same transaction: a
                // crash can roll the rows and the cursor back together, never
                // leaving a logged query without an outbox position.
                let first_seq = read_counter(&tx, &seq_key, 1)?;
                {
                    let mut stmt = tx
                        .prepare_cached(
                            "INSERT INTO query_log (
                             id, time, node_id, source_ip, query_name, listener_id,
                             protocol, source_ip_truncated, client_id, client_name,
                             query_type, query_class, view_id, profile_id, status,
                             answer_source, rcode, seq, device_id, cached
                         ) VALUES (
                             ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                             ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
                         )",
                        )
                        .map_err(db_err)?;
                    let mut record_stmt = tx
                        .prepare_cached(
                            "INSERT INTO query_log_record (node_id, id, record)
                             VALUES (?1, ?2, ?3)",
                        )
                        .map_err(db_err)?;
                    let mut detail_stmt = tx
                        .prepare_cached(
                            "INSERT INTO query_log_detail (node_id, id, detail)
                             VALUES (?1, ?2, ?3)",
                        )
                        .map_err(db_err)?;
                    // Keeps the distinct-name inventory behind substring search
                    // current; OR IGNORE makes re-inserts and rollbacks cheap.
                    let mut name_stmt = tx
                        .prepare_cached("INSERT OR IGNORE INTO query_log_name (name) VALUES (?1)")
                        .map_err(db_err)?;
                    for (offset, row) in rows.iter().enumerate() {
                        let seq =
                            first_seq.saturating_add(i64::try_from(offset).unwrap_or(i64::MAX));
                        stmt.execute(params![
                            row.id,
                            row.time_us,
                            row.node_id,
                            row.source_ip,
                            row.query_name,
                            row.listener_id,
                            row.protocol,
                            row.source_ip_truncated,
                            row.client_id,
                            row.client_name,
                            row.query_type,
                            row.query_class,
                            row.view_id,
                            row.profile_id,
                            row.status,
                            row.answer_source,
                            row.rcode,
                            seq,
                            row.device_id,
                            row.cached,
                        ])
                        .map_err(db_err)?;
                        record_stmt
                            .execute(params![row.node_id, row.id, row.record])
                            .map_err(db_err)?;
                        name_stmt.execute(params![row.query_name]).map_err(db_err)?;
                        if let Some(detail) = &row.detail {
                            detail_stmt
                                .execute(params![row.node_id, row.id, detail])
                                .map_err(db_err)?;
                        }
                    }
                }
                if !rows.is_empty() {
                    let next_alloc =
                        first_seq.saturating_add(i64::try_from(rows.len()).unwrap_or(i64::MAX));
                    kv_set(&tx, &seq_key, &next_alloc.to_string())?;
                }
                tx.commit().map_err(db_err)?;
                Ok(rows.into_iter().map(|row| row.id).collect::<Vec<_>>())
            })
            .await?;
        let written = ids.len();
        for id in ids {
            // No subscriber is a normal state; the DNS path never waits here.
            let _ = self.stream_tx.send(Arc::from(id));
        }
        Ok(written)
    }
}

struct PreparedRow {
    id: String,
    time_us: i64,
    node_id: String,
    source_ip: String,
    query_name: String,
    listener_id: String,
    protocol: i64,
    source_ip_truncated: bool,
    client_id: Option<String>,
    client_name: Option<String>,
    device_id: Option<String>,
    query_type: i64,
    query_class: i64,
    view_id: String,
    profile_id: String,
    status: i64,
    answer_source: i64,
    rcode: i64,
    record: String,
    detail: Option<String>,
    cached: i64,
}

fn prepare_row(
    event: &QueryEvent,
    node_id: &str,
    config: &QueryLogConfig,
    enricher: Option<&dyn ClientEnricher>,
) -> Result<PreparedRow, ControlApiError> {
    let id = new_log_id(system_time_micros(event.time))?;
    let (source_ip, truncated) = truncate_ip(event.source, config.ip_truncate);
    let client_id = event
        .client_id
        .as_ref()
        .or(event.decision.client_id.as_ref())
        .map(|id| id.as_str().to_owned());
    let directory = enricher.and_then(|enricher| enricher.by_ip(event.source));
    // The directory client id is the stable device key; a registered DoH Client ID
    // carries the same id in `client_device`.
    let device_id = directory
        .as_ref()
        .filter(|client| {
            matches!(client.source.as_str(), "unifi" | "manual") && !client.id.is_empty()
        })
        .map(|client| client.id.clone())
        .or_else(|| event.decision.client_device.as_deref().map(str::to_owned));
    let client = resolve_client(
        directory,
        client_id.as_deref(),
        event.decision.client_label.as_deref(),
    );
    let client_name = client.as_ref().map(|client| client.display_name.clone());
    let query_name = normalize_name(&event.query.name.to_string());
    let protocol = ProtocolCode::from_dns(event.protocol);
    let status = StatusCode::from_str(status_str(&event.decision, event.rcode));
    let answer_source = AnswerSourceCode::from_origin(event.decision.answer_source);
    let decision = &event.decision;
    let cached = decision.steps.iter().any(|step| {
        matches!(
            step,
            DecisionStep::Resolve {
                source: AnswerSource::Cache,
                ..
            }
        )
    });
    let mut record = json!({
        "client": client.as_ref().map(client_json),
        "filter_set": decision.filter_set.as_str(),
        "filter": decision.filter.as_ref().map(filter_json),
        "dnssec": decision.dnssec.map(dnssec_str),
        "forward_zone": decision.forward_zone.as_ref().map(|zone| zone.as_str()),
        "answer_size": event.answer_size,
        "time": format_rfc3339_micros(event.time),
        "selection": selection_json(decision.selection),
        "steps": decision.steps.iter().map(step_json).collect::<Vec<_>>(),
        "timings": {
            "select_us": decision.timings.select_us,
            "filter_us": decision.timings.filter_us,
            "resolve_us": decision.timings.resolve_us,
            "total_us": decision.timings.total_us,
        },
    });
    // Omitted when empty (blocked / failed answers): keeps the stored row small.
    if !event.answers.is_empty() {
        record["answers"] = event
            .answers
            .iter()
            .map(|answer| json!({ "type": answer.rtype, "data": answer.data, "ttl": answer.ttl }))
            .collect();
    }
    if let Some(peer_ip) = event.peer_ip {
        let (peer, _) = truncate_ip(peer_ip, config.ip_truncate);
        record["peer_ip"] = json!(peer.to_string());
    }
    let (slim, detail) = split_record(record, status);
    Ok(PreparedRow {
        id,
        time_us: system_time_micros(event.time),
        node_id: node_id.to_owned(),
        source_ip: source_ip.to_string(),
        query_name,
        listener_id: event.listener_id.as_str().to_owned(),
        protocol: protocol.as_i64(),
        source_ip_truncated: truncated,
        client_id,
        client_name,
        device_id,
        query_type: i64::from(event.query.qtype.value()),
        query_class: i64::from(event.query.qclass.value()),
        view_id: decision.view_id.as_str().to_owned(),
        profile_id: decision.profile_id.as_str().to_owned(),
        status: status.as_i64(),
        answer_source: answer_source.as_i64(),
        rcode: i64::from(event.rcode.value()),
        record: slim.to_string(),
        detail: detail.map(|value| value.to_string()),
        cached: i64::from(cached),
    })
}

/// Applies the configured truncation to one source address.
///
/// `last_octet` only affects IPv4 (`x.x.x.0`); `last_group` only affects IPv6
/// (first 48 bits). The boolean is true when the address was actually changed.
fn truncate_ip(ip: IpAddr, mode: IpTruncate) -> (IpAddr, bool) {
    match (ip, mode) {
        (IpAddr::V4(v4), IpTruncate::LastOctet) => {
            let octets = v4.octets();
            (
                IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], 0)),
                true,
            )
        }
        (IpAddr::V6(v6), IpTruncate::LastGroup) => {
            let segments = v6.segments();
            (
                IpAddr::V6(Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    0,
                    0,
                    0,
                    0,
                    0,
                )),
                true,
            )
        }
        (ip, _) => (ip, false),
    }
}

/// UUIDv7 id for one query-log row: 48-bit unix milliseconds of the event time
/// (so ids sort by time), then random bits. Used only for query-log rows.
pub(super) fn new_log_id(time_us: i64) -> Result<String, ControlApiError> {
    let mut bytes = random_bytes()?;
    let millis = (time_us.max(0) / 1_000) as u64;
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format_uuid(&bytes))
}
