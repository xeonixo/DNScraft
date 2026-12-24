//! Cluster replication of the query log: the per-node outbox (`seq`
//! allocation and acknowledgement) and the master-side ingest of the rows
//! streamed by sub-nodes.

use std::net::IpAddr;
use std::sync::Arc;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::params;
use serde_json::{Value as Json, json};

use crate::error::ControlApiError;
use crate::query_log_codec;
use crate::query_log_codec::{
    AnswerSourceCode, ProtocolCode, StatusCode, WireColumns, hydrate_wire, parse_query_type,
    read_answer_source, read_protocol, read_query_class, read_query_type, read_rcode, read_status,
    split_record,
};
use crate::query_log_wire::client_json;
use crate::storage::{db_err, kv_set};

use super::{ClientEnricher, QueryLog};
use super::{SEQ_ALLOC_PREFIX, outbox_key, read_counter, resolve_client};

/// `kv` key prefix for the highest contiguously acknowledged `seq` on a node.
const ACKED_SEQ_PREFIX: &str = "query_log.acked_seq.";
/// Per-node `kv` key prefix for the contiguous-run cursor of ingested remote rows.
const CONTIGUOUS_SEQ_PREFIX: &str = "query_log.contiguous_seq.";

impl QueryLog {
    /// Returns up to `max` outbox rows starting at `from_seq`, ascending.
    ///
    /// Each tuple is `(seq, record id, wire document)`. The wire document is
    /// the stored query-log record plus the denormalised columns the master
    /// needs to re-insert it with the originating `node_id`, `time` and `seq`.
    /// Rows below `from_seq` (already acked) are skipped; an empty result
    /// means the local outbox has drained. Only rows for this node's id are
    /// considered — leftover seqs from a previous `node_id` on the same DB
    /// must not enter the outbox.
    pub async fn outbox_rows(
        &self,
        from_seq: i64,
        max: usize,
    ) -> Result<Vec<(i64, String, Json)>, ControlApiError> {
        let max = i64::try_from(max.max(1)).unwrap_or(i64::MAX);
        let node_id = self.node_id.clone();
        self.db
            .with_read_conn(move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT q.seq, q.id, q.time, q.source_ip, q.query_name, q.listener_id,
                                q.protocol, q.source_ip_truncated, q.client_id, q.client_name,
                                q.query_type, q.query_class, q.view_id, q.profile_id, q.status,
                                q.answer_source, q.rcode,
                                COALESCE((SELECT r.record FROM query_log_record r
                                          WHERE r.node_id = q.node_id AND r.id = q.id), '{}'),
                                d.detail
                         FROM query_log q
                         LEFT JOIN query_log_detail d
                           ON d.node_id = q.node_id AND d.id = q.id
                         WHERE q.node_id = ?1 AND q.seq IS NOT NULL AND q.seq >= ?2
                         ORDER BY q.seq LIMIT ?3",
                    )
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map(params![node_id, from_seq, max], |row| {
                        let seq: i64 = row.get(0)?;
                        let id: String = row.get(1)?;
                        let time_us: i64 = row.get(2)?;
                        let source_ip: String = row.get(3)?;
                        let query_name: String = row.get(4)?;
                        let listener_id: String = row.get(5)?;
                        let protocol = read_protocol(row.get_ref(6)?);
                        let truncated = row.get::<_, i64>(7)? != 0;
                        let client_id: Option<String> = row.get(8)?;
                        let client_name: Option<String> = row.get(9)?;
                        let query_type = read_query_type(row.get_ref(10)?);
                        let query_class = read_query_class(row.get_ref(11)?);
                        let view_id: String = row.get(12)?;
                        let profile_id: String = row.get(13)?;
                        let status = read_status(row.get_ref(14)?);
                        let answer_source = read_answer_source(row.get_ref(15)?);
                        let rcode = read_rcode(row.get_ref(16)?);
                        let raw: String = row.get(17)?;
                        let detail = row
                            .get::<_, Option<String>>(18)?
                            .and_then(|raw| serde_json::from_str(&raw).ok());
                        let slim: Json = serde_json::from_str(&raw).unwrap_or(json!({}));
                        // Cluster wire stays stringly typed for protocol compat.
                        let wire = hydrate_wire(
                            slim,
                            detail,
                            &WireColumns {
                                id: &id,
                                node_id: "", // stamped by the master from the cert
                                listener_id: &listener_id,
                                protocol,
                                source_ip: &source_ip,
                                source_ip_truncated: truncated,
                                client_id: client_id.as_deref(),
                                device_id: None,
                                query_name: &query_name,
                                query_type,
                                query_class,
                                view_id: &view_id,
                                profile_id: &profile_id,
                                status,
                                answer_source,
                                rcode,
                            },
                        );
                        let document = json!({
                            "id": id,
                            "time_us": time_us,
                            "source_ip": source_ip,
                            "query_name": query_name,
                            "listener_id": listener_id,
                            "protocol": protocol.as_str(),
                            "source_ip_truncated": truncated,
                            "client_id": client_id,
                            "client_name": client_name,
                            "query_type": wire["query"]["type"].clone(),
                            "query_class": wire["query"]["class"].clone(),
                            "view_id": view_id,
                            "profile_id": profile_id,
                            "status": status.as_str(),
                            "answer_source": answer_source.as_str(),
                            "rcode": query_log_codec::rcode_to_str(rcode),
                            "record": wire,
                        });
                        Ok((seq, id, document))
                    })
                    .map_err(db_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
            })
            .await
    }

    /// Highest contiguous outbox `seq` stored for `node_id` (`0` when none).
    ///
    /// The cursor moves past a gap only when [`Self::ingest_remote`] learns that
    /// the node no longer has the missing rows. Used by the master when a
    /// sub-node reconnects to compute the backfill cursor
    /// (`master_highest_log_seq`).
    pub async fn highest_remote_seq(&self, node_id: &str) -> Result<u64, ControlApiError> {
        let node_id = node_id.to_owned();
        let seq: i64 = self
            .db
            .with_read_conn(move |conn| highest_contiguous_seq(conn, &node_id))
            .await?;
        Ok(u64::try_from(seq).unwrap_or_default())
    }

    /// Inserts one contiguous log batch streamed by a sub-node.
    ///
    /// Records are re-inserted with the originating `node_id`, `time` and the
    /// batch's per-node `seq`, deduplicating on `(node_id, id)` and
    /// `(node_id, seq)` (`ON CONFLICT DO NOTHING`); the same record id is
    /// allowed on another node. A repeated `seq` carrying a different record
    /// id is rejected as `control_api.query_log.invalid`. Returns the highest
    /// *contiguous* `seq` stored for the node after the batch.
    ///
    /// A node sends serially from its oldest unacknowledged row, so a batch
    /// starting past the contiguous run means the rows between no longer exist
    /// there. The gap is logged (`cluster.log_gap`) and the run restarts at
    /// this batch; otherwise the node would resend it forever.
    pub async fn ingest_remote(
        &self,
        node_id: &str,
        first_seq: u64,
        last_seq: u64,
        records: &[Json],
    ) -> Result<u64, ControlApiError> {
        let expected = last_seq
            .checked_sub(first_seq)
            .and_then(|span| span.checked_add(1));
        if expected != Some(records.len() as u64) {
            return Err(ControlApiError::QueryLogInvalid {
                reason: "first_seq/last_seq do not match the record count".to_owned(),
            });
        }
        let node_id = node_id.to_owned();
        let enricher = self.enricher.clone();
        let now_us = self.db.now_unix().saturating_mul(1_000_000);
        let rows = records
            .iter()
            .enumerate()
            .map(|(offset, value)| {
                let mut row: RemoteRow =
                    serde_json::from_value(value.clone()).map_err(|error| {
                        ControlApiError::QueryLogInvalid {
                            reason: format!("invalid remote query-log record: {error}"),
                        }
                    })?;
                row.validate()?;
                let device_id = prepare_remote_row(&mut row, &node_id, enricher.as_deref());
                let seq = first_seq.checked_add(offset as u64).ok_or_else(|| {
                    ControlApiError::QueryLogInvalid {
                        reason: "log sequence number overflow".to_owned(),
                    }
                })?;
                Ok((row, seq, device_id))
            })
            .collect::<Result<Vec<_>, ControlApiError>>()?;

        let node_for_tx = node_id.clone();
        let batch_len = rows.len() as u64;
        let (highest, missing, inserted_ids) = self
            .db
            .with_conn(move |conn| {
                let tx = conn.transaction().map_err(db_err)?;
                let before = highest_contiguous_seq(&tx, &node_for_tx)?;
                let batch_start = rows
                    .first()
                    .and_then(|(_, seq, _)| i64::try_from(*seq).ok())
                    .unwrap_or_default();
                // An empty log has no run to interrupt.
                let missing = if before > 0 {
                    (batch_start - before - 1).max(0)
                } else {
                    0
                };
                let mut duplicates = 0u64;
                let mut inserted_min_time: Option<i64> = None;
                let mut inserted_ids = Vec::with_capacity(rows.len());
                {
                    // Every row compiles the same five statements; preparing them
                    // once per batch (cached on the writer connection) keeps the
                    // per-row cost to binding and stepping.
                    let mut probe = tx
                        .prepare_cached("SELECT id FROM query_log WHERE node_id = ?1 AND seq = ?2")
                        .map_err(db_err)?;
                    let mut insert = tx
                        .prepare_cached(
                            "INSERT INTO query_log (
                             id, time, node_id, source_ip, query_name, listener_id,
                             protocol, source_ip_truncated, client_id, client_name,
                             query_type, query_class, view_id, profile_id, status,
                             answer_source, rcode, seq, device_id, cached
                         ) VALUES (
                             ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                             ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
                         ) ON CONFLICT DO NOTHING",
                        )
                        .map_err(db_err)?;
                    let mut record_insert = tx
                        .prepare_cached(
                            "INSERT INTO query_log_record (node_id, id, record)
                             VALUES (?1, ?2, ?3)
                             ON CONFLICT(node_id, id) DO UPDATE SET record = excluded.record",
                        )
                        .map_err(db_err)?;
                    let mut detail_insert = tx
                        .prepare_cached(
                            "INSERT INTO query_log_detail (node_id, id, detail)
                             VALUES (?1, ?2, ?3)
                             ON CONFLICT(node_id, id) DO UPDATE SET detail = excluded.detail",
                        )
                        .map_err(db_err)?;
                    // Keeps the distinct-name inventory behind substring search
                    // current; OR IGNORE makes re-inserts and rollbacks cheap.
                    let mut name_insert = tx
                        .prepare_cached("INSERT OR IGNORE INTO query_log_name (name) VALUES (?1)")
                        .map_err(db_err)?;
                    for (row, seq, device_id) in &rows {
                        let seq =
                            i64::try_from(*seq).map_err(|_| ControlApiError::QueryLogInvalid {
                                reason: "log sequence number out of range".to_owned(),
                            })?;
                        let existing: Option<String> = probe
                            .query_row(params![node_for_tx, seq], |row| row.get(0))
                            .optional()
                            .map_err(db_err)?;
                        if let Some(existing) = existing {
                            if existing != row.id {
                                return Err(ControlApiError::QueryLogInvalid {
                                    reason: format!(
                                        "sequence {seq} already carries a different record id"
                                    ),
                                });
                            }
                            duplicates = duplicates.saturating_add(1);
                            continue;
                        }
                        let status = StatusCode::from_str(&row.status);
                        let (slim, detail) = split_record(row.record.clone(), status);
                        let cached = slim
                            .pointer("/steps")
                            .and_then(Json::as_array)
                            .into_iter()
                            .flatten()
                            .chain(
                                detail
                                    .as_ref()
                                    .and_then(|value| value.get("steps"))
                                    .and_then(Json::as_array)
                                    .into_iter()
                                    .flatten(),
                            )
                            .any(|step| {
                                step.get("stage").and_then(Json::as_str) == Some("resolve")
                                    && step.get("source").and_then(Json::as_str) == Some("cache")
                            });
                        let inserted = insert
                            .execute(params![
                                row.id,
                                row.time_us,
                                node_for_tx,
                                row.source_ip,
                                row.query_name,
                                row.listener_id,
                                ProtocolCode::from_str(&row.protocol).as_i64(),
                                i64::from(row.source_ip_truncated),
                                row.client_id,
                                row.client_name,
                                parse_query_type(&row.query_type)
                                    .map(i64::from)
                                    .unwrap_or(0),
                                query_log_codec::parse_query_class(&row.query_class)
                                    .map(i64::from)
                                    .unwrap_or(1),
                                row.view_id,
                                row.profile_id,
                                status.as_i64(),
                                AnswerSourceCode::from_str(&row.answer_source).as_i64(),
                                query_log_codec::rcode_from_str(&row.rcode),
                                seq,
                                device_id,
                                i64::from(cached),
                            ])
                            .map_err(db_err)?;
                        if inserted == 0 {
                            duplicates = duplicates.saturating_add(1);
                        } else {
                            record_insert
                                .execute(params![node_for_tx, row.id, slim.to_string()])
                                .map_err(db_err)?;
                            if let Some(detail) = detail {
                                detail_insert
                                    .execute(params![node_for_tx, row.id, detail.to_string()])
                                    .map_err(db_err)?;
                            }
                            name_insert
                                .execute(params![row.query_name])
                                .map_err(db_err)?;
                            inserted_ids.push(row.id.clone());
                            inserted_min_time = Some(
                                inserted_min_time.map_or(row.time_us, |min| min.min(row.time_us)),
                            );
                        }
                    }
                }
                let highest = if missing > 0 {
                    contiguous_run_end(&tx, &node_for_tx, batch_start)?.max(before)
                } else {
                    highest_contiguous_seq(&tx, &node_for_tx)?
                };
                store_contiguous_seq(&tx, &node_for_tx, highest)?;
                // A backfill older than the rollup's late-arrival window (a
                // sub-node offline for hours) must be folded into the
                // rollups: roll the watermark back in the same transaction, so
                // the next pass re-reads those hours.
                if let Some(min_time) = inserted_min_time {
                    crate::stats::lower_rollup_watermark(&tx, min_time, now_us)?;
                }
                tx.commit().map_err(db_err)?;
                if duplicates > 0 {
                    tracing::debug!(
                        node_id = %node_for_tx,
                        duplicates,
                        batch_len,
                        "cluster log ingest skipped duplicate rows"
                    );
                }
                Ok((
                    u64::try_from(highest).unwrap_or_default(),
                    missing,
                    inserted_ids,
                ))
            })
            .await?;
        if missing > 0 {
            tracing::warn!(
                code = "cluster.log_gap",
                node_id = %node_id,
                first_seq,
                missing,
                "cluster log ingest skipped rows the sub-node no longer has"
            );
        }
        // Fan newly ingested remote rows into the live SSE stream so the
        // master's query-log UI sees sub-node traffic without a refresh.
        for id in inserted_ids {
            let _ = self.stream_tx.send(Arc::from(id));
        }
        Ok(highest)
    }

    /// Returns the next unacknowledged outbox `seq` for this node.
    ///
    /// This is the value the log sender resumes from (`acked + 1`). It is `1`
    /// before the first record is inserted. When the buffer's oldest unacked
    /// row is already newer than `acked + 1` (the pruning dropped rows), that
    /// row wins so the gap is reported instead of retried forever.
    pub async fn next_seq(&self) -> Result<i64, ControlApiError> {
        let key = outbox_key(ACKED_SEQ_PREFIX, &self.node_id);
        let node_id = self.node_id.clone();
        self.db
            .with_read_conn(move |conn| {
                let acked = read_counter(conn, &key, 0)?;
                let oldest: Option<i64> = conn
                    .query_row(
                        "SELECT MIN(seq) FROM query_log
                         WHERE node_id = ?1 AND seq > ?2",
                        params![node_id, acked],
                        |row| row.get(0),
                    )
                    .map_err(db_err)?;
                Ok(oldest.unwrap_or(acked.saturating_add(1)))
            })
            .await
    }

    /// Detaches unacknowledged outbox rows recorded at or before `cutoff_us`
    /// (microseconds since the epoch) from the outbox, for the sub-node's
    /// `buffer_retention`. The rows stay in the local query log; only their
    /// `seq` is cleared, so [`Self::next_seq`] skips them and the gap is
    /// reported. Returns how many outbox rows were detached.
    ///
    /// Only this node's rows are touched. Seq numbers from another `node_id`
    /// that still sit in the same DB (for example after renaming `local` →
    /// the enrolled id) must not widen the prune window and wipe fresh rows.
    pub async fn prune_outbox_before(&self, cutoff_us: i64) -> Result<u64, ControlApiError> {
        let node_id = self.node_id.clone();
        self.db
            .transaction(move |conn| {
                let acked = read_counter(conn, &outbox_key(ACKED_SEQ_PREFIX, &node_id), 0)?;
                // Everything up to the newest expired unacknowledged row goes,
                // so the outbox keeps a contiguous tail.
                let changed = conn
                    .execute(
                        "UPDATE query_log SET seq = NULL
                         WHERE node_id = ?1
                           AND seq > ?2
                           AND seq <= (SELECT MAX(seq) FROM query_log
                                       WHERE node_id = ?1 AND seq > ?2 AND time < ?3)",
                        params![node_id, acked, cutoff_us],
                    )
                    .map_err(db_err)?;
                Ok(u64::try_from(changed).unwrap_or(u64::MAX))
            })
            .await
    }

    /// Advances the local outbox past a master cursor that is already ahead of
    /// this node's sequence allocator.
    ///
    /// That happens when the same mTLS `node_id` previously shipped under a
    /// different local allocator (for example rows stamped `local` while the
    /// cert said `waldo`): the master still holds a high contiguous seq, but
    /// this process allocates from a fresh, lower counter. Without a rebase,
    /// every new row sits below the master's cursor and is never sent — and a
    /// global prune of leftover foreign seqs can even clear them first.
    ///
    /// When `master_highest + 1` is already past the next local allocation,
    /// the allocator and ack cursor jump forward and any local outbox seqs at
    /// or below `master_highest` are detached (the rows stay in the query log).
    pub async fn rebase_outbox(&self, master_highest: u64) -> Result<bool, ControlApiError> {
        let node_id = self.node_id.clone();
        let master_highest =
            i64::try_from(master_highest).map_err(|_| ControlApiError::QueryLogInvalid {
                reason: "log sequence number out of range".to_owned(),
            })?;
        self.db
            .transaction(move |conn| {
                let alloc_key = outbox_key(SEQ_ALLOC_PREFIX, &node_id);
                let ack_key = outbox_key(ACKED_SEQ_PREFIX, &node_id);
                let next_alloc = read_counter(conn, &alloc_key, 1)?;
                let want_next = master_highest.saturating_add(1);
                if want_next <= next_alloc {
                    return Ok(false);
                }
                let acked = read_counter(conn, &ack_key, 0)?;
                if master_highest > acked {
                    kv_set(conn, &ack_key, &master_highest.to_string())?;
                }
                kv_set(conn, &alloc_key, &want_next.to_string())?;
                conn.execute(
                    "UPDATE query_log SET seq = NULL
                     WHERE node_id = ?1 AND seq IS NOT NULL AND seq <= ?2",
                    params![node_id, master_highest],
                )
                .map_err(db_err)?;
                Ok(true)
            })
            .await
    }

    /// Marks every record up to `seq` as acknowledged and returns the new
    /// contiguous cursor.
    ///
    /// The cursor only advances forward and never past the last allocated
    /// `seq`; a stale or repeated acknowledgement is a no-op. A `seq` beyond
    /// the last allocated record is rejected as `query_log.invalid`.
    pub async fn ack(&self, seq: i64) -> Result<i64, ControlApiError> {
        let node_id = self.node_id.clone();
        self.db
            .transaction(move |conn| {
                let ack_key = outbox_key(ACKED_SEQ_PREFIX, &node_id);
                let alloc_key = outbox_key(SEQ_ALLOC_PREFIX, &node_id);
                let acked = read_counter(conn, &ack_key, 0)?;
                if seq <= acked {
                    return Ok(acked);
                }
                let next_alloc = read_counter(conn, &alloc_key, 1)?;
                if seq >= next_alloc {
                    return Err(ControlApiError::QueryLogInvalid {
                        reason: format!(
                            "ack seq {seq} exceeds the last allocated seq {}",
                            next_alloc.saturating_sub(1)
                        ),
                    });
                }
                kv_set(conn, &ack_key, &seq.to_string())?;
                Ok(seq)
            })
            .await
    }
}

/// Highest `seq` in the node's contiguous run starting at its lowest stored
/// sequence (`0` when none).
///
/// The search resumes from the cursor persisted by [`store_contiguous_seq`] —
/// everything below it was contiguous or a logged gap — so a healthy stream
/// costs a few index probes instead of a scan of the node's whole retained log.
/// Falls back to a full scan when the cursor row was pruned.
fn highest_contiguous_seq(conn: &Connection, node_id: &str) -> Result<i64, ControlApiError> {
    let key = outbox_key(CONTIGUOUS_SEQ_PREFIX, node_id);
    let cursor = read_counter(conn, &key, 0)?;
    let start = if cursor > 0
        && conn
            .query_row(
                "SELECT 1 FROM query_log WHERE node_id = ?1 AND seq = ?2",
                params![node_id, cursor],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_err)?
            .is_some()
    {
        cursor
    } else {
        0
    };
    contiguous_run_end(conn, node_id, start)
}

/// First stored `seq` at or after `start` with no `seq + 1` successor (`0` when
/// none): a gap makes every later sequence non-contiguous.
fn contiguous_run_end(
    conn: &Connection,
    node_id: &str,
    start: i64,
) -> Result<i64, ControlApiError> {
    conn.query_row(
        "SELECT COALESCE(MIN(q.seq), 0) FROM query_log q
         WHERE q.node_id = ?1 AND q.seq >= ?2
           AND NOT EXISTS (
               SELECT 1 FROM query_log n
               WHERE n.node_id = q.node_id AND n.seq = q.seq + 1
           )",
        params![node_id, start],
        |row| row.get(0),
    )
    .map_err(db_err)
}

/// Persists the contiguous-run cursor for [`highest_contiguous_seq`].
fn store_contiguous_seq(conn: &Connection, node_id: &str, seq: i64) -> Result<(), ControlApiError> {
    kv_set(
        conn,
        &outbox_key(CONTIGUOUS_SEQ_PREFIX, node_id),
        &seq.to_string(),
    )
}

/// Stamps the enrolled node id and re-enriches the client from the master's
/// directory before a remote row is stored.
fn prepare_remote_row(
    row: &mut RemoteRow,
    node_id: &str,
    enricher: Option<&dyn ClientEnricher>,
) -> Option<String> {
    if let Some(obj) = row.record.as_object_mut() {
        obj.insert("node_id".to_owned(), Json::String(node_id.to_owned()));
    }
    let mut device_id = row
        .record
        .get("device_id")
        .and_then(Json::as_str)
        .map(str::to_owned);
    let directory = enricher.and_then(|enricher| {
        row.source_ip
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| enricher.by_ip(ip))
    });
    if let Some(client) = directory {
        row.client_name = Some(client.display_name.clone());
        if matches!(client.source.as_str(), "unifi" | "manual") && !client.id.is_empty() {
            device_id = Some(client.id.clone());
        }
        if let Some(obj) = row.record.as_object_mut() {
            obj.insert("client".to_owned(), client_json(&client));
            if let Some(device_id) = &device_id {
                obj.insert("device_id".to_owned(), Json::String(device_id.clone()));
            }
        }
    } else if row.record.get("client").and_then(Json::as_object).is_none()
        && let Some(client) =
            resolve_client(None, row.client_id.as_deref(), row.client_name.as_deref())
    {
        row.client_name = Some(client.display_name.clone());
        if let Some(obj) = row.record.as_object_mut() {
            obj.insert("client".to_owned(), client_json(&client));
        }
    }
    device_id
}

/// Denormalised insert row plus its full JSON record.
/// One query-log row as streamed by a sub-node.
///
/// The shape is the wire document produced by [`QueryLog::outbox_rows`]: the
/// denormalised columns plus the stored record document. `node_id` and `seq`
/// come from the batch envelope, never from this payload.
#[derive(serde::Deserialize)]
struct RemoteRow {
    id: String,
    time_us: i64,
    source_ip: String,
    query_name: String,
    listener_id: String,
    protocol: String,
    source_ip_truncated: bool,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
    query_type: String,
    query_class: String,
    view_id: String,
    profile_id: String,
    status: String,
    answer_source: String,
    rcode: String,
    #[serde(default = "empty_record")]
    record: Json,
}

/// Per-field limits for a streamed log row. A faulty or malicious node must
/// not be able to bloat the master's database with oversized strings or a
/// deeply padded record document.
const MAX_REMOTE_ID: usize = 64;
const MAX_REMOTE_QUERY_NAME: usize = 255;
const MAX_REMOTE_LABEL: usize = 128;
const MAX_REMOTE_RECORD_BYTES: usize = 64 * 1024;

impl RemoteRow {
    /// Rejects a row whose fields exceed the documented bounds or carry a
    /// value outside the protocol's enums.
    fn validate(&self) -> Result<(), ControlApiError> {
        let invalid = |reason: &str| ControlApiError::QueryLogInvalid {
            reason: reason.to_owned(),
        };
        if self.id.len() > MAX_REMOTE_ID {
            return Err(invalid("remote log id is too long"));
        }
        if self.source_ip.parse::<IpAddr>().is_err() {
            return Err(invalid("remote log source_ip is not an IP address"));
        }
        if self.query_name.len() > MAX_REMOTE_QUERY_NAME {
            return Err(invalid("remote log query_name is too long"));
        }
        for (name, value) in [
            ("listener_id", &self.listener_id),
            ("query_type", &self.query_type),
            ("query_class", &self.query_class),
            ("view_id", &self.view_id),
            ("profile_id", &self.profile_id),
            ("answer_source", &self.answer_source),
            ("rcode", &self.rcode),
        ] {
            if value.len() > MAX_REMOTE_LABEL {
                return Err(invalid(&format!("remote log {name} is too long")));
            }
        }
        if self
            .client_id
            .as_ref()
            .is_some_and(|value| value.len() > MAX_REMOTE_LABEL)
        {
            return Err(invalid("remote log client_id is too long"));
        }
        if self
            .client_name
            .as_ref()
            .is_some_and(|value| value.len() > MAX_REMOTE_LABEL)
        {
            return Err(invalid("remote log client_name is too long"));
        }
        if self
            .record
            .get("device_id")
            .and_then(Json::as_str)
            .is_some_and(|value| value.len() > MAX_REMOTE_LABEL)
        {
            return Err(invalid("remote log device_id is too long"));
        }
        if !matches!(
            self.protocol.as_str(),
            "udp53" | "tcp53" | "dot" | "doh" | "doq"
        ) {
            return Err(invalid("remote log protocol is not a known protocol"));
        }
        if !matches!(
            self.status.as_str(),
            "blocked" | "servfail" | "dnssec_bogus" | "allowed"
        ) {
            return Err(invalid("remote log status is not a known status"));
        }
        let record_size = serde_json::to_string(&self.record)
            .map_err(|_| invalid("remote log record is not serializable"))?
            .len();
        if record_size > MAX_REMOTE_RECORD_BYTES {
            return Err(invalid("remote log record is too large"));
        }
        Ok(())
    }
}

fn empty_record() -> Json {
    json!({})
}
