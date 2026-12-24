//! The query-log replication bridge: the sub-node outbox cursor, the
//! master's deduplicating ingest, and the client-side write executor used
//! for offline-write replay.

use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use serde_json::Value;

use dnscraft_cluster::{
    Backfill, ClusterClient, ClusterError, LogIngest, LogOutbox, LogRecord, LogStreamer,
    RelayResponse, RelayedActor, WriteExecutor, WriteRelay,
};

use crate::error::ControlApiError;
use crate::query_log::{QueryLog, new_id};

use super::internal;

/// Resumes the query-log outbox after a (re)connect and reports a gap.
///
/// The master's highest contiguous sequence is the resume point. When the
/// local buffer already dropped rows below it, [`Backfill::gap`] carries
/// `cluster.log_gap` (also logged here) and streaming resumes from the oldest
/// buffered row.
pub async fn backfill_logs(
    streamer: &LogStreamer,
    master_highest: u64,
) -> Result<Backfill, ClusterError> {
    let backfill = streamer.backfill(master_highest).await?;
    if let Some(gap) = backfill.gap() {
        tracing::warn!(
            code = %gap.code(),
            missing = backfill.missing,
            "cluster log backfill gap"
        );
    }
    Ok(backfill)
}

/// Sub-node hook: the local query-log outbox cursor.
pub struct QueryLogOutbox {
    log: Arc<QueryLog>,
}

impl QueryLogOutbox {
    /// Wraps the node's query log.
    pub fn new(log: Arc<QueryLog>) -> Self {
        Self { log }
    }
}

#[async_trait]
impl LogOutbox for QueryLogOutbox {
    async fn next_unacked_seq(&self) -> Result<u64, ClusterError> {
        self.log
            .next_seq()
            .await
            .map(|seq| u64::try_from(seq.max(1)).unwrap_or(1))
            .map_err(internal)
    }

    async fn fetch_batch(
        &self,
        from_seq: u64,
        max_records: usize,
    ) -> Result<Vec<LogRecord>, ClusterError> {
        let from_seq = i64::try_from(from_seq).map_err(|_| ClusterError::LogStreamInvalid {
            reason: "log sequence number out of range".to_owned(),
        })?;
        self.log
            .outbox_rows(from_seq, max_records)
            .await
            .map(|rows| {
                // The batch carries only its first seq, so a row past a hole
                // would be stored under the wrong one.
                rows.into_iter()
                    .zip(from_seq..)
                    .take_while(|((seq, ..), expected)| seq == expected)
                    .map(|((_, id, record), _)| LogRecord { id, record })
                    .collect()
            })
            .map_err(internal)
    }

    async fn ack(&self, seq: u64) -> Result<(), ClusterError> {
        let seq = i64::try_from(seq).map_err(|_| ClusterError::LogStreamInvalid {
            reason: "log sequence number out of range".to_owned(),
        })?;
        self.log.ack(seq).await.map(|_| ()).map_err(internal)
    }

    async fn prune(&self, cutoff: SystemTime) -> Result<u64, ClusterError> {
        let cutoff_us = cutoff
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |age| i64::try_from(age.as_micros()).unwrap_or(i64::MAX));
        self.log
            .prune_outbox_before(cutoff_us)
            .await
            .map_err(internal)
    }

    async fn align_with_master(&self, master_highest: u64) -> Result<(), ClusterError> {
        match self.log.rebase_outbox(master_highest).await {
            Ok(true) => {
                tracing::warn!(
                    master_highest,
                    "cluster log outbox rebased past the master's cursor"
                );
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => Err(internal(error)),
        }
    }
}

/// Master hook: deduplicating query-log ingest.
pub struct QueryLogIngest {
    log: Arc<QueryLog>,
}

impl QueryLogIngest {
    /// Wraps the master's query log.
    pub fn new(log: Arc<QueryLog>) -> Self {
        Self { log }
    }
}

#[async_trait]
impl LogIngest for QueryLogIngest {
    async fn ingest(
        &self,
        node_id: &str,
        first_seq: u64,
        last_seq: u64,
        records: &[LogRecord],
    ) -> Result<u64, ClusterError> {
        let records = records
            .iter()
            .map(|record| record.record.clone())
            .collect::<Vec<_>>();
        self.log
            .ingest_remote(node_id, first_seq, last_seq, &records)
            .await
            .map_err(|error| match error {
                ControlApiError::QueryLogInvalid { reason } => {
                    ClusterError::LogStreamInvalid { reason }
                }
                other => internal(other),
            })
    }

    async fn highest_seq(&self, node_id: &str) -> Result<u64, ClusterError> {
        self.log.highest_remote_seq(node_id).await.map_err(internal)
    }
}

/// Fallback ingest when the node has no query log configured.
pub(super) struct UnavailableLogIngest;

#[async_trait]
impl LogIngest for UnavailableLogIngest {
    async fn ingest(
        &self,
        _node_id: &str,
        _first_seq: u64,
        _last_seq: u64,
        _records: &[LogRecord],
    ) -> Result<u64, ClusterError> {
        Err(ClusterError::Internal {
            message: "query log is not configured".to_owned(),
        })
    }

    async fn highest_seq(&self, _node_id: &str) -> Result<u64, ClusterError> {
        Ok(0)
    }
}

/// Sub-node hook: relays buffered writes through the mTLS client.
pub(super) struct ClientWriteExecutor {
    client: Arc<ClusterClient>,
}

impl ClientWriteExecutor {
    pub(super) fn new(client: Arc<ClusterClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl WriteExecutor for ClientWriteExecutor {
    async fn execute(
        &self,
        _node_id: &str,
        request_id: &str,
        actor: RelayedActor,
        method: String,
        path: String,
        body: Value,
        if_match: Option<String>,
        idempotency_key: Option<String>,
    ) -> Result<RelayResponse, ClusterError> {
        // The offline queue supplies its persisted request_id, which is the
        // master's dedupe key across replay attempts.
        let request_id = if request_id.is_empty() {
            format!("relay-{}", new_id().map_err(internal)?)
        } else {
            request_id.to_owned()
        };
        self.client
            .relay_write(WriteRelay {
                request_id,
                idempotency_key,
                if_match,
                method,
                path,
                body,
                actor,
            })
            .await
    }
}
