//! The live query-log stream (WX2): per-principal slot accounting and the
//! id-driven hydration of newly stored rows.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;

use rusqlite::params_from_iter;
use rusqlite::types::Value;
use tokio::sync::broadcast;

use crate::error::ControlApiError;
use crate::storage::db_err;

use super::{HYDRATE_COLS, filter_clause_direct, hydrate_from_row};
use super::{QueryLog, QueryLogFilter};

/// Live streams one principal may hold open (WX2).
pub const STREAM_PER_PRINCIPAL: usize = 4;
/// Live streams one node may serve in total (WX2).
pub const STREAM_PER_NODE: usize = 32;

/// Open live-stream counts, per principal and per node (WX2).
#[derive(Debug, Default)]
pub(super) struct StreamSlots {
    per_principal: Mutex<HashMap<String, usize>>,
    total: Mutex<usize>,
}

/// Holds one live-stream slot; releases it on drop.
#[derive(Debug)]
pub(crate) struct StreamGuard {
    slots: Arc<StreamSlots>,
    principal: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut per = self
            .slots
            .per_principal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = per.get_mut(&self.principal) {
            *count -= 1;
            if *count == 0 {
                per.remove(&self.principal);
            }
        }
        let mut total = self
            .slots
            .total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *total -= 1;
    }
}

impl QueryLog {
    /// Subscribes to ids of newly stored rows (node-local inserts only).
    pub(crate) fn subscribe_stream(&self) -> broadcast::Receiver<Arc<str>> {
        self.stream_tx.subscribe()
    }

    /// Takes one live-stream slot for `principal`, or `None` past the limits.
    pub(crate) fn acquire_stream(&self, principal: &str) -> Option<StreamGuard> {
        let mut per = self
            .streams
            .per_principal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut total = self
            .streams
            .total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = per.entry(principal.to_owned()).or_insert(0);
        if *count >= STREAM_PER_PRINCIPAL || *total >= STREAM_PER_NODE {
            if *count == 0 {
                per.remove(principal);
            }
            return None;
        }
        *count += 1;
        *total += 1;
        Some(StreamGuard {
            slots: Arc::clone(&self.streams),
            principal: principal.to_owned(),
        })
    }

    /// Returns the stored records among `ids` that match `filter`, oldest first.
    ///
    /// Uses the same filter SQL as [`Self::list`], so a stream never disagrees
    /// with the list endpoint about what matches.
    pub(crate) async fn stream_rows(
        &self,
        filter: &QueryLogFilter,
        ids: &[Arc<str>],
    ) -> Result<Vec<String>, ControlApiError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let (clause, clause_values) = filter_clause_direct(filter);
        let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        let fetched = self
            .db
            .with_read_conn(move |conn| {
                let sql = stream_sql(ids.len(), &clause);
                let mut values: Vec<Value> = ids.into_iter().map(Value::Text).collect();
                values.extend(clause_values);
                let mut stmt = conn.prepare(&sql).map_err(db_err)?;
                let rows = stmt
                    .query_map(params_from_iter(values), |row| hydrate_from_row(row, None))
                    .map_err(db_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
            })
            .await?;
        fetched
            .into_iter()
            .map(|result| result.map(|record| record.to_string()))
            .collect()
    }
}

/// The live-stream lookup: rows by id through `query_log_id_idx`. The index is
/// forced because the planner otherwise picks a status or time index and visits
/// far more rows; the remaining filters are then tested on the few id matches.
pub(super) fn stream_sql(id_count: usize, conditions: &str) -> String {
    let placeholders = vec!["?"; id_count].join(",");
    format!(
        "SELECT {HYDRATE_COLS} FROM query_log INDEXED BY query_log_id_idx
         WHERE id IN ({placeholders}){conditions}
         ORDER BY time ASC, rowid ASC"
    )
}
