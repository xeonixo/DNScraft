//! Short-lived memoization of the dashboard aggregations.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::Value as Json;

use crate::error::ControlApiError;
use crate::query_log::QueryLog;

/// Stats-memo: slots above this count are pruned one by one (expired first).
const MEMO_SOFT_CAP: usize = 128;
/// Stats-memo: hard cap even when every slot still looks fresh.
const MEMO_HARD_CAP: usize = 256;
/// Stats-memo: age beyond which a slot is evictable, regardless of its key's
/// own TTL (the largest dashboard TTL).
const MEMO_MAX_AGE_SECS: i64 = 600;

type MemoSlot = Arc<tokio::sync::Mutex<Option<(i64, Json)>>>;

/// Short-lived answers of the dashboard aggregations (one slot per request shape).
///
/// Each aggregation scans the whole window, and the dashboard asks for seven of them every poll
/// (from every open tab). A slot is also a lock, so identical concurrent requests compute once.
#[derive(Default)]
pub(crate) struct StatsMemo(Mutex<HashMap<String, MemoSlot>>);

impl QueryLog {
    /// Returns the answer for `key`, computing it only when none younger than `ttl_secs` exists.
    /// Errors are never kept.
    pub(crate) async fn memoized<T, F>(
        &self,
        key: String,
        ttl_secs: i64,
        compute: F,
    ) -> Result<Json, ControlApiError>
    where
        T: Serialize,
        F: Future<Output = Result<T, ControlApiError>>,
    {
        let now = self.db().now_unix();
        let slot = {
            let mut map = self
                .stats_memo
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Keys embed the window, so they drift. Evict expired slots one by
            // one instead of dropping everything: a full clear would make
            // every concurrent poll recompute at the same moment. Slots busy
            // computing (or still fresh) survive; a hard cap keeps the map
            // bounded even when everything looks fresh.
            if map.len() > MEMO_SOFT_CAP && !map.contains_key(&key) {
                map.retain(|_, slot| match slot.try_lock() {
                    Ok(guard) => guard
                        .as_ref()
                        .is_none_or(|(at, _)| now.saturating_sub(*at) < MEMO_MAX_AGE_SECS),
                    Err(_) => true,
                });
                if map.len() > MEMO_HARD_CAP {
                    map.clear();
                }
            }
            Arc::clone(map.entry(key).or_default())
        };
        let mut guard = slot.lock().await;
        if let Some((at, value)) = guard.as_ref()
            && now.saturating_sub(*at) < ttl_secs
        {
            return Ok(value.clone());
        }
        let value =
            serde_json::to_value(compute.await?).map_err(|error| ControlApiError::Internal {
                message: error.to_string(),
            })?;
        *guard = Some((now, value.clone()));
        Ok(value)
    }
}
