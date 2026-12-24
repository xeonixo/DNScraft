//! LRU-bounded map with lazy eviction, shared by the rate limiters.
//!
//! [`LruMap`] keeps at most `cap` entries. Recency is tracked with a
//! [`VecDeque`] of `(key, stamp)` records; eviction skips stale stamps
//! lazily, so no per-entry intrusive list is needed.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// How the recency queue is compacted once it outgrows `2 × capacity`.
#[derive(Debug)]
enum Compaction {
    /// Filter the queue in place, dropping stale stamps while preserving
    /// recency order: eviction always removes the true least-recently-used
    /// entry.
    Ordered,
    /// Rebuild the queue in one pass over the live entries. The rebuilt
    /// queue is in map-iteration order, so an eviction that runs after a
    /// compaction removes an unspecified live entry rather than the
    /// least-recently-used one.
    Unordered,
}

/// LRU-bounded map: at most `cap` entries; insert/get refreshes recency;
/// when over capacity the least-recently-used entry is evicted.
///
/// Eviction is **O(1) amortised**: a [`VecDeque`] records `(key, stamp)` on
/// every touch. The front of the queue is the oldest candidate; stale stamps
/// (a key was touched again) are skipped lazily. When the queue grows past
/// `2 × cap` it is compacted to live stamps only, so total work across `n`
/// operations stays linear.
#[derive(Debug)]
pub struct LruMap<K, V> {
    map: HashMap<K, (V, u64)>,
    /// Recency queue: front = oldest touch. Stale stamps are skipped on pop.
    order: VecDeque<(K, u64)>,
    cap: usize,
    tick: u64,
    compaction: Compaction,
}

impl<K: Eq + Hash + Clone, V> LruMap<K, V> {
    /// Creates an empty map with the given capacity (at least 1).
    ///
    /// Compaction filters the recency queue in place, preserving order, so
    /// eviction always removes the least-recently-used entry.
    pub fn new(cap: usize) -> Self {
        Self::with_compaction(cap, Compaction::Ordered)
    }

    /// Creates an empty map with the given capacity (at least 1) whose
    /// compaction rebuilds the recency queue from the live entries.
    ///
    /// The rebuilt queue is in map-iteration order, so an eviction running
    /// after a compaction removes an unspecified live entry instead of the
    /// least-recently-used one. [`LruMap::new`] avoids that by filtering the
    /// queue in recency order. This mode exists so the shared token-bucket
    /// rate limiter keeps its established eviction behaviour.
    pub(crate) fn new_unordered_compaction(cap: usize) -> Self {
        Self::with_compaction(cap, Compaction::Unordered)
    }

    fn with_compaction(cap: usize, compaction: Compaction) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
            tick: 0,
            compaction,
        }
    }

    /// Current number of entries.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// `true` when the map holds no entries.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Iterates entries in arbitrary order without touching recency.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.map.iter().map(|(k, (v, _))| (k, v))
    }

    fn touch(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn record_touch(&mut self, key: &K, stamp: u64) {
        self.order.push_back((key.clone(), stamp));
    }

    /// Post-touch bookkeeping: evict down to `cap` and compact an oversized
    /// queue. The two compaction modes differ in whether compaction runs
    /// before or after the eviction sweep; the just-touched entry always
    /// survives either order (its live record is the newest, at the back).
    fn maintain(&mut self) {
        match self.compaction {
            Compaction::Ordered => {
                if self.order.len() > self.cap.saturating_mul(2) {
                    self.compact_ordered();
                }
                self.evict_lru();
            }
            Compaction::Unordered => {
                self.evict_lru();
                if self.order.len() > self.cap.saturating_mul(2) {
                    self.compact_unordered();
                }
            }
        }
    }

    fn compact_ordered(&mut self) {
        let mut live = VecDeque::with_capacity(self.map.len());
        for (k, stamp) in self.order.drain(..) {
            if self.map.get(&k).is_some_and(|(_, s)| *s == stamp) {
                live.push_back((k, stamp));
            }
        }
        self.order = live;
    }

    fn compact_unordered(&mut self) {
        self.order = self.map.iter().map(|(k, (_, s))| (k.clone(), *s)).collect();
    }

    fn evict_lru(&mut self) {
        while self.map.len() > self.cap {
            let Some((k, stamp)) = self.order.pop_front() else {
                break;
            };
            // Stale stamps — the key was re-touched or removed — are skipped.
            if self.map.get(&k).is_some_and(|(_, s)| *s == stamp) {
                self.map.remove(&k);
            }
        }
    }

    /// Inserts or replaces `key`, marking it most-recent; may evict another key.
    pub fn insert(&mut self, key: K, value: V) {
        let stamp = self.touch();
        self.map.insert(key.clone(), (value, stamp));
        self.record_touch(&key, stamp);
        self.maintain();
    }

    /// Changes the capacity, evicting entries down to the new bound if needed.
    pub fn set_cap(&mut self, cap: usize) {
        self.cap = cap.max(1);
        self.evict_lru();
    }

    /// Takes the value for `key`, or `None` if absent.
    ///
    /// The entry is removed; the caller should [`insert`](LruMap::insert) it
    /// again after mutation so capacity accounting stays correct. Queue
    /// stamps for `key` become stale and are skipped on later eviction.
    pub fn take(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    /// Returns a mutable reference, refreshing LRU order. `None` if absent.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.map.contains_key(key) {
            return None;
        }
        let stamp = self.touch();
        if let Some((_, s)) = self.map.get_mut(key) {
            *s = stamp;
        }
        self.record_touch(key, stamp);
        self.maintain();
        self.map.get_mut(key).map(|(v, _)| v)
    }

    /// Touches `key` — inserting `init()` when absent — and applies `f` to
    /// the entry, all as a single recency touch.
    ///
    /// Exactly one `(key, stamp)` record is pushed per call, whether or not
    /// the key already existed, so queue growth is independent of hit rate.
    pub(crate) fn get_or_insert_with<R>(
        &mut self,
        key: &K,
        init: impl FnOnce() -> V,
        f: impl FnOnce(&mut V) -> R,
    ) -> R {
        let stamp = self.touch();
        let result = {
            let entry = self
                .map
                .entry(key.clone())
                .or_insert_with(|| (init(), stamp));
            entry.1 = stamp;
            f(&mut entry.0)
        };
        self.record_touch(key, stamp);
        self.maintain();
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn insert_evicts_oldest_at_cap() {
        let mut m = LruMap::new(2);
        m.insert(1, "a");
        m.insert(2, "b");
        m.insert(3, "c");
        assert_eq!(m.len(), 2);
        assert!(m.take(&1).is_none());
        assert_eq!(m.take(&2), Some("b"));
        assert_eq!(m.take(&3), Some("c"));
    }

    #[test]
    fn get_mut_refreshes_recency() {
        let mut m = LruMap::new(2);
        m.insert(1, 10);
        m.insert(2, 20);
        assert_eq!(m.get_mut(&1).copied(), Some(10));
        m.insert(3, 30);
        // 2 is oldest after touching 1.
        assert!(m.take(&2).is_none());
        assert_eq!(m.take(&1), Some(10));
        assert_eq!(m.take(&3), Some(30));
    }

    #[test]
    fn large_cap_insert_batch_stays_bounded() {
        const CAP: usize = 100_000;
        let mut m = LruMap::new(CAP);
        for i in 0..10_000u32 {
            m.insert(i, i);
        }
        assert_eq!(m.len(), 10_000);
        assert!(m.order.len() <= CAP * 2);
        // Fill past cap and ensure we never exceed it.
        for i in 10_000..CAP as u32 + 5_000 {
            m.insert(i, i);
            assert!(m.len() <= CAP);
        }
        assert_eq!(m.len(), CAP);
    }

    #[test]
    fn unordered_compaction_stays_bounded() {
        const CAP: usize = 4;
        let mut m = LruMap::new_unordered_compaction(CAP);
        for i in 0..CAP as u32 {
            m.insert(i, i);
        }
        // Re-touch existing keys so the queue outgrows 2 × cap and compacts.
        for _ in 0..CAP * 2 {
            for i in 0..CAP as u32 {
                m.get_mut(&i);
            }
        }
        assert!(m.order.len() <= CAP * 2);
        // Post-compaction evictions still keep the map bounded.
        for i in CAP as u32..CAP as u32 * 3 {
            m.insert(i, i);
            assert!(m.len() <= CAP);
        }
        assert_eq!(m.len(), CAP);
    }

    #[test]
    fn get_or_insert_with_pushes_once_per_call() {
        let mut m = LruMap::new_unordered_compaction(2);
        assert_eq!(m.get_or_insert_with(&1, || 10, |v| *v), 10);
        assert_eq!(m.order.len(), 1);
        assert_eq!(
            m.get_or_insert_with(
                &1,
                || 20,
                |v| {
                    *v += 5;
                    *v
                }
            ),
            15
        );
        assert_eq!(m.order.len(), 2);
        assert_eq!(m.take(&1), Some(15));
    }
}
