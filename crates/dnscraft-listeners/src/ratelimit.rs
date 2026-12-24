//! Token buckets and an LRU-capped map for per-source / per-Client-ID rates.

use std::time::{Duration, SystemTime};

use crate::config::TokenRate;

pub use dnscraft_common::lru::LruMap;

/// One token bucket (rate + burst from config).
#[derive(Clone, Debug)]
pub struct TokenBucket {
    tokens: f64,
    last: SystemTime,
    rate_per_sec: f64,
    burst: f64,
}

impl TokenBucket {
    /// Full bucket at `now`.
    pub fn new(rate: TokenRate, now: SystemTime) -> Self {
        let burst = f64::from(rate.burst);
        Self {
            tokens: burst,
            last: now,
            rate_per_sec: f64::from(rate.per_second),
            burst,
        }
    }

    /// Refills from `last` to `now`, then tries to consume one token.
    ///
    /// Returns `true` if the token was taken.
    pub fn try_take(&mut self, now: SystemTime) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refill(&mut self, now: SystemTime) {
        let elapsed = now
            .duration_since(self.last)
            .unwrap_or(Duration::ZERO)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
            self.last = now;
        }
    }
}
