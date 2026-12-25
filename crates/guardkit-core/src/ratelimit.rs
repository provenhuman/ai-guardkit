//! Bounded-memory per-IP token-bucket rate limiter (I/O-free, pure Rust).
//!
//! Runs BEFORE expensive cryptographic operations (Ed25519 mandate / RFC 9421 verification)
//! and full behavioral scoring so floods get shed cheaply with `429 Too Many Requests`.

use std::collections::HashMap;

use serde::Deserialize;

use crate::now_ms;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct RateLimitCfg {
    /// Enable per-IP token-bucket rate limiting.
    pub enabled: bool,
    /// Sustained refill rate in requests per second per client IP.
    pub requests_per_second: f64,
    /// Maximum burst capacity per client IP.
    pub burst: u32,
    /// Exempt allowlisted IPs/paths/UAs from rate limiting (default: true).
    pub exempt_allowlisted: bool,
    /// Hard upper bound on tracked IP buckets in memory (default: 32_768).
    pub max_buckets: usize,
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            requests_per_second: 20.0,
            burst: 40,
            exempt_allowlisted: true,
            max_buckets: 32_768,
        }
    }
}

#[derive(Clone, Debug)]
struct Bucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// Outcome of a rate-limit admission check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RateLimitOutcome {
    Allowed,
    Limited { retry_after_s: u64 },
}

#[derive(Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check & consume 1 token for `key` (typically client IP) at current wall-clock time.
    pub fn check(&mut self, cfg: &RateLimitCfg, key: &str) -> RateLimitOutcome {
        self.check_at(cfg, key, now_ms())
    }

    /// Deterministic timestamp variant for unit tests.
    pub fn check_at(&mut self, cfg: &RateLimitCfg, key: &str, now: u64) -> RateLimitOutcome {
        if !cfg.enabled || cfg.requests_per_second <= 0.0 || cfg.burst == 0 {
            return RateLimitOutcome::Allowed;
        }
        let max_tokens = cfg.burst as f64;
        let cap = cfg.max_buckets.max(64);
        if self.buckets.len() >= cap && !self.buckets.contains_key(key) {
            // Evict oldest 25% of buckets in O(N) time to remain bounded under spoofed-IP floods
            let evict_n = (cap / 4).max(1).min(self.buckets.len());
            let mut by_age: Vec<(String, u64)> = self
                .buckets
                .iter()
                .map(|(k, b)| (k.clone(), b.last_refill_ms))
                .collect();
            if evict_n < by_age.len() {
                by_age.select_nth_unstable_by_key(evict_n, |(_, ts)| *ts);
            }
            for (k, _) in by_age.into_iter().take(evict_n) {
                self.buckets.remove(&k);
            }
        }

        let bucket = self.buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: max_tokens,
            last_refill_ms: now,
        });

        let elapsed_s = now.saturating_sub(bucket.last_refill_ms) as f64 / 1000.0;
        if elapsed_s > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed_s * cfg.requests_per_second).min(max_tokens);
            bucket.last_refill_ms = now;
        }

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitOutcome::Allowed
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let retry_s = (deficit / cfg.requests_per_second).ceil().max(1.0) as u64;
            RateLimitOutcome::Limited {
                retry_after_s: retry_s,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_burst_and_refills() {
        let cfg = RateLimitCfg {
            enabled: true,
            requests_per_second: 2.0,
            burst: 3,
            exempt_allowlisted: true,
            max_buckets: 128,
        };
        let mut rl = RateLimiter::new();
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert_eq!(
            rl.check_at(&cfg, "1.2.3.4", 1000),
            RateLimitOutcome::Limited { retry_after_s: 1 }
        );
        // After 500ms at 2 req/s, 1 token refilled
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1500), RateLimitOutcome::Allowed);
        assert!(matches!(
            rl.check_at(&cfg, "1.2.3.4", 1500),
            RateLimitOutcome::Limited { .. }
        ));
    }
}
