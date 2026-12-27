//! Sharded bounded-memory per-IP token-bucket rate limiter (I/O-free, pure Rust).
//!
//! Runs BEFORE expensive cryptographic operations (Ed25519 mandate / RFC 9421 verification)
//! and full behavioral scoring so floods get shed cheaply with `429 Too Many Requests`.
//! Uses 64 independent mutex shards keyed by FNV-1a hash of the client IP to eliminate
//! global lock contention under multi-core high-RPS workloads.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;

use crate::now_ms;

const RL_SHARDS: usize = 64;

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
    /// Hard upper bound on tracked IP buckets in memory across all shards (default: 32_768).
    pub max_buckets: usize,
    /// Keep enforcing per-IP capacity rate limits even when behavioral policy runs in `--shadow`
    /// or `fp_guard.auto_shadow` (default: `true`, preserving DoS/capacity protection).
    #[serde(default = "default_enforce_in_shadow")]
    pub enforce_in_shadow: bool,
}

fn default_enforce_in_shadow() -> bool {
    true
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            requests_per_second: 20.0,
            burst: 40,
            exempt_allowlisted: true,
            max_buckets: 32_768,
            enforce_in_shadow: true,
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

pub struct RateLimiter {
    shards: Box<[Mutex<HashMap<String, Bucket>>]>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn fnv1a_shard(key: &str, shard_count: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in key.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h as usize) & (shard_count - 1)
}

impl RateLimiter {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(RL_SHARDS);
        for _ in 0..RL_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self {
            shards: shards.into_boxed_slice(),
        }
    }

    /// Check & consume 1 token for `key` (typically client IP) at current wall-clock time.
    /// Safe to invoke concurrently via `&self` across worker threads (64-way sharded).
    pub fn check(&self, cfg: &RateLimitCfg, key: &str) -> RateLimitOutcome {
        self.check_at(cfg, key, now_ms())
    }

    /// Deterministic timestamp variant for unit tests.
    pub fn check_at(&self, cfg: &RateLimitCfg, key: &str, now: u64) -> RateLimitOutcome {
        if !cfg.enabled || cfg.requests_per_second <= 0.0 || cfg.burst == 0 {
            return RateLimitOutcome::Allowed;
        }
        let max_tokens = cfg.burst as f64;
        let shard_cap = (cfg.max_buckets.max(64) / RL_SHARDS).max(8);
        let idx = fnv1a_shard(key, self.shards.len());
        let mut buckets = self.shards[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if buckets.len() >= shard_cap && !buckets.contains_key(key) {
            // Evict oldest 25% of buckets in this shard in O(N/64) time
            let evict_n = (shard_cap / 4).max(1).min(buckets.len());
            let mut by_age: Vec<(String, u64)> = buckets
                .iter()
                .map(|(k, b)| (k.clone(), b.last_refill_ms))
                .collect();
            if evict_n < by_age.len() {
                by_age.select_nth_unstable_by_key(evict_n, |(_, ts)| *ts);
            }
            for (k, _) in by_age.into_iter().take(evict_n) {
                buckets.remove(&k);
            }
        }

        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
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
            ..Default::default()
        };
        let rl = RateLimiter::new();
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1000), RateLimitOutcome::Allowed);
        assert!(matches!(
            rl.check_at(&cfg, "1.2.3.4", 1000),
            RateLimitOutcome::Limited { retry_after_s: 1 }
        ));
        // After 600ms at 2 req/s -> +1.2 tokens -> allowed again
        assert_eq!(rl.check_at(&cfg, "1.2.3.4", 1600), RateLimitOutcome::Allowed);
        // Different IP has independent bucket
        assert_eq!(rl.check_at(&cfg, "5.6.7.8", 1000), RateLimitOutcome::Allowed);
    }

    #[test]
    fn sharded_rate_limiter_handles_concurrent_multi_thread_burst() {
        use std::sync::Arc;
        let cfg = Arc::new(RateLimitCfg {
            enabled: true,
            requests_per_second: 1.0,
            burst: 5,
            exempt_allowlisted: true,
            max_buckets: 4096,
            ..Default::default()
        });
        let rl = Arc::new(RateLimiter::new());
        let mut handles = Vec::new();
        for t in 0..8 {
            let rl_c = rl.clone();
            let cfg_c = cfg.clone();
            handles.push(std::thread::spawn(move || {
                let ip = format!("198.51.100.{t}");
                let mut allowed = 0usize;
                for _ in 0..10 {
                    if rl_c.check_at(&cfg_c, &ip, 10_000) == RateLimitOutcome::Allowed {
                        allowed += 1;
                    }
                }
                allowed
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), 5);
        }
    }
}
