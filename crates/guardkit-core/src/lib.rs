#![forbid(unsafe_code)]

//! guardkit-core - portable detection core + traplib (no I/O, no runtime deps).
//! Contract shared with python/node ports: inspect(ctx) -> Verdict; action matrix
//! allow|warn|tarpit|challenge|trap|block. Traps injected by adapters.

pub mod allowlist;
pub mod classifier;
pub mod config;
pub mod consent;
pub mod h2fp;
pub mod ja4;
pub mod ja4h;
pub mod labyrinth;
pub mod llm;
pub mod mandate;
pub mod manifest;
pub mod mcp;
pub mod mcp_oauth;
pub mod obs;
pub mod paywall;
pub mod policy_dsl;
pub mod ratelimit;
pub mod stats;
pub mod store;
pub mod stream_inject;
pub mod threat_feed;
pub mod traplib;
pub mod verifier;
pub mod watermark;
pub mod web_bot_auth;

mod gateways;
mod inspect;
#[cfg(test)]
mod tests;

pub use config::*;
pub use stats::*;
pub use inspect::{is_recon_probe_path, BeaconTelemetry, StateLoadOutcome};
pub use store::*;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};


pub(crate) const MAX_TRACKED_JA4: usize = 256;
pub(crate) const POW_GRACE_SECONDS: u64 = 30 * 86400;

// ---- helpers (exported for adapters: canary/probe/pow use them) ----
pub fn sha256hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// Standard RFC 2104 HMAC-SHA256 returning lowercase 64-char hex.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Compute the memory-hard Proof-of-Work digest for `(token, nonce)` with scratchpad size `memory_kib`.
///
/// - When `memory_kib == 0`, computes classic `sha256(token + nonce)`.
/// - When `memory_kib > 0`, expands a token-seeded `u32` scratchpad (`16..=4096` KiB, rounded up
///   to a power-of-two word count) and executes 32 data-dependent random lookups per nonce before
///   hashing `token + nonce + mix_hex` with SHA-256. Bit-exact with the browser JS & Python solvers.
pub fn pow_digest(token: &str, nonce: &str, memory_kib: u32) -> String {
    if memory_kib == 0 {
        return sha256hex(&format!("{token}{nonce}"));
    }
    let clamped = memory_kib.clamp(16, 4096) as usize;
    let words = (clamped * 256).next_power_of_two();
    let mask = words - 1;
    let seed_hex = sha256hex(token);
    let s0 = u32::from_str_radix(&seed_hex[0..8], 16).unwrap_or(0);
    let s1 = u32::from_str_radix(&seed_hex[8..16], 16).unwrap_or(0);

    let mut pad = vec![0u32; words];
    let mut x = s0 ^ 0x9e37_79b9;
    let mut y = s1 ^ 0x85eb_ca6b;
    for slot in &mut pad {
        x = x.wrapping_add(0x6d2b_79f5);
        let mut t = x;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        y = y.wrapping_mul(0x27d4_eb2d) ^ (t ^ (t >> 14));
        *slot = y;
    }

    let mut acc0: u32 = s0 ^ 0x811c_9dc5;
    let mut acc1: u32 = s1 ^ 0x0100_0193;
    for &b in nonce.as_bytes() {
        acc0 = (acc0 ^ (b as u32)).wrapping_mul(0x0100_0193);
        acc1 = (acc1.wrapping_add(b as u32)).wrapping_mul(0x9e37_79b1);
    }
    for _ in 0..32 {
        let v = pad[((acc0 ^ acc1) as usize) & mask];
        acc0 = acc0.rotate_left(5).wrapping_add(v) ^ acc1;
        acc1 = acc1.wrapping_mul(0x27d4_eb2d).wrapping_add(v ^ 0xa5a5_5a5a);
    }
    sha256hex(&format!("{token}{nonce}{acc0:08x}{acc1:08x}"))
}

/// Fast solver helper for tests & CLI tools: reuses the token scratchpad once across nonces.
pub fn pow_solve(token: &str, difficulty: u32, memory_kib: u32, max_iters: u32) -> Option<String> {
    let target = "0".repeat(difficulty as usize);
    if memory_kib == 0 {
        for i in 0..=max_iters {
            let n = format!("{i:x}");
            if sha256hex(&format!("{token}{n}")).starts_with(&target) {
                return Some(n);
            }
        }
        return None;
    }
    let clamped = memory_kib.clamp(16, 4096) as usize;
    let words = (clamped * 256).next_power_of_two();
    let mask = words - 1;
    let seed_hex = sha256hex(token);
    let s0 = u32::from_str_radix(&seed_hex[0..8], 16).unwrap_or(0);
    let s1 = u32::from_str_radix(&seed_hex[8..16], 16).unwrap_or(0);

    let mut pad = vec![0u32; words];
    let mut x = s0 ^ 0x9e37_79b9;
    let mut y = s1 ^ 0x85eb_ca6b;
    for slot in &mut pad {
        x = x.wrapping_add(0x6d2b_79f5);
        let mut t = x;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        y = y.wrapping_mul(0x27d4_eb2d) ^ (t ^ (t >> 14));
        *slot = y;
    }

    for i in 0..=max_iters {
        let n = format!("{i:x}");
        let mut acc0: u32 = s0 ^ 0x811c_9dc5;
        let mut acc1: u32 = s1 ^ 0x0100_0193;
        for &b in n.as_bytes() {
            acc0 = (acc0 ^ (b as u32)).wrapping_mul(0x0100_0193);
            acc1 = (acc1.wrapping_add(b as u32)).wrapping_mul(0x9e37_79b1);
        }
        for _ in 0..32 {
            let v = pad[((acc0 ^ acc1) as usize) & mask];
            acc0 = acc0.rotate_left(5).wrapping_add(v) ^ acc1;
            acc1 = acc1.wrapping_mul(0x27d4_eb2d).wrapping_add(v ^ 0xa5a5_5a5a);
        }
        if sha256hex(&format!("{token}{n}{acc0:08x}{acc1:08x}")).starts_with(&target) {
            return Some(n);
        }
    }
    None
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn random_hex(bytes: usize) -> String {
    (0..bytes)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

#[derive(Clone, Debug)]
pub struct Signal {
    pub name: &'static str,
    pub weight: u32,
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub score: u32,
    pub action: &'static str,
    pub signals: Vec<Signal>,
    pub session_id: String,
    pub ja4: Option<String>,
    pub ja4h: Option<String>,
    /// Observation channels unavailable for this request (honest uncertainty per Pixel methodology).
    pub unknowns: Vec<&'static str>,
    /// Verified Ed25519 mandate ID when request was authorized via an agent mandate.
    pub mandate_id: Option<String>,
}

/// Request context handed to inspect(). Adapters fill what they know.
pub struct Ctx<'a> {
    pub headers: &'a HashMap<String, String>,
    pub method: &'a str,
    pub ua: &'a str,
    pub ip: &'a str,
    pub session: Option<&'a str>,
    pub ja3_browser: Option<bool>,
    pub ja4: Option<&'a str>,
    pub ja4h: Option<&'a str>,
    pub path: Option<&'a str>,
}

#[cfg(feature = "ml-classifier")]
fn try_load_classifier_model(
    cfg: &classifier::ClassifierCfg,
) -> Result<(classifier::BehavioralModel, String), String> {
    if let Some(ref p) = cfg.model_path {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| format!("failed to read classifier model '{p}': {e}"))?;
        let m: classifier::BehavioralModel = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid classifier model JSON '{p}': {e}"))?;
        m.validate()
            .map_err(|e| format!("invalid classifier model '{p}': {e}"))?;
        Ok((m, format!("file:{p}")))
    } else if cfg.enabled {
        Ok((
            classifier::BehavioralModel::builtin_default(),
            "builtin_default".to_string(),
        ))
    } else {
        Ok((
            classifier::BehavioralModel::builtin_default(),
            "disabled".to_string(),
        ))
    }
}

/// Immutable, atomically-published runtime bundle pairing active `Config`, monotonic `version`,
/// and (when compiled with `--features ml-classifier`) the exact loaded model matching that config.
pub struct RuntimeBundle {
    pub version: u64,
    pub cfg: Arc<Config>,
    #[cfg(feature = "ml-classifier")]
    pub classifier_model: Arc<classifier::BehavioralModel>,
    pub model_source: String,
}

/// Metadata returned on successful atomic `try_reload_config`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ReloadOutcome {
    pub config_version: u64,
    pub model_source: String,
}

type StateDegradedInfo = (String, Option<String>);

#[derive(Default)]
struct FpGuardState {
    window: VecDeque<bool>,
    enforced_count: usize,
    tripped_until_s: u64,
}

/// Shared guard core. Internally holds `Arc<RwLock<Arc<RuntimeBundle>>>` (for atomic live
/// hot-reload of config + model together) plus synchronized stores, so `GuardCore` itself is
/// cheaply `Clone + Send + Sync`.
#[derive(Clone)]
pub struct GuardCore {
    runtime: Arc<RwLock<Arc<RuntimeBundle>>>,
    pub store: Arc<Mutex<Store>>,
    pub sessions: Arc<ShardedSessions>,
    pub mandates: Arc<Mutex<mandate::MandateEngine>>,
    audit: Arc<mandate::AuditPipeline>,
    pub web_bot_auth: Arc<Mutex<web_bot_auth::WebBotRegistry>>,
    pub paywall: Arc<Mutex<paywall::PaywallEngine>>,
    pub mcp: Arc<Mutex<mcp::McpInspector>>,
    pub llm: Arc<Mutex<llm::LlmInspector>>,
    pub manifest: Arc<Mutex<manifest::ManifestStore>>,
    pub traces: Arc<Mutex<obs::TraceBuffer>>,
    pub rate_limiter: Arc<ratelimit::RateLimiter>,
    pub threat_feed: Arc<RwLock<threat_feed::ThreatFeedStore>>,
    fp_guard_state: Arc<Mutex<FpGuardState>>,
    state_file: Arc<RwLock<Option<PathBuf>>>,
    state_save_lock: Arc<Mutex<()>>,
    state_degraded: Arc<AtomicBool>,
    state_degraded_info: Arc<Mutex<Option<StateDegradedInfo>>>,
    active_delay_slots: Arc<AtomicUsize>,
    feature_export_lock: Arc<Mutex<()>>,
    billing_dirty_rev: Arc<AtomicU64>,
    instance_id: String,
    started_at_s: u64,
    config_changed_at_s: Arc<AtomicU64>,
}

impl GuardCore {
    pub fn new(cfg: Option<Config>) -> Self {
        let c = cfg.unwrap_or_default();
        let m_eng = Arc::new(Mutex::new(mandate::MandateEngine::new(&c.mandates)));
        let audit = Arc::new(mandate::AuditPipeline::spawn(
            m_eng.clone(),
            c.mandates.audit_file.clone(),
        ));
        let wba = web_bot_auth::WebBotRegistry::new(&c.web_bot_auth);
        let max_traces = c.obs.max_traces;
        let mut tf_store = threat_feed::ThreatFeedStore::new();
        if let Some(ref p) = c.threat_feed.path {
            if let Ok(raw) = std::fs::read_to_string(p) {
                if let Ok(signed) = serde_json::from_str::<threat_feed::SignedThreatFeed>(&raw) {
                    let _ = tf_store.load_signed(signed, &c.threat_feed);
                }
            }
        }
        #[cfg(feature = "ml-classifier")]
        let (ml_model, model_source) = match try_load_classifier_model(&c.classifier) {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("warning: {err}; starting with classifier disabled until valid reload");
                (
                    classifier::BehavioralModel::builtin_default(),
                    format!("error:{err}"),
                )
            }
        };
        #[cfg(not(feature = "ml-classifier"))]
        let model_source = "not_compiled".to_string();

        let manifest_store = manifest::ManifestStore::new(&c.manifest, &c.paywall);
        let bundle = Arc::new(RuntimeBundle {
            version: 1,
            cfg: Arc::new(c),
            #[cfg(feature = "ml-classifier")]
            classifier_model: Arc::new(ml_model),
            model_source,
        });
        let started_at_s = now_s();
        let core = Self {
            runtime: Arc::new(RwLock::new(bundle)),
            store: Arc::new(Mutex::new(Store::default())),
            sessions: Arc::new(ShardedSessions::new()),
            mandates: m_eng,
            audit,
            web_bot_auth: Arc::new(Mutex::new(wba)),
            paywall: Arc::new(Mutex::new(paywall::PaywallEngine::new())),
            mcp: Arc::new(Mutex::new(mcp::McpInspector::new())),
            llm: Arc::new(Mutex::new(llm::LlmInspector::new())),
            manifest: Arc::new(Mutex::new(manifest_store)),
            traces: Arc::new(Mutex::new(obs::TraceBuffer::new(max_traces))),
            rate_limiter: Arc::new(ratelimit::RateLimiter::new()),
            threat_feed: Arc::new(RwLock::new(tf_store)),
            fp_guard_state: Arc::new(Mutex::new(FpGuardState::default())),
            state_file: Arc::new(RwLock::new(None)),
            state_save_lock: Arc::new(Mutex::new(())),
            state_degraded: Arc::new(AtomicBool::new(false)),
            state_degraded_info: Arc::new(Mutex::new(None)),
            active_delay_slots: Arc::new(AtomicUsize::new(0)),
            feature_export_lock: Arc::new(Mutex::new(())),
            billing_dirty_rev: Arc::new(AtomicU64::new(0)),
            instance_id: random_hex(16),
            started_at_s,
            config_changed_at_s: Arc::new(AtomicU64::new(started_at_s)),
        };
        if core.config().manifest.enabled {
            match core.publish_manifest_if_enabled() {
                Ok(Some(_)) => core.lock_manifest().mark_boot_auto_published(),
                Ok(None) => {}
                Err(e) => eprintln!("warning: initial manifest publish failed: {e}"),
            }
        }
        core
    }

    /// Unique ephemeral identifier for this `GuardCore` process instance.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Returns `true` when the FP circuit-breaker is currently tripped within its cooldown window.
    pub fn is_fp_guard_tripped(&self) -> bool {
        let now = now_s();
        self.fp_guard_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tripped_until_s
            > now
    }

    /// Returns `true` when `fp_guard.auto_shadow` is enabled and the circuit-breaker is actively tripped.
    pub fn is_fp_guard_shadow_active(&self) -> bool {
        let cfg = self.config();
        cfg.fp_guard.enabled && cfg.fp_guard.auto_shadow && self.is_fp_guard_tripped()
    }

    /// Submit an audit row to the off-hot-path Ed25519 signing & append-only file worker.
    #[allow(clippy::too_many_arguments)]
    fn enqueue_audit(
        &self,
        kind: &str,
        sid: &str,
        method: &str,
        path: &str,
        score: u32,
        action: &str,
        signals: Vec<String>,
        mandate_id: Option<String>,
        reason: Option<String>,
    ) {
        self.audit.enqueue(mandate::AuditJob {
            kind: kind.to_string(),
            sid: sid.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            score,
            action: action.to_string(),
            signals,
            mandate_id,
            reason,
        });
    }

    /// Wait until all previously enqueued audit events are cryptographically signed and flushed.
    pub fn flush_audit(&self) {
        self.audit.flush();
    }

    /// Configure or rotate the append-only NDJSON audit log file at runtime.
    pub fn set_audit_file(&self, path: Option<String>) {
        self.audit.set_audit_file(path);
    }

    /// Number of audit jobs dropped due to bounded queue saturation.
    pub fn audit_dropped_count(&self) -> u64 {
        self.audit.dropped_count()
    }

    /// Evaluate the per-IP token-bucket rate limiter BEFORE expensive crypto / scoring.
    pub fn check_rate_limit(
        &self,
        ip: &str,
        path: Option<&str>,
        ua: &str,
    ) -> ratelimit::RateLimitOutcome {
        let cfg = self.config();
        if !cfg.rate_limit.enabled {
            return ratelimit::RateLimitOutcome::Allowed;
        }
        if cfg.rate_limit.exempt_allowlisted && cfg.allowlist.is_allowed(ip, path, ua) {
            return ratelimit::RateLimitOutcome::Allowed;
        }
        let out = self.rate_limiter.check(&cfg.rate_limit, ip);
        if matches!(out, ratelimit::RateLimitOutcome::Limited { .. }) {
            let mut g = self.lock();
            g.stats.rate_limited_total += 1;
            *g.stats.actions.entry("rate_limited".to_string()).or_insert(0) += 1;
        }
        out
    }

    /// Atomically snapshot active `Config`, version, and loaded classifier model together.
    pub fn runtime_snapshot(&self) -> Arc<RuntimeBundle> {
        self.runtime
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Snapshot the active `Config` (lock-free clone of inner `Arc<Config>`).
    pub fn config(&self) -> Arc<Config> {
        self.runtime_snapshot().cfg.clone()
    }

    /// Active monotonic runtime bundle version (incremented on every successful reload).
    pub fn config_version(&self) -> u64 {
        self.runtime_snapshot().version
    }

    /// Human-readable identifier of the currently active classifier model source.
    pub fn model_source(&self) -> String {
        self.runtime_snapshot().model_source.clone()
    }

    pub fn record_ingress_accepted(&self) {
        self.lock().stats.ingress_connections_accepted += 1;
    }

    pub fn record_ingress_rejected_max_connections(&self) {
        self.lock().stats.ingress_rejected_max_connections += 1;
    }

    pub fn record_ingress_rejected_per_ip(&self) {
        self.lock().stats.ingress_rejected_per_ip_limit += 1;
    }

    pub fn record_request_completed(&self) {
        self.lock().stats.requests_completed_total += 1;
    }

    pub fn record_upstream_error(&self) {
        self.lock().stats.upstream_errors_total += 1;
    }

    pub fn is_state_degraded(&self) -> bool {
        self.state_degraded.load(Ordering::Acquire)
    }

    pub fn state_degraded_info(&self) -> Option<(String, Option<String>)> {
        self.state_degraded_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn mark_state_degraded(&self, error: String, backup_path: Option<String>) {
        *self
            .state_degraded_info
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((error, backup_path));
        self.state_degraded.store(true, Ordering::Release);
    }

    pub fn clear_state_degraded(&self) {
        *self
            .state_degraded_info
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.state_degraded.store(false, Ordering::Release);
    }

    pub fn record_delay_assigned(&self) {
        self.lock().stats.delay_assigned_total += 1;
    }

    pub fn record_delay_applied(&self) {
        self.lock().stats.delay_applied_total += 1;
    }

    pub fn record_delay_completed(&self) {
        self.lock().stats.delay_completed_total += 1;
    }

    pub fn record_delay_skipped_capacity(&self) {
        self.lock().stats.delay_skipped_capacity_total += 1;
    }

    pub fn inc_active_delay_slots(&self) {
        self.active_delay_slots.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_delay_slots(&self) {
        let mut cur = self.active_delay_slots.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(1);
            match self.active_delay_slots.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Configure the `--state-file` path so billing credit grants can synchronously fsync
    /// state to disk before returning HTTP 200.
    pub fn set_state_file(&self, path: Option<PathBuf>) {
        *self.state_file.write().unwrap_or_else(|e| e.into_inner()) = path;
    }

    /// Return the configured `--state-file` path, if any.
    pub fn state_file_path(&self) -> Option<PathBuf> {
        self.state_file
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return `true` when `--state-file` persistence is configured.
    pub fn has_state_file(&self) -> bool {
        self.state_file_path().is_some()
    }

    /// Remove the persistent `<state>.degraded.json` marker if `--state-file` is configured.
    pub fn clear_state_degraded_marker_if_configured(&self) -> std::io::Result<()> {
        if let Some(p) = self.state_file_path() {
            let marker = Self::state_degraded_marker_path(&p);
            match std::fs::remove_file(marker) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        }
    }

    /// Monotonic counter bumped whenever prepaid paywall credit balances change.
    pub fn billing_dirty_rev(&self) -> u64 {
        self.billing_dirty_rev.load(Ordering::Relaxed)
    }

    /// Mark prepaid billing state dirty so background persistence flushes promptly.
    pub fn mark_billing_dirty(&self) {
        self.billing_dirty_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// Synchronously fsync & rename the configured `--state-file` (if any), returning `Ok(true)`
    /// when a file was written and `Ok(false)` when no state file is configured.
    pub fn flush_state_if_configured(&self) -> std::io::Result<bool> {
        let path_opt = self
            .state_file
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(p) = path_opt {
            self.save_state_file(&p)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Validate and atomically hot-reload `Config` + classifier model as a single immutable bundle.
    /// On any validation or model-loading error, the previous active bundle stays untouched.
    pub fn try_reload_config(&self, new_cfg: Config) -> Result<ReloadOutcome, String> {
        new_cfg.validate()?;
        #[cfg(feature = "ml-classifier")]
        let (loaded_model, model_source) = try_load_classifier_model(&new_cfg.classifier)?;
        #[cfg(not(feature = "ml-classifier"))]
        let model_source = {
            if new_cfg.classifier.enabled && new_cfg.classifier.model_path.is_some() {
                return Err(
                    "classifier.enabled with model_path requires building with --features ml-classifier"
                        .to_string(),
                );
            }
            "not_compiled".to_string()
        };

        // Validate explicitly configured threat_feed.path BEFORE mutating any runtime state.
        let staged_threat_feed: Option<threat_feed::SignedThreatFeed> =
            if let Some(ref p) = new_cfg.threat_feed.path {
                let trimmed = p.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let raw = std::fs::read_to_string(trimmed).map_err(|e| {
                        format!("failed to read threat_feed.path '{trimmed}': {e}")
                    })?;
                    let signed: threat_feed::SignedThreatFeed = serde_json::from_str(&raw)
                        .map_err(|e| format!("invalid threat_feed JSON '{trimmed}': {e}"))?;
                    self.threat_feed
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .validate_signed(&signed, &new_cfg.threat_feed)
                        .map_err(|reason| format!("invalid threat_feed '{trimmed}': {reason}"))?;
                    Some(signed)
                }
            } else {
                None
            };

        {
            let mut m = self.lock_mandates();
            m.set_max_rows(new_cfg.mandates.max_audit_rows);
            for sm in &new_cfg.mandates.preloaded {
                let _ = m.register_mandate(sm.clone(), &new_cfg.mandates.trusted_owners);
            }
        }
        if new_cfg.mandates.audit_file.is_some() {
            self.audit.set_audit_file(new_cfg.mandates.audit_file.clone());
        }
        {
            let mut w = self.lock_web_bot_auth();
            w.sync_static_keys(&new_cfg.web_bot_auth.trusted_keys);
        }
        if let Some(signed) = staged_threat_feed {
            self.threat_feed
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .load_signed(signed, &new_cfg.threat_feed)
                .map_err(|reason| format!("failed to activate threat_feed: {reason}"))?;
        }
        let manifest_sync_cfg = (new_cfg.manifest.clone(), new_cfg.paywall.clone());
        let new_max_traces = new_cfg.obs.max_traces;
        let mut guard = self.runtime.write().unwrap_or_else(|e| e.into_inner());
        let next_ver = guard.version.saturating_add(1);
        *guard = Arc::new(RuntimeBundle {
            version: next_ver,
            cfg: Arc::new(new_cfg),
            #[cfg(feature = "ml-classifier")]
            classifier_model: Arc::new(loaded_model),
            model_source: model_source.clone(),
        });
        drop(guard);
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_max_rows(new_max_traces);
        self.config_changed_at_s.store(now_s(), Ordering::Relaxed);
        self.lock_manifest()
            .sync_config(&manifest_sync_cfg.0, &manifest_sync_cfg.1);
        if manifest_sync_cfg.0.enabled {
            let cfg_now = self.config();
            let catalogs = self.lock_mcp().list_catalogs();
            let needs_publish = {
                let ms = self.lock_manifest();
                ms.current().is_none() || !ms.matches_runtime_state(&cfg_now, &catalogs)
            };
            if needs_publish {
                let _ = self.lock_manifest().publish_from_state(&cfg_now, &catalogs);
            }
        }
        Ok(ReloadOutcome {
            config_version: next_ver,
            model_source,
        })
    }

    /// Hot-reload `Config` at runtime (infallible wrapper preserving previous bundle on error).
    pub fn reload_config(&self, new_cfg: Config) {
        let _ = self.try_reload_config(new_cfg);
    }

    /// Verify and atomically activate a signed Ed25519 threat feed at runtime (`POST /feed`).
    pub fn load_threat_feed(
        &self,
        signed: threat_feed::SignedThreatFeed,
    ) -> Result<usize, &'static str> {
        let cfg = self.config();
        let count = self
            .threat_feed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .load_signed(signed, &cfg.threat_feed)?;
        Ok(count)
    }

    /// Summary metadata for the currently active threat feed (`GET /feed`).
    pub fn threat_feed_summary(&self) -> serde_json::Value {
        self.threat_feed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_summary()
    }

    /// Record HTML injection eligibility and actual trap/beacon injection for coverage metrics.
    pub fn record_html_response(&self, injectable: bool, trap_injected: bool) {
        if !injectable && !trap_injected {
            return;
        }
        let mut g = self.lock();
        if injectable {
            g.stats.html_responses_injectable_total += 1;
        }
        if trap_injected {
            g.stats.js_trap_pages_injected_total += 1;
        }
    }

    /// Record a request trace in the in-memory ring buffer and optionally emit JSON log to stdout.
    pub fn record_trace(&self, rec: obs::TraceRecord) {
        if !rec.core_decision.is_empty() {
            let mut g = self.lock();
            *g.stats
                .stage_core_decisions
                .entry(rec.core_decision.clone())
                .or_insert(0) += 1;
            if !rec.policy_action.is_empty() {
                *g.stats
                    .stage_policy_actions
                    .entry(rec.policy_action.clone())
                    .or_insert(0) += 1;
            }
            if !rec.enforced_action.is_empty() {
                *g.stats
                    .stage_enforced_actions
                    .entry(rec.enforced_action.clone())
                    .or_insert(0) += 1;
            }
            if !rec.enforcement_source.is_empty() {
                *g.stats
                    .stage_enforcement_sources
                    .entry(rec.enforcement_source.clone())
                    .or_insert(0) += 1;
            }
            if !rec.upstream_status_class.is_empty() {
                *g.stats
                    .stage_upstream_status_classes
                    .entry(rec.upstream_status_class.clone())
                    .or_insert(0) += 1;
            }
            if rec.shadow_mode {
                g.stats.stage_shadow_requests_total += 1;
                if rec.enforcement_source == "rate_limit" {
                    g.stats.stage_shadow_rate_limited_enforced_total += 1;
                }
            }
        }
        let cfg = self.config();
        if cfg.obs.json_logs {
            println!("{}", obs::format_json_log(&rec));
        }
        let enqueue_otlp = cfg
            .obs
            .otlp_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_with_otlp(rec, cfg.obs.max_traces, enqueue_otlp);
    }

    /// Drain up to `max_batch` pending traces queued for OTLP export.
    pub fn drain_otlp_traces(&self, max_batch: usize) -> Vec<obs::TraceRecord> {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_otlp(max_batch)
    }

    /// Re-queue a failed retryable OTLP trace batch at the front of the queue (bounded; drops
    /// oldest excess entries and increments `traces_dropped_otlp_total`).
    pub fn requeue_otlp_traces(&self, batch: Vec<obs::TraceRecord>) {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requeue_otlp_front(batch);
    }

    /// Record traces permanently dropped during OTLP export (e.g. non-retryable 4xx rejection).
    pub fn record_otlp_traces_dropped(&self, count: u64) {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_otlp_dropped(count);
    }

    /// Number of traces currently waiting in the OTLP export queue.
    pub fn pending_otlp_traces_len(&self) -> usize {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_otlp_len()
    }

    /// Increment the counter for failed OTLP metrics exports.
    pub fn record_otlp_metrics_error(&self) {
        let mut g = self.lock();
        g.stats.otlp_metrics_export_errors_total =
            g.stats.otlp_metrics_export_errors_total.saturating_add(1);
    }

    /// Query recent traces with optional filters.
    pub fn query_traces(
        &self,
        limit: usize,
        action: Option<&str>,
        min_score: Option<u32>,
        trace_id: Option<&str>,
    ) -> Vec<obs::TraceRecord> {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .query(limit, action, min_score, trace_id)
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_mandates(&self) -> std::sync::MutexGuard<'_, mandate::MandateEngine> {
        self.mandates.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_web_bot_auth(&self) -> std::sync::MutexGuard<'_, web_bot_auth::WebBotRegistry> {
        self.web_bot_auth.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_paywall(&self) -> std::sync::MutexGuard<'_, paywall::PaywallEngine> {
        self.paywall.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_mcp(&self) -> std::sync::MutexGuard<'_, mcp::McpInspector> {
        self.mcp.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_llm(&self) -> std::sync::MutexGuard<'_, llm::LlmInspector> {
        self.llm.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_manifest(&self) -> std::sync::MutexGuard<'_, manifest::ManifestStore> {
        self.manifest.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Publish a new signed publisher manifest revision strictly from approved runtime state
    /// when `manifest.enabled` is true.
    pub fn publish_manifest_if_enabled(
        &self,
    ) -> Result<Option<manifest::SignedPublisherManifest>, String> {
        let cfg = self.config();
        if !cfg.manifest.enabled {
            return Ok(None);
        }
        let catalogs = self.lock_mcp().list_catalogs();
        let signed = self.lock_manifest().publish_from_state(&cfg, &catalogs)?;
        Ok(Some(signed))
    }

}
