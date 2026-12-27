//! guardkit-core - portable detection core + traplib (no I/O, no runtime deps).
//! Contract shared with python/node ports: inspect(ctx) -> Verdict; action matrix
//! allow|warn|tarpit|challenge|trap|block. Traps injected by adapters.

pub mod allowlist;
pub mod classifier;
pub mod config;
pub mod consent;
pub mod ja4;
pub mod ja4h;
pub mod labyrinth;
pub mod llm;
pub mod mandate;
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
pub mod watermark;
pub mod web_bot_auth;

pub use config::*;
pub use stats::*;
pub use store::*;

use rand::Rng;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use store::{push_bounded, record_hit_bounded, MAX_TOKENS_PER_SESSION, MAX_TS_PER_SESSION};

const MAX_TRACKED_JA4: usize = 256;
const POW_GRACE_SECONDS: u64 = 30 * 86400;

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

const UA_PATTERNS: &[&str] = &[
    "headless",
    "phantomjs",
    "curl/",
    "python-requests",
    "go-http",
    "libwww",
    "bot",
    "httpie",
    "wget/",
    "nuclei",
    "ffuf",
    "feroxbuster",
    "dirsearch",
    "sqlmap",
    "nikto",
    "wpscan",
    "gobuster",
    "zgrab",
    "httpx",
    "wapiti",
    "dirb",
    "acunetix",
    "nessus",
    "masscan",
];

/// High-confidence vulnerability scanner / fuzzer paths (ffuf, nuclei, wpscan, dirsearch, CT scanners).
const RECON_PROBE_PREFIXES: &[&str] = &[
    "/.env",
    "/.git/",
    "/.git",
    "/.svn/",
    "/.hg/",
    "/.aws/",
    "/.ssh/",
    "/wp-login.php",
    "/wp-admin",
    "/wp-includes/",
    "/xmlrpc.php",
    "/phpinfo.php",
    "/phpmyadmin",
    "/etc/passwd",
    "/actuator/env",
    "/actuator/heapdump",
    "/server-status",
    "/cgi-bin/",
    "/wlwmanifest.xml",
];

/// Returns true when a normalized path targets a classic credential/CMS/config recon probe.
pub fn is_recon_probe_path(path: &str) -> bool {
    let norm = obs::normalize_path(path).to_ascii_lowercase();
    RECON_PROBE_PREFIXES.iter().any(|p| {
        if p.ends_with('/') {
            norm.starts_with(p)
        } else {
            norm == *p
                || norm.starts_with(&format!("{p}."))
                || norm.starts_with(&format!("{p}/"))
                || norm.ends_with(p)
        }
    })
}

fn deserialize_opt_u64_nonneg<'de, D>(de: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<i64>::deserialize(de)?;
    Ok(opt.and_then(|v| if v >= 0 { Some(v as u64) } else { None }))
}

fn deserialize_opt_u32_nonneg<'de, D>(de: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<i64>::deserialize(de)?;
    Ok(opt.and_then(|v| u32::try_from(v).ok()))
}

/// Behavioral telemetry sent by the JS beacon shim to detect headless / automated browsers
/// and cross-check client elapsed/rAF timing against independent server clocks.
///
/// Missing fields, JSON `null`, and negative sentinels (e.g. `-1` when an API is unavailable)
/// decode to `None` (unobserved), strictly distinct from an explicitly measured `Some(0)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BeaconTelemetry {
    pub webdriver: bool,
    pub headless_env: bool,
    pub empty_plugins: bool,
    pub zero_screen: bool,
    /// Client-measured elapsed milliseconds across rAF frames (`performance.now()`).
    pub client_elapsed_ms: Option<u64>,
    /// Number of `requestAnimationFrame` ticks observed during measurement.
    pub raf_frames: Option<u32>,
    /// True when `document.hidden === true` (exempts rAF throttling from false positives).
    pub tab_hidden: bool,
    /// True when at least one JS environment field (`wd`/`hl`/`pl`/`zs`) was explicitly present
    /// in the deserialized JSON payload (distinguishes `{"wd":false}` from `{"rf":2}`).
    pub env_fields_present: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct BeaconTelemetryWire {
    #[serde(alias = "wd")]
    webdriver: Option<bool>,
    #[serde(alias = "hl")]
    headless_env: Option<bool>,
    #[serde(alias = "pl")]
    empty_plugins: Option<bool>,
    #[serde(alias = "zs")]
    zero_screen: Option<bool>,
    #[serde(alias = "el", deserialize_with = "deserialize_opt_u64_nonneg")]
    client_elapsed_ms: Option<u64>,
    #[serde(alias = "rf", deserialize_with = "deserialize_opt_u32_nonneg")]
    raf_frames: Option<u32>,
    #[serde(alias = "hd")]
    tab_hidden: bool,
}

impl<'de> Deserialize<'de> for BeaconTelemetry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = BeaconTelemetryWire::deserialize(deserializer)?;
        let env_fields_present = wire.webdriver.is_some()
            || wire.headless_env.is_some()
            || wire.empty_plugins.is_some()
            || wire.zero_screen.is_some();
        Ok(Self {
            webdriver: wire.webdriver.unwrap_or(false),
            headless_env: wire.headless_env.unwrap_or(false),
            empty_plugins: wire.empty_plugins.unwrap_or(false),
            zero_screen: wire.zero_screen.unwrap_or(false),
            client_elapsed_ms: wire.client_elapsed_ms,
            raf_frames: wire.raf_frames,
            tab_hidden: wire.tab_hidden,
            env_fields_present,
        })
    }
}

impl BeaconTelemetry {
    /// Returns true when JS environment fields (`wd`/`hl`/`pl`/`zs`) were explicitly measured.
    pub fn has_env_measurements(&self) -> bool {
        self.env_fields_present
            || self.webdriver
            || self.headless_env
            || self.empty_plugins
            || self.zero_screen
    }

    /// Returns true when JS clock/rAF fields (`el` or `rf`) were explicitly measured.
    pub fn has_clock_measurements(&self) -> bool {
        self.client_elapsed_ms.is_some() || self.raf_frames.is_some()
    }

    /// Returns true when the telemetry payload carries at least one concrete measurement
    /// (distinguishing real JS observations from an empty `{}` JSON object).
    pub fn has_measurements(&self) -> bool {
        self.has_clock_measurements() || self.has_env_measurements()
    }

    /// Returns true when the JS environment exhibits strong headless/automation signals.
    pub fn is_automated(&self) -> bool {
        self.webdriver || self.zero_screen || (self.headless_env && self.empty_plugins)
    }

    /// Two-channel clock/render contradiction check against server-measured elapsed ms.
    /// Respects `tab_hidden` so background tabs are never falsely flagged.
    pub fn has_clock_contradiction(&self, server_elapsed_ms: Option<u64>) -> bool {
        if self.tab_hidden {
            return false;
        }
        if let (Some(client_ms), Some(server_ms)) = (self.client_elapsed_ms, server_elapsed_ms) {
            if client_ms > server_ms.saturating_add(5000) {
                return true;
            }
        }
        self.raf_frames == Some(0) && self.client_elapsed_ms.unwrap_or(0) >= 200
    }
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
    pub traces: Arc<Mutex<obs::TraceBuffer>>,
    pub rate_limiter: Arc<ratelimit::RateLimiter>,
    pub threat_feed: Arc<RwLock<threat_feed::ThreatFeedStore>>,
    fp_guard_state: Arc<Mutex<FpGuardState>>,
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

        let bundle = Arc::new(RuntimeBundle {
            version: 1,
            cfg: Arc::new(c),
            #[cfg(feature = "ml-classifier")]
            classifier_model: Arc::new(ml_model),
            model_source,
        });
        Self {
            runtime: Arc::new(RwLock::new(bundle)),
            store: Arc::new(Mutex::new(Store::default())),
            sessions: Arc::new(ShardedSessions::new()),
            mandates: m_eng,
            audit,
            web_bot_auth: Arc::new(Mutex::new(wba)),
            paywall: Arc::new(Mutex::new(paywall::PaywallEngine::new())),
            mcp: Arc::new(Mutex::new(mcp::McpInspector::new())),
            llm: Arc::new(Mutex::new(llm::LlmInspector::new())),
            traces: Arc::new(Mutex::new(obs::TraceBuffer::new(max_traces))),
            rate_limiter: Arc::new(ratelimit::RateLimiter::new()),
            threat_feed: Arc::new(RwLock::new(tf_store)),
            fp_guard_state: Arc::new(Mutex::new(FpGuardState::default())),
        }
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

    /// Validate and atomically hot-reload `Config` + classifier model as a single immutable bundle.
    /// On any validation or model-loading error, the previous active bundle stays untouched.
    pub fn try_reload_config(&self, new_cfg: Config) -> Result<ReloadOutcome, String> {
        let errs = policy_dsl::validate_policies(&new_cfg.policies);
        if !errs.is_empty() {
            return Err(format!("invalid policies: {}", errs.join("; ")));
        }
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
        if let Some(ref p) = new_cfg.threat_feed.path {
            if let Ok(raw) = std::fs::read_to_string(p) {
                if let Ok(signed) = serde_json::from_str::<threat_feed::SignedThreatFeed>(&raw) {
                    let _ = self
                        .threat_feed
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .load_signed(signed, &new_cfg.threat_feed);
                }
            }
        }
        let mut guard = self.runtime.write().unwrap_or_else(|e| e.into_inner());
        let next_ver = guard.version.saturating_add(1);
        *guard = Arc::new(RuntimeBundle {
            version: next_ver,
            cfg: Arc::new(new_cfg),
            #[cfg(feature = "ml-classifier")]
            classifier_model: Arc::new(loaded_model),
            model_source: model_source.clone(),
        });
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

    /// Record a request trace in the in-memory ring buffer and optionally emit JSON log to stdout.
    pub fn record_trace(&self, rec: obs::TraceRecord) {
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

    /// Inspect an inbound Self-Hosted LLM Gateway request (`/v1/*`, Ollama `/api/*`, vLLM),
    /// updating metrics and Ed25519 hash-chained audit log.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_llm_request(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        auth_header: Option<&str>,
        x_api_key_header: Option<&str>,
        verified_agent: Option<&str>,
        client_ip: &str,
    ) -> llm::LlmOutcome {
        let cfg = self.config();
        let out = self.lock_llm().inspect_request(
            &cfg.llm,
            body,
            auth_header,
            x_api_key_header,
            verified_agent,
            client_ip,
        );
        match &out {
            llm::LlmOutcome::Allow {
                key_id,
                model,
                estimated_tokens,
                dlp_findings,
                ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.llm_requests_allowed += 1;
                    g.stats.llm_tokens_estimated =
                        g.stats.llm_tokens_estimated.saturating_add(*estimated_tokens);
                    if !dlp_findings.is_empty() {
                        g.stats.llm_dlp_triggered += 1;
                    }
                }
                self.enqueue_audit(
                    "llm",
                    sid,
                    "POST",
                    path,
                    0,
                    "allow",
                    dlp_findings.iter().map(|s| (*s).to_string()).collect(),
                    Some(format!("llm:{key_id}")),
                    model.clone(),
                );
            }
            llm::LlmOutcome::Block {
                code,
                key_id,
                model,
                dlp_hit,
                ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.llm_requests_blocked += 1;
                    if *dlp_hit {
                        g.stats.llm_dlp_triggered += 1;
                    }
                }
                self.enqueue_audit(
                    "llm",
                    sid,
                    "POST",
                    path,
                    100,
                    "block",
                    vec![(*code).to_string()],
                    key_id.as_ref().map(|k| format!("llm:{k}")),
                    model.clone().or_else(|| Some((*code).to_string())),
                );
            }
        }
        out
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request, updating metrics & audit chain.
    pub fn inspect_mcp_request(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        verified_agent: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        self.inspect_mcp_request_ex(path, body, sid, None, verified_agent, None, None)
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request with full client IP and MCP 2026-07-28 headers.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_request_ex(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        self.inspect_mcp_request_with_version(
            path,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            None,
        )
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request including `MCP-Protocol-Version` validation.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_request_with_version(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
        protocol_version_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        let cfg = self.config();
        let out = self.lock_mcp().inspect_request_with_version(
            &cfg.mcp,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            protocol_version_hdr,
        );
        match &out {
            mcp::McpRequestOutcome::Allow {
                rpc_method,
                tool_name,
                ..
            } => {
                if rpc_method == "tools/call" {
                    self.lock().stats.mcp_calls_allowed += 1;
                    self.enqueue_audit(
                        "mcp",
                        sid,
                        "POST",
                        path,
                        0,
                        "allow",
                        Vec::new(),
                        verified_agent.map(str::to_string),
                        tool_name.clone(),
                    );
                }
            }
            mcp::McpRequestOutcome::Block {
                tool_name, reason, ..
            } => {
                self.lock().stats.mcp_calls_blocked += 1;
                self.enqueue_audit(
                    "mcp",
                    sid,
                    "POST",
                    path,
                    100,
                    "block",
                    vec![(*reason).to_string()],
                    verified_agent.map(str::to_string),
                    tool_name.clone().or_else(|| Some((*reason).to_string())),
                );
            }
        }
        out
    }

    /// Inspect an outbound MCP `tools/list` response (JSON) for Tool Poisoning & rug-pulls.
    pub fn inspect_mcp_tools_list(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let cfg = self.config();
        let out = self.lock_mcp().inspect_tools_list_response(&cfg.mcp, body);
        self.record_mcp_response_outcome(path, sid, &out);
        out
    }

    /// Inspect an outbound MCP `tools/list` Streamable HTTP SSE (`text/event-stream`) response.
    pub fn inspect_mcp_tools_list_sse(
        &self,
        path: &str,
        sse_body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let cfg = self.config();
        let out = self.lock_mcp().inspect_tools_list_sse(&cfg.mcp, sse_body);
        self.record_mcp_response_outcome(path, sid, &out);
        out
    }

    fn record_mcp_response_outcome(
        &self,
        path: &str,
        sid: &str,
        out: &mcp::McpResponseOutcome,
    ) {
        if let mcp::McpResponseOutcome::Poisoned {
            ref tool_name,
            reason,
        } = out
        {
            self.lock().stats.mcp_poisoning_detected += 1;
            self.enqueue_audit(
                "mcp_poisoning",
                sid,
                "POST",
                path,
                100,
                "block",
                vec![reason.to_string()],
                None,
                Some(format!("tool:{tool_name}")),
            );
        }
    }

    /// Check free-path rules and prepaid credits only (without incrementing `paywall_challenged`),
    /// returning `Some(Free | Paid)` when satisfied, or `None` when a payment header/facilitator check is needed.
    pub fn check_paywall_prepaid(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        verified_operator: Option<&str>,
    ) -> Option<paywall::PaywallOutcome> {
        let cfg = self.config();
        let outcome =
            self.lock_paywall()
                .check_free_or_prepaid(&cfg.paywall, path, verified_operator, Some(sid))?;
        if let paywall::PaywallOutcome::Paid {
            ref payer,
            settled_via,
            ..
        } = outcome
        {
            self.lock().stats.paywall_paid += 1;
            self.enqueue_audit(
                "paywall",
                sid,
                method,
                path,
                0,
                "allow",
                Vec::new(),
                Some(format!("paid:{payer}")),
                Some(settled_via.to_string()),
            );
        }
        Some(outcome)
    }

    /// Record a rejected / unfulfilled paywall challenge in metrics & audit chain.
    pub fn record_paywall_challenged(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        verified_operator: Option<&str>,
        reason: &str,
    ) {
        self.lock().stats.paywall_challenged += 1;
        self.enqueue_audit(
            "paywall",
            sid,
            method,
            path,
            0,
            "paywall",
            vec!["payment_required".to_string()],
            verified_operator.map(|o| format!("wba:{o}")),
            Some(reason.to_string()),
        );
    }

    /// Evaluate HTTP 402 payment headers / prepaid credits, updating stats & audit chain.
    pub fn check_paywall(
        &self,
        path: &str,
        method: &str,
        headers: &HashMap<String, String>,
        sid: &str,
        verified_operator: Option<&str>,
    ) -> paywall::PaywallOutcome {
        let cfg = self.config();
        let outcome = self.lock_paywall().check_payment_with_sid(
            &cfg.paywall,
            path,
            headers,
            verified_operator,
            Some(sid),
        );
        match &outcome {
            paywall::PaywallOutcome::Free => {}
            paywall::PaywallOutcome::Paid {
                payer, settled_via, ..
            } => {
                self.lock().stats.paywall_paid += 1;
                self.enqueue_audit(
                    "paywall",
                    sid,
                    method,
                    path,
                    0,
                    "allow",
                    Vec::new(),
                    Some(format!("paid:{payer}")),
                    Some((*settled_via).to_string()),
                );
            }
            paywall::PaywallOutcome::Required { reason } => {
                self.record_paywall_challenged(path, method, sid, verified_operator, reason);
            }
        }
        outcome
    }

    /// Record a successful external x402 facilitator settlement (e.g. Base/Solana USDC).
    pub fn record_external_paywall_settlement(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        payer: &str,
        tx_hash: Option<&str>,
    ) {
        self.lock().stats.paywall_paid += 1;
        self.enqueue_audit(
            "paywall",
            sid,
            method,
            path,
            0,
            "allow",
            vec!["x402_facilitator".to_string()],
            Some(payer.to_string()),
            tx_hash.map(|t| format!("tx:{t}")),
        );
    }

    /// Verify RFC 9421 Web Bot Auth headers, updating metrics and tamper-evident audit log.
    pub fn check_web_bot_auth(
        &self,
        req: &web_bot_auth::HttpSigRequest<'_>,
        sid: &str,
    ) -> web_bot_auth::WebBotOutcome {
        let cfg = self.config();
        let outcome = self.lock_web_bot_auth().verify(req, &cfg.web_bot_auth);
        match &outcome {
            web_bot_auth::WebBotOutcome::NotPresent => {}
            web_bot_auth::WebBotOutcome::Verified {
                operator, policy, ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.web_bot_verified += 1;
                    *g.stats.actions.entry(policy.clone()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "web_bot_auth",
                    sid,
                    req.method,
                    req.path,
                    0,
                    policy,
                    Vec::new(),
                    Some(format!("wba:{operator}")),
                    None,
                );
            }
            web_bot_auth::WebBotOutcome::Rejected { keyid, reason } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.web_bot_rejected += 1;
                    *g.stats.actions.entry("block".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "web_bot_auth",
                    sid,
                    req.method,
                    req.path,
                    100,
                    "block",
                    vec!["web_bot_auth_rejected".to_string()],
                    keyid.clone(),
                    Some((*reason).to_string()),
                );
            }
        }
        outcome
    }

    /// Register a signed Ed25519 agent mandate (verifies owner signature against `trusted_owners`).
    pub fn register_mandate(&self, signed: mandate::SignedMandate) -> Result<String, &'static str> {
        let cfg = self.config();
        self.lock_mandates()
            .register_mandate(signed, &cfg.mandates.trusted_owners)
    }

    /// Revoke a registered mandate immediately.
    pub fn revoke_mandate(&self, mandate_id: &str) -> bool {
        self.lock_mandates().revoke_mandate(mandate_id)
    }

    /// Verify incoming Ed25519 agent mandate headers, update stats & hash-chained audit log.
    pub fn check_mandate(
        &self,
        headers: &HashMap<String, String>,
        method: &str,
        path: &str,
        sid: &str,
    ) -> mandate::MandateOutcome {
        let cfg = self.config();
        let outcome = self.lock_mandates().verify_request_headers(
            headers,
            method,
            path,
            cfg.mandates.clock_skew_s,
        );
        match &outcome {
            mandate::MandateOutcome::NotPresent => {}
            mandate::MandateOutcome::Allowed { mandate_id, .. } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.mandate_allowed += 1;
                    *g.stats.actions.entry("allow".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "mandate",
                    sid,
                    method,
                    path,
                    0,
                    "allow",
                    Vec::new(),
                    Some(mandate_id.clone()),
                    None,
                );
            }
            mandate::MandateOutcome::Denied { mandate_id, reason } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.mandate_denied += 1;
                    *g.stats.actions.entry("block".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "mandate",
                    sid,
                    method,
                    path,
                    100,
                    "block",
                    vec!["mandate_denied".to_string()],
                    Some(mandate_id.clone()),
                    Some((*reason).to_string()),
                );
            }
        }
        outcome
    }

    /// Export the Ed25519-signed hash-chained audit log (flushes pending async writes first).
    pub fn audit_bundle(&self) -> mandate::AuditBundle {
        self.flush_audit();
        self.lock_mandates().audit_bundle()
    }

    /// Run a what-if policy replay of recorded audit rows against a candidate `Config`.
    pub fn replay_policy(&self, candidate: &Config) -> mandate::ReplayDiff {
        self.flush_audit();
        let mut m = self.lock_mandates();
        let slice = m.rows.make_contiguous();
        mandate::replay_compare(slice, candidate)
    }

    /// Snapshot current counters, active store sizes, and top JA4 fingerprints.
    pub fn stats_snapshot(&self) -> StatsSnapshot {
        self.flush_audit();
        let rt = self.runtime_snapshot();
        let active_sessions = self.sessions.len();
        let sessions_evicted_total = self.sessions.evicted_count();
        let traces_dropped_otlp_total = self
            .traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_otlp_count();
        let audit_dropped_total = self.audit_dropped_count();
        let g = self.lock();
        let mut top_ja4: Vec<(String, u64)> = g
            .stats
            .ja4_counts
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_ja4.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_ja4.truncate(20);

        let audit_rows = self.lock_mandates().rows.len();
        StatsSnapshot {
            requests_total: g.stats.requests_total,
            allowlisted_total: g.stats.allowlisted_total,
            allow_unverified_session_total: g.stats.allow_unverified_session_total,
            js_beacons_received: g.stats.js_beacons_received,
            js_measurements_received: g.stats.js_measurements_received,
            js_measurements_bound: g.stats.js_measurements_bound,
            js_measurements_unbound: g.stats.js_measurements_unbound,
            actions: g.stats.actions.clone(),
            signals: g.stats.signals.clone(),
            pow_issued: g.stats.pow_issued,
            pow_passed: g.stats.pow_passed,
            pow_failed: g.stats.pow_failed,
            labyrinth_pages_served: g.stats.labyrinth_pages_served,
            watermarks_issued: g.stats.watermarks_issued,
            mandate_allowed: g.stats.mandate_allowed,
            mandate_denied: g.stats.mandate_denied,
            web_bot_verified: g.stats.web_bot_verified,
            web_bot_rejected: g.stats.web_bot_rejected,
            paywall_challenged: g.stats.paywall_challenged,
            paywall_paid: g.stats.paywall_paid,
            mcp_calls_allowed: g.stats.mcp_calls_allowed,
            mcp_calls_blocked: g.stats.mcp_calls_blocked,
            mcp_poisoning_detected: g.stats.mcp_poisoning_detected,
            llm_requests_allowed: g.stats.llm_requests_allowed,
            llm_requests_blocked: g.stats.llm_requests_blocked,
            llm_dlp_triggered: g.stats.llm_dlp_triggered,
            llm_tokens_estimated: g.stats.llm_tokens_estimated,
            consent_granted: g.stats.consent_granted,
            consent_misrepresented: g.stats.consent_misrepresented,
            rate_limited_total: g.stats.rate_limited_total,
            fp_guard_trips: g.stats.fp_guard_trips,
            fp_guard_active: self.is_fp_guard_tripped(),
            ingress_connections_accepted: g.stats.ingress_connections_accepted,
            ingress_rejected_max_connections: g.stats.ingress_rejected_max_connections,
            ingress_rejected_per_ip_limit: g.stats.ingress_rejected_per_ip_limit,
            requests_completed_total: g.stats.requests_completed_total,
            upstream_errors_total: g.stats.upstream_errors_total,
            sessions_evicted_total,
            traces_dropped_otlp_total,
            audit_dropped_total,
            config_version: rt.version,
            model_source: rt.model_source.clone(),
            active_sessions,
            active_challenges: g.challenges.len(),
            stored_attributions: g.attributions.len(),
            audit_rows,
            top_ja4,
        }
    }

    /// Verify whether `sid` already holds a valid, unexpired, HMAC-signed human consent cookie
    /// (or a recorded consent grant in the active session store for a verified individual session).
    pub fn has_valid_consent(&self, headers: &HashMap<String, String>, sid: &str) -> bool {
        if !Self::is_verified_session(sid) {
            return false;
        }
        let cfg = self.config();
        if let Some(ck) = consent::extract_consent_cookie(headers) {
            if consent::verify_consent_cookie(
                ck,
                &cfg.consent.terms_hash(),
                cfg.consent.cookie_ttl_days,
                sid,
                &cfg.store.session_secret,
            )
            .is_some()
            {
                return true;
            }
        }
        self.sessions
            .with_session(sid, |opt| opt.is_some_and(|s| s.consent_granted_s > 0))
    }

    /// Record explicit human consent ("I am human, continue"), mint a signed `guard_consent` cookie,
    /// store minimized evidence (IP hash only, never raw IP), and append to the Ed25519 audit chain.
    pub fn record_consent(
        &self,
        sid: &str,
        ip: &str,
        ja4: Option<&str>,
        ua: &str,
        lang: &str,
    ) -> (String, consent::ConsentRecord) {
        let cfg = self.config();
        let ts_s = now_s();
        let terms_hash = cfg.consent.terms_hash();
        let ip_hash = sha256hex(ip)[..16].to_string();
        let cookie_val = consent::sign_consent_cookie(
            &terms_hash,
            ts_s,
            sid,
            &cfg.store.session_secret,
        );
        let rec = consent::ConsentRecord {
            sid: sid.to_string(),
            granted_s: ts_s,
            terms_version: cfg.consent.terms_version.clone(),
            terms_hash: terms_hash.clone(),
            ip_hash: ip_hash.clone(),
            ja4: ja4.map(str::to_string),
            ua: ua.chars().take(256).collect(),
            lang: lang.to_string(),
        };
        self.sessions.with_session_mut(sid, ts_s, &cfg.store, |st| {
            let seq = next_event_seq(st);
            st.consent_granted_s = ts_s;
            st.consent_granted_ms = now_ms();
            st.consent_granted_seq = seq;
        });
        {
            let mut g = self.lock();
            g.consents.insert(sid.to_string(), rec.clone());
            g.stats.consent_granted += 1;
            g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, ts_s);
        }
        self.enqueue_audit(
            "consent_granted",
            sid,
            "POST",
            &format!("{}/consent", cfg.honeypot_prefix()),
            0,
            "allow",
            Vec::new(),
            None,
            Some(format!(
                "terms={}:{};ip_hash={};ja4={};lang={}",
                cfg.consent.terms_version,
                terms_hash,
                ip_hash,
                ja4.unwrap_or("-"),
                lang
            )),
        );
        (cookie_val, rec)
    }

    /// Export a verifiable evidence bundle for a given session ID (`GET /consent/evidence?sid=`).
    pub fn consent_evidence(&self, sid: &str) -> serde_json::Value {
        let (consent_rec, watermarks) = {
            let g = self.lock();
            let c = g.consents.get(sid).cloned();
            let wms: Vec<watermark::AttributionRecord> = g
                .attributions
                .values()
                .filter(|r| r.sid == sid)
                .cloned()
                .collect();
            (c, wms)
        };
        let bundle = self.audit_bundle();
        let rows: Vec<mandate::AuditRow> = bundle
            .rows
            .into_iter()
            .filter(|r| r.sid == sid)
            .collect();
        serde_json::json!({
            "sid": sid,
            "consent": consent_rec,
            "audit_gate_pk": bundle.gate_pk,
            "audit_chain_verified": bundle.verified,
            "audit_rows": rows,
            "watermarks": watermarks,
        })
    }

    /// Generate a verifiable compliance & enforcement evidence report (`GET /compliance/report`)
    /// covering EU AI Act Art. 53(1)(c) / EU DSM Directive 2019/790 Art. 4 TDM opt-out notices,
    /// privacy-minimized consent totals, and Ed25519 hash-chained violation records.
    pub fn compliance_report(&self, max_violations: usize) -> serde_json::Value {
        let cfg = self.config();
        let snap = self.stats_snapshot();
        let bundle = self.audit_bundle();
        let (consents_total, consents_by_lang) = {
            let g = self.lock();
            let mut by_lang: HashMap<String, usize> = HashMap::new();
            for rec in g.consents.values() {
                *by_lang.entry(rec.lang.clone()).or_insert(0) += 1;
            }
            (g.consents.len(), by_lang)
        };
        let cap = max_violations.clamp(1, 2000);
        let matching_iter = bundle.rows.iter().rev().filter(|r| {
            r.action == "block"
                || r.kind == "mcp_poisoning"
                || r.signals.iter().any(|s| {
                    matches!(
                        s.as_str(),
                        "consent_misrepresentation"
                            | "labyrinth_hit"
                            | "threat_feed_hit"
                            | "dlp_secret_detected"
                            | "prompt_injection_detected"
                            | "web_bot_auth_rejected"
                    )
                })
        });
        let matched_rows: Vec<&mandate::AuditRow> = matching_iter.collect();
        let matched_total = matched_rows.len();
        let truncated = matched_total > cap;
        let violations: Vec<serde_json::Value> = matched_rows
            .into_iter()
            .take(cap)
            .map(|r| {
                serde_json::json!({
                    "seq": r.seq,
                    "ts_s": r.ts_s,
                    "kind": r.kind,
                    "method": r.method,
                    "path": r.path,
                    "action": r.action,
                    "score": r.score,
                    "signals": r.signals,
                    "reason": r.reason,
                    "row_hash": r.row_hash,
                })
            })
            .collect();
        let returned_count = violations.len();

        let headers_enforced: Vec<serde_json::Value> = consent::machine_headers(&cfg.consent)
            .into_iter()
            .map(|(k, v)| serde_json::json!({ "header": k, "value": v }))
            .collect();

        serde_json::json!({
            "schema": "guardkit.compliance.v1",
            "generated_s": now_s(),
            "policy": {
                "enforcement_mode": cfg.mode,
                "consent_mode": cfg.consent.mode,
                "terms_version": cfg.consent.terms_version,
                "terms_hash": cfg.consent.terms_hash(),
                "terms_url": cfg.consent.terms_url,
                "ai_usage_policy": cfg.consent.ai_usage_policy,
                "tdm_reservation": cfg.consent.tdm_reservation,
                "content_signals_robots": cfg.consent.content_signals_robots,
                "rsl_license_url": cfg.consent.rsl_license_url,
                "purpose_policies": {
                    "train": cfg.consent.purpose_policies.train,
                    "ai_input": cfg.consent.purpose_policies.ai_input,
                    "search": cfg.consent.purpose_policies.search,
                    "user_triggered": cfg.consent.user_triggered_policy,
                }
            },
            "machine_headers_enforced": headers_enforced,
            "totals": {
                "requests_total": snap.requests_total,
                "allow_unverified_session_total": snap.allow_unverified_session_total,
                "consent_granted": snap.consent_granted,
                "consent_misrepresented": snap.consent_misrepresented,
                "labyrinth_pages_served": snap.labyrinth_pages_served,
                "watermarks_issued": snap.watermarks_issued,
                "web_bot_verified": snap.web_bot_verified,
                "web_bot_rejected": snap.web_bot_rejected,
                "paywall_challenged": snap.paywall_challenged,
                "paywall_paid": snap.paywall_paid,
                "mcp_calls_allowed": snap.mcp_calls_allowed,
                "mcp_calls_blocked": snap.mcp_calls_blocked,
                "mcp_poisoning_detected": snap.mcp_poisoning_detected,
                "llm_requests_allowed": snap.llm_requests_allowed,
                "llm_requests_blocked": snap.llm_requests_blocked,
                "llm_dlp_triggered": snap.llm_dlp_triggered,
            },
            "consents": {
                "active_records": consents_total,
                "by_lang": consents_by_lang,
                "raw_ip_stored": false,
            },
            "audit_integrity": {
                "gate_pk": bundle.gate_pk,
                "total_rows": bundle.count,
                "chain_verified": bundle.verified,
            },
            "events_matched_total": matched_total,
            "events_returned": returned_count,
            "events_limit": cap,
            "events_truncated": truncated,
            "violations_count": returned_count,
            "violations": violations,
            "disclaimer": "Technical evidence bundle of automated policy/signal events for operational and compliance documentation (e.g. EU AI Act Art. 53 / TDM opt-out); automated signals are not human-verified legal violations and this report does not constitute legal advice.",
        })
    }

    /// Parse a raw TLS `ClientHello` record and classify it against `cfg.tls` + active threat feed.
    pub fn classify_client_hello(
        &self,
        buf: &[u8],
    ) -> Option<(ja4::ClientHelloInfo, ja4::TlsClassification)> {
        let cfg = self.config();
        let info = ja4::parse_client_hello(buf)?;
        let mut cls = ja4::classify_tls(&info, &cfg.tls);
        if let Some(feed_browser) = self
            .threat_feed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .classify_ja4(&info.ja4)
        {
            cls.is_browser = feed_browser;
            cls.reason = if feed_browser {
                "threat_feed_browser_ja4"
            } else {
                "threat_feed_blocked_ja4"
            };
        }
        Some((info, cls))
    }

    /// Compute a randomized tarpit delay within `[min_ms, max_ms]`.
    pub fn tarpit_delay_ms(&self) -> u64 {
        let cfg = self.config();
        let min = cfg.tarpit.min_ms;
        let max = cfg.tarpit.max_ms;
        if max <= min {
            min
        } else {
            rand::thread_rng().gen_range(min..=max)
        }
    }

    /// Evict expired sessions, challenges, consents & enforce hard size caps to prevent OOM.
    pub fn cleanup_expired(&self) {
        let cfg = self.config();
        let now = now_s();
        self.sessions.cleanup_all(&cfg.store, now);
        let mut g = self.lock();
        g.cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
    }

    /// Public helper used by tests/ports: seed ts history of a session (create if absent).
    pub fn touch_ts(&self, sid: &str) {
        self.touch_ts_at(sid, now_ms());
    }

    /// Seed an exact ts value (tests use it to feed deterministic deltas for the jitter CV check).
    pub fn touch_ts_at(&self, sid: &str, ms: u64) {
        let cfg = self.config();
        self.sessions.with_session_mut(sid, now_s(), &cfg.store, |st| {
            push_bounded(&mut st.ts, ms, MAX_TS_PER_SESSION);
        });
    }

    /// Read-only peek of a session (None when unknown).
    pub fn peek_session(&self, sid: &str) -> Option<Session> {
        self.sessions.get_cloned(sid)
    }

    /// Sign a raw session ID using HMAC-SHA256 (`<raw>.<mac24>`) for the `guard_sid` cookie.
    pub fn sign_session_id(&self, raw_id: &str) -> String {
        let secret = self.config().store.session_secret.clone();
        let mac = hmac_sha256_hex(secret.as_bytes(), format!("gk-sid|{raw_id}").as_bytes());
        format!("{raw_id}.{}", &mac[..24])
    }

    /// Mint a fresh random signed `guard_sid` cookie value and its canonical `ck:<raw>` sid.
    pub fn mint_session_cookie(&self) -> (String, String) {
        let raw = random_hex(12);
        let signed = self.sign_session_id(&raw);
        (format!("ck:{raw}"), signed)
    }

    /// Verify a `guard_sid` cookie value (`<raw>.<mac24>`). Returns `Some(raw)` only on valid HMAC.
    pub fn verify_session_cookie(&self, cookie_val: &str) -> Option<String> {
        let (raw, mac) = cookie_val.rsplit_once('.')?;
        if raw.is_empty()
            || raw.len() > 64
            || mac.len() != 24
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let secret = self.config().store.session_secret.clone();
        let expected = hmac_sha256_hex(secret.as_bytes(), format!("gk-sid|{raw}").as_bytes());
        if obs::constant_time_eq(mac.as_bytes(), &expected.as_bytes()[..24]) {
            Some(raw.to_string())
        } else {
            None
        }
    }

    /// Returns `true` when `sid` represents an individual verified session
    /// (signed `guard_sid` cookie `ck:...` or an explicit adapter session ID),
    /// and `false` for the unverified network-level `ip:...` fallback.
    pub fn is_verified_session(sid: &str) -> bool {
        !sid.is_empty() && !sid.starts_with("ip:")
    }

    pub fn resolve_sid(&self, ctx: &Ctx<'_>) -> String {
        if let Some(s) = ctx.session {
            return s.to_string();
        }
        if let Some(ck) = header_ci(ctx.headers, "cookie") {
            if let Some(raw_val) = ck
                .split(';')
                .find_map(|p| p.trim().strip_prefix("guard_sid="))
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                if let Some(verified_id) = self.verify_session_cookie(raw_val) {
                    return format!("ck:{verified_id}");
                }
            }
        }
        if self.config().store.trust_session_header {
            if let Some(x) = header_ci(ctx.headers, "x-guard-session") {
                let trimmed = x.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        let h = sha256hex(ctx.ip);
        format!("ip:{}", &h[..12])
    }

    pub fn register_probes(&self, sid: &str, tokens: &[String]) {
        let cfg = self.config();
        let now = now_s();
        self.sessions.with_session_mut(sid, now, &cfg.store, |st| {
            for t in tokens {
                if !t.is_empty() && !st.issued.iter().any(|x| x == t) {
                    push_bounded(&mut st.issued, t.clone(), MAX_TOKENS_PER_SESSION);
                }
            }
        });
        let now_millis = now_ms();
        let mut g = self.lock();
        for t in tokens {
            if !t.is_empty() {
                g.probe_owners.insert(
                    t.clone(),
                    TokenOwner {
                        sid: sid.to_string(),
                        issued_s: now,
                        issued_ms: now_millis,
                    },
                );
            }
        }
        g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
    }

    /// Associate a labyrinth entry seed with the session it was injected for (cross-surface G6).
    pub fn register_labyrinth_seed(&self, sid: &str, seed: &str) {
        if seed.is_empty() {
            return;
        }
        let cfg = self.config();
        let mut g = self.lock();
        let now = now_s();
        g.labyrinth_owners.insert(
            seed.to_string(),
            TokenOwner {
                sid: sid.to_string(),
                issued_s: now,
                issued_ms: now_ms(),
            },
        );
        g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
    }

    /// Record a probe image/resource fetch for `sid`.
    pub fn note_probe_hit(&self, sid: &str, tok: &str) -> bool {
        self.note_probe_hit_at(sid, tok, now_ms())
    }

    /// Deterministic timestamp variant of `note_probe_hit` (useful for tests).
    pub fn note_probe_hit_at(&self, sid: &str, tok: &str, ts_ms: u64) -> bool {
        if tok.is_empty() {
            return false;
        }
        let cfg = self.config();
        let now = now_s();
        let origin_sid = self.lock().probe_owners.get(tok).map(|o| o.sid.clone());
        let is_cross = origin_sid.as_deref().is_some_and(|orig| orig != sid);

        if Self::is_verified_session(sid) {
            self.sessions.with_session_mut(sid, now, &cfg.store, |st| {
                record_hit_bounded(st, tok, ts_ms);
                if is_cross {
                    st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                    let seq = next_event_seq(st);
                    st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                    st.last_bot_evidence_seq = seq;
                }
            });
        }
        if is_cross {
            if let Some(orig) = origin_sid {
                if Self::is_verified_session(&orig) {
                    self.sessions.with_session_mut(&orig, now, &cfg.store, |st| {
                        record_hit_bounded(st, tok, ts_ms);
                        st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                        let seq = next_event_seq(st);
                        st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                        st.last_bot_evidence_seq = seq;
                    });
                }
            }
        }
        true
    }

    pub fn mark_beacons(&self, sid: &str, tokens: &[String]) {
        self.mark_beacon_with_telemetry(sid, tokens, None);
    }

    /// Record beacon tokens and optional JS behavioral telemetry (headless/webdriver detection).
    pub fn mark_beacon_with_telemetry(
        &self,
        sid: &str,
        tokens: &[String],
        telemetry: Option<&BeaconTelemetry>,
    ) {
        let cfg = self.config();
        let now = now_s();
        let now_millis = now_ms();
        let automated = telemetry.map(|t| t.is_automated()).unwrap_or(false);

        let mut cross_origins: Vec<(String, String)> = Vec::new();
        let mut server_elapsed_ms: Option<u64> = None;
        {
            let g = self.lock();
            for t in tokens {
                if let Some(owner) = g.probe_owners.get(t) {
                    if owner.issued_ms > 0 {
                        server_elapsed_ms = Some(now_millis.saturating_sub(owner.issued_ms));
                    }
                    if owner.sid != sid {
                        cross_origins.push((owner.sid.clone(), t.clone()));
                    }
                }
            }
        }
        let clock_contradiction = telemetry
            .map(|t| t.has_clock_contradiction(server_elapsed_ms))
            .unwrap_or(false);

        let has_env_telemetry = telemetry.is_some_and(BeaconTelemetry::has_env_measurements);
        let has_clock_telemetry = telemetry.is_some_and(BeaconTelemetry::has_clock_measurements);
        let has_measured_telemetry = has_env_telemetry || has_clock_telemetry;
        let sid_verified = Self::is_verified_session(sid);
        let has_verified_cross_origin = cross_origins
            .iter()
            .any(|(orig, _)| Self::is_verified_session(orig));
        let bound_to_verified_session = sid_verified || has_verified_cross_origin;
        {
            let mut g = self.lock();
            g.stats.js_beacons_received += 1;
            if has_measured_telemetry {
                g.stats.js_measurements_received += 1;
                if bound_to_verified_session {
                    g.stats.js_measurements_bound += 1;
                } else {
                    g.stats.js_measurements_unbound += 1;
                }
            }
        }
        if sid_verified {
            self.sessions.with_session_mut(sid, now, &cfg.store, |st| {
                st.js_beacon_seen = true;
                if has_measured_telemetry {
                    st.js_telemetry_seen = true;
                    st.last_js_measurement_s = st.last_js_measurement_s.max(now);
                    st.js_measurement_count = st.js_measurement_count.saturating_add(1);
                }
                if has_env_telemetry {
                    st.js_env_seen = true;
                    st.last_js_env_measurement_s = st.last_js_env_measurement_s.max(now);
                }
                if has_clock_telemetry {
                    st.js_clock_seen = true;
                    st.last_js_clock_measurement_s = st.last_js_clock_measurement_s.max(now);
                }
                for t in tokens {
                    if !t.is_empty() && !st.beacons.iter().any(|b| b == t) {
                        push_bounded(&mut st.beacons, t.clone(), MAX_TOKENS_PER_SESSION);
                    }
                }
                let mut record_bot_ev = false;
                if automated {
                    st.automated_js = true;
                    record_bot_ev = true;
                }
                if clock_contradiction {
                    st.clock_skew_js = true;
                }
                if !cross_origins.is_empty() {
                    st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                    record_bot_ev = true;
                }
                if record_bot_ev {
                    let seq = next_event_seq(st);
                    st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                    st.last_bot_evidence_seq = seq;
                }
            });
        }

        for (orig, tok) in cross_origins {
            if !Self::is_verified_session(&orig) {
                continue;
            }
            self.sessions.with_session_mut(&orig, now, &cfg.store, |st| {
                st.js_beacon_seen = true;
                if has_measured_telemetry {
                    st.js_telemetry_seen = true;
                    st.last_js_measurement_s = st.last_js_measurement_s.max(now);
                    st.js_measurement_count = st.js_measurement_count.saturating_add(1);
                }
                if has_env_telemetry {
                    st.js_env_seen = true;
                    st.last_js_env_measurement_s = st.last_js_env_measurement_s.max(now);
                }
                if has_clock_telemetry {
                    st.js_clock_seen = true;
                    st.last_js_clock_measurement_s = st.last_js_clock_measurement_s.max(now);
                }
                if !st.beacons.iter().any(|b| b == &tok) {
                    push_bounded(&mut st.beacons, tok, MAX_TOKENS_PER_SESSION);
                }
                if automated {
                    st.automated_js = true;
                }
                if clock_contradiction {
                    st.clock_skew_js = true;
                }
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                let seq = next_event_seq(st);
                st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                st.last_bot_evidence_seq = seq;
            });
        }
    }

    /// Record that a session crawled into the hidden AI Labyrinth honeypot.
    pub fn note_labyrinth_hit(&self, sid: &str, seed: &str) -> u32 {
        let cfg = self.config();
        let now = now_s();
        let origin_sid = {
            let mut g = self.lock();
            g.stats.labyrinth_pages_served += 1;
            let orig = g.labyrinth_owners.get(seed).map(|o| o.sid.clone());
            g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
            orig
        };
        let is_cross = origin_sid.as_deref().is_some_and(|orig| orig != sid);

        let hits = if Self::is_verified_session(sid) {
            self.sessions.with_session_mut(sid, now, &cfg.store, |st| {
                st.labyrinth_hits = st.labyrinth_hits.saturating_add(1);
                let seq = next_event_seq(st);
                st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                st.last_bot_evidence_seq = seq;
                if is_cross {
                    st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                }
                st.labyrinth_hits
            })
        } else {
            1
        };
        if is_cross {
            if let Some(orig) = origin_sid {
                if Self::is_verified_session(&orig) {
                    self.sessions.with_session_mut(&orig, now, &cfg.store, |st| {
                        st.labyrinth_hits = st.labyrinth_hits.saturating_add(1);
                        st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
                        let seq = next_event_seq(st);
                        st.last_bot_evidence_s = st.last_bot_evidence_s.max(now);
                        st.last_bot_evidence_seq = seq;
                    });
                }
            }
        }
        hits
    }

    /// Export a portable state snapshot for disk persistence or peer synchronization (Gap G6).
    pub fn export_state(&self) -> StateSnapshot {
        let cfg = self.config();
        let now = now_s();
        self.sessions.cleanup_all(&cfg.store, now);
        let sessions = self.sessions.export_all();
        let mut g = self.lock();
        g.cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
        let paywall_credits = self.lock_paywall().export_credits();
        let mcp_tool_pins = self.lock_mcp().tool_pins.clone();
        let mandate_usage = self
            .lock_mandates()
            .mandates
            .iter()
            .map(|(k, v)| (k.clone(), (v.used, v.revoked)))
            .collect();
        StateSnapshot {
            sessions,
            challenges: g.challenges.clone(),
            attributions: g.attributions.clone(),
            consents: g.consents.clone(),
            probe_owners: g.probe_owners.clone(),
            labyrinth_owners: g.labyrinth_owners.clone(),
            paywall_credits,
            mcp_tool_pins,
            mandate_usage,
        }
    }

    /// Merge an incoming state snapshot (e.g. from `--state-file` or peer `/sync`), preserving
    /// the strictest security flags, longest PoW/consent grace windows, credits, MCP pins, and mandate usage.
    pub fn import_state(&self, snap: StateSnapshot) -> usize {
        let cfg = self.config();
        let now = now_s();
        let merged_sessions = snap.sessions.len();
        for (sid, inc) in snap.sessions {
            self.sessions.merge_session(sid, inc);
        }
        self.sessions.cleanup_all(&cfg.store, now);
        {
            let mut g = self.lock();
            for (k, v) in snap.challenges {
                g.challenges.entry(k).or_insert(v);
            }
            for (k, v) in snap.attributions {
                g.attributions.entry(k).or_insert(v);
            }
            for (k, v) in snap.consents {
                g.consents
                    .entry(k)
                    .and_modify(|cur| {
                        if v.granted_s > cur.granted_s {
                            *cur = v.clone();
                        }
                    })
                    .or_insert(v);
            }
            for (k, v) in snap.probe_owners {
                g.probe_owners.entry(k).or_insert(v);
            }
            for (k, v) in snap.labyrinth_owners {
                g.labyrinth_owners.entry(k).or_insert(v);
            }

            g.cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
        }

        if !snap.paywall_credits.is_empty() {
            self.lock_paywall().import_credits(snap.paywall_credits);
        }
        if !snap.mcp_tool_pins.is_empty() {
            let mut m = self.lock_mcp();
            for (k, v) in snap.mcp_tool_pins {
                m.tool_pins.entry(k).or_insert(v);
            }
        }
        if !snap.mandate_usage.is_empty() {
            let mut m = self.lock_mandates();
            for (id, (used, revoked)) in snap.mandate_usage {
                if let Some(entry) = m.mandates.get_mut(&id) {
                    entry.used = entry.used.max(used);
                    entry.revoked |= revoked;
                }
            }
        }
        merged_sessions
    }

    /// Atomically persist current state to a JSON file on disk (writes `.tmp` then renames).
    pub fn save_state_file(&self, path: &std::path::Path) -> std::io::Result<()> {
        let snap = self.export_state();
        let data = serde_json::to_vec(&snap)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Load and merge state from a JSON file on disk.
    pub fn load_state_file(&self, path: &std::path::Path) -> std::io::Result<usize> {
        let data = std::fs::read(path)?;
        let snap: StateSnapshot = serde_json::from_slice(&data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(self.import_state(snap))
    }

    /// Store a canary attribution record and return its visible canary ID + zero-width watermark.
    pub fn issue_watermark(&self, sid: &str, path: &str, ja4: Option<&str>) -> (String, String) {
        let cfg = self.config();
        let ts = now_s();
        let secret = &cfg.traps.watermark_secret;
        let effective_ja4 = ja4.map(str::to_string).or_else(|| {
            self.sessions
                .with_session(sid, |opt| opt.and_then(|s| s.last_ja4.clone()))
        });
        let canary_id = watermark::make_canary_id(sid, ts, path, secret);
        let zw = watermark::make_session_watermark(sid, ts, effective_ja4.as_deref(), secret);

        let mut g = self.lock();
        g.stats.watermarks_issued += 1;
        g.attributions.insert(
            canary_id.clone(),
            watermark::AttributionRecord {
                canary_id: canary_id.clone(),
                sid: sid.to_string(),
                ja4: effective_ja4,
                path: path.to_string(),
                issued_s: ts,
            },
        );
        g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, ts);
        (canary_id, zw)
    }

    /// Look up a server-side canary attribution record by `gk-ref-...` ID.
    pub fn lookup_canary(&self, canary_id: &str) -> Option<watermark::AttributionRecord> {
        self.lock().attributions.get(canary_id).cloned()
    }

    /// Extract both zero-width signed watermarks and visible canary attributions from leaked text.
    pub fn decode_leaked_text(
        &self,
        text: &str,
    ) -> (
        Vec<watermark::DecodedWatermark>,
        Vec<watermark::AttributionRecord>,
    ) {
        let cfg = self.config();
        let wms = watermark::extract_watermarks(text, Some(&cfg.traps.watermark_secret));
        let canary_ids = watermark::extract_canary_ids(text);
        let g = self.lock();
        let recs = canary_ids
            .iter()
            .filter_map(|id| g.attributions.get(id).cloned())
            .collect();
        (wms, recs)
    }

    pub fn agent_evidence(&self, sid: &str) -> bool {
        let grace = self.config().evidence_grace_ms;
        let now = now_ms();
        self.sessions.with_session(sid, |opt| {
            let Some(st) = opt else {
                return false;
            };
            st.hits.iter().any(|(tok, last)| {
                !st.beacons.iter().any(|b| b == tok) && now.saturating_sub(*last) > grace
            })
        })
    }

    pub fn pow_issue(&self, sid: &str, path: &str) -> String {
        self.pow_issue_bound(sid, path, None)
    }

    /// Issue a PoW challenge optionally bound to the client's TLS `JA4` fingerprint and
    /// configured `pow_memory_kib` scratchpad size.
    pub fn pow_issue_bound(&self, sid: &str, path: &str, ja4: Option<&str>) -> String {
        let cfg = self.config();
        let salt = random_hex(8);
        let tok = sha256hex(&format!("{sid}|{salt}"))[..16].to_string();
        let now = now_s();
        let mut g = self.lock();
        g.stats.pow_issued += 1;
        g.challenges.insert(
            tok.clone(),
            Challenge {
                diff: cfg.pow_difficulty,
                path: path.to_string(),
                sid: sid.to_string(),
                created_s: now,
                bind_ja4: if cfg.pow_bind_tls {
                    ja4.map(str::to_string)
                } else {
                    None
                },
                memory_kib: cfg.pow_memory_kib,
            },
        );
        g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, now);
        tok
    }

    pub fn pow_verify(&self, tok: &str, nonce: &str) -> bool {
        self.pow_verify_bound(tok, nonce, None, None)
    }

    pub fn pow_verify_for(&self, tok: &str, nonce: &str, caller_sid: Option<&str>) -> bool {
        self.pow_verify_bound(tok, nonce, caller_sid, None)
    }

    /// Verify a PoW challenge enforcing single-use TTL, memory-hard scratchpad digest,
    /// signed-session binding, and (when `pow_bind_tls` is enabled) TLS JA4 binding.
    pub fn pow_verify_bound(
        &self,
        tok: &str,
        nonce: &str,
        caller_sid: Option<&str>,
        caller_ja4: Option<&str>,
    ) -> bool {
        if tok.is_empty() || nonce.is_empty() {
            return false;
        }
        let cfg = self.config();
        let now = now_s();
        let ch = {
            let mut g = self.lock();
            match g.challenges.get(tok) {
                Some(c) if now.saturating_sub(c.created_s) <= cfg.store.challenge_ttl_s => {
                    c.clone()
                }
                Some(_) => {
                    g.challenges.remove(tok);
                    g.stats.pow_failed += 1;
                    return false;
                }
                None => {
                    g.stats.pow_failed += 1;
                    return false;
                }
            }
        };

        // Enforce TLS JA4 binding against cross-client / solver-farm challenge relay
        if cfg.pow_bind_tls {
            if let Some(ref expected_ja4) = ch.bind_ja4 {
                if caller_ja4 != Some(expected_ja4.as_str()) {
                    self.lock().stats.pow_failed += 1;
                    return false;
                }
            }
        }
        // Enforce session cookie binding when the challenge was issued to a signed `ck:` session
        if ch.sid.starts_with("ck:") {
            if let Some(cs) = caller_sid {
                if cs != ch.sid {
                    self.lock().stats.pow_failed += 1;
                    return false;
                }
            }
        }

        let hex = pow_digest(tok, nonce, ch.memory_kib);
        let ok = hex.starts_with(&"0".repeat(ch.diff as usize));
        if ok {
            let until = now + POW_GRACE_SECONDS;
            {
                let mut g = self.lock();
                g.challenges.remove(tok);
                g.stats.pow_passed += 1;
            }
            if Self::is_verified_session(&ch.sid) {
                self.sessions.with_session_mut(&ch.sid, now, &cfg.store, |st| {
                    st.passed_until = until;
                });
            }
            if let Some(extra) = caller_sid {
                if extra != ch.sid && !ch.sid.starts_with("ck:") && Self::is_verified_session(extra) {
                    self.sessions.with_session_mut(extra, now, &cfg.store, |st| {
                        st.passed_until = until;
                    });
                }
            }
        } else {
            self.lock().stats.pow_failed += 1;
        }
        ok
    }

    /// Main entry: score the request and pick an action. Stamps the session ts.
    pub fn inspect(&self, ctx: Ctx<'_>) -> Verdict {
        let rt = self.runtime_snapshot();
        let cfg = &rt.cfg;
        let sid = self.resolve_sid(&ctx);

        // Allowlist short-circuit (IP/CIDR, normalized path, or trusted UA) to avoid false positives (G3)
        if cfg.allowlist.is_allowed(ctx.ip, ctx.path, ctx.ua) {
            let mut g = self.lock();
            g.stats.requests_total += 1;
            g.stats.allowlisted_total += 1;
            *g.stats.actions.entry("allow".to_string()).or_insert(0) += 1;
            if let Some(j) = ctx.ja4 {
                if g.stats.ja4_counts.len() < MAX_TRACKED_JA4 || g.stats.ja4_counts.contains_key(j) {
                    *g.stats.ja4_counts.entry(j.to_string()).or_insert(0) += 1;
                }
            }
            return Verdict {
                score: 0,
                action: "allow",
                signals: Vec::new(),
                session_id: sid,
                ja4: ctx.ja4.map(str::to_string),
                ja4h: ctx.ja4h.map(str::to_string),
                unknowns: Vec::new(),
                mandate_id: None,
            };
        }

        let mut sig = Vec::new();
        let w = &cfg.signals;
        let ua = ctx.ua.to_lowercase();

        if UA_PATTERNS.iter().any(|p| ua.contains(p)) {
            sig.push(Signal {
                name: "ua_suspicious",
                weight: w.ua_suspicious,
            });
        }
        if w.recon_probe > 0 && ctx.path.is_some_and(is_recon_probe_path) {
            sig.push(Signal {
                name: "recon_probe",
                weight: w.recon_probe,
            });
        }
        if !ctx
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("accept-language"))
        {
            sig.push(Signal {
                name: "missing_accept_language",
                weight: w.missing_accept_language,
            });
        }
        let has_sec = ctx
            .headers
            .keys()
            .any(|k| k.to_ascii_lowercase().starts_with("sec-fetch-"));
        if !has_sec && ctx.method.eq_ignore_ascii_case("GET") {
            sig.push(Signal {
                name: "no_sec_fetch",
                weight: w.no_sec_fetch,
            });
        }
        if ctx.ja3_browser == Some(false) {
            sig.push(Signal {
                name: if ctx.ja4.is_some() {
                    "ja4_mismatch"
                } else {
                    "ja3_mismatch"
                },
                weight: w.ja3_mismatch,
            });
        }
        if w.threat_feed_hit > 0
            && self
                .threat_feed
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .check_request(ctx.ip, &ua, ctx.ja4, ctx.ja4h)
                .is_some()
        {
            sig.push(Signal {
                name: "threat_feed_hit",
                weight: w.threat_feed_hit,
            });
        }

        // Individual behavioral history (timing jitter, nav velocity, JS telemetry, honeypots,
        // consent, PoW grace) is ONLY tracked and carried over for verified individual sessions
        // (`ck:...` signed cookie or explicit session ID). Unverified network-only `ip:...`
        // fallbacks MUST NOT pool distinct browsers behind shared NAT/CGNAT/Tor exits into one
        // session (especially in `--shadow` mode where no session cookies are set).
        let verified_session = Self::is_verified_session(&sid);
        let now_millis = now_ms();
        let now_secs = now_s();
        let track_nav = ctx
            .path
            .is_some_and(|p| is_navigation_candidate(ctx.method, p, ctx.headers));
        let (
            labyrinth_tripped,
            automated_js,
            clock_skew_js,
            cross_surface_tripped,
            consent_granted_s,
            consent_granted_ms,
            consent_granted_seq,
            last_bot_evidence_s,
            last_bot_evidence_seq,
            nav_velocity_tripped,
            ts_len,
            js_observed,
            js_env_seen,
            js_clock_seen,
            uniform_jitter_tripped,
            timing_cv,
            recent_paths_len,
        ) = if verified_session {
            self.sessions.with_session_mut(&sid, now_secs, &cfg.store, |st| {
                let lab_tripped = st.labyrinth_hits > 0;
                let auto_js = st.automated_js;
                let clk_skew = st.clock_skew_js;
                let cross_tripped = st.cross_surface_hits > 0;
                let consented_s = st.consent_granted_s;
                let consented_ms = st.consent_granted_ms;
                let consented_seq = st.consent_granted_seq;
                let bot_ev_s = st.last_bot_evidence_s;
                let bot_ev_seq = st.last_bot_evidence_seq;
                let prev_ts_len = st.ts.len();
                let has_js_obs = st.js_telemetry_seen;
                let has_js_env = st.js_env_seen;
                let has_js_clock = st.js_clock_seen;

                let mut jitter_tripped = false;
                let mut computed_cv: Option<f64> = None;
                if st.ts.len() >= 6 {
                    let recent = &st.ts[st.ts.len().saturating_sub(10)..];
                    let deltas: Vec<i64> = recent
                        .windows(2)
                        .map(|w| w[1] as i64 - w[0] as i64)
                        .collect();
                    if let Some(c) = cv(&deltas) {
                        computed_cv = Some(c);
                        if c < cfg.jitter_ratio {
                            jitter_tripped = true;
                        }
                    }
                }

                if let Some(j) = ctx.ja4 {
                    st.last_ja4 = Some(j.to_string());
                }
                push_bounded(&mut st.ts, now_millis, MAX_TS_PER_SESSION);

                let mut nav_tripped = false;
                let mut nav_pages = 0usize;
                if track_nav {
                    if let Some(p) = ctx.path {
                        let win_ms = cfg.nav_velocity_window_ms.max(1000);
                        let max_pages = cfg.nav_velocity_max_pages.max(2);
                        st.recent_paths
                            .retain(|(ts, _)| now_millis.saturating_sub(*ts) <= win_ms);
                        if !st.recent_paths.iter().any(|(_, existing)| existing == p) {
                            push_bounded(
                                &mut st.recent_paths,
                                (now_millis, p.to_string()),
                                max_pages.saturating_mul(2),
                            );
                        }
                        nav_pages = st.recent_paths.len();
                        if nav_pages >= max_pages {
                            nav_tripped = true;
                        }
                    }
                }
                (
                    lab_tripped,
                    auto_js,
                    clk_skew,
                    cross_tripped,
                    consented_s,
                    consented_ms,
                    consented_seq,
                    bot_ev_s,
                    bot_ev_seq,
                    nav_tripped,
                    prev_ts_len,
                    has_js_obs,
                    has_js_env,
                    has_js_clock,
                    jitter_tripped,
                    computed_cv,
                    nav_pages,
                )
            })
        } else {
            (
                false, false, false, false, 0, 0, 0, 0, 0, false, 0, false, false, false, false,
                None, 0,
            )
        };

        if uniform_jitter_tripped {
            sig.push(Signal {
                name: "uniform_jitter",
                weight: w.uniform_jitter,
            });
        }

        if nav_velocity_tripped {
            sig.push(Signal {
                name: "nav_velocity_linear",
                weight: w.nav_velocity_linear,
            });
        }

        let probe_tripped = verified_session && self.agent_evidence(&sid);
        if probe_tripped {
            sig.push(Signal {
                name: "probe_hit_no_beacon",
                weight: w.probe_hit_no_beacon,
            });
        }
        if labyrinth_tripped {
            sig.push(Signal {
                name: "labyrinth_hit",
                weight: w.labyrinth_hit,
            });
        }
        if automated_js {
            sig.push(Signal {
                name: "headless_js",
                weight: w.headless_js,
            });
        }
        if clock_skew_js {
            sig.push(Signal {
                name: "clock_skew_js",
                weight: w.clock_skew_js,
            });
        }
        if cross_surface_tripped {
            sig.push(Signal {
                name: "cross_surface",
                weight: w.cross_surface,
            });
        }

        // Session explicitly confirmed "I am human" consent, then triggered hard bot-only evidence
        // strictly AFTER consent was granted. Uses per-session monotonic sequence numbers when both
        // events occurred in-memory (disambiguating same-second order), and strict `>` on seconds for
        // cookie-only fallback (emitting `consent_order_ambiguous` in `unknowns` on equal seconds).
        let mut consent_order_ambiguous = false;
        let effective_consent_s = if consent_granted_s > 0 {
            Some(consent_granted_s)
        } else {
            consent::extract_consent_cookie(ctx.headers).and_then(|ck| {
                consent::verify_consent_cookie(
                    ck,
                    &cfg.consent.terms_hash(),
                    cfg.consent.cookie_ttl_days,
                    &sid,
                    &cfg.store.session_secret,
                )
            })
        };
        if let Some(c_ts) = effective_consent_s {
            let (probe_after, probe_ambig) = if probe_tripped {
                self.probe_evidence_after_consent(&sid, c_ts, consent_granted_ms)
            } else {
                (false, false)
            };
            let has_hard_bot = labyrinth_tripped || automated_js || cross_surface_tripped;
            let (hard_after, hard_ambig) = if !has_hard_bot {
                (false, false)
            } else if consent_granted_seq > 0 && last_bot_evidence_seq > 0 {
                (last_bot_evidence_seq > consent_granted_seq, false)
            } else if last_bot_evidence_s > c_ts {
                (true, false)
            } else if last_bot_evidence_s == c_ts {
                (false, true)
            } else {
                (false, false)
            };
            if probe_after || hard_after {
                sig.push(Signal {
                    name: "consent_misrepresentation",
                    weight: w.consent_misrepresentation,
                });
                self.lock().stats.consent_misrepresented += 1;
            } else if probe_ambig || hard_ambig {
                consent_order_ambiguous = true;
            }
        }

        // Honest uncertainty tracking: explicitly note unobserved or ambiguous channels
        let mut unknowns = Vec::new();
        if !verified_session {
            unknowns.push("session_unverified");
        }
        if ctx.ja4.is_none() {
            unknowns.push("tls_unterminated");
        }
        if !js_observed {
            unknowns.push("js_unobserved");
        } else {
            if !js_env_seen {
                unknowns.push("js_env_unobserved");
            }
            if !js_clock_seen {
                unknowns.push("js_clock_unobserved");
            }
        }
        if ts_len < 6 {
            unknowns.push("timing_insufficient");
        }
        if consent_order_ambiguous {
            unknowns.push("consent_order_ambiguous");
        }

        #[cfg(not(feature = "ml-classifier"))]
        let _ = (timing_cv, recent_paths_len);

        // Optional local behavioral classifier (`--features ml-classifier`):
        // strictly respects unobserved channels (`None`) per independent source, evaluates
        // against the atomically-paired `RuntimeBundle` model + config, and never increases
        // score when observed_count < min_observed_features.
        #[cfg(feature = "ml-classifier")]
        if cfg.classifier.enabled && !rt.model_source.starts_with("error:") {
            let max_pages = cfg.nav_velocity_max_pages.max(2) as f32;
            let feats = classifier::BehavioralFeatures {
                tls_non_browser: ctx.ja3_browser.map(|b| if b { 0.0 } else { 1.0 }),
                ua_automated: Some(if UA_PATTERNS.iter().any(|p| ua.contains(p)) {
                    1.0
                } else {
                    0.0
                }),
                missing_accept_lang: Some(
                    if ctx
                        .headers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("accept-language"))
                    {
                        0.0
                    } else {
                        1.0
                    },
                ),
                missing_sec_fetch: if ctx.method.eq_ignore_ascii_case("GET") {
                    Some(if has_sec { 0.0 } else { 1.0 })
                } else {
                    None
                },
                timing_regularity: if verified_session && ts_len >= 6 {
                    timing_cv.map(|c| (1.0 - c.clamp(0.0, 1.0)) as f32)
                } else {
                    None
                },
                nav_velocity_ratio: if verified_session && track_nav {
                    Some(((recent_paths_len as f32) / max_pages).clamp(0.0, 1.0))
                } else {
                    None
                },
                js_automated: if verified_session && js_env_seen {
                    Some(if automated_js { 1.0 } else { 0.0 })
                } else {
                    None
                },
                js_clock_skew: if verified_session && js_clock_seen {
                    Some(if clock_skew_js { 1.0 } else { 0.0 })
                } else {
                    None
                },
            };
            match rt.classifier_model.evaluate(&feats, &cfg.classifier) {
                classifier::ClassifierOutcome::InsufficientFeatures { .. } => {
                    unknowns.push("classifier_insufficient_features");
                }
                classifier::ClassifierOutcome::Scored { weight, .. } if weight > 0 => {
                    sig.push(Signal {
                        name: "ml_behavioral_score",
                        weight,
                    });
                }
                classifier::ClassifierOutcome::Scored { .. } => {}
            }
        }

        let mut score = sig.iter().map(|s| s.weight).sum::<u32>().min(100);
        let (mut action, base_reason) = self.action_for_with_reason(score, &sid);
        let mut action_reason: Option<String> = base_reason.map(str::to_string);

        // Declarative Policy-as-Data rules (`guard.json` `"policies": [...]`)
        if !cfg.policies.is_empty() {
            let sig_slice: Vec<&'static str> = sig.iter().map(|s| s.name).collect();
            let pol_out = policy_dsl::evaluate_policies(
                &cfg.policies,
                &policy_dsl::PolicyInput {
                    path: ctx.path.unwrap_or("/"),
                    method: ctx.method,
                    ua: ctx.ua,
                    ip: ctx.ip,
                    ja4: ctx.ja4,
                    ja4h: ctx.ja4h,
                    tls_browser: ctx.ja3_browser,
                    headers: ctx.headers,
                    score,
                    action,
                    signals: &sig_slice,
                    unknowns: &unknowns,
                    session_verified: verified_session,
                },
            );
            if !pol_out.matched_rules.is_empty() {
                let score_changed = pol_out.score != score;
                score = pol_out.score;
                let pol_reason = pol_out
                    .reason
                    .unwrap_or_else(|| format!("policy:{}", pol_out.matched_rules.join(",")));
                if let Some(ov) = pol_out.action_override {
                    action = ov;
                    action_reason = Some(pol_reason);
                } else if score_changed {
                    let (re_act, re_reason) = self.action_for_with_reason(score, &sid);
                    action = re_act;
                    action_reason = re_reason.map(str::to_string).or(Some(pol_reason));
                } else if action_reason.is_none() {
                    action_reason = Some(pol_reason);
                }
                sig.push(Signal {
                    name: "policy_rule",
                    weight: 0,
                });
            }
        }

        let sig_names: Vec<String> = sig.iter().map(|s| s.name.to_string()).collect();
        {
            let mut g = self.lock();
            g.stats.requests_total += 1;
            *g.stats.actions.entry(action.to_string()).or_insert(0) += 1;
            if !verified_session && (action == "allow" || action == "allow_with_notice") {
                g.stats.allow_unverified_session_total += 1;
            }
            for s in &sig {
                *g.stats.signals.entry(s.name.to_string()).or_insert(0) += 1;
            }
            if let Some(j) = ctx.ja4 {
                if g.stats.ja4_counts.len() < MAX_TRACKED_JA4 || g.stats.ja4_counts.contains_key(j) {
                    *g.stats.ja4_counts.entry(j.to_string()).or_insert(0) += 1;
                }
            }
        }
        if score >= cfg.mandates.audit_inspect_min_score {
            self.enqueue_audit(
                "inspect",
                &sid,
                ctx.method,
                ctx.path.unwrap_or("/"),
                score,
                action,
                sig_names,
                None,
                action_reason,
            );
        }

        // Rolling-window FP circuit-breaker on browser-classified TLS traffic
        if cfg.fp_guard.enabled && ctx.ja3_browser == Some(true) {
            let enforced = matches!(action, "challenge" | "trap" | "block");
            let win_cap = cfg.fp_guard.window_size.clamp(10, 2000);
            let min_samples = cfg.fp_guard.min_browser_samples.clamp(5, win_cap);
            let now = now_s();
            let newly_tripped = {
                let mut fp = self
                    .fp_guard_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                while fp.window.len() >= win_cap {
                    if fp.window.pop_front() == Some(true) {
                        fp.enforced_count = fp.enforced_count.saturating_sub(1);
                    }
                }
                fp.window.push_back(enforced);
                if enforced {
                    fp.enforced_count += 1;
                }
                if fp.window.len() >= min_samples && fp.tripped_until_s <= now {
                    let ratio = (fp.enforced_count as f64) / (fp.window.len() as f64);
                    if ratio > cfg.fp_guard.max_browser_enforced_ratio {
                        fp.tripped_until_s = now.saturating_add(cfg.fp_guard.cooldown_s.max(10));
                        Some((fp.enforced_count, fp.window.len()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((enf, total)) = newly_tripped {
                self.lock().stats.fp_guard_trips += 1;
                self.enqueue_audit(
                    "fp_guard_tripped",
                    &sid,
                    ctx.method,
                    ctx.path.unwrap_or("/"),
                    score,
                    if cfg.fp_guard.auto_shadow { "shadow" } else { "alert" },
                    vec!["fp_guard_tripped".to_string()],
                    None,
                    Some(format!("browser_enforced={enf}/{total}")),
                );
            }
        }

        Verdict {
            score,
            action,
            signals: sig,
            session_id: sid,
            ja4: ctx.ja4.map(str::to_string),
            ja4h: ctx.ja4h.map(str::to_string),
            unknowns,
            mandate_id: None,
        }
    }

    /// Returns `(strictly_after, same_second_ambiguous)` for un-beaconed probe hits relative to consent.
    fn probe_evidence_after_consent(&self, sid: &str, consent_s: u64, consent_ms: u64) -> (bool, bool) {
        let cfg = self.config();
        let now = now_ms();
        let grace = cfg.evidence_grace_ms;
        self.sessions.with_session(sid, |opt| {
            let Some(st) = opt else {
                return (false, false);
            };
            let mut ambiguous = false;
            for (tok, ts_ms) in &st.hits {
                if st.beacons.iter().any(|b| b == tok) || now.saturating_sub(*ts_ms) < grace {
                    continue;
                }
                if consent_ms > 0 {
                    if *ts_ms > consent_ms {
                        return (true, false);
                    }
                } else {
                    let hit_s = *ts_ms / 1000;
                    if hit_s > consent_s {
                        return (true, false);
                    }
                    if hit_s == consent_s {
                        ambiguous = true;
                    }
                }
            }
            (false, ambiguous)
        })
    }

    pub fn action_for(&self, score: u32, sid: &str) -> &'static str {
        self.action_for_with_reason(score, sid).0
    }

    fn action_for_with_reason(&self, score: u32, sid: &str) -> (&'static str, Option<&'static str>) {
        let cfg = self.config();
        let th = &cfg.thresholds;
        let s = score.min(100);
        if s >= th.block {
            return ("block", None);
        }
        if s >= th.trap {
            return ("trap", None);
        }
        if cfg.paywall.enabled && cfg.paywall.trigger_score.is_some_and(|t| s >= t) {
            return ("paywall", None);
        }
        if s >= th.challenge {
            let graced = Self::is_verified_session(sid)
                && self
                    .sessions
                    .with_session(sid, |opt| opt.is_some_and(|st| st.passed_until > now_s()));
            if graced {
                return ("warn", Some("pow_grace_downgrade"));
            }
            return ("challenge", None);
        }
        if s >= th.tarpit {
            return ("tarpit", None);
        }
        if s >= th.warn {
            return ("warn", None);
        }
        ("allow", None)
    }
}

fn next_event_seq(st: &mut Session) -> u64 {
    st.event_seq = st.event_seq.saturating_add(1);
    st.event_seq
}

fn header_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(v) = headers.get(name) {
        return Some(v.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn is_static_asset_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
        ".woff2", ".ttf", ".map", ".json",
    ];
    EXTS.iter().any(|e| low.ends_with(e))
}

/// Filter requests counted toward `nav_velocity_linear` so SPA/Next.js XHR/fetch bursts
/// do not falsely trigger page-traversal velocity alerts for real humans.
fn is_navigation_candidate(method: &str, path: &str, headers: &HashMap<String, String>) -> bool {
    if !method.eq_ignore_ascii_case("GET") || is_static_asset_path(path) {
        return false;
    }
    // Explicit Fetch Metadata: only top-level document navigations count when Sec-Fetch-Dest is sent
    if let Some(dest) = header_ci(headers, "sec-fetch-dest") {
        return dest.trim().eq_ignore_ascii_case("document");
    }
    // Exclude explicit XHR/fetch/JSON-only SPA API calls
    if header_ci(headers, "x-requested-with").is_some() {
        return false;
    }
    if let Some(acc) = header_ci(headers, "accept") {
        let low = acc.to_ascii_lowercase();
        if low.contains("application/json") && !low.contains("text/html") && !low.contains("*/*") {
            return false;
        }
    }
    !path.starts_with("/api/")
}

fn cv(deltas: &[i64]) -> Option<f64> {
    let n = deltas.len();
    if n < 2 {
        return None;
    }
    let mean = deltas.iter().sum::<i64>() as f64 / n as f64;
    let var = deltas
        .iter()
        .map(|d| (*d as f64 - mean).powi(2))
        .sum::<f64>()
        / n as f64;
    Some(var.sqrt() / mean.abs().max(1e-9))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nav_velocity_linear_flags_rapid_unique_page_crawl_but_ignores_assets_and_spa_api() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // Static assets do not trigger nav_velocity_linear
        for i in 0..12 {
            let p = format!("/static/chunk-{i}.js");
            let v = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "203.0.113.10",
                session: Some("asset-user"),
                ja3_browser: Some(true),
                ja4: None,
                ja4h: None,
                path: Some(&p),
            });
            assert!(!v.signals.iter().any(|s| s.name == "nav_velocity_linear"));
        }

        // SPA XHR/fetch API calls (Sec-Fetch-Dest: empty or /api/*) do NOT falsely trigger!
        let mut spa_h = h.clone();
        spa_h.insert("sec-fetch-dest".into(), "empty".into());
        for i in 0..12 {
            let p = format!("/api/v1/widget-{i}");
            let v = core.inspect(Ctx {
                headers: &spa_h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "203.0.113.12",
                session: Some("spa-human"),
                ja3_browser: Some(true),
                ja4: None,
                ja4h: None,
                path: Some(&p),
            });
            assert!(!v.signals.iter().any(|s| s.name == "nav_velocity_linear"));
        }

        // Rapid traversal of 8 unique content pages within 10s triggers nav_velocity_linear (+30)
        let mut triggered = false;
        for i in 0..8 {
            let p = format!("/articles/topic-{i}");
            let v = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "203.0.113.11",
                session: Some("agentic-crawler"),
                ja3_browser: Some(true),
                ja4: None,
                ja4h: None,
                path: Some(&p),
            });
            if v.signals.iter().any(|s| s.name == "nav_velocity_linear") {
                triggered = true;
            }
        }
        assert!(triggered, "expected nav_velocity_linear on 8 rapid unique pages");
    }

    #[test]
    fn presets_generate_valid_configs_with_unique_secrets() {
        for preset in ["anti-scraper", "publisher", "mcp-gateway", "agent-gateway", "llm-gateway"] {
            let json = Config::preset_json(preset).expect("valid preset");
            let cfg = Config::try_from_json(&json).expect("preset parses cleanly");
            assert!(
                cfg.default_secret_warnings().is_empty(),
                "preset {preset} must not ship default secrets"
            );
        }
        assert!(Config::preset_json("unknown-preset").is_err());
    }

    #[test]
    fn action_boundaries() {
        let core = GuardCore::new(None);
        assert_eq!(core.action_for(19, "a"), "allow");
        assert_eq!(core.action_for(20, "a"), "warn");
        assert_eq!(core.action_for(40, "a"), "tarpit");
        assert_eq!(core.action_for(60, "a"), "challenge");
        assert_eq!(core.action_for(75, "a"), "trap");
        assert_eq!(core.action_for(90, "a"), "block");
    }

    #[test]
    fn sid_resolution() {
        let core = GuardCore::new(None);
        let signed = core.sign_session_id("abc123");
        let mut h = HashMap::new();
        h.insert("cookie".into(), format!("guard_sid={signed}; other=x"));
        let ctx = Ctx {
            headers: &h,
            method: "GET",
            ua: "x",
            ip: "1.2.3.4",
            session: Some("explicit"),
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: None,
        };
        assert_eq!(core.resolve_sid(&ctx), "explicit");
        let ctx2 = Ctx {
            headers: &h,
            method: "GET",
            ua: "x",
            ip: "1.2.3.4",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: None,
        };
        assert_eq!(core.resolve_sid(&ctx2), "ck:abc123");

        let mut forged = HashMap::new();
        forged.insert("cookie".into(), "guard_sid=forged-by-attacker".into());
        forged.insert("x-guard-session".into(), "attacker-session".into());
        let ctx3 = Ctx {
            headers: &forged,
            method: "GET",
            ua: "x",
            ip: "1.2.3.4",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: None,
        };
        assert!(core.resolve_sid(&ctx3).starts_with("ip:"));
    }

    #[test]
    fn probe_hit_records_and_triggers_evidence() {
        let core = GuardCore::new(None);
        let old_ts = now_ms().saturating_sub(core.config().evidence_grace_ms + 500);
        assert!(core.note_probe_hit_at("sid-ev", "ptok1", old_ts));
        assert!(core.agent_evidence("sid-ev"));

        core.mark_beacons("sid-ev", &["ptok1".to_string()]);
        assert!(!core.agent_evidence("sid-ev"));
    }

    #[test]
    fn pow_challenge_is_single_use_and_grants_grace() {
        let core = GuardCore::new(None);
        let tok = core.pow_issue("sid-once", "/");
        let n = pow_solve(&tok, core.config().pow_difficulty, core.config().pow_memory_kib, 500_000)
            .expect("nonce found");
        assert!(core.pow_verify(&tok, &n));
        assert!(!core.pow_verify(&tok, &n));
        assert_eq!(core.action_for(65, "sid-once"), "warn");
    }

    #[test]
    fn pow_memory_hard_and_tls_session_binding_block_solver_relay() {
        // Golden cross-language vector: bit-exact parity across Rust, Browser JS, and Python
        assert_eq!(
            pow_digest("test-token-2026", "2a", 64),
            "25f1662bc668994540b5b3fc55f9014f54b95602b7e083770fe58c8beecea6ed"
        );
        let core = GuardCore::new(None);
        let ja4_chrome = "t13d1516h2_8daaf6152771_b186095e22b6";
        let ja4_curl = "t13d0807h1_111111111111_222222222222";
        let tok = core.pow_issue_bound("ck:alice", "/article", Some(ja4_chrome));
        let n = pow_solve(&tok, core.config().pow_difficulty, core.config().pow_memory_kib, 500_000)
            .expect("nonce found");

        // 1) Cross-TLS relay (different JA4) MUST fail
        assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_curl)));
        // 2) Plaintext / missing JA4 relay MUST fail when bound to JA4
        assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), None));
        // 3) Cross-session relay (different signed session cookie) MUST fail
        assert!(!core.pow_verify_bound(&tok, &n, Some("ck:bob"), Some(ja4_chrome)));
        // 4) Matching session + matching JA4 MUST succeed (and consume single-use token)
        assert!(core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_chrome)));
        assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_chrome)));
    }

    #[test]
    fn store_cleanup_evicts_expired_entries() {
        let mut cfg = Config::default();
        cfg.store.session_ttl_s = 10;
        cfg.store.challenge_ttl_s = 10;
        let core = GuardCore::new(Some(cfg));
        core.touch_ts("old-sid");
        let tok = core.pow_issue("old-sid", "/");
        core.sessions.with_existing_mut("old-sid", |s| {
            s.last_seen_s = now_s().saturating_sub(100);
        });
        {
            let mut g = core.lock();
            g.challenges.get_mut(&tok).unwrap().created_s = now_s().saturating_sub(100);
        }
        core.cleanup_expired();
        assert!(core.peek_session("old-sid").is_none());
        assert!(!core.lock().challenges.contains_key(&tok));
    }

    #[test]
    fn labyrinth_hit_and_headless_js_escalate_score() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        let tel = BeaconTelemetry {
            webdriver: true,
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("sid-hl", &["ptok1".into()], Some(&tel));
        let v1 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.2.3.4",
            session: Some("sid-hl"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_000000000000_000000000000"),
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v1.score, 45);
        assert_eq!(v1.action, "tarpit");
        assert!(v1.signals.iter().any(|s| s.name == "headless_js"));

        assert_eq!(core.note_labyrinth_hit("sid-hl", "idx-abc"), 1);
        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.2.3.4",
            session: Some("sid-hl"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_000000000000_000000000000"),
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v2.score, 100);
        assert_eq!(v2.action, "block");
        assert!(v2.signals.iter().any(|s| s.name == "labyrinth_hit"));
    }

    #[test]
    fn watermark_and_canary_attribution_roundtrip() {
        let core = GuardCore::new(None);
        let (canary_id, zw) = core.issue_watermark("ck:agent42", "/secret", Some("t13d1010h1_aaa"));
        let leaked = format!("Extracted article text.{zw} Source ref: {canary_id}");
        let (wms, recs) = core.decode_leaked_text(&leaked);
        assert_eq!(wms.len(), 1);
        assert!(wms[0].verified);
        assert_eq!(wms[0].sid_tag, "ck:agent42");
        assert_eq!(wms[0].ja4_hint.as_deref(), Some("t13d1010h1"));
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].sid, "ck:agent42");
        assert_eq!(recs[0].path, "/secret");
    }

    #[test]
    fn allowlist_and_metrics_snapshot_work() {
        let mut cfg = Config::default();
        cfg.allowlist.paths.push("/healthz".into());
        cfg.allowlist.ips.push("10.0.0.0/8".into());
        let core = GuardCore::new(Some(cfg));
        let h = HashMap::new();

        let v1 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "203.0.113.5",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/healthz"),
        });
        assert_eq!(v1.action, "allow");
        assert_eq!(v1.score, 0);

        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "10.1.2.3",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/docs"),
        });
        assert_eq!(v2.action, "allow");

        let v3 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "203.0.113.5",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/docs"),
        });
        assert_eq!(v3.action, "challenge");

        let snap = core.stats_snapshot();
        assert_eq!(snap.requests_total, 3);
        assert_eq!(snap.allowlisted_total, 2);
        assert_eq!(snap.actions.get("allow").copied(), Some(2));
        assert_eq!(snap.actions.get("challenge").copied(), Some(1));
        let prom = snap.to_prometheus();
        assert!(prom.contains("guardkit_requests_total 3"));
        assert!(prom.contains("guardkit_allowlisted_total 2"));
        assert!(prom.contains("guardkit_actions_total{action=\"challenge\"} 1"));
    }

    #[test]
    fn cross_surface_probe_and_labyrinth_correlate_both_sessions() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        core.register_probes("ck:aaaa", &["p_shared_tok".into()]);
        core.register_labyrinth_seed("ck:aaaa", "idx-shared");

        core.note_probe_hit("ck:bbbb", "p_shared_tok");
        let va = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.1.1.1",
            session: Some("ck:aaaa"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        let vb = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "2.2.2.2",
            session: Some("ck:bbbb"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert!(va.signals.iter().any(|s| s.name == "cross_surface"));
        assert!(vb.signals.iter().any(|s| s.name == "cross_surface"));
        assert_eq!(va.score, 50);
        assert_eq!(vb.score, 50);

        core.note_labyrinth_hit("ck:cccc", "idx-shared");
        let va2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.1.1.1",
            session: Some("ck:aaaa"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        let vc = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "3.3.3.3",
            session: Some("ck:cccc"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(va2.action, "block");
        assert_eq!(vc.action, "block");

        // Fetching a verified session's probe from a cookie-less IP still flags the verified
        // origin session without polluting the shared unverified `ip:` bucket.
        core.register_probes("ck:origin2", &["p_tok2".into()]);
        core.note_probe_hit("ip:dddd", "p_tok2");
        let v_orig2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "4.4.4.4",
            session: Some("ck:origin2"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert!(v_orig2.signals.iter().any(|s| s.name == "cross_surface"));
        assert!(core.peek_session("ip:dddd").is_none());
    }

    #[test]
    fn state_snapshot_export_import_preserves_consents_and_file_roundtrip() {
        let core1 = GuardCore::new(None);
        core1.note_labyrinth_hit("ck:sync1", "idx-1");
        let (cid, _) = core1.issue_watermark("ck:sync1", "/doc", Some("t13d1010h1_a"));
        core1.record_consent("ck:sync1", "203.0.113.5", None, "Mozilla/5.0", "ru");

        let tmp_path = std::env::temp_dir().join(format!(
            "guardkit-state-test-{}.json",
            random_hex(6)
        ));
        core1.save_state_file(&tmp_path).unwrap();

        let core2 = GuardCore::new(None);
        let merged = core2.load_state_file(&tmp_path).unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        assert_eq!(merged, 1);
        let s2 = core2.peek_session("ck:sync1").unwrap();
        assert_eq!(s2.labyrinth_hits, 1);
        assert!(s2.consent_granted_s > 0);
        assert_eq!(core2.lookup_canary(&cid).unwrap().sid, "ck:sync1");
        let ev = core2.consent_evidence("ck:sync1");
        assert!(ev.get("consent").and_then(|c| c.get("lang")).and_then(|v| v.as_str()) == Some("ru"));
    }

    #[test]
    fn two_channel_beacon_clock_contradiction_flags_session_but_respects_hidden_tab() {
        let core = GuardCore::new(None);
        core.register_probes("ck:clk1", &["p_clk1".into()]);

        let hidden_tel = BeaconTelemetry {
            client_elapsed_ms: Some(300),
            raf_frames: Some(0),
            tab_hidden: true,
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("ck:clk1", &["p_clk1".into()], Some(&hidden_tel));
        assert!(!core.peek_session("ck:clk1").unwrap().clock_skew_js);

        let spoof_tel = BeaconTelemetry {
            client_elapsed_ms: Some(60_000),
            raf_frames: Some(2),
            tab_hidden: false,
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("ck:clk1", &["p_clk1".into()], Some(&spoof_tel));
        assert!(core.peek_session("ck:clk1").unwrap().clock_skew_js);

        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.2.3.4",
            session: Some("ck:clk1"),
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert!(v.signals.iter().any(|s| s.name == "clock_skew_js"));
        assert!(v.unknowns.contains(&"tls_unterminated"));
    }

    #[test]
    fn replay_preserves_recon_probe_and_pow_grace_before_and_after_expiry() {
        let mut cfg = Config::default();
        cfg.mandates.audit_inspect_min_score = 1;
        let core = GuardCore::new(Some(cfg.clone()));

        // 1) Recon probe path (`/.env` -> 50 = tarpit) must replay identically under same config
        let mut bh = HashMap::new();
        bh.insert("accept-language".into(), "en-US".into());
        bh.insert("sec-fetch-mode".into(), "navigate".into());
        let v_recon = core.inspect(Ctx {
            headers: &bh,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.1.2.3",
            session: Some("ck:recon1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/.env"),
        });
        assert_eq!(v_recon.score, 50);
        assert_eq!(v_recon.action, "tarpit");

        // 2) Active PoW grace downgrades challenge (score 60) -> warn and records pow_grace_downgrade
        let tok = core.pow_issue("ck:grace1", "/");
        let solved_nonce = pow_solve(&tok, cfg.pow_difficulty, cfg.pow_memory_kib, 500_000);
        assert!(core.pow_verify(&tok, solved_nonce.as_deref().unwrap()));

        let empty_h = HashMap::new();
        let v_during = core.inspect(Ctx {
            headers: &empty_h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "10.1.2.4",
            session: Some("ck:grace1"),
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v_during.score, 60);
        assert_eq!(v_during.action, "warn");

        // 3) After grace expires, identical score produces challenge
        core.sessions.with_existing_mut("ck:grace1", |s| {
            s.passed_until = 1;
        });
        let v_after = core.inspect(Ctx {
            headers: &empty_h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "10.1.2.4",
            session: Some("ck:grace1"),
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v_after.score, 60);
        assert_eq!(v_after.action, "challenge");

        // Replay under identical config must show 0 changes and 0 unreproducible rows
        let diff = core.replay_policy(&cfg);
        assert_eq!(diff.total_inspected, 3);
        assert_eq!(diff.changed, 0);
        assert_eq!(diff.unreproducible, 0);
    }

    #[test]
    fn consent_misrepresentation_excludes_soft_clock_skew_and_respects_event_order() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // 1) Consented session with ONLY clock_skew_js (35) must NOT fire consent_misrepresentation (55 -> 90 block)
        core.record_consent("ck:c_clk", "10.2.0.1", None, "Mozilla/5.0 Chrome/131.0", "en");
        let skew_tel = BeaconTelemetry {
            client_elapsed_ms: Some(400),
            raf_frames: Some(0),
            tab_hidden: false,
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("ck:c_clk", &["p1".into()], Some(&skew_tel));
        let v_clk = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.2.0.1",
            session: Some("ck:c_clk"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v_clk.score, 35);
        assert_eq!(v_clk.action, "warn");
        assert!(!v_clk.signals.iter().any(|s| s.name == "consent_misrepresentation"));

        // 2) Same-second pre-consent bot evidence followed by consent does NOT fire consent_misrepresentation
        core.note_labyrinth_hit("ck:c_ord", "seed1");
        core.record_consent("ck:c_ord", "10.2.0.2", None, "Mozilla/5.0 Chrome/131.0", "en");
        let v_pre = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.2.0.2",
            session: Some("ck:c_ord"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(!v_pre.signals.iter().any(|s| s.name == "consent_misrepresentation"));

        // 3) Same-second hard bot evidence AFTER consent DOES fire consent_misrepresentation
        core.note_labyrinth_hit("ck:c_ord", "seed2");
        let v_post = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.2.0.2",
            session: Some("ck:c_ord"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(v_post.signals.iter().any(|s| s.name == "consent_misrepresentation"));
        assert_eq!(v_post.action, "block");

        // 4) Cookie-only same-second ambiguity (no in-memory consent_seq) -> does NOT fire and marks unknown
        core.note_labyrinth_hit("ck:c_ambig", "seed3");
        let ts_s = core.peek_session("ck:c_ambig").unwrap().last_bot_evidence_s;
        let cfg = core.config();
        let ck = consent::sign_consent_cookie(
            &cfg.consent.terms_hash(),
            ts_s,
            "ck:c_ambig",
            &cfg.store.session_secret,
        );
        let mut h_ck = h.clone();
        h_ck.insert("cookie".into(), format!("guard_consent={ck}"));
        let v_ambig = core.inspect(Ctx {
            headers: &h_ck,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.2.0.3",
            session: Some("ck:c_ambig"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(!v_ambig.signals.iter().any(|s| s.name == "consent_misrepresentation"));
        assert!(v_ambig.unknowns.contains(&"consent_order_ambiguous"));
    }

    #[test]
    fn js_unobserved_separates_image_probe_empty_beacon_and_measured_telemetry() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // 1) Image probe hit alone (no JS beacon) -> js_unobserved MUST remain set
        core.note_probe_hit("ck:js1", "tok1");
        let v1 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.3.0.1",
            session: Some("ck:js1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(v1.unknowns.contains(&"js_unobserved"));

        // 2) Beacon token without telemetry payload -> js_unobserved STILL set
        core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], None);
        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.3.0.1",
            session: Some("ck:js1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(v2.unknowns.contains(&"js_unobserved"));

        // 3) Empty JSON object `{}` deserialized into BeaconTelemetry -> js_unobserved STILL set
        let empty_json_tel: BeaconTelemetry = serde_json::from_str("{}").unwrap();
        assert!(!empty_json_tel.has_measurements());
        core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], Some(&empty_json_tel));
        let v2b = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.3.0.1",
            session: Some("ck:js1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(v2b.unknowns.contains(&"js_unobserved"));

        // 4) Beacon with structured telemetry measurements -> js_unobserved clears
        let ok_tel = BeaconTelemetry {
            client_elapsed_ms: Some(120),
            raf_frames: Some(7),
            tab_hidden: false,
            ..Default::default()
        };
        assert!(ok_tel.has_measurements());
        core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], Some(&ok_tel));
        let v3 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "10.3.0.1",
            session: Some("ck:js1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/"),
        });
        assert!(!v3.unknowns.contains(&"js_unobserved"));
    }

    #[test]
    fn beacon_telemetry_distinguishes_missing_negative_sentinel_and_zero() {
        // 1) Missing or null fields -> None (unobserved)
        let null_tel: BeaconTelemetry = serde_json::from_str(r#"{"el":null,"rf":null}"#).unwrap();
        assert_eq!(null_tel.client_elapsed_ms, None);
        assert_eq!(null_tel.raf_frames, None);
        assert!(!null_tel.has_measurements());
        assert!(!null_tel.has_clock_contradiction(Some(500)));

        // 2) Negative sentinels (-1 for unavailable browser APIs) -> None, never coerced to 0
        let neg_tel: BeaconTelemetry = serde_json::from_str(r#"{"el":-1,"rf":-1}"#).unwrap();
        assert_eq!(neg_tel.client_elapsed_ms, None);
        assert_eq!(neg_tel.raf_frames, None);
        assert!(!neg_tel.has_measurements());
        assert!(!neg_tel.has_clock_contradiction(Some(500)));

        // 3) Partial API availability: negative sentinel on one field preserves other measurements
        let partial_tel: BeaconTelemetry =
            serde_json::from_str(r#"{"el":-1,"rf":0,"wd":true}"#).unwrap();
        assert_eq!(partial_tel.client_elapsed_ms, None);
        assert_eq!(partial_tel.raf_frames, Some(0));
        assert!(partial_tel.webdriver);
        assert!(partial_tel.has_measurements());
        assert!(partial_tel.is_automated());
        // With el=None (unavailable), rf=0 alone does not trigger clock_contradiction
        assert!(!partial_tel.has_clock_contradiction(Some(500)));

        // 4) Explicitly measured zero frames with >=200ms elapsed IS distinct from None
        let zero_tel: BeaconTelemetry =
            serde_json::from_str(r#"{"el":250,"rf":0,"hd":false}"#).unwrap();
        assert_eq!(zero_tel.client_elapsed_ms, Some(250));
        assert_eq!(zero_tel.raf_frames, Some(0));
        assert!(zero_tel.has_measurements());
        assert!(zero_tel.has_clock_contradiction(Some(250)));
    }

    #[test]
    fn compliance_report_distinguishes_matched_returned_limit_and_truncation() {
        let core = GuardCore::new(None);
        let h = HashMap::new();
        core.note_labyrinth_hit("ck:cr1", "s1");
        // Emit 5 blocked inspect rows into the audit log
        for i in 0..5 {
            let p = format!("/doc/{i}");
            let v = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "curl/8.4.0",
                ip: "10.9.0.1",
                session: Some("ck:cr1"),
                ja3_browser: Some(false),
                ja4: None,
                ja4h: None,
                path: Some(&p),
            });
            assert_eq!(v.action, "block");
        }
        // Request with limit=2 -> matched=5, returned=2, truncated=true
        let rep_trunc = core.compliance_report(2);
        assert_eq!(rep_trunc["audit_integrity"]["total_rows"], 5);
        assert_eq!(rep_trunc["events_matched_total"], 5);
        assert_eq!(rep_trunc["events_returned"], 2);
        assert_eq!(rep_trunc["events_limit"], 2);
        assert_eq!(rep_trunc["events_truncated"], true);
        assert_eq!(rep_trunc["violations"].as_array().unwrap().len(), 2);

        // Request with limit=10 -> matched=5, returned=5, truncated=false
        let rep_full = core.compliance_report(10);
        assert_eq!(rep_full["events_matched_total"], 5);
        assert_eq!(rep_full["events_returned"], 5);
        assert_eq!(rep_full["events_truncated"], false);
    }

    #[test]
    fn unverified_ip_sessions_do_not_pool_history_or_mitigations_across_browsers() {
        let cfg = Config {
            nav_velocity_max_pages: 4,
            nav_velocity_window_ms: 60_000,
            ..Default::default()
        };
        let core = GuardCore::new(Some(cfg));

        let mut h_browser = HashMap::new();
        h_browser.insert("accept-language".into(), "en-US,en;q=0.9".into());
        h_browser.insert("sec-fetch-mode".into(), "navigate".into());

        // 1) Two clean browsers behind shared NAT IP without `guard_sid` cookies
        //    must not accumulate shared timing, nav velocity, telemetry, or PoW grace.
        let ip_sid = core.resolve_sid(&Ctx {
            headers: &h_browser,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.42",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/a"),
        });
        assert!(ip_sid.starts_with("ip:"));
        assert!(!GuardCore::is_verified_session(&ip_sid));

        // Attempt to taint the unverified ip: fallback via labyrinth, webdriver beacon, probe hit
        core.note_labyrinth_hit(&ip_sid, "seed-no-cookie");
        core.note_probe_hit_at(&ip_sid, "probe-no-cookie", 1);
        let wd = BeaconTelemetry {
            webdriver: true,
            zero_screen: true,
            client_elapsed_ms: Some(400),
            raf_frames: Some(0),
            ..Default::default()
        };
        core.mark_beacon_with_telemetry(&ip_sid, &["probe-no-cookie".into()], Some(&wd));

        // Visit 8 unique pages across two browsers on the same IP without cookies
        for i in 0..8 {
            let p = format!("/page/{i}");
            let v = core.inspect(Ctx {
                headers: &h_browser,
                method: "GET",
                ua: if i % 2 == 0 {
                    "Mozilla/5.0 Chrome/131.0"
                } else {
                    "Mozilla/5.0 Firefox/135.0"
                },
                ip: "198.51.100.42",
                session: None,
                ja3_browser: Some(true),
                ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
                ja4h: None,
                path: Some(&p),
            });
            assert_eq!(v.score, 0, "unverified IP session must not pool history: {:?}", v.signals);
            assert_eq!(v.action, "allow");
            assert!(v.unknowns.contains(&"session_unverified"));
            assert!(v.unknowns.contains(&"timing_insufficient"));
            assert!(v.unknowns.contains(&"js_unobserved"));
        }
        assert!(core.peek_session(&ip_sid).is_none());
        let snap_unver = core.stats_snapshot();
        assert_eq!(snap_unver.allow_unverified_session_total, 8);
        assert!(snap_unver
            .to_prometheus()
            .contains("guardkit_allow_unverified_session_total 8"));
        assert_eq!(
            core.compliance_report(10)["totals"]["allow_unverified_session_total"],
            8
        );

        // 2) Positive control: one profile WITH a valid signed `guard_sid` cookie DOES retain
        //    its own individual history and emits no `session_unverified` unknown.
        let mut h_with_ck = h_browser.clone();
        h_with_ck.insert(
            "cookie".into(),
            format!("guard_sid={}", core.sign_session_id("browser-pos-1")),
        );
        let mut last_v = None;
        for i in 0..5 {
            let p = format!("/tracked/{i}");
            last_v = Some(core.inspect(Ctx {
                headers: &h_with_ck,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "198.51.100.42",
                session: None,
                ja3_browser: Some(true),
                ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
                ja4h: None,
                path: Some(&p),
            }));
        }
        let v_pos = last_v.unwrap();
        assert!(v_pos.session_id.starts_with("ck:"));
        assert!(v_pos.signals.iter().any(|s| s.name == "nav_velocity_linear"));
        assert!(!v_pos.unknowns.contains(&"session_unverified"));
        // Verified session requests must NOT increment allow_unverified_session_total
        assert_eq!(core.stats_snapshot().allow_unverified_session_total, 8);
    }

    #[test]
    fn js_beacon_metrics_separate_delivery_session_binding_and_signal_reuse() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US,en;q=0.9".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        let wd = BeaconTelemetry {
            webdriver: true,
            client_elapsed_ms: Some(150),
            raf_frames: Some(5),
            ..Default::default()
        };

        // 1) Measured beacon without a verified session cookie (`ip:...`):
        //    accepted & counted as received+unbound; subsequent requests remain js_unobserved
        //    with score=0 (no risk escalation from missing session binding).
        core.mark_beacon_with_telemetry("ip:deadbeef0001", &["tok-u".into()], Some(&wd));
        for _ in 0..3 {
            let v = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "198.51.100.77",
                session: None,
                ja3_browser: Some(true),
                ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
                ja4h: None,
                path: Some("/article"),
            });
            assert_eq!(v.score, 0);
            assert!(v.unknowns.contains(&"js_unobserved"));
            assert!(v.unknowns.contains(&"session_unverified"));
        }

        // 2) Empty beacon delivery (`None` / `{}`) increments beacons_received only
        core.mark_beacon_with_telemetry("ck:empty1", &["tok-e".into()], Some(&BeaconTelemetry::default()));

        // 3) Single measured beacon bound to a verified session (`ck:bound1`):
        //    1 bound measurement is reused across 5 subsequent requests within session TTL,
        //    so `signals["headless_js"] == 5` while `js_measurements_bound == 1`.
        core.mark_beacon_with_telemetry("ck:bound1", &["tok-b".into()], Some(&wd));
        for _ in 0..5 {
            let v = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "198.51.100.77",
                session: Some("ck:bound1"),
                ja3_browser: Some(true),
                ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
                ja4h: None,
                path: Some("/article"),
            });
            assert!(v.signals.iter().any(|s| s.name == "headless_js"));
            assert!(!v.unknowns.contains(&"js_unobserved"));
        }

        let snap = core.stats_snapshot();
        assert_eq!(snap.js_beacons_received, 3);
        assert_eq!(snap.js_measurements_received, 2);
        assert_eq!(snap.js_measurements_unbound, 1);
        assert_eq!(snap.js_measurements_bound, 1);
        assert_eq!(snap.signals.get("headless_js").copied().unwrap_or(0), 5);

        let prom = snap.to_prometheus();
        assert!(prom.contains("guardkit_js_beacons_received_total 3"));
        assert!(prom.contains("guardkit_js_measurements_total{binding=\"received\"} 2"));
        assert!(prom.contains("guardkit_js_measurements_total{binding=\"bound\"} 1"));
        assert!(prom.contains("guardkit_js_measurements_total{binding=\"unbound\"} 1"));
    }

    #[test]
    fn declarative_policies_apply_in_inspect_and_hot_reload() {
        let cfg_json = r#"{
            "policies": [
                {
                    "id": "block-staging-non-browser",
                    "priority": 10,
                    "when": {
                        "all": [
                            { "field": "path", "op": "prefix", "value": "/staging/" },
                            { "field": "tls_browser", "op": "eq", "value": false }
                        ]
                    },
                    "then": { "action": "block", "reason": "staging_bot_block", "stop": true }
                }
            ]
        }"#;
        let cfg = Config::try_from_json(cfg_json).unwrap();
        let core = GuardCore::new(Some(cfg));
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // Base score is only 15 (ja4_mismatch), which would normally be `allow`,
        // but the declarative policy upgrades `/staging/*` + non-browser TLS to `block`.
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.5",
            session: Some("ck:pol1"),
            ja3_browser: Some(false),
            ja4: Some("t13d1516h2_nonbrowser_ja4"),
            ja4h: None,
            path: Some("/staging/app"),
        });
        assert_eq!(v.action, "block");
        assert!(v.signals.iter().any(|s| s.name == "policy_rule"));

        // Hot-reload empty policies -> request falls back to normal score=15 (`allow`)
        core.reload_config(Config::default());
        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.5",
            session: Some("ck:pol1"),
            ja3_browser: Some(false),
            ja4: Some("t13d1516h2_nonbrowser_ja4"),
            ja4h: None,
            path: Some("/staging/app"),
        });
        assert_eq!(v2.action, "allow");
    }

    #[test]
    fn fp_guard_trips_on_browser_enforcement_spike_and_enables_auto_shadow() {
        let cfg = Config {
            fp_guard: FpGuardCfg {
                enabled: true,
                min_browser_samples: 10,
                window_size: 20,
                max_browser_enforced_ratio: 0.30,
                auto_shadow: true,
                cooldown_s: 120,
            },
            policies: vec![serde_json::from_str(
                r#"{"id":"bad-block-all","priority":1,"when":{"field":"path","op":"prefix","value":"/bad-rule"},"then":{"action":"block","stop":true}}"#,
            )
            .unwrap()],
            ..Default::default()
        };
        let core = GuardCore::new(Some(cfg));
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // First 6 clean browser requests -> not tripped
        for _ in 0..6 {
            let _ = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "198.51.100.1",
                session: None,
                ja3_browser: Some(true),
                ja4: Some("t13d_browser"),
                ja4h: None,
                path: Some("/ok"),
            });
        }
        assert!(!core.is_fp_guard_tripped());
        assert!(!core.is_fp_guard_shadow_active());

        // Next 4 browser requests hit bad rule -> 4/10 = 40% > 30% -> trips FP guard & activates auto_shadow!
        for _ in 0..4 {
            let _ = core.inspect(Ctx {
                headers: &h,
                method: "GET",
                ua: "Mozilla/5.0 Chrome/131.0",
                ip: "198.51.100.1",
                session: None,
                ja3_browser: Some(true),
                ja4: Some("t13d_browser"),
                ja4h: None,
                path: Some("/bad-rule"),
            });
        }
        assert!(core.is_fp_guard_tripped());
        assert!(core.is_fp_guard_shadow_active());
        let snap = core.stats_snapshot();
        assert_eq!(snap.fp_guard_trips, 1);
        assert!(snap.fp_guard_active);
        let prom = snap.to_prometheus();
        assert!(prom.contains("guardkit_fp_guard_trips_total 1"));
        assert!(prom.contains("guardkit_fp_guard_active 1"));
    }

    #[cfg(feature = "ml-classifier")]
    #[test]
    fn ml_classifier_feature_integrates_with_inspect_and_respects_missingness() {
        let mut cfg = Config::default();
        cfg.classifier.enabled = true;
        cfg.classifier.min_observed_features = 5;
        cfg.classifier.threshold = 0.70;
        cfg.classifier.max_weight = 20;
        let core = GuardCore::new(Some(cfg));

        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());

        // 1) HTTP without TLS/JS/timing (only 3 observed features < 5): emits insufficient unknown, no score bump
        let v_sparse = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.9",
            session: None,
            ja3_browser: None,
            ja4: None,
            ja4h: None,
            path: Some("/"),
        });
        assert_eq!(v_sparse.score, 0);
        assert!(v_sparse.unknowns.contains(&"classifier_insufficient_features"));
        assert!(!v_sparse.signals.iter().any(|s| s.name == "ml_behavioral_score"));

        // 2) Full observed automated session -> classifier adds bounded `ml_behavioral_score`
        let wd = BeaconTelemetry {
            webdriver: true,
            client_elapsed_ms: Some(300),
            raf_frames: Some(0),
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("ck:ml1", &["t1".into()], Some(&wd));
        let h_empty = HashMap::new();
        let v_bot = core.inspect(Ctx {
            headers: &h_empty,
            method: "GET",
            ua: "curl/8.5.0",
            ip: "198.51.100.9",
            session: Some("ck:ml1"),
            ja3_browser: Some(false),
            ja4: Some("t13d1516h2_nonbrowser_ja4"),
            ja4h: None,
            path: Some("/article"),
        });
        assert!(v_bot.signals.iter().any(|s| s.name == "ml_behavioral_score"));
        assert!(!v_bot.unknowns.contains(&"classifier_insufficient_features"));
    }

    #[test]
    fn try_reload_config_keeps_previous_bundle_on_invalid_input_and_bumps_version() {
        let core = GuardCore::new(None);
        assert_eq!(core.config_version(), 1);

        // Invalid policy rule (unsupported operator) must fail cleanly without bumping version
        let mut bad_cfg = Config::default();
        bad_cfg.policies.push(policy_dsl::PolicyRule {
            id: "bad-op".into(),
            enabled: true,
            priority: 10,
            when: policy_dsl::PolicyExpr::Match(policy_dsl::FieldMatch {
                field: "path".into(),
                op: "regex_not_supported".into(),
                value: serde_json::json!("/.*"),
            }),
            then: policy_dsl::PolicyEffect {
                action: Some("block".into()),
                ..Default::default()
            },
        });
        assert!(core.try_reload_config(bad_cfg).is_err());
        assert_eq!(core.config_version(), 1);

        // Missing explicit model_path must reject reload rather than silently falling back
        let mut missing_model_cfg = Config::default();
        missing_model_cfg.classifier.enabled = true;
        missing_model_cfg.classifier.model_path =
            Some("/nonexistent/path/guardkit_missing_model_xyz.json".into());
        assert!(core.try_reload_config(missing_model_cfg).is_err());
        assert_eq!(core.config_version(), 1);

        // Valid config bumps version atomically
        let mut good_cfg = Config::default();
        good_cfg.thresholds.warn = 25;
        let out = core.try_reload_config(good_cfg).unwrap();
        assert_eq!(out.config_version, 2);
        assert_eq!(core.config_version(), 2);
        assert_eq!(core.config().thresholds.warn, 25);
    }

    #[test]
    fn js_clock_only_measurement_tracks_env_and_clock_separately_with_age_and_epoch() {
        let mut cfg = Config::default();
        cfg.classifier.enabled = true;
        cfg.classifier.min_observed_features = 7; // requires 7 independent features
        let core = GuardCore::new(Some(cfg));

        // JSON payload with ONLY `{"rf": 2}` -> clock observed, env NOT observed
        let clock_only: BeaconTelemetry = serde_json::from_str(r#"{"rf":2}"#).unwrap();
        assert!(clock_only.has_clock_measurements());
        assert!(!clock_only.has_env_measurements());
        core.mark_beacon_with_telemetry("ck:jssep", &["tok1".into()], Some(&clock_only));

        let sess = core.sessions.get_cloned("ck:jssep").unwrap();
        assert!(sess.js_clock_seen);
        assert!(!sess.js_env_seen);
        assert!(sess.last_js_measurement_s > 0);
        assert!(sess.last_js_clock_measurement_s > 0);
        assert_eq!(sess.last_js_env_measurement_s, 0);
        assert_eq!(sess.js_measurement_count, 1);
        assert_eq!(sess.history_epoch, 1);

        // Partial update control: env measured at t0 (simulated earlier timestamp), then clock-only
        // update must preserve env timestamp without overwriting it.
        core.sessions.with_existing_mut("ck:jssep", |st| {
            st.js_env_seen = true;
            st.last_js_env_measurement_s = 1_700_000_000;
        });
        core.mark_beacon_with_telemetry("ck:jssep", &["tok2".into()], Some(&clock_only));
        let sess_after = core.sessions.get_cloned("ck:jssep").unwrap();
        assert_eq!(sess_after.last_js_env_measurement_s, 1_700_000_000);
        assert!(sess_after.last_js_clock_measurement_s > 1_700_000_000);
        assert_eq!(sess_after.js_measurement_count, 2);
        // Reset env back to unobserved for the inspect check below
        core.sessions.with_existing_mut("ck:jssep", |st| {
            st.js_env_seen = false;
            st.last_js_env_measurement_s = 0;
        });

        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.11",
            session: Some("ck:jssep"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_chrome"),
            ja4h: None,
            path: Some("/docs"),
        });
        assert!(v.unknowns.contains(&"js_env_unobserved"));
        assert!(!v.unknowns.contains(&"js_clock_unobserved"));
        // 6 observed (tls, ua, accept_lang, sec_fetch, nav, js_clock) < 7 required
        #[cfg(feature = "ml-classifier")]
        assert!(v.unknowns.contains(&"classifier_insufficient_features"));
    }

    #[test]
    fn replay_policy_segregates_unreproducible_policy_rule_and_preserves_reason() {
        let cfg = Config::try_from_json(
            r#"{
                "mandates": { "audit_inspect_min_score": 1 },
                "policies": [
                    {
                        "id": "demo-bump",
                        "priority": 10,
                        "when": { "field": "path", "op": "prefix", "value": "/demo" },
                        "then": { "score_delta": 30, "reason": "demo_custom_reason" }
                    }
                ]
            }"#,
        )
        .unwrap();
        let core = GuardCore::new(Some(cfg.clone()));
        let mut h = HashMap::new();
        h.insert("accept-language".into(), "en-US".into());
        h.insert("sec-fetch-mode".into(), "navigate".into());
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.12",
            session: Some("ck:pol1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_chrome"),
            ja4h: None,
            path: Some("/demo"),
        });
        assert_eq!(v.action, "warn");
        assert_eq!(v.score, 30);

        let bundle = core.audit_bundle();
        let row = bundle.rows.iter().find(|r| r.kind == "inspect").unwrap();
        assert_eq!(row.reason.as_deref(), Some("demo_custom_reason"));

        // Replaying against the SAME config marks policy_rule row unreproducible without inflating `changed`
        let diff = core.replay_policy(&cfg);
        assert_eq!(diff.total_inspected, 1);
        assert_eq!(diff.reproducible, 0);
        assert_eq!(diff.unreproducible, 1);
        assert_eq!(diff.changed, 0);
    }
}
