//! guardkit-core - portable detection core + traplib (no I/O, no runtime deps).
//! Contract shared with python/node ports: inspect(ctx) -> Verdict; action matrix
//! allow|warn|tarpit|challenge|trap|block. Traps injected by adapters.

pub mod allowlist;
pub mod consent;
pub mod ja4;
pub mod labyrinth;
pub mod mandate;
pub mod mcp;
pub mod obs;
pub mod paywall;
pub mod ratelimit;
pub mod stream_inject;
pub mod traplib;
pub mod watermark;
pub mod web_bot_auth;

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TS_PER_SESSION: usize = 32;
const MAX_TOKENS_PER_SESSION: usize = 64;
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
    /// Observation channels unavailable for this request (honest uncertainty per Pixel methodology).
    pub unknowns: Vec<&'static str>,
    /// Verified Ed25519 mandate ID when request was authorized via an agent mandate.
    pub mandate_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Enforcement mode: `"enforce"` (default) or `"shadow"` (observe-only: score/log/trace without blocking).
    #[serde(default = "default_mode")]
    pub mode: String,
    pub thresholds: Thresholds,
    pub signals: SignalWeights,
    pub jitter_ratio: f64,
    pub evidence_grace_ms: u64,
    pub honeypot: HoneypotCfg,
    pub traps: TrapsCfg,
    pub canary_len: usize,
    pub tarpit: TarpitCfg,
    pub pow_difficulty: u32,
    pub store: StoreCfg,
    pub tls: ja4::TlsCfg,
    pub labyrinth: labyrinth::LabyrinthCfg,
    pub allowlist: allowlist::AllowlistCfg,
    pub mandates: mandate::MandateCfg,
    pub web_bot_auth: web_bot_auth::WebBotAuthCfg,
    pub paywall: paywall::PaywallCfg,
    pub mcp: mcp::McpCfg,
    pub obs: obs::ObsCfg,
    pub proxy: ProxyCfg,
    pub consent: consent::ConsentCfg,
    pub rate_limit: ratelimit::RateLimitCfg,
}
fn default_mode() -> String {
    "enforce".into()
}

/// Network timeouts, connection caps, and HTTP/2 flood-control limits for `guardkit-proxy`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ProxyCfg {
    /// Maximum concurrent client TCP connections accepted by the proxy.
    pub max_connections: usize,
    /// Timeout establishing a TCP/TLS connection to the upstream (milliseconds).
    pub upstream_connect_timeout_ms: u64,
    /// Timeout waiting for upstream response headers (milliseconds).
    pub upstream_response_timeout_ms: u64,
    /// HTTP/1.1 header read timeout against Slowloris clients (milliseconds).
    pub http1_header_read_timeout_ms: u64,
    /// Maximum concurrent HTTP/2 streams per client connection (mitigates rapid-reset / flood).
    pub http2_max_concurrent_streams: u32,
    /// Graceful drain deadline on SIGTERM/Ctrl+C before exiting (seconds).
    pub drain_timeout_s: u64,
}
impl Default for ProxyCfg {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            upstream_connect_timeout_ms: 5_000,
            upstream_response_timeout_ms: 30_000,
            http1_header_read_timeout_ms: 10_000,
            http2_max_concurrent_streams: 128,
            drain_timeout_s: 15,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub warn: u32,
    pub tarpit: u32,
    pub challenge: u32,
    pub trap: u32,
    pub block: u32,
}
impl Default for Thresholds {
    fn default() -> Self {
        Self {
            warn: 20,
            tarpit: 40,
            challenge: 60,
            trap: 75,
            block: 90,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SignalWeights {
    #[serde(default = "d25")]
    pub ua_suspicious: u32,
    #[serde(default = "d15")]
    pub missing_accept_language: u32,
    #[serde(default = "d20")]
    pub no_sec_fetch: u32,
    #[serde(default = "d15j", alias = "ja4_mismatch")]
    pub ja3_mismatch: u32,
    #[serde(default = "d20k")]
    pub uniform_jitter: u32,
    #[serde(default = "d60")]
    pub probe_hit_no_beacon: u32,
    #[serde(default = "d70")]
    pub labyrinth_hit: u32,
    #[serde(default = "d45")]
    pub headless_js: u32,
    #[serde(default = "d50")]
    pub cross_surface: u32,
    #[serde(default = "d35")]
    pub clock_skew_js: u32,
    #[serde(default = "d55")]
    pub consent_misrepresentation: u32,
    #[serde(default = "d30")]
    pub nav_velocity_linear: u32,
}
fn d25() -> u32 { 25 }
fn d15() -> u32 { 15 }
fn d20() -> u32 { 20 }
fn d15j() -> u32 { 15 }
fn d20k() -> u32 { 20 }
fn d60() -> u32 { 60 }
fn d70() -> u32 { 70 }
fn d45() -> u32 { 45 }
fn d50() -> u32 { 50 }
fn d35() -> u32 { 35 }
fn d55() -> u32 { 55 }
fn d30() -> u32 { 30 }
impl Default for SignalWeights {
    fn default() -> Self {
        Self {
            ua_suspicious: 25,
            missing_accept_language: 15,
            no_sec_fetch: 20,
            ja3_mismatch: 15,
            uniform_jitter: 20,
            probe_hit_no_beacon: 60,
            labyrinth_hit: 70,
            headless_js: 45,
            cross_surface: 50,
            clock_skew_js: 35,
            consent_misrepresentation: 55,
            nav_velocity_linear: 30,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct HoneypotCfg {
    #[serde(default = "pfx")]
    pub prefix: String,
    #[serde(default = "tpg")]
    pub tokens_per_page: usize,
}
fn pfx() -> String { "/__ghp".into() }
fn tpg() -> usize { 2 }
impl Default for HoneypotCfg {
    fn default() -> Self {
        Self {
            prefix: "/__ghp".into(),
            tokens_per_page: 2,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TrapsCfg {
    #[serde(default = "dn")]
    pub density: f64,
    #[serde(default = "pi")]
    pub prompt_injection: bool,
    #[serde(default = "wm_on")]
    pub watermark: bool,
    #[serde(default = "wm_sec")]
    pub watermark_secret: String,
}
fn dn() -> f64 { 0.3 }
fn pi() -> bool { false }
fn wm_on() -> bool { true }
fn wm_sec() -> String { "guardkit-default-wm-key".into() }
impl Default for TrapsCfg {
    fn default() -> Self {
        Self {
            density: 0.3,
            prompt_injection: false,
            watermark: true,
            watermark_secret: wm_sec(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TarpitCfg {
    #[serde(default = "mn")]
    pub min_ms: u64,
    #[serde(default = "mx")]
    pub max_ms: u64,
    #[serde(default = "mc")]
    pub max_concurrent: usize,
}
fn mn() -> u64 { 400 }
fn mx() -> u64 { 2500 }
fn mc() -> usize { 128 }
impl Default for TarpitCfg {
    fn default() -> Self {
        Self {
            min_ms: 400,
            max_ms: 2500,
            max_concurrent: 128,
        }
    }
}

pub const DEFAULT_WATERMARK_SECRET: &str = "guardkit-default-wm-key";
pub const DEFAULT_SESSION_SECRET: &str = "guardkit-default-session-key";

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct StoreCfg {
    #[serde(default = "sttl")]
    pub session_ttl_s: u64,
    #[serde(default = "cttl")]
    pub challenge_ttl_s: u64,
    #[serde(default = "msess")]
    pub max_sessions: usize,
    #[serde(default = "mchal")]
    pub max_challenges: usize,
    /// HMAC-SHA256 secret used to sign `guard_sid` session cookies so clients cannot forge session IDs.
    #[serde(default = "ssec")]
    pub session_secret: String,
    /// Trust inbound `X-Guard-Session` header (disabled by default; enable only behind a trusted internal adapter).
    #[serde(default)]
    pub trust_session_header: bool,
}
fn sttl() -> u64 { 3600 }
fn cttl() -> u64 { 300 }
fn msess() -> usize { 10_000 }
fn mchal() -> usize { 10_000 }
fn ssec() -> String { DEFAULT_SESSION_SECRET.into() }
impl Default for StoreCfg {
    fn default() -> Self {
        Self {
            session_ttl_s: 3600,
            challenge_ttl_s: 300,
            max_sessions: 10_000,
            max_challenges: 10_000,
            session_secret: ssec(),
            trust_session_header: false,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            thresholds: Thresholds::default(),
            signals: SignalWeights::default(),
            jitter_ratio: 0.2,
            evidence_grace_ms: 5000,
            honeypot: HoneypotCfg::default(),
            traps: TrapsCfg::default(),
            canary_len: 8,
            tarpit: TarpitCfg::default(),
            pow_difficulty: 3,
            store: StoreCfg::default(),
            tls: ja4::TlsCfg::default(),
            labyrinth: labyrinth::LabyrinthCfg::default(),
            allowlist: allowlist::AllowlistCfg::default(),
            mandates: mandate::MandateCfg::default(),
            web_bot_auth: web_bot_auth::WebBotAuthCfg::default(),
            paywall: paywall::PaywallCfg::default(),
            mcp: mcp::McpCfg::default(),
            obs: obs::ObsCfg::default(),
            proxy: ProxyCfg::default(),
            consent: consent::ConsentCfg::default(),
            rate_limit: ratelimit::RateLimitCfg::default(),
        }
    }
}

impl Config {
    pub fn from_json(s: &str) -> Config {
        serde_json::from_str(s).unwrap_or_else(|_| Config::default())
    }

    /// Strict JSON parser that surfaces syntax/type errors instead of silently using defaults.
    pub fn try_from_json(s: &str) -> Result<Config, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Returns true when running in observe-only (`mode == "shadow"`) mode.
    pub fn is_shadow(&self) -> bool {
        self.mode.eq_ignore_ascii_case("shadow")
    }

    /// Generate a ready-to-use JSON config for a named deployment preset with fresh random secrets.
    /// Supported presets: `anti-scraper`, `publisher`, `mcp-gateway`, `agent-gateway`.
    pub fn preset_json(preset: &str) -> Result<String, String> {
        let session_secret = random_hex(24);
        let watermark_secret = random_hex(24);
        let receipt_secret = random_hex(24);
        let val = match preset {
            "anti-scraper" => serde_json::json!({
                "mode": "enforce",
                "pow_difficulty": 3,
                "store": { "session_secret": session_secret, "trust_session_header": false },
                "traps": {
                    "density": 0.3,
                    "prompt_injection": false,
                    "watermark": true,
                    "watermark_secret": watermark_secret
                },
                "labyrinth": { "enabled": true, "delay_ms": 120, "links_per_page": 5, "paragraphs": 4 },
                "consent": { "mode": "notice", "interstitial_from_action": "challenge", "terms_version": "v1", "terms_url": "/terms" },
                "allowlist": { "ips": [], "paths": ["/healthz", "/robots.txt", "/sitemap.xml", "/static/*"], "user_agents": [] },
                "obs": { "json_logs": true, "max_traces": 512, "auth_health_endpoints": false },
                "proxy": { "max_connections": 4096, "upstream_connect_timeout_ms": 5000, "upstream_response_timeout_ms": 30000, "http1_header_read_timeout_ms": 10000, "http2_max_concurrent_streams": 128, "drain_timeout_s": 15 }
            }),
            "publisher" => serde_json::json!({
                "mode": "enforce",
                "store": { "session_secret": session_secret, "trust_session_header": false },
                "traps": {
                    "density": 0.3,
                    "prompt_injection": false,
                    "watermark": true,
                    "watermark_secret": watermark_secret
                },
                "labyrinth": { "enabled": true, "delay_ms": 120 },
                "consent": { "mode": "notice", "interstitial_from_action": "challenge", "terms_version": "v1", "terms_url": "/terms", "tdm_reservation": true, "content_signals_robots": true },
                "allowlist": { "ips": [], "paths": ["/healthz", "/robots.txt", "/sitemap.xml", "/.well-known/*"], "user_agents": [] },
                "web_bot_auth": { "enabled": true, "trusted_keys": [] },
                "paywall": {
                    "enabled": true,
                    "price_usd": "0.002",
                    "asset": "USDC",
                    "network": "base",
                    "pay_to": "0x0000000000000000000000000000000000000000",
                    "free_paths": ["/robots.txt", "/sitemap.xml", "/.well-known/*"],
                    "receipt_secret": receipt_secret,
                    "trigger_score": 55
                },
                "obs": { "json_logs": true, "max_traces": 512 }
            }),
            "mcp-gateway" => serde_json::json!({
                "mode": "enforce",
                "store": { "session_secret": session_secret, "trust_session_header": false },
                "traps": { "prompt_injection": false, "watermark": false, "watermark_secret": watermark_secret },
                "allowlist": { "ips": [], "paths": ["/healthz", "/mcp", "/mcp/*"], "user_agents": [] },
                "mandates": { "enabled": true, "trusted_owners": [] },
                "web_bot_auth": { "enabled": true, "trusted_keys": [] },
                "mcp": {
                    "enabled": true,
                    "paths": ["/mcp", "/mcp/*"],
                    "allowed_tools": [],
                    "denied_tools": ["exec_shell", "run_command"],
                    "require_verified_agent": true,
                    "pin_tool_definitions": true,
                    "scan_tool_poisoning": true,
                    "enforce_header_consistency": true,
                    "max_calls_per_session": 100,
                    "max_calls_per_ip": 200,
                    "max_body_bytes": 262144
                },
                "obs": { "json_logs": true, "max_traces": 1024 }
            }),
            "agent-gateway" => serde_json::json!({
                "mode": "shadow",
                "store": { "session_secret": session_secret, "trust_session_header": false },
                "traps": { "prompt_injection": false, "watermark": true, "watermark_secret": watermark_secret },
                "allowlist": { "ips": [], "paths": ["/healthz"], "user_agents": [] },
                "mandates": { "enabled": true, "trusted_owners": [] },
                "web_bot_auth": { "enabled": true, "trusted_keys": [] },
                "obs": { "json_logs": true, "max_traces": 1024 }
            }),
            other => {
                return Err(format!(
                    "unknown preset '{other}' (expected: anti-scraper, publisher, mcp-gateway, agent-gateway)"
                ))
            }
        };
        serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
    }

    /// Return config field names that are still set to built-in default cryptographic secrets.
    pub fn default_secret_warnings(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.store.session_secret == DEFAULT_SESSION_SECRET {
            out.push("store.session_secret");
        }
        if self.traps.watermark && self.traps.watermark_secret == DEFAULT_WATERMARK_SECRET {
            out.push("traps.watermark_secret");
        }
        if self.paywall.enabled
            && self.paywall.receipt_secret == paywall::DEFAULT_PAYWALL_SECRET
        {
            out.push("paywall.receipt_secret");
        }
        out
    }

    /// Normalized honeypot prefix (always starts with '/', no trailing '/').
    pub fn honeypot_prefix(&self) -> String {
        let trimmed = self.honeypot.prefix.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            "/__ghp".into()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        }
    }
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
];

/// Behavioral telemetry sent by the JS beacon shim to detect headless / automated browsers
/// and cross-check client elapsed/rAF timing against independent server clocks.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BeaconTelemetry {
    #[serde(alias = "wd")]
    pub webdriver: bool,
    #[serde(alias = "hl")]
    pub headless_env: bool,
    #[serde(alias = "pl")]
    pub empty_plugins: bool,
    #[serde(alias = "zs")]
    pub zero_screen: bool,
    /// Client-measured elapsed milliseconds across rAF frames (`performance.now()`).
    #[serde(alias = "el")]
    pub client_elapsed_ms: Option<u64>,
    /// Number of `requestAnimationFrame` ticks observed during measurement.
    #[serde(alias = "rf")]
    pub raf_frames: Option<u32>,
    /// True when `document.hidden === true` (exempts rAF throttling from false positives).
    #[serde(alias = "hd")]
    pub tab_hidden: bool,
}

impl BeaconTelemetry {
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
        // Client claims significantly more elapsed time than the server actually waited since probe issuance
        if let (Some(client_ms), Some(server_ms)) = (self.client_elapsed_ms, server_elapsed_ms) {
            if client_ms > server_ms.saturating_add(5000) {
                return true;
            }
        }
        // Visible tab ran >= 200ms with zero animation frames rendered
        self.raf_frames == Some(0) && self.client_elapsed_ms.unwrap_or(0) >= 200
    }
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub ts: Vec<u64>,               // ms timestamps (uniform-jitter detection)
    pub hits: HashMap<String, u64>, // probe token -> last hit ms
    pub beacons: Vec<String>,       // beaconed tokens from the JS shim
    pub issued: Vec<String>,        // probe tokens issued on html pages
    pub passed_until: u64,          // PoW grace expiry (unix seconds)
    pub last_seen_s: u64,           // unix seconds of last activity (for TTL eviction)
    pub labyrinth_hits: u32,        // hits to hidden AI labyrinth honeypot routes
    pub automated_js: bool,         // JS beacon reported webdriver / headless browser signals
    pub clock_skew_js: bool,        // JS beacon timing contradicted server clock or rAF rendering
    pub last_ja4: Option<String>,   // last observed JA4 fingerprint on this session
    pub cross_surface_hits: u32,    // probe/beacon/labyrinth token used from a different session/IP (G6)
    pub consent_granted_s: u64,     // unix seconds when visitor explicitly confirmed human consent
    pub recent_paths: Vec<(u64, String)>, // (ts_ms, content path) for agentic navigation velocity detection
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    pub diff: u32,
    pub path: String,
    pub sid: String,
    pub created_s: u64,
}

/// Maps an issued probe token or labyrinth seed back to the originating session (Gap G6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenOwner {
    pub sid: String,
    pub issued_s: u64,
    #[serde(default)]
    pub issued_ms: u64,
}

/// Portable snapshot of GuardCore state for persistence (`--state-file`) and multi-node sync (`/sync`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StateSnapshot {
    pub sessions: HashMap<String, Session>,
    pub challenges: HashMap<String, Challenge>,
    pub attributions: HashMap<String, watermark::AttributionRecord>,
    pub probe_owners: HashMap<String, TokenOwner>,
    pub labyrinth_owners: HashMap<String, TokenOwner>,
    pub paywall_credits: HashMap<String, u64>,
    pub mcp_tool_pins: HashMap<String, String>,
    pub mandate_usage: HashMap<String, (u64, bool)>,
}

/// Request context handed to inspect(). Adapters fill what they know.
pub struct Ctx<'a> {
    pub headers: &'a HashMap<String, String>,
    pub method: &'a str,
    pub ua: &'a str,
    pub ip: &'a str,
    pub session: Option<&'a str>,
    pub ja3_browser: Option<bool>, // set by TLS-terminating front (JA4/TLS check)
    pub ja4: Option<&'a str>,      // computed FoxIO JA4 fingerprint, when TLS-terminated
    pub path: Option<&'a str>,     // request path (used for allowlist path rules)
}

#[derive(Default, Clone, Debug)]
pub struct Stats {
    pub requests_total: u64,
    pub allowlisted_total: u64,
    pub actions: HashMap<String, u64>,
    pub signals: HashMap<String, u64>,
    pub pow_issued: u64,
    pub pow_passed: u64,
    pub pow_failed: u64,
    pub labyrinth_pages_served: u64,
    pub watermarks_issued: u64,
    pub mandate_allowed: u64,
    pub mandate_denied: u64,
    pub web_bot_verified: u64,
    pub web_bot_rejected: u64,
    pub paywall_challenged: u64,
    pub paywall_paid: u64,
    pub mcp_calls_allowed: u64,
    pub mcp_calls_blocked: u64,
    pub mcp_poisoning_detected: u64,
    pub consent_granted: u64,
    pub consent_misrepresented: u64,
    pub rate_limited_total: u64,
    pub ja4_counts: HashMap<String, u64>,
}

/// Serializable point-in-time snapshot of GuardCore observability metrics.
#[derive(Clone, Debug, Serialize)]
pub struct StatsSnapshot {
    pub requests_total: u64,
    pub allowlisted_total: u64,
    pub actions: HashMap<String, u64>,
    pub signals: HashMap<String, u64>,
    pub pow_issued: u64,
    pub pow_passed: u64,
    pub pow_failed: u64,
    pub labyrinth_pages_served: u64,
    pub watermarks_issued: u64,
    pub mandate_allowed: u64,
    pub mandate_denied: u64,
    pub web_bot_verified: u64,
    pub web_bot_rejected: u64,
    pub paywall_challenged: u64,
    pub paywall_paid: u64,
    pub mcp_calls_allowed: u64,
    pub mcp_calls_blocked: u64,
    pub mcp_poisoning_detected: u64,
    pub consent_granted: u64,
    pub consent_misrepresented: u64,
    pub rate_limited_total: u64,
    pub active_sessions: usize,
    pub active_challenges: usize,
    pub stored_attributions: usize,
    pub audit_rows: usize,
    pub top_ja4: Vec<(String, u64)>,
}

impl StatsSnapshot {
    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "# HELP guardkit_requests_total Total inspected HTTP requests.");
        let _ = writeln!(out, "# TYPE guardkit_requests_total counter");
        let _ = writeln!(out, "guardkit_requests_total {}", self.requests_total);

        let _ = writeln!(out, "# HELP guardkit_allowlisted_total Requests bypassed via allowlist.");
        let _ = writeln!(out, "# TYPE guardkit_allowlisted_total counter");
        let _ = writeln!(out, "guardkit_allowlisted_total {}", self.allowlisted_total);

        let _ = writeln!(out, "# HELP guardkit_actions_total Verdicts by action.");
        let _ = writeln!(out, "# TYPE guardkit_actions_total counter");
        for action in ["allow", "warn", "tarpit", "challenge", "paywall", "trap", "block"] {
            let v = self.actions.get(action).copied().unwrap_or(0);
            let _ = writeln!(out, "guardkit_actions_total{{action=\"{action}\"}} {v}");
        }

        let _ = writeln!(out, "# HELP guardkit_signals_total Triggered detection signals.");
        let _ = writeln!(out, "# TYPE guardkit_signals_total counter");
        let mut sigs: Vec<(&String, &u64)> = self.signals.iter().collect();
        sigs.sort_by(|a, b| a.0.cmp(b.0));
        for (name, v) in sigs {
            let _ = writeln!(out, "guardkit_signals_total{{signal=\"{name}\"}} {v}");
        }

        let _ = writeln!(out, "# HELP guardkit_pow_total Proof-of-Work challenge counters.");
        let _ = writeln!(out, "# TYPE guardkit_pow_total counter");
        let _ = writeln!(out, "guardkit_pow_total{{result=\"issued\"}} {}", self.pow_issued);
        let _ = writeln!(out, "guardkit_pow_total{{result=\"passed\"}} {}", self.pow_passed);
        let _ = writeln!(out, "guardkit_pow_total{{result=\"failed\"}} {}", self.pow_failed);

        let _ = writeln!(out, "# HELP guardkit_labyrinth_pages_total Synthetic labyrinth pages served.");
        let _ = writeln!(out, "# TYPE guardkit_labyrinth_pages_total counter");
        let _ = writeln!(out, "guardkit_labyrinth_pages_total {}", self.labyrinth_pages_served);

        let _ = writeln!(out, "# HELP guardkit_watermarks_issued_total Per-session watermarks embedded.");
        let _ = writeln!(out, "# TYPE guardkit_watermarks_issued_total counter");
        let _ = writeln!(out, "guardkit_watermarks_issued_total {}", self.watermarks_issued);

        let _ = writeln!(out, "# HELP guardkit_mandate_total Ed25519 agent mandate evaluations.");
        let _ = writeln!(out, "# TYPE guardkit_mandate_total counter");
        let _ = writeln!(out, "guardkit_mandate_total{{result=\"allowed\"}} {}", self.mandate_allowed);
        let _ = writeln!(out, "guardkit_mandate_total{{result=\"denied\"}} {}", self.mandate_denied);

        let _ = writeln!(out, "# HELP guardkit_web_bot_auth_total RFC 9421 Web Bot Auth evaluations.");
        let _ = writeln!(out, "# TYPE guardkit_web_bot_auth_total counter");
        let _ = writeln!(out, "guardkit_web_bot_auth_total{{result=\"verified\"}} {}", self.web_bot_verified);
        let _ = writeln!(out, "guardkit_web_bot_auth_total{{result=\"rejected\"}} {}", self.web_bot_rejected);

        let _ = writeln!(out, "# HELP guardkit_paywall_total HTTP 402 / x402 paywall counters.");
        let _ = writeln!(out, "# TYPE guardkit_paywall_total counter");
        let _ = writeln!(out, "guardkit_paywall_total{{result=\"challenged\"}} {}", self.paywall_challenged);
        let _ = writeln!(out, "guardkit_paywall_total{{result=\"paid\"}} {}", self.paywall_paid);

        let _ = writeln!(out, "# HELP guardkit_mcp_total MCP Security Gateway inspection counters.");
        let _ = writeln!(out, "# TYPE guardkit_mcp_total counter");
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"allowed\"}} {}", self.mcp_calls_allowed);
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"blocked\"}} {}", self.mcp_calls_blocked);
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"poisoning_detected\"}} {}", self.mcp_poisoning_detected);

        let _ = writeln!(out, "# HELP guardkit_consent_total Explicit human consent & misrepresentation counters.");
        let _ = writeln!(out, "# TYPE guardkit_consent_total counter");
        let _ = writeln!(out, "guardkit_consent_total{{result=\"granted\"}} {}", self.consent_granted);
        let _ = writeln!(out, "guardkit_consent_total{{result=\"misrepresented\"}} {}", self.consent_misrepresented);

        let _ = writeln!(out, "# HELP guardkit_rate_limited_total Requests rejected by per-IP token-bucket rate limiter.");
        let _ = writeln!(out, "# TYPE guardkit_rate_limited_total counter");
        let _ = writeln!(out, "guardkit_rate_limited_total {}", self.rate_limited_total);

        let _ = writeln!(out, "# HELP guardkit_active_sessions Active tracked sessions in memory.");
        let _ = writeln!(out, "# TYPE guardkit_active_sessions gauge");
        let _ = writeln!(out, "guardkit_active_sessions {}", self.active_sessions);

        let _ = writeln!(out, "# HELP guardkit_active_challenges Active pending PoW challenges.");
        let _ = writeln!(out, "# TYPE guardkit_active_challenges gauge");
        let _ = writeln!(out, "guardkit_active_challenges {}", self.active_challenges);

        out
    }
}

#[derive(Default)]
pub struct Store {
    pub sessions: HashMap<String, Session>,
    pub challenges: HashMap<String, Challenge>,
    pub attributions: HashMap<String, watermark::AttributionRecord>,
    pub consents: HashMap<String, consent::ConsentRecord>,
    pub probe_owners: HashMap<String, TokenOwner>,
    pub labyrinth_owners: HashMap<String, TokenOwner>,
    pub stats: Stats,
    ops: u64,
}

/// Shared guard core. Internally holds `Arc<RwLock<Arc<Config>>>` (for live hot-reload)
/// plus synchronized stores, so `GuardCore` itself is cheaply `Clone + Send + Sync`.
#[derive(Clone)]
pub struct GuardCore {
    cfg: Arc<RwLock<Arc<Config>>>,
    pub store: Arc<Mutex<Store>>,
    pub mandates: Arc<Mutex<mandate::MandateEngine>>,
    pub web_bot_auth: Arc<Mutex<web_bot_auth::WebBotRegistry>>,
    pub paywall: Arc<Mutex<paywall::PaywallEngine>>,
    pub mcp: Arc<Mutex<mcp::McpInspector>>,
    pub traces: Arc<Mutex<obs::TraceBuffer>>,
    pub rate_limiter: Arc<Mutex<ratelimit::RateLimiter>>,
}

impl GuardCore {
    pub fn new(cfg: Option<Config>) -> Self {
        let c = cfg.unwrap_or_default();
        let m_eng = mandate::MandateEngine::new(&c.mandates);
        let wba = web_bot_auth::WebBotRegistry::new(&c.web_bot_auth);
        let max_traces = c.obs.max_traces;
        Self {
            cfg: Arc::new(RwLock::new(Arc::new(c))),
            store: Arc::new(Mutex::new(Store::default())),
            mandates: Arc::new(Mutex::new(m_eng)),
            web_bot_auth: Arc::new(Mutex::new(wba)),
            paywall: Arc::new(Mutex::new(paywall::PaywallEngine::new())),
            mcp: Arc::new(Mutex::new(mcp::McpInspector::new())),
            traces: Arc::new(Mutex::new(obs::TraceBuffer::new(max_traces))),
            rate_limiter: Arc::new(Mutex::new(ratelimit::RateLimiter::new())),
        }
    }

    /// Evaluate the per-IP token-bucket rate limiter BEFORE expensive crypto / scoring.
    pub fn check_rate_limit(&self, ip: &str, path: Option<&str>, ua: &str) -> ratelimit::RateLimitOutcome {
        let cfg = self.config();
        if !cfg.rate_limit.enabled {
            return ratelimit::RateLimitOutcome::Allowed;
        }
        if cfg.rate_limit.exempt_allowlisted && cfg.allowlist.is_allowed(ip, path, ua) {
            return ratelimit::RateLimitOutcome::Allowed;
        }
        let out = self
            .rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(&cfg.rate_limit, ip);
        if matches!(out, ratelimit::RateLimitOutcome::Limited { .. }) {
            let mut g = self.lock();
            g.stats.rate_limited_total += 1;
            *g.stats.actions.entry("rate_limited".to_string()).or_insert(0) += 1;
        }
        out
    }

    /// Snapshot the active `Config` (lock-free clone of inner `Arc<Config>`).
    pub fn config(&self) -> Arc<Config> {
        self.cfg
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Hot-reload `Config` at runtime (also registers any new preloaded mandates & Web Bot Auth keys).
    pub fn reload_config(&self, new_cfg: Config) {
        {
            let mut m = self.lock_mandates();
            for sm in &new_cfg.mandates.preloaded {
                let _ = m.register_mandate(sm.clone(), &new_cfg.mandates.trusted_owners);
            }
        }
        {
            let mut w = self.lock_web_bot_auth();
            for k in &new_cfg.web_bot_auth.trusted_keys {
                let _ = w.register_key(k.clone());
            }
        }
        let mut guard = self.cfg.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(new_cfg);
    }

    /// Record a request trace in the in-memory ring buffer and optionally emit JSON log to stdout.
    pub fn record_trace(&self, rec: obs::TraceRecord) {
        let cfg = self.config();
        if cfg.obs.json_logs {
            println!("{}", obs::format_json_log(&rec));
        }
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(rec, cfg.obs.max_traces);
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

    /// Lock the inner store for mutation. `&self` methods keep this Send/Sync-friendly.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock the mandate & audit engine.
    pub fn lock_mandates(&self) -> std::sync::MutexGuard<'_, mandate::MandateEngine> {
        self.mandates.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock the RFC 9421 Web Bot Auth key registry.
    pub fn lock_web_bot_auth(&self) -> std::sync::MutexGuard<'_, web_bot_auth::WebBotRegistry> {
        self.web_bot_auth.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock the HTTP 402 / x402 paywall engine.
    pub fn lock_paywall(&self) -> std::sync::MutexGuard<'_, paywall::PaywallEngine> {
        self.paywall.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock the MCP Security Gateway inspector.
    pub fn lock_mcp(&self) -> std::sync::MutexGuard<'_, mcp::McpInspector> {
        self.mcp.lock().unwrap_or_else(|e| e.into_inner())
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
        let cfg = self.config();
        let out = self.lock_mcp().inspect_request_with_context(
            &cfg.mcp,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
        );
        match &out {
            mcp::McpRequestOutcome::Allow {
                rpc_method,
                tool_name,
                ..
            } => {
                if rpc_method == "tools/call" {
                    self.lock().stats.mcp_calls_allowed += 1;
                    self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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
    pub fn inspect_mcp_tools_list(&self, path: &str, body: &[u8], sid: &str) -> mcp::McpResponseOutcome {
        let cfg = self.config();
        let out = self
            .lock_mcp()
            .inspect_tools_list_response(&cfg.mcp, body);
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
        let out = self
            .lock_mcp()
            .inspect_tools_list_sse(&cfg.mcp, sse_body);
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
            self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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
                self.lock().stats.paywall_challenged += 1;
                self.lock_mandates().record_audit(
                    "paywall",
                    sid,
                    method,
                    path,
                    0,
                    "paywall",
                    vec!["payment_required".to_string()],
                    verified_operator.map(|o| format!("wba:{o}")),
                    Some((*reason).to_string()),
                );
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
        self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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
                self.lock_mandates().record_audit(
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

    /// Export the Ed25519-signed hash-chained audit log.
    pub fn audit_bundle(&self) -> mandate::AuditBundle {
        self.lock_mandates().audit_bundle()
    }

    /// Run a what-if policy replay of recorded audit rows against a candidate `Config`.
    pub fn replay_policy(&self, candidate: &Config) -> mandate::ReplayDiff {
        let m = self.lock_mandates();
        mandate::replay_compare(&m.rows, candidate)
    }

    /// Snapshot current counters, active store sizes, and top JA4 fingerprints.
    pub fn stats_snapshot(&self) -> StatsSnapshot {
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
            consent_granted: g.stats.consent_granted,
            consent_misrepresented: g.stats.consent_misrepresented,
            rate_limited_total: g.stats.rate_limited_total,
            active_sessions: g.sessions.len(),
            active_challenges: g.challenges.len(),
            stored_attributions: g.attributions.len(),
            audit_rows,
            top_ja4,
        }
    }

    /// Verify whether `sid` already holds a valid, unexpired, HMAC-signed human consent cookie
    /// (or a recorded consent grant in the active session store).
    pub fn has_valid_consent(&self, headers: &HashMap<String, String>, sid: &str) -> bool {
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
        self.lock()
            .sessions
            .get(sid)
            .map(|s| s.consent_granted_s > 0)
            .unwrap_or(false)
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
        {
            let mut g = self.lock();
            Self::touch3(&mut g, sid).consent_granted_s = ts_s;
            if g.consents.len() >= cfg.store.max_sessions.max(1024) {
                g.consents.clear();
            }
            g.consents.insert(sid.to_string(), rec.clone());
            g.stats.consent_granted += 1;
        }
        self.lock_mandates().record_audit(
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

    /// Parse a raw TLS `ClientHello` record and classify it against `cfg.tls`.
    pub fn classify_client_hello(
        &self,
        buf: &[u8],
    ) -> Option<(ja4::ClientHelloInfo, ja4::TlsClassification)> {
        let cfg = self.config();
        let info = ja4::parse_client_hello(buf)?;
        let cls = ja4::classify_tls(&info, &cfg.tls);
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

    /// Evict expired sessions & challenges, and enforce hard size caps to prevent OOM.
    pub fn cleanup_expired(&self) {
        let cfg = self.config();
        let mut g = self.lock();
        Self::cleanup_store(&mut g, &cfg.store, now_s());
    }

    fn maybe_cleanup(store: &mut Store, cfg: &StoreCfg, now: u64) {
        store.ops = store.ops.wrapping_add(1);
        if store.ops % 256 == 0
            || store.sessions.len() > cfg.max_sessions
            || store.challenges.len() > cfg.max_challenges
        {
            Self::cleanup_store(store, cfg, now);
        }
    }

    fn cleanup_store(store: &mut Store, cfg: &StoreCfg, now: u64) {
        let sttl = cfg.session_ttl_s;
        store.sessions.retain(|_, st| {
            let active = now.saturating_sub(st.last_seen_s) <= sttl;
            let has_grace = st.passed_until > now;
            active || has_grace
        });

        let cttl = cfg.challenge_ttl_s;
        store
            .challenges
            .retain(|_, ch| now.saturating_sub(ch.created_s) <= cttl);

        store
            .attributions
            .retain(|_, rec| now.saturating_sub(rec.issued_s) <= sttl.max(86400));

        if store.attributions.len() > cfg.max_sessions {
            let excess = store.attributions.len() - cfg.max_sessions;
            let mut entries: Vec<(String, u64)> = store
                .attributions
                .iter()
                .map(|(k, v)| (k.clone(), v.issued_s))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, _) in entries.into_iter().take(excess) {
                store.attributions.remove(&k);
            }
        }

        if store.sessions.len() > cfg.max_sessions {
            let excess = store.sessions.len() - cfg.max_sessions;
            let mut entries: Vec<(String, u64)> = store
                .sessions
                .iter()
                .map(|(k, v)| (k.clone(), v.last_seen_s))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, _) in entries.into_iter().take(excess) {
                store.sessions.remove(&k);
            }
        }

        if store.challenges.len() > cfg.max_challenges {
            let excess = store.challenges.len() - cfg.max_challenges;
            let mut entries: Vec<(String, u64)> = store
                .challenges
                .iter()
                .map(|(k, v)| (k.clone(), v.created_s))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            for (k, _) in entries.into_iter().take(excess) {
                store.challenges.remove(&k);
            }
        }

        store
            .probe_owners
            .retain(|_, o| now.saturating_sub(o.issued_s) <= sttl);
        store
            .labyrinth_owners
            .retain(|_, o| now.saturating_sub(o.issued_s) <= sttl);
        let owner_cap = cfg.max_sessions.saturating_mul(2).max(1024);
        evict_oldest_owners(&mut store.probe_owners, owner_cap);
        evict_oldest_owners(&mut store.labyrinth_owners, owner_cap);
    }

    /// Public helper used by tests/ports: seed ts history of a session (create if absent).
    pub fn touch_ts(&self, sid: &str) {
        self.touch_ts_at(sid, now_ms());
    }

    /// Seed an exact ts value (tests use it to feed deterministic deltas for the jitter CV check).
    pub fn touch_ts_at(&self, sid: &str, ms: u64) {
        let mut g = self.lock();
        let st = Self::touch3(&mut g, sid);
        push_bounded(&mut st.ts, ms, MAX_TS_PER_SESSION);
    }

    /// Borrow the session for a sid, creating it if absent (internal borrow helper).
    fn touch3<'a>(s: &'a mut Store, sid: &str) -> &'a mut Session {
        let now = now_s();
        let st = s.sessions.entry(sid.to_string()).or_default();
        st.last_seen_s = now;
        st
    }

    /// Read-only peek of a session (None when unknown).
    pub fn peek_session(&self, sid: &str) -> Option<Session> {
        self.lock().sessions.get(sid).cloned()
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
        let mut g = self.lock();
        let now = now_s();
        {
            let st = Self::touch3(&mut g, sid);
            for t in tokens {
                if !t.is_empty() && !st.issued.iter().any(|x| x == t) {
                    push_bounded(&mut st.issued, t.clone(), MAX_TOKENS_PER_SESSION);
                }
            }
        }
        let now_millis = now_ms();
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
        Self::maybe_cleanup(&mut g, &cfg.store, now);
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
        Self::maybe_cleanup(&mut g, &cfg.store, now);
    }

    /// Record a probe image/resource fetch for `sid`.
    /// Inserts a new hit timestamp on first hit or updates it on repeat hits.
    /// If `tok` was issued to a different session/IP, correlates both sessions (Gap G6).
    pub fn note_probe_hit(&self, sid: &str, tok: &str) -> bool {
        self.note_probe_hit_at(sid, tok, now_ms())
    }

    /// Deterministic timestamp variant of `note_probe_hit` (useful for tests).
    pub fn note_probe_hit_at(&self, sid: &str, tok: &str, ts_ms: u64) -> bool {
        if tok.is_empty() {
            return false;
        }
        let cfg = self.config();
        let mut s = self.lock();
        let now = now_s();
        let origin_sid = s.probe_owners.get(tok).map(|o| o.sid.clone());
        let is_cross = origin_sid.as_deref().is_some_and(|orig| orig != sid);

        {
            let st = Self::touch3(&mut s, sid);
            record_hit_bounded(st, tok, ts_ms);
            if is_cross {
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
            }
        }
        if is_cross {
            if let Some(orig) = origin_sid {
                let st = Self::touch3(&mut s, &orig);
                record_hit_bounded(st, tok, ts_ms);
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
            }
        }
        Self::maybe_cleanup(&mut s, &cfg.store, now);
        true
    }

    pub fn mark_beacons(&self, sid: &str, tokens: &[String]) {
        self.mark_beacon_with_telemetry(sid, tokens, None);
    }

    /// Record beacon tokens and optional JS behavioral telemetry (headless/webdriver detection).
    /// Also correlates cross-surface beacon tokens issued to another IP/session (Gap G6).
    pub fn mark_beacon_with_telemetry(
        &self,
        sid: &str,
        tokens: &[String],
        telemetry: Option<&BeaconTelemetry>,
    ) {
        let cfg = self.config();
        let mut g = self.lock();
        let now = now_s();
        let now_millis = now_ms();
        let automated = telemetry.map(|t| t.is_automated()).unwrap_or(false);

        let mut cross_origins: Vec<(String, String)> = Vec::new();
        let mut server_elapsed_ms: Option<u64> = None;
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
        let clock_contradiction = telemetry
            .map(|t| t.has_clock_contradiction(server_elapsed_ms))
            .unwrap_or(false);

        {
            let st = Self::touch3(&mut g, sid);
            for t in tokens {
                if !t.is_empty() && !st.beacons.iter().any(|b| b == t) {
                    push_bounded(&mut st.beacons, t.clone(), MAX_TOKENS_PER_SESSION);
                }
            }
            if automated {
                st.automated_js = true;
            }
            if clock_contradiction {
                st.clock_skew_js = true;
            }
            if !cross_origins.is_empty() {
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
            }
        }

        for (orig, tok) in cross_origins {
            let st = Self::touch3(&mut g, &orig);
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
        }

        Self::maybe_cleanup(&mut g, &cfg.store, now);
    }

    /// Record that a session crawled into the hidden AI Labyrinth honeypot.
    /// If `seed` was issued to a different session/IP, escalates both sessions (Gap G6).
    pub fn note_labyrinth_hit(&self, sid: &str, seed: &str) -> u32 {
        let cfg = self.config();
        let mut g = self.lock();
        let now = now_s();
        g.stats.labyrinth_pages_served += 1;
        let origin_sid = g.labyrinth_owners.get(seed).map(|o| o.sid.clone());
        let is_cross = origin_sid.as_deref().is_some_and(|orig| orig != sid);

        let hits = {
            let st = Self::touch3(&mut g, sid);
            st.labyrinth_hits = st.labyrinth_hits.saturating_add(1);
            if is_cross {
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
            }
            st.labyrinth_hits
        };
        if is_cross {
            if let Some(orig) = origin_sid {
                let st = Self::touch3(&mut g, &orig);
                st.labyrinth_hits = st.labyrinth_hits.saturating_add(1);
                st.cross_surface_hits = st.cross_surface_hits.saturating_add(1);
            }
        }
        Self::maybe_cleanup(&mut g, &cfg.store, now);
        hits
    }

    /// Export a portable state snapshot for disk persistence or peer synchronization (Gap G6).
    pub fn export_state(&self) -> StateSnapshot {
        let cfg = self.config();
        let mut g = self.lock();
        Self::cleanup_store(&mut g, &cfg.store, now_s());
        let paywall_credits = self.lock_paywall().export_credits();
        let mcp_tool_pins = self.lock_mcp().tool_pins.clone();
        let mandate_usage = self
            .lock_mandates()
            .mandates
            .iter()
            .map(|(k, v)| (k.clone(), (v.used, v.revoked)))
            .collect();
        StateSnapshot {
            sessions: g.sessions.clone(),
            challenges: g.challenges.clone(),
            attributions: g.attributions.clone(),
            probe_owners: g.probe_owners.clone(),
            labyrinth_owners: g.labyrinth_owners.clone(),
            paywall_credits,
            mcp_tool_pins,
            mandate_usage,
        }
    }

    /// Merge an incoming state snapshot (e.g. from `--state-file` or peer `/sync`), preserving
    /// the strictest security flags, longest PoW grace windows, credits, MCP pins, and mandate usage.
    pub fn import_state(&self, snap: StateSnapshot) -> usize {
        let cfg = self.config();
        let merged_sessions = {
            let mut g = self.lock();
            let now = now_s();
            let count = snap.sessions.len();

            for (sid, inc) in snap.sessions {
                match g.sessions.get_mut(&sid) {
                    Some(cur) => {
                        cur.passed_until = cur.passed_until.max(inc.passed_until);
                        cur.last_seen_s = cur.last_seen_s.max(inc.last_seen_s);
                        cur.labyrinth_hits = cur.labyrinth_hits.max(inc.labyrinth_hits);
                        cur.cross_surface_hits = cur.cross_surface_hits.max(inc.cross_surface_hits);
                        cur.automated_js |= inc.automated_js;
                        cur.clock_skew_js |= inc.clock_skew_js;
                        if cur.last_ja4.is_none() {
                            cur.last_ja4 = inc.last_ja4;
                        }
                        for (k, v) in inc.hits {
                            cur.hits
                                .entry(k)
                                .and_modify(|e| *e = (*e).max(v))
                                .or_insert(v);
                        }
                        for b in inc.beacons {
                            if !cur.beacons.iter().any(|x| x == &b) {
                                push_bounded(&mut cur.beacons, b, MAX_TOKENS_PER_SESSION);
                            }
                        }
                        for iss in inc.issued {
                            if !cur.issued.iter().any(|x| x == &iss) {
                                push_bounded(&mut cur.issued, iss, MAX_TOKENS_PER_SESSION);
                            }
                        }
                    }
                    None => {
                        g.sessions.insert(sid, inc);
                    }
                }
            }
            for (k, v) in snap.challenges {
                g.challenges.entry(k).or_insert(v);
            }
            for (k, v) in snap.attributions {
                g.attributions.entry(k).or_insert(v);
            }
            for (k, v) in snap.probe_owners {
                g.probe_owners.entry(k).or_insert(v);
            }
            for (k, v) in snap.labyrinth_owners {
                g.labyrinth_owners.entry(k).or_insert(v);
            }

            Self::cleanup_store(&mut g, &cfg.store, now);
            count
        };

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
            self.lock()
                .sessions
                .get(sid)
                .and_then(|s| s.last_ja4.clone())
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
        Self::maybe_cleanup(&mut g, &cfg.store, ts);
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
        let s = self.lock();
        let st = match s.sessions.get(sid) {
            Some(s) => s,
            None => return false,
        };
        st.hits.iter().any(|(tok, last)| {
            !st.beacons.iter().any(|b| b == tok) && now.saturating_sub(*last) > grace
        })
    }

    pub fn pow_issue(&self, sid: &str, path: &str) -> String {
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
            },
        );
        Self::maybe_cleanup(&mut g, &cfg.store, now);
        tok
    }

    /// Verify a PoW solution. Consumes the challenge on success and grants PoW grace to `ch.sid`
    /// (and optionally an additional `caller_sid` if a cookie session differs).
    pub fn pow_verify(&self, tok: &str, nonce: &str) -> bool {
        self.pow_verify_for(tok, nonce, None)
    }

    pub fn pow_verify_for(&self, tok: &str, nonce: &str, caller_sid: Option<&str>) -> bool {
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

        let hex = sha256hex(&format!("{tok}{nonce}"));
        let ok = hex.starts_with(&"0".repeat(ch.diff as usize));
        if ok {
            let until = now + POW_GRACE_SECONDS;
            let mut g = self.lock();
            g.challenges.remove(tok);
            g.stats.pow_passed += 1;
            Self::touch3(&mut g, &ch.sid).passed_until = until;
            if let Some(extra) = caller_sid {
                if extra != ch.sid {
                    Self::touch3(&mut g, extra).passed_until = until;
                }
            }
        } else {
            self.lock().stats.pow_failed += 1;
        }
        ok
    }

    /// Main entry: score the request and pick an action. Stamps the session ts.
    pub fn inspect(&self, ctx: Ctx<'_>) -> Verdict {
        let cfg = self.config();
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

        // uniform jitter over last 10 deltas (CV) - computed BEFORE pushing current ts
        let now_millis = now_ms();
        let now_secs = now_s();
        let (
            labyrinth_tripped,
            automated_js,
            clock_skew_js,
            cross_surface_tripped,
            had_consent,
            nav_velocity_tripped,
            ts_len,
            js_observed,
        ) = {
            let mut g = self.lock();
            let mut lab_tripped = false;
            let mut auto_js = false;
            let mut clk_skew = false;
            let mut cross_tripped = false;
            let mut consented = false;
            let mut prev_ts_len = 0usize;
            let mut has_js_obs = false;
            if let Some(st) = g.sessions.get(&sid) {
                lab_tripped = st.labyrinth_hits > 0;
                auto_js = st.automated_js;
                clk_skew = st.clock_skew_js;
                cross_tripped = st.cross_surface_hits > 0;
                consented = st.consent_granted_s > 0;
                prev_ts_len = st.ts.len();
                has_js_obs = !st.beacons.is_empty() || !st.hits.is_empty();
                if st.ts.len() >= 6 {
                    let recent = &st.ts[st.ts.len().saturating_sub(10)..];
                    let deltas: Vec<i64> = recent
                        .windows(2)
                        .map(|w| w[1] as i64 - w[0] as i64)
                        .collect();
                    if let Some(cv) = cv(&deltas) {
                        if cv < cfg.jitter_ratio {
                            sig.push(Signal {
                                name: "uniform_jitter",
                                weight: w.uniform_jitter,
                            });
                        }
                    }
                }
            }
            let st = Self::touch3(&mut g, &sid);
            if let Some(j) = ctx.ja4 {
                st.last_ja4 = Some(j.to_string());
            }
            push_bounded(&mut st.ts, now_millis, MAX_TS_PER_SESSION);

            // Track unique non-asset content page visits over a sliding 10s window
            // (detects machine-speed linear crawling by agentic browsers / self-hosted browser-use agents)
            let mut nav_tripped = false;
            if let Some(p) = ctx.path {
                if !is_static_asset_path(p) {
                    st.recent_paths
                        .retain(|(ts, _)| now_millis.saturating_sub(*ts) <= 10_000);
                    if !st.recent_paths.iter().any(|(_, existing)| existing == p) {
                        push_bounded(&mut st.recent_paths, (now_millis, p.to_string()), 16);
                    }
                    if st.recent_paths.len() >= 8 {
                        nav_tripped = true;
                    }
                }
            }
            Self::maybe_cleanup(&mut g, &cfg.store, now_secs);
            (
                lab_tripped,
                auto_js,
                clk_skew,
                cross_tripped,
                consented,
                nav_tripped,
                prev_ts_len,
                has_js_obs,
            )
        };

        if nav_velocity_tripped {
            sig.push(Signal {
                name: "nav_velocity_linear",
                weight: w.nav_velocity_linear,
            });
        }

        // probe hit without beacon (no JS executed)
        let probe_tripped = self.agent_evidence(&sid);
        if probe_tripped {
            sig.push(Signal {
                name: "probe_hit_no_beacon",
                weight: w.probe_hit_no_beacon,
            });
        }
        // session crawled into hidden AI labyrinth honeypot
        if labyrinth_tripped {
            sig.push(Signal {
                name: "labyrinth_hit",
                weight: w.labyrinth_hit,
            });
        }
        // JS beacon reported webdriver / headless browser environment
        if automated_js {
            sig.push(Signal {
                name: "headless_js",
                weight: w.headless_js,
            });
        }
        // JS beacon timing contradicted server elapsed clock or zero-frame render
        if clock_skew_js {
            sig.push(Signal {
                name: "clock_skew_js",
                weight: w.clock_skew_js,
            });
        }
        // probe/beacon/labyrinth token traversed across different IPs/sessions (G6)
        if cross_surface_tripped {
            sig.push(Signal {
                name: "cross_surface",
                weight: w.cross_surface,
            });
        }
        // Session explicitly confirmed "I am human" consent, then triggered bot-only evidence!
        let cookie_consented = !had_consent
            && consent::extract_consent_cookie(ctx.headers)
                .and_then(|ck| {
                    consent::verify_consent_cookie(
                        ck,
                        &cfg.consent.terms_hash(),
                        cfg.consent.cookie_ttl_days,
                        &sid,
                        &cfg.store.session_secret,
                    )
                })
                .is_some();
        if (had_consent || cookie_consented)
            && (probe_tripped
                || labyrinth_tripped
                || automated_js
                || clock_skew_js
                || cross_surface_tripped)
        {
            sig.push(Signal {
                name: "consent_misrepresentation",
                weight: w.consent_misrepresentation,
            });
            self.lock().stats.consent_misrepresented += 1;
        }

        // Honest uncertainty tracking (Pixel methodology): explicitly note unobserved channels
        let mut unknowns = Vec::new();
        if ctx.ja4.is_none() {
            unknowns.push("tls_unterminated");
        }
        if !js_observed {
            unknowns.push("js_unobserved");
        }
        if ts_len < 6 {
            unknowns.push("timing_insufficient");
        }

        let score = sig.iter().map(|s| s.weight).sum::<u32>().min(100);
        let action = self.action_for(score, &sid);

        // Update observability counters & append tamper-evident audit row
        let sig_names: Vec<String> = sig.iter().map(|s| s.name.to_string()).collect();
        {
            let mut g = self.lock();
            g.stats.requests_total += 1;
            *g.stats.actions.entry(action.to_string()).or_insert(0) += 1;
            for s in &sig {
                *g.stats.signals.entry(s.name.to_string()).or_insert(0) += 1;
            }
            if let Some(j) = ctx.ja4 {
                if g.stats.ja4_counts.len() < MAX_TRACKED_JA4 || g.stats.ja4_counts.contains_key(j) {
                    *g.stats.ja4_counts.entry(j.to_string()).or_insert(0) += 1;
                }
            }
        }
        self.lock_mandates().record_audit(
            "inspect",
            &sid,
            ctx.method,
            ctx.path.unwrap_or("/"),
            score,
            action,
            sig_names,
            None,
            None,
        );

        Verdict {
            score,
            action,
            signals: sig,
            session_id: sid,
            ja4: ctx.ja4.map(str::to_string),
            unknowns,
            mandate_id: None,
        }
    }

    pub fn action_for(&self, score: u32, sid: &str) -> &'static str {
        let cfg = self.config();
        let th = &cfg.thresholds;
        let s = score.min(100);
        if s >= th.block {
            return "block";
        }
        if s >= th.trap {
            return "trap";
        }
        // Optional x402/Pay-Per-Crawl mode: route bots above trigger_score to HTTP 402 paywall
        if cfg.paywall.enabled
            && cfg.paywall.trigger_score.is_some_and(|t| s >= t)
        {
            return "paywall";
        }
        if s >= th.challenge {
            // grace: session already passed PoW within 30 days -> downgrade to warn
            if let Some(st) = self.lock().sessions.get(sid) {
                if st.passed_until > now_s() {
                    return "warn";
                }
            }
            return "challenge";
        }
        if s >= th.tarpit {
            return "tarpit";
        }
        if s >= th.warn {
            return "warn";
        }
        "allow"
    }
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

fn push_bounded<T>(v: &mut Vec<T>, item: T, max_len: usize) {
    if v.len() >= max_len {
        let drain_n = v.len() - max_len + 1;
        v.drain(0..drain_n);
    }
    v.push(item);
}

fn record_hit_bounded(st: &mut Session, tok: &str, ts_ms: u64) {
    if st.hits.len() >= MAX_TOKENS_PER_SESSION && !st.hits.contains_key(tok) {
        if let Some(oldest_key) = st
            .hits
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
        {
            st.hits.remove(&oldest_key);
        }
    }
    st.hits.insert(tok.to_string(), ts_ms);
}

fn evict_oldest_owners(map: &mut HashMap<String, TokenOwner>, cap: usize) {
    if map.len() <= cap {
        return;
    }
    let excess = map.len() - cap;
    let mut entries: Vec<(String, u64)> = map
        .iter()
        .map(|(k, v)| (k.clone(), v.issued_s))
        .collect();
    entries.sort_by_key(|(_, ts)| *ts);
    for (k, _) in entries.into_iter().take(excess) {
        map.remove(&k);
    }
}

fn is_static_asset_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
        ".woff2", ".ttf", ".map",
    ];
    EXTS.iter().any(|e| low.ends_with(e))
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
    fn nav_velocity_linear_flags_rapid_unique_page_crawl_but_ignores_assets() {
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
        for preset in ["anti-scraper", "publisher", "mcp-gateway", "agent-gateway"] {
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
            path: None,
        };
        assert_eq!(core.resolve_sid(&ctx2), "ck:abc123");

        // Unsigned / forged guard_sid cookie and untrusted x-guard-session MUST fall back to IP hash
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

        // Marking beacon clears agent evidence for that token
        core.mark_beacons("sid-ev", &["ptok1".to_string()]);
        assert!(!core.agent_evidence("sid-ev"));
    }

    #[test]
    fn pow_challenge_is_single_use_and_grants_grace() {
        let core = GuardCore::new(None);
        let tok = core.pow_issue("sid-once", "/");
        let mut nonce = None;
        for i in 0..=500_000u32 {
            let n = format!("{i:x}");
            if core.pow_verify(&tok, &n) {
                nonce = Some(n);
                break;
            }
        }
        let n = nonce.expect("nonce found");
        // Replay must fail (challenge consumed)
        assert!(!core.pow_verify(&tok, &n));
        // Session now gets PoW grace (challenge downgraded to warn)
        assert_eq!(core.action_for(65, "sid-once"), "warn");
    }

    #[test]
    fn store_cleanup_evicts_expired_entries() {
        let mut cfg = Config::default();
        cfg.store.session_ttl_s = 10;
        cfg.store.challenge_ttl_s = 10;
        let core = GuardCore::new(Some(cfg));
        core.touch_ts("old-sid");
        let tok = core.pow_issue("old-sid", "/");
        {
            let mut g = core.lock();
            g.sessions.get_mut("old-sid").unwrap().last_seen_s = now_s().saturating_sub(100);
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

        // Headless JS beacon telemetry (webdriver=true) => headless_js (45 -> tarpit)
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
            path: Some("/"),
        });
        assert_eq!(v1.score, 45);
        assert_eq!(v1.action, "tarpit");
        assert!(v1.signals.iter().any(|s| s.name == "headless_js"));

        // Crawling labyrinth adds +70 => clamped to 100 => block!
        assert_eq!(core.note_labyrinth_hit("sid-hl", "idx-abc"), 1);
        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.2.3.4",
            session: Some("sid-hl"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_000000000000_000000000000"),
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

        // Allowlisted path bypasses curl detection
        let v1 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "203.0.113.5",
            session: None,
            ja3_browser: None,
            ja4: None,
            path: Some("/healthz"),
        });
        assert_eq!(v1.action, "allow");
        assert_eq!(v1.score, 0);

        // Allowlisted CIDR bypasses curl detection
        let v2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "10.1.2.3",
            session: None,
            ja3_browser: None,
            ja4: None,
            path: Some("/docs"),
        });
        assert_eq!(v2.action, "allow");

        // Regular curl gets challenged
        let v3 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "203.0.113.5",
            session: None,
            ja3_browser: None,
            ja4: None,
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

        // Session A receives probe token & labyrinth seed
        core.register_probes("ip:aaaa", &["p_shared_tok".into()]);
        core.register_labyrinth_seed("ip:aaaa", "idx-shared");

        // Different IP / session B hits the probe token -> both A and B get cross_surface (50)
        core.note_probe_hit("ip:bbbb", "p_shared_tok");
        let va = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.1.1.1",
            session: Some("ip:aaaa"),
            ja3_browser: Some(true),
            ja4: None,
            path: Some("/"),
        });
        let vb = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "2.2.2.2",
            session: Some("ip:bbbb"),
            ja3_browser: Some(true),
            ja4: None,
            path: Some("/"),
        });
        assert!(va.signals.iter().any(|s| s.name == "cross_surface"));
        assert!(vb.signals.iter().any(|s| s.name == "cross_surface"));
        assert_eq!(va.score, 50);
        assert_eq!(vb.score, 50);

        // Session C crawls session A's labyrinth seed -> both A and C get labyrinth_hit (70) + cross_surface (50) => block!
        core.note_labyrinth_hit("ip:cccc", "idx-shared");
        let va2 = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "1.1.1.1",
            session: Some("ip:aaaa"),
            ja3_browser: Some(true),
            ja4: None,
            path: Some("/"),
        });
        let vc = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/126.0",
            ip: "3.3.3.3",
            session: Some("ip:cccc"),
            ja3_browser: Some(true),
            ja4: None,
            path: Some("/"),
        });
        assert_eq!(va2.action, "block");
        assert_eq!(vc.action, "block");
    }

    #[test]
    fn state_snapshot_export_import_and_file_roundtrip() {
        let core1 = GuardCore::new(None);
        core1.note_labyrinth_hit("ck:sync1", "idx-1");
        let (cid, _) = core1.issue_watermark("ck:sync1", "/doc", Some("t13d1010h1_a"));

        let tmp_path = std::env::temp_dir().join(format!(
            "guardkit-state-test-{}.json",
            random_hex(6)
        ));
        core1.save_state_file(&tmp_path).unwrap();

        let core2 = GuardCore::new(None);
        let merged = core2.load_state_file(&tmp_path).unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        assert_eq!(merged, 1);
        assert_eq!(core2.peek_session("ck:sync1").unwrap().labyrinth_hits, 1);
        assert_eq!(core2.lookup_canary(&cid).unwrap().sid, "ck:sync1");
    }

    #[test]
    fn two_channel_beacon_clock_contradiction_flags_session_but_respects_hidden_tab() {
        let core = GuardCore::new(None);
        core.register_probes("ck:clk1", &["p_clk1".into()]);

        // Background tab with 0 rAF frames must NOT be flagged (false-positive protection)
        let hidden_tel = BeaconTelemetry {
            client_elapsed_ms: Some(300),
            raf_frames: Some(0),
            tab_hidden: true,
            ..Default::default()
        };
        core.mark_beacon_with_telemetry("ck:clk1", &["p_clk1".into()], Some(&hidden_tel));
        assert!(!core.peek_session("ck:clk1").unwrap().clock_skew_js);

        // Visible tab claiming 60_000ms elapsed right after server issued token => clock contradiction!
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
            path: Some("/"),
        });
        assert!(v.signals.iter().any(|s| s.name == "clock_skew_js"));
        assert!(v.unknowns.contains(&"tls_unterminated"));
    }
}
