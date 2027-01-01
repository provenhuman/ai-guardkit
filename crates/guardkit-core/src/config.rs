//! Configuration types and deployment presets for `guardkit-core`.

use serde::Deserialize;

use crate::{
    allowlist, classifier, consent, ja4, labyrinth, llm, mandate, manifest, mcp, obs, paywall,
    policy_dsl, random_hex, ratelimit, threat_feed, web_bot_auth,
};

pub const DEFAULT_WATERMARK_SECRET: &str = "guardkit-default-wm-key";
pub const DEFAULT_SESSION_SECRET: &str = "guardkit-default-session-key";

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
    /// Minimum unique navigation pages within `nav_velocity_window_ms` to trigger `nav_velocity_linear` (default: 8).
    #[serde(default = "default_nav_max_pages")]
    pub nav_velocity_max_pages: usize,
    /// Sliding window in milliseconds for `nav_velocity_linear` (default: 10_000).
    #[serde(default = "default_nav_window_ms")]
    pub nav_velocity_window_ms: u64,
    pub honeypot: HoneypotCfg,
    pub traps: TrapsCfg,
    pub canary_len: usize,
    pub tarpit: TarpitCfg,
    pub pow_difficulty: u32,
    /// Memory-hard scratchpad size in KiB for PoW challenges (`0` = classic SHA-256, default `64` KiB, max `4096` KiB).
    #[serde(default = "default_pow_memory_kib")]
    pub pow_memory_kib: u32,
    /// Bind issued PoW challenges to the client's TLS JA4 fingerprint and signed session cookie (default: `true`).
    #[serde(default = "default_pow_bind_tls")]
    pub pow_bind_tls: bool,
    pub store: StoreCfg,
    pub tls: ja4::TlsCfg,
    pub labyrinth: labyrinth::LabyrinthCfg,
    pub allowlist: allowlist::AllowlistCfg,
    pub mandates: mandate::MandateCfg,
    pub web_bot_auth: web_bot_auth::WebBotAuthCfg,
    pub paywall: paywall::PaywallCfg,
    pub mcp: mcp::McpCfg,
    pub llm: llm::LlmCfg,
    pub obs: obs::ObsCfg,
    pub proxy: ProxyCfg,
    pub consent: consent::ConsentCfg,
    pub rate_limit: ratelimit::RateLimitCfg,
    pub threat_feed: threat_feed::ThreatFeedCfg,
    /// Declarative Policy-as-Data rules evaluated after base scoring (hot-reloadable via `POST /reload`).
    #[serde(default)]
    pub policies: Vec<policy_dsl::PolicyRule>,
    /// Optional local behavioral classifier config (active when compiled with `--features ml-classifier`).
    #[serde(default)]
    pub classifier: classifier::ClassifierCfg,
    /// Optional rolling-window false-positive spike guard (circuit-breaker with optional auto-shadow).
    #[serde(default)]
    pub fp_guard: FpGuardCfg,
    /// Optional Ed25519-signed publisher verified manifest for MCP & x402 (`/.well-known/guardkit-manifest.json`).
    #[serde(default)]
    pub manifest: manifest::ManifestCfg,
}

/// Rolling-window false-positive spike guard (circuit-breaker).
/// Tracks the fraction of browser-classified TLS traffic (`tls_browser=true`) hitting enforcement
/// actions (`challenge`, `trap`, `block`) and can alert or temporarily fail-safe into shadow mode.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct FpGuardCfg {
    pub enabled: bool,
    /// Minimum browser-TLS requests in the rolling window before evaluating (default: 50).
    pub min_browser_samples: usize,
    /// Rolling window capacity in browser-TLS requests (default: 200, capped at 2000).
    pub window_size: usize,
    /// Maximum enforced fraction among browser-TLS traffic before tripping (default: 0.25 = 25%).
    pub max_browser_enforced_ratio: f64,
    /// Automatically downgrade enforcement to temporary observe-only shadow mode while tripped (default: false).
    pub auto_shadow: bool,
    /// Cooldown duration in seconds after tripping (default: 300s).
    pub cooldown_s: u64,
}

impl Default for FpGuardCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            min_browser_samples: 50,
            window_size: 200,
            max_browser_enforced_ratio: 0.25,
            auto_shadow: false,
            cooldown_s: 300,
        }
    }
}
fn default_mode() -> String {
    "enforce".into()
}
fn default_nav_max_pages() -> usize {
    8
}
fn default_nav_window_ms() -> u64 {
    10_000
}
fn default_pow_memory_kib() -> u32 {
    64
}
fn default_pow_bind_tls() -> bool {
    true
}

/// Network timeouts, connection caps, and HTTP/2 flood-control limits for `guardkit-proxy`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ProxyCfg {
    /// Maximum concurrent client TCP connections accepted by the proxy.
    pub max_connections: usize,
    /// Maximum concurrent client TCP connections allowed from a single peer IP (`0` = unlimited, default: 64).
    /// Prevents a single source IP from exhausting the global `max_connections` pool.
    pub max_connections_per_ip: usize,
    /// Timeout establishing a TCP/TLS connection to the upstream (milliseconds).
    pub upstream_connect_timeout_ms: u64,
    /// Timeout waiting for upstream response headers (milliseconds).
    pub upstream_response_timeout_ms: u64,
    /// HTTP/1.1 header read timeout against Slowloris clients (milliseconds).
    pub http1_header_read_timeout_ms: u64,
    /// Idle timeout for keep-alive HTTP/1.1 & HTTP/2 connections with no read/write activity (seconds; `0` = disabled, default: 60).
    pub idle_connection_timeout_s: u64,
    /// Maximum concurrent HTTP/2 streams per client connection (mitigates rapid-reset / flood).
    pub http2_max_concurrent_streams: u32,
    /// Maximum pending HTTP/2 reset streams queued before rejecting the connection (mitigates CVE-2023-44487 / CVE-2025-8671).
    pub http2_max_pending_accept_reset_streams: usize,
    /// Graceful drain deadline on SIGTERM/Ctrl+C before exiting (seconds).
    pub drain_timeout_s: u64,
    /// Optional CIDR/IP allowlist of trusted reverse proxies allowed to set `X-Forwarded-For` / `X-Real-IP`
    /// when `--trust-proxy` is enabled. When non-empty, proxy headers from any other peer IP are ignored.
    pub trusted_proxy_cidrs: Vec<String>,
    /// Optional shared secret attached as `X-Guard-Origin-Token` on upstream requests so origins can
    /// reject direct traffic that bypassed GuardKit.
    pub origin_token: Option<String>,
    /// Untrusted internal framework headers stripped from inbound client requests before forwarding
    /// upstream (defends upstreams against e.g. Next.js CVE-2025-29927 `x-middleware-subrequest`).
    #[serde(default = "default_strip_untrusted_headers")]
    pub strip_untrusted_headers: Vec<String>,
    /// Forward GuardKit context headers (`X-Forwarded-For`, `X-Guard-Proto`, `X-Guard-Score`,
    /// `X-Guard-JA4*`, `X-Guard-H2FP`, `X-Guard-TLS-Browser`, etc.) to the upstream (default: `true`).
    /// Does not affect `X-Guard-Origin-Token`.
    #[serde(default = "default_forward_context_headers")]
    pub forward_context_headers: bool,
}
fn default_forward_context_headers() -> bool {
    true
}
fn default_strip_untrusted_headers() -> Vec<String> {
    vec![
        "x-middleware-subrequest".into(),
        "x-original-url".into(),
        "x-rewrite-url".into(),
    ]
}
impl Default for ProxyCfg {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            max_connections_per_ip: 64,
            upstream_connect_timeout_ms: 5_000,
            upstream_response_timeout_ms: 30_000,
            http1_header_read_timeout_ms: 10_000,
            idle_connection_timeout_s: 60,
            http2_max_concurrent_streams: 128,
            http2_max_pending_accept_reset_streams: 20,
            drain_timeout_s: 15,
            trusted_proxy_cidrs: Vec::new(),
            origin_token: None,
            strip_untrusted_headers: default_strip_untrusted_headers(),
            forward_context_headers: default_forward_context_headers(),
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
    #[serde(default = "d50")]
    pub recon_probe: u32,
    #[serde(default = "d70")]
    pub threat_feed_hit: u32,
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
            recon_probe: 50,
            threat_feed_hit: 70,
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
fn wm_sec() -> String { DEFAULT_WATERMARK_SECRET.into() }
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
    /// Optional Redis / Valkey connection URL (`redis://[user:password@]host[:port][/db]`) for
    /// multi-node state synchronization as an alternative to peer `/state` + `/sync`.
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Redis / Valkey key used to store the synchronized `StateSnapshot` JSON (default: `"guardkit:state"`).
    #[serde(default = "default_redis_key")]
    pub redis_key: String,
    /// Background Redis / Valkey synchronization interval in seconds (default: 10).
    #[serde(default = "default_redis_sync_s")]
    pub redis_sync_interval_s: u64,
    /// Expiration TTL applied to the synchronized Redis / Valkey state key in seconds (default: 86400).
    #[serde(default = "default_redis_ttl_s")]
    pub redis_ttl_s: u64,
    /// Use atomic Redis / Valkey Lua scripts for multi-node prepaid credit reserve/commit/refund
    /// instead of eventual-consistency snapshot sync (default: `false`).
    #[serde(default)]
    pub redis_atomic_credits: bool,
    /// Persist per-session navigation paths, timing history, probe tokens, and `last_ja4` in
    /// `GET /state` and `--state-file` snapshots (default: `true`). When `false`, only durable
    /// security/consent state (PoW grace, consent grants, hard bot flags, credits, pins, mandates)
    /// is exported.
    #[serde(default = "default_persist_session_history")]
    pub persist_session_history: bool,
}
fn default_persist_session_history() -> bool {
    true
}
fn sttl() -> u64 { 3600 }
fn cttl() -> u64 { 300 }
fn msess() -> usize { 10_000 }
fn mchal() -> usize { 10_000 }
fn ssec() -> String { DEFAULT_SESSION_SECRET.into() }
fn default_redis_key() -> String { "guardkit:state".into() }
fn default_redis_sync_s() -> u64 { 10 }
fn default_redis_ttl_s() -> u64 { 86_400 }
impl Default for StoreCfg {
    fn default() -> Self {
        Self {
            session_ttl_s: 3600,
            challenge_ttl_s: 300,
            max_sessions: 10_000,
            max_challenges: 10_000,
            session_secret: ssec(),
            trust_session_header: false,
            redis_url: None,
            redis_key: default_redis_key(),
            redis_sync_interval_s: default_redis_sync_s(),
            redis_ttl_s: default_redis_ttl_s(),
            redis_atomic_credits: false,
            persist_session_history: default_persist_session_history(),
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
            nav_velocity_max_pages: default_nav_max_pages(),
            nav_velocity_window_ms: default_nav_window_ms(),
            honeypot: HoneypotCfg::default(),
            traps: TrapsCfg::default(),
            canary_len: 8,
            tarpit: TarpitCfg::default(),
            pow_difficulty: 3,
            pow_memory_kib: default_pow_memory_kib(),
            pow_bind_tls: default_pow_bind_tls(),
            store: StoreCfg::default(),
            tls: ja4::TlsCfg::default(),
            labyrinth: labyrinth::LabyrinthCfg::default(),
            allowlist: allowlist::AllowlistCfg::default(),
            mandates: mandate::MandateCfg::default(),
            web_bot_auth: web_bot_auth::WebBotAuthCfg::default(),
            paywall: paywall::PaywallCfg::default(),
            mcp: mcp::McpCfg::default(),
            llm: llm::LlmCfg::default(),
            obs: obs::ObsCfg::default(),
            proxy: ProxyCfg::default(),
            consent: consent::ConsentCfg::default(),
            rate_limit: ratelimit::RateLimitCfg::default(),
            threat_feed: threat_feed::ThreatFeedCfg::default(),
            policies: Vec::new(),
            classifier: classifier::ClassifierCfg::default(),
            fp_guard: FpGuardCfg::default(),
            manifest: manifest::ManifestCfg::default(),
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

    /// Validate configuration invariants before startup or hot-reload.
    pub fn validate(&self) -> Result<(), String> {
        let mode_l = self.mode.trim().to_ascii_lowercase();
        if mode_l != "enforce" && mode_l != "shadow" {
            return Err(format!(
                "invalid mode '{}' (expected 'enforce' or 'shadow')",
                self.mode
            ));
        }
        let th = &self.thresholds;
        for (name, val) in [
            ("warn", th.warn),
            ("tarpit", th.tarpit),
            ("challenge", th.challenge),
            ("trap", th.trap),
            ("block", th.block),
        ] {
            if val > 100 {
                return Err(format!("thresholds.{name} ({val}) must be <= 100"));
            }
        }
        if self.fp_guard.enabled {
            if self.fp_guard.window_size == 0 {
                return Err("fp_guard.window_size must be >= 1".to_string());
            }
            let r = self.fp_guard.max_browser_enforced_ratio;
            if !r.is_finite() || r <= 0.0 || r > 1.0 {
                return Err(format!(
                    "fp_guard.max_browser_enforced_ratio ({r}) must be finite and in (0.0, 1.0]"
                ));
            }
        }
        let policy_errs = policy_dsl::validate_policies(&self.policies);
        if !policy_errs.is_empty() {
            return Err(format!("invalid policies: {}", policy_errs.join("; ")));
        }
        let privacy_l = self.obs.privacy_profile.trim().to_ascii_lowercase();
        if privacy_l != "standard" && privacy_l != "minimized" {
            return Err(format!(
                "invalid obs.privacy_profile '{}' (expected 'standard' or 'minimized')",
                self.obs.privacy_profile
            ));
        }
        if privacy_l == "minimized" {
            let mut conflicts = Vec::new();
            if self.obs.json_logs {
                conflicts.push("obs.json_logs=true");
            }
            if self.obs.max_traces > 0 {
                conflicts.push("obs.max_traces>0");
            }
            if self
                .obs
                .otlp_endpoint
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                conflicts.push("obs.otlp_endpoint");
            }
            if self
                .obs
                .shadow_feature_export_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                conflicts.push("obs.shadow_feature_export_path");
            }
            if self.store.persist_session_history {
                conflicts.push("store.persist_session_history=true");
            }
            if !conflicts.is_empty() {
                return Err(format!(
                    "obs.privacy_profile='minimized' conflicts with active export/history settings: {}",
                    conflicts.join(", ")
                ));
            }
        }
        self.paywall.validate()?;
        self.manifest.validate(&self.paywall)?;
        Ok(())
    }

    /// Generate a ready-to-use JSON config for a named deployment preset with fresh random secrets.
    /// Supported presets: `anti-scraper`, `publisher`, `mcp-gateway`, `agent-gateway`, `llm-gateway`.
    pub fn preset_json(preset: &str) -> Result<String, String> {
        let session_secret = random_hex(24);
        let watermark_secret = random_hex(24);
        let receipt_secret = random_hex(24);
        let val = match preset {
            "anti-scraper" => serde_json::json!({
                "mode": "enforce",
                "pow_difficulty": 3,
                "pow_memory_kib": 128,
                "pow_bind_tls": true,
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
                "mandates": { "trusted_owners": [] },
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
                "mandates": { "trusted_owners": [] },
                "web_bot_auth": { "enabled": true, "trusted_keys": [] },
                "obs": { "json_logs": true, "max_traces": 1024 }
            }),
            "llm-gateway" => {
                let gw_key = format!("gk_llm_{}", random_hex(20));
                serde_json::json!({
                    "mode": "enforce",
                    "store": { "session_secret": session_secret, "trust_session_header": false },
                    "traps": { "prompt_injection": false, "watermark": false, "watermark_secret": watermark_secret },
                    "allowlist": { "ips": [], "paths": ["/healthz", "/v1/*", "/api/*"], "user_agents": [] },
                    "llm": {
                        "enabled": true,
                        "paths": ["/v1/*", "/api/generate", "/api/chat", "/api/embeddings", "/api/embed"],
                        "require_api_key": true,
                        "api_keys": [{
                            "id": "default-client",
                            "key": gw_key,
                            "allowed_models": [],
                            "max_tokens_per_window": 250000,
                            "max_requests_per_window": 1000
                        }],
                        "allowed_models": [],
                        "denied_models": [],
                        "max_prompt_tokens": 16384,
                        "max_completion_tokens": 4096,
                        "window_s": 3600,
                        "dlp_scan_prompts": true,
                        "dlp_action": "block",
                        "scan_prompt_injection": true,
                        "strip_client_auth_header": true
                    },
                    "obs": { "json_logs": true, "max_traces": 1024 }
                })
            }
            other => {
                return Err(format!(
                    "unknown preset '{other}' (expected: anti-scraper, publisher, mcp-gateway, agent-gateway, llm-gateway)"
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
        if self.manifest.enabled
            && self
                .manifest
                .signing_key_hex
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            out.push("manifest.signing_key_hex (ephemeral)");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_all_presets_and_rejects_invalid_mode_thresholds_and_fp_guard() {
        for preset in ["anti-scraper", "publisher", "mcp-gateway", "agent-gateway", "llm-gateway"] {
            let json = Config::preset_json(preset).unwrap();
            let cfg = Config::try_from_json(&json).unwrap();
            cfg.validate().unwrap_or_else(|e| panic!("preset {preset} failed validate: {e}"));
        }

        let bad_mode = Config {
            mode: "enforced".into(),
            ..Default::default()
        };
        assert!(bad_mode.validate().is_err());

        let mut bad_th = Config::default();
        bad_th.thresholds.block = 101;
        assert!(bad_th.validate().is_err());

        let mut bad_fp = Config::default();
        bad_fp.fp_guard.enabled = true;
        bad_fp.fp_guard.max_browser_enforced_ratio = 1.5;
        assert!(bad_fp.validate().is_err());
    }
}
