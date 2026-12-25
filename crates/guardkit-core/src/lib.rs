//! guardkit-core - portable detection core + traplib (no I/O, no runtime deps).
//! Contract shared with python/node ports: inspect(ctx) -> Verdict; action matrix
//! allow|warn|tarpit|challenge|trap|block. Traps injected by adapters.

pub mod traplib;

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// ---- helpers (exported for adapters: canary/probe/pow use them) ----
pub fn sha256hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new(); h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}
pub fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64 }
pub fn now_s() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

#[derive(Clone, Debug)] pub struct Signal { pub name: &'static str, pub weight: u32 }
#[derive(Clone, Debug)] pub struct Verdict {
    pub score: u32, pub action: &'static str,
    pub signals: Vec<Signal>, pub session_id: String,
}

#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct Config {
    pub thresholds: Thresholds,
    pub signals: SignalWeights,
    pub jitter_ratio: f64,
    pub evidence_grace_ms: u64,
    pub honeypot: HoneypotCfg,
    pub traps: TrapsCfg,
    pub canary_len: usize,
    pub tarpit: TarpitCfg,
    pub pow_difficulty: u32,
}
#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct Thresholds { pub warn: u32, pub tarpit: u32, pub challenge: u32, pub trap: u32, pub block: u32 }
impl Default for Thresholds { fn default() -> Self { Self { warn: 20, tarpit: 40, challenge: 60, trap: 75, block: 90 } } }

#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct SignalWeights {
    #[serde(default = "d25")] pub ua_suspicious: u32,
    #[serde(default = "d15")] pub missing_accept_language: u32,
    #[serde(default = "d20")] pub no_sec_fetch: u32,
    #[serde(default = "d15j")] pub ja3_mismatch: u32,
    #[serde(default = "d20k")] pub uniform_jitter: u32,
    #[serde(default = "d60")] pub probe_hit_no_beacon: u32,
}
fn d25() -> u32 { 25 } fn d15() -> u32 { 15 } fn d20() -> u32 { 20 }
fn d15j() -> u32 { 15 } fn d20k() -> u32 { 20 } fn d60() -> u32 { 60 }
impl Default for SignalWeights { fn default() -> Self { Self { ua_suspicious: 25, missing_accept_language: 15, no_sec_fetch: 20, ja3_mismatch: 15, uniform_jitter: 20, probe_hit_no_beacon: 60 } } }

#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct HoneypotCfg { #[serde(default = "pfx")] pub prefix: String, #[serde(default = "tpg")] pub tokens_per_page: usize }
fn pfx() -> String { "/__ghp".into() } fn tpg() -> usize { 2 }
impl Default for HoneypotCfg { fn default() -> Self { Self { prefix: "/__ghp".into(), tokens_per_page: 2 } } }

#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct TrapsCfg { #[serde(default = "dn")] pub density: f64, #[serde(default = "pi")] pub prompt_injection: bool }
fn dn() -> f64 { 0.3 } fn pi() -> bool { true }
impl Default for TrapsCfg { fn default() -> Self { Self { density: 0.3, prompt_injection: true } } }

#[derive(Clone, Debug, Deserialize)] #[serde(default)]
pub struct TarpitCfg { #[serde(default = "mn")] pub min_ms: u64, #[serde(default = "mx")] pub max_ms: u64 }
fn mn() -> u64 { 400 } fn mx() -> u64 { 2500 }
impl Default for TarpitCfg { fn default() -> Self { Self { min_ms: 400, max_ms: 2500 } } }

impl Default for Config {
    fn default() -> Self {
        Self { thresholds: Thresholds::default(), signals: SignalWeights::default(),
                   jitter_ratio: 0.2, evidence_grace_ms: 5000, honeypot: HoneypotCfg::default(),
                   traps: TrapsCfg::default(), canary_len: 8, tarpit: TarpitCfg::default(), pow_difficulty: 3 }
    }
}
impl Config { pub fn from_json(s: &str) -> Config { serde_json::from_str(s).unwrap_or_else(|_| Config::default()) } }

const UA_PATTERNS: &[&str] = &["headless", "phantomjs", "curl/", "python-requests", "go-http", "libwww", "bot", "httpie", "wget/"];

#[derive(Default, Clone)]
pub struct Session {
    pub ts: Vec<u64>,                 // ms timestamps (uniform-jitter detection)
    pub hits: HashMap<String, u64>,   // probe token -> last hit ms
    pub beacons: Vec<String>,         // beaconed tokens from the JS shim
    pub issued: Vec<String>,          // probe tokens issued on html pages
    pub passed_until: u64,            // PoW grace expiry (unix seconds)
}

#[derive(Clone, Debug)]
pub struct Challenge { pub diff: u32, pub path: String, pub sid: String }

/// Request context handed to inspect(). Adapters fill what they know.
pub struct Ctx<'a> {
    pub headers: &'a HashMap<String, String>,
    pub method: &'a str,
    pub ua: &'a str,
    pub ip: &'a str,
    pub session: Option<&'a str>,
    pub ja3_browser: Option<bool>,     // set by TLS-terminating front (rustls feature)
}

#[derive(Default)]
pub struct Store { pub sessions: HashMap<String, Session>, pub challenges: HashMap<String, Challenge> }

/// Shared guard core. `Arc<Mutex<...>>` so adapters (Axum, tokio worker threads) can
/// hand it around and lock per-request; the Python/Node parity contract is unchanged.
#[derive(Clone)]
pub struct GuardCore { pub cfg: Arc<Config>, pub store: Arc<Mutex<Store>> }

impl GuardCore {
    pub fn new(cfg: Option<Config>) -> Self {
        Self { cfg: Arc::new(cfg.unwrap_or_default()), store: Arc::new(Mutex::new(Store::default())) }
    }

    /// Lock the inner store for mutation. `&self` methods keep this Send/Sync-friendly.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Public helper used by tests/ports: seed ts history of a session (create if absent).
    pub fn touch_ts(&self, sid: &str) {
        let mut g = self.lock();
        let st = Self::touch3(&mut g, sid);
        st.ts.push(now_ms());
    }

    /// Seed an exact ts value (tests use it to feed deterministic deltas for the jitter CV check).
    pub fn touch_ts_at(&self, sid: &str, ms: u64) {
        let mut g = self.lock();
        let st = Self::touch3(&mut g, sid);
        st.ts.push(ms);
    }

    /// Borrow the session for a sid, creating it if absent (internal borrow helper).
    fn touch3<'a>(s: &'a mut Store, sid: &str) -> &'a mut Session {
        s.sessions.entry(sid.to_string()).or_default()
    }

    /// Read-only peek of a session (None when unknown).
    pub fn peek_session(&self, sid: &str) -> Option<Session> {
        self.lock().sessions.get(sid).cloned()
    }

    pub fn resolve_sid(&self, ctx: &Ctx<'_>) -> String {
        if let Some(s) = ctx.session { return s.to_string(); }
        if let Some(ck) = ctx.headers.get("cookie").or_else(|| ctx.headers.get("Cookie")) {
            if let Some(m) = ck.split(';').find_map(|p| p.trim().strip_prefix("guard_sid=").map(|v| v.to_string())) {
                return format!("ck:{m}");
            }
        }
        if let Some(x) = ctx.headers.get("x-guard-session").or_else(|| ctx.headers.get("X-Guard-Session")) {
            return x.clone();
        }
        let h = sha256hex(ctx.ip);
        format!("ip:{}", &h[..12])
    }

    pub fn register_probes(&self, sid: &str, tokens: &[String]) {
        for t in tokens {
            let mut g = self.lock();
            let st = Self::touch3(&mut g, sid);
            if !st.issued.iter().any(|x| x == t) { st.issued.push(t.clone()); }
        }
    }
    pub fn note_probe_hit(&self, sid: &str, tok: &str) -> bool {
        let now = now_ms();
        let mut s = self.lock();
        match Self::touch3(&mut s, sid).hits.get_mut(tok) { Some(h) => { *h = now; true } None => false }
    }
    pub fn mark_beacons(&self, sid: &str, tokens: &[String]) {
        for t in tokens {
            let mut g = self.lock();
            let st = Self::touch3(&mut g, sid);
            if !st.beacons.iter().any(|b| b == t) { st.beacons.push(t.clone()); }
        }
    }

    pub fn agent_evidence(&self, sid: &str) -> bool {
        let grace = self.cfg.evidence_grace_ms;
        let now = now_ms();
        let s = self.lock();
        let st = match s.sessions.get(sid) { Some(s) => s, None => return false };
        st.hits.iter().any(|(tok, last)| !st.beacons.iter().any(|b| b == tok) && (now.saturating_sub(*last)) > grace)
    }

    pub fn pow_issue(&self, sid: &str, path: &str) -> String {
        let salt: String = (0..8).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
        let tok = sha256hex(&format!("{sid}|{salt}"))[..16].to_string();
        self.lock().challenges.insert(tok.clone(), Challenge { diff: self.cfg.pow_difficulty, path: path.to_string(), sid: sid.to_string() });
        tok
    }

    pub fn pow_verify(&self, tok: &str, nonce: &str) -> bool {
        let ch = match self.lock().challenges.get(tok) { Some(c) => c.clone(), None => return false };
        let hex = sha256hex(&format!("{tok}{nonce}"));
        let ok = hex.starts_with(&"0".repeat(ch.diff as usize));
        if ok { let sid = ch.sid.clone(); let until = now_s() + 30 * 86400; let mut g = self.lock(); Self::touch3(&mut g, &sid).passed_until = until; }
        ok
    }

    /// Main entry: score the request and pick an action. Stamps the session ts.
    pub fn inspect(&self, ctx: Ctx<'_>) -> Verdict {
        let mut sig = Vec::new();
        let w = self.cfg.signals.clone();
        let ua = ctx.ua.to_lowercase();

        if UA_PATTERNS.iter().any(|p| ua.contains(p)) { sig.push(Signal { name: "ua_suspicious", weight: w.ua_suspicious }); }
        if !ctx.headers.keys().any(|k| k.eq_ignore_ascii_case("accept-language")) {
            sig.push(Signal { name: "missing_accept_language", weight: w.missing_accept_language });
        }
        let has_sec = ctx.headers.keys().any(|k| k.to_lowercase().starts_with("sec-fetch-"));
        if !has_sec && ctx.method.eq_ignore_ascii_case("GET") {
            sig.push(Signal { name: "no_sec_fetch", weight: w.no_sec_fetch });
        }
        if ctx.ja3_browser == Some(false) { sig.push(Signal { name: "ja3_mismatch", weight: w.ja3_mismatch }); }

        // uniform jitter over last 10 deltas (CV) - computed BEFORE pushing current ts
        let sid = self.resolve_sid(&ctx);
        if let Some(st) = self.lock().sessions.get(&sid) {
            if st.ts.len() >= 6 {
                let recent = &st.ts[st.ts.len().saturating_sub(10)..];
                let deltas: Vec<i64> = recent.windows(2).map(|w| w[1] as i64 - w[0] as i64).collect();
                if let Some(cv) = cv(&deltas) {
                    if cv < self.cfg.jitter_ratio { sig.push(Signal { name: "uniform_jitter", weight: w.uniform_jitter }); }
                }
            }
        }
        { let mut g = self.lock(); Self::touch3(&mut g, &sid).ts.push(now_ms()); }

        // probe hit without beacon (no JS executed)
        if self.agent_evidence(&sid) { sig.push(Signal { name: "probe_hit_no_beacon", weight: w.probe_hit_no_beacon }); }

        let score = sig.iter().map(|s| s.weight).sum::<u32>().min(100);
        let action = {
            let th = &self.cfg.thresholds;
            let sc = score.min(100);
            if sc >= th.block { "block" }
            else if sc >= th.trap { "trap" }
            else if sc >= th.challenge {
                // grace: session already passed PoW within 30 days -> downgrade to warn
                let g = self.lock();
                match g.sessions.get(&sid) { Some(st) if st.passed_until > now_s() => "warn", _ => "challenge" }
            }
            else if sc >= th.tarpit { "tarpit" }
            else if sc >= th.warn { "warn" }
            else { "allow" }
        };
        Verdict { score, action, signals: sig, session_id: sid }
    }

    pub fn action_for(&self, score: u32, sid: &str) -> &'static str {
        let th = &self.cfg.thresholds;
        let s = score.min(100);
        if s >= th.block { return "block"; }
        if s >= th.trap { return "trap"; }
        if s >= th.challenge {
            // grace: session already passed PoW within 30 days -> downgrade to warn
            if let Some(st) = self.lock().sessions.get(sid) { if st.passed_until > now_s() { return "warn"; } }
            return "challenge";
        }
        if s >= th.tarpit { return "tarpit"; }
        if s >= th.warn { return "warn"; }
        "allow"
    }
}

fn cv(deltas: &[i64]) -> Option<f64> {
    let n = deltas.len();
    if n < 2 { return None; }
    let mean = deltas.iter().sum::<i64>() as f64 / n as f64;
    let var = deltas.iter().map(|d| (*d as f64 - mean).powi(2)).sum::<f64>() / n as f64;
    Some(var.sqrt() / mean.abs().max(1e-9))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn action_boundaries() {
        let core = GuardCore::new(None);
        assert_eq!(core.action_for(19, "a"), "allow");
        assert_eq!(core.action_for(20, "a"), "warn");
        assert_eq!(core.action_for(40, "a"), "tarpit");
        assert_eq!(core.action_for(60, "a"), "challenge");
        assert_eq!(core.action_for(75, "a"), "trap");
        assert_eq!(core.action_for(90, "a"), "block");
    }
    #[test] fn sid_resolution() {
        let core = GuardCore::new(None);
        let mut h = HashMap::new();
        h.insert("cookie".into(), "guard_sid=abc123; other=x".into());
        let ctx = Ctx { headers: &h, method: "GET", ua: "x", ip: "1.2.3.4", session: Some("explicit"), ja3_browser: None };
        assert_eq!(core.resolve_sid(&ctx), "explicit");
        let ctx2 = Ctx { headers: &h, method: "GET", ua: "x", ip: "1.2.3.4", session: None, ja3_browser: None };
        assert_eq!(core.resolve_sid(&ctx2), "ck:abc123");
    }
}
