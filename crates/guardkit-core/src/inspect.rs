//! Behavioral inspection engine, session & beacon telemetry, PoW, labyrinth, watermarking, and state sync.

use std::collections::HashMap;

use rand::Rng;
use serde::Deserialize;

use crate::store::{
    push_bounded, record_hit_bounded, Challenge, Session, StateSnapshot, TokenOwner,
    MAX_TOKENS_PER_SESSION, MAX_TS_PER_SESSION,
};
use crate::{
    consent, hmac_sha256_hex, ja4, now_ms, now_s, obs, policy_dsl, pow_digest,
    random_hex, sha256hex, watermark, Ctx, GuardCore, Signal, Verdict, MAX_TRACKED_JA4,
    POW_GRACE_SECONDS,
};
#[cfg(feature = "ml-classifier")]
use crate::classifier;

/// Outcome of startup state-file loading via [`GuardCore::load_or_quarantine_state_file`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateLoadOutcome {
    /// State file does not exist yet (normal first installation).
    Fresh,
    /// Existing state file loaded cleanly (`usize` sessions merged).
    Loaded(usize),
    /// Existing state file was unreadable/corrupt; preserved at `backup_path` and node marked degraded.
    Degraded {
        error: String,
        backup_path: Option<String>,
    },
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


impl GuardCore {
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
        let secret = self.config().store.session_secret.clone();
        Self::verify_session_cookie_with_secret(cookie_val, &secret)
    }

    fn verify_session_cookie_with_secret(cookie_val: &str, secret: &str) -> Option<String> {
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
        let cfg = self.config();
        Self::resolve_sid_cfg(ctx, &cfg)
    }

    fn resolve_sid_cfg(ctx: &Ctx<'_>, cfg: &crate::Config) -> String {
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
                if let Some(verified_id) =
                    Self::verify_session_cookie_with_secret(raw_val, &cfg.store.session_secret)
                {
                    return format!("ck:{verified_id}");
                }
            }
        }
        if cfg.store.trust_session_header {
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
        let (paywall_credits, paywall_settlements) = {
            let pw = self.lock_paywall();
            (pw.export_credits(), pw.export_settlement_journal())
        };
        let (mcp_tool_pins, mcp_catalogs) = {
            let m = self.lock_mcp();
            (m.tool_pins.clone(), m.catalogs.clone())
        };
        let mandate_usage = self
            .lock_mandates()
            .mandates
            .iter()
            .map(|(k, v)| (k.clone(), (v.used, v.revoked)))
            .collect();
        let (manifest_history, manifest_keys) = self.lock_manifest().export_state();
        let (sessions, challenges, probe_owners, labyrinth_owners) =
            if cfg.store.persist_session_history {
                (
                    sessions,
                    g.challenges.clone(),
                    g.probe_owners.clone(),
                    g.labyrinth_owners.clone(),
                )
            } else {
                let minimized = sessions
                    .into_iter()
                    .filter(|(_, s)| s.has_durable_state(now))
                    .map(|(k, s)| (k, s.minimized_for_persistence(now)))
                    .collect();
                (
                    minimized,
                    HashMap::new(),
                    HashMap::new(),
                    HashMap::new(),
                )
            };
        StateSnapshot {
            origin_instance_id: Some(self.instance_id.clone()),
            sessions,
            challenges,
            attributions: g.attributions.clone(),
            consents: g.consents.clone(),
            probe_owners,
            labyrinth_owners,
            paywall_credits,
            paywall_settlements,
            mcp_tool_pins,
            mcp_catalogs,
            mandate_usage,
            manifest_history,
            manifest_keys,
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

        let is_self_snapshot = snap
            .origin_instance_id
            .as_deref()
            .is_some_and(|id| id == self.instance_id);
        if !is_self_snapshot && !snap.paywall_credits.is_empty() {
            self.lock_paywall().import_credits(snap.paywall_credits);
        }
        if !snap.paywall_settlements.is_empty() {
            self.lock_paywall()
                .import_settlement_journal(snap.paywall_settlements);
        }
        if !snap.mcp_tool_pins.is_empty() || !snap.mcp_catalogs.is_empty() {
            let mut mcp_conflicts = 0u64;
            {
                let mut m = self.lock_mcp();
                for (k, v) in snap.mcp_tool_pins {
                    match m.tool_pins.entry(k) {
                        std::collections::hash_map::Entry::Occupied(cur) => {
                            if cur.get() != &v {
                                mcp_conflicts += 1;
                                eprintln!(
                                    "WARNING: MCP tool pin sync conflict for '{}': keeping local pin over incoming snapshot",
                                    cur.key()
                                );
                            }
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(v);
                        }
                    }
                }
                for (k, v) in snap.mcp_catalogs {
                    match m.catalogs.entry(k) {
                        std::collections::hash_map::Entry::Occupied(cur) => {
                            if cur.get() != &v {
                                mcp_conflicts += 1;
                                eprintln!(
                                    "WARNING: MCP catalog sync conflict for '{}': keeping local catalog over incoming snapshot",
                                    cur.key()
                                );
                            }
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(v);
                        }
                    }
                }
            }
            if mcp_conflicts > 0 {
                self.lock().stats.mcp_pin_sync_conflicts_total += mcp_conflicts;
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
        let had_manifest_history = !snap.manifest_history.is_empty();
        if had_manifest_history || !snap.manifest_keys.is_empty() {
            self.lock_manifest()
                .import_state(snap.manifest_history, snap.manifest_keys);
        }
        if had_manifest_history && cfg.manifest.enabled {
            let catalogs = self.lock_mcp().list_catalogs();
            let mut ms = self.lock_manifest();
            if !ms.matches_runtime_state(&cfg, &catalogs) {
                let _ = ms.publish_from_state(&cfg, &catalogs);
            }
        }
        merged_sessions
    }

    /// Merge an incoming snapshot during periodic background sync (e.g. Redis/Valkey).
    /// Skips self-originated credit snapshots and never uses `max()` to overwrite locally tracked
    /// credit balances (including accounts spent down to `0`).
    pub fn import_state_periodic(&self, snap: StateSnapshot) -> usize {
        self.import_state(snap)
    }

    /// Atomically persist current state to a JSON file on disk (serialized via `state_save_lock`,
    /// written to `.tmp`, `sync_all()` fsynced, then renamed for crash durability).
    pub fn save_state_file(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let _guard = self
            .state_save_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let res = (|| -> std::io::Result<()> {
            let snap = self.export_state();
            let data = serde_json::to_vec(&snap)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let tmp = path.with_extension("tmp");
            {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(&data)?;
                f.sync_all()?;
            }
            std::fs::rename(&tmp, path)?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.lock().stats.state_last_saved_s = now_s();
                Ok(())
            }
            Err(e) => {
                self.lock().stats.state_save_errors_total += 1;
                Err(e)
            }
        }
    }

    /// Load and merge state from a JSON file on disk.
    pub fn load_state_file(&self, path: &std::path::Path) -> std::io::Result<usize> {
        let data = std::fs::read(path)?;
        let snap: StateSnapshot = serde_json::from_slice(&data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(self.import_state(snap))
    }

    fn choose_corrupt_backup_path(path: &std::path::Path) -> std::path::PathBuf {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json");
        let mut backup = path.with_file_name(format!("{file_name}.corrupt.{}", now_s()));
        if backup.exists() {
            backup = path.with_file_name(format!(
                "{file_name}.corrupt.{}.{}",
                now_s(),
                random_hex(3)
            ));
        }
        backup
    }

    fn quarantine_corrupt_state_file_to(
        path: &std::path::Path,
        backup: &std::path::Path,
    ) -> std::io::Result<()> {
        if std::fs::rename(path, backup).is_err() {
            std::fs::copy(path, backup)?;
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Quarantine a corrupt/unreadable state file to `<path>.corrupt.<ts>[.<rand>]` so its
    /// raw contents are preserved for forensic inspection and never silently overwritten.
    pub fn quarantine_corrupt_state_file(
        path: &std::path::Path,
    ) -> std::io::Result<std::path::PathBuf> {
        let backup = Self::choose_corrupt_backup_path(path);
        Self::quarantine_corrupt_state_file_to(path, &backup)?;
        Ok(backup)
    }

    /// Sidecar marker path (`<state_file>.degraded.json`) written when a corrupt state file is
    /// quarantined so subsequent restarts cannot mistake the missing state file for a fresh install.
    pub fn state_degraded_marker_path(path: &std::path::Path) -> std::path::PathBuf {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json");
        path.with_file_name(format!("{file_name}.degraded.json"))
    }

    fn write_degraded_marker(
        path: &std::path::Path,
        error: &str,
        backup_path: Option<&str>,
    ) -> std::io::Result<std::path::PathBuf> {
        use std::io::Write;
        let marker = Self::state_degraded_marker_path(path);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json");
        let tmp = path.with_file_name(format!("{file_name}.degraded.tmp"));
        let payload = serde_json::json!({
            "error": error,
            "backup_path": backup_path,
            "quarantined_at_s": now_s(),
        });
        let data = serde_json::to_vec(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &marker)?;
        Ok(marker)
    }

    fn read_degraded_marker(marker_path: &std::path::Path) -> (String, Option<String>) {
        if let Ok(raw) = std::fs::read(marker_path) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                let err = v
                    .get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unresolved previous state quarantine")
                    .to_string();
                let backup = v
                    .get("backup_path")
                    .and_then(|x| x.as_str())
                    .map(str::to_string);
                return (err, backup);
            }
        }
        (
            "unresolved previous state quarantine (degraded marker present)".to_string(),
            None,
        )
    }

    /// Startup loader distinguishing clean first installation (`Fresh`), healthy restore (`Loaded`),
    /// and unreadable/corrupt existing files (refuses startup in `strict_mode`, otherwise
    /// quarantines the corrupt file, persists a `<state>.degraded.json` marker so later restarts
    /// stay degraded, and marks the node degraded so `/readyz` returns 503 and background flushes
    /// suppress empty overwrites).
    pub fn load_or_quarantine_state_file(
        &self,
        path: &std::path::Path,
        strict_mode: bool,
    ) -> Result<StateLoadOutcome, String> {
        self.load_or_quarantine_state_file_with_options(path, strict_mode, false)
    }

    /// Same as [`Self::load_or_quarantine_state_file`], with optional `require_existing_state`
    /// (`--require-state-file`) to fail closed when the state file is missing even without a
    /// degraded sidecar marker.
    pub fn load_or_quarantine_state_file_with_options(
        &self,
        path: &std::path::Path,
        strict_mode: bool,
        require_existing_state: bool,
    ) -> Result<StateLoadOutcome, String> {
        let marker_path = Self::state_degraded_marker_path(path);
        let state_exists = path.try_exists().map_err(|e| {
            format!(
                "refusing to start: cannot stat state file '{}': {e}",
                path.display()
            )
        })?;
        let marker_exists = marker_path.try_exists().map_err(|e| {
            format!(
                "refusing to start: cannot stat state degraded marker '{}': {e}",
                marker_path.display()
            )
        })?;

        if !state_exists {
            if marker_exists {
                let (err, backup_path) = Self::read_degraded_marker(&marker_path);
                if strict_mode {
                    return Err(format!(
                        "refusing to start in --strict mode: unresolved degraded state marker '{}' present for missing state file '{}' ({err}, backup={backup_path:?})",
                        marker_path.display(),
                        path.display()
                    ));
                }
                self.mark_state_degraded(err.clone(), backup_path.clone());
                return Ok(StateLoadOutcome::Degraded {
                    error: err,
                    backup_path,
                });
            }
            if require_existing_state {
                return Err(format!(
                    "refusing to start with --require-state-file: state file '{}' does not exist",
                    path.display()
                ));
            }
            return Ok(StateLoadOutcome::Fresh);
        }

        match self.load_state_file(path) {
            Ok(n) => {
                if marker_exists {
                    if let Err(re) = std::fs::remove_file(&marker_path) {
                        if re.kind() != std::io::ErrorKind::NotFound {
                            eprintln!(
                                "SECURITY WARNING: state file '{}' loaded cleanly, but failed to remove degraded marker '{}': {re}",
                                path.display(),
                                marker_path.display()
                            );
                        }
                    }
                }
                self.clear_state_degraded();
                Ok(StateLoadOutcome::Loaded(n))
            }
            Err(e) => {
                if strict_mode {
                    return Err(format!(
                        "refusing to start in --strict mode with unreadable/corrupt state file '{}': {e} (original file preserved for inspection)",
                        path.display()
                    ));
                }
                let planned_backup = Self::choose_corrupt_backup_path(path);
                let planned_backup_str = planned_backup.display().to_string();
                // Write-ahead: persist the degraded marker BEFORE moving the corrupt state file.
                // If the marker cannot be durably written, preserve the original file at `path`
                // and fail closed so a subsequent restart cannot mistake its absence for `Fresh`.
                if let Err(me) =
                    Self::write_degraded_marker(path, &e.to_string(), Some(&planned_backup_str))
                {
                    return Err(format!(
                        "refusing to start: state file '{}' is corrupt/unreadable ({e}) and degraded marker '{}' could not be persisted ({me}); original file preserved intact",
                        path.display(),
                        marker_path.display()
                    ));
                }
                let backup_path = match Self::quarantine_corrupt_state_file_to(path, &planned_backup)
                {
                    Ok(()) => Some(planned_backup_str),
                    Err(qe) => {
                        eprintln!(
                            "SECURITY WARNING: degraded marker written, but failed to move corrupt state file '{}' to '{}': {qe}; keeping original file on disk",
                            path.display(),
                            planned_backup.display()
                        );
                        let _ = Self::write_degraded_marker(path, &e.to_string(), None);
                        None
                    }
                };
                self.mark_state_degraded(e.to_string(), backup_path.clone());
                Ok(StateLoadOutcome::Degraded {
                    error: e.to_string(),
                    backup_path,
                })
            }
        }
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
        self.agent_evidence_with_grace(sid, grace)
    }

    fn agent_evidence_with_grace(&self, sid: &str, grace: u64) -> bool {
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
        self.inspect_with_bundle_and_h2fp(ctx, &rt, None)
    }

    /// Evaluate a request with an optional HTTP/2 initial frame fingerprint (`h2fp`) while
    /// preserving the `Ctx` struct contract unchanged.
    pub fn inspect_with_h2fp(&self, ctx: Ctx<'_>, h2fp: Option<&str>) -> Verdict {
        let rt = self.runtime_snapshot();
        self.inspect_with_bundle_and_h2fp(ctx, &rt, h2fp)
    }

    /// Score the request using a caller-supplied immutable `RuntimeBundle` snapshot so config,
    /// thresholds, policies, model weights, and trace `config_version` stay strictly identical
    /// across the entire request lifecycle.
    pub fn inspect_with_bundle(&self, ctx: Ctx<'_>, rt: &crate::RuntimeBundle) -> Verdict {
        self.inspect_with_bundle_and_h2fp(ctx, rt, None)
    }

    /// Score the request using an explicit immutable `RuntimeBundle` and optional HTTP/2 `h2fp`.
    pub fn inspect_with_bundle_and_h2fp(
        &self,
        ctx: Ctx<'_>,
        rt: &crate::RuntimeBundle,
        h2fp: Option<&str>,
    ) -> Verdict {
        let cfg = &rt.cfg;
        let sid = Self::resolve_sid_cfg(&ctx, cfg);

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

        let probe_tripped =
            verified_session && self.agent_evidence_with_grace(&sid, cfg.evidence_grace_ms);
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
                self.probe_evidence_after_consent(
                    &sid,
                    c_ts,
                    consent_granted_ms,
                    cfg.evidence_grace_ms,
                )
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

        // Opt-in pre-decision shadow feature export (`guardkit.features.v1` JSONL):
        // written strictly BEFORE ML classifier and declarative policy overrides so offline
        // calibration captures raw observed features with explicit `None` missingness.
        if let Some(ref export_path) = cfg.obs.shadow_feature_export_path {
            let trimmed = export_path.trim();
            if !trimmed.is_empty() {
                let max_pages = cfg.nav_velocity_max_pages.max(2) as f32;
                let mut observed_features = std::collections::BTreeMap::new();
                observed_features.insert(
                    "tls_non_browser".to_string(),
                    ctx.ja3_browser.map(|b| if b { 0.0 } else { 1.0 }),
                );
                observed_features.insert(
                    "ua_automated".to_string(),
                    Some(if UA_PATTERNS.iter().any(|p| ua.contains(p)) {
                        1.0
                    } else {
                        0.0
                    }),
                );
                observed_features.insert(
                    "missing_accept_lang".to_string(),
                    Some(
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
                );
                observed_features.insert(
                    "missing_sec_fetch".to_string(),
                    if ctx.method.eq_ignore_ascii_case("GET") {
                        Some(if has_sec { 0.0 } else { 1.0 })
                    } else {
                        None
                    },
                );
                observed_features.insert(
                    "timing_regularity".to_string(),
                    if verified_session && ts_len >= 6 {
                        timing_cv.map(|c| (1.0 - c.clamp(0.0, 1.0)) as f32)
                    } else {
                        None
                    },
                );
                observed_features.insert(
                    "nav_velocity_ratio".to_string(),
                    if verified_session && track_nav {
                        Some(((recent_paths_len as f32) / max_pages).clamp(0.0, 1.0))
                    } else {
                        None
                    },
                );
                observed_features.insert(
                    "js_automated".to_string(),
                    if verified_session && js_env_seen {
                        Some(if automated_js { 1.0 } else { 0.0 })
                    } else {
                        None
                    },
                );
                observed_features.insert(
                    "js_clock_skew".to_string(),
                    if verified_session && js_clock_seen {
                        Some(if clock_skew_js { 1.0 } else { 0.0 })
                    } else {
                        None
                    },
                );
                let snap = obs::PreDecisionFeatureSnapshot {
                    schema: "guardkit.features.v1".to_string(),
                    ts_ms: now_ms(),
                    config_version: rt.version,
                    method: ctx.method.to_string(),
                    path: ctx.path.unwrap_or("/").to_string(),
                    ja4: ctx.ja4.map(str::to_string),
                    ja4h: ctx.ja4h.map(str::to_string),
                    h2fp: h2fp.map(str::to_string),
                    tls_browser: ctx.ja3_browser,
                    session_verified: verified_session,
                    observed_features,
                    unknowns: unknowns.iter().map(|s| (*s).to_string()).collect(),
                    base_signals: sig.iter().map(|s| s.name.to_string()).collect(),
                };
                if let Ok(line) = serde_json::to_string(&snap) {
                    let _g = self
                        .feature_export_lock
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let mut opts = std::fs::OpenOptions::new();
                    opts.create(true).append(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    if let Ok(mut f) = opts.open(trimmed) {
                        use std::io::Write;
                        let _ = writeln!(f, "{line}");
                    }
                }
            }
        }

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
        let (mut action, base_reason) = self.action_for_with_reason_cfg(score, &sid, cfg);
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
                    let (re_act, re_reason) = self.action_for_with_reason_cfg(score, &sid, cfg);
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
            if action == "allow" || action == "allow_with_notice" {
                g.stats.inspected_allow_total += 1;
                if !verified_session {
                    g.stats.allow_unverified_session_total += 1;
                }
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
    fn probe_evidence_after_consent(
        &self,
        sid: &str,
        consent_s: u64,
        consent_ms: u64,
        grace: u64,
    ) -> (bool, bool) {
        let now = now_ms();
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
        self.action_for_with_reason_cfg(score, sid, &cfg)
    }

    fn action_for_with_reason_cfg(
        &self,
        score: u32,
        sid: &str,
        cfg: &crate::Config,
    ) -> (&'static str, Option<&'static str>) {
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

pub(crate) fn next_event_seq(st: &mut Session) -> u64 {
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

