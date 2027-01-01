//! Sharded session store, bounded O(N) hysteresis eviction, and portable `StateSnapshot` types.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::config::StoreCfg;
use crate::stats::Stats;
use crate::{consent, paywall, watermark};

pub(crate) const MAX_TS_PER_SESSION: usize = 32;
pub(crate) const MAX_TOKENS_PER_SESSION: usize = 64;
const SESSION_SHARDS: usize = 64;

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
    pub consent_granted_ms: u64,    // unix milliseconds when visitor explicitly confirmed human consent
    pub event_seq: u64,             // monotonic per-session sequence counter for exact same-second ordering
    pub consent_granted_seq: u64,   // event_seq when consent was recorded in-memory
    pub recent_paths: Vec<(u64, String)>, // (ts_ms, content path) for agentic navigation velocity detection
    pub js_beacon_seen: bool,       // true when any /__ghp/beacon request arrived for this session
    pub js_telemetry_seen: bool,    // true only when structured JS BeaconTelemetry measurements were received
    pub js_env_seen: bool,          // true only when JS environment fields (wd/hl/pl/zs) were explicitly measured
    pub js_clock_seen: bool,        // true only when JS clock/rAF fields (el/rf) were explicitly measured
    pub last_js_measurement_s: u64,       // server unix seconds when the latest JS telemetry delivery was received
    pub last_js_env_measurement_s: u64,   // server unix seconds when the latest JS environment telemetry delivery was received
    pub last_js_clock_measurement_s: u64, // server unix seconds when the latest JS clock/rAF telemetry delivery was received
    pub js_measurement_count: u32,        // accepted JS telemetry deliveries bound to this session (per token delivery; a page with 2 tokens may deliver the same script run twice)
    pub history_epoch: u64,               // initialized to 1 in local memory and merged by max(); does not distinguish a cold-started instance without state import from a prior instance
    pub last_bot_evidence_s: u64,   // unix seconds of latest hard bot-only evidence (labyrinth/webdriver/cross-surface)
    pub last_bot_evidence_seq: u64, // event_seq of latest hard bot-only evidence
}

impl Session {
    /// Returns true when the session carries durable security/consent state worth persisting
    /// even when `store.persist_session_history = false`.
    pub fn has_durable_state(&self, now: u64) -> bool {
        self.passed_until > now
            || self.consent_granted_s > 0
            || self.labyrinth_hits > 0
            || self.automated_js
            || self.clock_skew_js
            || self.cross_surface_hits > 0
    }

    /// Return a copy stripped of ephemeral navigation paths, timing arrays, probe tokens, and JA4.
    pub fn minimized_for_persistence(&self, now: u64) -> Self {
        let mut s = self.clone();
        s.ts.clear();
        s.recent_paths.clear();
        s.hits.clear();
        s.beacons.clear();
        s.issued.clear();
        s.last_ja4 = None;
        s.last_seen_s = if self.passed_until > now {
            0
        } else {
            self.consent_granted_s.max(self.last_bot_evidence_s)
        };
        s
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    pub diff: u32,
    pub path: String,
    pub sid: String,
    pub created_s: u64,
    /// Optional TLS JA4 fingerprint bound to this challenge (blocks solver-farm relay).
    #[serde(default)]
    pub bind_ja4: Option<String>,
    /// Memory-hard scratchpad size in KiB (`0` = classic SHA-256).
    #[serde(default)]
    pub memory_kib: u32,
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
    /// Ephemeral process instance identifier used so periodic bidirectional sync never merges
    /// a node's own stale credit snapshot back into itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_instance_id: Option<String>,
    pub sessions: HashMap<String, Session>,
    pub challenges: HashMap<String, Challenge>,
    pub attributions: HashMap<String, watermark::AttributionRecord>,
    pub consents: HashMap<String, consent::ConsentRecord>,
    pub probe_owners: HashMap<String, TokenOwner>,
    pub labyrinth_owners: HashMap<String, TokenOwner>,
    pub paywall_credits: HashMap<String, u64>,
    /// Persistent journal of external x402 settlements (`pending` / `uncertain` / `settled`)
    /// so restarts never lose locks or trigger duplicate `/settle` calls.
    #[serde(default)]
    pub paywall_settlements: HashMap<String, paywall::SettlementJournalEntry>,
    pub mcp_tool_pins: HashMap<String, String>,
    /// Persisted full MCP catalog baselines (`approved` / `observed` / `pending` / `history`)
    /// keyed by `(route, access_profile, protocol_version)` without storing secrets.
    #[serde(default)]
    pub mcp_catalogs: HashMap<String, crate::mcp::McpCatalogRecord>,
    pub mandate_usage: HashMap<String, (u64, bool)>,
    /// Persisted signed publisher manifest revision history and key directory (`v0.5.0+`).
    #[serde(default)]
    pub manifest_history: Vec<crate::manifest::SignedPublisherManifest>,
    #[serde(default)]
    pub manifest_keys: Vec<crate::manifest::PublisherKey>,
}

#[derive(Default)]
struct SessionShard {
    map: HashMap<String, Session>,
    ops: u64,
}

impl SessionShard {
    fn maybe_cleanup(&mut self, cfg: &StoreCfg, now: u64, shard_cap: usize) -> u64 {
        self.ops = self.ops.wrapping_add(1);
        if self.ops % 64 == 0 || self.map.len() > shard_cap {
            self.cleanup(cfg, now, shard_cap)
        } else {
            0
        }
    }

    fn cleanup(&mut self, cfg: &StoreCfg, now: u64, shard_cap: usize) -> u64 {
        let before = self.map.len();
        let sttl = cfg.session_ttl_s;
        self.map.retain(|_, st| {
            let active = now.saturating_sub(st.last_seen_s) <= sttl;
            let has_grace = st.passed_until > now;
            active || has_grace
        });
        evict_with_hysteresis(&mut self.map, shard_cap, |s| s.last_seen_s);
        before.saturating_sub(self.map.len()) as u64
    }
}

/// 64-way sharded in-memory session table eliminating global store lock contention on hot paths.
pub struct ShardedSessions {
    shards: Box<[Mutex<SessionShard>]>,
    evicted_total: AtomicU64,
}

impl Default for ShardedSessions {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn session_shard_idx(sid: &str, shard_count: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in sid.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h as usize) & (shard_count - 1)
}

#[inline]
fn per_shard_cap(max_sessions: usize) -> usize {
    // Allow slight slack per shard for hash variance while bounding total memory tightly.
    ((max_sessions / SESSION_SHARDS).saturating_add(1)).max(16)
}

impl ShardedSessions {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SESSION_SHARDS);
        for _ in 0..SESSION_SHARDS {
            shards.push(Mutex::new(SessionShard::default()));
        }
        Self {
            shards: shards.into_boxed_slice(),
            evicted_total: AtomicU64::new(0),
        }
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_total.load(Ordering::Relaxed)
    }

    pub fn get_cloned(&self, sid: &str) -> Option<Session> {
        let idx = session_shard_idx(sid, self.shards.len());
        let g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        g.map.get(sid).cloned()
    }

    pub fn with_session<R>(&self, sid: &str, f: impl FnOnce(Option<&Session>) -> R) -> R {
        let idx = session_shard_idx(sid, self.shards.len());
        let g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        f(g.map.get(sid))
    }

    pub fn with_session_mut<R>(
        &self,
        sid: &str,
        now: u64,
        cfg: &StoreCfg,
        f: impl FnOnce(&mut Session) -> R,
    ) -> R {
        let idx = session_shard_idx(sid, self.shards.len());
        let mut g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        let st = g.map.entry(sid.to_string()).or_default();
        if st.history_epoch == 0 {
            st.history_epoch = 1;
        }
        st.last_seen_s = now;
        let out = f(st);
        let evicted = g.maybe_cleanup(cfg, now, per_shard_cap(cfg.max_sessions));
        if evicted > 0 {
            self.evicted_total.fetch_add(evicted, Ordering::Relaxed);
        }
        out
    }

    pub fn with_existing_mut<R>(
        &self,
        sid: &str,
        f: impl FnOnce(&mut Session) -> R,
    ) -> Option<R> {
        let idx = session_shard_idx(sid, self.shards.len());
        let mut g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        g.map.get_mut(sid).map(f)
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|sh| sh.lock().unwrap_or_else(|e| e.into_inner()).map.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn cleanup_all(&self, cfg: &StoreCfg, now: u64) {
        let cap = per_shard_cap(cfg.max_sessions);
        for sh in self.shards.iter() {
            let mut g = sh.lock().unwrap_or_else(|e| e.into_inner());
            g.cleanup(cfg, now, cap);
        }
    }

    pub fn export_all(&self) -> HashMap<String, Session> {
        let mut out = HashMap::new();
        for sh in self.shards.iter() {
            let g = sh.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in &g.map {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    }

    pub fn merge_session(&self, sid: String, incoming: Session) {
        let idx = session_shard_idx(&sid, self.shards.len());
        let mut g = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        g.map
            .entry(sid)
            .and_modify(|cur| {
                cur.passed_until = cur.passed_until.max(incoming.passed_until);
                cur.last_seen_s = cur.last_seen_s.max(incoming.last_seen_s);
                cur.labyrinth_hits = cur.labyrinth_hits.max(incoming.labyrinth_hits);
                cur.automated_js |= incoming.automated_js;
                cur.clock_skew_js |= incoming.clock_skew_js;
                cur.cross_surface_hits = cur.cross_surface_hits.max(incoming.cross_surface_hits);
                cur.consent_granted_s = cur.consent_granted_s.max(incoming.consent_granted_s);
                cur.consent_granted_ms = cur.consent_granted_ms.max(incoming.consent_granted_ms);
                cur.event_seq = cur.event_seq.max(incoming.event_seq);
                cur.consent_granted_seq =
                    cur.consent_granted_seq.max(incoming.consent_granted_seq);
                cur.js_beacon_seen |= incoming.js_beacon_seen;
                cur.js_telemetry_seen |= incoming.js_telemetry_seen;
                cur.js_env_seen |= incoming.js_env_seen;
                cur.js_clock_seen |= incoming.js_clock_seen;
                cur.last_js_measurement_s =
                    cur.last_js_measurement_s.max(incoming.last_js_measurement_s);
                cur.last_js_env_measurement_s =
                    cur.last_js_env_measurement_s.max(incoming.last_js_env_measurement_s);
                cur.last_js_clock_measurement_s =
                    cur.last_js_clock_measurement_s.max(incoming.last_js_clock_measurement_s);
                cur.js_measurement_count =
                    cur.js_measurement_count.max(incoming.js_measurement_count);
                cur.history_epoch = cur.history_epoch.max(incoming.history_epoch).max(1);
                cur.last_bot_evidence_s =
                    cur.last_bot_evidence_s.max(incoming.last_bot_evidence_s);
                cur.last_bot_evidence_seq =
                    cur.last_bot_evidence_seq.max(incoming.last_bot_evidence_seq);
                if cur.last_ja4.is_none() {
                    cur.last_ja4 = incoming.last_ja4.clone();
                }
                for (t, ts) in &incoming.hits {
                    record_hit_bounded(cur, t, *ts);
                }
                for b in &incoming.beacons {
                    if !cur.beacons.contains(b) {
                        push_bounded(&mut cur.beacons, b.clone(), MAX_TOKENS_PER_SESSION);
                    }
                }
                for tok in &incoming.issued {
                    if !cur.issued.contains(tok) {
                        push_bounded(&mut cur.issued, tok.clone(), MAX_TOKENS_PER_SESSION);
                    }
                }
            })
            .or_insert(incoming);
    }
}

#[derive(Default)]
pub struct Store {
    pub challenges: HashMap<String, Challenge>,
    pub attributions: HashMap<String, watermark::AttributionRecord>,
    pub consents: HashMap<String, consent::ConsentRecord>,
    pub probe_owners: HashMap<String, TokenOwner>,
    pub labyrinth_owners: HashMap<String, TokenOwner>,
    pub stats: Stats,
    pub(crate) ops: u64,
}

impl Store {
    pub(crate) fn maybe_cleanup(&mut self, cfg: &StoreCfg, consent_ttl_days: u64, now: u64) {
        self.ops = self.ops.wrapping_add(1);
        if self.ops % 256 == 0
            || self.challenges.len() > cfg.max_challenges
            || self.consents.len() > cfg.max_sessions.max(1024)
        {
            self.cleanup(cfg, consent_ttl_days, now);
        }
    }

    pub(crate) fn cleanup(&mut self, cfg: &StoreCfg, consent_ttl_days: u64, now: u64) {
        let sttl = cfg.session_ttl_s;
        let cttl = cfg.challenge_ttl_s;
        self.challenges
            .retain(|_, ch| now.saturating_sub(ch.created_s) <= cttl);

        self.attributions
            .retain(|_, rec| now.saturating_sub(rec.issued_s) <= sttl.max(86400));

        let consent_ttl_s = consent_ttl_days.max(1).saturating_mul(86_400);
        self.consents
            .retain(|_, rec| now.saturating_sub(rec.granted_s) <= consent_ttl_s);

        // Hysteresis eviction (15% headroom) using O(N) select_nth_unstable_by_key to prevent
        // repeated full sorts on every request under unique-IP floods.
        evict_with_hysteresis(&mut self.attributions, cfg.max_sessions, |r| r.issued_s);
        evict_with_hysteresis(
            &mut self.consents,
            cfg.max_sessions.max(1024),
            |r| r.granted_s,
        );
        evict_with_hysteresis(&mut self.challenges, cfg.max_challenges, |c| c.created_s);

        self.probe_owners
            .retain(|_, o| now.saturating_sub(o.issued_s) <= sttl);
        self.labyrinth_owners
            .retain(|_, o| now.saturating_sub(o.issued_s) <= sttl);
        let owner_cap = cfg.max_sessions.saturating_mul(2).max(1024);
        evict_with_hysteresis(&mut self.probe_owners, owner_cap, |o| o.issued_s);
        evict_with_hysteresis(&mut self.labyrinth_owners, owner_cap, |o| o.issued_s);
    }
}

/// Evict oldest entries in O(N) time with 15% hysteresis headroom when `map.len() > cap`.
fn evict_with_hysteresis<V, F>(map: &mut HashMap<String, V>, cap: usize, key_ts: F)
where
    F: Fn(&V) -> u64,
{
    if map.len() <= cap {
        return;
    }
    let headroom = (cap / 7).max(1);
    let target_len = cap.saturating_sub(headroom);
    let remove_n = map.len().saturating_sub(target_len).min(map.len());
    if remove_n == 0 {
        return;
    }
    let mut entries: Vec<(String, u64)> = map
        .iter()
        .map(|(k, v)| (k.clone(), key_ts(v)))
        .collect();
    if remove_n < entries.len() {
        entries.select_nth_unstable_by_key(remove_n, |(_, ts)| *ts);
    }
    for (k, _) in entries.into_iter().take(remove_n) {
        map.remove(&k);
    }
}

pub(crate) fn push_bounded<T>(v: &mut Vec<T>, item: T, max_len: usize) {
    if v.len() >= max_len {
        let drain_n = v.len() - max_len + 1;
        v.drain(0..drain_n);
    }
    v.push(item);
}

pub(crate) fn record_hit_bounded(st: &mut Session, tok: &str, ts_ms: u64) {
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
