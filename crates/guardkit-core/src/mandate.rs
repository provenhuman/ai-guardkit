//! Ed25519 Agent Mandates, quotas, tamper-evident hash-chained audit log, and
//! what-if policy replay (inspired by Pixel's 3-role mandate/audit engine).
//!
//! Domain-separated canonical JSON signing:
//! `guardkit/mandate/v1/<kind>\n<canonical_sorted_json>`

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::allowlist::path_matches_any;
use crate::{now_s, sha256hex, Config};

const DOMAIN_PREFIX: &str = "guardkit/mandate/v1/";
const MAX_NONCES_PER_MANDATE: usize = 4096;

/// Configuration for verified AI agent mandates and audit logging.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct MandateCfg {
    /// Trusted owner Ed25519 public keys (64 lowercase hex chars).
    pub trusted_owners: Vec<String>,
    /// Allowed clock skew in seconds for signed agent requests (default: 60s).
    pub clock_skew_s: u64,
    /// Maximum tamper-evident audit rows kept in memory (default: 4096).
    pub max_audit_rows: usize,
    /// Minimum risk score required before `"inspect"` rows are cryptographically signed into the
    /// audit log (default: 0 = audit every request; raise e.g. to 20 on high-RPS nodes).
    pub audit_inspect_min_score: u32,
    /// Optional preloaded signed mandates from config file.
    pub preloaded: Vec<SignedMandate>,
    /// Optional path to an append-only NDJSON audit log file written asynchronously off the hot path.
    pub audit_file: Option<String>,
}

impl Default for MandateCfg {
    fn default() -> Self {
        Self {
            trusted_owners: Vec::new(),
            clock_skew_s: 60,
            max_audit_rows: 4096,
            audit_inspect_min_score: 0,
            preloaded: Vec::new(),
            audit_file: None,
        }
    }
}

/// Owner-delegated policy granting a specific AI agent verified access with strict quotas.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mandate {
    pub version: u8,
    pub id: String,
    pub owner_pk: String,
    pub agent_pk: String,
    pub allowed_paths: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub max_requests: u64,
    pub not_before_s: u64,
    pub expires_s: u64,
}

/// A `Mandate` signed by its owner's Ed25519 private key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedMandate {
    pub mandate: Mandate,
    pub owner_sig: String,
}

/// Per-request claim signed by the agent's Ed25519 private key and sent via HTTP headers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentRequestClaim {
    pub mandate_id: String,
    pub method: String,
    pub path: String,
    pub ts_s: u64,
    pub nonce: String,
}

/// Runtime state of a registered mandate.
#[derive(Clone, Debug)]
pub struct MandateEntry {
    pub signed: SignedMandate,
    pub used: u64,
    pub revoked: bool,
    /// Seen nonces mapped to their replay-protection expiry unix timestamp (`ts_s + clock_skew_s`).
    pub seen_nonces: HashMap<String, u64>,
}

/// Outcome of verifying agent mandate headers on an incoming HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MandateOutcome {
    /// Request did not carry mandate authentication headers.
    NotPresent,
    /// Verified agent within policy bounds — bypasses PoW/tarpit/trap.
    Allowed {
        mandate_id: String,
        agent_pk: String,
        used: u64,
        limit: u64,
    },
    /// Mandate headers were present but invalid, expired, revoked, out-of-scope, or over quota.
    Denied {
        mandate_id: String,
        reason: &'static str,
    },
}

/// One tamper-evident row in the Ed25519-signed hash-chained audit log.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRow {
    pub seq: u64,
    pub prev_hash: String,
    pub ts_s: u64,
    pub kind: String, // "mandate" | "inspect"
    pub sid: String,
    pub method: String,
    pub path: String,
    pub score: u32,
    pub action: String,
    pub signals: Vec<String>,
    pub mandate_id: Option<String>,
    pub reason: Option<String>,
    pub gate_sig: String,
    pub row_hash: String,
}

/// Exportable audit bundle verifiable offline with `verify_audit_chain`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditBundle {
    pub gate_pk: String,
    pub count: usize,
    pub verified: bool,
    pub rows: Vec<AuditRow>,
}

/// Result of replaying historical audit rows against a candidate `Config` (what-if analysis).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayDiff {
    pub total_inspected: usize,
    #[serde(default)]
    pub reproducible: usize,
    #[serde(default)]
    pub comparable: bool,
    pub changed: usize,
    pub escalations: usize,
    pub downgrades: usize,
    #[serde(default)]
    pub unreproducible: usize,
    pub old_actions: HashMap<String, usize>,
    #[serde(default)]
    pub old_actions_reproducible: HashMap<String, usize>,
    pub new_actions: HashMap<String, usize>,
}

/// In-memory mandate registry + Ed25519-signed hash-chained audit log.
pub struct MandateEngine {
    pub mandates: HashMap<String, MandateEntry>,
    gate_key: SigningKey,
    pub gate_pk_hex: String,
    pub prev_hash: String,
    pub next_seq: u64,
    pub rows: VecDeque<AuditRow>,
    max_rows: usize,
}

impl MandateEngine {
    pub fn new(cfg: &MandateCfg) -> Self {
        let mut rng = rand::rngs::OsRng;
        let gate_key = SigningKey::generate(&mut rng);
        let gate_pk_hex = hex_encode(gate_key.verifying_key().as_bytes());
        let mut eng = Self {
            mandates: HashMap::new(),
            gate_key,
            gate_pk_hex,
            prev_hash: "genesis".to_string(),
            next_seq: 1,
            rows: VecDeque::new(),
            max_rows: cfg.max_audit_rows.max(1),
        };
        for sm in &cfg.preloaded {
            let _ = eng.register_mandate(sm.clone(), &cfg.trusted_owners);
        }
        eng
    }

    /// Validate `owner_sig` against `trusted_owners` and register a `SignedMandate`.
    pub fn register_mandate(
        &mut self,
        signed: SignedMandate,
        trusted_owners: &[String],
    ) -> Result<String, &'static str> {
        let m = &signed.mandate;
        if m.version != 1 || m.id.is_empty() || m.expires_s <= m.not_before_s || m.max_requests == 0 {
            return Err("invalid_mandate_shape");
        }
        if !trusted_owners
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&m.owner_pk))
        {
            return Err("untrusted_owner");
        }
        verify_struct(&m.owner_pk, "mandate", m, &signed.owner_sig)
            .map_err(|_| "invalid_owner_sig")?;
        // Ensure agent_pk is a syntactically valid Ed25519 public key
        parse_verifying_key(&m.agent_pk).map_err(|_| "invalid_agent_pk")?;

        let id = m.id.clone();
        self.mandates.insert(
            id.clone(),
            MandateEntry {
                signed,
                used: 0,
                revoked: false,
                seen_nonces: HashMap::new(),
            },
        );
        Ok(id)
    }

    /// Update audit ring capacity on hot config reload.
    pub fn set_max_rows(&mut self, max_rows: usize) {
        self.max_rows = max_rows.max(1);
        while self.rows.len() > self.max_rows {
            self.rows.pop_front();
        }
    }

    /// Revoke an active mandate immediately (future requests fail with `"revoked"`).
    pub fn revoke_mandate(&mut self, mandate_id: &str) -> bool {
        if let Some(entry) = self.mandates.get_mut(mandate_id) {
            entry.revoked = true;
            true
        } else {
            false
        }
    }

    /// Verify incoming mandate headers against registered mandates, quotas, scope, and anti-replay.
    pub fn verify_request_headers(
        &mut self,
        headers: &HashMap<String, String>,
        method: &str,
        path: &str,
        clock_skew_s: u64,
    ) -> MandateOutcome {
        let mandate_id = match header_ci(headers, "x-guard-mandate-id") {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => return MandateOutcome::NotPresent,
        };
        let sig = match header_ci(headers, "x-guard-agent-sig") {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => {
                return MandateOutcome::Denied {
                    mandate_id,
                    reason: "missing_signature",
                }
            }
        };
        let ts_s: u64 = match header_ci(headers, "x-guard-agent-ts").and_then(|v| v.trim().parse().ok())
        {
            Some(t) => t,
            None => {
                return MandateOutcome::Denied {
                    mandate_id,
                    reason: "missing_timestamp",
                }
            }
        };
        let nonce = match header_ci(headers, "x-guard-agent-nonce") {
            Some(v) if !v.trim().is_empty() && v.trim().len() <= 128 => v.trim().to_string(),
            _ => {
                return MandateOutcome::Denied {
                    mandate_id,
                    reason: "missing_nonce",
                }
            }
        };

        let now = now_s();
        if now.abs_diff(ts_s) > clock_skew_s {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "clock_skew",
            };
        }

        let Some(entry) = self.mandates.get_mut(&mandate_id) else {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "unknown_mandate",
            };
        };

        if entry.revoked {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "revoked",
            };
        }

        let m = &entry.signed.mandate;
        if now < m.not_before_s || now >= m.expires_s {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "expired",
            };
        }
        if !m
            .allowed_methods
            .iter()
            .any(|am| am == "*" || am.eq_ignore_ascii_case(method))
        {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "method_denied",
            };
        }
        if !path_matches_any(path, &m.allowed_paths) {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "path_denied",
            };
        }
        if entry.seen_nonces.contains_key(&nonce) {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "replay",
            };
        }

        let claim = AgentRequestClaim {
            mandate_id: mandate_id.clone(),
            method: method.to_ascii_uppercase(),
            path: path.to_string(),
            ts_s,
            nonce: nonce.clone(),
        };
        if verify_struct(&m.agent_pk, "request", &claim, &sig).is_err() {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "invalid_signature",
            };
        }
        if entry.used >= m.max_requests {
            return MandateOutcome::Denied {
                mandate_id,
                reason: "quota_exceeded",
            };
        }

        let nonce_exp = ts_s.saturating_add(clock_skew_s);
        if entry.seen_nonces.len() >= MAX_NONCES_PER_MANDATE {
            entry.seen_nonces.retain(|_, exp| *exp >= now);
            if entry.seen_nonces.len() >= MAX_NONCES_PER_MANDATE {
                let evict_n = (MAX_NONCES_PER_MANDATE / 4).max(1);
                let mut by_exp: Vec<(String, u64)> = entry
                    .seen_nonces
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                by_exp.sort_by_key(|(_, exp)| *exp);
                for (k, _) in by_exp.into_iter().take(evict_n) {
                    entry.seen_nonces.remove(&k);
                }
            }
        }
        entry.seen_nonces.insert(nonce, nonce_exp);
        entry.used += 1;

        MandateOutcome::Allowed {
            mandate_id,
            agent_pk: m.agent_pk.clone(),
            used: entry.used,
            limit: m.max_requests,
        }
    }

    /// Append a tamper-evident Ed25519-signed row to the hash-chained audit log.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &mut self,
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
        let _ = self.record_audit_returning(
            kind, sid, method, path, score, action, signals, mandate_id, reason,
        );
    }

    /// Append a tamper-evident Ed25519-signed row and return a clone for async file persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_returning(
        &mut self,
        kind: &str,
        sid: &str,
        method: &str,
        path: &str,
        score: u32,
        action: &str,
        signals: Vec<String>,
        mandate_id: Option<String>,
        reason: Option<String>,
    ) -> AuditRow {
        let seq = self.next_seq;
        self.next_seq += 1;
        let ts_s = now_s();
        let prev_hash = self.prev_hash.clone();

        let body = AuditSignBody {
            seq,
            prev_hash: &prev_hash,
            ts_s,
            kind,
            sid,
            method,
            path,
            score,
            action,
            signals: &signals,
            mandate_id: mandate_id.as_deref(),
            reason: reason.as_deref(),
        };
        let encoded = encode_domain("audit", &body);
        let sig = self.gate_key.sign(&encoded);
        let gate_sig = hex_encode(&sig.to_bytes());
        let row_hash = compute_row_hash(&body, &gate_sig);
        self.prev_hash = row_hash.clone();

        let row = AuditRow {
            seq,
            prev_hash,
            ts_s,
            kind: kind.to_string(),
            sid: sid.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            score,
            action: action.to_string(),
            signals,
            mandate_id,
            reason,
            gate_sig,
            row_hash,
        };
        while self.rows.len() >= self.max_rows {
            self.rows.pop_front();
        }
        self.rows.push_back(row.clone());
        row
    }

    /// Export the current audit log along with the gate public key and self-verification status.
    pub fn audit_bundle(&self) -> AuditBundle {
        let rows: Vec<AuditRow> = self.rows.iter().cloned().collect();
        let verified = verify_audit_chain(&rows, &self.gate_pk_hex).is_ok();
        AuditBundle {
            gate_pk: self.gate_pk_hex.clone(),
            count: rows.len(),
            verified,
            rows,
        }
    }
}

#[derive(Serialize)]
struct AuditSignBody<'a> {
    seq: u64,
    prev_hash: &'a str,
    ts_s: u64,
    kind: &'a str,
    sid: &'a str,
    method: &'a str,
    path: &'a str,
    score: u32,
    action: &'a str,
    signals: &'a [String],
    mandate_id: Option<&'a str>,
    reason: Option<&'a str>,
}

fn compute_row_hash(body: &AuditSignBody<'_>, gate_sig: &str) -> String {
    let payload = format!(
        "{}|{}",
        String::from_utf8_lossy(&encode_domain("audit", body)),
        gate_sig
    );
    sha256hex(&payload)
}

/// Independently verify a hash-chained audit log against `gate_pk_hex`.
/// Detects deleted rows, reordered rows, modified fields, or forged gate signatures.
pub fn verify_audit_chain(rows: &[AuditRow], gate_pk_hex: &str) -> Result<usize, String> {
    let vk = parse_verifying_key(gate_pk_hex)?;
    let mut expected_prev: Option<String> = None;
    let mut expected_seq: Option<u64> = None;

    for row in rows {
        if let Some(seq) = expected_seq {
            if row.seq != seq {
                return Err(format!("sequence gap: expected {seq}, got {}", row.seq));
            }
        }
        if let Some(ref prev) = expected_prev {
            if &row.prev_hash != prev {
                return Err(format!("broken hash chain at seq {}", row.seq));
            }
        } else if row.seq == 1 && row.prev_hash != "genesis" {
            return Err("row 1 prev_hash must be 'genesis'".into());
        }

        let body = AuditSignBody {
            seq: row.seq,
            prev_hash: &row.prev_hash,
            ts_s: row.ts_s,
            kind: &row.kind,
            sid: &row.sid,
            method: &row.method,
            path: &row.path,
            score: row.score,
            action: &row.action,
            signals: &row.signals,
            mandate_id: row.mandate_id.as_deref(),
            reason: row.reason.as_deref(),
        };
        let encoded = encode_domain("audit", &body);
        let sig = parse_signature(&row.gate_sig)?;
        vk.verify(&encoded, &sig)
            .map_err(|_| format!("invalid gate signature at seq {}", row.seq))?;

        let expected_hash = compute_row_hash(&body, &row.gate_sig);
        if row.row_hash != expected_hash {
            return Err(format!("row_hash mismatch at seq {}", row.seq));
        }

        expected_prev = Some(row.row_hash.clone());
        expected_seq = Some(row.seq + 1);
    }

    Ok(rows.len())
}

/// What-if policy replay: re-evaluate recorded `"inspect"` audit rows against a candidate
/// `Config` without side effects, honoring recorded PoW-grace downgrades and flagging rows
/// with unknown/unreproducible signals.
/// Replay recorded `AuditRow`s against candidate signal weights & thresholds without side effects.
///
/// Scope boundary: `AuditRow` stores signal names and action metadata, not full request headers,
/// UA, JA4, or `session_verified` state. Therefore rows that depend on `policy_rule`,
/// `ml_behavioral_score`, unknown signals, or a candidate config with enabled declarative
/// `policies` (or enabled `classifier`) are segregated into `unreproducible` rather than
/// inflating `reproducible` or `changed`. Use `guardkit replay-logs` for log-level policy replay.
pub fn replay_compare(rows: &[AuditRow], candidate: &Config) -> ReplayDiff {
    let mut total_inspected = 0usize;
    let mut reproducible = 0usize;
    let mut changed = 0usize;
    let mut escalations = 0usize;
    let mut downgrades = 0usize;
    let mut unreproducible = 0usize;
    let mut old_actions: HashMap<String, usize> = HashMap::new();
    let mut old_actions_reproducible: HashMap<String, usize> = HashMap::new();
    let mut new_actions: HashMap<String, usize> = HashMap::new();
    let candidate_has_unreproducible_rules =
        candidate.policies.iter().any(|p| p.enabled) || candidate.classifier.enabled;

    for row in rows {
        if row.kind != "inspect" {
            continue;
        }
        total_inspected += 1;
        *old_actions.entry(row.action.clone()).or_insert(0) += 1;

        let (new_score, has_unknown) = score_signals(&row.signals, candidate);
        if has_unknown || candidate_has_unreproducible_rules {
            // Unreproducible rows (e.g. policy_rule, ml_behavioral_score, candidate declarative
            // policies / classifier, or unknown future signals whose full inputs are not stored
            // in AuditRow) are counted separately and MUST NOT distort reproducible totals.
            unreproducible += 1;
            continue;
        }
        reproducible += 1;
        *old_actions_reproducible
            .entry(row.action.clone())
            .or_insert(0) += 1;
        let pow_grace = row.reason.as_deref() == Some("pow_grace_downgrade");
        let new_act = action_for_candidate(new_score, candidate, pow_grace);
        *new_actions.entry(new_act.to_string()).or_insert(0) += 1;

        if new_act != row.action {
            changed += 1;
            let old_rank = action_rank(&row.action);
            let new_rank = action_rank(new_act);
            if new_rank > old_rank {
                escalations += 1;
            } else if new_rank < old_rank {
                downgrades += 1;
            }
        }
    }

    ReplayDiff {
        total_inspected,
        reproducible,
        comparable: reproducible > 0,
        changed,
        escalations,
        downgrades,
        unreproducible,
        old_actions,
        old_actions_reproducible,
        new_actions,
    }
}

fn score_signals(signals: &[String], cfg: &Config) -> (u32, bool) {
    let w = &cfg.signals;
    let mut sum = 0u32;
    let mut has_unknown = false;
    for s in signals {
        let weight = match s.as_str() {
            "ua_suspicious" => w.ua_suspicious,
            "missing_accept_language" => w.missing_accept_language,
            "no_sec_fetch" => w.no_sec_fetch,
            "ja3_mismatch" | "ja4_mismatch" => w.ja3_mismatch,
            "recon_probe" => w.recon_probe,
            "uniform_jitter" => w.uniform_jitter,
            "probe_hit_no_beacon" => w.probe_hit_no_beacon,
            "labyrinth_hit" => w.labyrinth_hit,
            "headless_js" => w.headless_js,
            "cross_surface" => w.cross_surface,
            "clock_skew_js" => w.clock_skew_js,
            "consent_misrepresentation" => w.consent_misrepresentation,
            "nav_velocity_linear" => w.nav_velocity_linear,
            "threat_feed_hit" => w.threat_feed_hit,
            _ => {
                has_unknown = true;
                0
            }
        };
        sum = sum.saturating_add(weight);
    }
    (sum.min(100), has_unknown)
}

fn action_for_candidate(score: u32, cfg: &Config, pow_grace_active: bool) -> &'static str {
    let th = &cfg.thresholds;
    let s = score.min(100);
    if s >= th.block {
        "block"
    } else if s >= th.trap {
        "trap"
    } else if cfg.paywall.enabled && cfg.paywall.trigger_score.is_some_and(|t| s >= t) {
        "paywall"
    } else if s >= th.challenge {
        if pow_grace_active {
            "warn"
        } else {
            "challenge"
        }
    } else if s >= th.tarpit {
        "tarpit"
    } else if s >= th.warn {
        "warn"
    } else {
        "allow"
    }
}

fn action_rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "tarpit" => 2,
        "paywall" => 3,
        "challenge" => 4,
        "trap" => 5,
        "block" => 6,
        _ => 0,
    }
}

// ---- Crypto helpers ----

/// Generate a fresh Ed25519 keypair as `(public_hex_64, secret_hex_64)`.
pub fn generate_keypair() -> (String, String) {
    let mut rng = rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut rng);
    let pk = sk.verifying_key();
    (hex_encode(pk.as_bytes()), hex_encode(&sk.to_bytes()))
}

/// Sign a `Mandate` with the owner's 64-hex Ed25519 private key.
pub fn sign_mandate(mandate: Mandate, owner_secret_hex: &str) -> Result<SignedMandate, String> {
    let sk = parse_signing_key(owner_secret_hex)?;
    let encoded = encode_domain("mandate", &mandate);
    let sig = sk.sign(&encoded);
    Ok(SignedMandate {
        mandate,
        owner_sig: hex_encode(&sig.to_bytes()),
    })
}

/// Sign an `AgentRequestClaim` with the agent's 64-hex Ed25519 private key.
pub fn sign_agent_request(
    claim: &AgentRequestClaim,
    agent_secret_hex: &str,
) -> Result<String, String> {
    let sk = parse_signing_key(agent_secret_hex)?;
    let encoded = encode_domain("request", claim);
    let sig = sk.sign(&encoded);
    Ok(hex_encode(&sig.to_bytes()))
}

fn verify_struct<T: Serialize>(
    pk_hex: &str,
    kind: &str,
    val: &T,
    sig_hex: &str,
) -> Result<(), String> {
    let vk = parse_verifying_key(pk_hex)?;
    let sig = parse_signature(sig_hex)?;
    let encoded = encode_domain(kind, val);
    vk.verify(&encoded, &sig)
        .map_err(|_| "signature verification failed".to_string())
}

fn encode_domain<T: Serialize>(kind: &str, val: &T) -> Vec<u8> {
    let v = serde_json::to_value(val).unwrap_or(Value::Null);
    let canon = canonical_json(&v);
    format!("{DOMAIN_PREFIX}{kind}\n{canon}").into_bytes()
}

/// Deterministic sorted-key canonical JSON (matches Pixel/engine.js `canonical()`).
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap_or_default();
                    format!("{ks}:{}", canonical_json(&map[k]))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        _ => serde_json::to_string(v).unwrap_or_else(|_| "null".into()),
    }
}

fn parse_signing_key(hex_str: &str) -> Result<SigningKey, String> {
    let bytes = hex_decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 32 bytes (64 hex chars)".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn parse_verifying_key(hex_str: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "public key must be 32 bytes (64 hex chars)".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {e}"))
}

fn parse_signature(hex_str: &str) -> Result<Signature, String> {
    let bytes = hex_decode(hex_str)?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes (128 hex chars)".to_string())?;
    Ok(Signature::from_bytes(&arr))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {b}")),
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

/// Owned payload submitted off the hot request path to [`AuditPipeline`].
pub struct AuditJob {
    pub kind: String,
    pub sid: String,
    pub method: String,
    pub path: String,
    pub score: u32,
    pub action: String,
    pub signals: Vec<String>,
    pub mandate_id: Option<String>,
    pub reason: Option<String>,
}

enum AuditCmd {
    Record(AuditJob),
    SetFile(Option<String>),
    Flush(mpsc::SyncSender<()>),
}

const AUDIT_QUEUE_CAP: usize = 4096;

/// Background Ed25519 signing + optional append-only NDJSON writer.
/// Moves Ed25519 audit signing and disk I/O completely off request worker threads while
/// guaranteeing linearizable reads via [`AuditPipeline::flush`].
pub struct AuditPipeline {
    tx: mpsc::SyncSender<AuditCmd>,
    dropped: AtomicU64,
}

impl AuditPipeline {
    pub fn spawn(mandates: Arc<Mutex<MandateEngine>>, initial_file: Option<String>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<AuditCmd>(AUDIT_QUEUE_CAP);
        let _ = std::thread::Builder::new()
            .name("guardkit-audit".into())
            .spawn(move || audit_worker_loop(mandates, rx, initial_file));
        Self {
            tx,
            dropped: AtomicU64::new(0),
        }
    }

    /// Enqueue an audit event without blocking the request path. Returns `false` if the
    /// bounded queue is saturated (incrementing `dropped_count` instead of stalling/OOMing).
    pub fn enqueue(&self, job: AuditJob) -> bool {
        match self.tx.try_send(AuditCmd::Record(job)) {
            Ok(()) => true,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Block until all previously enqueued audit events are signed and flushed to memory/disk.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(0);
        if self.tx.send(AuditCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Switch or disable the append-only NDJSON audit file path at runtime.
    pub fn set_audit_file(&self, path: Option<String>) {
        let _ = self.tx.send(AuditCmd::SetFile(path));
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

fn open_append_only_audit_file(
    path: &str,
    gate_pk_hex: &str,
) -> std::io::Result<std::io::BufWriter<std::fs::File>> {
    let existed_nonempty = std::fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut w = std::io::BufWriter::new(f);
    if !existed_nonempty {
        let hdr = serde_json::json!({
            "type": "guardkit_audit_header",
            "version": 1,
            "gate_pk": gate_pk_hex,
        });
        writeln!(w, "{hdr}")?;
        w.flush()?;
    }
    Ok(w)
}

fn audit_worker_loop(
    mandates: Arc<Mutex<MandateEngine>>,
    rx: mpsc::Receiver<AuditCmd>,
    initial_file: Option<String>,
) {
    let gate_pk = mandates
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .gate_pk_hex
        .clone();
    let mut writer: Option<std::io::BufWriter<std::fs::File>> = initial_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|p| open_append_only_audit_file(p, &gate_pk).ok());
    let mut pending_writes: usize = 0;

    while let Ok(cmd) = rx.recv() {
        match cmd {
            AuditCmd::Record(job) => {
                let row = mandates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_audit_returning(
                        &job.kind,
                        &job.sid,
                        &job.method,
                        &job.path,
                        job.score,
                        &job.action,
                        job.signals,
                        job.mandate_id,
                        job.reason,
                    );
                if let Some(ref mut w) = writer {
                    if let Ok(line) = serde_json::to_string(&row) {
                        let _ = writeln!(w, "{line}");
                        pending_writes += 1;
                        if pending_writes >= 32 {
                            let _ = w.flush();
                            pending_writes = 0;
                        }
                    }
                }
            }
            AuditCmd::SetFile(new_path) => {
                if let Some(ref mut w) = writer {
                    let _ = w.flush();
                }
                pending_writes = 0;
                writer = new_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|p| open_append_only_audit_file(p, &gate_pk).ok());
            }
            AuditCmd::Flush(ack) => {
                if let Some(ref mut w) = writer {
                    let _ = w.flush();
                }
                pending_writes = 0;
                let _ = ack.send(());
            }
        }
    }
    if let Some(ref mut w) = writer {
        let _ = w.flush();
    }
}

/// Verify an append-only NDJSON audit log written by `--audit-file` / `mandates.audit_file`.
/// Expects line 1 to be `{"type":"guardkit_audit_header","gate_pk":"..."}` followed by `AuditRow` JSON lines.
pub fn verify_audit_ndjson(text: &str) -> Result<(String, usize), String> {
    let mut gate_pk: Option<String> = None;
    let mut rows: Vec<AuditRow> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("invalid JSON on line {}: {e}", idx + 1))?;
        if val.get("type").and_then(|v| v.as_str()) == Some("guardkit_audit_header") {
            let pk = val
                .get("gate_pk")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "audit header missing gate_pk".to_string())?;
            gate_pk = Some(pk.to_string());
            continue;
        }
        let row: AuditRow = serde_json::from_value(val)
            .map_err(|e| format!("invalid AuditRow on line {}: {e}", idx + 1))?;
        rows.push(row);
    }
    let pk = gate_pk.ok_or_else(|| "missing guardkit_audit_header line with gate_pk".to_string())?;
    let verified = verify_audit_chain(&rows, &pk)?;
    Ok((pk, verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_setup() -> (MandateEngine, String, String, String, String) {
        let (owner_pk, owner_sk) = generate_keypair();
        let (agent_pk, agent_sk) = generate_keypair();
        let cfg = MandateCfg {
            trusted_owners: vec![owner_pk.clone()],
            ..Default::default()
        };
        let mut eng = MandateEngine::new(&cfg);
        let now = now_s();
        let mandate = Mandate {
            version: 1,
            id: "mandate-01".into(),
            owner_pk: owner_pk.clone(),
            agent_pk: agent_pk.clone(),
            allowed_paths: vec!["/api/*".into(), "/docs".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            max_requests: 2,
            not_before_s: now.saturating_sub(60),
            expires_s: now + 3600,
        };
        let signed = sign_mandate(mandate, &owner_sk).unwrap();
        eng.register_mandate(signed, &cfg.trusted_owners).unwrap();
        (eng, owner_pk, owner_sk, agent_pk, agent_sk)
    }

    fn signed_headers(
        mandate_id: &str,
        method: &str,
        path: &str,
        nonce: &str,
        agent_sk: &str,
    ) -> HashMap<String, String> {
        let ts_s = now_s();
        let claim = AgentRequestClaim {
            mandate_id: mandate_id.into(),
            method: method.to_ascii_uppercase(),
            path: path.into(),
            ts_s,
            nonce: nonce.into(),
        };
        let sig = sign_agent_request(&claim, agent_sk).unwrap();
        let mut h = HashMap::new();
        h.insert("x-guard-mandate-id".into(), mandate_id.into());
        h.insert("x-guard-agent-ts".into(), ts_s.to_string());
        h.insert("x-guard-agent-nonce".into(), nonce.into());
        h.insert("x-guard-agent-sig".into(), sig);
        h
    }

    #[test]
    fn mandate_allows_within_scope_blocks_replay_scope_quota_and_revocation() {
        let (mut eng, _, _, _, agent_sk) = sample_setup();

        // 1) Valid request #1
        let h1 = signed_headers("mandate-01", "GET", "/api/items", "n1", &agent_sk);
        assert!(matches!(
            eng.verify_request_headers(&h1, "GET", "/api/items", 60),
            MandateOutcome::Allowed { used: 1, limit: 2, .. }
        ));

        // 2) Replay of same nonce -> denied
        assert_eq!(
            eng.verify_request_headers(&h1, "GET", "/api/items", 60),
            MandateOutcome::Denied {
                mandate_id: "mandate-01".into(),
                reason: "replay",
            }
        );

        // 3) Path out of scope -> denied
        let h_bad_path = signed_headers("mandate-01", "GET", "/admin", "n2", &agent_sk);
        assert_eq!(
            eng.verify_request_headers(&h_bad_path, "GET", "/admin", 60),
            MandateOutcome::Denied {
                mandate_id: "mandate-01".into(),
                reason: "path_denied",
            }
        );

        // 4) Method out of scope -> denied
        let h_bad_method = signed_headers("mandate-01", "DELETE", "/api/items", "n3", &agent_sk);
        assert_eq!(
            eng.verify_request_headers(&h_bad_method, "DELETE", "/api/items", 60),
            MandateOutcome::Denied {
                mandate_id: "mandate-01".into(),
                reason: "method_denied",
            }
        );

        // 5) Valid request #2 consumes remaining quota
        let h2 = signed_headers("mandate-01", "POST", "/docs", "n4", &agent_sk);
        assert!(matches!(
            eng.verify_request_headers(&h2, "POST", "/docs", 60),
            MandateOutcome::Allowed { used: 2, limit: 2, .. }
        ));

        // 6) Request #3 exceeds quota -> denied
        let h3 = signed_headers("mandate-01", "GET", "/docs", "n5", &agent_sk);
        assert_eq!(
            eng.verify_request_headers(&h3, "GET", "/docs", 60),
            MandateOutcome::Denied {
                mandate_id: "mandate-01".into(),
                reason: "quota_exceeded",
            }
        );

        // 7) Revocation takes precedence
        assert!(eng.revoke_mandate("mandate-01"));
        assert_eq!(
            eng.verify_request_headers(&h3, "GET", "/docs", 60),
            MandateOutcome::Denied {
                mandate_id: "mandate-01".into(),
                reason: "revoked",
            }
        );
    }

    #[test]
    fn audit_chain_detects_tampering_and_replay_compare_works() {
        let (mut eng, _, _, _, _) = sample_setup();
        eng.record_audit(
            "inspect",
            "ip:1111",
            "GET",
            "/docs",
            60,
            "challenge",
            vec![
                "ua_suspicious".into(),
                "missing_accept_language".into(),
                "no_sec_fetch".into(),
            ],
            None,
            None,
        );
        eng.record_audit(
            "inspect",
            "ip:2222",
            "GET",
            "/",
            0,
            "allow",
            vec![],
            None,
            None,
        );

        let bundle = eng.audit_bundle();
        assert!(bundle.verified);
        assert_eq!(verify_audit_chain(&bundle.rows, &bundle.gate_pk), Ok(2));

        // Tampering any field must fail verification
        let mut tampered = bundle.rows.clone();
        tampered[0].score = 0;
        assert!(verify_audit_chain(&tampered, &bundle.gate_pk).is_err());

        // What-if replay: tighten block threshold to 60 => row 0 escalates from challenge -> block
        let mut stricter = Config::default();
        stricter.thresholds.block = 60;
        let diff = replay_compare(&bundle.rows, &stricter);
        assert_eq!(diff.total_inspected, 2);
        assert_eq!(diff.changed, 1);
        assert_eq!(diff.escalations, 1);
        assert_eq!(diff.downgrades, 0);
    }

    #[test]
    fn async_audit_pipeline_and_ndjson_file_verification() {
        let tmp = std::env::temp_dir().join(format!(
            "guardkit-audit-test-{}.ndjson",
            crate::random_hex(6)
        ));
        let cfg = MandateCfg {
            audit_file: Some(tmp.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let eng = Arc::new(Mutex::new(MandateEngine::new(&cfg)));
        let pipe = AuditPipeline::spawn(eng.clone(), cfg.audit_file.clone());

        for i in 0..5u32 {
            assert!(pipe.enqueue(AuditJob {
                kind: "inspect".into(),
                sid: format!("ip:s{i}"),
                method: "GET".into(),
                path: format!("/p/{i}"),
                score: i * 10,
                action: "allow".into(),
                signals: Vec::new(),
                mandate_id: None,
                reason: None,
            }));
        }
        pipe.flush();
        assert_eq!(pipe.dropped_count(), 0);

        let bundle = eng.lock().unwrap().audit_bundle();
        assert!(bundle.verified);
        assert_eq!(bundle.count, 5);

        let raw_ndjson = std::fs::read_to_string(&tmp).expect("audit file written");
        let (pk, count) = verify_audit_ndjson(&raw_ndjson).expect("ndjson chain valid");
        assert_eq!(pk, bundle.gate_pk);
        assert_eq!(count, 5);

        // Tamper a single byte in the NDJSON file -> verification must fail
        let tampered = raw_ndjson.replacen("/p/2", "/p/9", 1);
        assert!(verify_audit_ndjson(&tampered).is_err());

        let _ = std::fs::remove_file(&tmp);
    }
}
