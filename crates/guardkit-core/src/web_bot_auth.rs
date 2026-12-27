//! IETF RFC 9421 HTTP Message Signatures + Web Bot Auth verifier & signer (no I/O).
//!
//! Supports:
//! - Standard `Signature-Agent`, `Signature-Input`, and `Signature` headers (RFC 8941 / RFC 9421)
//! - Ed25519 verification over the exact RFC 9421 §2.5 signature base
//! - RFC 7517 / RFC 8037 Ed25519 JWK directories (`/.well-known/http-message-signatures-directory`)
//! - RFC 7638 JWK Thumbprint (`base64url(sha256({"crv":"Ed25519","kty":"OKP","x":"..."}))`)
//! - Anti-replay nonce tracking, `created`/`expires` clock validation, and per-operator policies
//!   (`allow` | `paywall` | `tarpit` | `block`)

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::now_s;

const MAX_REPLAY_NONCES: usize = 8192;
const MAX_KEYS_PER_DIRECTORY: usize = 32;
const MAX_DYNAMIC_KEYS: usize = 2048;

/// Supported RFC 9421 / Web Bot Auth draft revision profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WebBotAuthRevision {
    /// Core RFC 9421 HTTP Message Signatures (no `tag="web-bot-auth"` or `Signature-Agent` required).
    Rfc9421Core,
    /// Web Bot Auth draft v1: requires `tag="web-bot-auth"`, `Signature-Agent`, and `@authority`.
    WebBotAuthV1,
    /// Web Bot Auth draft v2: v1 plus explicit `created`, `expires`, and `nonce` anti-replay parameters.
    WebBotAuthV2,
}

impl WebBotAuthRevision {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rfc9421-core" | "rfc9421" => Some(Self::Rfc9421Core),
            "web-bot-auth-v1" | "draft-01" | "v1" => Some(Self::WebBotAuthV1),
            "web-bot-auth-v2" | "draft-02" | "v2" => Some(Self::WebBotAuthV2),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rfc9421Core => "rfc9421-core",
            Self::WebBotAuthV1 => "web-bot-auth-v1",
            Self::WebBotAuthV2 => "web-bot-auth-v2",
        }
    }
}

/// Configuration for RFC 9421 Web Bot Auth verification.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct WebBotAuthCfg {
    pub enabled: bool,
    /// Allowed clock skew in seconds for `created` / `expires` checks (default: 300s).
    pub clock_skew_s: u64,
    /// Require `@authority` to be covered in `Signature-Input` to prevent cross-host replay.
    pub require_authority_covered: bool,
    /// Optional minimum Web Bot Auth draft revision (`"rfc9421-core"`, `"web-bot-auth-v1"`, `"web-bot-auth-v2"`).
    pub min_revision: Option<String>,
    /// Pre-configured trusted bot operator keys.
    pub trusted_keys: Vec<WebBotKey>,
    /// Dynamically fetch & cache Ed25519 JWKS directories from `Signature-Agent` (SSRF-protected).
    pub auto_fetch_directories: bool,
    /// Optional allowlist of `Signature-Agent` hostnames permitted for auto-fetch (empty = any public HTTPS host).
    pub allowed_agent_hosts: Vec<String>,
    /// Default policy assigned to dynamically fetched operator keys (`"allow"`, `"paywall"`, `"tarpit"`, `"block"`).
    pub auto_fetch_default_policy: String,
    /// Cache TTL for fetched JWKS directories in seconds (default: 3600).
    pub directory_cache_ttl_s: u64,
    /// Allow `http://` / loopback directory fetches (ONLY for local integration tests; keep `false` in production).
    pub allow_insecure_loopback_fetch: bool,
}

impl Default for WebBotAuthCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            clock_skew_s: 300,
            require_authority_covered: true,
            min_revision: None,
            trusted_keys: Vec::new(),
            auto_fetch_directories: false,
            allowed_agent_hosts: Vec::new(),
            auto_fetch_default_policy: "paywall".into(),
            directory_cache_ttl_s: 3600,
            allow_insecure_loopback_fetch: false,
        }
    }
}

/// Extract a clean URL string from an RFC 8941 `Signature-Agent` header (e.g. `"https://claude.ai/.well-known/..."`).
pub fn parse_signature_agent_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if unquoted.starts_with("https://") || unquoted.starts_with("http://") {
        Some(unquoted.to_string())
    } else {
        None
    }
}

/// A trusted Ed25519 public key belonging to a Web Bot Auth operator.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebBotKey {
    /// RFC 9421 `keyid` (explicit `kid` or RFC 7638 JWK thumbprint).
    pub keyid: String,
    /// Human-readable operator handle (e.g. `"anthropic"`, `"openai"`, `"partner-bot"`).
    pub operator: String,
    /// 64-char hex Ed25519 public key (32 bytes).
    pub public_key_hex: String,
    /// Policy action applied when verified: `"allow"`, `"paywall"`, `"tarpit"`, or `"block"`.
    #[serde(default = "default_policy")]
    pub policy: String,
}

fn default_policy() -> String {
    "allow".to_string()
}

/// Request metadata needed to reconstruct an RFC 9421 signature base.
pub struct HttpSigRequest<'a> {
    pub method: &'a str,
    pub authority: &'a str,
    pub scheme: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HashMap<String, String>,
}

/// Outcome of inspecting a request for RFC 9421 Web Bot Auth signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebBotOutcome {
    /// Request did not carry `Signature-Input` + `Signature` headers.
    NotPresent,
    /// Signature verified against a trusted operator key.
    Verified {
        operator: String,
        keyid: String,
        policy: String,
        signature_agent: Option<String>,
        tag: Option<String>,
    },
    /// Signature headers were present but invalid, expired, replayed, or from an untrusted key.
    Rejected {
        keyid: Option<String>,
        reason: &'static str,
    },
}

/// Runtime key store & replay cache for RFC 9421 Web Bot Auth.
pub struct WebBotRegistry {
    keys: HashMap<String, WebBotKey>,
    /// Tracks insertion timestamp (unix s) for dynamically fetched keys so they can be capped.
    dynamic_keys: HashMap<String, u64>,
    /// Seen `(keyid|nonce)` mapped to expiry unix timestamp (`u64`) for TTL-aware eviction.
    seen_nonces: HashMap<String, u64>,
}

impl WebBotRegistry {
    pub fn new(cfg: &WebBotAuthCfg) -> Self {
        let mut keys = HashMap::new();
        for k in &cfg.trusted_keys {
            if parse_vk_hex(&k.public_key_hex).is_ok() && !k.keyid.is_empty() {
                keys.insert(k.keyid.clone(), k.clone());
            }
        }
        Self {
            keys,
            dynamic_keys: HashMap::new(),
            seen_nonces: HashMap::new(),
        }
    }

    /// Replace static trusted keys on hot config reload (preserving dynamically fetched keys).
    pub fn sync_static_keys(&mut self, trusted_keys: &[WebBotKey]) {
        self.keys
            .retain(|id, _| self.dynamic_keys.contains_key(id));
        for k in trusted_keys {
            if parse_vk_hex(&k.public_key_hex).is_ok() && !k.keyid.is_empty() {
                self.dynamic_keys.remove(&k.keyid);
                self.keys.insert(k.keyid.clone(), k.clone());
            }
        }
    }

    /// Register a single `WebBotKey`.
    pub fn register_key(&mut self, key: WebBotKey) -> Result<String, &'static str> {
        if key.keyid.is_empty() || key.operator.is_empty() {
            return Err("invalid_key_metadata");
        }
        parse_vk_hex(&key.public_key_hex).map_err(|_| "invalid_ed25519_key")?;
        let id = key.keyid.clone();
        self.dynamic_keys.remove(&id);
        self.keys.insert(id.clone(), key);
        Ok(id)
    }

    /// Parse an RFC 7517 / RFC 8037 JWK directory JSON (`{"keys":[...]}`) and register all Ed25519 keys.
    pub fn register_jwk_directory(
        &mut self,
        jwks_json: &str,
        operator: &str,
        policy: &str,
    ) -> Result<Vec<String>, String> {
        self.register_jwk_directory_internal(jwks_json, operator, policy, false)
    }

    /// Bounded variant used by dynamic `Signature-Agent` auto-fetch to prevent memory exhaustion.
    pub fn register_jwk_directory_dynamic(
        &mut self,
        jwks_json: &str,
        operator: &str,
        policy: &str,
    ) -> Result<Vec<String>, String> {
        self.register_jwk_directory_internal(jwks_json, operator, policy, true)
    }

    fn register_jwk_directory_internal(
        &mut self,
        jwks_json: &str,
        operator: &str,
        policy: &str,
        is_dynamic: bool,
    ) -> Result<Vec<String>, String> {
        let mut parsed = parse_jwk_directory(jwks_json, operator, policy)?;
        if is_dynamic && parsed.len() > MAX_KEYS_PER_DIRECTORY {
            parsed.truncate(MAX_KEYS_PER_DIRECTORY);
        }
        let now = now_s();
        if is_dynamic && self.dynamic_keys.len().saturating_add(parsed.len()) > MAX_DYNAMIC_KEYS {
            let evict_n = (MAX_DYNAMIC_KEYS / 4).max(parsed.len());
            let mut by_age: Vec<(String, u64)> = self
                .dynamic_keys
                .iter()
                .map(|(k, &ts)| (k.clone(), ts))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (k, _) in by_age.into_iter().take(evict_n) {
                self.dynamic_keys.remove(&k);
                self.keys.remove(&k);
            }
        }
        let mut ids = Vec::with_capacity(parsed.len());
        for k in parsed {
            let id = k.keyid.clone();
            if is_dynamic && self.keys.contains_key(&id) && !self.dynamic_keys.contains_key(&id) {
                // Never allow a remote dynamic directory to overwrite a statically pinned admin key
                continue;
            }
            if is_dynamic {
                self.dynamic_keys.insert(id.clone(), now);
            } else {
                self.dynamic_keys.remove(&id);
            }
            self.keys.insert(id.clone(), k);
            ids.push(id);
        }
        Ok(ids)
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Verify RFC 9421 `Signature-Input` + `Signature` headers on an incoming request.
    pub fn verify(&mut self, req: &HttpSigRequest<'_>, cfg: &WebBotAuthCfg) -> WebBotOutcome {
        if !cfg.enabled {
            return WebBotOutcome::NotPresent;
        }
        let sig_input_hdr = match header_ci(req.headers, "signature-input") {
            Some(v) if !v.trim().is_empty() => v.trim(),
            _ => return WebBotOutcome::NotPresent,
        };
        let sig_hdr = match header_ci(req.headers, "signature") {
            Some(v) if !v.trim().is_empty() => v.trim(),
            _ => {
                return WebBotOutcome::Rejected {
                    keyid: None,
                    reason: "missing_signature_header",
                }
            }
        };

        let candidates = parse_all_signature_inputs(sig_input_hdr);
        if candidates.is_empty() {
            return WebBotOutcome::Rejected {
                keyid: None,
                reason: "malformed_signature_input",
            };
        }
        // Pick the member whose keyid is known & label exists in Signature; else first matching label; else first member
        let parsed_input = candidates
            .iter()
            .position(|c| {
                c.keyid.as_deref().is_some_and(|kid| self.keys.contains_key(kid))
                    && extract_signature_bytes(sig_hdr, &c.label).is_some()
            })
            .or_else(|| {
                candidates
                    .iter()
                    .position(|c| extract_signature_bytes(sig_hdr, &c.label).is_some())
            })
            .unwrap_or(0);
        let parsed_input = candidates.into_iter().nth(parsed_input).unwrap();

        if cfg.require_authority_covered
            && !parsed_input.components.iter().any(|c| c == "@authority")
        {
            return WebBotOutcome::Rejected {
                keyid: parsed_input.keyid,
                reason: "authority_not_covered",
            };
        }

        // Enforce minimum Web Bot Auth draft revision requirements when configured
        if let Some(min_rev) = cfg.min_revision.as_deref().and_then(WebBotAuthRevision::parse) {
            if min_rev >= WebBotAuthRevision::WebBotAuthV1 {
                let has_wba_tag = parsed_input
                    .tag
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("web-bot-auth"));
                let has_sig_agent = header_ci(req.headers, "signature-agent")
                    .and_then(parse_signature_agent_url)
                    .is_some();
                let has_auth = parsed_input.components.iter().any(|c| c == "@authority");
                if !has_wba_tag || !has_sig_agent || !has_auth {
                    return WebBotOutcome::Rejected {
                        keyid: parsed_input.keyid,
                        reason: "wba_revision_requirements_unmet",
                    };
                }
            }
            if min_rev >= WebBotAuthRevision::WebBotAuthV2 {
                let has_v2_params = parsed_input.created.is_some()
                    && parsed_input.expires.is_some()
                    && parsed_input
                        .nonce
                        .as_deref()
                        .is_some_and(|n| !n.trim().is_empty());
                if !has_v2_params {
                    return WebBotOutcome::Rejected {
                        keyid: parsed_input.keyid,
                        reason: "wba_revision_requirements_unmet",
                    };
                }
            }
        }

        if let Some(ref alg) = parsed_input.alg {
            if !alg.eq_ignore_ascii_case("ed25519") {
                return WebBotOutcome::Rejected {
                    keyid: parsed_input.keyid,
                    reason: "unsupported_algorithm",
                };
            }
        }

        // RFC 9421 / Web Bot Auth freshness requirement: at least one of `created` or `expires` must be present
        if parsed_input.created.is_none() && parsed_input.expires.is_none() {
            return WebBotOutcome::Rejected {
                keyid: parsed_input.keyid,
                reason: "missing_timestamp",
            };
        }

        let now = now_s();
        if let Some(created) = parsed_input.created {
            if created > now.saturating_add(cfg.clock_skew_s) {
                return WebBotOutcome::Rejected {
                    keyid: parsed_input.keyid,
                    reason: "created_in_future",
                };
            }
            if parsed_input.expires.is_none()
                && now.saturating_sub(created) > cfg.clock_skew_s
            {
                return WebBotOutcome::Rejected {
                    keyid: parsed_input.keyid,
                    reason: "signature_stale",
                };
            }
        }
        if let Some(expires) = parsed_input.expires {
            if now > expires.saturating_add(cfg.clock_skew_s) {
                return WebBotOutcome::Rejected {
                    keyid: parsed_input.keyid,
                    reason: "signature_expired",
                };
            }
        }

        let Some(ref keyid) = parsed_input.keyid else {
            return WebBotOutcome::Rejected {
                keyid: None,
                reason: "missing_keyid",
            };
        };

        let Some(key_entry) = self.keys.get(keyid).cloned() else {
            return WebBotOutcome::Rejected {
                keyid: Some(keyid.clone()),
                reason: "untrusted_keyid",
            };
        };

        if let Some(ref nonce) = parsed_input.nonce {
            let replay_key = format!("{keyid}|{nonce}");
            if self.seen_nonces.contains_key(&replay_key) {
                return WebBotOutcome::Rejected {
                    keyid: Some(keyid.clone()),
                    reason: "signature_replay",
                };
            }
        }

        let sig_bytes = match extract_signature_bytes(sig_hdr, &parsed_input.label) {
            Some(b) => b,
            None => {
                return WebBotOutcome::Rejected {
                    keyid: Some(keyid.clone()),
                    reason: "malformed_signature_bytes",
                }
            }
        };

        let sig_base = match build_signature_base(
            req,
            &parsed_input.components,
            &parsed_input.raw_params,
        ) {
            Some(base) => base,
            None => {
                return WebBotOutcome::Rejected {
                    keyid: Some(keyid.clone()),
                    reason: "missing_covered_component",
                }
            }
        };

        let Ok(vk) = parse_vk_hex(&key_entry.public_key_hex) else {
            return WebBotOutcome::Rejected {
                keyid: Some(keyid.clone()),
                reason: "invalid_key_material",
            };
        };
        let Ok(arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return WebBotOutcome::Rejected {
                keyid: Some(keyid.clone()),
                reason: "invalid_signature_length",
            };
        };
        let sig = Signature::from_bytes(&arr);
        if vk.verify(sig_base.as_bytes(), &sig).is_err() {
            return WebBotOutcome::Rejected {
                keyid: Some(keyid.clone()),
                reason: "invalid_signature",
            };
        }

        if let Some(ref nonce) = parsed_input.nonce {
            let nonce_exp = parsed_input
                .expires
                .unwrap_or_else(|| parsed_input.created.unwrap_or(now).saturating_add(cfg.clock_skew_s))
                .saturating_add(cfg.clock_skew_s);
            if self.seen_nonces.len() >= MAX_REPLAY_NONCES {
                self.seen_nonces.retain(|_, exp| *exp > now);
                if self.seen_nonces.len() >= MAX_REPLAY_NONCES {
                    let evict_n = (MAX_REPLAY_NONCES / 4).max(1);
                    let mut by_exp: Vec<(String, u64)> = self
                        .seen_nonces
                        .iter()
                        .map(|(k, &v)| (k.clone(), v))
                        .collect();
                    by_exp.sort_by_key(|(_, exp)| *exp);
                    for (k, _) in by_exp.into_iter().take(evict_n) {
                        self.seen_nonces.remove(&k);
                    }
                }
            }
            self.seen_nonces.insert(format!("{keyid}|{nonce}"), nonce_exp);
        }

        let signature_agent = header_ci(req.headers, "signature-agent")
            .map(|s| s.trim().trim_matches('"').to_string());

        WebBotOutcome::Verified {
            operator: key_entry.operator,
            keyid: key_entry.keyid,
            policy: key_entry.policy,
            signature_agent,
            tag: parsed_input.tag,
        }
    }
}

/// Sign an outgoing HTTP request per RFC 9421 + Web Bot Auth.
/// Returns `(signature_input_value, signature_value)`.
#[allow(clippy::too_many_arguments)]
pub fn sign_web_bot_request(
    req: &HttpSigRequest<'_>,
    label: &str,
    components: &[&str],
    keyid: &str,
    created: u64,
    expires: u64,
    nonce: Option<&str>,
    tag: Option<&str>,
    secret_key_hex: &str,
) -> Result<(String, String), String> {
    let sk = parse_sk_hex(secret_key_hex)?;
    let comp_list = components
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let mut raw_params = format!("({comp_list});created={created};expires={expires};keyid=\"{keyid}\";alg=\"ed25519\"");
    if let Some(n) = nonce {
        raw_params.push_str(&format!(";nonce=\"{n}\""));
    }
    if let Some(t) = tag {
        raw_params.push_str(&format!(";tag=\"{t}\""));
    }
    let comp_vec: Vec<String> = components.iter().map(|s| (*s).to_string()).collect();
    let base = build_signature_base(req, &comp_vec, &raw_params)
        .ok_or_else(|| "missing covered component while signing".to_string())?;
    let sig = sk.sign(base.as_bytes());
    let sig_b64 = base64_std_encode(&sig.to_bytes());
    Ok((format!("{label}={raw_params}"), format!("{label}=:{sig_b64}:")))
}

/// Parse an RFC 7517 / RFC 8037 Ed25519 JWK directory (`{"keys":[...]}`) into `WebBotKey`s.
/// Uses explicit `kid` if present, otherwise computes the RFC 7638 JWK thumbprint.
pub fn parse_jwk_directory(
    jwks_json: &str,
    operator: &str,
    policy: &str,
) -> Result<Vec<WebBotKey>, String> {
    #[derive(Deserialize)]
    struct JwkSet {
        keys: Vec<Jwk>,
    }
    #[derive(Deserialize)]
    struct Jwk {
        kty: String,
        crv: Option<String>,
        x: Option<String>,
        kid: Option<String>,
    }

    let set: JwkSet =
        serde_json::from_str(jwks_json).map_err(|e| format!("invalid JWKS JSON: {e}"))?;
    let mut out = Vec::new();
    for k in set.keys {
        if k.kty != "OKP" || k.crv.as_deref() != Some("Ed25519") {
            continue;
        }
        let Some(x_b64u) = k.x else { continue };
        let pk_bytes = base64url_decode(&x_b64u)?;
        if pk_bytes.len() != 32 {
            continue;
        }
        let pk_hex = hex_encode(&pk_bytes);
        if parse_vk_hex(&pk_hex).is_err() {
            continue;
        }
        let keyid = k
            .kid
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| jwk_thumbprint_ed25519(&x_b64u));
        out.push(WebBotKey {
            keyid,
            operator: operator.to_string(),
            public_key_hex: pk_hex,
            policy: policy.to_string(),
        });
    }
    if out.is_empty() {
        return Err("no valid Ed25519 OKP keys found in JWKS".into());
    }
    Ok(out)
}

/// RFC 7638 JWK Thumbprint for an Ed25519 OKP key (`x` is base64url no-pad).
pub fn jwk_thumbprint_ed25519(x_b64u: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64u}"}}"#);
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    base64url_encode(&h.finalize())
}

/// Convert a 32-byte Ed25519 public key hex into base64url `x` parameter for JWK.
pub fn ed25519_hex_to_jwk_x(pk_hex: &str) -> Result<String, String> {
    let bytes = hex_decode(pk_hex)?;
    if bytes.len() != 32 {
        return Err("Ed25519 public key must be 32 bytes".into());
    }
    Ok(base64url_encode(&bytes))
}

// ---- RFC 9421 / RFC 8941 parsing helpers ----

struct ParsedSigInput {
    label: String,
    raw_params: String,
    components: Vec<String>,
    created: Option<u64>,
    expires: Option<u64>,
    keyid: Option<String>,
    nonce: Option<String>,
    alg: Option<String>,
    tag: Option<String>,
}

fn parse_all_signature_inputs(header_val: &str) -> Vec<ParsedSigInput> {
    split_top_level_commas(header_val)
        .into_iter()
        .filter_map(parse_single_signature_input)
        .collect()
}

fn parse_single_signature_input(member: &str) -> Option<ParsedSigInput> {
    let member = member.trim();
    let eq = member.find('=')?;
    let label = member[..eq].trim().to_string();
    if label.is_empty() {
        return None;
    }
    let member_val = member[eq + 1..].trim();
    if !member_val.starts_with('(') {
        return None;
    }
    let close_paren = member_val.find(')')?;
    let inner = &member_val[1..close_paren];

    let mut components = Vec::new();
    let mut cur = inner.trim();
    while !cur.is_empty() {
        if !cur.starts_with('"') {
            return None;
        }
        cur = &cur[1..];
        let end_q = cur.find('"')?;
        components.push(cur[..end_q].to_string());
        cur = cur[end_q + 1..].trim_start();
    }

    let mut created = None;
    let mut expires = None;
    let mut keyid = None;
    let mut nonce = None;
    let mut alg = None;
    let mut tag = None;

    let params_tail = &member_val[close_paren + 1..];
    for seg in split_params(params_tail) {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((k, v)) = seg.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "created" => created = v.parse::<u64>().ok(),
                "expires" => expires = v.parse::<u64>().ok(),
                "keyid" => keyid = unquote(v),
                "nonce" => nonce = unquote(v),
                "alg" => alg = unquote(v),
                "tag" => tag = unquote(v),
                _ => {}
            }
        }
    }

    Some(ParsedSigInput {
        label,
        raw_params: member_val.to_string(),
        components,
        created,
        expires,
        keyid,
        nonce,
        alg,
        tag,
    })
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut in_parens = false;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '(' if !in_quotes => in_parens = true,
            ')' if !in_quotes => in_parens = false,
            ',' if !in_quotes && !in_parens => {
                out.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn split_params(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                out.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn unquote(v: &str) -> Option<String> {
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.to_string())
}

fn extract_signature_bytes(header_val: &str, label: &str) -> Option<Vec<u8>> {
    for part in header_val.split(',') {
        let part = part.trim();
        let Some((lbl, val)) = part.split_once('=') else {
            continue;
        };
        if lbl.trim() == label {
            let b64 = val.trim().strip_prefix(':')?.strip_suffix(':')?;
            return base64_std_decode(b64).ok();
        }
    }
    None
}

fn build_signature_base(
    req: &HttpSigRequest<'_>,
    components: &[String],
    raw_params: &str,
) -> Option<String> {
    let mut lines = Vec::with_capacity(components.len() + 1);
    for comp in components {
        let val = match comp.as_str() {
            "@method" => req.method.to_ascii_uppercase(),
            "@authority" => req.authority.to_ascii_lowercase(),
            "@scheme" => req.scheme.to_ascii_lowercase(),
            "@path" => req.path.to_string(),
            "@query" => match req.query {
                Some(q) if !q.is_empty() => format!("?{q}"),
                _ => "?".to_string(),
            },
            "@request-target" => match req.query {
                Some(q) if !q.is_empty() => format!("{}?{q}", req.path),
                _ => req.path.to_string(),
            },
            "@target-uri" => match req.query {
                Some(q) if !q.is_empty() => {
                    format!("{}://{}{}?{q}", req.scheme, req.authority, req.path)
                }
                _ => format!("{}://{}{}", req.scheme, req.authority, req.path),
            },
            hdr_name => header_ci(req.headers, hdr_name)?.trim().to_string(),
        };
        lines.push(format!("\"{comp}\": {val}"));
    }
    lines.push(format!("\"@signature-params\": {raw_params}"));
    Some(lines.join("\n"))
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

// ---- Pure-Rust Base64 & Ed25519 key helpers ----

fn parse_vk_hex(hex_str: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))
}

fn parse_sk_hex(hex_str: &str) -> Result<SigningKey, String> {
    let bytes = hex_decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "secret key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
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
        let hi = from_hex(pair[0])?;
        let lo = from_hex(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit {b}")),
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_std_encode(input: &[u8]) -> String {
    b64_encode(input, B64_STD, true)
}

pub fn base64url_encode(input: &[u8]) -> String {
    b64_encode(input, B64_URL, false)
}

fn b64_encode(input: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3f) as usize] as char);
        out.push(table[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(table[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(table[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn base64_std_decode(s: &str) -> Result<Vec<u8>, String> {
    b64_decode(s, false)
}

pub fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    b64_decode(s, true)
}

fn b64_decode(s: &str, url: bool) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity((s.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            _ => return Err(format!("invalid base64 byte {b}")),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mandate::generate_keypair;

    #[test]
    fn rfc9421_web_bot_auth_jwk_directory_sign_verify_and_replay() {
        let (pk_hex, sk_hex) = generate_keypair();
        let x = ed25519_hex_to_jwk_x(&pk_hex).unwrap();
        let jwks = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#);

        let cfg = WebBotAuthCfg::default();
        let mut reg = WebBotRegistry::new(&cfg);
        let ids = reg
            .register_jwk_directory(&jwks, "anthropic-bot", "allow")
            .unwrap();
        assert_eq!(ids.len(), 1);
        let keyid = &ids[0];
        assert_eq!(keyid, &jwk_thumbprint_ed25519(&x));

        let mut headers = HashMap::new();
        headers.insert(
            "signature-agent".into(),
            "\"https://claude.ai/.well-known/http-message-signatures-directory\"".into(),
        );
        let req = HttpSigRequest {
            method: "GET",
            authority: "example.com",
            scheme: "https",
            path: "/article",
            query: None,
            headers: &headers,
        };
        let now = now_s();
        let (sig_in, sig_val) = sign_web_bot_request(
            &req,
            "sig1",
            &["@authority", "signature-agent"],
            keyid,
            now,
            now + 300,
            Some("nonce-abc"),
            Some("web-bot-auth"),
            &sk_hex,
        )
        .unwrap();

        headers.insert("signature-input".into(), sig_in);
        headers.insert("signature".into(), sig_val);

        let req2 = HttpSigRequest {
            method: "GET",
            authority: "example.com",
            scheme: "https",
            path: "/article",
            query: None,
            headers: &headers,
        };
        let out = reg.verify(&req2, &cfg);
        assert!(matches!(
            out,
            WebBotOutcome::Verified { ref operator, ref policy, .. }
                if operator == "anthropic-bot" && policy == "allow"
        ));

        // Replaying the same nonce must be rejected
        assert!(matches!(
            reg.verify(&req2, &cfg),
            WebBotOutcome::Rejected {
                reason: "signature_replay",
                ..
            }
        ));

        // Wrong authority (cross-site replay) must fail signature verification
        let bad_host_req = HttpSigRequest {
            method: "GET",
            authority: "victim.com",
            scheme: "https",
            path: "/article",
            query: None,
            headers: &headers,
        };
        let mut reg2 = WebBotRegistry::new(&cfg);
        reg2.register_jwk_directory(&jwks, "anthropic-bot", "allow")
            .unwrap();
        assert!(matches!(
            reg2.verify(&bad_host_req, &cfg),
            WebBotOutcome::Rejected {
                reason: "invalid_signature",
                ..
            }
        ));

        // Signature missing both `created` and `expires` must be rejected (no eternal signatures)
        let mut no_ts_hdrs = HashMap::new();
        no_ts_hdrs.insert(
            "signature-input".into(),
            format!(r#"sig1=("@authority");keyid="{keyid}";alg="ed25519""#),
        );
        no_ts_hdrs.insert("signature".into(), "sig1=:AAAA:".into());
        let no_ts_req = HttpSigRequest {
            method: "GET",
            authority: "example.com",
            scheme: "https",
            path: "/article",
            query: None,
            headers: &no_ts_hdrs,
        };
        assert!(matches!(
            reg2.verify(&no_ts_req, &cfg),
            WebBotOutcome::Rejected {
                reason: "missing_timestamp",
                ..
            }
        ));
    }
}
