//! Publisher Verified Manifest (`guardkit.publisher-manifest.v1`) and Verifier Observation
//! (`guardkit.verifier-observation.v1`) schemas, canonical SHA-256 digests, Ed25519 signing,
//! monotonic history chain, domain binding, key rotation, and revocation.
//!
//! Pure, panic-free, zero-I/O module (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::mcp::{hash_catalog_canonical, McpCatalogRecord, McpCatalogSnapshot};
use crate::paywall::{
    canonical_resource_url, canonical_x402_network, decimal_to_atomic_units, PaywallCfg,
};
use crate::web_bot_auth::{base64url_encode, jwk_thumbprint_ed25519};
use crate::now_s;

pub const PUBLISHER_MANIFEST_SCHEMA: &str = "guardkit.publisher-manifest.v1";
pub const PUBLISHER_MANIFEST_HISTORY_SCHEMA: &str = "guardkit.publisher-manifest-history.v1";
pub const PUBLISHER_MANIFEST_JWKS_SCHEMA: &str = "guardkit.publisher-manifest-jwks.v1";
pub const VERIFIER_OBSERVATION_SCHEMA: &str = "guardkit.verifier-observation.v1";

const MANIFEST_SIGN_PREFIX: &str = "guardkit/publisher-manifest/v1\n";
const OBSERVATION_SIGN_PREFIX: &str = "guardkit/verifier-observation/v1\n";

fn default_true() -> bool {
    true
}
fn default_max_history() -> usize {
    32
}

/// Configuration for publishing an Ed25519-signed approved-state manifest for MCP & x402.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ManifestCfg {
    /// Enable publishing `/.well-known/guardkit-manifest.json`, `/history.json`, and `/jwks.json`.
    pub enabled: bool,
    /// Explicit public origin for domain binding (e.g. `"https://api.example.com"`).
    /// Falls back to `paywall.public_origin` when omitted.
    pub origin: Option<String>,
    /// Include the `x402` payment-offer profile when `paywall.enabled` is true (default: `true`).
    #[serde(default = "default_true")]
    pub include_x402: bool,
    /// Include the `mcp` approved-catalog profile when `mcp.enabled` is true (default: `true`).
    #[serde(default = "default_true")]
    pub include_mcp: bool,
    /// Persistent 64-char hex Ed25519 secret key seed. When omitted while `enabled = true`,
    /// an ephemeral dev key is generated and `guardkit doctor` / `--strict` warn.
    pub signing_key_hex: Option<String>,
    /// Optional explicit key identifier (`kid`). Defaults to RFC 7638 JWK thumbprint.
    pub kid: Option<String>,
    /// Previously rotated or revoked public keys published alongside the active key.
    #[serde(default)]
    pub previous_keys: Vec<PublisherKey>,
    /// Maximum number of signed manifest revisions retained in history (default: 32, max: 256).
    #[serde(default = "default_max_history")]
    pub max_history: usize,
    /// Optional explicit routes included for the `x402` profile.
    #[serde(default)]
    pub x402_routes: Vec<String>,
    /// Optional allowlist of MCP access profiles (e.g. `["public"]`) to include in the manifest.
    /// When empty, all approved non-revoked MCP catalog scopes are published distinctly.
    #[serde(default)]
    pub allowed_mcp_profiles: Vec<String>,
}

impl Default for ManifestCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            origin: None,
            include_x402: true,
            include_mcp: true,
            signing_key_hex: None,
            kid: None,
            previous_keys: Vec::new(),
            max_history: default_max_history(),
            x402_routes: Vec::new(),
            allowed_mcp_profiles: Vec::new(),
        }
    }
}

impl ManifestCfg {
    /// Resolve the explicit public origin (preferring `manifest.origin`, then `paywall.public_origin`).
    pub fn resolved_origin(&self, paywall: &PaywallCfg) -> Result<String, String> {
        let raw = self
            .origin
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| paywall.public_origin.as_deref().filter(|s| !s.trim().is_empty()))
            .ok_or_else(|| {
                "manifest.origin (or paywall.public_origin) is required when manifest.enabled=true"
                    .to_string()
            })?;
        normalize_origin(raw)
    }

    /// Validate manifest configuration before startup or hot-reload.
    pub fn validate(&self, paywall: &PaywallCfg) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let _ = self.resolved_origin(paywall)?;
        if let Some(ref sk_hex) = self.signing_key_hex {
            let trimmed = sk_hex.trim();
            if !trimmed.is_empty() {
                parse_signing_key_hex(trimmed)?;
            }
        }
        if self.max_history == 0 || self.max_history > 256 {
            return Err("manifest.max_history must be between 1 and 256".to_string());
        }
        for k in &self.previous_keys {
            parse_verifying_key_hex(&k.public_hex)
                .map_err(|e| format!("invalid manifest.previous_keys entry '{}': {e}", k.kid))?;
            if k.kid.trim().is_empty() {
                return Err("manifest.previous_keys entries must have non-empty kid".to_string());
            }
        }
        Ok(())
    }
}

/// Normalize and validate an origin URL (`http(s)://host[:port]`, no path/query/fragment/userinfo).
pub fn normalize_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("invalid origin '{raw}': expected http:// or https:// scheme"))?;
    let scheme_l = scheme.to_ascii_lowercase();
    if scheme_l != "http" && scheme_l != "https" {
        return Err(format!("invalid origin scheme '{scheme}' (expected http or https)"));
    }
    if rest.is_empty() {
        return Err(format!("invalid origin '{raw}': empty host"));
    }
    if rest.contains('@') {
        return Err(format!("invalid origin '{raw}': userinfo is forbidden"));
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "invalid origin '{raw}': must not include path, query, or fragment"
        ));
    }
    let host_l = rest.to_ascii_lowercase();
    if host_l.chars().any(char::is_whitespace) {
        return Err(format!("invalid origin '{raw}': whitespace is forbidden"));
    }
    Ok(format!("{scheme_l}://{host_l}"))
}

/// Recursive sorted-key compact JSON serialization for deterministic cross-language hashing.
pub fn canonical_json_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let pairs: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    let vs = canonical_json_string(&map[k]);
                    format!("{ks}:{vs}")
                })
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

/// Compute lowercase `sha256:<64hex>` over raw bytes.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

fn ensure_sha256_prefix(h: &str) -> String {
    if h.starts_with("sha256:") {
        h.to_string()
    } else {
        format!("sha256:{h}")
    }
}

/// Format a Unix timestamp in seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) with zero external deps.
/// Uses Howard Hinnant's civil-from-days conversion.
pub fn format_rfc3339_utc(unix_s: u64) -> String {
    let secs_of_day = unix_s % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    let z = (unix_s / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Canonical x402 v2 payment offer snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalX402Offer {
    pub scheme: String,
    pub network: String,
    pub asset: String,
    pub amount: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub resource: String,
}

/// Canonical x402 v2 manifest profile with separate `pay_to_sha256` and `challenge_sha256`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct X402ManifestProfile {
    pub x402_version: u32,
    pub offers: BTreeMap<String, CanonicalX402Offer>,
    pub pay_to_sha256: String,
    pub challenge_sha256: String,
}

/// Canonical approved MCP catalog profile matching `guardkit-core`'s v2 tool hashing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpManifestProfile {
    pub scope_key: String,
    pub protocol_versions: Vec<String>,
    pub catalog_version: u64,
    pub catalog_schema_version: u32,
    pub catalog_sha256: String,
    pub tool_count: usize,
    pub tools_v2: BTreeMap<String, String>,
}

/// Per-endpoint approved declaration combining optional independent `x402` and `mcp` profiles.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEndpointEntry {
    pub scope: String,
    pub method: String,
    pub route: String,
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x402: Option<X402ManifestProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpManifestProfile>,
}

/// Unsigned approved-state manifest payload (signed canonically with Ed25519).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublisherManifest {
    pub schema: String,
    pub origin: String,
    pub revision: u64,
    pub updated_at: String,
    pub updated_s: u64,
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_manifest_digest: Option<String>,
    pub endpoints: Vec<ManifestEndpointEntry>,
}

/// Ed25519-signed publisher manifest envelope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPublisherManifest {
    pub manifest: PublisherManifest,
    pub manifest_digest: String,
    pub kid: String,
    pub alg: String,
    pub signature: String,
}

/// Lifecycle state for a publisher manifest signing key.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Rotated,
    Revoked,
}

/// Public key entry in `/.well-known/guardkit-manifest/jwks.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublisherKey {
    pub kid: String,
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub public_hex: String,
    pub status: KeyStatus,
    pub not_before_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

/// Domain-bound key directory for verifying publisher manifests and rotations.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestKeyDirectory {
    pub schema: String,
    pub origin: String,
    pub keys: Vec<PublisherKey>,
}

/// Completeness status reported independently for each observed profile.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileCompleteness {
    Complete,
    Incomplete,
    Unavailable,
    NotApplicable,
}

/// Explicit baseline that an observation event compares against.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonBase {
    PublisherManifest,
    ObserverPrev,
    BuyerApproved,
}

/// Canonical event vocabulary shared across verifier observations and buyer CLI reports.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservationEventCode {
    PayeeChanged,
    PriceChanged,
    ToolDefinitionChanged,
    ToolAdded,
    ToolRemoved,
    ManifestMismatch,
    ObservationStale,
    CatalogIncomplete,
    NoHistory,
    Incomparable,
}

impl ObservationEventCode {
    /// Canonical `SCREAMING_SNAKE_CASE` wire code matching the JSON schema.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PayeeChanged => "PAYEE_CHANGED",
            Self::PriceChanged => "PRICE_CHANGED",
            Self::ToolDefinitionChanged => "TOOL_DEFINITION_CHANGED",
            Self::ToolAdded => "TOOL_ADDED",
            Self::ToolRemoved => "TOOL_REMOVED",
            Self::ManifestMismatch => "MANIFEST_MISMATCH",
            Self::ObservationStale => "OBSERVATION_STALE",
            Self::CatalogIncomplete => "CATALOG_INCOMPLETE",
            Self::NoHistory => "NO_HISTORY",
            Self::Incomparable => "INCOMPARABLE",
        }
    }
}

/// Single verifiable change or caveat event inside a verifier observation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservationEvent {
    pub code: ObservationEventCode,
    pub scope: String,
    pub field_or_tool: String,
    pub compared_to: ComparisonBase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<String>,
}

/// Independent observer / directory read-only verification snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifierObservation {
    pub schema: String,
    pub observer_id: String,
    pub kid: String,
    pub scope: String,
    pub checked_at: String,
    pub checked_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_observation_digest: Option<String>,
    pub completeness: BTreeMap<String, ProfileCompleteness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_x402: Option<X402ManifestProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_mcp: Option<McpManifestProfile>,
    pub events: Vec<ObservationEvent>,
}

/// Ed25519-signed verifier observation envelope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedVerifierObservation {
    pub observation: VerifierObservation,
    pub observation_digest: String,
    pub kid: String,
    pub alg: String,
    pub signature: String,
}

/// Build canonical `X402ManifestProfile` from explicit offers (reused by live verifier in v0.5.1).
pub fn build_x402_profile_from_offers(
    offers: BTreeMap<String, CanonicalX402Offer>,
) -> X402ManifestProfile {
    let mut pay_to_map = serde_json::Map::new();
    let mut offers_map = serde_json::Map::new();
    for (name, offer) in &offers {
        pay_to_map.insert(
            name.clone(),
            serde_json::json!({
                "network": offer.network,
                "asset": offer.asset,
                "pay_to": offer.pay_to,
            }),
        );
        offers_map.insert(
            name.clone(),
            serde_json::to_value(offer).unwrap_or(Value::Null),
        );
    }
    let pay_to_canon = canonical_json_string(&Value::Object(pay_to_map));
    let challenge_canon = canonical_json_string(&Value::Object(offers_map));
    X402ManifestProfile {
        x402_version: 2,
        offers,
        pay_to_sha256: sha256_prefixed(pay_to_canon.as_bytes()),
        challenge_sha256: sha256_prefixed(challenge_canon.as_bytes()),
    }
}

/// Build canonical `X402ManifestProfile` directly from live `PaywallCfg` terms.
pub fn build_x402_profile(
    cfg: &PaywallCfg,
    route: &str,
    include_topup: bool,
) -> Result<X402ManifestProfile, String> {
    let amount = decimal_to_atomic_units(&cfg.price_usd, cfg.asset_decimals)
        .map_err(|e| format!("invalid paywall.price_usd '{}': {e}", cfg.price_usd))?;
    let network = canonical_x402_network(&cfg.network);
    let mut offers = BTreeMap::new();
    offers.insert(
        "main".to_string(),
        CanonicalX402Offer {
            scheme: "exact".to_string(),
            network: network.clone(),
            asset: cfg.asset.clone(),
            amount,
            pay_to: cfg.pay_to.clone(),
            max_timeout_seconds: cfg.max_timeout_seconds,
            resource: canonical_resource_url(cfg, route),
        },
    );
    if include_topup {
        let topup_amount = decimal_to_atomic_units(&cfg.topup_price_usd, cfg.asset_decimals)
            .map_err(|e| format!("invalid paywall.topup_price_usd '{}': {e}", cfg.topup_price_usd))?;
        offers.insert(
            "topup".to_string(),
            CanonicalX402Offer {
                scheme: "exact".to_string(),
                network,
                asset: cfg.asset.clone(),
                amount: topup_amount,
                pay_to: cfg.pay_to.clone(),
                max_timeout_seconds: cfg.max_timeout_seconds,
                resource: canonical_resource_url(cfg, "/__ghp/topup"),
            },
        );
    }
    Ok(build_x402_profile_from_offers(offers))
}

/// Build canonical `McpManifestProfile` strictly from an approved `McpCatalogSnapshot`.
pub fn build_mcp_profile(
    scope_key: &str,
    approved: &McpCatalogSnapshot,
    protocol_versions: &[String],
) -> McpManifestProfile {
    let mut vers: Vec<String> = protocol_versions
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    vers.sort();
    vers.dedup();

    let tools_v2: BTreeMap<String, String> = approved
        .tools_v2
        .iter()
        .map(|(k, v)| (k.clone(), ensure_sha256_prefix(v)))
        .collect();

    let catalog_raw = if approved.catalog_sha256.trim().is_empty() {
        hash_catalog_canonical(&approved.tools_v2)
    } else {
        approved.catalog_sha256.clone()
    };

    McpManifestProfile {
        scope_key: scope_key.to_string(),
        protocol_versions: vers,
        catalog_version: approved.version,
        catalog_schema_version: approved.schema_version,
        catalog_sha256: ensure_sha256_prefix(&catalog_raw),
        tool_count: tools_v2.len(),
        tools_v2,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_exact(s: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() != expected_len * 2 {
        return Err(format!(
            "expected {} hex chars, got {}",
            expected_len * 2,
            trimmed.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_len);
    for i in 0..expected_len {
        let pair = &trimmed[i * 2..i * 2 + 2];
        let b = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hex byte '{pair}' at offset {}", i * 2))?;
        out.push(b);
    }
    Ok(out)
}

pub fn parse_signing_key_hex(s: &str) -> Result<SigningKey, String> {
    let bytes = hex_decode_exact(s, 32)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn parse_verifying_key_hex(s: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_decode_exact(s, 32)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {e}"))
}

pub fn publisher_key_from_signing(
    sk: &SigningKey,
    explicit_kid: Option<&str>,
    status: KeyStatus,
    not_before_s: u64,
) -> PublisherKey {
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();
    let x = base64url_encode(&pk_bytes);
    let kid = explicit_kid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| jwk_thumbprint_ed25519(&x));
    PublisherKey {
        kid,
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x,
        public_hex: hex_encode(&pk_bytes),
        status,
        not_before_s,
        expires_s: None,
        revoked_at: None,
        revoked_at_s: None,
        revocation_reason: None,
    }
}

pub fn compute_manifest_digest(manifest: &PublisherManifest) -> String {
    let v = serde_json::to_value(manifest).unwrap_or(Value::Null);
    sha256_prefixed(canonical_json_string(&v).as_bytes())
}

pub fn compute_observation_digest(obs: &VerifierObservation) -> String {
    let v = serde_json::to_value(obs).unwrap_or(Value::Null);
    sha256_prefixed(canonical_json_string(&v).as_bytes())
}

/// Sign a `PublisherManifest` with domain separation (`guardkit/publisher-manifest/v1\n`).
pub fn sign_publisher_manifest(
    manifest: PublisherManifest,
    sk: &SigningKey,
    kid: &str,
) -> SignedPublisherManifest {
    let val = serde_json::to_value(&manifest).unwrap_or(Value::Null);
    let canon = canonical_json_string(&val);
    let manifest_digest = sha256_prefixed(canon.as_bytes());
    let msg = format!("{MANIFEST_SIGN_PREFIX}{canon}");
    let sig = sk.sign(msg.as_bytes());
    SignedPublisherManifest {
        manifest,
        manifest_digest,
        kid: kid.to_string(),
        alg: "EdDSA".to_string(),
        signature: hex_encode(&sig.to_bytes()),
    }
}

/// Verify a `SignedPublisherManifest` against a key directory and optional expected origin.
pub fn verify_publisher_manifest(
    signed: &SignedPublisherManifest,
    keys: &[PublisherKey],
    expected_origin: Option<&str>,
) -> Result<(), String> {
    if signed.manifest.schema != PUBLISHER_MANIFEST_SCHEMA {
        return Err(format!(
            "unsupported manifest schema '{}' (expected '{PUBLISHER_MANIFEST_SCHEMA}')",
            signed.manifest.schema
        ));
    }
    if signed.alg != "EdDSA" {
        return Err(format!("unsupported signing alg '{}' (expected 'EdDSA')", signed.alg));
    }
    if signed.manifest.revision == 0 {
        return Err("manifest revision must be >= 1".to_string());
    }
    let norm_manifest_origin = normalize_origin(&signed.manifest.origin)?;
    if let Some(exp) = expected_origin {
        let norm_exp = normalize_origin(exp)?;
        if norm_manifest_origin != norm_exp {
            return Err(format!(
                "manifest origin mismatch: got '{norm_manifest_origin}', expected '{norm_exp}'"
            ));
        }
    }
    let val = serde_json::to_value(&signed.manifest).unwrap_or(Value::Null);
    let canon = canonical_json_string(&val);
    let computed_digest = sha256_prefixed(canon.as_bytes());
    if signed.manifest_digest != computed_digest {
        return Err(format!(
            "manifest_digest mismatch: envelope='{}' computed='{computed_digest}'",
            signed.manifest_digest
        ));
    }
    let key = keys
        .iter()
        .find(|k| k.kid == signed.kid)
        .ok_or_else(|| format!("unknown signing key kid '{}'", signed.kid))?;
    if key.status == KeyStatus::Revoked {
        return Err(format!("signing key '{}' is revoked", signed.kid));
    }
    let vk = parse_verifying_key_hex(&key.public_hex)?;
    let sig_bytes = hex_decode_exact(&signed.signature, 64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = format!("{MANIFEST_SIGN_PREFIX}{canon}");
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| "invalid Ed25519 manifest signature".to_string())
}

/// Verify an ordered list of manifest revisions for domain binding, signatures, monotonic
/// revision numbers, and `prev_manifest_digest` chain integrity.
pub fn verify_manifest_history_chain(
    revisions: &[SignedPublisherManifest],
    keys: &[PublisherKey],
    expected_origin: Option<&str>,
) -> Result<usize, String> {
    let mut prev: Option<&SignedPublisherManifest> = None;
    for entry in revisions {
        verify_publisher_manifest(entry, keys, expected_origin)?;
        if let Some(p) = prev {
            if entry.manifest.revision <= p.manifest.revision {
                return Err(format!(
                    "non-monotonic manifest revision: {} after {}",
                    entry.manifest.revision, p.manifest.revision
                ));
            }
            if entry.manifest.prev_manifest_digest.as_deref() != Some(p.manifest_digest.as_str()) {
                return Err(format!(
                    "broken prev_manifest_digest link at revision {}",
                    entry.manifest.revision
                ));
            }
        }
        prev = Some(entry);
    }
    Ok(revisions.len())
}

/// Sign a `VerifierObservation` with domain separation (`guardkit/verifier-observation/v1\n`).
pub fn sign_verifier_observation(
    observation: VerifierObservation,
    sk: &SigningKey,
    kid: &str,
) -> SignedVerifierObservation {
    let val = serde_json::to_value(&observation).unwrap_or(Value::Null);
    let canon = canonical_json_string(&val);
    let observation_digest = sha256_prefixed(canon.as_bytes());
    let msg = format!("{OBSERVATION_SIGN_PREFIX}{canon}");
    let sig = sk.sign(msg.as_bytes());
    SignedVerifierObservation {
        observation,
        observation_digest,
        kid: kid.to_string(),
        alg: "EdDSA".to_string(),
        signature: hex_encode(&sig.to_bytes()),
    }
}

/// Verify a `SignedVerifierObservation` against an observer's public key hex.
pub fn verify_verifier_observation(
    signed: &SignedVerifierObservation,
    observer_public_hex: &str,
) -> Result<(), String> {
    if signed.observation.schema != VERIFIER_OBSERVATION_SCHEMA {
        return Err(format!(
            "unsupported observation schema '{}' (expected '{VERIFIER_OBSERVATION_SCHEMA}')",
            signed.observation.schema
        ));
    }
    if signed.alg != "EdDSA" {
        return Err(format!("unsupported signing alg '{}' (expected 'EdDSA')", signed.alg));
    }
    if signed.kid != signed.observation.kid {
        return Err("observation kid mismatch between envelope and payload".to_string());
    }
    let val = serde_json::to_value(&signed.observation).unwrap_or(Value::Null);
    let canon = canonical_json_string(&val);
    let computed_digest = sha256_prefixed(canon.as_bytes());
    if signed.observation_digest != computed_digest {
        return Err(format!(
            "observation_digest mismatch: envelope='{}' computed='{computed_digest}'",
            signed.observation_digest
        ));
    }
    let vk = parse_verifying_key_hex(observer_public_hex)?;
    let sig_bytes = hex_decode_exact(&signed.signature, 64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = format!("{OBSERVATION_SIGN_PREFIX}{canon}");
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| "invalid Ed25519 observation signature".to_string())
}

fn generate_ephemeral_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    SigningKey::from_bytes(&seed)
}

/// Runtime store managing active signing key, rotation/revocation directory, and signed manifest history.
pub struct ManifestStore {
    signing_key: SigningKey,
    active_kid: String,
    keys: Vec<PublisherKey>,
    history: Vec<SignedPublisherManifest>,
    origin: String,
    max_history: usize,
    ephemeral_key: bool,
    boot_auto_published: bool,
}

fn extract_mcp_profile_tag(scope_key: &str) -> &str {
    for seg in scope_key.split('|').skip(1) {
        if let Some(p) = seg.strip_prefix("p=") {
            return p;
        }
    }
    "default"
}

impl ManifestStore {
    pub fn new(cfg: &ManifestCfg, paywall: &PaywallCfg) -> Self {
        let now = now_s();
        let (signing_key, ephemeral_key) = match cfg
            .signing_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex) => match parse_signing_key_hex(hex) {
                Ok(sk) => (sk, false),
                Err(_) => (generate_ephemeral_signing_key(), true),
            },
            None => (generate_ephemeral_signing_key(), true),
        };
        let active_key =
            publisher_key_from_signing(&signing_key, cfg.kid.as_deref(), KeyStatus::Active, now);
        let active_kid = active_key.kid.clone();
        let mut keys = vec![active_key];
        for pk in &cfg.previous_keys {
            if !keys.iter().any(|k| k.kid == pk.kid) {
                keys.push(pk.clone());
            }
        }
        let origin = cfg
            .resolved_origin(paywall)
            .unwrap_or_else(|_| "http://localhost".to_string());
        Self {
            signing_key,
            active_kid,
            keys,
            history: Vec::new(),
            origin,
            max_history: cfg.max_history.clamp(1, 256),
            ephemeral_key,
            boot_auto_published: false,
        }
    }

    /// Mark the initial revision created during `GuardCore::new` as replaceable by persisted
    /// state loaded immediately after construction.
    pub fn mark_boot_auto_published(&mut self) {
        self.boot_auto_published = true;
    }

    pub fn is_ephemeral_key(&self) -> bool {
        self.ephemeral_key
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    /// Re-sync origin, history cap, and optional persistent signing key after `POST /reload`.
    pub fn sync_config(&mut self, cfg: &ManifestCfg, paywall: &PaywallCfg) {
        if let Ok(o) = cfg.resolved_origin(paywall) {
            self.origin = o;
        }
        self.max_history = cfg.max_history.clamp(1, 256);
        if let Some(hex) = cfg
            .signing_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(sk) = parse_signing_key_hex(hex) {
                let candidate_key =
                    publisher_key_from_signing(&sk, cfg.kid.as_deref(), KeyStatus::Active, now_s());
                if candidate_key.kid != self.active_kid {
                    for k in &mut self.keys {
                        if k.status == KeyStatus::Active {
                            k.status = KeyStatus::Rotated;
                        }
                    }
                    self.active_kid = candidate_key.kid.clone();
                    if !self.keys.iter().any(|k| k.kid == candidate_key.kid) {
                        self.keys.push(candidate_key);
                    }
                    self.signing_key = sk;
                    self.ephemeral_key = false;
                }
            }
        }
        for pk in &cfg.previous_keys {
            if !self.keys.iter().any(|k| k.kid == pk.kid) {
                self.keys.push(pk.clone());
            }
        }
    }

    /// Build the canonical unsigned manifest payload (`origin`, `profiles`, `endpoints`)
    /// strictly from approved, non-revoked runtime state in deterministic order.
    pub fn build_manifest_payload(
        cfg: &Config,
        catalogs: &[McpCatalogRecord],
    ) -> Result<(String, Vec<String>, Vec<ManifestEndpointEntry>), String> {
        let origin = cfg.manifest.resolved_origin(&cfg.paywall)?;

        // 1) Independent opt-in MCP profiles grouped by route and sorted by full scope_key
        let mut mcp_by_route: BTreeMap<String, BTreeMap<String, McpManifestProfile>> =
            BTreeMap::new();
        if cfg.manifest.include_mcp && cfg.mcp.enabled {
            for rec in catalogs {
                if rec.revoked {
                    continue;
                }
                let Some(ref approved) = rec.approved else {
                    continue;
                };
                if !cfg.manifest.allowed_mcp_profiles.is_empty() {
                    let tag = extract_mcp_profile_tag(&rec.scope_key);
                    let allowed = cfg
                        .manifest
                        .allowed_mcp_profiles
                        .iter()
                        .any(|p| p == &rec.scope_key || p == tag);
                    if !allowed {
                        continue;
                    }
                }
                let route_part = rec
                    .scope_key
                    .split('|')
                    .next()
                    .unwrap_or(&rec.scope_key)
                    .to_string();
                let profile =
                    build_mcp_profile(&rec.scope_key, approved, &cfg.mcp.allowed_protocol_versions);
                mcp_by_route
                    .entry(route_part)
                    .or_default()
                    .insert(rec.scope_key.clone(), profile);
            }
        }

        // 2) Independent opt-in x402 profiles keyed by normalized route
        let mut x402_by_route: BTreeMap<String, X402ManifestProfile> = BTreeMap::new();
        if cfg.manifest.include_x402 && cfg.paywall.enabled {
            let routes: Vec<String> = if !cfg.manifest.x402_routes.is_empty() {
                cfg.manifest.x402_routes.clone()
            } else if !cfg.paywall.protected_paths.is_empty() {
                cfg.paywall
                    .protected_paths
                    .iter()
                    .filter(|r| !r.contains('*'))
                    .cloned()
                    .collect()
            } else if cfg.mcp.enabled {
                vec!["/mcp".to_string()]
            } else {
                vec!["/".to_string()]
            };

            let routes = if routes.is_empty() {
                if cfg.mcp.enabled {
                    vec!["/mcp".to_string()]
                } else {
                    vec!["/".to_string()]
                }
            } else {
                routes
            };

            for r in &routes {
                let norm_r = if r.starts_with('/') {
                    r.clone()
                } else {
                    format!("/{r}")
                };
                // Endpoint x402 offer contains ONLY the endpoint's own `main` offer so its
                // `challenge_sha256` and `pay_to_sha256` match the live HTTP 402 response byte-for-byte.
                let x402_prof = build_x402_profile(&cfg.paywall, &norm_r, false)?;
                x402_by_route.insert(norm_r, x402_prof);
            }
        }

        let mut endpoints = Vec::new();
        let mut active_profiles = BTreeSet::new();

        for (route_part, mcp_profiles) in mcp_by_route {
            let x402_opt = x402_by_route.remove(&route_part);
            for (full_scope_key, profile) in mcp_profiles {
                // Keep endpoint scope stable regardless of how many sibling profiles share the route.
                let scope = format!("POST {origin}{full_scope_key}");
                let mut ep_profiles = vec!["mcp".to_string()];
                active_profiles.insert("mcp".to_string());
                if x402_opt.is_some() {
                    ep_profiles.push("x402".to_string());
                    active_profiles.insert("x402".to_string());
                }
                ep_profiles.sort();
                endpoints.push(ManifestEndpointEntry {
                    scope,
                    method: "POST".to_string(),
                    route: route_part.clone(),
                    profiles: ep_profiles,
                    x402: x402_opt.clone(),
                    mcp: Some(profile),
                });
            }
        }

        for (route_part, x402_prof) in x402_by_route {
            let method = if cfg.mcp.enabled && route_part.contains("mcp") {
                "POST"
            } else {
                "GET"
            };
            active_profiles.insert("x402".to_string());
            endpoints.push(ManifestEndpointEntry {
                scope: format!("{method} {origin}{route_part}"),
                method: method.to_string(),
                route: route_part,
                profiles: vec!["x402".to_string()],
                x402: Some(x402_prof),
                mcp: None,
            });
        }

        endpoints.sort_by(|a, b| {
            let ka = (
                a.scope.as_str(),
                a.mcp.as_ref().map(|m| m.scope_key.as_str()).unwrap_or(""),
            );
            let kb = (
                b.scope.as_str(),
                b.mcp.as_ref().map(|m| m.scope_key.as_str()).unwrap_or(""),
            );
            ka.cmp(&kb)
        });

        Ok((origin, active_profiles.into_iter().collect(), endpoints))
    }

    /// Returns `true` if the currently published manifest matches the approved runtime state.
    pub fn matches_runtime_state(&self, cfg: &Config, catalogs: &[McpCatalogRecord]) -> bool {
        if !cfg.manifest.enabled {
            return self.history.is_empty();
        }
        let Some(cur) = self.history.last() else {
            return false;
        };
        let Ok((origin, profiles, endpoints)) = Self::build_manifest_payload(cfg, catalogs) else {
            return false;
        };
        cur.manifest.origin == origin
            && cur.manifest.profiles == profiles
            && cur.manifest.endpoints == endpoints
    }

    /// Publish a fresh signed manifest revision strictly from APPROVED runtime state.
    /// Never includes `pending` or `revoked` MCP catalog drafts.
    pub fn publish_from_state(
        &mut self,
        cfg: &Config,
        catalogs: &[McpCatalogRecord],
    ) -> Result<SignedPublisherManifest, String> {
        if !cfg.manifest.enabled {
            return Err("manifest.enabled is false".to_string());
        }
        let (origin, profiles, endpoints) = Self::build_manifest_payload(cfg, catalogs)?;
        self.origin = origin.clone();

        let now = now_s();
        let (revision, prev_manifest_digest) = match self.history.last() {
            Some(prev) => (prev.manifest.revision.saturating_add(1), Some(prev.manifest_digest.clone())),
            None => (1, None),
        };
        let manifest = PublisherManifest {
            schema: PUBLISHER_MANIFEST_SCHEMA.to_string(),
            origin,
            revision,
            updated_at: format_rfc3339_utc(now),
            updated_s: now,
            profiles,
            prev_manifest_digest,
            endpoints,
        };
        let signed = sign_publisher_manifest(manifest, &self.signing_key, &self.active_kid);
        self.history.push(signed.clone());
        if self.history.len() > self.max_history {
            let drop_n = self.history.len() - self.max_history;
            self.history.drain(0..drop_n);
        }
        self.boot_auto_published = false;
        Ok(signed)
    }

    pub fn current(&self) -> Option<&SignedPublisherManifest> {
        self.history.last()
    }

    pub fn history(&self) -> &[SignedPublisherManifest] {
        &self.history
    }

    pub fn history_document(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": PUBLISHER_MANIFEST_HISTORY_SCHEMA,
            "origin": self.origin,
            "revisions": self.history,
        })
    }

    pub fn key_directory(&self) -> ManifestKeyDirectory {
        ManifestKeyDirectory {
            schema: PUBLISHER_MANIFEST_JWKS_SCHEMA.to_string(),
            origin: self.origin.clone(),
            keys: self.keys.clone(),
        }
    }

    /// Rotate to a new active Ed25519 signing key; marks previous active key as `rotated`.
    pub fn rotate_key(
        &mut self,
        new_secret_hex: Option<&str>,
        new_kid: Option<&str>,
    ) -> Result<PublisherKey, String> {
        let sk = match new_secret_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(h) => parse_signing_key_hex(h)?,
            None => generate_ephemeral_signing_key(),
        };
        let now = now_s();
        let pub_entry = publisher_key_from_signing(&sk, new_kid, KeyStatus::Active, now);
        if self.keys.iter().any(|k| k.kid == pub_entry.kid) {
            return Err(format!("key kid '{}' already exists in directory", pub_entry.kid));
        }
        for k in &mut self.keys {
            if k.status == KeyStatus::Active {
                k.status = KeyStatus::Rotated;
            }
        }
        self.signing_key = sk;
        self.active_kid = pub_entry.kid.clone();
        self.ephemeral_key = new_secret_hex.map(str::trim).filter(|s| !s.is_empty()).is_none();
        self.keys.push(pub_entry.clone());
        Ok(pub_entry)
    }

    /// Mark a key `revoked` with timestamp and reason. Rejects unknown key IDs.
    pub fn revoke_key(&mut self, kid: &str, reason: &str) -> Result<(), String> {
        let now = now_s();
        let key = self
            .keys
            .iter_mut()
            .find(|k| k.kid == kid)
            .ok_or_else(|| format!("unknown kid '{kid}'"))?;
        key.status = KeyStatus::Revoked;
        key.revoked_at_s = Some(now);
        key.revoked_at = Some(format_rfc3339_utc(now));
        key.revocation_reason = if reason.trim().is_empty() {
            None
        } else {
            Some(reason.trim().to_string())
        };
        Ok(())
    }

    pub fn export_state(&self) -> (Vec<SignedPublisherManifest>, Vec<PublisherKey>) {
        (self.history.clone(), self.keys.clone())
    }

    pub fn import_state(
        &mut self,
        incoming_history: Vec<SignedPublisherManifest>,
        incoming_keys: Vec<PublisherKey>,
    ) {
        for k in incoming_keys {
            if let Some(existing) = self.keys.iter_mut().find(|ek| ek.kid == k.kid) {
                if k.status == KeyStatus::Revoked {
                    *existing = k;
                }
            } else {
                self.keys.push(k);
            }
        }
        if !incoming_history.is_empty() {
            let mut inc_by_rev: BTreeMap<u64, SignedPublisherManifest> = BTreeMap::new();
            for h in incoming_history {
                inc_by_rev.insert(h.manifest.revision, h);
            }
            let mut inc_sorted: Vec<SignedPublisherManifest> = inc_by_rev.into_values().collect();
            let inc_last_rev = inc_sorted.last().map(|m| m.manifest.revision).unwrap_or(0);
            let cur_last_rev = self.history.last().map(|m| m.manifest.revision).unwrap_or(0);

            // Never interleave an unpersisted boot-time revision with persisted history.
            if self.history.is_empty() || self.boot_auto_published || inc_last_rev > cur_last_rev {
                if inc_sorted.len() > self.max_history {
                    let drop_n = inc_sorted.len() - self.max_history;
                    inc_sorted.drain(0..drop_n);
                }
                self.history = inc_sorted;
                self.boot_auto_published = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpCatalogSnapshot;

    #[test]
    fn canonical_json_and_rfc3339_formatting_are_deterministic() {
        let a = serde_json::json!({"b": 1, "a": {"y": 2, "x": [3, 4]}});
        let b = serde_json::json!({"a": {"x": [3, 4], "y": 2}, "b": 1});
        assert_eq!(canonical_json_string(&a), canonical_json_string(&b));
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_767_004_800), "2025-12-29T10:40:00Z");
    }

    #[test]
    fn normalize_origin_validates_strict_domain_binding() {
        assert_eq!(
            normalize_origin("HTTPS://API.Example.COM:8443/").unwrap(),
            "https://api.example.com:8443"
        );
        assert!(normalize_origin("https://api.example.com/mcp").is_err());
        assert!(normalize_origin("https://user:pass@api.example.com").is_err());
        assert!(normalize_origin("ftp://api.example.com").is_err());
    }

    #[test]
    fn independent_profiles_sign_verify_rotate_revoke_and_chain_integrity() {
        let sk1_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let sk2_hex = "2222222222222222222222222222222222222222222222222222222222222222";

        let mut cfg = Config::default();
        cfg.paywall.enabled = true;
        cfg.paywall.price_usd = "0.05".into();
        cfg.paywall.asset_decimals = 6;
        cfg.paywall.pay_to = "0x1111111111111111111111111111111111111111".into();
        cfg.paywall.public_origin = Some("https://api.example.com".into());
        cfg.mcp.enabled = true;
        cfg.mcp.allowed_protocol_versions = vec!["2026-07-28".into(), "2025-06-18".into()];
        cfg.manifest.enabled = true;
        cfg.manifest.origin = Some("https://api.example.com".into());
        cfg.manifest.signing_key_hex = Some(sk1_hex.into());
        cfg.manifest.include_x402 = true;
        cfg.manifest.include_mcp = false;

        let mut tools_v2 = BTreeMap::new();
        tools_v2.insert("search".to_string(), "a".repeat(64));
        let approved = McpCatalogSnapshot {
            schema_version: 2,
            version: 1,
            catalog_sha256: hash_catalog_canonical(&tools_v2),
            tools_v1: BTreeMap::new(),
            tools_v2: tools_v2.clone(),
            observed_s: 1_767_004_800,
        };
        let pending = McpCatalogSnapshot {
            schema_version: 2,
            version: 2,
            catalog_sha256: "f".repeat(64),
            tools_v1: BTreeMap::new(),
            tools_v2: BTreeMap::new(),
            observed_s: 1_767_004_805,
        };
        let records = vec![McpCatalogRecord {
            scope_key: "/mcp".to_string(),
            approved: Some(approved),
            observed: None,
            pending: Some(pending),
            history: Vec::new(),
            revoked: false,
            next_version: 2,
        }];

        let mut store = ManifestStore::new(&cfg.manifest, &cfg.paywall);
        // Revision 1: x402-only
        let m1 = store.publish_from_state(&cfg, &records).unwrap();
        assert_eq!(m1.manifest.revision, 1);
        assert_eq!(m1.manifest.profiles, vec!["x402"]);
        assert_eq!(
            m1.manifest.endpoints[0].x402.as_ref().unwrap().offers["main"].amount,
            "50000"
        );
        verify_publisher_manifest(&m1, &store.key_directory().keys, Some("https://api.example.com"))
            .unwrap();
        // Domain-binding mismatch MUST fail
        assert!(verify_publisher_manifest(
            &m1,
            &store.key_directory().keys,
            Some("https://evil.example.com")
        )
        .is_err());

        // Revision 2: combined MCP + x402 (must use approved v1, NEVER pending!)
        cfg.manifest.include_mcp = true;
        let m2 = store.publish_from_state(&cfg, &records).unwrap();
        assert_eq!(m2.manifest.revision, 2);
        assert_eq!(m2.manifest.prev_manifest_digest.as_deref(), Some(m1.manifest_digest.as_str()));
        assert_eq!(m2.manifest.profiles, vec!["mcp", "x402"]);
        let mcp_p = m2.manifest.endpoints[0].mcp.as_ref().unwrap();
        assert_eq!(mcp_p.catalog_version, 1);
        assert_eq!(mcp_p.tool_count, 1);
        assert!(mcp_p.catalog_sha256.starts_with("sha256:"));

        verify_manifest_history_chain(
            store.history(),
            &store.key_directory().keys,
            Some("https://api.example.com"),
        )
        .unwrap();

        // Tampered history link fails
        let mut tampered_hist = store.history().to_vec();
        tampered_hist[1].manifest.prev_manifest_digest = Some("sha256:00".to_string());
        assert!(verify_manifest_history_chain(
            &tampered_hist,
            &store.key_directory().keys,
            Some("https://api.example.com")
        )
        .is_err());

        // Key rotation keeps old key valid as `rotated` until revoked
        let old_kid = store.active_kid().to_string();
        let new_key = store.rotate_key(Some(sk2_hex), Some("key-2")).unwrap();
        assert_eq!(new_key.kid, "key-2");
        let m3 = store.publish_from_state(&cfg, &records).unwrap();
        assert_eq!(m3.kid, "key-2");
        verify_manifest_history_chain(
            store.history(),
            &store.key_directory().keys,
            Some("https://api.example.com"),
        )
        .unwrap();

        // Revoking old key rejects manifests signed by it while m3 stays valid
        store.revoke_key(&old_kid, "scheduled_rotation").unwrap();
        assert!(verify_publisher_manifest(&m1, &store.key_directory().keys, None).is_err());
        assert!(verify_publisher_manifest(&m3, &store.key_directory().keys, None).is_ok());

        // Verifier observation sign & verify roundtrip
        let obs_sk = parse_signing_key_hex("3333333333333333333333333333333333333333333333333333333333333333").unwrap();
        let obs_pk = publisher_key_from_signing(&obs_sk, Some("dir-a-k1"), KeyStatus::Active, 1_767_004_800);
        let mut comp = BTreeMap::new();
        comp.insert("x402".to_string(), ProfileCompleteness::Complete);
        comp.insert("mcp".to_string(), ProfileCompleteness::Complete);
        let obs = VerifierObservation {
            schema: VERIFIER_OBSERVATION_SCHEMA.to_string(),
            observer_id: "dir-a".to_string(),
            kid: obs_pk.kid.clone(),
            scope: "POST https://api.example.com/mcp".to_string(),
            checked_at: format_rfc3339_utc(1_767_004_900),
            checked_s: 1_767_004_900,
            manifest_digest: Some(m3.manifest_digest.clone()),
            manifest_revision: Some(m3.manifest.revision),
            prev_observation_digest: None,
            completeness: comp,
            observed_x402: m3.manifest.endpoints[0].x402.clone(),
            observed_mcp: m3.manifest.endpoints[0].mcp.clone(),
            events: vec![ObservationEvent {
                code: ObservationEventCode::PayeeChanged,
                scope: "POST https://api.example.com/mcp".to_string(),
                field_or_tool: "offers[main].payTo".to_string(),
                compared_to: ComparisonBase::ObserverPrev,
                before: Some("0xold".to_string()),
                after: Some("0x1111111111111111111111111111111111111111".to_string()),
                first_seen_at: Some(format_rfc3339_utc(1_767_004_900)),
            }],
        };
        let signed_obs = sign_verifier_observation(obs, &obs_sk, &obs_pk.kid);
        verify_verifier_observation(&signed_obs, &obs_pk.public_hex).unwrap();
        assert!(verify_verifier_observation(&signed_obs, &new_key.public_hex).is_err());
    }

    #[test]
    fn multiple_approved_mcp_profiles_on_same_route_are_deterministic_and_filterable() {
        let mut cfg = Config::default();
        cfg.mcp.enabled = true;
        cfg.manifest.enabled = true;
        cfg.manifest.origin = Some("https://api.example.com".into());
        cfg.manifest.signing_key_hex = Some("11".repeat(32));
        cfg.manifest.include_mcp = true;
        cfg.manifest.include_x402 = false;

        let make_rec = |scope: &str, tool: &str| {
            let mut tools = BTreeMap::new();
            tools.insert(tool.to_string(), "b".repeat(64));
            let snap = McpCatalogSnapshot {
                schema_version: 2,
                version: 1,
                catalog_sha256: hash_catalog_canonical(&tools),
                tools_v1: BTreeMap::new(),
                tools_v2: tools,
                observed_s: 1_767_005_000,
            };
            McpCatalogRecord {
                scope_key: scope.to_string(),
                approved: Some(snap),
                observed: None,
                pending: None,
                revoked: false,
                history: Vec::new(),
                next_version: 2,
            }
        };

        let a = make_rec("/mcp|p=public|v=2025-06-18", "public_search");
        let b = make_rec("/mcp|p=staff|v=2025-06-18", "staff_search");

        let mut store = ManifestStore::new(&cfg.manifest, &cfg.paywall);
        let fwd = store.publish_from_state(&cfg, &[a.clone(), b.clone()]).unwrap();
        let rev = store.publish_from_state(&cfg, &[b.clone(), a.clone()]).unwrap();
        let ids = |m: &SignedPublisherManifest| {
            m.manifest
                .endpoints
                .iter()
                .map(|e| e.mcp.as_ref().unwrap().scope_key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&fwd).len(), 2);
        assert_eq!(ids(&fwd), ids(&rev));
        assert_ne!(fwd.manifest.endpoints[0].scope, fwd.manifest.endpoints[1].scope);

        // Optional allowlist filters strictly to requested profile tag
        cfg.manifest.allowed_mcp_profiles = vec!["public".into()];
        let filtered = store.publish_from_state(&cfg, &[a.clone(), b.clone()]).unwrap();
        assert_eq!(ids(&filtered), vec!["/mcp|p=public|v=2025-06-18"]);

        // 1 -> 2 -> 1 stability: public profile scope never changes when staff is added or removed
        cfg.manifest.allowed_mcp_profiles.clear();
        let one_a = store.publish_from_state(&cfg, std::slice::from_ref(&a)).unwrap();
        let two_ab = store.publish_from_state(&cfg, &[a.clone(), b]).unwrap();
        let one_again = store.publish_from_state(&cfg, &[a]).unwrap();
        let pub_scope = |m: &SignedPublisherManifest| {
            m.manifest
                .endpoints
                .iter()
                .find(|e| e.mcp.as_ref().unwrap().scope_key.contains("p=public"))
                .unwrap()
                .scope
                .clone()
        };
        assert_eq!(pub_scope(&one_a), "POST https://api.example.com/mcp|p=public|v=2025-06-18");
        assert_eq!(pub_scope(&one_a), pub_scope(&two_ab));
        assert_eq!(pub_scope(&two_ab), pub_scope(&one_again));
    }

    #[test]
    fn restart_and_reload_preserve_manifest_history_chain_and_exclude_pending() {
        let mut cfg = Config::default();
        cfg.paywall.enabled = true;
        cfg.paywall.price_usd = "0.05".into();
        cfg.paywall.asset_decimals = 6;
        cfg.paywall.pay_to = format!("0x{}", "11".repeat(20));
        cfg.paywall.public_origin = Some("https://api.example.com".into());
        cfg.mcp.enabled = true;
        cfg.manifest.enabled = true;
        cfg.manifest.origin = cfg.paywall.public_origin.clone();
        cfg.manifest.signing_key_hex = Some("11".repeat(32));
        cfg.manifest.include_x402 = true;
        cfg.manifest.include_mcp = true;
        cfg.manifest.x402_routes = vec!["/data".into()];

        let first = crate::GuardCore::new(Some(cfg.clone()));
        let pub_rev2 = first.publish_manifest_if_enabled().unwrap().unwrap();
        assert_eq!(pub_rev2.manifest.revision, 2);
        let snap = first.export_state();

        // 1) Restart with unchanged config -> keeps persisted chain without spurious rev 3
        let same = crate::GuardCore::new(Some(cfg.clone()));
        same.import_state(snap.clone());
        {
            let ms = same.lock_manifest();
            assert_eq!(ms.history().len(), 2);
            assert_eq!(ms.current().unwrap().manifest_digest, pub_rev2.manifest_digest);
            verify_manifest_history_chain(
                ms.history(),
                &ms.key_directory().keys,
                Some("https://api.example.com"),
            )
            .unwrap();
        }

        // 2) Restart with changed paywall -> preserves rev 1..2 and appends valid rev 3
        let mut changed = cfg.clone();
        changed.paywall.price_usd = "0.06".into();
        let after = crate::GuardCore::new(Some(changed.clone()));
        after.import_state(snap);
        {
            let ms = after.lock_manifest();
            assert_eq!(ms.history().len(), 3);
            assert_eq!(ms.current().unwrap().manifest.revision, 3);
            verify_manifest_history_chain(
                ms.history(),
                &ms.key_directory().keys,
                Some("https://api.example.com"),
            )
            .unwrap();
        }

        // 3) Hot-reload updates published manifest immediately while keeping pending drafts excluded
        after.lock_mcp().catalogs.insert(
            "/mcp".into(),
            McpCatalogRecord {
                scope_key: "/mcp".into(),
                approved: None,
                observed: None,
                pending: Some(McpCatalogSnapshot {
                    schema_version: 2,
                    version: 1,
                    catalog_sha256: "f".repeat(64),
                    tools_v1: BTreeMap::new(),
                    tools_v2: BTreeMap::new(),
                    observed_s: 1_767_005_010,
                }),
                revoked: false,
                history: Vec::new(),
                next_version: 2,
            },
        );
        changed.paywall.price_usd = "0.07".into();
        after.try_reload_config(changed.clone()).unwrap();
        let expected_x402 = build_x402_profile(&changed.paywall, "/data", false).unwrap();
        let ms = after.lock_manifest();
        let cur = ms.current().unwrap();
        assert_eq!(cur.manifest.revision, 4);
        assert!(cur.manifest.endpoints.iter().all(|e| e.mcp.is_none()));
        assert_eq!(
            cur.manifest.endpoints[0].x402.as_ref().unwrap().challenge_sha256,
            expected_x402.challenge_sha256
        );
        verify_manifest_history_chain(
            ms.history(),
            &ms.key_directory().keys,
            Some("https://api.example.com"),
        )
        .unwrap();
    }
}
