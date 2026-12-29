//! Buyer & Directory Pre-Pay Verification Library (`v0.5.1`).
//!
//! Pure, panic-free, zero-I/O engine (`#![forbid(unsafe_code)]`) for:
//! - Parsing live read-only HTTP `402 Payment Required` / x402 v2 challenges and MCP `tools/list` pages.
//! - Building canonical, deduplicated `guardkit.verifier-observation.v1` diffs.
//! - Independently verifying publisher manifests and any number of distinct directory observations
//!   (no brand coupling, no auto-trust, never averaging conflicting sources).
//! - Evaluating deterministic local buyer pre-pay policies (`allow` / `go_small` / `retry` / `stop`).
//! - Rendering localized (`en` / `ru`) human-readable summaries strictly from verified facts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::{
    build_mcp_profile, build_x402_profile_from_offers, format_rfc3339_utc,
    verify_publisher_manifest, verify_verifier_observation, CanonicalX402Offer, ComparisonBase,
    McpManifestProfile, ObservationEvent, ObservationEventCode, ProfileCompleteness,
    PublisherKey, SignedPublisherManifest, SignedVerifierObservation, VerifierObservation,
    X402ManifestProfile, VERIFIER_OBSERVATION_SCHEMA,
};
use crate::mcp::{
    hash_catalog_canonical, hash_tool_definition_v2, McpCatalogContext, McpCatalogSnapshot,
};
use crate::paywall::canonical_x402_network;
use crate::web_bot_auth::{base64_std_decode, base64url_decode};

pub const BUYER_REPORT_SCHEMA: &str = "guardkit.buyer-verification-report.v1";

/// Local buyer pre-pay decision (never delegated to an unverified badge).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuyerDecision {
    Allow,
    GoSmall,
    Retry,
    Stop,
}

impl BuyerDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::GoSmall => "go_small",
            Self::Retry => "retry",
            Self::Stop => "stop",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Self::Allow => 0,
            Self::GoSmall => 10,
            Self::Retry => 11,
            Self::Stop => 12,
        }
    }
}

/// Local buyer pre-pay policy thresholds and trusted independent observers.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BuyerPolicyCfg {
    /// Maximum acceptable observation age in seconds before `OBSERVATION_STALE` triggers.
    pub max_observation_age_s: u64,
    /// Maximum acceptable future clock skew in seconds before an observer timestamp is rejected.
    pub max_clock_skew_s: u64,
    /// Require a valid verified publisher manifest.
    pub require_manifest: bool,
    /// Require complete MCP `tools/list` scan when MCP profile is present.
    pub require_complete_mcp: bool,
    /// Allow `go_small` (instead of `stop`) on verified, fresh, complete first contact.
    pub allow_first_contact_go_small: bool,
    /// Stop on any discrepancy across independent valid observers (never average trust).
    pub require_unanimous_observers: bool,
    /// Trusted independent observers mapped as `observer_id -> ed25519_public_key_hex`.
    pub trusted_observers: BTreeMap<String, String>,
    /// Optional explicit MCP access profile selector (e.g. `"public"`, `"staff"`) for disambiguating
    /// routes that publish multiple scoped MCP catalogs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_profile: Option<String>,
    /// Optional explicit MCP protocol version selector (e.g. `"2025-06-18"`, `"default"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_protocol_version: Option<String>,
}

impl Default for BuyerPolicyCfg {
    fn default() -> Self {
        Self {
            max_observation_age_s: 3600,
            max_clock_skew_s: 60,
            require_manifest: false,
            require_complete_mcp: true,
            allow_first_contact_go_small: false,
            require_unanimous_observers: true,
            trusted_observers: BTreeMap::new(),
            mcp_profile: None,
            mcp_protocol_version: None,
        }
    }
}

/// Build the canonical MCP target `scope` string matching `ManifestEndpointEntry.scope`.
/// Plain routes without explicit profile/version stay `POST {origin}{route}` for compatibility.
pub fn canonical_mcp_target_scope(
    origin: &str,
    route: &str,
    mcp_profile: Option<&str>,
    mcp_protocol_version: Option<&str>,
) -> String {
    let ctx = McpCatalogContext::from_parts(route, mcp_profile, mcp_protocol_version);
    format!("POST {origin}{}", ctx.scope_key())
}

fn parse_mcp_scope_key_tags(scope_key: &str) -> (&str, &str, &str) {
    let mut parts = scope_key.split('|');
    let route = parts.next().unwrap_or(scope_key);
    let mut profile = "public";
    let mut version = "default";
    for seg in parts {
        if let Some(p) = seg.strip_prefix("p=") {
            profile = p;
        } else if let Some(v) = seg.strip_prefix("v=") {
            version = v;
        }
    }
    (route, profile, version)
}

enum ManifestEndpointLookup<'a> {
    Matched(&'a crate::manifest::ManifestEndpointEntry),
    NotDeclared,
    Ambiguous(Vec<String>),
    ProfileScopeMismatch {
        approved_scope_key: String,
        manifest_scope_key: String,
    },
}

fn resolve_manifest_endpoint<'a>(
    manifest: &'a SignedPublisherManifest,
    scope: &str,
    policy: &BuyerPolicyCfg,
    approved_mcp_scope_key: Option<&str>,
) -> ManifestEndpointLookup<'a> {
    let req_profile = policy
        .mcp_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_ver = policy
        .mcp_protocol_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let check_approved = |ep: &'a crate::manifest::ManifestEndpointEntry| {
        if let (Some(ak), Some(ref mp)) = (approved_mcp_scope_key, &ep.mcp) {
            if mp.scope_key != ak {
                return ManifestEndpointLookup::ProfileScopeMismatch {
                    approved_scope_key: ak.to_string(),
                    manifest_scope_key: mp.scope_key.clone(),
                };
            }
        }
        ManifestEndpointLookup::Matched(ep)
    };

    if req_profile.is_some() || req_ver.is_some() {
        let base_scope = scope.split('|').next().unwrap_or(scope);
        let mut matches: Vec<&crate::manifest::ManifestEndpointEntry> = manifest
            .manifest
            .endpoints
            .iter()
            .filter(|e| {
                let route_scope = format!("{} {}{}", e.method, manifest.manifest.origin, e.route);
                if e.scope != scope && route_scope != base_scope {
                    return false;
                }
                let Some(ref mp) = e.mcp else {
                    return false;
                };
                let (_, p, v) = parse_mcp_scope_key_tags(&mp.scope_key);
                req_profile.is_none_or(|rp| rp == p) && req_ver.is_none_or(|rv| rv == v)
            })
            .collect();
        return match matches.len() {
            0 => ManifestEndpointLookup::NotDeclared,
            1 => check_approved(matches.remove(0)),
            _ => {
                let mut scopes: Vec<String> = matches.iter().map(|e| e.scope.clone()).collect();
                scopes.sort();
                ManifestEndpointLookup::Ambiguous(scopes)
            }
        };
    }

    if let Some(ep) = manifest.manifest.endpoints.iter().find(|e| e.scope == scope) {
        return check_approved(ep);
    }

    if !scope.contains('|') {
        let mut route_matches: Vec<&crate::manifest::ManifestEndpointEntry> = manifest
            .manifest
            .endpoints
            .iter()
            .filter(|e| {
                format!("{} {}{}", e.method, manifest.manifest.origin, e.route) == scope
            })
            .collect();
        return match route_matches.len() {
            0 => ManifestEndpointLookup::NotDeclared,
            1 => check_approved(route_matches.remove(0)),
            _ => {
                let mut scopes: Vec<String> =
                    route_matches.iter().map(|e| e.scope.clone()).collect();
                scopes.sort();
                ManifestEndpointLookup::Ambiguous(scopes)
            }
        };
    }

    ManifestEndpointLookup::NotDeclared
}

/// Local buyer-approved baseline state (stored strictly on the buyer side).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuyerApprovedState {
    pub scope: String,
    pub approved_at: String,
    pub approved_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x402: Option<X402ManifestProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpManifestProfile>,
}

/// Per-observer verification summary included in `BuyerVerificationReport`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObserverCheckSummary {
    pub observer_id: String,
    pub kid: String,
    pub checked_at: String,
    pub checked_s: u64,
    pub age_s: u64,
    pub signature_valid: bool,
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_to_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    pub completeness: BTreeMap<String, ProfileCompleteness>,
    pub event_codes: Vec<ObservationEventCode>,
}

/// Factual, machine-readable buyer verification report (rendered to human text separately).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuyerVerificationReport {
    pub schema: String,
    pub scope: String,
    pub evaluated_at: String,
    pub evaluated_s: u64,
    pub decision: BuyerDecision,
    pub reasons: Vec<String>,
    pub manifest_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub completeness: BTreeMap<String, ProfileCompleteness>,
    pub observer_summaries: Vec<ObserverCheckSummary>,
    pub discrepancies: Vec<String>,
    pub events: Vec<ObservationEvent>,
    #[serde(default)]
    pub baseline_compared: bool,
}

fn decode_payment_required_json(raw_b64: &str) -> Result<Value, String> {
    let trimmed = raw_b64.trim();
    let bytes = base64_std_decode(trimmed)
        .or_else(|_| base64url_decode(trimmed))
        .map_err(|_| "invalid base64 in PAYMENT-REQUIRED header".to_string())?;
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|e| format!("invalid JSON inside PAYMENT-REQUIRED header: {e}"))
}

/// Parse an HTTP `402 Payment Required` challenge from the `PAYMENT-REQUIRED` header (preferred)
/// or JSON body into a canonical `X402ManifestProfile`.
pub fn parse_x402_challenge(
    payment_required_b64: Option<&str>,
    body_bytes: &[u8],
) -> Result<X402ManifestProfile, String> {
    let doc: Value = if let Some(h) = payment_required_b64.filter(|s| !s.trim().is_empty()) {
        decode_payment_required_json(h)?
    } else if !body_bytes.is_empty() {
        serde_json::from_slice::<Value>(body_bytes)
            .map_err(|e| format!("invalid JSON in HTTP 402 body: {e}"))?
    } else {
        return Err("HTTP 402 response had neither PAYMENT-REQUIRED header nor JSON body".to_string());
    };

    let top_resource = doc
        .get("resource")
        .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
        .map(str::to_string);

    let accepts = doc
        .get("accepts")
        .and_then(Value::as_array)
        .ok_or_else(|| "HTTP 402 challenge missing 'accepts' array".to_string())?;
    if accepts.is_empty() {
        return Err("HTTP 402 challenge 'accepts' array is empty".to_string());
    }

    let mut offers = BTreeMap::new();
    for (idx, item) in accepts.iter().enumerate() {
        let scheme = item
            .get("scheme")
            .and_then(Value::as_str)
            .unwrap_or("exact")
            .to_string();
        let net_raw = item
            .get("network")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("accepts[{idx}] missing 'network'"))?;
        let network = canonical_x402_network(net_raw);
        let asset = item
            .get("asset")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("accepts[{idx}] missing 'asset'"))?
            .to_string();
        let amount = item
            .get("amount")
            .or_else(|| item.get("maxAmountRequired"))
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .ok_or_else(|| format!("accepts[{idx}] missing 'amount'"))?;
        let pay_to = item
            .get("payTo")
            .or_else(|| item.get("pay_to"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("accepts[{idx}] missing 'payTo'"))?
            .to_string();
        let max_timeout_seconds = item
            .get("maxTimeoutSeconds")
            .or_else(|| item.get("max_timeout_seconds"))
            .and_then(Value::as_u64)
            .unwrap_or(60);
        let resource = item
            .get("resource")
            .and_then(|r| r.as_str().or_else(|| r.get("url").and_then(Value::as_str)))
            .map(str::to_string)
            .or_else(|| top_resource.clone())
            .unwrap_or_default();

        let key = if accepts.len() == 1 {
            "main".to_string()
        } else {
            format!("{scheme}:{network}:{asset}")
        };
        if offers.contains_key(&key) {
            return Err(format!(
                "ambiguous duplicate offer key '{key}' in HTTP 402 'accepts' array"
            ));
        }
        offers.insert(
            key,
            CanonicalX402Offer {
                scheme,
                network,
                asset,
                amount,
                pay_to,
                max_timeout_seconds,
                resource,
            },
        );
    }

    Ok(build_x402_profile_from_offers(offers))
}

/// Assemble one or more paginated MCP `tools/list` JSON-RPC pages into a canonical
/// `McpManifestProfile` and honest `ProfileCompleteness`.
pub fn assemble_mcp_tools_list_pages(
    pages: &[Value],
    scope_key: &str,
    protocol_versions: &[String],
    truncated: bool,
) -> (Option<McpManifestProfile>, ProfileCompleteness) {
    if pages.is_empty() {
        return (None, ProfileCompleteness::Unavailable);
    }
    let mut tools_v2 = BTreeMap::new();
    let mut has_trailing_cursor = false;
    let mut malformed = false;

    for (idx, page) in pages.iter().enumerate() {
        let Some(res) = page.get("result") else {
            malformed = true;
            break;
        };
        let Some(arr) = res.get("tools").and_then(Value::as_array) else {
            malformed = true;
            break;
        };
        for tool in arr {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                if !name.trim().is_empty() {
                    tools_v2.insert(name.to_string(), hash_tool_definition_v2(tool));
                }
            }
        }
        if idx + 1 == pages.len() {
            has_trailing_cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .is_some_and(|c| !c.trim().is_empty());
        }
    }

    if malformed && tools_v2.is_empty() {
        return (None, ProfileCompleteness::Incomplete);
    }

    let snap = McpCatalogSnapshot {
        schema_version: 2,
        version: 1,
        catalog_sha256: hash_catalog_canonical(&tools_v2),
        tools_v1: BTreeMap::new(),
        tools_v2,
        observed_s: 0,
    };
    let profile = build_mcp_profile(scope_key, &snap, protocol_versions);
    let completeness = if malformed || truncated || has_trailing_cursor {
        ProfileCompleteness::Incomplete
    } else {
        ProfileCompleteness::Complete
    };
    (Some(profile), completeness)
}

/// Diff two canonical x402 profiles with deduplication: when `PAYEE_CHANGED` or `PRICE_CHANGED`
/// is emitted, the resulting aggregate `challenge_sha256` change is NOT emitted as a second cause.
pub fn diff_x402_profiles(
    scope: &str,
    compared_to: ComparisonBase,
    baseline: &X402ManifestProfile,
    current: &X402ManifestProfile,
    first_seen_at: Option<&str>,
) -> Vec<ObservationEvent> {
    let mut events = Vec::new();
    let mut keys = BTreeSet::new();
    keys.extend(baseline.offers.keys().cloned());
    keys.extend(current.offers.keys().cloned());

    let fs = first_seen_at.map(str::to_string);
    let mut saw_specific_change = false;

    for k in keys {
        match (baseline.offers.get(&k), current.offers.get(&k)) {
            (Some(b), Some(c)) => {
                if b.pay_to != c.pay_to {
                    saw_specific_change = true;
                    events.push(ObservationEvent {
                        code: ObservationEventCode::PayeeChanged,
                        scope: scope.to_string(),
                        field_or_tool: format!("offers[{k}].payTo"),
                        compared_to,
                        before: Some(b.pay_to.clone()),
                        after: Some(c.pay_to.clone()),
                        first_seen_at: fs.clone(),
                    });
                }
                if b.amount != c.amount || b.asset != c.asset || b.network != c.network {
                    saw_specific_change = true;
                    let fmt_price = |o: &CanonicalX402Offer| format!("{} {} ({})", o.amount, o.asset, o.network);
                    events.push(ObservationEvent {
                        code: ObservationEventCode::PriceChanged,
                        scope: scope.to_string(),
                        field_or_tool: format!("offers[{k}].amount"),
                        compared_to,
                        before: Some(fmt_price(b)),
                        after: Some(fmt_price(c)),
                        first_seen_at: fs.clone(),
                    });
                }
            }
            (Some(b), None) => {
                saw_specific_change = true;
                events.push(ObservationEvent {
                    code: ObservationEventCode::PriceChanged,
                    scope: scope.to_string(),
                    field_or_tool: format!("offers[{k}]"),
                    compared_to,
                    before: Some(format!("{} {} ({})", b.amount, b.asset, b.network)),
                    after: Some("removed".to_string()),
                    first_seen_at: fs.clone(),
                });
            }
            (None, Some(c)) => {
                saw_specific_change = true;
                events.push(ObservationEvent {
                    code: ObservationEventCode::PriceChanged,
                    scope: scope.to_string(),
                    field_or_tool: format!("offers[{k}]"),
                    compared_to,
                    before: None,
                    after: Some(format!("{} {} ({})", c.amount, c.asset, c.network)),
                    first_seen_at: fs.clone(),
                });
            }
            (None, None) => {}
        }
    }

    // Only report aggregate challenge_sha256 mismatch when NO specific payee/price diff explained it
    if !saw_specific_change && baseline.challenge_sha256 != current.challenge_sha256 {
        events.push(ObservationEvent {
            code: ObservationEventCode::ManifestMismatch,
            scope: scope.to_string(),
            field_or_tool: "x402.challenge_sha256".to_string(),
            compared_to,
            before: Some(baseline.challenge_sha256.clone()),
            after: Some(current.challenge_sha256.clone()),
            first_seen_at: fs,
        });
    }

    events
}

/// Diff two canonical MCP catalog profiles respecting scan completeness.
/// On incomplete scans, NEVER emits `TOOL_REMOVED`.
pub fn diff_mcp_profiles(
    scope: &str,
    compared_to: ComparisonBase,
    baseline: &McpManifestProfile,
    current: &McpManifestProfile,
    completeness: ProfileCompleteness,
    first_seen_at: Option<&str>,
) -> Vec<ObservationEvent> {
    let mut events = Vec::new();
    let fs = first_seen_at.map(str::to_string);

    if completeness != ProfileCompleteness::Complete {
        events.push(ObservationEvent {
            code: ObservationEventCode::CatalogIncomplete,
            scope: scope.to_string(),
            field_or_tool: "mcp.tools_v2".to_string(),
            compared_to,
            before: Some(format!("{} tools", baseline.tool_count)),
            after: Some(format!("{} tools (incomplete scan)", current.tool_count)),
            first_seen_at: fs.clone(),
        });
    }

    for (tool, cur_hash) in &current.tools_v2 {
        match baseline.tools_v2.get(tool) {
            Some(base_hash) if base_hash != cur_hash => {
                events.push(ObservationEvent {
                    code: ObservationEventCode::ToolDefinitionChanged,
                    scope: scope.to_string(),
                    field_or_tool: tool.clone(),
                    compared_to,
                    before: Some(base_hash.clone()),
                    after: Some(cur_hash.clone()),
                    first_seen_at: fs.clone(),
                });
            }
            None => {
                events.push(ObservationEvent {
                    code: ObservationEventCode::ToolAdded,
                    scope: scope.to_string(),
                    field_or_tool: tool.clone(),
                    compared_to,
                    before: None,
                    after: Some(cur_hash.clone()),
                    first_seen_at: fs.clone(),
                });
            }
            _ => {}
        }
    }

    if completeness == ProfileCompleteness::Complete {
        for (tool, base_hash) in &baseline.tools_v2 {
            if !current.tools_v2.contains_key(tool) {
                events.push(ObservationEvent {
                    code: ObservationEventCode::ToolRemoved,
                    scope: scope.to_string(),
                    field_or_tool: tool.clone(),
                    compared_to,
                    before: Some(base_hash.clone()),
                    after: None,
                    first_seen_at: fs.clone(),
                });
            }
        }
    }

    events
}

fn inherit_first_seen(
    events: &mut [ObservationEvent],
    prev: Option<&VerifierObservation>,
    checked_at: &str,
) {
    for ev in events.iter_mut() {
        let carried = prev.and_then(|p| {
            p.events
                .iter()
                .find(|pe| pe.code == ev.code && pe.field_or_tool == ev.field_or_tool && pe.after == ev.after)
                .and_then(|pe| pe.first_seen_at.clone())
        });
        ev.first_seen_at = Some(carried.unwrap_or_else(|| checked_at.to_string()));
    }
}

/// Build a factual `VerifierObservation` from live read-only results, previous observation, and
/// optional verified publisher manifest.
#[allow(clippy::too_many_arguments)]
pub fn build_observation(
    observer_id: &str,
    kid: &str,
    scope: &str,
    checked_s: u64,
    observed_x402: Option<X402ManifestProfile>,
    observed_mcp: Option<McpManifestProfile>,
    completeness: BTreeMap<String, ProfileCompleteness>,
    publisher_manifest: Option<&SignedPublisherManifest>,
    prev_observation: Option<&SignedVerifierObservation>,
) -> VerifierObservation {
    let checked_at = format_rfc3339_utc(checked_s);
    let mut events = Vec::new();
    let prev_obs_ref = prev_observation.map(|p| &p.observation);

    // 1) Compare against observer's own previous observation
    match prev_obs_ref {
        None => {
            events.push(ObservationEvent {
                code: ObservationEventCode::NoHistory,
                scope: scope.to_string(),
                field_or_tool: "observer_history".to_string(),
                compared_to: ComparisonBase::ObserverPrev,
                before: None,
                after: Some("first_observation".to_string()),
                first_seen_at: Some(checked_at.clone()),
            });
        }
        Some(prev) => {
            if let (Some(px), Some(cx)) = (&prev.observed_x402, &observed_x402) {
                events.extend(diff_x402_profiles(
                    scope,
                    ComparisonBase::ObserverPrev,
                    px,
                    cx,
                    Some(&checked_at),
                ));
            }
            if let (Some(pm), Some(cm)) = (&prev.observed_mcp, &observed_mcp) {
                let comp = completeness
                    .get("mcp")
                    .copied()
                    .unwrap_or(ProfileCompleteness::Unavailable);
                events.extend(diff_mcp_profiles(
                    scope,
                    ComparisonBase::ObserverPrev,
                    pm,
                    cm,
                    comp,
                    Some(&checked_at),
                ));
            }
        }
    }

    // Explicitly surface incomplete MCP scans even when there is no previous observation
    if completeness.get("mcp") == Some(&ProfileCompleteness::Incomplete)
        && !events.iter().any(|e| e.code == ObservationEventCode::CatalogIncomplete)
    {
        events.push(ObservationEvent {
            code: ObservationEventCode::CatalogIncomplete,
            scope: scope.to_string(),
            field_or_tool: "mcp.tools_v2".to_string(),
            compared_to: ComparisonBase::ObserverPrev,
            before: None,
            after: Some("incomplete".to_string()),
            first_seen_at: Some(checked_at.clone()),
        });
    }

    // 2) Compare against verified publisher manifest (exact match or unique route match; never guess)
    if let Some(pm) = publisher_manifest {
        let ep_opt = pm
            .manifest
            .endpoints
            .iter()
            .find(|e| e.scope == scope)
            .or_else(|| {
                if scope.contains('|') {
                    return None;
                }
                let matches: Vec<_> = pm
                    .manifest
                    .endpoints
                    .iter()
                    .filter(|e| format!("{} {}{}", e.method, pm.manifest.origin, e.route) == scope)
                    .collect();
                if matches.len() == 1 {
                    Some(matches[0])
                } else {
                    None
                }
            });
        if let Some(ep) = ep_opt {
            if let (Some(mx), Some(ox)) = (&ep.x402, &observed_x402) {
                if mx.challenge_sha256 != ox.challenge_sha256 {
                    events.push(ObservationEvent {
                        code: ObservationEventCode::ManifestMismatch,
                        scope: scope.to_string(),
                        field_or_tool: "x402".to_string(),
                        compared_to: ComparisonBase::PublisherManifest,
                        before: Some(mx.challenge_sha256.clone()),
                        after: Some(ox.challenge_sha256.clone()),
                        first_seen_at: Some(checked_at.clone()),
                    });
                }
            }
            if let (Some(mm), Some(om)) = (&ep.mcp, &observed_mcp) {
                let comp = completeness
                    .get("mcp")
                    .copied()
                    .unwrap_or(ProfileCompleteness::Unavailable);
                if comp == ProfileCompleteness::Complete && mm.catalog_sha256 != om.catalog_sha256 {
                    events.push(ObservationEvent {
                        code: ObservationEventCode::ManifestMismatch,
                        scope: scope.to_string(),
                        field_or_tool: "mcp.catalog_sha256".to_string(),
                        compared_to: ComparisonBase::PublisherManifest,
                        before: Some(mm.catalog_sha256.clone()),
                        after: Some(om.catalog_sha256.clone()),
                        first_seen_at: Some(checked_at.clone()),
                    });
                }
            }
        }
    }

    inherit_first_seen(&mut events, prev_obs_ref, &checked_at);

    VerifierObservation {
        schema: VERIFIER_OBSERVATION_SCHEMA.to_string(),
        observer_id: observer_id.to_string(),
        kid: kid.to_string(),
        scope: scope.to_string(),
        checked_at,
        checked_s,
        manifest_digest: publisher_manifest.map(|m| m.manifest_digest.clone()),
        manifest_revision: publisher_manifest.map(|m| m.manifest.revision),
        prev_observation_digest: prev_observation.map(|p| p.observation_digest.clone()),
        completeness,
        observed_x402,
        observed_mcp,
        events,
    }
}

/// Evaluate local buyer pre-pay policy across an optional publisher manifest, zero or more
/// independent directory observations, optional local live observation, and optional local
/// `BuyerApprovedState`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_buyer_policy(
    scope: &str,
    now_s: u64,
    policy: &BuyerPolicyCfg,
    manifest: Option<&SignedPublisherManifest>,
    jwks: Option<&[PublisherKey]>,
    expected_origin: Option<&str>,
    observations: &[SignedVerifierObservation],
    local_live: Option<&VerifierObservation>,
    buyer_approved: Option<&BuyerApprovedState>,
) -> BuyerVerificationReport {
    let evaluated_at = format_rfc3339_utc(now_s);
    let mut reasons: Vec<String> = Vec::new();
    let mut discrepancies: Vec<String> = Vec::new();
    let mut events: Vec<ObservationEvent> = Vec::new();
    let mut observer_summaries: Vec<ObserverCheckSummary> = Vec::new();
    let mut completeness: BTreeMap<String, ProfileCompleteness> = BTreeMap::new();

    let mut hard_stop = false;
    let mut needs_retry = false;
    let mut needs_review = false;
    let mut baseline_compared = false;

    // 1) Independently verify publisher manifest
    let mut manifest_valid_ref: Option<&SignedPublisherManifest> = None;
    let manifest_status = match (manifest, jwks) {
        (Some(m), Some(keys)) => match verify_publisher_manifest(m, keys, expected_origin) {
            Ok(()) => {
                manifest_valid_ref = Some(m);
                "verified".to_string()
            }
            Err(e) => {
                hard_stop = true;
                reasons.push(format!("invalid publisher manifest: {e}"));
                format!("invalid: {e}")
            }
        },
        (Some(_), None) => {
            hard_stop = true;
            reasons.push("publisher manifest supplied without JWKS".to_string());
            "invalid: missing JWKS".to_string()
        }
        (None, _) => {
            if policy.require_manifest {
                hard_stop = true;
                reasons.push("required publisher manifest is missing".to_string());
            }
            "missing".to_string()
        }
    };

    // 2) Independently verify every directory/observer signed observation (no brand branching!)
    let mut valid_fresh_obs: Vec<&VerifierObservation> = Vec::new();
    let mut valid_same_scope_obs: Vec<&VerifierObservation> = Vec::new();
    for signed in observations {
        let obs = &signed.observation;
        let age_s = now_s.saturating_sub(obs.checked_s);
        let clock_ahead_s = obs.checked_s.saturating_sub(now_s);
        let future_skew = clock_ahead_s > policy.max_clock_skew_s;
        let stale = age_s > policy.max_observation_age_s || future_skew;
        let sig_valid = policy
            .trusted_observers
            .get(&obs.observer_id)
            .is_some_and(|pk_hex| verify_verifier_observation(signed, pk_hex).is_ok());

        observer_summaries.push(ObserverCheckSummary {
            observer_id: obs.observer_id.clone(),
            kid: signed.kid.clone(),
            checked_at: obs.checked_at.clone(),
            checked_s: obs.checked_s,
            age_s,
            signature_valid: sig_valid,
            stale,
            pay_to_sha256: obs.observed_x402.as_ref().map(|x| x.pay_to_sha256.clone()),
            challenge_sha256: obs.observed_x402.as_ref().map(|x| x.challenge_sha256.clone()),
            catalog_sha256: obs.observed_mcp.as_ref().map(|m| m.catalog_sha256.clone()),
            manifest_revision: obs.manifest_revision,
            completeness: obs.completeness.clone(),
            event_codes: obs.events.iter().map(|e| e.code).collect(),
        });

        if !sig_valid {
            hard_stop = true;
            reasons.push(format!(
                "observer '{}' signature invalid or observer key untrusted",
                obs.observer_id
            ));
            continue;
        }
        if obs.scope != scope {
            hard_stop = true;
            reasons.push(format!(
                "observer '{}' scope '{}' does not match target scope '{}'",
                obs.observer_id, obs.scope, scope
            ));
            events.push(ObservationEvent {
                code: ObservationEventCode::Incomparable,
                scope: scope.to_string(),
                field_or_tool: format!("observer:{}.scope", obs.observer_id),
                compared_to: ComparisonBase::ObserverPrev,
                before: Some(scope.to_string()),
                after: Some(obs.scope.clone()),
                first_seen_at: Some(evaluated_at.clone()),
            });
            continue;
        }
        valid_same_scope_obs.push(obs);
        if future_skew {
            events.push(ObservationEvent {
                code: ObservationEventCode::ObservationStale,
                scope: scope.to_string(),
                field_or_tool: format!("observer:{}", obs.observer_id),
                compared_to: ComparisonBase::ObserverPrev,
                before: Some(obs.checked_at.clone()),
                after: Some(format!(
                    "clock_ahead={}s > max={}s",
                    clock_ahead_s, policy.max_clock_skew_s
                )),
                first_seen_at: Some(evaluated_at.clone()),
            });
            reasons.push(format!(
                "observer '{}' timestamp is ahead of local clock by {}s",
                obs.observer_id, clock_ahead_s
            ));
        } else if stale {
            events.push(ObservationEvent {
                code: ObservationEventCode::ObservationStale,
                scope: scope.to_string(),
                field_or_tool: format!("observer:{}", obs.observer_id),
                compared_to: ComparisonBase::ObserverPrev,
                before: Some(obs.checked_at.clone()),
                after: Some(format!("age={}s > max={}s", age_s, policy.max_observation_age_s)),
                first_seen_at: Some(evaluated_at.clone()),
            });
        } else {
            valid_fresh_obs.push(obs);
        }
        for ev in &obs.events {
            events.push(ev.clone());
        }
        for (prof, comp) in &obs.completeness {
            completeness
                .entry(prof.clone())
                .and_modify(|cur| {
                    // Preserve the most conservative completeness status across sources
                    if matches!(comp, ProfileCompleteness::Incomplete | ProfileCompleteness::Unavailable) {
                        *cur = *comp;
                    }
                })
                .or_insert(*comp);
        }
    }

    let local_live_valid = match local_live {
        Some(live) if live.scope != scope => {
            hard_stop = true;
            reasons.push(format!(
                "local live probe scope '{}' does not match target scope '{}'",
                live.scope, scope
            ));
            events.push(ObservationEvent {
                code: ObservationEventCode::Incomparable,
                scope: scope.to_string(),
                field_or_tool: "local_live.scope".to_string(),
                compared_to: ComparisonBase::ObserverPrev,
                before: Some(scope.to_string()),
                after: Some(live.scope.clone()),
                first_seen_at: Some(evaluated_at.clone()),
            });
            None
        }
        other => other,
    };

    if let Some(live) = local_live_valid {
        for (prof, comp) in &live.completeness {
            completeness
                .entry(prof.clone())
                .and_modify(|cur| {
                    if matches!(comp, ProfileCompleteness::Incomplete | ProfileCompleteness::Unavailable) {
                        *cur = *comp;
                    }
                })
                .or_insert(*comp);
        }
        for ev in &live.events {
            events.push(ev.clone());
        }
    }

    // 3) Order-independent cross-source unanimity check (includes local_live and every same-scope observer)
    let mut all_sources: Vec<&VerifierObservation> = valid_same_scope_obs.clone();
    if let Some(live) = local_live_valid {
        all_sources.push(live);
    }

    let record_discrepancy = |label: &str, groups: BTreeMap<String, Vec<String>>, out: &mut Vec<String>| {
        if groups.len() > 1 {
            let mut parts: Vec<String> = groups
                .into_iter()
                .map(|(val, mut srcs)| {
                    srcs.sort();
                    format!("{val} reported by [{}]", srcs.join(", "))
                })
                .collect();
            parts.sort();
            out.push(format!("{label} mismatch across sources: {}", parts.join(" vs ")));
        }
    };

    let mut pay_to_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut challenge_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut catalog_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut manifest_digest_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut manifest_rev_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if let Some(m) = manifest_valid_ref {
        let src_tag = format!("publisher_manifest ({})", m.manifest.updated_at);
        manifest_digest_groups
            .entry(m.manifest_digest.clone())
            .or_default()
            .push(src_tag.clone());
        manifest_rev_groups
            .entry(format!("rev {}", m.manifest.revision))
            .or_default()
            .push(src_tag);
    }

    for src in &all_sources {
        let src_tag = format!("{} ({})", src.observer_id, src.checked_at);
        if let Some(ref x) = src.observed_x402 {
            pay_to_groups
                .entry(x.pay_to_sha256.clone())
                .or_default()
                .push(src_tag.clone());
            challenge_groups
                .entry(x.challenge_sha256.clone())
                .or_default()
                .push(src_tag.clone());
        }
        if let Some(ref m) = src.observed_mcp {
            let comp = src
                .completeness
                .get("mcp")
                .copied()
                .unwrap_or(ProfileCompleteness::Unavailable);
            if comp == ProfileCompleteness::Complete {
                catalog_groups
                    .entry(m.catalog_sha256.clone())
                    .or_default()
                    .push(src_tag.clone());
            }
        }
        if let Some(ref md) = src.manifest_digest {
            manifest_digest_groups
                .entry(md.clone())
                .or_default()
                .push(src_tag.clone());
        }
        if let Some(mr) = src.manifest_revision {
            manifest_rev_groups
                .entry(format!("rev {mr}"))
                .or_default()
                .push(src_tag);
        }
    }

    let pay_to_conflict = pay_to_groups.len() > 1;
    record_discrepancy("pay_to_sha256", pay_to_groups, &mut discrepancies);
    if !pay_to_conflict {
        record_discrepancy("challenge_sha256", challenge_groups, &mut discrepancies);
    }
    record_discrepancy("catalog_sha256", catalog_groups, &mut discrepancies);
    record_discrepancy("manifest_digest", manifest_digest_groups, &mut discrepancies);
    if manifest_valid_ref.is_some() {
        record_discrepancy("manifest_revision", manifest_rev_groups, &mut discrepancies);
    }

    if !discrepancies.is_empty() && policy.require_unanimous_observers {
        hard_stop = true;
        reasons.push("conflicting observations across independent sources".to_string());
    }

    // 4) Determine effective subject observation (prefer local_live, else richest fresh valid obs)
    let subject_opt: Option<&VerifierObservation> = local_live_valid.or_else(|| {
        valid_fresh_obs
            .iter()
            .copied()
            .max_by_key(|o| {
                (o.observed_x402.is_some() as u8) + (o.observed_mcp.is_some() as u8)
            })
    });

    // Any stale/future-skew observer when there is no fresh local live check requires retry
    let any_stale = observer_summaries.iter().any(|s| s.signature_valid && s.stale);
    if !observations.is_empty() && valid_fresh_obs.is_empty() && local_live_valid.is_none() && any_stale {
        needs_retry = true;
        reasons.push("all verified observations are stale or outside clock-skew tolerance".to_string());
    }

    // Check buyer_approved scope binding and manifest revision rollback before profile comparisons
    let approved_scope_ok = match buyer_approved {
        Some(approved) if approved.scope != scope => {
            hard_stop = true;
            reasons.push(format!(
                "approved baseline scope '{}' does not match target scope '{}'",
                approved.scope, scope
            ));
            events.push(ObservationEvent {
                code: ObservationEventCode::Incomparable,
                scope: scope.to_string(),
                field_or_tool: "approved.scope".to_string(),
                compared_to: ComparisonBase::BuyerApproved,
                before: Some(approved.scope.clone()),
                after: Some(scope.to_string()),
                first_seen_at: Some(evaluated_at.clone()),
            });
            false
        }
        Some(_) => true,
        None => false,
    };

    if approved_scope_ok {
        if let (Some(approved), Some(m)) = (buyer_approved, manifest_valid_ref) {
            if let Some(app_rev) = approved.manifest_revision {
                if m.manifest.revision < app_rev {
                    hard_stop = true;
                    let msg = format!(
                        "manifest revision rollback: approved rev {app_rev}, got rev {}",
                        m.manifest.revision
                    );
                    discrepancies.push(msg.clone());
                    reasons.push(msg);
                    events.push(ObservationEvent {
                        code: ObservationEventCode::ManifestMismatch,
                        scope: scope.to_string(),
                        field_or_tool: "manifest.revision".to_string(),
                        compared_to: ComparisonBase::BuyerApproved,
                        before: Some(format!("rev {app_rev}")),
                        after: Some(format!("rev {}", m.manifest.revision)),
                        first_seen_at: Some(evaluated_at.clone()),
                    });
                } else if m.manifest.revision == app_rev {
                    if let Some(ref app_dig) = approved.manifest_digest {
                        if app_dig != &m.manifest_digest {
                            hard_stop = true;
                            let msg = format!(
                                "manifest digest mismatch for approved revision {app_rev}"
                            );
                            discrepancies.push(msg.clone());
                            reasons.push(msg);
                            events.push(ObservationEvent {
                                code: ObservationEventCode::ManifestMismatch,
                                scope: scope.to_string(),
                                field_or_tool: "manifest.digest".to_string(),
                                compared_to: ComparisonBase::BuyerApproved,
                                before: Some(app_dig.clone()),
                                after: Some(m.manifest_digest.clone()),
                                first_seen_at: Some(evaluated_at.clone()),
                            });
                        }
                    }
                }
            }
        }
    }

    // 5) Check against publisher manifest & buyer approved baseline
    if let Some(subject) = subject_opt {
        if let Some(m) = manifest_valid_ref {
            let approved_mcp_key = buyer_approved
                .filter(|_| approved_scope_ok)
                .and_then(|a| a.mcp.as_ref())
                .map(|mp| mp.scope_key.as_str());
            match resolve_manifest_endpoint(m, scope, policy, approved_mcp_key) {
                ManifestEndpointLookup::Matched(ep) => {
                    if let Some(ref mx) = ep.x402 {
                        if let Some(ref ox) = subject.observed_x402 {
                            if mx.pay_to_sha256 != ox.pay_to_sha256 || mx.challenge_sha256 != ox.challenge_sha256 {
                                hard_stop = true;
                                reasons.push("live/observed x402 terms do not match verified publisher manifest".to_string());
                                if !events.iter().any(|e| {
                                    e.code == ObservationEventCode::ManifestMismatch && e.field_or_tool == "x402"
                                }) {
                                    events.push(ObservationEvent {
                                        code: ObservationEventCode::ManifestMismatch,
                                        scope: scope.to_string(),
                                        field_or_tool: "x402".to_string(),
                                        compared_to: ComparisonBase::PublisherManifest,
                                        before: Some(mx.challenge_sha256.clone()),
                                        after: Some(ox.challenge_sha256.clone()),
                                        first_seen_at: Some(evaluated_at.clone()),
                                    });
                                }
                            }
                        } else {
                            match completeness.get("x402").copied().unwrap_or(ProfileCompleteness::Unavailable) {
                                ProfileCompleteness::Unavailable => {
                                    needs_retry = true;
                                    reasons.push("expected x402 profile declared in manifest is unavailable".to_string());
                                }
                                _ => {
                                    needs_review = true;
                                    reasons.push("expected x402 profile declared in manifest was not observed".to_string());
                                }
                            }
                        }
                    }
                    if let Some(ref mm) = ep.mcp {
                        let comp = completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
                        if let Some(ref om) = subject.observed_mcp {
                            if comp == ProfileCompleteness::Complete && mm.catalog_sha256 != om.catalog_sha256 {
                                hard_stop = true;
                                reasons.push("live/observed MCP catalog does not match verified publisher manifest".to_string());
                            }
                        } else {
                            match comp {
                                ProfileCompleteness::Unavailable => {
                                    needs_retry = true;
                                    reasons.push("expected MCP catalog declared in manifest is unavailable".to_string());
                                }
                                ProfileCompleteness::Incomplete => {
                                    needs_review = true;
                                    reasons.push("MCP catalog scan is incomplete".to_string());
                                }
                                _ => {
                                    needs_review = true;
                                    reasons.push("expected MCP catalog declared in manifest was not observed".to_string());
                                }
                            }
                        }
                    }
                }
                ManifestEndpointLookup::Ambiguous(scopes) => {
                    hard_stop = true;
                    let joined = scopes.join(", ");
                    reasons.push(format!(
                        "multiple MCP profiles declared for '{scope}' ({joined}); specify --mcp-profile / --mcp-protocol-version or a full scoped target"
                    ));
                    events.push(ObservationEvent {
                        code: ObservationEventCode::Incomparable,
                        scope: scope.to_string(),
                        field_or_tool: "manifest.endpoints".to_string(),
                        compared_to: ComparisonBase::PublisherManifest,
                        before: Some(scope.to_string()),
                        after: Some(joined),
                        first_seen_at: Some(evaluated_at.clone()),
                    });
                }
                ManifestEndpointLookup::ProfileScopeMismatch {
                    approved_scope_key,
                    manifest_scope_key,
                } => {
                    hard_stop = true;
                    reasons.push(
                        "approved MCP profile scope does not match selected manifest profile"
                            .to_string(),
                    );
                    events.push(ObservationEvent {
                        code: ObservationEventCode::Incomparable,
                        scope: scope.to_string(),
                        field_or_tool: "mcp.scope_key".to_string(),
                        compared_to: ComparisonBase::BuyerApproved,
                        before: Some(approved_scope_key),
                        after: Some(manifest_scope_key),
                        first_seen_at: Some(evaluated_at.clone()),
                    });
                }
                ManifestEndpointLookup::NotDeclared => {
                    if scope != "unknown" {
                        hard_stop = true;
                        reasons.push(format!("scope '{scope}' is not declared in verified publisher manifest"));
                        events.push(ObservationEvent {
                            code: ObservationEventCode::ManifestMismatch,
                            scope: scope.to_string(),
                            field_or_tool: "manifest.endpoints".to_string(),
                            compared_to: ComparisonBase::PublisherManifest,
                            before: Some(scope.to_string()),
                            after: Some("missing_endpoint".to_string()),
                            first_seen_at: Some(evaluated_at.clone()),
                        });
                    }
                }
            }
        }

        if let Some(approved) = buyer_approved {
            if approved_scope_ok {
                let mut compared_any = false;
                if let Some(ref ax) = approved.x402 {
                    if let Some(ref ox) = subject.observed_x402 {
                        compared_any = true;
                        let x_diffs = diff_x402_profiles(
                            scope,
                            ComparisonBase::BuyerApproved,
                            ax,
                            ox,
                            Some(&subject.checked_at),
                        );
                        for d in x_diffs {
                            if d.code == ObservationEventCode::PayeeChanged {
                                hard_stop = true;
                                reasons.push(format!("payee changed on {}", d.field_or_tool));
                            } else {
                                needs_review = true;
                                reasons.push(format!("x402 terms changed ({})", d.code.as_str()));
                            }
                            events.push(d);
                        }
                    } else {
                        match completeness.get("x402").copied().unwrap_or(ProfileCompleteness::Unavailable) {
                            ProfileCompleteness::Unavailable => {
                                needs_retry = true;
                                reasons.push("expected x402 profile is unavailable".to_string());
                            }
                            _ => {
                                needs_review = true;
                                reasons.push("expected x402 profile was not observed".to_string());
                            }
                        }
                    }
                } else if subject.observed_x402.is_some() {
                    reasons.push("observed x402 payment profile is not in local buyer-approved baseline".to_string());
                    if policy.allow_first_contact_go_small {
                        needs_review = true;
                    } else {
                        hard_stop = true;
                    }
                }

                if let Some(ref am) = approved.mcp {
                    let comp = completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
                    if let Some(ref om) = subject.observed_mcp {
                        let (_, ap, av) = parse_mcp_scope_key_tags(&am.scope_key);
                        let (_, op, ov) = parse_mcp_scope_key_tags(&om.scope_key);
                        let explicit_profile_conflict = am.scope_key != om.scope_key
                            && ((am.scope_key.contains('|') && om.scope_key.contains('|'))
                                || ap != op
                                || (av != "default" && ov != "default" && av != ov));
                        if explicit_profile_conflict {
                            hard_stop = true;
                            reasons.push(
                                "observed MCP profile scope does not match approved MCP profile"
                                    .to_string(),
                            );
                            events.push(ObservationEvent {
                                code: ObservationEventCode::Incomparable,
                                scope: scope.to_string(),
                                field_or_tool: "mcp.scope_key".to_string(),
                                compared_to: ComparisonBase::BuyerApproved,
                                before: Some(am.scope_key.clone()),
                                after: Some(om.scope_key.clone()),
                                first_seen_at: Some(evaluated_at.clone()),
                            });
                        } else {
                            compared_any = true;
                            let m_diffs = diff_mcp_profiles(
                                scope,
                                ComparisonBase::BuyerApproved,
                                am,
                                om,
                                comp,
                                Some(&subject.checked_at),
                            );
                            for d in m_diffs {
                                match d.code {
                                    ObservationEventCode::ToolDefinitionChanged
                                    | ObservationEventCode::ToolAdded
                                    | ObservationEventCode::ToolRemoved => {
                                        needs_review = true;
                                        reasons.push(format!("MCP tool change ({}): {}", d.code.as_str(), d.field_or_tool));
                                    }
                                    ObservationEventCode::CatalogIncomplete if policy.require_complete_mcp => {
                                        needs_review = true;
                                        reasons.push("MCP catalog scan is incomplete".to_string());
                                    }
                                    _ => {}
                                }
                                events.push(d);
                            }
                        }
                    } else {
                        match comp {
                            ProfileCompleteness::Unavailable => {
                                needs_retry = true;
                                reasons.push("expected MCP catalog is unavailable".to_string());
                            }
                            ProfileCompleteness::Incomplete => {
                                needs_review = true;
                                reasons.push("MCP catalog scan is incomplete".to_string());
                            }
                            _ => {
                                needs_review = true;
                                reasons.push("expected MCP catalog was not observed".to_string());
                            }
                        }
                    }
                } else if subject.observed_mcp.is_some() {
                    reasons.push("observed MCP profile is not in local buyer-approved baseline".to_string());
                    if policy.allow_first_contact_go_small {
                        needs_review = true;
                    } else {
                        hard_stop = true;
                    }
                }

                baseline_compared = compared_any;
            }
        } else {
            // First contact: NEVER auto-allow, even if multiple observers agree!
            if !policy.allow_first_contact_go_small {
                hard_stop = true;
                reasons.push("first contact with no local buyer-approved baseline".to_string());
            } else {
                needs_review = true;
                reasons.push("first contact: no local buyer-approved baseline yet".to_string());
            }
        }
    } else if !needs_retry {
        // Never allow on manifest-only input without live probe or verified observer evidence!
        hard_stop = true;
        reasons.push("no live probe or verified observer evidence available".to_string());
        if !events.iter().any(|e| e.code == ObservationEventCode::NoHistory) {
            events.push(ObservationEvent {
                code: ObservationEventCode::NoHistory,
                scope: scope.to_string(),
                field_or_tool: "evidence".to_string(),
                compared_to: ComparisonBase::ObserverPrev,
                before: None,
                after: Some("no_observation".to_string()),
                first_seen_at: Some(evaluated_at.clone()),
            });
        }
    }

    // Event-level safety escalations (historical `ObserverPrev` events do not block once
    // the local buyer has explicitly approved the current matching state in `buyer_approved`).
    for ev in &events {
        let is_current_baseline =
            ev.compared_to != ComparisonBase::ObserverPrev || buyer_approved.is_none();
        match ev.code {
            ObservationEventCode::PayeeChanged | ObservationEventCode::ManifestMismatch
                if is_current_baseline =>
            {
                if !hard_stop {
                    hard_stop = true;
                    reasons.push(format!("{} on {}", ev.code.as_str(), ev.field_or_tool));
                }
            }
            ObservationEventCode::CatalogIncomplete => {
                if policy.require_complete_mcp && !needs_review && !hard_stop {
                    needs_review = true;
                    reasons.push("MCP catalog scan is incomplete".to_string());
                }
            }
            ObservationEventCode::ToolDefinitionChanged
            | ObservationEventCode::ToolAdded
            | ObservationEventCode::ToolRemoved
            | ObservationEventCode::PriceChanged
                if is_current_baseline && !needs_review && !hard_stop =>
            {
                needs_review = true;
                reasons.push(format!("{} on {}", ev.code.as_str(), ev.field_or_tool));
            }
            _ => {}
        }
    }

    // Deduplicate reasons while preserving order
    let mut seen_r = BTreeSet::new();
    reasons.retain(|r| seen_r.insert(r.clone()));

    let decision = if hard_stop {
        BuyerDecision::Stop
    } else if needs_retry {
        BuyerDecision::Retry
    } else if needs_review {
        BuyerDecision::GoSmall
    } else {
        BuyerDecision::Allow
    };

    BuyerVerificationReport {
        schema: BUYER_REPORT_SCHEMA.to_string(),
        scope: scope.to_string(),
        evaluated_at,
        evaluated_s: now_s,
        decision,
        reasons,
        manifest_status,
        manifest_revision: manifest_valid_ref.map(|m| m.manifest.revision),
        manifest_digest: manifest_valid_ref.map(|m| m.manifest_digest.clone()),
        completeness,
        observer_summaries,
        discrepancies,
        events,
        baseline_compared,
    }
}

fn event_label_ru(code: ObservationEventCode) -> &'static str {
    match code {
        ObservationEventCode::PayeeChanged => "Смена получателя платежа",
        ObservationEventCode::PriceChanged => "Изменение цены",
        ObservationEventCode::ToolDefinitionChanged => "Изменение описания инструмента",
        ObservationEventCode::ToolAdded => "Добавлен инструмент",
        ObservationEventCode::ToolRemoved => "Удалён инструмент",
        ObservationEventCode::ManifestMismatch => "Расхождение с манифестом",
        ObservationEventCode::ObservationStale => "Устаревшее наблюдение",
        ObservationEventCode::CatalogIncomplete => "Неполный каталог инструментов",
        ObservationEventCode::NoHistory => "Нет истории наблюдений",
        ObservationEventCode::Incomparable => "Несравнимые данные",
    }
}

fn localize_reason_ru(reason: &str) -> String {
    match reason {
        "first contact with no local buyer-approved baseline" => {
            "Первый контакт: нет локальной одобренной базы".to_string()
        }
        "first contact: no local buyer-approved baseline yet" => {
            "Первый контакт: локальная одобренная база ещё не сохранена".to_string()
        }
        "no live probe or verified observer evidence available" => {
            "Нет живой проверки или подтверждённых наблюдений (одного манифеста недостаточно)"
                .to_string()
        }
        "conflicting observations across independent sources" => {
            "Расхождение наблюдений между независимыми источниками".to_string()
        }
        "all verified observations are stale or outside clock-skew tolerance" => {
            "Все проверенные наблюдения устарели или вышли за допуск рассинхрона часов".to_string()
        }
        "expected x402 profile is unavailable" => "Ожидаемый профиль x402 недоступен".to_string(),
        "expected x402 profile was not observed" => {
            "Ожидаемый профиль x402 не был получен".to_string()
        }
        "expected MCP catalog is unavailable" => "Ожидаемый каталог MCP недоступен".to_string(),
        "expected MCP catalog was not observed" => {
            "Ожидаемый каталог MCP не был получен".to_string()
        }
        "MCP catalog scan is incomplete" => "Скан каталога инструментов MCP неполон".to_string(),
        "observed x402 payment profile is not in local buyer-approved baseline" => {
            "Обнаруженный профиль оплаты x402 отсутствует в локальной одобренной базе".to_string()
        }
        "observed MCP profile is not in local buyer-approved baseline" => {
            "Обнаруженный профиль MCP отсутствует в локальной одобренной базе".to_string()
        }
        "live/observed x402 terms do not match verified publisher manifest" => {
            "Фактические условия x402 не совпадают с проверенным манифестом издателя".to_string()
        }
        "live/observed MCP catalog does not match verified publisher manifest" => {
            "Фактический каталог MCP не совпадает с проверенным манифестом издателя".to_string()
        }
        "approved MCP profile scope does not match selected manifest profile" => {
            "Одобренный профиль MCP не совпадает с выбранным профилем манифеста".to_string()
        }
        "observed MCP profile scope does not match approved MCP profile" => {
            "Обнаруженный профиль MCP не совпадает с одобренным профилем MCP".to_string()
        }
        other => other.to_string(),
    }
}

/// Render a localized (`"en"` or `"ru"`) concise human-readable summary strictly from
/// verified facts in `BuyerVerificationReport` (kept outside any signed JSON).
pub fn render_human_summary(report: &BuyerVerificationReport, lang: &str) -> String {
    let ru = lang.eq_ignore_ascii_case("ru");
    let tag = match report.decision {
        BuyerDecision::Allow => "[ALLOW]",
        BuyerDecision::GoSmall => "[GO_SMALL]",
        BuyerDecision::Retry => "[RETRY]",
        BuyerDecision::Stop => "[STOP]",
    };
    let mut lines = Vec::new();
    let manifest_label = if ru {
        match report.manifest_status.as_str() {
            "verified" => "проверен",
            "missing" => "отсутствует",
            other => other,
        }
    } else {
        report.manifest_status.as_str()
    };
    lines.push(format!(
        "{tag} {} ({}={manifest_label}{})",
        report.scope,
        if ru { "манифест" } else { "manifest" },
        report
            .manifest_revision
            .map(|r| format!(", rev={r}"))
            .unwrap_or_default()
    ));

    for ev in &report.events {
        let change_str = match (&ev.before, &ev.after) {
            (Some(b), Some(a)) => format!("{b} -> {a}"),
            (None, Some(a)) => a.clone(),
            (Some(b), None) => {
                if ru {
                    format!("{b} -> удалён")
                } else {
                    format!("{b} -> removed")
                }
            }
            (None, None) => String::new(),
        };
        let seen = ev
            .first_seen_at
            .as_deref()
            .map(|ts| {
                if ru {
                    format!(", впервые замечено: {ts}")
                } else {
                    format!(", first seen: {ts}")
                }
            })
            .unwrap_or_default();
        if ru {
            lines.push(format!(
                "  - {} [{}] ({}: {change_str}){seen}",
                event_label_ru(ev.code),
                ev.code.as_str(),
                ev.field_or_tool
            ));
        } else {
            lines.push(format!(
                "  - {} ({}: {change_str}){seen}",
                ev.code.as_str(),
                ev.field_or_tool
            ));
        }
    }

    for disc in &report.discrepancies {
        lines.push(if ru {
            format!("  - Расхождение источников: {disc}")
        } else {
            format!("  - Source discrepancy: {disc}")
        });
    }

    if report.decision != BuyerDecision::Allow {
        for r in &report.reasons {
            lines.push(if ru {
                format!("  - Причина: {}", localize_reason_ru(r))
            } else {
                format!("  - Reason: {r}")
            });
        }
    }

    if !report.baseline_compared {
        lines.push(if ru {
            "  Нет сохранённой локальной одобренной базы для сравнения.".to_string()
        } else {
            "  No prior local approved baseline to compare against.".to_string()
        });
        return lines.join("\n");
    }

    let x402_complete = report.completeness.get("x402") == Some(&ProfileCompleteness::Complete);
    let mcp_complete = report.completeness.get("mcp") == Some(&ProfileCompleteness::Complete);
    let has_x402_change = report.events.iter().any(|e| {
        matches!(e.code, ObservationEventCode::PayeeChanged | ObservationEventCode::PriceChanged)
    });
    let has_mcp_change = report.events.iter().any(|e| {
        matches!(
            e.code,
            ObservationEventCode::ToolDefinitionChanged
                | ObservationEventCode::ToolAdded
                | ObservationEventCode::ToolRemoved
                | ObservationEventCode::CatalogIncomplete
        )
    });

    if x402_complete && !has_x402_change && mcp_complete && !has_mcp_change {
        lines.push(if ru {
            "  Цена и полный каталог инструментов без изменений.".to_string()
        } else {
            "  Price and full tool catalog unchanged.".to_string()
        });
    } else if mcp_complete && !has_mcp_change && !report.completeness.contains_key("x402") {
        lines.push(if ru {
            "  Полный каталог инструментов без изменений.".to_string()
        } else {
            "  Full tool catalog unchanged.".to_string()
        });
    } else if x402_complete && !has_x402_change && !report.completeness.contains_key("mcp") {
        lines.push(if ru {
            "  Условия оплаты x402 без изменений.".to_string()
        } else {
            "  x402 payment terms unchanged.".to_string()
        });
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        parse_signing_key_hex, publisher_key_from_signing, sign_publisher_manifest,
        sign_verifier_observation, KeyStatus, ManifestEndpointEntry, PublisherManifest,
        PUBLISHER_MANIFEST_SCHEMA,
    };
    use crate::web_bot_auth::base64_std_encode;

    fn sample_x402(pay_to: &str, amount: &str) -> X402ManifestProfile {
        let mut offers = BTreeMap::new();
        offers.insert(
            "main".to_string(),
            CanonicalX402Offer {
                scheme: "exact".to_string(),
                network: "eip155:8453".to_string(),
                asset: "USDC".to_string(),
                amount: amount.to_string(),
                pay_to: pay_to.to_string(),
                max_timeout_seconds: 60,
                resource: "https://api.example.com/mcp".to_string(),
            },
        );
        build_x402_profile_from_offers(offers)
    }

    fn sample_mcp(desc: &str) -> McpManifestProfile {
        let tool = serde_json::json!({
            "name": "search",
            "description": desc,
            "inputSchema": {"type": "object"}
        });
        let (p, c) = assemble_mcp_tools_list_pages(
            &[serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"tools":[tool]}})],
            "/mcp",
            &["2026-07-28".to_string()],
            false,
        );
        assert_eq!(c, ProfileCompleteness::Complete);
        p.unwrap()
    }

    #[test]
    fn parses_x402_header_and_paginated_mcp_completeness() {
        let raw = serde_json::json!({
            "x402Version": 2,
            "resource": {"url": "https://api.example.com/mcp"},
            "accepts": [{
                "scheme": "exact",
                "network": "base",
                "asset": "USDC",
                "amount": "50000",
                "payTo": "0xabc",
                "maxTimeoutSeconds": 60
            }]
        });
        let b64 = base64_std_encode(raw.to_string().as_bytes());
        let prof = parse_x402_challenge(Some(&b64), b"").unwrap();
        assert_eq!(prof.offers["main"].network, "eip155:8453");
        assert_eq!(prof.offers["main"].amount, "50000");

        let incomplete_page = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{"name": "a", "description": "d", "inputSchema": {"type": "object"}}],
                "nextCursor": "page-2"
            }
        });
        let (_, comp) = assemble_mcp_tools_list_pages(&[incomplete_page], "/mcp", &[], false);
        assert_eq!(comp, ProfileCompleteness::Incomplete);
    }

    #[test]
    fn payee_change_deduplicates_challenge_sha_and_all_five_policy_scenarios_work() {
        let scope = "POST https://api.example.com/mcp";
        let now = 1_767_005_000u64;
        let pub_sk = parse_signing_key_hex("1111111111111111111111111111111111111111111111111111111111111111").unwrap();
        let pub_pk = publisher_key_from_signing(&pub_sk, Some("pk-1"), KeyStatus::Active, now - 100);
        let dir_a_sk = parse_signing_key_hex("2222222222222222222222222222222222222222222222222222222222222222").unwrap();
        let dir_a_pk = publisher_key_from_signing(&dir_a_sk, Some("da-1"), KeyStatus::Active, now - 100);
        let dir_b_sk = parse_signing_key_hex("3333333333333333333333333333333333333333333333333333333333333333").unwrap();
        let dir_b_pk = publisher_key_from_signing(&dir_b_sk, Some("db-1"), KeyStatus::Active, now - 100);

        let mut policy = BuyerPolicyCfg::default();
        policy.trusted_observers.insert("dir-a".into(), dir_a_pk.public_hex.clone());
        policy.trusted_observers.insert("dir-b".into(), dir_b_pk.public_hex.clone());

        let x_old = sample_x402("0xold", "50000");
        let x_new = sample_x402("0xnew", "50000");
        let m_v1 = sample_mcp("Search v1");
        let m_v2 = sample_mcp("Search v2");

        // Deduplication check: payee change yields ONLY PayeeChanged, NOT redundant challenge_sha256 event
        let x_diffs = diff_x402_profiles(scope, ComparisonBase::ObserverPrev, &x_old, &x_new, Some("2025-12-29T10:00:00Z"));
        assert_eq!(x_diffs.len(), 1);
        assert_eq!(x_diffs[0].code, ObservationEventCode::PayeeChanged);

        let approved = BuyerApprovedState {
            scope: scope.into(),
            approved_at: format_rfc3339_utc(now - 50),
            approved_s: now - 50,
            manifest_revision: Some(1),
            manifest_digest: None,
            x402: Some(x_old.clone()),
            mcp: Some(m_v1.clone()),
        };

        let make_obs = |id: &str, sk: &ed25519_dalek::SigningKey, kid: &str, ts: u64, x: X402ManifestProfile, m: McpManifestProfile, mc: ProfileCompleteness| {
            let mut comp = BTreeMap::new();
            comp.insert("x402".into(), ProfileCompleteness::Complete);
            comp.insert("mcp".into(), mc);
            sign_verifier_observation(
                build_observation(id, kid, scope, ts, Some(x), Some(m), comp, None, None),
                sk,
                kid,
            )
        };

        // 1) Payee changed -> STOP & summary mentions PAYEE_CHANGED
        let obs_payee = make_obs("dir-a", &dir_a_sk, "da-1", now, x_new.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let rep1 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_payee], None, Some(&approved));
        assert_eq!(rep1.decision, BuyerDecision::Stop);
        let txt1 = render_human_summary(&rep1, "ru");
        assert!(txt1.contains("PAYEE_CHANGED"));

        // 2) Incomplete MCP catalog -> GO_SMALL, never claims full catalog unchanged
        let obs_inc = make_obs("dir-a", &dir_a_sk, "da-1", now, x_old.clone(), m_v1.clone(), ProfileCompleteness::Incomplete);
        let rep2 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_inc], None, Some(&approved));
        assert_eq!(rep2.decision, BuyerDecision::GoSmall);
        let txt2 = render_human_summary(&rep2, "en");
        assert!(!txt2.contains("full tool catalog unchanged"));

        // 3a) Stale observation -> RETRY
        let obs_stale = make_obs("dir-a", &dir_a_sk, "da-1", now - 7200, x_old.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let rep3a = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_stale], None, Some(&approved));
        assert_eq!(rep3a.decision, BuyerDecision::Retry);

        // 3b) Conflicting dir-a vs dir-b -> STOP with explicit discrepancy
        let obs_a = make_obs("dir-a", &dir_a_sk, "da-1", now, x_old.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let obs_b = make_obs("dir-b", &dir_b_sk, "db-1", now, x_new.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let rep3b = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_a, obs_b], None, Some(&approved));
        assert_eq!(rep3b.decision, BuyerDecision::Stop);
        assert!(!rep3b.discrepancies.is_empty());

        // 4) First contact (even with unanimous dir-a & dir-b) -> NEVER Allow!
        let obs_a_ok = make_obs("dir-a", &dir_a_sk, "da-1", now, x_old.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let obs_b_ok = make_obs("dir-b", &dir_b_sk, "db-1", now, x_old.clone(), m_v1.clone(), ProfileCompleteness::Complete);
        let rep4 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_a_ok, obs_b_ok], None, None);
        assert_eq!(rep4.decision, BuyerDecision::Stop);

        // 5) Legitimate newer signed manifest revision (m_v2) -> GoSmall before buyer approves, Allow after
        let m_rev2 = sign_publisher_manifest(
            PublisherManifest {
                schema: PUBLISHER_MANIFEST_SCHEMA.into(),
                origin: "https://api.example.com".into(),
                revision: 2,
                updated_at: format_rfc3339_utc(now),
                updated_s: now,
                profiles: vec!["mcp".into(), "x402".into()],
                prev_manifest_digest: None,
                endpoints: vec![ManifestEndpointEntry {
                    scope: scope.into(),
                    method: "POST".into(),
                    route: "/mcp".into(),
                    profiles: vec!["mcp".into(), "x402".into()],
                    x402: Some(x_old.clone()),
                    mcp: Some(m_v2.clone()),
                }],
            },
            &pub_sk,
            "pk-1",
        );
        let obs_v2 = make_obs("dir-a", &dir_a_sk, "da-1", now, x_old.clone(), m_v2.clone(), ProfileCompleteness::Complete);
        let rep5a = evaluate_buyer_policy(scope, now, &policy, Some(&m_rev2), Some(std::slice::from_ref(&pub_pk)), Some("https://api.example.com"), std::slice::from_ref(&obs_v2), None, Some(&approved));
        assert_eq!(rep5a.decision, BuyerDecision::GoSmall);

        let approved_v2 = BuyerApprovedState {
            mcp: Some(m_v2),
            manifest_revision: Some(2),
            manifest_digest: Some(m_rev2.manifest_digest.clone()),
            ..approved
        };
        let rep5b = evaluate_buyer_policy(scope, now, &policy, Some(&m_rev2), Some(&[pub_pk]), Some("https://api.example.com"), &[obs_v2], None, Some(&approved_v2));
        assert_eq!(rep5b.decision, BuyerDecision::Allow);
        assert!(render_human_summary(&rep5b, "en").contains("Price and full tool catalog unchanged"));
    }

    #[test]
    fn enforces_manifest_only_scope_profile_coverage_order_skew_rollback_and_multi_offer() {
        let scope = "GET https://api.example.com/data";
        let now = 1_767_005_000u64;
        let pub_sk = parse_signing_key_hex(&"11".repeat(32)).unwrap();
        let pub_pk = publisher_key_from_signing(&pub_sk, Some("pk-1"), KeyStatus::Active, now - 100);
        let sk_a = parse_signing_key_hex(&"22".repeat(32)).unwrap();
        let pk_a = publisher_key_from_signing(&sk_a, Some("a"), KeyStatus::Active, now - 100);
        let sk_b = parse_signing_key_hex(&"33".repeat(32)).unwrap();
        let pk_b = publisher_key_from_signing(&sk_b, Some("b"), KeyStatus::Active, now - 100);
        let sk_c = parse_signing_key_hex(&"44".repeat(32)).unwrap();
        let pk_c = publisher_key_from_signing(&sk_c, Some("c"), KeyStatus::Active, now - 100);

        let mut policy = BuyerPolicyCfg::default();
        policy.trusted_observers.insert("a".into(), pk_a.public_hex.clone());
        policy.trusted_observers.insert("b".into(), pk_b.public_hex.clone());
        policy.trusted_observers.insert("c".into(), pk_c.public_hex.clone());

        let x_old = sample_x402("0xold", "50000");
        let x_new = sample_x402("0xnew", "50000");
        let m_v1 = sample_mcp("Search v1");

        let make_m = |rev: u64| {
            sign_publisher_manifest(
                PublisherManifest {
                    schema: PUBLISHER_MANIFEST_SCHEMA.into(),
                    origin: "https://api.example.com".into(),
                    revision: rev,
                    updated_at: format_rfc3339_utc(now),
                    updated_s: now,
                    profiles: vec!["x402".into()],
                    prev_manifest_digest: None,
                    endpoints: vec![ManifestEndpointEntry {
                        scope: scope.into(),
                        method: "GET".into(),
                        route: "/data".into(),
                        profiles: vec!["x402".into()],
                        x402: Some(x_old.clone()),
                        mcp: None,
                    }],
                },
                &pub_sk,
                "pk-1",
            )
        };
        let man1 = make_m(1);
        let man2 = make_m(2);

        // 1) Manifest alone without live/observer evidence -> Stop (never Allow)
        let r_man_only = evaluate_buyer_policy(
            scope,
            now,
            &policy,
            Some(&man1),
            Some(std::slice::from_ref(&pub_pk)),
            Some("https://api.example.com"),
            &[],
            None,
            None,
        );
        assert_eq!(r_man_only.decision, BuyerDecision::Stop);
        assert!(!r_man_only.baseline_compared);
        assert!(!render_human_summary(&r_man_only, "ru").contains("без изменений"));

        // 2) Order-independent 3-observer comparison (blank, normal, changed) & live vs dir conflict
        let obs_blank = sign_verifier_observation(
            build_observation(
                "c",
                "c",
                scope,
                now,
                None,
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Unavailable)]),
                None,
                None,
            ),
            &sk_c,
            "c",
        );
        let obs_a = sign_verifier_observation(
            build_observation(
                "a",
                "a",
                scope,
                now,
                Some(x_old.clone()),
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
                None,
                None,
            ),
            &sk_a,
            "a",
        );
        let obs_b = sign_verifier_observation(
            build_observation(
                "b",
                "b",
                scope,
                now,
                Some(x_new.clone()),
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
                None,
                None,
            ),
            &sk_b,
            "b",
        );
        let approved = BuyerApprovedState {
            scope: scope.into(),
            approved_at: format_rfc3339_utc(now - 30),
            approved_s: now - 30,
            manifest_revision: None,
            manifest_digest: None,
            x402: Some(x_old.clone()),
            mcp: None,
        };
        let p1 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_blank.clone(), obs_a.clone(), obs_b.clone()], None, Some(&approved));
        let p2 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_a.clone(), obs_b.clone(), obs_blank], None, Some(&approved));
        assert_eq!(p1.decision, BuyerDecision::Stop);
        assert_eq!(p2.decision, BuyerDecision::Stop);
        assert!(!p1.discrepancies.is_empty());
        assert_eq!(p1.discrepancies, p2.discrepancies);

        let live_ok = build_observation(
            "local",
            "local",
            scope,
            now,
            Some(x_old.clone()),
            None,
            BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
            None,
            None,
        );
        let r_live_vs_dir = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_b], Some(&live_ok), Some(&approved));
        assert_eq!(r_live_vs_dir.decision, BuyerDecision::Stop);
        assert!(!r_live_vs_dir.discrepancies.is_empty());

        // 3) Future observer timestamp beyond max_clock_skew_s -> Retry; within skew -> Allow
        let obs_future = sign_verifier_observation(
            build_observation(
                "a",
                "a",
                scope,
                now + 86_400,
                Some(x_old.clone()),
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
                None,
                None,
            ),
            &sk_a,
            "a",
        );
        let r_future = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_future], None, Some(&approved));
        assert_eq!(r_future.decision, BuyerDecision::Retry);

        let obs_small_skew = sign_verifier_observation(
            build_observation(
                "a",
                "a",
                scope,
                now + 30,
                Some(x_old.clone()),
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
                None,
                None,
            ),
            &sk_a,
            "a",
        );
        let r_skew_ok = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_small_skew], None, Some(&approved));
        assert_eq!(r_skew_ok.decision, BuyerDecision::Allow);

        // 4) Scope mismatch & unapproved profile coverage
        let obs_other_scope = sign_verifier_observation(
            build_observation(
                "a",
                "a",
                "GET https://api.example.com/other",
                now,
                Some(x_old.clone()),
                None,
                BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
                None,
                None,
            ),
            &sk_a,
            "a",
        );
        let r_bad_scope = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[obs_other_scope], None, Some(&approved));
        assert_eq!(r_bad_scope.decision, BuyerDecision::Stop);
        assert!(r_bad_scope.events.iter().any(|e| e.code == ObservationEventCode::Incomparable));

        let mcp_only_approved = BuyerApprovedState {
            scope: scope.into(),
            approved_at: format_rfc3339_utc(now - 30),
            approved_s: now - 30,
            manifest_revision: None,
            manifest_digest: None,
            x402: None,
            mcp: Some(m_v1.clone()),
        };
        let live_both = build_observation(
            "local",
            "local",
            scope,
            now,
            Some(x_old.clone()),
            Some(m_v1),
            BTreeMap::from([
                ("x402".into(), ProfileCompleteness::Complete),
                ("mcp".into(), ProfileCompleteness::Complete),
            ]),
            None,
            None,
        );
        let r_unapproved_x402 = evaluate_buyer_policy(scope, now, &policy, None, None, None, &[], Some(&live_both), Some(&mcp_only_approved));
        assert_eq!(r_unapproved_x402.decision, BuyerDecision::Stop);

        // 5) Manifest revision rollback (approved rev 2, supplied rev 1 with identical terms) -> Stop
        let approved_rev2 = BuyerApprovedState {
            manifest_revision: Some(2),
            manifest_digest: Some(man2.manifest_digest.clone()),
            ..approved
        };
        let live_rev1 = build_observation(
            "local",
            "local",
            scope,
            now,
            Some(x_old),
            None,
            BTreeMap::from([("x402".into(), ProfileCompleteness::Complete)]),
            Some(&man1),
            None,
        );
        let r_rollback = evaluate_buyer_policy(
            scope,
            now,
            &policy,
            Some(&man1),
            Some(&[pub_pk]),
            Some("https://api.example.com"),
            &[],
            Some(&live_rev1),
            Some(&approved_rev2),
        );
        assert_eq!(r_rollback.decision, BuyerDecision::Stop);
        assert!(r_rollback.events.iter().any(|e| e.code == ObservationEventCode::ManifestMismatch));

        // 6) Reordered multi-offer x402 accepts yields zero diffs; duplicate key rejected
        let off_a = serde_json::json!({"scheme":"exact","network":"eip155:8453","asset":"USDC","payTo":"0x11","amount":"50000"});
        let off_b = serde_json::json!({"scheme":"exact","network":"eip155:1","asset":"USDC","payTo":"0x22","amount":"50000"});
        let p_ab = parse_x402_challenge(
            None,
            serde_json::json!({"x402Version":2,"accepts":[off_a, off_b]}).to_string().as_bytes(),
        )
        .unwrap();
        let p_ba = parse_x402_challenge(
            None,
            serde_json::json!({"x402Version":2,"accepts":[off_b, off_a]}).to_string().as_bytes(),
        )
        .unwrap();
        assert_eq!(p_ab.challenge_sha256, p_ba.challenge_sha256);
        assert!(diff_x402_profiles(scope, ComparisonBase::ObserverPrev, &p_ab, &p_ba, None).is_empty());
        assert!(parse_x402_challenge(
            None,
            serde_json::json!({"x402Version":2,"accepts":[off_a, off_a]}).to_string().as_bytes(),
        )
        .is_err());

        // 7) MCP result: {} without tools array -> Incomplete; explicit tools: [] -> Complete
        let (p_miss, c_miss) = assemble_mcp_tools_list_pages(
            &[serde_json::json!({"jsonrpc":"2.0","id":1,"result":{}})],
            "/mcp",
            &[],
            false,
        );
        assert!(p_miss.is_none());
        assert_eq!(c_miss, ProfileCompleteness::Incomplete);

        let (p_empty, c_empty) = assemble_mcp_tools_list_pages(
            &[serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"tools":[]}})],
            "/mcp",
            &[],
            false,
        );
        assert!(p_empty.is_some());
        assert_eq!(c_empty, ProfileCompleteness::Complete);
    }

    #[test]
    fn mcp_profile_identity_disambiguation_and_no_approval_transfer() {
        let now = 1_767_005_000u64;
        let pub_sk = parse_signing_key_hex(&"11".repeat(32)).unwrap();
        let pub_pk = publisher_key_from_signing(&pub_sk, Some("pk-1"), KeyStatus::Active, now - 10);
        let mk_mcp = |scope_key: &str, tool_name: &str| {
            let mut tools = BTreeMap::new();
            tools.insert(tool_name.to_string(), "b".repeat(64));
            let snap = crate::mcp::McpCatalogSnapshot {
                schema_version: 2,
                version: 1,
                catalog_sha256: crate::mcp::hash_catalog_canonical(&tools),
                tools_v1: BTreeMap::new(),
                tools_v2: tools,
                observed_s: now,
            };
            build_mcp_profile(scope_key, &snap, &["2025-06-18".into()])
        };
        let pub_prof = mk_mcp("/mcp|p=public|v=2025-06-18", "public_search");
        let staff_prof = mk_mcp("/mcp|p=staff|v=2025-06-18", "staff_search");

        let mk_manifest = |rev: u64, profiles: Vec<&McpManifestProfile>| {
            sign_publisher_manifest(
                PublisherManifest {
                    schema: PUBLISHER_MANIFEST_SCHEMA.into(),
                    origin: "https://api.example.com".into(),
                    revision: rev,
                    updated_at: format_rfc3339_utc(now),
                    updated_s: now,
                    profiles: vec!["mcp".into()],
                    prev_manifest_digest: None,
                    endpoints: profiles
                        .into_iter()
                        .map(|mp| ManifestEndpointEntry {
                            scope: format!("POST https://api.example.com{}", mp.scope_key),
                            method: "POST".into(),
                            route: "/mcp".into(),
                            profiles: vec!["mcp".into()],
                            x402: None,
                            mcp: Some(mp.clone()),
                        })
                        .collect(),
                },
                &pub_sk,
                "pk-1",
            )
        };

        let m_one = mk_manifest(1, vec![&pub_prof]);
        let m_two = mk_manifest(2, vec![&pub_prof, &staff_prof]);
        let m_staff_only = mk_manifest(3, vec![&staff_prof]);

        // 1) Explicit scoped target & selector stays Allow across 1 -> 2 -> 1
        let pub_scope = canonical_mcp_target_scope(
            "https://api.example.com",
            "/mcp",
            Some("public"),
            Some("2025-06-18"),
        );
        assert_eq!(pub_scope, "POST https://api.example.com/mcp|p=public|v=2025-06-18");
        let approved_pub = BuyerApprovedState {
            scope: pub_scope.clone(),
            approved_at: format_rfc3339_utc(now),
            approved_s: now,
            manifest_revision: None,
            manifest_digest: None,
            x402: None,
            mcp: Some(pub_prof.clone()),
        };
        let obs_one = build_observation(
            "local",
            "local",
            &pub_scope,
            now,
            None,
            Some(pub_prof.clone()),
            BTreeMap::from([("mcp".into(), ProfileCompleteness::Complete)]),
            Some(&m_one),
            None,
        );
        let obs_two = build_observation(
            "local",
            "local",
            &pub_scope,
            now,
            None,
            Some(pub_prof.clone()),
            BTreeMap::from([("mcp".into(), ProfileCompleteness::Complete)]),
            Some(&m_two),
            None,
        );
        let pol_pub = BuyerPolicyCfg {
            mcp_profile: Some("public".into()),
            mcp_protocol_version: Some("2025-06-18".into()),
            ..BuyerPolicyCfg::default()
        };
        assert_eq!(
            evaluate_buyer_policy(
                &pub_scope,
                now,
                &pol_pub,
                Some(&m_one),
                Some(std::slice::from_ref(&pub_pk)),
                Some("https://api.example.com"),
                &[],
                Some(&obs_one),
                Some(&approved_pub),
            )
            .decision,
            BuyerDecision::Allow
        );
        assert_eq!(
            evaluate_buyer_policy(
                &pub_scope,
                now,
                &pol_pub,
                Some(&m_two),
                Some(std::slice::from_ref(&pub_pk)),
                Some("https://api.example.com"),
                &[],
                Some(&obs_two),
                Some(&approved_pub),
            )
            .decision,
            BuyerDecision::Allow
        );

        // 2) Plain route scope: 1 profile -> Allow (legacy compat), 2 profiles -> Stop (Ambiguous, NOT "not declared")
        let plain_scope = "POST https://api.example.com/mcp";
        let approved_plain = BuyerApprovedState {
            scope: plain_scope.into(),
            ..approved_pub.clone()
        };
        let obs_plain = build_observation(
            "local",
            "local",
            plain_scope,
            now,
            None,
            Some(pub_prof.clone()),
            BTreeMap::from([("mcp".into(), ProfileCompleteness::Complete)]),
            Some(&m_one),
            None,
        );
        assert_eq!(
            evaluate_buyer_policy(
                plain_scope,
                now,
                &BuyerPolicyCfg::default(),
                Some(&m_one),
                Some(std::slice::from_ref(&pub_pk)),
                Some("https://api.example.com"),
                &[],
                Some(&obs_plain),
                Some(&approved_plain),
            )
            .decision,
            BuyerDecision::Allow
        );
        let obs_plain_two = build_observation(
            "local",
            "local",
            plain_scope,
            now,
            None,
            Some(pub_prof),
            BTreeMap::from([("mcp".into(), ProfileCompleteness::Complete)]),
            Some(&m_two),
            None,
        );
        let r_ambig = evaluate_buyer_policy(
            plain_scope,
            now,
            &BuyerPolicyCfg::default(),
            Some(&m_two),
            Some(std::slice::from_ref(&pub_pk)),
            Some("https://api.example.com"),
            &[],
            Some(&obs_plain_two),
            Some(&approved_plain),
        );
        assert_eq!(r_ambig.decision, BuyerDecision::Stop);
        assert!(r_ambig.events.iter().any(|e| e.code == ObservationEventCode::Incomparable));
        assert!(r_ambig.reasons.iter().all(|s| !s.contains("not declared")));

        // 3) Missing requested profile -> Stop (ManifestMismatch)
        let pol_missing = BuyerPolicyCfg {
            mcp_profile: Some("admin".into()),
            ..BuyerPolicyCfg::default()
        };
        let r_miss = evaluate_buyer_policy(
            plain_scope,
            now,
            &pol_missing,
            Some(&m_two),
            Some(std::slice::from_ref(&pub_pk)),
            Some("https://api.example.com"),
            &[],
            Some(&obs_plain_two),
            Some(&approved_plain),
        );
        assert_eq!(r_miss.decision, BuyerDecision::Stop);
        assert!(r_miss.events.iter().any(|e| e.code == ObservationEventCode::ManifestMismatch));

        // 4) Approval on public must NEVER transfer to staff (even when staff is the sole profile)
        let obs_staff = build_observation(
            "local",
            "local",
            plain_scope,
            now,
            None,
            Some(staff_prof),
            BTreeMap::from([("mcp".into(), ProfileCompleteness::Complete)]),
            Some(&m_staff_only),
            None,
        );
        let r_transfer = evaluate_buyer_policy(
            plain_scope,
            now,
            &BuyerPolicyCfg::default(),
            Some(&m_staff_only),
            Some(&[pub_pk]),
            Some("https://api.example.com"),
            &[],
            Some(&obs_staff),
            Some(&approved_plain),
        );
        assert_eq!(r_transfer.decision, BuyerDecision::Stop);
        assert!(r_transfer.events.iter().any(|e| e.code == ObservationEventCode::Incomparable));
    }
}
