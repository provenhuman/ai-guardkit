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
use crate::mcp::{hash_catalog_canonical, hash_tool_definition_v2, McpCatalogSnapshot};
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
}

impl Default for BuyerPolicyCfg {
    fn default() -> Self {
        Self {
            max_observation_age_s: 3600,
            require_manifest: false,
            require_complete_mcp: true,
            allow_first_contact_go_small: false,
            require_unanimous_observers: true,
            trusted_observers: BTreeMap::new(),
        }
    }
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

        let key = if idx == 0 {
            "main".to_string()
        } else {
            format!("offer_{idx}")
        };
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

    for (idx, page) in pages.iter().enumerate() {
        let Some(res) = page.get("result") else {
            return (None, ProfileCompleteness::Incomplete);
        };
        if let Some(arr) = res.get("tools").and_then(Value::as_array) {
            for tool in arr {
                if let Some(name) = tool.get("name").and_then(Value::as_str) {
                    if !name.trim().is_empty() {
                        tools_v2.insert(name.to_string(), hash_tool_definition_v2(tool));
                    }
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

    let snap = McpCatalogSnapshot {
        schema_version: 2,
        version: 1,
        catalog_sha256: hash_catalog_canonical(&tools_v2),
        tools_v1: BTreeMap::new(),
        tools_v2,
        observed_s: 0,
    };
    let profile = build_mcp_profile(scope_key, &snap, protocol_versions);
    let completeness = if truncated || has_trailing_cursor {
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

    // 2) Compare against verified publisher manifest (when present)
    if let Some(pm) = publisher_manifest {
        let ep_opt = pm.manifest.endpoints.iter().find(|e| e.scope == scope).or_else(|| {
            if pm.manifest.endpoints.len() == 1 {
                pm.manifest.endpoints.first()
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
    let mut valid_any_obs: Vec<&VerifierObservation> = Vec::new();
    for signed in observations {
        let obs = &signed.observation;
        let age_s = now_s.saturating_sub(obs.checked_s);
        let stale = age_s > policy.max_observation_age_s;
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
        valid_any_obs.push(obs);
        if stale {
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

    if let Some(live) = local_live {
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

    // 3) Check cross-observer unanimity across valid observations (never average trust!)
    if valid_any_obs.len() > 1 {
        let first = valid_any_obs[0];
        for other in &valid_any_obs[1..] {
            if let (Some(a), Some(b)) = (&first.observed_x402, &other.observed_x402) {
                if a.pay_to_sha256 != b.pay_to_sha256 {
                    discrepancies.push(format!(
                        "pay_to_sha256 mismatch between '{}' ({}) and '{}' ({})",
                        first.observer_id, first.checked_at, other.observer_id, other.checked_at
                    ));
                } else if a.challenge_sha256 != b.challenge_sha256 {
                    discrepancies.push(format!(
                        "challenge_sha256 mismatch between '{}' ({}) and '{}' ({})",
                        first.observer_id, first.checked_at, other.observer_id, other.checked_at
                    ));
                }
            }
            if let (Some(a), Some(b)) = (&first.observed_mcp, &other.observed_mcp) {
                let comp_a = first.completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
                let comp_b = other.completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
                if comp_a == ProfileCompleteness::Complete
                    && comp_b == ProfileCompleteness::Complete
                    && a.catalog_sha256 != b.catalog_sha256
                {
                    discrepancies.push(format!(
                        "catalog_sha256 mismatch between '{}' ({}) and '{}' ({})",
                        first.observer_id, first.checked_at, other.observer_id, other.checked_at
                    ));
                }
            }
            if first.manifest_digest.is_some()
                && other.manifest_digest.is_some()
                && first.manifest_digest != other.manifest_digest
            {
                discrepancies.push(format!(
                    "manifest_digest mismatch between '{}' ({}) and '{}' ({})",
                    first.observer_id, first.checked_at, other.observer_id, other.checked_at
                ));
            }
        }
    }
    if !discrepancies.is_empty() && policy.require_unanimous_observers {
        hard_stop = true;
        reasons.push("conflicting observations across independent observers".to_string());
    }

    // 4) Determine effective subject observation (prefer local_live, else first fresh valid obs)
    let subject_opt: Option<&VerifierObservation> = local_live
        .or_else(|| valid_fresh_obs.first().copied())
        .or_else(|| valid_any_obs.first().copied());

    // Any stale observer when there is no fresh local live check requires retry
    let any_stale = observer_summaries.iter().any(|s| s.signature_valid && s.stale);
    if !observations.is_empty() && valid_fresh_obs.is_empty() && local_live.is_none() && any_stale {
        needs_retry = true;
        reasons.push("all verified observations are stale".to_string());
    }

    // 5) Check against publisher manifest & buyer approved baseline
    if let Some(subject) = subject_opt {
        if let Some(m) = manifest_valid_ref {
            let ep_opt = m.manifest.endpoints.iter().find(|e| e.scope == scope).or_else(|| {
                if m.manifest.endpoints.len() == 1 {
                    m.manifest.endpoints.first()
                } else {
                    None
                }
            });
            if let Some(ep) = ep_opt {
                if let (Some(mx), Some(ox)) = (&ep.x402, &subject.observed_x402) {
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
                }
                if let (Some(mm), Some(om)) = (&ep.mcp, &subject.observed_mcp) {
                    let comp = completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
                    if comp == ProfileCompleteness::Complete && mm.catalog_sha256 != om.catalog_sha256 {
                        hard_stop = true;
                        reasons.push("live/observed MCP catalog does not match verified publisher manifest".to_string());
                    }
                }
            }
        }

        if let Some(approved) = buyer_approved {
            if let (Some(ax), Some(ox)) = (&approved.x402, &subject.observed_x402) {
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
                        reasons.push(format!("x402 terms changed ({:?})", d.code));
                    }
                    events.push(d);
                }
            }
            if let (Some(am), Some(om)) = (&approved.mcp, &subject.observed_mcp) {
                let comp = completeness.get("mcp").copied().unwrap_or(ProfileCompleteness::Unavailable);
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
                            reasons.push(format!("MCP tool change ({:?}): {}", d.code, d.field_or_tool));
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
            // First contact: NEVER auto-allow, even if multiple observers agree!
            if !policy.allow_first_contact_go_small {
                hard_stop = true;
                reasons.push("first contact with no local buyer-approved baseline".to_string());
            } else {
                needs_review = true;
                reasons.push("first contact: no local buyer-approved baseline yet".to_string());
            }
        }
    } else if observations.is_empty() && manifest_valid_ref.is_none() {
        hard_stop = true;
        reasons.push("no verified observation or live probe data available".to_string());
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
                    reasons.push(format!("{:?} on {}", ev.code, ev.field_or_tool));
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
                reasons.push(format!("{:?} on {}", ev.code, ev.field_or_tool));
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
    lines.push(format!(
        "{tag} {} (manifest={}{})",
        report.scope,
        report.manifest_status,
        report
            .manifest_revision
            .map(|r| format!(", rev={r}"))
            .unwrap_or_default()
    ));

    for ev in &report.events {
        let change_str = match (&ev.before, &ev.after) {
            (Some(b), Some(a)) => format!("{b} -> {a}"),
            (None, Some(a)) => a.clone(),
            (Some(b), None) => format!("{b} -> removed"),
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
        lines.push(format!(
            "  - {:?} ({}: {change_str}){seen}",
            ev.code, ev.field_or_tool
        ));
    }

    for disc in &report.discrepancies {
        lines.push(if ru {
            format!("  - Расхождение наблюдателей: {disc}")
        } else {
            format!("  - Observer discrepancy: {disc}")
        });
    }

    if report.decision != BuyerDecision::Allow {
        for r in &report.reasons {
            lines.push(if ru {
                format!("  - Причина: {r}")
            } else {
                format!("  - Reason: {r}")
            });
        }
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
        assert!(txt1.contains("PayeeChanged"));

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
}
