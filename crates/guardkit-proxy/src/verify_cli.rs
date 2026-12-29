//! Read-only buyer & directory pre-pay verification CLI (`guardkit verify`).
//!
//! Strict read-only safety guarantees:
//! - NEVER sends MCP `tools/call`
//! - NEVER calls `/__ghp/topup`
//! - NEVER sends `PAYMENT-SIGNATURE`
//! - NEVER forwards `Authorization` / foreign tokens

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use guardkit_core::manifest::{
    normalize_origin, parse_signing_key_hex, sign_verifier_observation, ManifestKeyDirectory,
    ProfileCompleteness, SignedPublisherManifest, SignedVerifierObservation, VerifierObservation,
    McpManifestProfile, X402ManifestProfile,
};
use guardkit_core::mcp::McpCatalogContext;
use guardkit_core::now_s;
use guardkit_core::verifier::{
    assemble_mcp_tools_list_pages, build_observation, canonical_mcp_target_scope,
    evaluate_buyer_policy, parse_x402_challenge, render_human_summary, BuyerApprovedState,
    BuyerPolicyCfg,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header;
use hyper::{Request, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

use crate::upstream::UpstreamConnector;

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROBE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Output of a strictly read-only HTTP probe against an endpoint.
#[derive(Clone, Debug)]
pub struct LiveProbeResult {
    pub scope: String,
    pub origin: String,
    pub route: String,
    pub manifest: Option<SignedPublisherManifest>,
    pub jwks: Option<ManifestKeyDirectory>,
    pub observed_x402: Option<X402ManifestProfile>,
    pub observed_mcp: Option<McpManifestProfile>,
    pub completeness: BTreeMap<String, ProfileCompleteness>,
    pub notes: Vec<String>,
}

async fn fetch_limited(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    uri: Uri,
    method: &str,
    body_bytes: Option<Vec<u8>>,
    mcp_protocol_version: Option<&str>,
) -> Result<(StatusCode, hyper::HeaderMap, Vec<u8>), String> {
    let mut rb = Request::builder().method(method).uri(uri.clone());
    if let Some(auth) = uri.authority() {
        rb = rb.header(header::HOST, auth.as_str());
    }
    rb = rb.header(header::USER_AGENT, "ai-guardkit-verifier/0.5");
    if body_bytes.is_some() {
        rb = rb.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(ver) = mcp_protocol_version.map(str::trim).filter(|s| !s.is_empty()) {
        if ver != "default" {
            rb = rb.header("mcp-protocol-version", ver);
        }
    }
    let req = rb
        .body(Full::new(Bytes::from(body_bytes.unwrap_or_default())))
        .map_err(|e| format!("request build error: {e}"))?;

    let (status, headers, body) = tokio::time::timeout(PROBE_TIMEOUT, async {
        let res = client
            .request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        let st = res.status();
        let hdrs = res.headers().clone();
        let collected = Limited::new(res.into_body(), MAX_PROBE_BODY_BYTES)
            .collect()
            .await
            .map_err(|e| format!("HTTP body read failed: {e}"))?
            .to_bytes()
            .to_vec();
        Ok::<_, String>((st, hdrs, collected))
    })
    .await
    .map_err(|_| "HTTP probe timeout".to_string())??;

    Ok((status, headers, body))
}

fn origin_from_uri(uri: &Uri) -> Result<String, String> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| "target URL must include http:// or https:// scheme".to_string())?;
    let auth = uri
        .authority()
        .ok_or_else(|| "target URL missing host".to_string())?;
    normalize_origin(&format!("{scheme}://{auth}"))
}

/// Probe an HTTP / x402 / MCP endpoint using strictly read-only, unauthenticated requests.
pub async fn probe_endpoint_readonly(
    url: &str,
    origin_override: Option<&str>,
    probe_mcp: bool,
    max_pages: usize,
    upstream_ca_pem: Option<&[u8]>,
) -> Result<LiveProbeResult, String> {
    probe_endpoint_readonly_with_profile(
        url,
        origin_override,
        probe_mcp,
        max_pages,
        upstream_ca_pem,
        None,
        None,
    )
    .await
}

/// Probe an HTTP / x402 / MCP endpoint with optional explicit MCP access profile and protocol version.
pub async fn probe_endpoint_readonly_with_profile(
    url: &str,
    origin_override: Option<&str>,
    probe_mcp: bool,
    max_pages: usize,
    upstream_ca_pem: Option<&[u8]>,
    mcp_profile: Option<&str>,
    mcp_protocol_version: Option<&str>,
) -> Result<LiveProbeResult, String> {
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("invalid --url '{url}': {e}"))?;
    let origin = match origin_override {
        Some(o) => normalize_origin(o)?,
        None => origin_from_uri(&uri)?,
    };
    let route = uri.path().to_string();
    let route_norm = if route.is_empty() { "/".to_string() } else { route };
    let want_mcp = probe_mcp
        || mcp_profile.is_some()
        || mcp_protocol_version.is_some()
        || route_norm.to_ascii_lowercase().contains("mcp");
    let mcp_scope_key = if want_mcp && (mcp_profile.is_some() || mcp_protocol_version.is_some()) {
        McpCatalogContext::from_parts(&route_norm, mcp_profile, mcp_protocol_version).scope_key()
    } else {
        route_norm.clone()
    };
    let scope = if want_mcp {
        canonical_mcp_target_scope(&origin, &route_norm, mcp_profile, mcp_protocol_version)
    } else {
        format!("GET {origin}{route_norm}")
    };

    let connector = UpstreamConnector::new(Duration::from_secs(5), upstream_ca_pem)?;
    let client: Client<UpstreamConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);

    let mut notes = Vec::new();
    let mut completeness: BTreeMap<String, ProfileCompleteness> = BTreeMap::new();

    // 1) Fetch optional publisher manifest & JWKS (read-only GET, tolerates 404)
    let manifest = match format!("{origin}/.well-known/guardkit-manifest.json").parse::<Uri>() {
        Ok(m_uri) => match fetch_limited(&client, m_uri, "GET", None, None).await {
            Ok((StatusCode::OK, _, bytes)) => {
                match serde_json::from_slice::<SignedPublisherManifest>(&bytes) {
                    Ok(m) => Some(m),
                    Err(e) => {
                        notes.push(format!("invalid publisher manifest JSON: {e}"));
                        None
                    }
                }
            }
            Ok((StatusCode::NOT_FOUND, _, _)) => None,
            Ok((st, _, _)) => {
                notes.push(format!("manifest fetch returned HTTP {st}"));
                None
            }
            Err(e) => {
                notes.push(format!("manifest fetch failed: {e}"));
                None
            }
        },
        Err(e) => {
            notes.push(format!("invalid manifest URI: {e}"));
            None
        }
    };

    let jwks = match format!("{origin}/.well-known/guardkit-manifest/jwks.json").parse::<Uri>() {
        Ok(j_uri) => match fetch_limited(&client, j_uri, "GET", None, None).await {
            Ok((StatusCode::OK, _, bytes)) => {
                match serde_json::from_slice::<ManifestKeyDirectory>(&bytes) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        notes.push(format!("invalid JWKS JSON: {e}"));
                        None
                    }
                }
            }
            Ok((StatusCode::NOT_FOUND, _, _)) => None,
            Ok((st, _, _)) => {
                notes.push(format!("JWKS fetch returned HTTP {st}"));
                None
            }
            Err(e) => {
                notes.push(format!("JWKS fetch failed: {e}"));
                None
            }
        },
        Err(e) => {
            notes.push(format!("invalid JWKS URI: {e}"));
            None
        }
    };

    // 2) Read-only x402 probe (GET on target URL; NEVER sends PAYMENT-SIGNATURE or Authorization)
    let mut observed_x402 = match fetch_limited(&client, uri.clone(), "GET", None, None).await {
        Ok((StatusCode::PAYMENT_REQUIRED, hdrs, bytes)) => {
            let pr_hdr = hdrs.get("payment-required").and_then(|v| v.to_str().ok());
            match parse_x402_challenge(pr_hdr, &bytes) {
                Ok(prof) => {
                    completeness.insert("x402".to_string(), ProfileCompleteness::Complete);
                    Some(prof)
                }
                Err(e) => {
                    completeness.insert("x402".to_string(), ProfileCompleteness::Incomplete);
                    notes.push(format!("failed to parse HTTP 402 challenge: {e}"));
                    None
                }
            }
        }
        Ok((StatusCode::METHOD_NOT_ALLOWED, _, _)) => {
            if !want_mcp {
                completeness.insert("x402".to_string(), ProfileCompleteness::Unavailable);
                notes.push("x402 GET probe returned HTTP 405 Method Not Allowed".to_string());
            }
            None
        }
        Ok((st, _, _)) if st.is_server_error() || st == StatusCode::TOO_MANY_REQUESTS => {
            completeness.insert("x402".to_string(), ProfileCompleteness::Unavailable);
            notes.push(format!("x402 GET probe returned HTTP {st}"));
            None
        }
        Ok((_other, _, _)) => {
            completeness.insert("x402".to_string(), ProfileCompleteness::NotApplicable);
            None
        }
        Err(e) => {
            completeness.insert("x402".to_string(), ProfileCompleteness::Unavailable);
            notes.push(format!("x402 probe failed: {e}"));
            None
        }
    };

    // 3) Read-only paginated MCP `tools/list` probe (NEVER sends `tools/call`!)
    let observed_mcp = if want_mcp {
        let cap = max_pages.clamp(1, 64);
        let mut pages: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut truncated = false;
        let mut seen_cursors: std::collections::HashSet<String> = std::collections::HashSet::new();

        for page_idx in 0..cap {
            let payload = match cursor {
                Some(ref c) => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": page_idx + 1,
                    "method": "tools/list",
                    "params": { "cursor": c }
                }),
                None => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": page_idx + 1,
                    "method": "tools/list",
                    "params": {}
                }),
            };
            let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            match fetch_limited(
                &client,
                uri.clone(),
                "POST",
                Some(body_bytes),
                mcp_protocol_version,
            )
            .await
            {
                Ok((StatusCode::OK, _, bytes)) => {
                    completeness
                        .entry("x402".to_string())
                        .or_insert(ProfileCompleteness::NotApplicable);
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(doc) => {
                            let next = doc
                                .get("result")
                                .and_then(|r| r.get("nextCursor"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            pages.push(doc);
                            match next {
                                Some(nc) => {
                                    if !seen_cursors.insert(nc.clone()) || page_idx + 1 == cap {
                                        truncated = true;
                                        break;
                                    }
                                    cursor = Some(nc);
                                }
                                None => break,
                            }
                        }
                        Err(e) => {
                            truncated = !pages.is_empty();
                            notes.push(format!("invalid MCP tools/list JSON: {e}"));
                            break;
                        }
                    }
                }
                Ok((StatusCode::PAYMENT_REQUIRED, hdrs, bytes)) => {
                    if observed_x402.is_none() {
                        let pr_hdr = hdrs.get("payment-required").and_then(|v| v.to_str().ok());
                        match parse_x402_challenge(pr_hdr, &bytes) {
                            Ok(prof) => {
                                completeness
                                    .insert("x402".to_string(), ProfileCompleteness::Complete);
                                observed_x402 = Some(prof);
                            }
                            Err(e) => {
                                completeness
                                    .insert("x402".to_string(), ProfileCompleteness::Incomplete);
                                notes.push(format!(
                                    "failed to parse HTTP 402 challenge on POST: {e}"
                                ));
                            }
                        }
                    }
                    truncated = !pages.is_empty();
                    notes.push("MCP tools/list gated by HTTP 402 Payment Required".to_string());
                    break;
                }
                Ok((st, _, _)) => {
                    if st.is_server_error() || st == StatusCode::TOO_MANY_REQUESTS {
                        completeness
                            .entry("x402".to_string())
                            .or_insert(ProfileCompleteness::Unavailable);
                    }
                    truncated = !pages.is_empty();
                    notes.push(format!("MCP tools/list returned HTTP {st}"));
                    break;
                }
                Err(e) => {
                    completeness
                        .entry("x402".to_string())
                        .or_insert(ProfileCompleteness::Unavailable);
                    truncated = !pages.is_empty();
                    notes.push(format!("MCP tools/list probe failed: {e}"));
                    break;
                }
            }
        }

        let proto_list: Vec<String> = mcp_protocol_version
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "default")
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
        let (mcp_prof, mcp_comp) =
            assemble_mcp_tools_list_pages(&pages, &mcp_scope_key, &proto_list, truncated);
        completeness.insert("mcp".to_string(), mcp_comp);
        mcp_prof
    } else {
        None
    };

    Ok(LiveProbeResult {
        scope,
        origin,
        route: route_norm,
        manifest,
        jwks,
        observed_x402,
        observed_mcp,
        completeness,
        notes,
    })
}

fn read_json_str(path: &str, label: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {label} '{path}': {e}"))
}

fn print_verify_usage() {
    println!(
        "Usage: guardkit verify [--url URL] [--origin URL] [--probe-mcp] [--max-pages N]\n\
         \x20                      [--mcp-profile PROFILE] [--mcp-protocol-version VER] [--scope SCOPE]\n\
         \x20                      [--upstream-ca PEM]\n\
         \x20                      [--manifest FILE] [--jwks FILE]\n\
         \x20                      [--observation FILE ...] [--trusted-observer ID=PUBHEX ...]\n\
         \x20                      [--approved FILE] [--prev-observation FILE]\n\
         \x20                      [--sign-observation-key HEX --observer-id ID [--observer-kid KID] --write-observation FILE]\n\
         \x20                      [--max-age-s N] [--require-manifest] [--allow-first-contact-go-small]\n\
         \x20                      [--lang en|ru] [--json]\n\
         \n\
         Exit codes:\n\
         \x20 0  allow     10  go_small     11  retry     12  stop     2  usage/input error"
    );
}

/// Entry point for the `guardkit verify ...` CLI subcommand.
pub fn run_verify_cli(args: &[String]) -> i32 {
    let mut url: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut probe_mcp = false;
    let mut max_pages: usize = 16;
    let mut mcp_profile: Option<String> = None;
    let mut mcp_protocol_version: Option<String> = None;
    let mut scope_override: Option<String> = None;
    let mut upstream_ca: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut jwks_path: Option<String> = None;
    let mut obs_paths: Vec<String> = Vec::new();
    let mut trusted_observers: BTreeMap<String, String> = BTreeMap::new();
    let mut approved_path: Option<String> = None;
    let mut prev_obs_path: Option<String> = None;
    let mut sign_key_hex: Option<String> = None;
    let mut observer_id = "local-buyer".to_string();
    let mut observer_kid: Option<String> = None;
    let mut write_obs_path: Option<String> = None;
    let mut max_age_s: u64 = 3600;
    let mut require_manifest = false;
    let mut allow_first_contact_go_small = false;
    let mut lang = "en".to_string();
    let mut as_json = false;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--url" => {
                let Some(v) = it.next() else {
                    eprintln!("error: --url requires a value");
                    return 2;
                };
                url = Some(v.clone());
            }
            "--origin" => {
                let Some(v) = it.next() else {
                    eprintln!("error: --origin requires a value");
                    return 2;
                };
                origin = Some(v.clone());
            }
            "--probe-mcp" => probe_mcp = true,
            "--max-pages" => {
                if let Some(v) = it.next().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n >= 1) {
                    max_pages = v;
                } else {
                    eprintln!("error: --max-pages expects a positive integer");
                    return 2;
                }
            }
            "--mcp-profile" => {
                let Some(v) = it.next().filter(|s| !s.trim().is_empty()) else {
                    eprintln!("error: --mcp-profile requires a non-empty profile name");
                    return 2;
                };
                mcp_profile = Some(v.clone());
            }
            "--mcp-protocol-version" => {
                let Some(v) = it.next().filter(|s| !s.trim().is_empty()) else {
                    eprintln!("error: --mcp-protocol-version requires a non-empty version string");
                    return 2;
                };
                mcp_protocol_version = Some(v.clone());
            }
            "--scope" => {
                let Some(v) = it.next().filter(|s| !s.trim().is_empty()) else {
                    eprintln!("error: --scope requires a non-empty scope string");
                    return 2;
                };
                scope_override = Some(v.clone());
            }
            "--upstream-ca" => upstream_ca = it.next().cloned(),
            "--manifest" => manifest_path = it.next().cloned(),
            "--jwks" => jwks_path = it.next().cloned(),
            "--observation" => {
                if let Some(p) = it.next() {
                    obs_paths.push(p.clone());
                } else {
                    eprintln!("error: --observation requires a path");
                    return 2;
                }
            }
            "--trusted-observer" => {
                let Some(pair) = it.next() else {
                    eprintln!("error: --trusted-observer requires ID=PUBHEX");
                    return 2;
                };
                let Some((id, pk)) = pair.split_once('=') else {
                    eprintln!("error: invalid --trusted-observer '{pair}' (expected ID=PUBHEX)");
                    return 2;
                };
                trusted_observers.insert(id.trim().to_string(), pk.trim().to_string());
            }
            "--approved" => approved_path = it.next().cloned(),
            "--prev-observation" => prev_obs_path = it.next().cloned(),
            "--sign-observation-key" => sign_key_hex = it.next().cloned(),
            "--observer-id" => {
                if let Some(id) = it.next() {
                    observer_id = id.clone();
                }
            }
            "--observer-kid" => observer_kid = it.next().cloned(),
            "--write-observation" => write_obs_path = it.next().cloned(),
            "--max-age-s" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    max_age_s = v;
                } else {
                    eprintln!("error: --max-age-s expects an integer");
                    return 2;
                }
            }
            "--require-manifest" => require_manifest = true,
            "--allow-first-contact-go-small" => allow_first_contact_go_small = true,
            "--lang" => {
                if let Some(l) = it.next() {
                    lang = l.clone();
                }
            }
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_verify_usage();
                return 0;
            }
            other => {
                eprintln!("error: unknown verify argument: {other}");
                print_verify_usage();
                return 2;
            }
        }
    }

    let ca_pem = match upstream_ca.as_deref() {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("error: failed to read --upstream-ca '{p}': {e}");
                return 2;
            }
        },
        None => None,
    };

    let live_res = if let Some(ref target_url) = url {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: failed to initialize runtime: {e}");
                return 2;
            }
        };
        match rt.block_on(probe_endpoint_readonly_with_profile(
            target_url,
            origin.as_deref(),
            probe_mcp,
            max_pages,
            ca_pem.as_deref(),
            mcp_profile.as_deref(),
            mcp_protocol_version.as_deref(),
        )) {
            Ok(res) => Some(res),
            Err(e) => {
                eprintln!("error: read-only probe failed: {e}");
                return 2;
            }
        }
    } else {
        None
    };

    let file_manifest: Option<SignedPublisherManifest> = match manifest_path.as_deref() {
        Some(p) => match read_json_str(p, "manifest")
            .and_then(|s| serde_json::from_str(&s).map_err(|e| format!("invalid manifest JSON '{p}': {e}")))
        {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        },
        None => None,
    };
    let file_jwks: Option<ManifestKeyDirectory> = match jwks_path.as_deref() {
        Some(p) => match read_json_str(p, "jwks")
            .and_then(|s| serde_json::from_str(&s).map_err(|e| format!("invalid jwks JSON '{p}': {e}")))
        {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        },
        None => None,
    };

    let manifest = file_manifest
        .as_ref()
        .or_else(|| live_res.as_ref().and_then(|l| l.manifest.as_ref()));
    let jwks = file_jwks
        .as_ref()
        .or_else(|| live_res.as_ref().and_then(|l| l.jwks.as_ref()));

    let mut observations: Vec<SignedVerifierObservation> = Vec::new();
    for p in &obs_paths {
        match read_json_str(p, "observation")
            .and_then(|s| serde_json::from_str(&s).map_err(|e| format!("invalid observation JSON '{p}': {e}")))
        {
            Ok(o) => observations.push(o),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    }

    let approved: Option<BuyerApprovedState> = match approved_path.as_deref() {
        Some(p) => match read_json_str(p, "approved baseline").and_then(|s| {
            serde_json::from_str(&s).map_err(|e| format!("invalid approved baseline JSON '{p}': {e}"))
        }) {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        },
        None => None,
    };
    let prev_obs: Option<SignedVerifierObservation> = match prev_obs_path.as_deref() {
        Some(p) => match read_json_str(p, "previous observation").and_then(|s| {
            serde_json::from_str(&s)
                .map_err(|e| format!("invalid previous observation JSON '{p}': {e}"))
        }) {
            Ok(o) => Some(o),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        },
        None => None,
    };

    let scope = scope_override
        .or_else(|| live_res.as_ref().map(|l| l.scope.clone()))
        .or_else(|| observations.first().map(|o| o.observation.scope.clone()))
        .or_else(|| approved.as_ref().map(|a| a.scope.clone()))
        .or_else(|| {
            manifest
                .and_then(|m| m.manifest.endpoints.first())
                .map(|e| e.scope.clone())
        })
        .unwrap_or_else(|| "unknown".to_string());

    let expected_origin = origin
        .as_deref()
        .or_else(|| live_res.as_ref().map(|l| l.origin.as_str()));

    let now = now_s();
    let local_live_obs: Option<VerifierObservation> = live_res.as_ref().map(|live| {
        let kid = observer_kid.as_deref().unwrap_or("local");
        build_observation(
            &observer_id,
            kid,
            &live.scope,
            now,
            live.observed_x402.clone(),
            live.observed_mcp.clone(),
            live.completeness.clone(),
            manifest,
            prev_obs.as_ref(),
        )
    });

    if let (Some(ref out_path), Some(ref sk_hex), Some(ref obs_val)) =
        (&write_obs_path, &sign_key_hex, &local_live_obs)
    {
        let sk = match parse_signing_key_hex(sk_hex) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("error: invalid --sign-observation-key: {e}");
                return 2;
            }
        };
        let kid = observer_kid.as_deref().unwrap_or("local");
        let signed = sign_verifier_observation(obs_val.clone(), &sk, kid);
        let json = serde_json::to_string_pretty(&signed).unwrap_or_else(|_| "{}".into());
        if let Err(e) = std::fs::write(out_path, format!("{json}\n")) {
            eprintln!("error: failed to write observation '{out_path}': {e}");
            return 2;
        }
    }

    let policy = BuyerPolicyCfg {
        max_observation_age_s: max_age_s,
        max_clock_skew_s: 60,
        require_manifest,
        require_complete_mcp: true,
        allow_first_contact_go_small,
        require_unanimous_observers: true,
        trusted_observers,
        mcp_profile,
        mcp_protocol_version,
    };

    let mut report = evaluate_buyer_policy(
        &scope,
        now,
        &policy,
        manifest,
        jwks.map(|j| j.keys.as_slice()),
        expected_origin,
        &observations,
        local_live_obs.as_ref(),
        approved.as_ref(),
    );

    if report.decision != guardkit_core::verifier::BuyerDecision::Allow {
        if let Some(ref live) = live_res {
            for note in &live.notes {
                if !report.reasons.contains(note) {
                    report.reasons.push(note.clone());
                }
            }
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("{}", render_human_summary(&report, &lang));
    }
    report.decision.exit_code()
}
