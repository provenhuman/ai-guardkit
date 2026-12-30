//! Main HTTP request/response security pipeline for `guardkit-proxy`.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;

use super::forward::{
    build_upstream_request, is_injectable_html, is_websocket_upgrade, strip_hop_by_hop,
    strip_protected_upstream_cookies, validate_ingress_framing,
};
use super::llm_flow::handle_llm_request;
use super::mcp_flow::handle_mcp_request;
use super::paywall_flow::{evaluate_paywall, PaywallDecision};
use super::routes::{
    challenge_response, consent_interstitial_response, ensure_sid_cookie, try_guard_route,
};
use super::{
    attach_response_headers, attach_trace_headers, client_ip, collect_limited, full_body,
    headers_map, plain_response, ConnTlsMeta, Handler, ProxyBody, StreamingTrapBody,
};

fn action_severity(action: &str) -> u8 {
    match action {
        "allow" | "allow_with_notice" => 0,
        "warn" => 1,
        "tarpit" => 2,
        "paywall" => 3,
        "challenge" => 4,
        "trap" => 5,
        "block" => 6,
        _ => 0,
    }
}

fn status_class(code: u16) -> &'static str {
    match code {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

pub(crate) async fn handle(
    req: Request<Incoming>,
    peer: SocketAddr,
    tls_meta: Option<&ConnTlsMeta>,
    h: &Handler,
) -> Response<ProxyBody> {
    let resp = handle_inner(req, peer, tls_meta, h).await;
    h.core.record_request_completed();
    resp
}

async fn handle_inner(
    req: Request<Incoming>,
    peer: SocketAddr,
    tls_meta: Option<&ConnTlsMeta>,
    h: &Handler,
) -> Response<ProxyBody> {
    let started_ms = guardkit_core::now_ms();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let norm_path = guardkit_core::obs::normalize_path(uri.path());
    let proto_label = match req.version() {
        hyper::Version::HTTP_2 => "h2",
        hyper::Version::HTTP_3 => "h3",
        hyper::Version::HTTP_10 => "http/1.0",
        _ => "http/1.1",
    };
    let rt = h.core.runtime_snapshot();
    let cfg = &rt.cfg;
    let config_version = rt.version;
    let shadow_mode = cfg.is_shadow() || h.core.is_fp_guard_shadow_active();
    let prefix = cfg.honeypot_prefix();
    let ja4h = guardkit_core::ja4h::compute_ja4h(
        method.as_str(),
        proto_label,
        req.headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s))),
    );
    let headers = headers_map(req.headers());
    let (trace_id, span_id, traceparent) =
        guardkit_core::obs::parse_or_new_traceparent(headers.get("traceparent").map(String::as_str));
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    let ip = client_ip(&headers, peer, h.trust_proxy_headers, &cfg.proxy.trusted_proxy_cidrs);

    // --- 0) Strict ingress framing anti-smuggling validation (CVE-2026-2835 / CVE-2026-2833 / h2c) ---
    if let Err(reason) = validate_ingress_framing(req.version(), req.headers()) {
        h.core.record_trace(guardkit_core::obs::TraceRecord {
            trace_id: trace_id.clone(),
            span_id,
            ts_ms: started_ms,
            duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
            upstream_ttfb_ms: None,
            config_version,
            method: method.to_string(),
            path: norm_path,
            status: 400,
            client_ip: ip,
            sid: String::new(),
            proto: proto_label.to_string(),
            ja4: tls_meta.map(|m| m.ja4.clone()),
            ja4h: Some(ja4h.clone()),
            h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
            score: 100,
            action: "block".to_string(),
            core_decision: "block".to_string(),
            policy_action: "block".to_string(),
            shadow_mode,
            enforced_action: "bad_request".to_string(),
            enforcement_source: "ingress_framing".to_string(),
            upstream_status_class: "not_reached".to_string(),
            signals: vec![reason.to_string()],
            agent: None,
            payment: None,
            mcp_tool: None,
            unknowns: Vec::new(),
        });
        let resp = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-guard-reason", reason)
            .body(full_body("Bad Request"))
            .unwrap();
        return attach_trace_headers(resp, &trace_id, &traceparent);
    }

    // --- 1) guard routes (matched on normalized path) ---
    if let Some(subpath) = norm_path.strip_prefix(&prefix) {
        if let Some(resp) =
            try_guard_route(h, &prefix, &headers, &ua, &ip, &norm_path, subpath, tls_meta, req)
                .await
        {
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        return attach_response_headers(
            plain_response(StatusCode::NOT_FOUND, "Not Found"),
            &trace_id,
            &traceparent,
            &cfg.consent,
        );
    }

    // --- 1.05) MCP OAuth 2.1 Protected Resource Metadata (RFC 9728) ---
    if method == hyper::Method::GET
        && cfg.mcp.enabled
        && cfg.mcp.oauth.enabled
        && (norm_path == "/.well-known/oauth-protected-resource"
            || norm_path.starts_with("/.well-known/oauth-protected-resource/"))
    {
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "public, max-age=300")
            .body(full_body(
                guardkit_core::mcp_oauth::render_protected_resource_metadata(&cfg.mcp.oauth),
            ))
            .unwrap();
        return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
    }

    // --- 1.08) Publisher Verified Manifest (`/.well-known/guardkit-manifest*`) ---
    if method == hyper::Method::GET && cfg.manifest.enabled {
        if norm_path == "/.well-known/guardkit-manifest.json" {
            let resp = match h.core.lock_manifest().current().cloned() {
                Some(cur) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .header("x-robots-tag", "noindex, nofollow")
                    .body(full_body(
                        serde_json::to_string_pretty(&cur).unwrap_or_else(|_| "{}".into()),
                    ))
                    .unwrap(),
                None => plain_response(StatusCode::NOT_FOUND, "No published manifest yet"),
            };
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        if norm_path == "/.well-known/guardkit-manifest/history.json" {
            let doc = h.core.lock_manifest().history_document();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=60")
                .header("x-robots-tag", "noindex, nofollow")
                .body(full_body(
                    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
                ))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        if norm_path == "/.well-known/guardkit-manifest/jwks.json" {
            let jwks = h.core.lock_manifest().key_directory();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=60")
                .header("x-robots-tag", "noindex, nofollow")
                .body(full_body(
                    serde_json::to_string_pretty(&jwks).unwrap_or_else(|_| "{}".into()),
                ))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
    }

    // --- 1.1) W3C TDMRep (`/.well-known/tdmrep.json`) & Content Signals (`/robots.txt`) ---
    if method == hyper::Method::GET && cfg.consent.is_enabled() {
        if norm_path == "/.well-known/tdmrep.json" && cfg.consent.tdm_reservation {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=300")
                .header("x-robots-tag", "noindex, nofollow")
                .body(full_body(guardkit_core::consent::render_tdmrep_json(
                    &cfg.consent,
                )))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        if norm_path == "/.well-known/rsl.xml" {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/rsl+xml; charset=utf-8")
                .header(header::CACHE_CONTROL, "public, max-age=300")
                .header("x-robots-tag", "noindex, nofollow")
                .body(full_body(guardkit_core::consent::render_rsl_xml(
                    &cfg.consent,
                    &cfg.paywall,
                )))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        if norm_path == "/robots.txt" && cfg.consent.content_signals_robots {
            let up_timeout =
                Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
            let mut upstream_robots_tag: Option<String> = None;
            let existing_txt =
                if let Ok(up_uri) = format!("{}/robots.txt", h.upstream).parse::<Uri>() {
                    let mut rb = Request::builder().method("GET").uri(up_uri.clone());
                    if let Some(auth) = up_uri.authority() {
                        rb = rb.header(header::HOST, auth.as_str());
                    }
                    if let Ok(up_req) = rb.body(Full::new(Bytes::new())) {
                        match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req))
                            .await
                        {
                            Ok(Ok(res)) if res.status().is_success() => {
                                upstream_robots_tag = res
                                    .headers()
                                    .get("x-robots-tag")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string);
                                collect_limited(res.into_body(), 64 * 1024)
                                    .await
                                    .ok()
                                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
            let merged =
                guardkit_core::consent::merge_robots_txt(existing_txt.as_deref(), &cfg.consent);
            let robots_tag = upstream_robots_tag
                .as_deref()
                .unwrap_or("noindex, nofollow");
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .header("x-robots-tag", robots_tag)
                .body(full_body(merged))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
    }

    // --- 1.2) Per-IP token-bucket rate limiter (runs BEFORE expensive crypto & scoring) ---
    // Capacity protection stays enforced even in behavioral shadow / fp_guard auto_shadow mode
    // unless explicitly opted out via `rate_limit.enforce_in_shadow = false`.
    let mut shadowed_action: Option<&'static str> = None;
    let mut shadowed_signals: Vec<&'static str> = Vec::new();
    if let guardkit_core::ratelimit::RateLimitOutcome::Limited { retry_after_s } =
        h.core.check_rate_limit(&ip, Some(&norm_path), &ua)
    {
        if !shadow_mode || cfg.rate_limit.enforce_in_shadow {
            h.core.record_trace(guardkit_core::obs::TraceRecord {
                trace_id: trace_id.clone(),
                span_id,
                ts_ms: started_ms,
                duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                upstream_ttfb_ms: None,
                config_version,
                method: method.to_string(),
                path: norm_path,
                status: 429,
                client_ip: ip,
                sid: String::new(),
                proto: proto_label.to_string(),
                ja4: tls_meta.map(|m| m.ja4.clone()),
                ja4h: Some(ja4h.clone()),
                h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                score: 100,
                action: "rate_limited".to_string(),
                core_decision: "rate_limited".to_string(),
                policy_action: "rate_limited".to_string(),
                shadow_mode,
                enforced_action: "rate_limited".to_string(),
                enforcement_source: "rate_limit".to_string(),
                upstream_status_class: "not_reached".to_string(),
                signals: vec!["rate_limited".to_string()],
                agent: None,
                payment: None,
                mcp_tool: None,
                unknowns: Vec::new(),
            });
            let resp = Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::RETRY_AFTER, retry_after_s.to_string())
                .body(full_body("Too Many Requests"))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        shadowed_action = Some("rate_limited");
        shadowed_signals.push("rate_limited");
    }

    // --- 1.5) Ed25519 agent mandate check (AI Gateway mode) ---
    let prelim_sid = h.core.resolve_sid(&guardkit_core::Ctx {
        headers: &headers,
        method: method.as_str(),
        ua: &ua,
        ip: &ip,
        session: None,
        ja3_browser: tls_meta.map(|m| m.is_browser),
        ja4: tls_meta.map(|m| m.ja4.as_str()),
        ja4h: Some(&ja4h),
        path: Some(&norm_path),
    });
    let verified_mandate = match h
        .core
        .check_mandate(&headers, method.as_str(), &norm_path, &prelim_sid)
    {
        guardkit_core::mandate::MandateOutcome::Allowed { mandate_id, .. } => Some(mandate_id),
        guardkit_core::mandate::MandateOutcome::Denied { reason, .. } => {
            if !shadow_mode {
                let status = if reason == "quota_exceeded" {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::FORBIDDEN
                };
                h.core.record_trace(guardkit_core::obs::TraceRecord {
                    trace_id: trace_id.clone(),
                    span_id,
                    ts_ms: started_ms,
                    duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                    upstream_ttfb_ms: None,
                    config_version,
                    method: method.to_string(),
                    path: norm_path,
                    status: status.as_u16(),
                    client_ip: ip,
                    sid: prelim_sid,
                    proto: proto_label.to_string(),
                    ja4: tls_meta.map(|m| m.ja4.clone()),
                    ja4h: Some(ja4h.clone()),
                    h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                    score: 100,
                    action: "block".to_string(),
                    core_decision: "block".to_string(),
                    policy_action: "block".to_string(),
                    shadow_mode: false,
                    enforced_action: "block".to_string(),
                    enforcement_source: "mandate".to_string(),
                    upstream_status_class: "not_reached".to_string(),
                    signals: vec![reason.to_string()],
                    agent: None,
                    payment: None,
                    mcp_tool: None,
                    unknowns: Vec::new(),
                });
                let resp = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-guard-reason", reason)
                    .body(full_body(reason))
                    .unwrap();
                return attach_trace_headers(resp, &trace_id, &traceparent);
            }
            shadowed_action = Some("block");
            shadowed_signals.push(reason);
            None
        }
        guardkit_core::mandate::MandateOutcome::NotPresent => None,
    };

    // --- 1.6) RFC 9421 Web Bot Auth verification ---
    let mut verified_agent_header: Option<String> = verified_mandate
        .as_ref()
        .map(|mid| format!("verified:{mid}"));
    let mut verified_wba_operator: Option<String> = None;
    let mut wba_override_action: Option<&'static str> = None;

    if verified_agent_header.is_none() {
        let authority = headers
            .get("host")
            .map(String::as_str)
            .or_else(|| uri.authority().map(|a| a.as_str()))
            .unwrap_or("localhost");
        let wba_req = guardkit_core::web_bot_auth::HttpSigRequest {
            method: method.as_str(),
            authority,
            scheme: if tls_meta.is_some() { "https" } else { "http" },
            path: uri.path(),
            query: uri.query(),
            headers: &headers,
        };
        let mut wba_outcome = h.core.check_web_bot_auth(&wba_req, &prelim_sid);
        if matches!(
            wba_outcome,
            guardkit_core::web_bot_auth::WebBotOutcome::Rejected {
                reason: "untrusted_keyid",
                ..
            }
        ) && cfg.web_bot_auth.auto_fetch_directories
        {
            if let Some(sig_agent) = headers.get("signature-agent") {
                if crate::wba_fetch::maybe_fetch_directory(
                    &h.wba_cache,
                    &h.core,
                    &cfg.web_bot_auth,
                    sig_agent,
                )
                .await
                {
                    wba_outcome = h.core.check_web_bot_auth(&wba_req, &prelim_sid);
                }
            }
        }
        match wba_outcome {
            guardkit_core::web_bot_auth::WebBotOutcome::NotPresent => {}
            guardkit_core::web_bot_auth::WebBotOutcome::Rejected { reason, .. } => {
                if !shadow_mode {
                    h.core.record_trace(guardkit_core::obs::TraceRecord {
                        trace_id: trace_id.clone(),
                        span_id,
                        ts_ms: started_ms,
                        duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                        upstream_ttfb_ms: None,
                        config_version,
                        method: method.to_string(),
                        path: norm_path,
                        status: 403,
                        client_ip: ip,
                        sid: prelim_sid,
                        proto: proto_label.to_string(),
                        ja4: tls_meta.map(|m| m.ja4.clone()),
                        ja4h: Some(ja4h.clone()),
                        h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                        score: 100,
                        action: "block".to_string(),
                        core_decision: "block".to_string(),
                        policy_action: "block".to_string(),
                        shadow_mode: false,
                        enforced_action: "block".to_string(),
                        enforcement_source: "web_bot_auth".to_string(),
                        upstream_status_class: "not_reached".to_string(),
                        signals: vec![reason.to_string()],
                        agent: None,
                        payment: None,
                        mcp_tool: None,
                        unknowns: Vec::new(),
                    });
                    let resp = Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-guard-reason", reason)
                        .body(full_body(reason))
                        .unwrap();
                    return attach_trace_headers(resp, &trace_id, &traceparent);
                }
                shadowed_action = Some("block");
                shadowed_signals.push(reason);
            }
            guardkit_core::web_bot_auth::WebBotOutcome::Verified {
                operator, policy, ..
            } => {
                verified_agent_header = Some(format!("web-bot-auth:{operator}"));
                verified_wba_operator = Some(operator);
                wba_override_action = Some(match policy.as_str() {
                    "block" => "block",
                    "tarpit" => "tarpit",
                    "paywall" => "paywall",
                    "trap" => "trap",
                    "warn" => "warn",
                    _ => "allow",
                });
            }
        }
    }

    // --- 2) inspect -> action ---
    let mut verdict = if let Some(ref agent_label) = verified_agent_header {
        guardkit_core::Verdict {
            score: 0,
            action: wba_override_action.unwrap_or("allow"),
            signals: Vec::new(),
            session_id: prelim_sid,
            ja4: tls_meta.map(|m| m.ja4.clone()),
            ja4h: Some(ja4h.clone()),
            unknowns: Vec::new(),
            mandate_id: Some(agent_label.clone()),
        }
    } else {
        let ctx = guardkit_core::Ctx {
            headers: &headers,
            method: method.as_str(),
            ua: &ua,
            ip: &ip,
            session: None,
            ja3_browser: tls_meta.map(|m| m.is_browser),
            ja4: tls_meta.map(|m| m.ja4.as_str()),
            ja4h: Some(&ja4h),
            path: Some(&norm_path),
        };
        h.core
            .inspect_with_bundle_and_h2fp(ctx, &rt, tls_meta.and_then(|m| m.h2fp.as_deref()))
    };
    if let Some(sh_act) = shadowed_action {
        verdict.action = sh_act;
        verdict.score = 100;
        for sig_name in shadowed_signals {
            verdict.signals.push(guardkit_core::Signal {
                name: sig_name,
                weight: 100,
            });
        }
    }
    let core_decision: &'static str = verdict.action;
    let sid = verdict.session_id.clone();

    let mut payment_response_header: Option<String> = None;
    let mut paid_payer_header: Option<String> = None;
    let mut payment_method_header: Option<&'static str> = None;

    let ai_purpose = if verified_agent_header.is_none() {
        guardkit_core::consent::classify_ai_purpose(&ua)
    } else {
        None
    };
    let consent_lang = guardkit_core::consent::select_lang(
        headers.get("accept-language").map(String::as_str),
    );
    let target_return_to = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let needs_consent_ui = !shadow_mode
        && cfg.consent.is_enabled()
        && method == hyper::Method::GET
        && verified_agent_header.is_none()
        && ai_purpose.is_none()
        && !cfg.consent.is_exempt_path(&norm_path)
        && !cfg.allowlist.is_allowed(&ip, Some(&norm_path), &ua)
        && !h.core.has_valid_consent(&headers, &sid);

    // Differentiated AI usage policy (train / ai-input / search / user-triggered).
    // SECURITY INVARIANT: an unverified User-Agent string may ONLY ESCALATE enforcement
    // (e.g. GPTBot -> block, PerplexityBot -> paywall) or suppress the human consent banner
    // when risk is already low. It MUST NEVER downgrade a scoring verdict (e.g. spoofed
    // `Googlebot` / `ChatGPT-User` cannot bypass challenge/trap/block!).
    let purpose_policy: Option<&str> = if cfg.consent.is_enabled() {
        match ai_purpose {
            Some(guardkit_core::consent::AiPurpose::Train) => {
                Some(cfg.consent.purpose_policies.train.as_str())
            }
            Some(guardkit_core::consent::AiPurpose::AiInput) => {
                Some(cfg.consent.purpose_policies.ai_input.as_str())
            }
            Some(guardkit_core::consent::AiPurpose::Search) => {
                Some(cfg.consent.purpose_policies.search.as_str())
            }
            Some(guardkit_core::consent::AiPurpose::UserTriggered) => {
                Some(cfg.consent.user_triggered_policy.as_str())
            }
            None => None,
        }
    } else {
        None
    };

    // Determine effective enforcement action: apply purpose policy ONLY if it escalates
    // (or is paywall when paywall is enabled and verdict isn't already outright `block`,
    // so AI bots like PerplexityBot over HTTPS with JA4 score=75 still receive HTTP 402
    // instead of falling into trap while labyrinth/abuse at >=90 still gets blocked).
    let mut purpose_triggered_block = false;
    let effective_action: &'static str = match purpose_policy {
        Some("block") if action_severity("block") >= action_severity(verdict.action) => {
            purpose_triggered_block = true;
            "block"
        }
        Some("paywall") if cfg.paywall.enabled && verdict.action != "block" => "paywall",
        Some("trap") if action_severity("trap") > action_severity(verdict.action) => "trap",
        _ => verdict.action,
    };

    let is_mcp_post = method == hyper::Method::POST
        && guardkit_core::mcp::McpInspector::matches_path(&cfg.mcp, &norm_path);
    let mcp_paywall_required = !shadow_mode && is_mcp_post && effective_action == "paywall";
    let mut early_enforced_source: &'static str = "core_policy";
    let mut early_enforced_action: &'static str = effective_action;

    let mut tarpit_skipped_capacity = false;
    let mut tarpit_applied = false;
    let mut resp = if shadow_mode {
        None
    } else {
        match effective_action {
            "block" => {
                if purpose_triggered_block {
                    let reason = match ai_purpose {
                        Some(guardkit_core::consent::AiPurpose::Train) => "ai_training_prohibited",
                        Some(guardkit_core::consent::AiPurpose::AiInput) => "ai_input_prohibited",
                        Some(guardkit_core::consent::AiPurpose::UserTriggered) => {
                            "user_triggered_agent_prohibited"
                        }
                        _ => "automated_access_prohibited",
                    };
                    Some(
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(full_body(guardkit_core::consent::render_bot_policy_json(
                                &cfg.consent,
                                reason,
                            )))
                            .unwrap(),
                    )
                } else if cfg.consent.is_enabled() && verified_wba_operator.is_some() {
                    Some(
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(full_body(guardkit_core::consent::render_bot_policy_json(
                                &cfg.consent,
                                "automated_access_prohibited",
                            )))
                            .unwrap(),
                    )
                } else {
                    Some(plain_response(StatusCode::FORBIDDEN, "Forbidden"))
                }
            }
            "paywall" => {
                if is_mcp_post {
                    // Defer paywall evaluation into `handle_mcp_request` so MCP OAuth 2.1 +
                    // tool allowlist/denylist/arg-scan run BEFORE any charge, and settlement
                    // occurs only after upstream `tools/call` succeeds.
                    None
                } else {
                    match evaluate_paywall(
                        h,
                        cfg,
                        &norm_path,
                        method.as_str(),
                        &headers,
                        &sid,
                        verified_wba_operator.as_deref(),
                    )
                    .await
                    {
                        PaywallDecision::Allow {
                            payer,
                            payment_method,
                            payment_response_b64,
                        } => {
                            paid_payer_header = payer;
                            payment_method_header = payment_method;
                            payment_response_header = payment_response_b64;
                            None
                        }
                        PaywallDecision::Challenge(r) => Some(r),
                    }
                }
            }
            "challenge" => {
                if needs_consent_ui && cfg.consent.should_show_interstitial("challenge") {
                    early_enforced_source = "consent";
                    early_enforced_action = "consent_interstitial";
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        true,
                        tls_meta.map(|m| m.ja4.as_str()),
                    ))
                } else {
                    Some(challenge_response(
                        &h.core,
                        &prefix,
                        &sid,
                        target_return_to,
                        tls_meta.map(|m| m.ja4.as_str()),
                    ))
                }
            }
            "tarpit" => {
                if needs_consent_ui && cfg.consent.should_show_interstitial("tarpit") {
                    early_enforced_source = "consent";
                    early_enforced_action = "consent_interstitial";
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        false,
                        tls_meta.map(|m| m.ja4.as_str()),
                    ))
                } else {
                    h.core.record_delay_assigned();
                    if let Some(_guard) = super::DelaySlotGuard::try_acquire(&h.tarpit_sem, &h.core) {
                        h.core.record_delay_applied();
                        let delay = h.core.tarpit_delay_ms();
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        h.core.record_delay_completed();
                        tarpit_applied = true;
                    } else {
                        h.core.record_delay_skipped_capacity();
                        tarpit_skipped_capacity = true;
                    }
                    None
                }
            }
            other => {
                if needs_consent_ui && cfg.consent.should_show_interstitial(other) {
                    early_enforced_source = "consent";
                    early_enforced_action = "consent_interstitial";
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        false,
                        tls_meta.map(|m| m.ja4.as_str()),
                    ))
                } else {
                    None
                }
            }
        }
    };

    if let Some(early) = resp.take() {
        let status = early.status().as_u16();
        h.core.record_trace(guardkit_core::obs::TraceRecord {
            trace_id: trace_id.clone(),
            span_id,
            ts_ms: started_ms,
            duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
            upstream_ttfb_ms: None,
            config_version,
            method: method.to_string(),
            path: norm_path,
            status,
            client_ip: ip,
            sid,
            proto: proto_label.to_string(),
            ja4: verdict.ja4.clone(),
            ja4h: verdict.ja4h.clone(),
            h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
            score: verdict.score,
            action: effective_action.to_string(),
            core_decision: core_decision.to_string(),
            policy_action: effective_action.to_string(),
            shadow_mode: false,
            enforced_action: early_enforced_action.to_string(),
            enforcement_source: early_enforced_source.to_string(),
            upstream_status_class: "not_reached".to_string(),
            signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
            agent: verified_agent_header,
            payment: paid_payer_header.map(|p| format!("paid:{p}")),
            mcp_tool: None,
            unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
        });
        return attach_response_headers(early, &trace_id, &traceparent, &cfg.consent);
    }

    // --- 2.5) MCP Security Gateway inspection (OWASP MCP Top 10 + OAuth 2.1 Resource Server) ---
    let mut mcp_get_oauth_principal: Option<guardkit_core::mcp_oauth::OAuthPrincipal> = None;
    if cfg.mcp.oauth.enabled
        && method != hyper::Method::POST
        && guardkit_core::mcp::McpInspector::matches_path(&cfg.mcp, &norm_path)
    {
        let auth_hdr = headers.get("authorization").map(String::as_str);
        match guardkit_core::mcp_oauth::verify_bearer_token(&cfg.mcp.oauth, auth_hdr) {
            guardkit_core::mcp_oauth::McpOAuthOutcome::Disabled => {}
            guardkit_core::mcp_oauth::McpOAuthOutcome::Verified(p) => {
                mcp_get_oauth_principal = Some(p);
            }
            guardkit_core::mcp_oauth::McpOAuthOutcome::Unauthorized {
                error,
                description,
                www_authenticate,
            } => {
                if !shadow_mode {
                    h.core.record_trace(guardkit_core::obs::TraceRecord {
                        trace_id: trace_id.clone(),
                        span_id,
                        ts_ms: started_ms,
                        duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                        upstream_ttfb_ms: None,
                        config_version,
                        method: method.to_string(),
                        path: norm_path,
                        status: 401,
                        client_ip: ip,
                        sid,
                        proto: proto_label.to_string(),
                        ja4: verdict.ja4.clone(),
                        ja4h: verdict.ja4h.clone(),
                        h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                        score: verdict.score,
                        action: "block".to_string(),
                        core_decision: core_decision.to_string(),
                        policy_action: effective_action.to_string(),
                        shadow_mode: false,
                        enforced_action: "block".to_string(),
                        enforcement_source: "mcp_gateway".to_string(),
                        upstream_status_class: "not_reached".to_string(),
                        signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                        agent: verified_agent_header,
                        payment: paid_payer_header.map(|p| format!("paid:{p}")),
                        mcp_tool: None,
                        unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
                    });
                    let body = serde_json::json!({
                        "error": error,
                        "error_description": description,
                    })
                    .to_string();
                    let resp = Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(header::WWW_AUTHENTICATE, www_authenticate)
                        .header("x-guard-reason", description)
                        .body(full_body(body))
                        .unwrap();
                    return attach_trace_headers(resp, &trace_id, &traceparent);
                }
            }
            guardkit_core::mcp_oauth::McpOAuthOutcome::InsufficientScope {
                required,
                www_authenticate,
            } => {
                if !shadow_mode {
                    h.core.record_trace(guardkit_core::obs::TraceRecord {
                        trace_id: trace_id.clone(),
                        span_id,
                        ts_ms: started_ms,
                        duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                        upstream_ttfb_ms: None,
                        config_version,
                        method: method.to_string(),
                        path: norm_path,
                        status: 403,
                        client_ip: ip,
                        sid,
                        proto: proto_label.to_string(),
                        ja4: verdict.ja4.clone(),
                        ja4h: verdict.ja4h.clone(),
                        h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                        score: verdict.score,
                        action: "block".to_string(),
                        core_decision: core_decision.to_string(),
                        policy_action: effective_action.to_string(),
                        shadow_mode: false,
                        enforced_action: "block".to_string(),
                        enforcement_source: "mcp_gateway".to_string(),
                        upstream_status_class: "not_reached".to_string(),
                        signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                        agent: verified_agent_header,
                        payment: paid_payer_header.map(|p| format!("paid:{p}")),
                        mcp_tool: None,
                        unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
                    });
                    let body = serde_json::json!({
                        "error": "insufficient_scope",
                        "scope": required,
                    })
                    .to_string();
                    let resp = Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(header::WWW_AUTHENTICATE, www_authenticate)
                        .header("x-guard-reason", "insufficient_scope")
                        .body(full_body(body))
                        .unwrap();
                    return attach_trace_headers(resp, &trace_id, &traceparent);
                }
            }
        }
    }
    if is_mcp_post {
        let mcp_out = handle_mcp_request(
            req,
            cfg,
            peer,
            &ip,
            tls_meta,
            &verdict,
            &headers,
            verified_agent_header.as_deref(),
            verified_wba_operator.as_deref(),
            mcp_paywall_required,
            paid_payer_header.as_deref(),
            payment_response_header.as_deref(),
            &traceparent,
            shadow_mode,
            h,
        )
        .await;
        let status = mcp_out.resp.status().as_u16();
        let final_payer = paid_payer_header.or(mcp_out.paid_payer);
        let mcp_enforced = !shadow_mode && mcp_out.blocked;
        h.core.record_trace(guardkit_core::obs::TraceRecord {
            trace_id: trace_id.clone(),
            span_id,
            ts_ms: started_ms,
            duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
            upstream_ttfb_ms: None,
            config_version,
            method: method.to_string(),
            path: norm_path,
            status,
            client_ip: ip,
            sid,
            proto: proto_label.to_string(),
            ja4: verdict.ja4.clone(),
            ja4h: verdict.ja4h.clone(),
            h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
            score: verdict.score,
            action: if mcp_out.blocked || status >= 400 {
                "block".to_string()
            } else {
                effective_action.to_string()
            },
            core_decision: core_decision.to_string(),
            policy_action: effective_action.to_string(),
            shadow_mode,
            enforced_action: if mcp_enforced {
                if status == 402 {
                    "paywall".to_string()
                } else {
                    "block".to_string()
                }
            } else if tarpit_applied {
                "tarpit".to_string()
            } else {
                "none".to_string()
            },
            enforcement_source: if mcp_enforced {
                "mcp_gateway".to_string()
            } else if tarpit_applied {
                "core_policy".to_string()
            } else {
                "none".to_string()
            },
            upstream_status_class: mcp_out.upstream.status_class().to_string(),
            signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
            agent: verified_agent_header,
            payment: final_payer.map(|p| format!("settled:{p}")),
            mcp_tool: mcp_out.tool_name,
            unknowns: {
                let mut u: Vec<String> = verdict.unknowns.iter().map(|u| (*u).to_string()).collect();
                if tarpit_skipped_capacity {
                    u.push("delay_skipped_capacity".to_string());
                }
                u
            },
        });
        return attach_trace_headers(mcp_out.resp, &trace_id, &traceparent);
    }

    // --- 2.6) Self-Hosted LLM Gateway inspection (OpenAI /v1/*, Ollama /api/*, vLLM) ---
    if method == hyper::Method::POST
        && guardkit_core::llm::LlmInspector::matches_path(&cfg.llm, &norm_path)
    {
        let llm_out = handle_llm_request(
            req,
            peer,
            &ip,
            tls_meta,
            &verdict,
            verified_agent_header.as_deref(),
            &traceparent,
            shadow_mode,
            h,
        )
        .await;
        let status = llm_out.resp.status().as_u16();
        let llm_enforced = !shadow_mode && llm_out.blocked;
        h.core.record_trace(guardkit_core::obs::TraceRecord {
            trace_id: trace_id.clone(),
            span_id,
            ts_ms: started_ms,
            duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
            upstream_ttfb_ms: None,
            config_version,
            method: method.to_string(),
            path: norm_path,
            status,
            client_ip: ip,
            sid,
            proto: proto_label.to_string(),
            ja4: verdict.ja4.clone(),
            ja4h: verdict.ja4h.clone(),
            h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
            score: verdict.score,
            action: if llm_out.blocked || status >= 400 {
                "block".to_string()
            } else {
                effective_action.to_string()
            },
            core_decision: core_decision.to_string(),
            policy_action: effective_action.to_string(),
            shadow_mode,
            enforced_action: if llm_enforced {
                "block".to_string()
            } else if tarpit_applied {
                "tarpit".to_string()
            } else {
                "none".to_string()
            },
            enforcement_source: if llm_enforced {
                "llm_gateway".to_string()
            } else if tarpit_applied {
                "core_policy".to_string()
            } else {
                "none".to_string()
            },
            upstream_status_class: llm_out.upstream.status_class().to_string(),
            signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
            agent: verified_agent_header,
            payment: paid_payer_header.map(|p| format!("paid:{p}")),
            mcp_tool: llm_out.model_name,
            unknowns: {
                let mut u: Vec<String> = verdict.unknowns.iter().map(|u| (*u).to_string()).collect();
                if tarpit_skipped_capacity {
                    u.push("delay_skipped_capacity".to_string());
                }
                u
            },
        });
        return attach_trace_headers(llm_out.resp, &trace_id, &traceparent);
    }

    // --- 3) forward upstream via hyper-util client (including WebSocket Upgrade pass-through) ---
    let is_ws = is_websocket_upgrade(&headers);
    let mut req = req;
    let client_upgrade = if is_ws {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };
    let mut upstream_req = match build_upstream_request(
        req,
        &h.upstream,
        &norm_path,
        &peer,
        tls_meta,
        &verdict,
        &cfg.proxy,
        h.trust_proxy_headers,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bad upstream request: {e}");
            return attach_trace_headers(
                plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                &trace_id,
                &traceparent,
            );
        }
    };
    if let Some(ref principal) = mcp_get_oauth_principal {
        if cfg.mcp.oauth.forbid_token_passthrough {
            upstream_req.headers_mut().remove(header::AUTHORIZATION);
        }
        if !principal.sub.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&principal.sub) {
                upstream_req
                    .headers_mut()
                    .insert(HeaderName::from_static("x-guard-oauth-sub"), v);
            }
        }
        if !principal.scopes.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&principal.scopes.join(" ")) {
                upstream_req
                    .headers_mut()
                    .insert(HeaderName::from_static("x-guard-oauth-scopes"), v);
            }
        }
        if let Ok(v) = HeaderValue::from_str(&principal.agent_label()) {
            upstream_req
                .headers_mut()
                .insert(HeaderName::from_static("x-guard-agent"), v);
        }
    }
    if is_ws {
        upstream_req
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        upstream_req
            .headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    if let Ok(v) = HeaderValue::from_str(&traceparent) {
        upstream_req
            .headers_mut()
            .insert(HeaderName::from_static("traceparent"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&trace_id) {
        upstream_req
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), v);
    }
    if let Some(ref payer) = paid_payer_header {
        if let Ok(v) = HeaderValue::from_str(&format!("paid:{payer}")) {
            upstream_req
                .headers_mut()
                .insert(HeaderName::from_static("x-guard-payment"), v);
        }
        upstream_req.headers_mut().insert(
            HeaderName::from_static("x-guard-payment-status"),
            HeaderValue::from_static(guardkit_core::paywall::PaymentStatus::Settled.as_str()),
        );
        if let Some(pm) = payment_method_header {
            upstream_req.headers_mut().insert(
                HeaderName::from_static("x-guard-payment-method"),
                HeaderValue::from_static(pm),
            );
        }
    }
    if let Some(purpose) = ai_purpose {
        upstream_req.headers_mut().insert(
            HeaderName::from_static("x-guard-purpose"),
            HeaderValue::from_static(purpose.as_str()),
        );
    }
    if shadow_mode {
        upstream_req.headers_mut().insert(
            HeaderName::from_static("x-guard-shadow"),
            HeaderValue::from_static("true"),
        );
    }

    let up_timeout = Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
    let upstream_started_ms = guardkit_core::now_ms();
    let mut upstream_res =
        match tokio::time::timeout(up_timeout, h.client.request(upstream_req)).await {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                h.core.record_upstream_error();
                let now_err = guardkit_core::now_ms();
                eprintln!("upstream error: {e}");
                let r = plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway");
                h.core.record_trace(guardkit_core::obs::TraceRecord {
                    trace_id: trace_id.clone(),
                    span_id,
                    ts_ms: started_ms,
                    duration_ms: now_err.saturating_sub(started_ms),
                    upstream_ttfb_ms: None,
                    config_version,
                    method: method.to_string(),
                    path: norm_path,
                    status: 502,
                    client_ip: ip,
                    sid,
                    proto: proto_label.to_string(),
                    ja4: verdict.ja4.clone(),
                    ja4h: verdict.ja4h.clone(),
                    h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                    score: verdict.score,
                    action: effective_action.to_string(),
                    core_decision: core_decision.to_string(),
                    policy_action: effective_action.to_string(),
                    shadow_mode,
                    enforced_action: if tarpit_applied {
                        "tarpit".to_string()
                    } else {
                        "none".to_string()
                    },
                    enforcement_source: if tarpit_applied {
                        "core_policy".to_string()
                    } else {
                        "none".to_string()
                    },
                    upstream_status_class: "upstream_error".to_string(),
                    signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                    agent: verified_agent_header,
                    payment: paid_payer_header.map(|p| format!("paid:{p}")),
                    mcp_tool: None,
                    unknowns: {
                        let mut u: Vec<String> = verdict.unknowns.iter().map(|u| (*u).to_string()).collect();
                        if tarpit_skipped_capacity {
                            u.push("delay_skipped_capacity".to_string());
                        }
                        u
                    },
                });
                return attach_trace_headers(r, &trace_id, &traceparent);
            }
            Err(_) => {
                h.core.record_upstream_error();
                let now_err = guardkit_core::now_ms();
                eprintln!("upstream response timeout ({}ms)", up_timeout.as_millis());
                let r = plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout");
                h.core.record_trace(guardkit_core::obs::TraceRecord {
                    trace_id: trace_id.clone(),
                    span_id,
                    ts_ms: started_ms,
                    duration_ms: now_err.saturating_sub(started_ms),
                    upstream_ttfb_ms: None,
                    config_version,
                    method: method.to_string(),
                    path: norm_path,
                    status: 504,
                    client_ip: ip,
                    sid,
                    proto: proto_label.to_string(),
                    ja4: verdict.ja4.clone(),
                    ja4h: verdict.ja4h.clone(),
                    h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
                    score: verdict.score,
                    action: effective_action.to_string(),
                    core_decision: core_decision.to_string(),
                    policy_action: effective_action.to_string(),
                    shadow_mode,
                    enforced_action: if tarpit_applied {
                        "tarpit".to_string()
                    } else {
                        "none".to_string()
                    },
                    enforcement_source: if tarpit_applied {
                        "core_policy".to_string()
                    } else {
                        "none".to_string()
                    },
                    upstream_status_class: "upstream_error".to_string(),
                    signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                    agent: verified_agent_header,
                    payment: paid_payer_header.map(|p| format!("paid:{p}")),
                    mcp_tool: None,
                    unknowns: {
                        let mut u: Vec<String> = verdict.unknowns.iter().map(|u| (*u).to_string()).collect();
                        if tarpit_skipped_capacity {
                            u.push("delay_skipped_capacity".to_string());
                        }
                        u
                    },
                });
                return attach_trace_headers(r, &trace_id, &traceparent);
            }
        };
    let upstream_ttfb_ms = Some(guardkit_core::now_ms().saturating_sub(upstream_started_ms));

    // WebSocket 101 Switching Protocols bidirectional tunnel
    if is_ws && upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);
        if let Some(client_up) = client_upgrade {
            tokio::spawn(async move {
                match tokio::try_join!(client_up, upstream_upgrade) {
                    Ok((c_up, u_up)) => {
                        let mut c_io = TokioIo::new(c_up);
                        let mut u_io = TokioIo::new(u_up);
                        let _ = tokio::io::copy_bidirectional(&mut c_io, &mut u_io).await;
                    }
                    Err(e) => {
                        eprintln!("websocket upgrade tunnel error: {e}");
                    }
                }
            });
        }
        let (mut parts, body) = upstream_res.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        parts
            .headers
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        return attach_response_headers(
            Response::from_parts(parts, body.boxed()),
            &trace_id,
            &traceparent,
            &cfg.consent,
        );
    }

    // Strip hop-by-hop headers & prevent compromised upstream from overwriting guard_sid/guard_consent cookies
    let (mut parts, body) = upstream_res.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    strip_protected_upstream_cookies(&mut parts.headers);
    if let Some(ref pay_resp) = payment_response_header {
        if let Ok(v) = HeaderValue::from_str(pay_resp) {
            parts
                .headers
                .insert(HeaderName::from_static("payment-response"), v);
        }
    }
    let final_status = parts.status.as_u16();
    let injectable_html = is_injectable_html(&parts.headers);
    let will_inject_trap = !shadow_mode && effective_action == "trap" && injectable_html;
    h.core.record_html_response(injectable_html, will_inject_trap);
    let final_enforced_action: &'static str = if will_inject_trap {
        "trap"
    } else if tarpit_applied {
        "tarpit"
    } else {
        "none"
    };
    let final_enforcement_source: &'static str = if final_enforced_action != "none" {
        "core_policy"
    } else {
        "none"
    };
    h.core.record_trace(guardkit_core::obs::TraceRecord {
        trace_id: trace_id.clone(),
        span_id,
        ts_ms: started_ms,
        duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
        upstream_ttfb_ms,
        config_version,
        method: method.to_string(),
        path: norm_path.clone(),
        status: final_status,
        client_ip: ip,
        sid: sid.clone(),
        proto: proto_label.to_string(),
        ja4: verdict.ja4.clone(),
        ja4h: verdict.ja4h.clone(),
        h2fp: tls_meta.and_then(|m| m.h2fp.clone()),
        score: verdict.score,
        action: effective_action.to_string(),
        core_decision: core_decision.to_string(),
        policy_action: effective_action.to_string(),
        shadow_mode,
        enforced_action: final_enforced_action.to_string(),
        enforcement_source: final_enforcement_source.to_string(),
        upstream_status_class: status_class(final_status).to_string(),
        signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
        agent: verified_agent_header,
        payment: paid_payer_header.map(|p| format!("paid:{p}")),
        mcp_tool: None,
        unknowns: {
            let mut u: Vec<String> = verdict.unknowns.iter().map(|u| (*u).to_string()).collect();
            if tarpit_skipped_capacity {
                u.push("delay_skipped_capacity".to_string());
            }
            u
        },
    });

    // --- 4) streaming HTML injection: traps (Gap G2) and/or visible Consent notice banner ---
    // Note: `needs_consent_ui` is already false in `shadow_mode`, so shadow never mutates HTML.
    let consent_banner_html = if needs_consent_ui
        && cfg.consent.mode.eq_ignore_ascii_case("notice")
        && injectable_html
    {
        Some(guardkit_core::consent::render_notice_banner(
            &cfg.consent,
            &prefix,
            consent_lang,
            target_return_to,
        ))
    } else {
        None
    };

    if will_inject_trap {
        let (trap_sid, set_trap_cookie) = ensure_sid_cookie(&h.core, &sid);
        if let Some(ck) = set_trap_cookie {
            if let Ok(hv) = HeaderValue::from_str(&ck) {
                parts.headers.append(header::SET_COOKIE, hv);
            }
        }
        let count = cfg.honeypot.tokens_per_page;
        let toks = guardkit_core::traplib::probe_tokens(&trap_sid, count);
        h.core.register_probes(&trap_sid, &toks);
        let wm_pair = if cfg.traps.watermark {
            Some(h.core.issue_watermark(
                &trap_sid,
                &norm_path,
                tls_meta.map(|m| m.ja4.as_str()),
            ))
        } else {
            None
        };
        let lab_seed = if cfg.labyrinth.enabled {
            let s = guardkit_core::labyrinth::entry_seed(&trap_sid, &norm_path);
            h.core.register_labyrinth_seed(&trap_sid, &s);
            Some(s)
        } else {
            None
        };
        let injector = guardkit_core::stream_inject::HtmlStreamInjector::new_with_extra_footer(
            &guardkit_core::traplib::TrapContext {
                prefix: &prefix,
                tokens: &toks,
                density: cfg.traps.density,
                prompt_injection: cfg.traps.prompt_injection,
                watermark: wm_pair.as_ref().map(|(_, zw)| zw.as_str()),
                canary_id: wm_pair.as_ref().map(|(cid, _)| cid.as_str()),
                labyrinth_seed: lab_seed.as_deref(),
            },
            consent_banner_html.as_deref(),
        );
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::TRANSFER_ENCODING);
        let stream_body = StreamingTrapBody {
            inner: body,
            injector,
            finished: false,
        };
        return attach_response_headers(
            Response::from_parts(parts, stream_body.boxed()),
            &trace_id,
            &traceparent,
            &cfg.consent,
        );
    }

    if let Some(banner) = consent_banner_html {
        let injector = guardkit_core::stream_inject::HtmlStreamInjector::for_footer_only(banner);
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::TRANSFER_ENCODING);
        let stream_body = StreamingTrapBody {
            inner: body,
            injector,
            finished: false,
        };
        return attach_response_headers(
            Response::from_parts(parts, stream_body.boxed()),
            &trace_id,
            &traceparent,
            &cfg.consent,
        );
    }

    // Stream response straight through with zero extra buffering
    attach_response_headers(
        Response::from_parts(parts, body.boxed()),
        &trace_id,
        &traceparent,
        &cfg.consent,
    )
}
