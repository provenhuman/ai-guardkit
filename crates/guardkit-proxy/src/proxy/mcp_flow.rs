//! MCP (Model Context Protocol) Security Gateway proxy flow (OWASP MCP Top 10 / 2026-07-28).
//!
//! Enforces:
//! - Single immutable `Config` snapshot per request (no mid-request reload skew)
//! - Exact admission ordering: OAuth 2.1 -> MCP policy/args/read-only quota -> per-tool scopes ->
//!   durable settlement journal check -> payment authorization (atomic reserve / `/verify`) ->
//!   MCP execution quota commit -> upstream execution -> strict JSON/SSE outcome classification ->
//!   deferred settlement (`finalize_authorized_paywall` ONLY on `McpCallResultOutcome::Success`).
//! - Honest pre-settlement headers (`X-Guard-Payment: authorized:<payer>` / `reserved:<payer>`,
//!   `X-Guard-Payment-Status`, `X-Guard-Payment-Method`; NEVER `paid:` before settlement).
//! - Compression stripping on `tools/list` + atomic scoped SHA-256 pinning (JSON & SSE).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use guardkit_core::mcp::{
    classify_tools_call_json_response, classify_tools_call_sse_response, McpCallResultOutcome,
};
use guardkit_core::paywall::{compute_intent_hash, PaymentStatus};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};

use super::forward::{
    coalesce_cookie_headers, strip_hop_by_hop, strip_protected_upstream_cookies,
};
use super::paywall_flow::{
    authorize_paywall, check_settlement_journal_retry, finalize_authorized_paywall,
    AuthorizePaywallOutcome, AuthorizedPayment, FinalizePaywallOutcome, JournalReplayOutcome,
};
use super::{
    collect_limited, full_body, plain_response, BodyReadError, ConnTlsMeta, Handler, ProxyBody,
    UpstreamOutcome,
};

pub(crate) struct McpFlowResult {
    pub(crate) resp: Response<ProxyBody>,
    pub(crate) tool_name: Option<String>,
    pub(crate) blocked: bool,
    pub(crate) paid_payer: Option<String>,
    pub(crate) upstream: UpstreamOutcome,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_mcp_request(
    req: Request<Incoming>,
    cfg: &guardkit_core::Config,
    peer: SocketAddr,
    client_ip_str: &str,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
    req_headers: &HashMap<String, String>,
    verified_agent: Option<&str>,
    verified_wba_operator: Option<&str>,
    mcp_paywall_required: bool,
    paid_payer: Option<&str>,
    payment_response: Option<&str>,
    traceparent: &str,
    shadow_mode: bool,
    h: &Handler,
) -> McpFlowResult {
    let path = guardkit_core::obs::normalize_path(req.uri().path());
    let (parts, body) = req.into_parts();
    let req_bytes = match collect_limited(body, cfg.mcp.max_body_bytes).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return McpFlowResult {
                resp: plain_response(StatusCode::PAYLOAD_TOO_LARGE, "MCP payload too large"),
                tool_name: None,
                blocked: true,
                paid_payer: None,
                upstream: UpstreamOutcome::NotReached,
            };
        }
        Err(BodyReadError::Io) => {
            return McpFlowResult {
                resp: plain_response(StatusCode::BAD_REQUEST, "Failed to read MCP body"),
                tool_name: None,
                blocked: true,
                paid_payer: None,
                upstream: UpstreamOutcome::NotReached,
            };
        }
    };

    let mcp_method_hdr = parts
        .headers
        .get("mcp-method")
        .and_then(|v| v.to_str().ok());
    let mcp_name_hdr = parts.headers.get("mcp-name").and_then(|v| v.to_str().ok());
    let mcp_version_hdr = parts
        .headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let req_tools_list_cursor: Option<String> = serde_json::from_slice::<serde_json::Value>(&req_bytes)
        .ok()
        .and_then(|v| {
            v.get("params")
                .and_then(|p| p.get("cursor"))
                .and_then(|c| c.as_str())
                .map(str::to_string)
        });

    // 1) MCP OAuth 2.1 Resource Server verification (RFC 9728 / RFC 8707)
    let mut oauth_principal: Option<guardkit_core::mcp_oauth::OAuthPrincipal> = None;
    let mut shadowed_block = false;
    if cfg.mcp.oauth.enabled {
        let auth_hdr = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        match guardkit_core::mcp_oauth::verify_bearer_token(&cfg.mcp.oauth, auth_hdr) {
            guardkit_core::mcp_oauth::McpOAuthOutcome::Disabled => {}
            guardkit_core::mcp_oauth::McpOAuthOutcome::Verified(p) => {
                oauth_principal = Some(p);
            }
            guardkit_core::mcp_oauth::McpOAuthOutcome::Unauthorized {
                error,
                description,
                www_authenticate,
            } => {
                shadowed_block = true;
                if !shadow_mode {
                    let body = serde_json::json!({
                        "error": error,
                        "error_description": description,
                    })
                    .to_string();
                    return McpFlowResult {
                        resp: Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::WWW_AUTHENTICATE, www_authenticate)
                            .header("x-guard-reason", description)
                            .body(full_body(body))
                            .unwrap(),
                        tool_name: None,
                        blocked: true,
                        paid_payer: None,
                        upstream: UpstreamOutcome::NotReached,
                    };
                }
            }
            guardkit_core::mcp_oauth::McpOAuthOutcome::InsufficientScope {
                required,
                www_authenticate,
            } => {
                shadowed_block = true;
                if !shadow_mode {
                    let body = serde_json::json!({
                        "error": "insufficient_scope",
                        "scope": required,
                    })
                    .to_string();
                    return McpFlowResult {
                        resp: Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::WWW_AUTHENTICATE, www_authenticate)
                            .header("x-guard-reason", "insufficient_scope")
                            .body(full_body(body))
                            .unwrap(),
                        tool_name: None,
                        blocked: true,
                        paid_payer: None,
                        upstream: UpstreamOutcome::NotReached,
                    };
                }
            }
        }
    }

    let effective_agent_owned: Option<String> = verified_agent
        .map(str::to_string)
        .or_else(|| oauth_principal.as_ref().map(|p| p.agent_label()));
    let effective_agent = effective_agent_owned.as_deref();

    // 2) Read-only MCP policy, version, and argument pre-check (NEVER consumes or rejects quota yet
    //    so pending-settlement confirmation retries can still retrieve already-executed cached results!)
    let (rpc_method, rpc_id, tool_name) = match h.core.check_mcp_policy_only_with_cfg(
        cfg,
        &path,
        &req_bytes,
        &verdict.session_id,
        effective_agent,
        mcp_method_hdr,
        mcp_name_hdr,
        mcp_version_hdr.as_deref(),
    ) {
        guardkit_core::mcp::McpRequestOutcome::Allow {
            rpc_method,
            rpc_id,
            tool_name,
        } => (rpc_method, rpc_id, tool_name),
        guardkit_core::mcp::McpRequestOutcome::Block {
            rpc_id,
            tool_name,
            reason,
            quota_exceeded,
        } => {
            if !shadow_mode {
                let status = if quota_exceeded {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::FORBIDDEN
                };
                let err_json = guardkit_core::mcp::jsonrpc_error_body(&rpc_id, -32001, reason);
                return McpFlowResult {
                    resp: Response::builder()
                        .status(status)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-guard-reason", reason)
                        .body(full_body(err_json))
                        .unwrap(),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
            shadowed_block = true;
            let fallback_method = serde_json::from_slice::<serde_json::Value>(&req_bytes)
                .ok()
                .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(str::to_string))
                .unwrap_or_default();
            (fallback_method, rpc_id, tool_name)
        }
    };

    // 3) Per-tool OAuth 2.1 scope check (`mcp.oauth.tool_scopes`) — still 0 quota / 0 payment!
    if let (Some(ref principal), Some(ref tool)) = (&oauth_principal, &tool_name) {
        if let Err((required, www_authenticate)) =
            guardkit_core::mcp_oauth::check_tool_scopes(&cfg.mcp.oauth, principal, tool)
        {
            shadowed_block = true;
            if !shadow_mode {
                let body = serde_json::json!({
                    "error": "insufficient_scope",
                    "scope": required,
                    "tool": tool,
                })
                .to_string();
                return McpFlowResult {
                    resp: Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(header::WWW_AUTHENTICATE, www_authenticate)
                        .header("x-guard-reason", "insufficient_tool_scope")
                        .body(full_body(body))
                        .unwrap(),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
        }
    }

    // 4) Paywall Phase 1 for billable `tools/call` (journal retry check + atomic reserve / `/verify`)
    // Runs strictly AFTER OAuth 2.1 + MCP policy + per-tool scopes, and BEFORE consuming MCP execution quota!
    let mut pending_payment: Option<AuthorizedPayment> = None;
    if mcp_paywall_required && !shadow_mode && rpc_method == "tools/call" {
        let intent_hash = compute_intent_hash("POST", &path, &req_bytes);
        match check_settlement_journal_retry(
            h,
            cfg,
            &path,
            "POST",
            req_headers,
            &verdict.session_id,
            &intent_hash,
            &cfg.paywall.price_usd,
        )
        .await
        {
            JournalReplayOutcome::Proceed => {}
            JournalReplayOutcome::ConfirmedCached {
                payer,
                payment_response_b64,
                cached_body,
                cached_content_type,
                persist_status,
            } => {
                let body_out = cached_body.unwrap_or_else(|| {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {"settled": true}
                    })
                    .to_string()
                });
                let ct = cached_content_type.unwrap_or_else(|| "application/json".to_string());
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-response", payment_response_b64)
                    .header("x-guard-payment-status", PaymentStatus::Settled.as_str())
                    .header("x-guard-persist-status", persist_status)
                    .body(full_body(body_out))
                    .unwrap();
                return McpFlowResult {
                    resp,
                    tool_name,
                    blocked: false,
                    paid_payer: Some(payer),
                    upstream: UpstreamOutcome::NotReached,
                };
            }
            JournalReplayOutcome::Immediate(r) => {
                let is_block = r.status().as_u16() >= 400;
                return McpFlowResult {
                    resp: r,
                    tool_name,
                    blocked: is_block,
                    paid_payer: None,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
        }

        // New billable call: check execution quota BEFORE authorizing payment so an exhausted
        // caller receives 429 without touching /verify or reserving credits!
        if let Err(reason) = h.core.check_mcp_quota_with_cfg(
            cfg,
            &path,
            tool_name.as_deref(),
            &verdict.session_id,
            Some(client_ip_str),
            effective_agent,
        ) {
            let err_json = guardkit_core::mcp::jsonrpc_error_body(&rpc_id, -32001, reason);
            return McpFlowResult {
                resp: Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-guard-reason", reason)
                    .body(full_body(err_json))
                    .unwrap(),
                tool_name,
                blocked: true,
                paid_payer: None,
                upstream: UpstreamOutcome::NotReached,
            };
        }

        match authorize_paywall(
            h,
            cfg,
            &path,
            "POST",
            req_headers,
            &verdict.session_id,
            verified_wba_operator,
            &intent_hash,
        )
        .await
        {
            AuthorizePaywallOutcome::Challenge(r) => {
                return McpFlowResult {
                    resp: r,
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
            AuthorizePaywallOutcome::Authorized(auth) => {
                pending_payment = Some(auth);
            }
        }
    }

    // 5) Atomically commit 1 unit of MCP `tools/call` execution quota right before upstream execution.
    //    402 challenges, OAuth denials, and per-tool scope denials NEVER reach here!
    if rpc_method == "tools/call" && !shadowed_block {
        if let Err(reason) = h.core.commit_mcp_execution_with_cfg(
            cfg,
            &path,
            tool_name.as_deref(),
            &verdict.session_id,
            Some(client_ip_str),
            effective_agent,
        ) {
            if let Some(auth) = pending_payment.take() {
                auth.abort();
            }
            if !shadow_mode {
                let err_json = guardkit_core::mcp::jsonrpc_error_body(&rpc_id, -32001, reason);
                return McpFlowResult {
                    resp: Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-guard-reason", reason)
                        .body(full_body(err_json))
                        .unwrap(),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
            shadowed_block = true;
        }
    }

    // 6) Rebuild upstream request with buffered JSON-RPC payload and normalized path
    let target_str = match parts.uri.query() {
        Some(q) => format!("{}{path}?{q}", h.upstream),
        None => format!("{}{path}", h.upstream),
    };
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(_) => {
            if let Some(auth) = pending_payment.take() {
                auth.abort();
            }
            return McpFlowResult {
                resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                tool_name,
                blocked: shadowed_block,
                paid_payer: None,
                upstream: UpstreamOutcome::NotReached,
            };
        }
    };
    let proto_label = match parts.version {
        hyper::Version::HTTP_2 => "h2",
        hyper::Version::HTTP_3 => "h3",
        hyper::Version::HTTP_10 => "http/1.0",
        _ => "http/1.1",
    };
    let mut up_parts = parts;
    strip_hop_by_hop(&mut up_parts.headers);
    up_parts.headers.remove(header::HOST);
    up_parts.headers.remove(header::CONTENT_LENGTH);
    up_parts.headers.remove("x-guard-ja4");
    up_parts.headers.remove("x-guard-ja4h");
    up_parts.headers.remove("x-guard-h2fp");
    up_parts.headers.remove("x-guard-tls-browser");
    up_parts.headers.remove("x-guard-score");
    up_parts.headers.remove("x-guard-action");
    up_parts.headers.remove("x-guard-agent");
    up_parts.headers.remove("x-guard-unknowns");
    up_parts.headers.remove("x-guard-proto");
    up_parts.headers.remove("x-guard-payment");
    up_parts.headers.remove("x-guard-payment-status");
    up_parts.headers.remove("x-guard-payment-method");
    up_parts.headers.remove("x-guard-shadow");
    up_parts.headers.remove("x-guard-purpose");
    up_parts.headers.remove("x-guard-mcp-tool");
    up_parts.headers.remove("x-guard-origin-token");
    up_parts.headers.remove("x-guard-oauth-sub");
    up_parts.headers.remove("x-guard-oauth-client");
    up_parts.headers.remove("x-guard-oauth-scopes");
    up_parts.headers.remove("x-guard-oauth-issuer");
    if cfg.mcp.oauth.enabled && cfg.mcp.oauth.forbid_token_passthrough {
        up_parts.headers.remove(header::AUTHORIZATION);
    }
    for hname in &cfg.proxy.strip_untrusted_headers {
        let trimmed = hname.trim();
        if !trimmed.is_empty() {
            if let Ok(hn) = HeaderName::from_bytes(trimmed.as_bytes()) {
                up_parts.headers.remove(hn);
            }
        }
    }
    if let Some(ref tok) = cfg.proxy.origin_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if let Ok(v) = HeaderValue::from_str(trimmed) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-origin-token"), v);
            }
        }
    }
    up_parts.headers.insert(
        HeaderName::from_static("x-guard-proto"),
        HeaderValue::from_static(proto_label),
    );
    if let Ok(v) = HeaderValue::from_str(&verdict.score.to_string()) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-guard-score"), v);
    }
    if let Ok(v) = HeaderValue::from_str(verdict.action) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-guard-action"), v);
    }
    if !verdict.unknowns.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&verdict.unknowns.join(",")) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-unknowns"), v);
        }
    }
    if let Some(ref tool) = tool_name {
        if let Ok(v) = HeaderValue::from_str(tool) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-mcp-tool"), v);
        }
    }

    // Prevent upstream gzip/brotli compression from blinding tools/list or billable tools/call inspection
    if rpc_method == "tools/list" || pending_payment.is_some() {
        up_parts.headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }

    coalesce_cookie_headers(&mut up_parts.headers);
    up_parts.version = hyper::Version::HTTP_11;
    if let Ok(v) = HeaderValue::from_str(traceparent) {
        up_parts
            .headers
            .insert(HeaderName::from_static("traceparent"), v);
    }
    if let Some(auth) = target_uri.authority() {
        if let Ok(v) = HeaderValue::from_str(auth.as_str()) {
            up_parts.headers.insert(header::HOST, v);
        }
    }
    if !h.trust_proxy_headers {
        up_parts.headers.remove("x-forwarded-for");
        up_parts.headers.remove("x-forwarded-host");
        up_parts.headers.remove("x-forwarded-proto");
        up_parts.headers.remove("x-forwarded-port");
        up_parts.headers.remove("x-real-ip");
        up_parts.headers.remove("x-host");
        up_parts.headers.remove("forwarded");
        up_parts.headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(if tls_meta.is_some() { "https" } else { "http" }),
        );
    }
    if let Ok(v) = HeaderValue::from_str(&peer.ip().to_string()) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-forwarded-for"), v);
    }
    if let Some(agent) = effective_agent {
        if let Ok(v) = HeaderValue::from_str(agent) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-agent"), v);
        }
    }
    if let Some(ref principal) = oauth_principal {
        if !principal.sub.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&principal.sub) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-oauth-sub"), v);
            }
        }
        if let Some(ref cid) = principal.client_id {
            if let Ok(v) = HeaderValue::from_str(cid) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-oauth-client"), v);
            }
        }
        if !principal.scopes.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&principal.scopes.join(" ")) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-oauth-scopes"), v);
            }
        }
        if let Some(ref iss) = principal.issuer {
            if let Ok(v) = HeaderValue::from_str(iss) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-oauth-issuer"), v);
            }
        }
    }

    // Honest payment lifecycle headers:
    // - Pre-settlement MCP call sends `authorized:<payer>` or `reserved:<payer>` + explicit status
    // - Already-settled payment sends `paid:<payer>` + `x-guard-payment-status: settled`
    if let Some(payer) = paid_payer {
        if let Ok(v) = HeaderValue::from_str(&format!("paid:{payer}")) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-payment"), v);
        }
        up_parts.headers.insert(
            HeaderName::from_static("x-guard-payment-status"),
            HeaderValue::from_static(PaymentStatus::Settled.as_str()),
        );
    } else if let Some((pay_hdr, status, pm)) =
        pending_payment.as_ref().and_then(|p| p.upstream_payment_header())
    {
        if let Ok(v) = HeaderValue::from_str(&pay_hdr) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-payment"), v);
        }
        up_parts.headers.insert(
            HeaderName::from_static("x-guard-payment-status"),
            HeaderValue::from_static(status.as_str()),
        );
        up_parts.headers.insert(
            HeaderName::from_static("x-guard-payment-method"),
            HeaderValue::from_static(pm),
        );
    }

    if let Some(meta) = tls_meta {
        if let Ok(v) = HeaderValue::from_str(&meta.ja4) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-ja4"), v);
        }
        if let Some(ref h2fp) = meta.h2fp {
            if let Ok(v) = HeaderValue::from_str(h2fp) {
                up_parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-h2fp"), v);
            }
        }
        up_parts.headers.insert(
            HeaderName::from_static("x-guard-tls-browser"),
            HeaderValue::from_static(if meta.is_browser { "true" } else { "false" }),
        );
    }
    if let Some(ref ja4h) = verdict.ja4h {
        if let Ok(v) = HeaderValue::from_str(ja4h) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-ja4h"), v);
        }
    }
    if shadow_mode {
        up_parts.headers.insert(
            HeaderName::from_static("x-guard-shadow"),
            HeaderValue::from_static("true"),
        );
    }
    up_parts.uri = target_uri;
    let followup_ctx = if rpc_method == "tools/list" {
        Some((
            up_parts.method.clone(),
            up_parts.uri.clone(),
            up_parts.headers.clone(),
            req_bytes.clone(),
        ))
    } else {
        None
    };
    let up_req = Request::from_parts(up_parts, Full::new(req_bytes));

    let up_timeout = Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
    let up_res = match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => {
            h.core.record_upstream_error();
            if let Some(auth) = pending_payment.take() {
                auth.abort();
            }
            return McpFlowResult {
                resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                tool_name,
                blocked: shadowed_block,
                paid_payer: None,
                upstream: UpstreamOutcome::TransportError,
            };
        }
        Err(_) => {
            h.core.record_upstream_error();
            if let Some(auth) = pending_payment.take() {
                auth.abort();
            }
            return McpFlowResult {
                resp: plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"),
                tool_name,
                blocked: shadowed_block,
                paid_payer: None,
                upstream: UpstreamOutcome::TransportError,
            };
        }
    };
    let (mut res_parts, res_body) = up_res.into_parts();
    let upstream_outcome = UpstreamOutcome::Responded(res_parts.status.as_u16());
    strip_hop_by_hop(&mut res_parts.headers);
    strip_protected_upstream_cookies(&mut res_parts.headers);
    if let Some(pay_resp) = payment_response {
        if let Ok(v) = HeaderValue::from_str(pay_resp) {
            res_parts
                .headers
                .insert(HeaderName::from_static("payment-response"), v);
        }
    }

    // 7) For `tools/list`, inspect upstream response (both JSON and Streamable HTTP SSE)
    if rpc_method == "tools/list" {
        let max_res = cfg.mcp.max_body_bytes.saturating_mul(4).max(256 * 1024);
        let res_bytes = match collect_limited(res_body, max_res).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                return McpFlowResult {
                    resp: plain_response(
                        StatusCode::BAD_GATEWAY,
                        "Upstream MCP tools/list response too large",
                    ),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: upstream_outcome,
                };
            }
            Err(BodyReadError::Io) => {
                return McpFlowResult {
                    resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: upstream_outcome,
                };
            }
        };

        let is_compressed = res_parts
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                let low = s.trim().to_ascii_lowercase();
                !low.is_empty() && low != "identity"
            })
            .unwrap_or(false);

        let inspect_out = if is_compressed
            && (cfg.mcp.pin_tool_definitions || cfg.mcp.scan_tool_poisoning)
        {
            guardkit_core::mcp::McpResponseOutcome::Poisoned {
                tool_name: "unknown".into(),
                reason: "compressed_tools_list_response",
            }
        } else {
            let is_sse = res_parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                .unwrap_or(false);
            let access_profile = if let Some(ref principal) = oauth_principal {
                let mut scopes = principal.scopes.clone();
                scopes.sort();
                scopes.dedup();
                if scopes.is_empty() {
                    Some("oauth:default".to_string())
                } else {
                    Some(format!("oauth:{}", scopes.join(",")))
                }
            } else {
                verified_agent.map(|a| format!("agent:{a}"))
            };
            let catalog_ctx = guardkit_core::mcp::McpCatalogContext::from_parts(
                &path,
                access_profile.as_deref(),
                mcp_version_hdr.as_deref(),
            );
            if is_sse {
                h.core.inspect_mcp_tools_list_sse_ctx(
                    cfg,
                    &catalog_ctx,
                    &verdict.session_id,
                    req_tools_list_cursor.as_deref(),
                    &res_bytes,
                )
            } else {
                h.core.inspect_mcp_tools_list_ctx(
                    cfg,
                    &catalog_ctx,
                    &verdict.session_id,
                    req_tools_list_cursor.as_deref(),
                    &res_bytes,
                )
            }
        };

        match inspect_out {
            guardkit_core::mcp::McpResponseOutcome::Poisoned {
                tool_name: poisoned_tool,
                reason,
            } => {
                // When a benign drift (no prompt injection / structural error) occurs on a
                // paginated `tools/list` response, the client will stop on `502` without seeing
                // `nextCursor`. Follow remaining pages server-side (bounded to 32 pages) using the
                // same upstream context so the complete changed catalog stages into `rec.pending`
                // for explicit admin approval while keeping `502` fail-closed to the client.
                if !shadow_mode
                    && matches!(
                        reason,
                        "tool_definition_pin_mismatch" | "catalog_tools_changed"
                    )
                {
                    if let Some((ref fu_method, ref fu_uri, ref fu_headers, ref fu_req_bytes)) =
                        followup_ctx
                    {
                        let initial_is_sse = res_parts
                            .headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                            .unwrap_or(false);
                        let mut next_cursor = if is_compressed {
                            None
                        } else {
                            guardkit_core::mcp::extract_tools_list_next_cursor(
                                &res_bytes,
                                initial_is_sse,
                            )
                        };
                        let access_profile = if let Some(ref principal) = oauth_principal {
                            let mut scopes = principal.scopes.clone();
                            scopes.sort();
                            scopes.dedup();
                            if scopes.is_empty() {
                                Some("oauth:default".to_string())
                            } else {
                                Some(format!("oauth:{}", scopes.join(",")))
                            }
                        } else {
                            verified_agent.map(|a| format!("agent:{a}"))
                        };
                        let catalog_ctx = guardkit_core::mcp::McpCatalogContext::from_parts(
                            &path,
                            access_profile.as_deref(),
                            mcp_version_hdr.as_deref(),
                        );
                        const MAX_CATALOG_FOLLOWUP_PAGES: usize = 32;
                        let mut page_count = 0usize;
                        while let Some(cur_c) = next_cursor.take() {
                            if page_count >= MAX_CATALOG_FOLLOWUP_PAGES {
                                break;
                            }
                            page_count += 1;
                            let mut fu_json: serde_json::Value =
                                match serde_json::from_slice(fu_req_bytes) {
                                    Ok(v) => v,
                                    Err(_) => break,
                                };
                            if !fu_json.get("params").is_some_and(|p| p.is_object()) {
                                fu_json["params"] = serde_json::json!({});
                            }
                            fu_json["params"]["cursor"] = serde_json::Value::String(cur_c.clone());
                            let Ok(fu_body) = serde_json::to_vec(&fu_json) else {
                                break;
                            };
                            let mut hdrs = fu_headers.clone();
                            hdrs.remove(header::CONTENT_LENGTH);
                            let mut builder = Request::builder()
                                .method(fu_method.clone())
                                .uri(fu_uri.clone())
                                .version(hyper::Version::HTTP_11);
                            if let Some(m) = builder.headers_mut() {
                                *m = hdrs;
                            }
                            let Ok(fu_req) = builder.body(Full::new(bytes::Bytes::from(fu_body)))
                            else {
                                break;
                            };
                            let Ok(Ok(fu_res)) =
                                tokio::time::timeout(up_timeout, h.buffered_client.request(fu_req))
                                    .await
                            else {
                                break;
                            };
                            let (fu_parts, fu_res_body) = fu_res.into_parts();
                            if !fu_parts.status.is_success() {
                                break;
                            }
                            let fu_compressed = fu_parts
                                .headers
                                .get(header::CONTENT_ENCODING)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| {
                                    let low = s.trim().to_ascii_lowercase();
                                    !low.is_empty() && low != "identity"
                                })
                                .unwrap_or(false);
                            if fu_compressed {
                                break;
                            }
                            let Ok(fu_bytes) = collect_limited(fu_res_body, max_res).await else {
                                break;
                            };
                            let fu_is_sse = fu_parts
                                .headers
                                .get(header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                                .unwrap_or(false);
                            let fu_out = if fu_is_sse {
                                h.core.inspect_mcp_tools_list_sse_ctx(
                                    cfg,
                                    &catalog_ctx,
                                    &verdict.session_id,
                                    Some(&cur_c),
                                    &fu_bytes,
                                )
                            } else {
                                h.core.inspect_mcp_tools_list_ctx(
                                    cfg,
                                    &catalog_ctx,
                                    &verdict.session_id,
                                    Some(&cur_c),
                                    &fu_bytes,
                                )
                            };
                            match fu_out {
                                guardkit_core::mcp::McpResponseOutcome::Poisoned {
                                    reason: "tool_definition_pin_mismatch" | "catalog_tools_changed",
                                    ..
                                } =>
                                {
                                    next_cursor = guardkit_core::mcp::extract_tools_list_next_cursor(
                                        &fu_bytes, fu_is_sse,
                                    );
                                }
                                guardkit_core::mcp::McpResponseOutcome::Incomplete { .. } => {
                                    next_cursor = guardkit_core::mcp::extract_tools_list_next_cursor(
                                        &fu_bytes, fu_is_sse,
                                    );
                                }
                                _ => break,
                            }
                        }
                    }
                }
                shadowed_block = true;
                if !shadow_mode {
                    let err_json = guardkit_core::mcp::jsonrpc_error_body(
                        &rpc_id,
                        -32002,
                        &format!("{reason}:{poisoned_tool}"),
                    );
                    return McpFlowResult {
                        resp: Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header("x-guard-reason", reason)
                            .body(full_body(err_json))
                            .unwrap(),
                        tool_name: Some(poisoned_tool),
                        blocked: true,
                        paid_payer: None,
                        upstream: upstream_outcome,
                    };
                }
            }
            guardkit_core::mcp::McpResponseOutcome::Incomplete { reason } => {
                res_parts.headers.insert(
                    HeaderName::from_static("x-guard-mcp-pins"),
                    HeaderValue::from_static(reason),
                );
            }
            guardkit_core::mcp::McpResponseOutcome::Clean { .. } => {}
        }
        res_parts.headers.remove(header::CONTENT_LENGTH);
        if let Ok(v) = HeaderValue::from_str(&res_bytes.len().to_string()) {
            res_parts.headers.insert(header::CONTENT_LENGTH, v);
        }
        return McpFlowResult {
            resp: Response::from_parts(res_parts, full_body(res_bytes)),
            tool_name,
            blocked: shadowed_block,
            paid_payer: None,
            upstream: upstream_outcome,
        };
    }

    // 8) Paywall Phase 2: buffer & strictly classify BOTH JSON and SSE `tools/call` responses.
    //    Settle/commit ONLY on HTTP 2xx AND `McpCallResultOutcome::Success` (matching rpc_id,
    //    no JSON-RPC error, no `result.isError: true`, complete valid payload).
    if let Some(auth) = pending_payment.take() {
        if !res_parts.status.is_success() {
            auth.abort();
            res_parts.headers.insert(
                HeaderName::from_static("x-guard-payment-status"),
                HeaderValue::from_static(PaymentStatus::Rejected.as_str()),
            );
            return McpFlowResult {
                resp: Response::from_parts(res_parts, res_body.boxed()),
                tool_name,
                blocked: shadowed_block,
                paid_payer: None,
                upstream: upstream_outcome,
            };
        }

        let max_res = cfg.mcp.max_body_bytes.saturating_mul(4).max(256 * 1024);
        let res_bytes = match collect_limited(res_body, max_res).await {
            Ok(b) => b,
            Err(_) => {
                auth.abort();
                return McpFlowResult {
                    resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: upstream_outcome,
                };
            }
        };

        let content_type_str = res_parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let is_sse = content_type_str
            .as_deref()
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        let call_outcome = if is_sse {
            classify_tools_call_sse_response(&rpc_id, &res_bytes)
        } else {
            classify_tools_call_json_response(&rpc_id, &res_bytes)
        };

        if call_outcome != McpCallResultOutcome::Success {
            auth.abort();
            let reason_label = match call_outcome {
                McpCallResultOutcome::RpcError => "mcp_rpc_error",
                McpCallResultOutcome::ToolError => "mcp_tool_error",
                McpCallResultOutcome::UnknownOutcome(r) => r,
                McpCallResultOutcome::Success => "ok",
            };
            res_parts.headers.insert(
                HeaderName::from_static("x-guard-payment-status"),
                HeaderValue::from_static(PaymentStatus::Rejected.as_str()),
            );
            res_parts.headers.insert(
                HeaderName::from_static("x-guard-outcome"),
                HeaderValue::from_static(reason_label),
            );
            res_parts.headers.remove(header::CONTENT_LENGTH);
            if let Ok(v) = HeaderValue::from_str(&res_bytes.len().to_string()) {
                res_parts.headers.insert(header::CONTENT_LENGTH, v);
            }
            return McpFlowResult {
                resp: Response::from_parts(res_parts, full_body(res_bytes)),
                tool_name,
                blocked: shadowed_block,
                paid_payer: None,
                upstream: upstream_outcome,
            };
        }

        let cached_for_pending = (
            String::from_utf8_lossy(&res_bytes).into_owned(),
            content_type_str,
        );
        match finalize_authorized_paywall(
            h,
            cfg,
            &path,
            "POST",
            &verdict.session_id,
            verified_wba_operator,
            auth,
            Some(cached_for_pending),
        )
        .await
        {
            FinalizePaywallOutcome::Settled {
                payer: settled_payer,
                method: settled_method,
                payment_response_b64,
                persist_status,
            } => {
                if let Some(pay_resp) = payment_response_b64 {
                    if let Ok(v) = HeaderValue::from_str(&pay_resp) {
                        res_parts
                            .headers
                            .insert(HeaderName::from_static("payment-response"), v);
                    }
                }
                res_parts.headers.insert(
                    HeaderName::from_static("x-guard-payment-status"),
                    HeaderValue::from_static(PaymentStatus::Settled.as_str()),
                );
                res_parts.headers.insert(
                    HeaderName::from_static("x-guard-persist-status"),
                    HeaderValue::from_static(persist_status),
                );
                if let Some(pm) = settled_method {
                    res_parts.headers.insert(
                        HeaderName::from_static("x-guard-payment-method"),
                        HeaderValue::from_static(pm),
                    );
                }
                res_parts.headers.remove(header::CONTENT_LENGTH);
                if let Ok(v) = HeaderValue::from_str(&res_bytes.len().to_string()) {
                    res_parts.headers.insert(header::CONTENT_LENGTH, v);
                }
                return McpFlowResult {
                    resp: Response::from_parts(res_parts, full_body(res_bytes)),
                    tool_name,
                    blocked: shadowed_block,
                    paid_payer: settled_payer,
                    upstream: upstream_outcome,
                };
            }
            FinalizePaywallOutcome::Pending(resp) => {
                return McpFlowResult {
                    resp,
                    tool_name,
                    blocked: false,
                    paid_payer: None,
                    upstream: upstream_outcome,
                };
            }
            FinalizePaywallOutcome::Uncertain(resp) | FinalizePaywallOutcome::Rejected(resp) => {
                return McpFlowResult {
                    resp,
                    tool_name,
                    blocked: true,
                    paid_payer: None,
                    upstream: upstream_outcome,
                };
            }
        }
    }

    McpFlowResult {
        resp: Response::from_parts(res_parts, res_body.boxed()),
        tool_name,
        blocked: shadowed_block,
        paid_payer: None,
        upstream: upstream_outcome,
    }
}
