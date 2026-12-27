//! MCP (Model Context Protocol) Security Gateway proxy flow (OWASP MCP Top 10 / 2026-07-28).
//!
//! Enforces shadow-mode compliance, strips `Accept-Encoding` on `tools/list` so upstream
//! compression cannot bypass Tool Poisoning & SHA-256 pinning, and inspects both JSON and SSE.

use std::net::SocketAddr;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};

use super::forward::{
    coalesce_cookie_headers, strip_hop_by_hop, strip_protected_upstream_cookies,
};
use super::{collect_limited, full_body, plain_response, BodyReadError, ConnTlsMeta, Handler, ProxyBody};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_mcp_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    client_ip_str: &str,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
    verified_agent: Option<&str>,
    paid_payer: Option<&str>,
    payment_response: Option<&str>,
    traceparent: &str,
    shadow_mode: bool,
    h: &Handler,
) -> (Response<ProxyBody>, Option<String>, bool) {
    let cfg = h.core.config();
    let path = guardkit_core::obs::normalize_path(req.uri().path());
    let (parts, body) = req.into_parts();
    let req_bytes = match collect_limited(body, cfg.mcp.max_body_bytes).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return (
                plain_response(StatusCode::PAYLOAD_TOO_LARGE, "MCP payload too large"),
                None,
                true,
            )
        }
        Err(BodyReadError::Io) => {
            return (
                plain_response(StatusCode::BAD_REQUEST, "Failed to read MCP body"),
                None,
                true,
            )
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
        .and_then(|v| v.to_str().ok());

    // MCP OAuth 2.1 Resource Server verification (RFC 9728 / RFC 8707 audience & scope enforcement)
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
                    return (
                        Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::WWW_AUTHENTICATE, www_authenticate)
                            .header("x-guard-reason", description)
                            .body(full_body(body))
                            .unwrap(),
                        None,
                        true,
                    );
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
                    return (
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::WWW_AUTHENTICATE, www_authenticate)
                            .header("x-guard-reason", "insufficient_scope")
                            .body(full_body(body))
                            .unwrap(),
                        None,
                        true,
                    );
                }
            }
        }
    }

    let effective_agent_owned: Option<String> = verified_agent
        .map(str::to_string)
        .or_else(|| oauth_principal.as_ref().map(|p| p.agent_label()));
    let effective_agent = effective_agent_owned.as_deref();

    let (rpc_method, rpc_id, tool_name) = match h.core.inspect_mcp_request_with_version(
        &path,
        &req_bytes,
        &verdict.session_id,
        Some(client_ip_str),
        effective_agent,
        mcp_method_hdr,
        mcp_name_hdr,
        mcp_version_hdr,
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
                return (
                    Response::builder()
                        .status(status)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-guard-reason", reason)
                        .body(full_body(err_json))
                        .unwrap(),
                    tool_name,
                    true,
                );
            }
            shadowed_block = true;
            let fallback_method = serde_json::from_slice::<serde_json::Value>(&req_bytes)
                .ok()
                .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(str::to_string))
                .unwrap_or_default();
            (fallback_method, rpc_id, tool_name)
        }
    };

    // Per-tool OAuth 2.1 scope check (`mcp.oauth.tool_scopes`)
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
                return (
                    Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(header::WWW_AUTHENTICATE, www_authenticate)
                        .header("x-guard-reason", "insufficient_tool_scope")
                        .body(full_body(body))
                        .unwrap(),
                    tool_name,
                    true,
                );
            }
        }
    }

    // Rebuild upstream request with buffered JSON-RPC payload and normalized path
    let target_str = match parts.uri.query() {
        Some(q) => format!("{}{path}?{q}", h.upstream),
        None => format!("{}{path}", h.upstream),
    };
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                tool_name,
                shadowed_block,
            )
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
    up_parts.headers.remove("x-guard-tls-browser");
    up_parts.headers.remove("x-guard-score");
    up_parts.headers.remove("x-guard-action");
    up_parts.headers.remove("x-guard-agent");
    up_parts.headers.remove("x-guard-unknowns");
    up_parts.headers.remove("x-guard-proto");
    up_parts.headers.remove("x-guard-payment");
    up_parts.headers.remove("x-guard-shadow");
    up_parts.headers.remove("x-guard-purpose");
    up_parts.headers.remove("x-guard-mcp-tool");
    up_parts.headers.remove("x-guard-origin-token");
    up_parts.headers.remove("x-guard-oauth-sub");
    up_parts.headers.remove("x-guard-oauth-client");
    up_parts.headers.remove("x-guard-oauth-scopes");
    up_parts.headers.remove("x-guard-oauth-issuer");
    // Anti-token-passthrough (MCP Authorization Spec): strip client's OAuth Authorization token
    // before forwarding to upstream MCP server so it cannot be replayed against downstream APIs.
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

    // Prevent upstream gzip/brotli compression from blinding tools/list poisoning & pin inspection
    if rpc_method == "tools/list" {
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
    if let Some(payer) = paid_payer {
        if let Ok(v) = HeaderValue::from_str(&format!("paid:{payer}")) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-payment"), v);
        }
    }
    if let Some(meta) = tls_meta {
        if let Ok(v) = HeaderValue::from_str(&meta.ja4) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-ja4"), v);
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
    let up_req = Request::from_parts(up_parts, Full::new(req_bytes));

    let up_timeout = Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
    let up_res = match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => {
            return (
                plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                tool_name,
                shadowed_block,
            )
        }
        Err(_) => {
            return (
                plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"),
                tool_name,
                shadowed_block,
            )
        }
    };
    let (mut res_parts, res_body) = up_res.into_parts();
    strip_hop_by_hop(&mut res_parts.headers);
    strip_protected_upstream_cookies(&mut res_parts.headers);
    if let Some(pay_resp) = payment_response {
        if let Ok(v) = HeaderValue::from_str(pay_resp) {
            res_parts
                .headers
                .insert(HeaderName::from_static("payment-response"), v);
        }
    }

    // For `tools/list`, inspect upstream response (both JSON and Streamable HTTP SSE)
    // for Tool Poisoning & SHA-256 pin mismatches (fail-closed if compressed)!
    if rpc_method == "tools/list" {
        let max_res = cfg.mcp.max_body_bytes.saturating_mul(4).max(256 * 1024);
        let res_bytes = match collect_limited(res_body, max_res).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                return (
                    plain_response(
                        StatusCode::BAD_GATEWAY,
                        "Upstream MCP tools/list response too large",
                    ),
                    tool_name,
                    true,
                )
            }
            Err(BodyReadError::Io) => {
                return (
                    plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                    tool_name,
                    true,
                )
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
            if is_sse {
                h.core
                    .inspect_mcp_tools_list_sse(&path, &res_bytes, &verdict.session_id)
            } else {
                h.core
                    .inspect_mcp_tools_list(&path, &res_bytes, &verdict.session_id)
            }
        };

        if let guardkit_core::mcp::McpResponseOutcome::Poisoned {
            tool_name: poisoned_tool,
            reason,
        } = inspect_out
        {
            shadowed_block = true;
            if !shadow_mode {
                let err_json = guardkit_core::mcp::jsonrpc_error_body(
                    &rpc_id,
                    -32002,
                    &format!("{reason}:{poisoned_tool}"),
                );
                return (
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-guard-reason", reason)
                        .body(full_body(err_json))
                        .unwrap(),
                    Some(poisoned_tool),
                    true,
                );
            }
        }
        res_parts.headers.remove(header::CONTENT_LENGTH);
        if let Ok(v) = HeaderValue::from_str(&res_bytes.len().to_string()) {
            res_parts.headers.insert(header::CONTENT_LENGTH, v);
        }
        return (
            Response::from_parts(res_parts, full_body(res_bytes)),
            tool_name,
            shadowed_block,
        );
    }

    (
        Response::from_parts(res_parts, res_body.boxed()),
        tool_name,
        shadowed_block,
    )
}
