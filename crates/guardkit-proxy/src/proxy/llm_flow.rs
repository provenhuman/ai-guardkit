//! Self-Hosted LLM Gateway proxy flow (`/v1/*`, Ollama `/api/*`, vLLM).
//!
//! Buffers bounded JSON inference requests for constant-time API key auth, model allowlists,
//! token quotas, prompt DLP (`block` or `redact`), and prompt-injection filtering, while
//! streaming the upstream response (SSE `text/event-stream` or JSON) back with zero buffering.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};

use super::forward::{
    coalesce_cookie_headers, strip_hop_by_hop, strip_protected_upstream_cookies,
};
use super::{
    collect_limited, full_body, plain_response, BodyReadError, ConnTlsMeta, Handler, ProxyBody,
    UpstreamOutcome,
};

pub(crate) struct LlmFlowResult {
    pub(crate) resp: Response<ProxyBody>,
    pub(crate) model_name: Option<String>,
    pub(crate) blocked: bool,
    pub(crate) upstream: UpstreamOutcome,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_llm_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    client_ip_str: &str,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
    verified_agent: Option<&str>,
    traceparent: &str,
    shadow_mode: bool,
    h: &Handler,
) -> LlmFlowResult {
    let cfg = h.core.config();
    let path = guardkit_core::obs::normalize_path(req.uri().path());
    let (parts, body) = req.into_parts();

    let req_bytes = match collect_limited(body, cfg.llm.max_body_bytes).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            let err = guardkit_core::llm::openai_error_json(
                "payload_too_large",
                "LLM request payload exceeds gateway max_body_bytes",
                413,
            );
            return LlmFlowResult {
                resp: Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body(err))
                    .unwrap(),
                model_name: None,
                blocked: true,
                upstream: UpstreamOutcome::NotReached,
            };
        }
        Err(BodyReadError::Io) => {
            return LlmFlowResult {
                resp: plain_response(StatusCode::BAD_REQUEST, "Failed to read LLM request body"),
                model_name: None,
                blocked: true,
                upstream: UpstreamOutcome::NotReached,
            };
        }
    };

    let auth_hdr = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let x_api_key_hdr = parts
        .headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok());

    let mut shadowed_block = false;
    let (key_id, model_name, est_tokens, forward_bytes) = match h.core.inspect_llm_request(
        &path,
        &req_bytes,
        &verdict.session_id,
        auth_hdr,
        x_api_key_hdr,
        verified_agent,
        client_ip_str,
    ) {
        guardkit_core::llm::LlmOutcome::Allow {
            key_id,
            model,
            estimated_tokens,
            redacted_body,
            ..
        } => {
            let out_bytes = match redacted_body {
                Some(rb) if !shadow_mode => Bytes::from(rb),
                _ => req_bytes,
            };
            (key_id, model, estimated_tokens, out_bytes)
        }
        guardkit_core::llm::LlmOutcome::Block {
            status,
            code,
            message,
            key_id,
            model,
            retry_after_s,
            ..
        } => {
            shadowed_block = true;
            if !shadow_mode {
                let st = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
                let err_json = guardkit_core::llm::openai_error_json(code, &message, status);
                let mut rb = Response::builder()
                    .status(st)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-guard-reason", code);
                if let Some(ra) = retry_after_s {
                    rb = rb.header(header::RETRY_AFTER, ra.to_string());
                }
                return LlmFlowResult {
                    resp: rb.body(full_body(err_json)).unwrap(),
                    model_name: model,
                    blocked: true,
                    upstream: UpstreamOutcome::NotReached,
                };
            }
            (
                key_id.unwrap_or_else(|| "shadow".into()),
                model,
                0,
                req_bytes,
            )
        }
    };

    let target_str = match parts.uri.query() {
        Some(q) => format!("{}{path}?{q}", h.upstream),
        None => format!("{}{path}", h.upstream),
    };
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(_) => {
            return LlmFlowResult {
                resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                model_name,
                blocked: shadowed_block,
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
    for hname in [
        "x-guard-ja4",
        "x-guard-ja4h",
        "x-guard-h2fp",
        "x-guard-tls-browser",
        "x-guard-score",
        "x-guard-action",
        "x-guard-agent",
        "x-guard-unknowns",
        "x-guard-proto",
        "x-guard-payment",
        "x-guard-payment-status",
        "x-guard-payment-method",
        "x-guard-shadow",
        "x-guard-purpose",
        "x-guard-mcp-tool",
        "x-guard-oauth-sub",
        "x-guard-oauth-client",
        "x-guard-oauth-scopes",
        "x-guard-oauth-issuer",
        "x-guard-origin-token",
        "x-guard-llm-key",
        "x-guard-llm-model",
        "x-guard-llm-tokens",
    ] {
        up_parts.headers.remove(hname);
    }
    for hname in &cfg.proxy.strip_untrusted_headers {
        let trimmed = hname.trim();
        if !trimmed.is_empty() {
            if let Ok(hn) = HeaderName::from_bytes(trimmed.as_bytes()) {
                up_parts.headers.remove(hn);
            }
        }
    }

    // Isolate gateway API key from upstream Ollama/vLLM; optionally inject upstream internal key
    if cfg.llm.strip_client_auth_header {
        up_parts.headers.remove(header::AUTHORIZATION);
        up_parts.headers.remove("x-api-key");
    }
    if let Some(ref up_key) = cfg.llm.upstream_api_key {
        let trimmed = up_key.trim();
        if !trimmed.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&format!("Bearer {trimmed}")) {
                up_parts.headers.insert(header::AUTHORIZATION, v);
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

    coalesce_cookie_headers(&mut up_parts.headers);
    up_parts.version = hyper::Version::HTTP_11;
    if let Some(auth) = target_uri.authority() {
        if let Ok(v) = HeaderValue::from_str(auth.as_str()) {
            up_parts.headers.insert(header::HOST, v);
        }
    }
    if !h.trust_proxy_headers {
        for hname in [
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "x-real-ip",
            "x-host",
            "forwarded",
        ] {
            up_parts.headers.remove(hname);
        }
        if cfg.proxy.forward_context_headers {
            up_parts.headers.insert(
                HeaderName::from_static("x-forwarded-proto"),
                HeaderValue::from_static(if tls_meta.is_some() { "https" } else { "http" }),
            );
        }
    }
    if cfg.proxy.forward_context_headers {
        if let Ok(v) = HeaderValue::from_str(&peer.ip().to_string()) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        super::forward::inject_verdict_headers(
            &mut up_parts.headers,
            proto_label,
            verdict,
            tls_meta,
            verified_agent,
            shadow_mode,
        );
    } else {
        up_parts.headers.remove("x-forwarded-for");
    }
    if let Ok(v) = HeaderValue::from_str(traceparent) {
        up_parts
            .headers
            .insert(HeaderName::from_static("traceparent"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&key_id) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-guard-llm-key"), v);
    }
    if let Some(ref m) = model_name {
        if let Ok(v) = HeaderValue::from_str(m) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-llm-model"), v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&est_tokens.to_string()) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-guard-llm-tokens"), v);
    }

    up_parts.uri = target_uri;
    let up_req = Request::from_parts(up_parts, Full::new(forward_bytes));
    let up_timeout = Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
    let up_res = match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => {
            h.core.record_upstream_error();
            return LlmFlowResult {
                resp: plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                model_name,
                blocked: shadowed_block,
                upstream: UpstreamOutcome::TransportError,
            };
        }
        Err(_) => {
            h.core.record_upstream_error();
            return LlmFlowResult {
                resp: plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"),
                model_name,
                blocked: shadowed_block,
                upstream: UpstreamOutcome::TransportError,
            };
        }
    };

    // Stream LLM response (including SSE token streams) straight through with zero extra buffering
    let (mut res_parts, res_body) = up_res.into_parts();
    let upstream_outcome = UpstreamOutcome::Responded(res_parts.status.as_u16());
    strip_hop_by_hop(&mut res_parts.headers);
    strip_protected_upstream_cookies(&mut res_parts.headers);
    LlmFlowResult {
        resp: Response::from_parts(res_parts, res_body.boxed()),
        model_name,
        blocked: shadowed_block,
        upstream: upstream_outcome,
    }
}
