//! Upstream HTTP request normalization, anti-smuggling validation, hop-by-hop header stripping,
//! protected upstream cookie isolation, WebSocket & HTML checks.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use guardkit_core::config::ProxyCfg;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Uri, Version};

use super::ConnTlsMeta;

/// End-to-end headers that a client MUST NEVER be allowed to strip by naming them inside
/// `Connection: ...` (mitigates Hop-by-Hop Header Abuse / CVE-2026-26365).
const PROTECTED_END_TO_END: &[&str] = &[
    "content-length",
    "host",
    "cookie",
    "authorization",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "origin",
    "referer",
    "user-agent",
    "content-type",
    "accept",
    "accept-language",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-dest",
];

/// Validate inbound HTTP framing before security evaluation or upstream downgrade
/// (mitigates CL.TE / TE.CL / H2C / HTTP/1.0 smuggling — CVE-2026-2835, CVE-2026-2833).
pub(crate) fn validate_ingress_framing(
    version: Version,
    headers: &HeaderMap,
) -> Result<(), &'static str> {
    if headers.get_all(header::HOST).iter().count() > 1 {
        return Err("smuggling_multiple_host");
    }

    let cl_vals: Vec<&HeaderValue> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    let te_vals: Vec<&HeaderValue> = headers.get_all(header::TRANSFER_ENCODING).iter().collect();

    if !cl_vals.is_empty() && !te_vals.is_empty() {
        return Err("smuggling_cl_and_te");
    }

    if !cl_vals.is_empty() {
        let mut canonical: Option<u64> = None;
        for v in &cl_vals {
            let Ok(s) = v.to_str() else {
                return Err("smuggling_invalid_cl");
            };
            // Reject comma-separated conflicting Content-Length values as well
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("smuggling_invalid_cl");
                }
                let Ok(n) = p.parse::<u64>() else {
                    return Err("smuggling_invalid_cl");
                };
                match canonical {
                    None => canonical = Some(n),
                    Some(prev) if prev != n => return Err("smuggling_conflicting_cl"),
                    _ => {}
                }
            }
        }
    }

    if !te_vals.is_empty() {
        if version == Version::HTTP_10 || version == Version::HTTP_2 || version == Version::HTTP_3 {
            return Err("smuggling_disallowed_te");
        }
        if te_vals.len() > 1 {
            return Err("smuggling_multiple_te");
        }
        let Ok(s) = te_vals[0].to_str() else {
            return Err("smuggling_invalid_te");
        };
        if !s.trim().eq_ignore_ascii_case("chunked") {
            return Err("smuggling_invalid_te");
        }
    }

    for up in headers.get_all(header::UPGRADE) {
        if let Ok(s) = up.to_str() {
            if s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("h2c"))
            {
                return Err("smuggling_h2c_upgrade");
            }
        }
    }

    Ok(())
}

/// Remove any upstream `Set-Cookie` headers attempting to overwrite GuardKit's own signed cookies
/// (`guard_sid` or `guard_consent`) so a compromised upstream app cannot forge or reset proxy state.
pub(crate) fn strip_protected_upstream_cookies(headers: &mut HeaderMap) {
    let mut kept: Vec<HeaderValue> = Vec::new();
    let mut removed_any = false;
    for val in headers.get_all(header::SET_COOKIE) {
        let is_protected = val
            .to_str()
            .ok()
            .and_then(|s| s.split(';').next())
            .and_then(|kv| kv.split('=').next())
            .map(|name| {
                let n = name.trim();
                n.eq_ignore_ascii_case("guard_sid") || n.eq_ignore_ascii_case("guard_consent")
            })
            .unwrap_or(false);
        if is_protected {
            removed_any = true;
        } else {
            kept.push(val.clone());
        }
    }
    if removed_any {
        headers.remove(header::SET_COOKIE);
        for v in kept {
            headers.append(header::SET_COOKIE, v);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_upstream_request(
    req: Request<Incoming>,
    upstream_base: &str,
    norm_path: &str,
    peer: &SocketAddr,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
    proxy_cfg: &ProxyCfg,
    trust_proxy_headers: bool,
) -> Result<Request<Incoming>, String> {
    let (mut parts, body) = req.into_parts();
    // Forward the exact canonical normalized path that GuardKit inspected/authorized
    // (preserving query string) to eliminate allowlist/upstream parser differentials.
    let target_str = match parts.uri.query() {
        Some(q) => format!("{upstream_base}{norm_path}?{q}"),
        None => format!("{upstream_base}{norm_path}"),
    };
    let target_uri: Uri = target_str
        .parse()
        .map_err(|e| format!("invalid uri {target_str}: {e}"))?;

    strip_hop_by_hop(&mut parts.headers);
    parts.headers.remove(header::HOST);

    // Strip client-supplied guard telemetry & untrusted internal framework headers (e.g. CVE-2025-29927)
    parts.headers.remove("x-guard-ja4");
    parts.headers.remove("x-guard-ja4h");
    parts.headers.remove("x-guard-h2fp");
    parts.headers.remove("x-guard-tls-browser");
    parts.headers.remove("x-guard-score");
    parts.headers.remove("x-guard-action");
    parts.headers.remove("x-guard-agent");
    parts.headers.remove("x-guard-unknowns");
    parts.headers.remove("x-guard-proto");
    parts.headers.remove("x-guard-payment");
    parts.headers.remove("x-guard-payment-status");
    parts.headers.remove("x-guard-payment-method");
    parts.headers.remove("x-guard-shadow");
    parts.headers.remove("x-guard-purpose");
    parts.headers.remove("x-guard-mcp-tool");
    parts.headers.remove("x-guard-origin-token");
    parts.headers.remove("x-guard-oauth-sub");
    parts.headers.remove("x-guard-oauth-client");
    parts.headers.remove("x-guard-oauth-scopes");
    parts.headers.remove("x-guard-oauth-issuer");
    parts.headers.remove("x-guard-llm-key");
    parts.headers.remove("x-guard-llm-model");
    parts.headers.remove("x-guard-llm-tokens");
    for hname in &proxy_cfg.strip_untrusted_headers {
        let trimmed = hname.trim();
        if !trimmed.is_empty() {
            if let Ok(hn) = HeaderName::from_bytes(trimmed.as_bytes()) {
                parts.headers.remove(hn);
            }
        }
    }
    if let Some(ref tok) = proxy_cfg.origin_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if let Ok(v) = HeaderValue::from_str(trimmed) {
                parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-origin-token"), v);
            }
        }
    }

    let proto_label = match parts.version {
        hyper::Version::HTTP_2 => "h2",
        hyper::Version::HTTP_3 => "h3",
        hyper::Version::HTTP_10 => "http/1.0",
        _ => "http/1.1",
    };
    parts.headers.insert(
        HeaderName::from_static("x-guard-proto"),
        HeaderValue::from_static(proto_label),
    );

    // Upstream HTTP connector speaks HTTP/1.1; normalize HTTP/2 client requests before forwarding.
    // RFC 9113 §8.2.3: coalesce multiple HTTP/2 `cookie` header fields with "; " before HTTP/1.1!
    coalesce_cookie_headers(&mut parts.headers);
    parts.version = hyper::Version::HTTP_11;

    if let Some(auth) = target_uri.authority() {
        if let Ok(host_val) = HeaderValue::from_str(auth.as_str()) {
            parts.headers.insert(header::HOST, host_val);
        }
    }

    // When GuardKit is the direct TLS/HTTP edge (`trust_proxy_headers=false`), strip client-supplied
    // forwarding headers so upstream frameworks (e.g. Spring ForwardedHeaderFilter) cannot suffer
    // X-Forwarded-Host cache poisoning, spoofed client IPs, or scheme confusion.
    if !trust_proxy_headers {
        parts.headers.remove("x-forwarded-for");
        parts.headers.remove("x-forwarded-host");
        parts.headers.remove("x-forwarded-proto");
        parts.headers.remove("x-forwarded-port");
        parts.headers.remove("x-real-ip");
        parts.headers.remove("x-host");
        parts.headers.remove("forwarded");
        if proxy_cfg.forward_context_headers {
            parts.headers.insert(
                HeaderName::from_static("x-forwarded-proto"),
                HeaderValue::from_static(if tls_meta.is_some() { "https" } else { "http" }),
            );
        }
    }

    if proxy_cfg.forward_context_headers {
        // Set or append peer IP in X-Forwarded-For
        let peer_ip = peer.ip().to_string();
        let xff_val = if trust_proxy_headers {
            match parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            {
                Some(existing) if !existing.is_empty() => format!("{existing}, {peer_ip}"),
                _ => peer_ip,
            }
        } else {
            peer_ip
        };
        if let Ok(v) = HeaderValue::from_str(&xff_val) {
            parts
                .headers
                .insert(HeaderName::from_static("x-forwarded-for"), v);
        }

        if let Ok(v) = HeaderValue::from_str(&verdict.score.to_string()) {
            parts
                .headers
                .insert(HeaderName::from_static("x-guard-score"), v);
        }
        if let Ok(v) = HeaderValue::from_str(verdict.action) {
            parts
                .headers
                .insert(HeaderName::from_static("x-guard-action"), v);
        }
        if let Some(ref mid) = verdict.mandate_id {
            let val = if mid.contains(':') {
                mid.clone()
            } else {
                format!("verified:{mid}")
            };
            if let Ok(v) = HeaderValue::from_str(&val) {
                parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-agent"), v);
            }
        }
        if !verdict.unknowns.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&verdict.unknowns.join(",")) {
                parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-unknowns"), v);
            }
        }
        if let Some(meta) = tls_meta {
            if let Ok(v) = HeaderValue::from_str(&meta.ja4) {
                parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-ja4"), v);
            }
            if let Some(ref h2fp) = meta.h2fp {
                if let Ok(v) = HeaderValue::from_str(h2fp) {
                    parts
                        .headers
                        .insert(HeaderName::from_static("x-guard-h2fp"), v);
                }
            }
            parts.headers.insert(
                HeaderName::from_static("x-guard-tls-browser"),
                HeaderValue::from_static(if meta.is_browser { "true" } else { "false" }),
            );
        }
        if let Some(ref ja4h) = verdict.ja4h {
            if let Ok(v) = HeaderValue::from_str(ja4h) {
                parts
                    .headers
                    .insert(HeaderName::from_static("x-guard-ja4h"), v);
            }
        }
    } else {
        parts.headers.remove("x-guard-proto");
        parts.headers.remove("x-forwarded-for");
    }

    parts.uri = target_uri;
    Ok(Request::from_parts(parts, body))
}

/// Inject the canonical set of authoritative `X-Guard-*` verdict headers derived from
/// GuardKit's inspection result (never from untrusted client input).
pub(crate) fn inject_verdict_headers(
    headers: &mut HeaderMap,
    proto_label: &str,
    verdict: &guardkit_core::Verdict,
    tls_meta: Option<&ConnTlsMeta>,
    verified_agent: Option<&str>,
    shadow_mode: bool,
) {
    if let Ok(v) = HeaderValue::from_str(proto_label) {
        headers.insert(HeaderName::from_static("x-guard-proto"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&verdict.score.to_string()) {
        headers.insert(HeaderName::from_static("x-guard-score"), v);
    }
    if let Ok(v) = HeaderValue::from_str(verdict.action) {
        headers.insert(HeaderName::from_static("x-guard-action"), v);
    }
    if let Some(agent) = verified_agent {
        if let Ok(v) = HeaderValue::from_str(agent) {
            headers.insert(HeaderName::from_static("x-guard-agent"), v);
        }
    } else if let Some(ref mid) = verdict.mandate_id {
        let val = if mid.contains(':') {
            mid.clone()
        } else {
            format!("verified:{mid}")
        };
        if let Ok(v) = HeaderValue::from_str(&val) {
            headers.insert(HeaderName::from_static("x-guard-agent"), v);
        }
    }
    if !verdict.unknowns.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&verdict.unknowns.join(",")) {
            headers.insert(HeaderName::from_static("x-guard-unknowns"), v);
        }
    }
    if let Some(meta) = tls_meta {
        if let Ok(v) = HeaderValue::from_str(&meta.ja4) {
            headers.insert(HeaderName::from_static("x-guard-ja4"), v);
        }
        if let Some(ref h2fp) = meta.h2fp {
            if let Ok(v) = HeaderValue::from_str(h2fp) {
                headers.insert(HeaderName::from_static("x-guard-h2fp"), v);
            }
        }
        headers.insert(
            HeaderName::from_static("x-guard-tls-browser"),
            HeaderValue::from_static(if meta.is_browser { "true" } else { "false" }),
        );
    }
    if let Some(ref ja4h) = verdict.ja4h {
        if let Ok(v) = HeaderValue::from_str(ja4h) {
            headers.insert(HeaderName::from_static("x-guard-ja4h"), v);
        }
    }
    if shadow_mode {
        headers.insert(
            HeaderName::from_static("x-guard-shadow"),
            HeaderValue::from_static("true"),
        );
    }
}

pub(crate) fn coalesce_cookie_headers(headers: &mut HeaderMap) {
    let mut joined = String::new();
    let mut count = 0usize;
    for val in headers.get_all(header::COOKIE) {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if !joined.is_empty() {
                    joined.push_str("; ");
                }
                joined.push_str(trimmed);
                count += 1;
            }
        }
    }
    if count > 1 {
        if let Ok(hv) = HeaderValue::from_str(&joined) {
            headers.insert(header::COOKIE, hv);
        }
    }
}

pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let mut extra: HashSet<String> = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    extra.insert(t);
                }
            }
        }
    }

    const HOP_BY_HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    ];
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    for name in extra {
        if PROTECTED_END_TO_END.contains(&name.as_str()) {
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(hn);
        }
    }
}

pub(crate) fn is_websocket_upgrade(headers: &HashMap<String, String>) -> bool {
    let has_ws = headers
        .get("upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let has_conn = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false);
    has_ws && has_conn
}

pub(crate) fn is_injectable_html(headers: &HeaderMap) -> bool {
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|c| c.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    if !is_html {
        return false;
    }
    let compressed = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|c| c.to_str().ok())
        .map(|s| {
            let low = s.trim().to_ascii_lowercase();
            !low.is_empty() && low != "identity"
        })
        .unwrap_or(false);
    !compressed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_http2_multiple_cookie_headers_for_http1_upstream() {
        let mut hm = HeaderMap::new();
        hm.append(header::COOKIE, HeaderValue::from_static("a=1"));
        hm.append(header::COOKIE, HeaderValue::from_static("b=2"));
        hm.append(header::COOKIE, HeaderValue::from_static("c=3"));
        coalesce_cookie_headers(&mut hm);
        let vals: Vec<&str> = hm
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(vals, vec!["a=1; b=2; c=3"]);
    }

    #[test]
    fn hop_by_hop_cannot_strip_protected_end_to_end_headers() {
        // CVE-2026-26365 regression: client lists Cookie/Authorization/Content-Length/XFF in Connection
        let mut hm = HeaderMap::new();
        hm.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, cookie, authorization, content-length, x-forwarded-for, x-custom-hop"),
        );
        hm.insert(header::COOKIE, HeaderValue::from_static("guard_sid=abc"));
        hm.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
        hm.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        hm.insert(HeaderName::from_static("x-forwarded-for"), HeaderValue::from_static("1.2.3.4"));
        hm.insert(HeaderName::from_static("x-custom-hop"), HeaderValue::from_static("drop-me"));

        strip_hop_by_hop(&mut hm);

        assert!(hm.contains_key(header::COOKIE));
        assert!(hm.contains_key(header::AUTHORIZATION));
        assert!(hm.contains_key(header::CONTENT_LENGTH));
        assert!(hm.contains_key("x-forwarded-for"));
        assert!(!hm.contains_key("x-custom-hop"));
        assert!(!hm.contains_key(header::CONNECTION));
    }

    #[test]
    fn ingress_framing_rejects_smuggling_patterns() {
        // CL + TE -> reject
        let mut cl_te = HeaderMap::new();
        cl_te.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        cl_te.insert(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(
            validate_ingress_framing(Version::HTTP_11, &cl_te),
            Err("smuggling_cl_and_te")
        );

        // Conflicting CL -> reject
        let mut bad_cl = HeaderMap::new();
        bad_cl.append(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        bad_cl.append(header::CONTENT_LENGTH, HeaderValue::from_static("20"));
        assert_eq!(
            validate_ingress_framing(Version::HTTP_11, &bad_cl),
            Err("smuggling_conflicting_cl")
        );

        // HTTP/1.0 + TE -> reject (CVE-2026-2835)
        let mut h10_te = HeaderMap::new();
        h10_te.insert(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(
            validate_ingress_framing(Version::HTTP_10, &h10_te),
            Err("smuggling_disallowed_te")
        );

        // Upgrade: h2c -> reject (h2csmuggler / CVE-2026-2833)
        let mut h2c = HeaderMap::new();
        h2c.insert(header::UPGRADE, HeaderValue::from_static("h2c"));
        assert_eq!(
            validate_ingress_framing(Version::HTTP_11, &h2c),
            Err("smuggling_h2c_upgrade")
        );

        // Duplicate Host header -> reject (CVE-2026-71554 H2->H1 smuggling)
        let mut dup_host = HeaderMap::new();
        dup_host.append(header::HOST, HeaderValue::from_static("good.example"));
        dup_host.append(header::HOST, HeaderValue::from_static("evil.example"));
        assert_eq!(
            validate_ingress_framing(Version::HTTP_2, &dup_host),
            Err("smuggling_multiple_host")
        );

        // Clean HTTP/1.1 chunked -> ok
        assert_eq!(validate_ingress_framing(Version::HTTP_11, &h10_te), Ok(()));
    }

    #[test]
    fn upstream_cannot_overwrite_guardkit_cookies() {
        let mut hm = HeaderMap::new();
        hm.append(header::SET_COOKIE, HeaderValue::from_static("session=app_ok; Path=/"));
        hm.append(header::SET_COOKIE, HeaderValue::from_static("guard_sid=forged; Path=/"));
        hm.append(header::SET_COOKIE, HeaderValue::from_static("GUARD_CONSENT=forged; Path=/"));
        strip_protected_upstream_cookies(&mut hm);
        let vals: Vec<&str> = hm
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(vals, vec!["session=app_ok; Path=/"]);
    }
}
