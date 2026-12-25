//! Upstream HTTP request normalization, hop-by-hop header stripping, WebSocket & HTML checks.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Uri};

use super::ConnTlsMeta;

pub(crate) fn build_upstream_request(
    req: Request<Incoming>,
    upstream_base: &str,
    norm_path: &str,
    peer: &SocketAddr,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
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

    // Strip client-supplied guard telemetry headers before setting authoritative ones
    parts.headers.remove("x-guard-ja4");
    parts.headers.remove("x-guard-tls-browser");
    parts.headers.remove("x-guard-score");
    parts.headers.remove("x-guard-action");
    parts.headers.remove("x-guard-agent");
    parts.headers.remove("x-guard-unknowns");
    parts.headers.remove("x-guard-proto");
    parts.headers.remove("x-guard-payment");
    parts.headers.remove("x-guard-shadow");
    parts.headers.remove("x-guard-purpose");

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

    // Append peer IP to X-Forwarded-For
    let peer_ip = peer.ip().to_string();
    let xff_val = match parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        Some(existing) if !existing.is_empty() => format!("{existing}, {peer_ip}"),
        _ => peer_ip,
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
        parts.headers.insert(
            HeaderName::from_static("x-guard-tls-browser"),
            HeaderValue::from_static(if meta.is_browser { "true" } else { "false" }),
        );
    }

    parts.uri = target_uri;
    Ok(Request::from_parts(parts, body))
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
}
