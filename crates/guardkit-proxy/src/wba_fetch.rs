//! SSRF-protected RFC 9421 Web Bot Auth JWKS directory fetcher & TTL cache.
//!
//! Fetches `/.well-known/http-message-signatures-directory` (or `Signature-Agent` URL)
//! on demand when a request carries an unknown `keyid`, enforcing:
//! - Strict `https://` scheme (unless `allow_insecure_loopback_fetch` is explicitly enabled for tests)
//! - Optional `allowed_agent_hosts` hostname allowlist
//! - Pre-connect DNS resolution check rejecting loopback, RFC 1918 private, link-local,
//!   CGNAT, and multicast IPv4/IPv6 ranges (SSRF protection)
//! - Positive & negative TTL caching so attackers cannot amplify outbound fetches

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use guardkit_core::web_bot_auth::{parse_signature_agent_url, WebBotAuthCfg};
use guardkit_core::{now_s, GuardCore};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header, Request, Uri};
use hyper_util::client::legacy::Client;

use crate::upstream::UpstreamConnector;

const MAX_JWKS_BODY_BYTES: usize = 64 * 1024;
const NEGATIVE_CACHE_TTL_S: u64 = 60;
const MAX_CACHE_ENTRIES: usize = 1024;

#[derive(Clone, Default)]
pub struct WbaDirectoryCache {
    /// url -> expiry unix seconds (covers both successful fetches & negative failures)
    entries: Arc<Mutex<HashMap<String, u64>>>,
}

impl WbaDirectoryCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn is_fresh(&self, url: &str) -> bool {
        let now = now_s();
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(url)
            .is_some_and(|&exp| exp > now)
    }

    fn mark(&self, url: String, ttl_s: u64) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_s();
        if g.len() >= MAX_CACHE_ENTRIES {
            g.retain(|_, exp| *exp > now);
            if g.len() >= MAX_CACHE_ENTRIES {
                g.clear();
            }
        }
        g.insert(url, now.saturating_add(ttl_s));
    }
}

/// Returns true if `ip` is private, loopback, link-local, unspecified, CGNAT, or multicast.
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT 100.64.0.0/10
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
}

/// Attempt to dynamically fetch and register a Web Bot Auth JWKS directory from `Signature-Agent`.
/// Returns `true` if at least one new key was registered (caller should retry verification once).
pub async fn maybe_fetch_directory(
    cache: &WbaDirectoryCache,
    client: &Client<UpstreamConnector, Full<Bytes>>,
    core: &GuardCore,
    cfg: &WebBotAuthCfg,
    raw_signature_agent: &str,
) -> bool {
    if !cfg.auto_fetch_directories {
        return false;
    }
    let Some(url) = parse_signature_agent_url(raw_signature_agent) else {
        return false;
    };
    if cache.is_fresh(&url) {
        return false;
    }

    let Ok(uri) = url.parse::<Uri>() else {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    };
    let scheme = uri.scheme_str().unwrap_or("");
    let is_https = scheme.eq_ignore_ascii_case("https");
    if !is_https && !cfg.allow_insecure_loopback_fetch {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    }
    let Some(host) = uri.host().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string()) else {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    };

    if !cfg.allowed_agent_hosts.is_empty()
        && !cfg
            .allowed_agent_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host))
    {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    }

    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let resolved = match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
        _ => {
            cache.mark(url, NEGATIVE_CACHE_TTL_S);
            return false;
        }
    };
    if resolved.is_empty() {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    }
    if !cfg.allow_insecure_loopback_fetch
        && resolved.iter().any(|sa| is_blocked_ssrf_ip(sa.ip()))
    {
        eprintln!("wba_fetch: blocked SSRF attempt for Signature-Agent host '{host}'");
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    }

    let mut rb = Request::builder()
        .method("GET")
        .uri(uri.clone())
        .header(
            header::ACCEPT,
            "application/http-message-signatures-directory+json, application/jwk-set+json, application/json",
        );
    if let Some(auth) = uri.authority() {
        rb = rb.header(header::HOST, auth.as_str());
    }
    let Ok(req) = rb.body(Full::new(Bytes::new())) else {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    };

    let res = match tokio::time::timeout(Duration::from_secs(3), client.request(req)).await {
        Ok(Ok(r)) if r.status().is_success() => r,
        _ => {
            cache.mark(url, NEGATIVE_CACHE_TTL_S);
            return false;
        }
    };
    let Ok(col) = Limited::new(res.into_body(), MAX_JWKS_BODY_BYTES)
        .collect()
        .await
    else {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    };
    let body_str = String::from_utf8_lossy(&col.to_bytes()).into_owned();
    let policy = cfg.auto_fetch_default_policy.as_str();
    match core
        .lock_web_bot_auth()
        .register_jwk_directory(&body_str, &host, policy)
    {
        Ok(ids) if !ids.is_empty() => {
            cache.mark(url, cfg.directory_cache_ttl_s.max(60));
            true
        }
        _ => {
            cache.mark(url, NEGATIVE_CACHE_TTL_S);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocker_rejects_private_loopback_link_local_and_allows_public() {
        assert!(is_blocked_ssrf_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("10.0.0.5".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("172.16.1.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("192.168.1.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("169.254.169.254".parse().unwrap())); // cloud metadata!
        assert!(is_blocked_ssrf_ip("100.64.0.1".parse().unwrap())); // CGNAT
        assert!(is_blocked_ssrf_ip("::1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("fe80::1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("fc00::1".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("8.8.8.8".parse().unwrap()));
    }
}
