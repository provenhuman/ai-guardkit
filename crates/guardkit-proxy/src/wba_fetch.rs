//! SSRF-protected RFC 9421 Web Bot Auth JWKS directory fetcher & TTL cache.
//!
//! Fetches `/.well-known/http-message-signatures-directory` (or `Signature-Agent` URL)
//! on demand when a request carries an unknown `keyid`, enforcing:
//! - Strict `https://` scheme (unless `allow_insecure_loopback_fetch` is explicitly enabled for tests)
//! - Optional `allowed_agent_hosts` hostname allowlist
//! - Pre-connect DNS resolution check rejecting loopback, RFC 1918 private, link-local,
//!   CGNAT, and multicast IPv4/IPv6 ranges — AND pinning the TCP connection directly to the
//!   validated `SocketAddr` (eliminating DNS-rebinding TOCTOU!)
//! - Bounded dynamic key registration (`register_jwk_directory_dynamic`)
//! - Positive & negative TTL caching so attackers cannot amplify outbound fetches

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use guardkit_core::web_bot_auth::{parse_signature_agent_url, WebBotAuthCfg};
use guardkit_core::{now_s, GuardCore};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header, Request, Uri};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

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
    let segs = ip.segments();
    let seg0 = segs[0];
    let seg1 = segs[1];
    // Deprecated IPv4-compatible IPv6 (::w.x.y.z)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || seg0 == 0x2002 // 2002::/16 6to4 (can embed private/loopback IPv4)
        || (seg0 == 0x2001 && seg1 == 0x0000) // 2001:0000::/32 Teredo (RFC 4380)
        || (seg0 == 0x2001 && seg1 == 0x0db8) // 2001:db8::/32 Documentation
        || (seg0 == 0x0064 && seg1 == 0xff9b) // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
        || (seg0 == 0x0100 && seg1 == 0x0000 && segs[2] == 0 && segs[3] == 0) // 100::/64 Discard-Only
}

/// Attempt to dynamically fetch and register a Web Bot Auth JWKS directory from `Signature-Agent`.
/// Connects directly to the validated `SocketAddr` to eliminate DNS-rebinding TOCTOU.
/// Returns `true` if at least one new key was registered (caller should retry verification once).
pub async fn maybe_fetch_directory(
    cache: &WbaDirectoryCache,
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
    let Some(host) = uri
        .host()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
    else {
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

    // Pin TCP connect directly to the first validated SocketAddr (no second DNS lookup!)
    let target_addr = resolved[0];
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/.well-known/http-message-signatures-directory");
    let host_header = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| host.clone());

    let Some(body_bytes) = tokio::time::timeout(
        Duration::from_secs(3),
        fetch_pinned_http1(target_addr, &host, &host_header, path_and_query, is_https),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    else {
        cache.mark(url, NEGATIVE_CACHE_TTL_S);
        return false;
    };

    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
    let policy = cfg.auto_fetch_default_policy.as_str();
    match core
        .lock_web_bot_auth()
        .register_jwk_directory_dynamic(&body_str, &host, policy)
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

async fn fetch_pinned_http1(
    addr: SocketAddr,
    sni_host: &str,
    host_header: &str,
    path_and_query: &str,
    is_https: bool,
) -> Result<Bytes, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let _ = tcp.set_nodelay(true);

    if is_https {
        #[cfg(feature = "tls")]
        {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string())
                .map_err(|_| "invalid SNI host".to_string())?;
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("tls connect: {e}"))?;
            send_http1_get(tls_stream, host_header, path_and_query).await
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = sni_host;
            Err("https JWKS fetch requires tls feature".into())
        }
    } else {
        send_http1_get(tcp, host_header, path_and_query).await
    }
}

async fn send_http1_get<S>(
    io: S,
    host_header: &str,
    path_and_query: &str,
) -> Result<Bytes, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("http1 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header(header::HOST, host_header)
        .header(
            header::ACCEPT,
            "application/http-message-signatures-directory+json, application/jwk-set+json, application/json",
        )
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("request build: {e}"))?;

    let res = sender
        .send_request(req)
        .await
        .map_err(|e| format!("http1 send: {e}"))?;
    if !res.status().is_success() {
        return Err(format!("non-2xx status {}", res.status()));
    }
    let col = Limited::new(res.into_body(), MAX_JWKS_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| "body limit or io error".to_string())?;
    Ok(col.to_bytes())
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
        // IPv6 transition & embedded-IPv4 SSRF bypass ranges (NAT64, 6to4, Teredo, IPv4-mapped/compat)
        assert!(is_blocked_ssrf_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("64:ff9b:1::10.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn wba_fetch_refuses_302_redirect_to_internal_metadata() {
        use hyper::service::service_fn;
        use hyper::{Response, StatusCode};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    let resp = Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "http://169.254.169.254/latest/meta-data/")
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });

        let core = GuardCore::new(None);
        let cache = WbaDirectoryCache::new();
        let cfg = WebBotAuthCfg {
            auto_fetch_directories: true,
            allow_insecure_loopback_fetch: true,
            ..Default::default()
        };

        let url = format!("\"http://{addr}/.well-known/http-message-signatures-directory\"");
        let registered = maybe_fetch_directory(&cache, &core, &cfg, &url).await;
        assert!(
            !registered,
            "JWKS fetcher must refuse 302 redirects and never follow them to metadata/internal IPs"
        );
    }
}
