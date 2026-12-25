//! Standalone guard front: TLS/JA4 layer 0 + scoring middleware + PoW challenge +
//! traplib injection over a streaming hyper 1.x HTTP/1.1 reverse proxy.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};

use crate::upstream::UpstreamConnector;

pub use guardkit_core::GuardCore;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Streaming `hyper::body::Body` adapter splicing GuardKit active deception traps
/// chunk-by-chunk with O(1) memory and no page-size cap (Gap G2).
struct StreamingTrapBody {
    inner: Incoming,
    injector: guardkit_core::stream_inject::HtmlStreamInjector,
    finished: bool,
}

impl Body for StreamingTrapBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        let out = self.injector.push_chunk(&data);
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                    }
                    continue;
                }
                Poll::Ready(Some(Err(e))) => {
                    self.finished = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    self.finished = true;
                    let tail = self.injector.finish();
                    if !tail.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
                    }
                    return Poll::Ready(None);
                }
            }
        }
    }
}

/// Per-connection TLS/JA4 fingerprint metadata captured before TLS handshake.
#[derive(Clone, Debug)]
pub struct ConnTlsMeta {
    pub ja4: String,
    pub is_browser: bool,
    pub reason: &'static str,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub negotiated_alpn: Option<String>,
}

fn full_body(b: impl Into<Bytes>) -> ProxyBody {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed()
}

fn plain_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(msg))
        .unwrap()
}

const MAX_BEACON_BODY_BYTES: usize = 4 * 1024;
const MAX_ADMIN_BODY_BYTES: usize = 4 * 1024 * 1024;

enum BodyReadError {
    TooLarge,
    Io,
}

async fn collect_limited(body: Incoming, limit: usize) -> Result<Bytes, BodyReadError> {
    match Limited::new(body, limit).collect().await {
        Ok(col) => Ok(col.to_bytes()),
        Err(err) => {
            if err.is::<LengthLimitError>() {
                Err(BodyReadError::TooLarge)
            } else {
                Err(BodyReadError::Io)
            }
        }
    }
}

fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap()
}

/// Runtime proxy options (proxy header trust & optional custom CA bundle for HTTPS upstreams).
#[derive(Clone, Debug, Default)]
pub struct ProxyOptions {
    pub trust_proxy_headers: bool,
    pub upstream_ca_pem: Option<Vec<u8>>,
}

#[derive(Clone)]
struct Handler {
    upstream: String,
    core: GuardCore,
    client: Client<UpstreamConnector, Incoming>,
    buffered_client: Client<UpstreamConnector, Full<Bytes>>,
    wba_cache: crate::wba_fetch::WbaDirectoryCache,
    tarpit_sem: Arc<Semaphore>,
    trust_proxy_headers: bool,
}

impl Handler {
    fn new(upstream: String, core: GuardCore, opts: &ProxyOptions) -> Result<Self, String> {
        let cfg = core.config();
        let conn_timeout = Duration::from_millis(cfg.proxy.upstream_connect_timeout_ms.max(100));
        let connector = UpstreamConnector::new(conn_timeout, opts.upstream_ca_pem.as_deref())?;
        let client: Client<UpstreamConnector, Incoming> =
            Client::builder(TokioExecutor::new()).build(connector.clone());
        let buffered_client: Client<UpstreamConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(connector);
        let max_conc = cfg.tarpit.max_concurrent.max(1);
        Ok(Self {
            upstream: upstream.trim_end_matches('/').to_string(),
            core,
            client,
            buffered_client,
            wba_cache: crate::wba_fetch::WbaDirectoryCache::new(),
            tarpit_sem: Arc::new(Semaphore::new(max_conc)),
            trust_proxy_headers: opts.trust_proxy_headers,
        })
    }
}

/// Configuration for the internal observability & administration HTTP server.
#[derive(Clone, Default)]
pub struct AdminOptions {
    /// Optional Bearer / `X-Admin-Token` secret required on admin endpoints.
    pub token: Option<String>,
    /// Optional path to `guard.json` reloaded by `POST /reload` when body is empty.
    pub config_path: Option<String>,
    /// Optional shared TLS acceptor handle reloaded atomically by `POST /reload-tls`.
    #[cfg(feature = "tls")]
    pub tls_acceptor: Option<Arc<std::sync::RwLock<tokio_rustls::TlsAcceptor>>>,
    #[cfg(feature = "tls")]
    pub tls_cert_path: Option<String>,
    #[cfg(feature = "tls")]
    pub tls_key_path: Option<String>,
}

pub async fn serve(
    addr: SocketAddr,
    upstream: String,
    core: GuardCore,
    trust_proxy_headers: bool,
) -> std::io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_with_shutdown(
        addr,
        upstream,
        core,
        ProxyOptions {
            trust_proxy_headers,
            upstream_ca_pem: None,
        },
        rx,
    )
    .await
}

/// Serve plaintext HTTP requests with HTTPS upstream support and graceful connection draining.
pub async fn serve_with_shutdown(
    addr: SocketAddr,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_listener_with_options(listener, upstream, core, opts, shutdown)
        .await
        .map_err(std::io::Error::other)
}

/// Serve plaintext HTTP requests on an already-bound `TcpListener` (useful for tests on port `0`).
pub async fn serve_listener(
    listener: TcpListener,
    upstream: String,
    core: GuardCore,
    trust_proxy_headers: bool,
) {
    let (_tx, rx) = watch::channel(false);
    let _ = serve_listener_with_options(
        listener,
        upstream,
        core,
        ProxyOptions {
            trust_proxy_headers,
            upstream_ca_pem: None,
        },
        rx,
    )
    .await;
}

/// Serve plaintext HTTP requests on an already-bound listener with full options and graceful drain.
pub async fn serve_listener_with_options(
    listener: TcpListener,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let handler = Handler::new(upstream, core.clone(), &opts)?;
    let max_conns = core.config().proxy.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
        };
        let (sock, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            eprintln!("connection limit ({max_conns}) reached, rejecting {peer}");
            drop(sock);
            continue;
        };

        let h = handler.clone();
        let inflight = in_flight.clone();
        let notify = drain_notify.clone();
        inflight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = permit;
            serve_io(sock, peer, None, h).await;
            if inflight.fetch_sub(1, Ordering::SeqCst) == 1 {
                notify.notify_waiters();
            }
        });
    }

    drain_in_flight(&in_flight, &drain_notify, core.config().proxy.drain_timeout_s).await;
    Ok(())
}

#[cfg(feature = "tls")]
pub async fn serve_tls(
    addr: SocketAddr,
    upstream: String,
    core: GuardCore,
    trust_proxy_headers: bool,
    acceptor: tokio_rustls::TlsAcceptor,
) -> std::io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_tls_with_shutdown(
        addr,
        upstream,
        core,
        ProxyOptions {
            trust_proxy_headers,
            upstream_ca_pem: None,
        },
        acceptor,
        rx,
    )
    .await
}

/// Serve TLS-terminated requests with JA4, HTTPS upstream support, and graceful draining.
#[cfg(feature = "tls")]
pub async fn serve_tls_with_shutdown(
    addr: SocketAddr,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    acceptor: tokio_rustls::TlsAcceptor,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_tls_listener_with_options(listener, upstream, core, opts, acceptor, shutdown)
        .await
        .map_err(std::io::Error::other)
}

/// Serve TLS-terminated requests with pre-handshake JA4 fingerprinting on an already-bound listener.
#[cfg(feature = "tls")]
pub async fn serve_tls_listener(
    listener: TcpListener,
    upstream: String,
    core: GuardCore,
    trust_proxy_headers: bool,
    acceptor: tokio_rustls::TlsAcceptor,
) {
    let (_tx, rx) = watch::channel(false);
    let _ = serve_tls_listener_with_options(
        listener,
        upstream,
        core,
        ProxyOptions {
            trust_proxy_headers,
            upstream_ca_pem: None,
        },
        acceptor,
        rx,
    )
    .await;
}

/// Serve TLS-terminated requests on an already-bound listener with full options and graceful drain.
#[cfg(feature = "tls")]
pub async fn serve_tls_listener_with_options(
    listener: TcpListener,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    acceptor: tokio_rustls::TlsAcceptor,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let shared = Arc::new(std::sync::RwLock::new(acceptor));
    serve_tls_listener_with_reload(listener, upstream, core, opts, shared, shutdown).await
}

/// Serve TLS-terminated requests with a hot-reloadable `Arc<RwLock<TlsAcceptor>>`.
#[cfg(feature = "tls")]
pub async fn serve_tls_with_reload(
    addr: SocketAddr,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    acceptor: Arc<std::sync::RwLock<tokio_rustls::TlsAcceptor>>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_tls_listener_with_reload(listener, upstream, core, opts, acceptor, shutdown)
        .await
        .map_err(std::io::Error::other)
}

/// Serve TLS-terminated requests on an already-bound listener with a hot-reloadable acceptor.
#[cfg(feature = "tls")]
pub async fn serve_tls_listener_with_reload(
    listener: TcpListener,
    upstream: String,
    core: GuardCore,
    opts: ProxyOptions,
    acceptor: Arc<std::sync::RwLock<tokio_rustls::TlsAcceptor>>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let handler = Handler::new(upstream, core.clone(), &opts)?;
    let max_conns = core.config().proxy.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
        };
        let (sock, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            eprintln!("connection limit ({max_conns}) reached, rejecting {peer}");
            drop(sock);
            continue;
        };

        let h = handler.clone();
        let acc = acceptor
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let inflight = in_flight.clone();
        let notify = drain_notify.clone();
        inflight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = permit;
            match crate::tls::accept_with_ja4(sock, &acc, &h.core).await {
                Ok((tls_stream, meta)) => {
                    serve_io(tls_stream, peer, meta, h).await;
                }
                Err(e) => {
                    eprintln!("tls accept error ({peer}): {e}");
                }
            }
            if inflight.fetch_sub(1, Ordering::SeqCst) == 1 {
                notify.notify_waiters();
            }
        });
    }

    drain_in_flight(&in_flight, &drain_notify, core.config().proxy.drain_timeout_s).await;
    Ok(())
}

async fn drain_in_flight(in_flight: &AtomicUsize, notify: &Notify, timeout_s: u64) {
    let remaining = in_flight.load(Ordering::SeqCst);
    if remaining == 0 {
        return;
    }
    eprintln!("draining {remaining} in-flight connection(s) (deadline {timeout_s}s)...");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_s.max(1));
    while in_flight.load(Ordering::SeqCst) > 0 {
        if tokio::time::timeout_at(deadline, notify.notified())
            .await
            .is_err()
        {
            eprintln!(
                "drain timeout reached with {} connection(s) still open",
                in_flight.load(Ordering::SeqCst)
            );
            break;
        }
    }
}

async fn serve_io<I>(io: I, peer: SocketAddr, tls_meta: Option<ConnTlsMeta>, h: Handler)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_meta = Arc::new(tls_meta);
    let pcfg = h.core.config().proxy.clone();
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_millis(
            pcfg.http1_header_read_timeout_ms.max(500),
        ));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(pcfg.http2_max_concurrent_streams.max(1));

    let conn_result = builder
        .serve_connection_with_upgrades(
            TokioIo::new(io),
            service_fn(move |req: Request<Incoming>| {
                let hh = h.clone();
                let meta = tls_meta.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        handle(req, peer, meta.as_ref().as_ref(), &hh).await,
                    )
                }
            }),
        )
        .await;

    if let Err(e) = conn_result {
        eprintln!("connection error ({peer}): {e}");
    }
}

fn headers_map(hm: &HeaderMap) -> HashMap<String, String> {
    hm.iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_ascii_lowercase(), s.to_string()))
        })
        .collect()
}

fn client_ip(headers: &HashMap<String, String>, peer: SocketAddr, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(v) = headers.get("x-real-ip") {
            let s = v.trim();
            if !s.is_empty() {
                return s.to_string();
            }
        }
        if let Some(v) = headers.get("x-forwarded-for") {
            if let Some(first) = v.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
                return first.to_string();
            }
        }
    }
    peer.ip().to_string()
}

async fn handle(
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
    let headers = headers_map(req.headers());
    let (trace_id, span_id, traceparent) =
        guardkit_core::obs::parse_or_new_traceparent(headers.get("traceparent").map(String::as_str));
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    let ip = client_ip(&headers, peer, h.trust_proxy_headers);
    let cfg = h.core.config();
    let shadow_mode = cfg.is_shadow();
    let prefix = cfg.honeypot_prefix();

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

    // --- 1.1) W3C TDMRep (`/.well-known/tdmrep.json`) & Content Signals (`/robots.txt`) ---
    if method == hyper::Method::GET && cfg.consent.is_enabled() {
        if norm_path == "/.well-known/tdmrep.json" && cfg.consent.tdm_reservation {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=300")
                .body(full_body(guardkit_core::consent::render_tdmrep_json(
                    &cfg.consent,
                )))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
        if norm_path == "/robots.txt" && cfg.consent.content_signals_robots {
            let up_timeout =
                Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
            let existing_txt = if let Ok(up_uri) = format!("{}/robots.txt", h.upstream).parse::<Uri>() {
                let mut rb = Request::builder().method("GET").uri(up_uri.clone());
                if let Some(auth) = up_uri.authority() {
                    rb = rb.header(header::HOST, auth.as_str());
                }
                if let Ok(up_req) = rb.body(Full::new(Bytes::new())) {
                    match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req)).await {
                        Ok(Ok(res)) if res.status().is_success() => {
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
            let merged = guardkit_core::consent::merge_robots_txt(
                existing_txt.as_deref(),
                &cfg.consent,
            );
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(full_body(merged))
                .unwrap();
            return attach_response_headers(resp, &trace_id, &traceparent, &cfg.consent);
        }
    }

    // --- 1.2) Per-IP token-bucket rate limiter (runs BEFORE expensive crypto & scoring) ---
    if let guardkit_core::ratelimit::RateLimitOutcome::Limited { retry_after_s } =
        h.core.check_rate_limit(&ip, Some(&norm_path), &ua)
    {
        if !shadow_mode {
            h.core.record_trace(guardkit_core::obs::TraceRecord {
                trace_id: trace_id.clone(),
                span_id,
                ts_ms: started_ms,
                duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                method: method.to_string(),
                path: norm_path,
                status: 429,
                client_ip: ip,
                sid: String::new(),
                proto: proto_label.to_string(),
                ja4: tls_meta.map(|m| m.ja4.clone()),
                score: 100,
                action: "rate_limited".to_string(),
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
        path: Some(&norm_path),
    });
    let verified_mandate = match h
        .core
        .check_mandate(&headers, method.as_str(), &norm_path, &prelim_sid)
    {
        guardkit_core::mandate::MandateOutcome::Allowed { mandate_id, .. } => Some(mandate_id),
        guardkit_core::mandate::MandateOutcome::Denied { reason, .. } => {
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
                method: method.to_string(),
                path: norm_path,
                status: status.as_u16(),
                client_ip: ip,
                sid: prelim_sid,
                proto: proto_label.to_string(),
                ja4: tls_meta.map(|m| m.ja4.clone()),
                score: 100,
                action: "block".to_string(),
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
                    &h.buffered_client,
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
                h.core.record_trace(guardkit_core::obs::TraceRecord {
                    trace_id: trace_id.clone(),
                    span_id,
                    ts_ms: started_ms,
                    duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                    method: method.to_string(),
                    path: norm_path,
                    status: 403,
                    client_ip: ip,
                    sid: prelim_sid,
                    proto: proto_label.to_string(),
                    ja4: tls_meta.map(|m| m.ja4.clone()),
                    score: 100,
                    action: "block".to_string(),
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
    let verdict = if let Some(ref agent_label) = verified_agent_header {
        guardkit_core::Verdict {
            score: 0,
            action: wba_override_action.unwrap_or("allow"),
            signals: Vec::new(),
            session_id: prelim_sid,
            ja4: tls_meta.map(|m| m.ja4.clone()),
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
            path: Some(&norm_path),
        };
        h.core.inspect(ctx)
    };
    let sid = verdict.session_id.clone();

    let mut payment_response_header: Option<String> = None;
    let mut paid_payer_header: Option<String> = None;

    let ai_purpose = if verified_agent_header.is_none() {
        guardkit_core::consent::classify_ai_purpose(&ua)
    } else {
        None
    };
    let user_triggered_agent = matches!(
        ai_purpose,
        Some(guardkit_core::consent::AiPurpose::UserTriggered)
    );
    let consent_lang = guardkit_core::consent::select_lang(
        headers.get("accept-language").map(String::as_str),
    );
    let target_return_to = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let needs_consent_ui = !shadow_mode
        && cfg.consent.is_enabled()
        && method == hyper::Method::GET
        && verified_agent_header.is_none()
        && ai_purpose.is_none()
        && !cfg.consent.is_exempt_path(&norm_path)
        && !cfg.allowlist.is_allowed(&ip, Some(&norm_path), &ua)
        && !h.core.has_valid_consent(&headers, &sid);

    // Differentiated AI usage policy when consent layer is enabled (train / ai-input / search / user-triggered)
    let purpose_override: Option<&str> = if cfg.consent.is_enabled() {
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

    let mut resp = if shadow_mode {
        None
    } else if let Some(policy) = purpose_override {
        let _ = user_triggered_agent;
        match policy {
            "block" => Some(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body(guardkit_core::consent::render_bot_policy_json(
                        &cfg.consent,
                        match ai_purpose {
                            Some(guardkit_core::consent::AiPurpose::Train) => "ai_training_prohibited",
                            Some(guardkit_core::consent::AiPurpose::AiInput) => "ai_input_prohibited",
                            Some(guardkit_core::consent::AiPurpose::UserTriggered) => "user_triggered_agent_prohibited",
                            _ => "automated_access_prohibited",
                        },
                    )))
                    .unwrap(),
            ),
            "paywall" if cfg.paywall.enabled => {
                match h.core.check_paywall(&norm_path, method.as_str(), &headers, &sid, None) {
                    guardkit_core::paywall::PaywallOutcome::Free => None,
                    guardkit_core::paywall::PaywallOutcome::Paid {
                        payer,
                        payment_response_b64,
                        ..
                    } => {
                        payment_response_header = Some(payment_response_b64);
                        paid_payer_header = Some(payer);
                        None
                    }
                    guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                        let ch = guardkit_core::paywall::build_challenge(
                            &cfg.paywall,
                            &norm_path,
                            reason,
                        );
                        Some(
                            Response::builder()
                                .status(StatusCode::PAYMENT_REQUIRED)
                                .header(header::CONTENT_TYPE, "application/json")
                                .header(header::CACHE_CONTROL, "no-store")
                                .header("payment-required", ch.payment_required_b64)
                                .header("crawler-price", ch.crawler_price)
                                .body(full_body(ch.body_json))
                                .unwrap(),
                        )
                    }
                }
            }
            _ => None, // "allow" or "allow_with_notice"
        }
    } else {
        match verdict.action {
            "block" => {
                if cfg.consent.is_enabled() && verified_wba_operator.is_some() {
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
                match h.core.check_paywall(
                    &norm_path,
                    method.as_str(),
                    &headers,
                    &sid,
                    verified_wba_operator.as_deref(),
                ) {
                    guardkit_core::paywall::PaywallOutcome::Free => None,
                    guardkit_core::paywall::PaywallOutcome::Paid {
                        payer,
                        payment_response_b64,
                        ..
                    } => {
                        payment_response_header = Some(payment_response_b64);
                        paid_payer_header = Some(payer);
                        None
                    }
                    guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                        let mut settled_via_fac = false;
                        let mut final_reason = reason;
                        if cfg.paywall.facilitator_url.is_some() {
                            if let Some(raw_sig) =
                                guardkit_core::paywall::extract_payment_signature(&headers)
                            {
                                match crate::x402::verify_and_settle(
                                    &h.buffered_client,
                                    &cfg.paywall,
                                    &norm_path,
                                    &cfg.paywall.price_usd,
                                    raw_sig,
                                )
                                .await
                                {
                                    Ok(s) => {
                                        h.core.record_external_paywall_settlement(
                                            &norm_path,
                                            method.as_str(),
                                            &sid,
                                            &s.payer,
                                            s.transaction.as_deref(),
                                        );
                                        payment_response_header = Some(s.payment_response_b64);
                                        paid_payer_header = Some(s.payer);
                                        settled_via_fac = true;
                                    }
                                    Err(err_reason) => {
                                        final_reason = err_reason;
                                    }
                                }
                            }
                        }
                        if settled_via_fac {
                            None
                        } else {
                            let ch = guardkit_core::paywall::build_challenge(
                                &cfg.paywall,
                                &norm_path,
                                final_reason,
                            );
                            Some(
                                Response::builder()
                                    .status(StatusCode::PAYMENT_REQUIRED)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header(header::CACHE_CONTROL, "no-store")
                                    .header("payment-required", ch.payment_required_b64)
                                    .header("crawler-price", ch.crawler_price)
                                    .body(full_body(ch.body_json))
                                    .unwrap(),
                            )
                        }
                    }
                }
            }
            "challenge" => {
                if needs_consent_ui && cfg.consent.should_show_interstitial("challenge") {
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        true,
                    ))
                } else {
                    Some(challenge_response(&h.core, &prefix, &sid, target_return_to))
                }
            }
            "tarpit" => {
                if needs_consent_ui && cfg.consent.should_show_interstitial("tarpit") {
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        false,
                    ))
                } else {
                    if let Ok(_permit) = h.tarpit_sem.try_acquire() {
                        let delay = h.core.tarpit_delay_ms();
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    None
                }
            }
            other => {
                if needs_consent_ui && cfg.consent.should_show_interstitial(other) {
                    Some(consent_interstitial_response(
                        &h.core,
                        &cfg.consent,
                        &prefix,
                        &sid,
                        consent_lang,
                        target_return_to,
                        false,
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
            method: method.to_string(),
            path: norm_path,
            status,
            client_ip: ip,
            sid,
            proto: proto_label.to_string(),
            ja4: verdict.ja4.clone(),
            score: verdict.score,
            action: verdict.action.to_string(),
            signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
            agent: verified_agent_header,
            payment: paid_payer_header.map(|p| format!("paid:{p}")),
            mcp_tool: None,
            unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
        });
        return attach_response_headers(early, &trace_id, &traceparent, &cfg.consent);
    }

    // --- 2.5) MCP Security Gateway inspection (OWASP MCP Top 10) ---
    if method == hyper::Method::POST
        && guardkit_core::mcp::McpInspector::matches_path(&cfg.mcp, &norm_path)
    {
        let (mcp_resp, mcp_tool) = handle_mcp_request(
            req,
            peer,
            &ip,
            tls_meta,
            &verdict,
            verified_agent_header.as_deref(),
            paid_payer_header.as_deref(),
            payment_response_header.as_deref(),
            &traceparent,
            h,
        )
        .await;
        let status = mcp_resp.status().as_u16();
        h.core.record_trace(guardkit_core::obs::TraceRecord {
            trace_id: trace_id.clone(),
            span_id,
            ts_ms: started_ms,
            duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
            method: method.to_string(),
            path: norm_path,
            status,
            client_ip: ip,
            sid,
            proto: proto_label.to_string(),
            ja4: verdict.ja4.clone(),
            score: verdict.score,
            action: if status >= 400 {
                "block".to_string()
            } else {
                verdict.action.to_string()
            },
            signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
            agent: verified_agent_header,
            payment: paid_payer_header.map(|p| format!("paid:{p}")),
            mcp_tool,
            unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
        });
        return attach_trace_headers(mcp_resp, &trace_id, &traceparent);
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
    let mut upstream_res =
        match tokio::time::timeout(up_timeout, h.client.request(upstream_req)).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            eprintln!("upstream error: {e}");
            let r = plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway");
            h.core.record_trace(guardkit_core::obs::TraceRecord {
                trace_id: trace_id.clone(),
                span_id,
                ts_ms: started_ms,
                duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                method: method.to_string(),
                path: norm_path,
                status: 502,
                client_ip: ip,
                sid,
                proto: proto_label.to_string(),
                ja4: verdict.ja4.clone(),
                score: verdict.score,
                action: verdict.action.to_string(),
                signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                agent: verified_agent_header,
                payment: paid_payer_header.map(|p| format!("paid:{p}")),
                mcp_tool: None,
                unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
            });
            return attach_trace_headers(r, &trace_id, &traceparent);
        }
        Err(_) => {
            eprintln!("upstream response timeout ({}ms)", up_timeout.as_millis());
            let r = plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout");
            h.core.record_trace(guardkit_core::obs::TraceRecord {
                trace_id: trace_id.clone(),
                span_id,
                ts_ms: started_ms,
                duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
                method: method.to_string(),
                path: norm_path,
                status: 504,
                client_ip: ip,
                sid,
                proto: proto_label.to_string(),
                ja4: verdict.ja4.clone(),
                score: verdict.score,
                action: verdict.action.to_string(),
                signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
                agent: verified_agent_header,
                payment: paid_payer_header.map(|p| format!("paid:{p}")),
                mcp_tool: None,
                unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
            });
            return attach_trace_headers(r, &trace_id, &traceparent);
        }
    };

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

    // Strip hop-by-hop headers from upstream response
    let (mut parts, body) = upstream_res.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    if let Some(ref pay_resp) = payment_response_header {
        if let Ok(v) = HeaderValue::from_str(pay_resp) {
            parts
                .headers
                .insert(HeaderName::from_static("payment-response"), v);
        }
    }
    let final_status = parts.status.as_u16();
    h.core.record_trace(guardkit_core::obs::TraceRecord {
        trace_id: trace_id.clone(),
        span_id,
        ts_ms: started_ms,
        duration_ms: guardkit_core::now_ms().saturating_sub(started_ms),
        method: method.to_string(),
        path: norm_path.clone(),
        status: final_status,
        client_ip: ip,
        sid: sid.clone(),
        proto: proto_label.to_string(),
        ja4: verdict.ja4.clone(),
        score: verdict.score,
        action: verdict.action.to_string(),
        signals: verdict.signals.iter().map(|s| s.name.to_string()).collect(),
        agent: verified_agent_header,
        payment: paid_payer_header.map(|p| format!("paid:{p}")),
        mcp_tool: None,
        unknowns: verdict.unknowns.iter().map(|u| (*u).to_string()).collect(),
    });

    // --- 4) streaming HTML injection: traps (Gap G2) and/or visible Consent notice banner ---
    let consent_banner_html = if needs_consent_ui
        && cfg.consent.mode.eq_ignore_ascii_case("notice")
        && is_injectable_html(&parts.headers)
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

    if !shadow_mode && verdict.action == "trap" && is_injectable_html(&parts.headers) {
        let count = cfg.honeypot.tokens_per_page;
        let toks = guardkit_core::traplib::probe_tokens(&sid, count);
        h.core.register_probes(&sid, &toks);
        let wm_pair = if cfg.traps.watermark {
            Some(h.core.issue_watermark(
                &sid,
                &norm_path,
                tls_meta.map(|m| m.ja4.as_str()),
            ))
        } else {
            None
        };
        let lab_seed = if cfg.labyrinth.enabled {
            let s = guardkit_core::labyrinth::entry_seed(&sid, &norm_path);
            h.core.register_labyrinth_seed(&sid, &s);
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
        // Remove Content-Length so hyper uses chunked transfer encoding on the injected stream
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

fn attach_response_headers(
    mut resp: Response<ProxyBody>,
    trace_id: &str,
    traceparent: &str,
    consent: &guardkit_core::consent::ConsentCfg,
) -> Response<ProxyBody> {
    resp = attach_trace_headers(resp, trace_id, traceparent);
    for (k, v) in guardkit_core::consent::machine_headers(consent) {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            resp.headers_mut().insert(hn, hv);
        }
    }
    resp
}

fn attach_trace_headers(
    mut resp: Response<ProxyBody>,
    trace_id: &str,
    traceparent: &str,
) -> Response<ProxyBody> {
    if let Ok(v) = HeaderValue::from_str(trace_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-request-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(traceparent) {
        resp.headers_mut()
            .insert(HeaderName::from_static("traceparent"), v);
    }
    resp
}

fn build_upstream_request(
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

fn strip_hop_by_hop(headers: &mut HeaderMap) {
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

fn is_websocket_upgrade(headers: &HashMap<String, String>) -> bool {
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

fn is_injectable_html(headers: &HeaderMap) -> bool {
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

#[allow(clippy::too_many_arguments)]
async fn try_guard_route(
    h: &Handler,
    prefix: &str,
    headers: &HashMap<String, String>,
    ua: &str,
    ip: &str,
    full_path: &str,
    subpath: &str,
    tls_meta: Option<&ConnTlsMeta>,
    req: Request<Incoming>,
) -> Option<Response<ProxyBody>> {
    let core = &h.core;
    let ctx = guardkit_core::Ctx {
        headers,
        method: "GET",
        ua,
        ip,
        session: None,
        ja3_browser: tls_meta.map(|m| m.is_browser),
        ja4: tls_meta.map(|m| m.ja4.as_str()),
        path: Some(full_path),
    };
    let sid = core.resolve_sid(&ctx);

    if let Some(tok) = subpath.strip_prefix("/probe/") {
        if !tok.is_empty() {
            core.note_probe_hit(&sid, tok);
        }
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/gif")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::from_static(
                    guardkit_core::traplib::TRANSPARENT_GIF,
                )))
                .unwrap(),
        );
    }

    if subpath == "/beacon" || subpath.starts_with("/beacon/") {
        let mut tokens = Vec::new();
        if let Some(tok) = subpath.strip_prefix("/beacon/") {
            if !tok.is_empty() {
                tokens.push(tok.to_string());
            }
        }
        if let Some(t) = headers.get("x-guard-beacon") {
            if !t.is_empty() {
                tokens.push(t.clone());
            }
        }
        // Parse optional JS behavioral telemetry from header or JSON POST body (hard-capped stream)
        let mut telemetry: Option<guardkit_core::BeaconTelemetry> = headers
            .get("x-guard-telemetry")
            .and_then(|raw| serde_json::from_str(raw).ok());
        if telemetry.is_none() {
            match collect_limited(req.into_body(), MAX_BEACON_BODY_BYTES).await {
                Ok(b) if !b.is_empty() => {
                    telemetry = serde_json::from_slice(&b).ok();
                }
                Err(BodyReadError::TooLarge) => {
                    return Some(plain_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Beacon payload too large",
                    ));
                }
                _ => {}
            }
        }
        if !tokens.is_empty() || telemetry.is_some() {
            core.mark_beacon_with_telemetry(&sid, &tokens, telemetry.as_ref());
        }
        return Some(empty_response(StatusCode::NO_CONTENT));
    }

    let cfg = core.config();
    if cfg.labyrinth.enabled
        && (subpath == "/labyrinth" || subpath.starts_with("/labyrinth/"))
    {
        let seed = subpath.strip_prefix("/labyrinth/").unwrap_or("root");
        core.note_labyrinth_hit(&sid, seed);
        if cfg.labyrinth.delay_ms > 0 {
            if let Ok(_permit) = h.tarpit_sem.try_acquire() {
                tokio::time::sleep(std::time::Duration::from_millis(
                    cfg.labyrinth.delay_ms,
                ))
                .await;
            }
        }
        let wm_pair = if cfg.traps.watermark {
            Some(core.issue_watermark(&sid, full_path, tls_meta.map(|m| m.ja4.as_str())))
        } else {
            None
        };
        let page = guardkit_core::labyrinth::render_page(
            prefix,
            seed,
            &cfg.labyrinth,
            wm_pair.as_ref().map(|(_, zw)| zw.as_str()),
            wm_pair.as_ref().map(|(cid, _)| cid.as_str()),
        );
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header("x-robots-tag", "noindex, nofollow")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(page))
                .unwrap(),
        );
    }

    if subpath == "/topup" && cfg.paywall.enabled {
        let topup_path = format!("{prefix}/topup");
        let raw_sig = guardkit_core::paywall::extract_payment_signature(headers);
        let Some(sig) = raw_sig else {
            let ch = guardkit_core::paywall::build_topup_challenge(
                &cfg.paywall,
                &topup_path,
                "topup_payment_required",
            );
            return Some(
                Response::builder()
                    .status(StatusCode::PAYMENT_REQUIRED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-required", ch.payment_required_b64)
                    .header("crawler-price", ch.crawler_price)
                    .body(full_body(ch.body_json))
                    .unwrap(),
            );
        };

        // Try external x402 facilitator first (if configured), else self-hosted HMAC receipt for topup_price_usd
        let settlement: Result<(String, Option<String>, String), &'static str> =
            if cfg.paywall.facilitator_url.is_some() {
                crate::x402::verify_and_settle(
                    &h.buffered_client,
                    &cfg.paywall,
                    &topup_path,
                    &cfg.paywall.topup_price_usd,
                    sig,
                )
                .await
                .map(|s| (s.payer, s.transaction, s.payment_response_b64))
            } else {
                let mut topup_cfg = cfg.paywall.clone();
                topup_cfg.price_usd = cfg.paywall.topup_price_usd.clone();
                topup_cfg.free_paths.clear();
                topup_cfg.protected_paths.clear();
                match core
                    .lock_paywall()
                    .check_payment(&topup_cfg, &topup_path, headers, None)
                {
                    guardkit_core::paywall::PaywallOutcome::Paid {
                        payer,
                        payment_response_b64,
                        ..
                    } => Ok((payer, None, payment_response_b64)),
                    guardkit_core::paywall::PaywallOutcome::Required { reason } => Err(reason),
                    guardkit_core::paywall::PaywallOutcome::Free => Err("unexpected_free"),
                }
            };

        match settlement {
            Ok((payer, tx_hash, pay_resp_b64)) => {
                let (effective_sid, set_sid_cookie) = if sid.starts_with("ck:") {
                    (sid.clone(), None)
                } else {
                    let (ck_sid, signed_val) = core.mint_session_cookie();
                    (
                        ck_sid,
                        Some(format!(
                            "guard_sid={signed_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
                        )),
                    )
                };
                let added = cfg.paywall.topup_pack_credits.max(1);
                let bal = core.lock_paywall().add_credits(&effective_sid, added);
                core.record_external_paywall_settlement(
                    &topup_path,
                    "POST",
                    &effective_sid,
                    &payer,
                    tx_hash.as_deref(),
                );
                let body = serde_json::json!({
                    "settled": true,
                    "payer": payer,
                    "sid": effective_sid,
                    "credits_added": added,
                    "balance": bal,
                    "transaction": tx_hash,
                })
                .to_string();
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-response", pay_resp_b64);
                if let Some(ck) = set_sid_cookie {
                    resp = resp.header(header::SET_COOKIE, ck);
                }
                return Some(resp.body(full_body(body)).unwrap());
            }
            Err(reason) => {
                let ch = guardkit_core::paywall::build_topup_challenge(
                    &cfg.paywall,
                    &topup_path,
                    reason,
                );
                return Some(
                    Response::builder()
                        .status(StatusCode::PAYMENT_REQUIRED)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("payment-required", ch.payment_required_b64)
                        .header("crawler-price", ch.crawler_price)
                        .body(full_body(ch.body_json))
                        .unwrap(),
                );
            }
        }
    }

    if subpath == "/consent" {
        let form_bytes = match collect_limited(req.into_body(), 4096).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                return Some(plain_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Consent payload too large",
                ))
            }
            Err(BodyReadError::Io) => {
                return Some(plain_response(
                    StatusCode::BAD_REQUEST,
                    "Failed to read consent form",
                ))
            }
        };
        let form = guardkit_core::consent::parse_form_urlencoded(&form_bytes);
        let return_to = guardkit_core::consent::sanitize_return_to(
            form.get("return_to").map(String::as_str).unwrap_or("/"),
        );

        let (effective_sid, set_sid_cookie) = if sid.starts_with("ck:") {
            (sid.clone(), None)
        } else {
            let (ck_sid, signed_val) = core.mint_session_cookie();
            (
                ck_sid,
                Some(format!(
                    "guard_sid={signed_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
                )),
            )
        };

        // Optional combined PoW verification when consent interstitial was paired with a PoW challenge
        if let (Some(tok), Some(nonce)) = (form.get("pow_token"), form.get("pow_nonce")) {
            if !tok.is_empty() && !nonce.is_empty() {
                let _ = core.pow_verify_for(tok, nonce, Some(&effective_sid));
            }
        }

        let lang = guardkit_core::consent::select_lang(
            headers.get("accept-language").map(String::as_str),
        );
        let (consent_cookie, _) = core.record_consent(
            &effective_sid,
            ip,
            tls_meta.map(|m| m.ja4.as_str()),
            ua,
            lang,
        );
        let max_age_s = cfg.consent.cookie_ttl_days.max(1).saturating_mul(86_400);
        let mut resp = Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, return_to)
            .header(header::CACHE_CONTROL, "no-store")
            .header(
                header::SET_COOKIE,
                format!(
                    "guard_consent={consent_cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}"
                ),
            );
        if let Some(sid_ck) = set_sid_cookie {
            resp = resp.header(header::SET_COOKIE, sid_ck);
        }
        return Some(resp.body(full_body(Bytes::new())).unwrap());
    }

    if subpath == "/solve" {
        let tok = headers
            .get("x-guard-challenge")
            .or_else(|| headers.get("x-guard-token"))
            .cloned()
            .unwrap_or_default();
        let nonce = headers.get("x-guard-nonce").cloned().unwrap_or_default();
        let ok = core.pow_verify_for(&tok, &nonce, Some(&sid));
        return Some(if ok {
            plain_response(StatusCode::OK, "ok")
        } else {
            plain_response(StatusCode::FORBIDDEN, "fail")
        });
    }

    None
}

fn challenge_response(
    core: &GuardCore,
    prefix: &str,
    sid: &str,
    redirect_path: &str,
) -> Response<ProxyBody> {
    let (effective_sid, set_cookie) = if sid.starts_with("ck:") {
        (sid.to_string(), None)
    } else {
        let (ck_sid, signed_val) = core.mint_session_cookie();
        (
            ck_sid,
            Some(format!(
                "guard_sid={signed_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
            )),
        )
    };

    let tok = core.pow_issue(&effective_sid, redirect_path);
    let html = guardkit_core::traplib::challenge_html(
        prefix,
        &tok,
        core.config().pow_difficulty,
        redirect_path,
    );

    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ck) = set_cookie {
        b = b.header(header::SET_COOKIE, ck);
    }
    b.body(full_body(html)).unwrap()
}

fn consent_interstitial_response(
    core: &GuardCore,
    consent_cfg: &guardkit_core::consent::ConsentCfg,
    prefix: &str,
    sid: &str,
    lang: &str,
    redirect_path: &str,
    with_pow: bool,
) -> Response<ProxyBody> {
    let (effective_sid, set_cookie) = if sid.starts_with("ck:") {
        (sid.to_string(), None)
    } else {
        let (ck_sid, signed_val) = core.mint_session_cookie();
        (
            ck_sid,
            Some(format!(
                "guard_sid={signed_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
            )),
        )
    };

    let pow_tok = if with_pow {
        Some(core.pow_issue(&effective_sid, redirect_path))
    } else {
        None
    };
    let diff = core.config().pow_difficulty;
    let html = guardkit_core::consent::render_interstitial_page(
        consent_cfg,
        prefix,
        lang,
        redirect_path,
        pow_tok.as_deref().map(|t| (t, diff)),
    );

    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ck) = set_cookie {
        b = b.header(header::SET_COOKIE, ck);
    }
    b.body(full_body(html)).unwrap()
}

/// Bind and serve the internal observability/admin HTTP server without auth (convenience).
pub async fn serve_admin(addr: SocketAddr, core: GuardCore) -> std::io::Result<()> {
    serve_admin_with_options(addr, core, AdminOptions::default()).await
}

/// Bind and serve the internal observability/admin HTTP server with optional Bearer auth & reload.
pub async fn serve_admin_with_options(
    addr: SocketAddr,
    core: GuardCore,
    opts: AdminOptions,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_admin_listener_with_options(listener, core, opts).await;
    Ok(())
}

pub async fn serve_admin_listener(listener: TcpListener, core: GuardCore) {
    serve_admin_listener_with_options(listener, core, AdminOptions::default()).await;
}

pub async fn serve_admin_listener_with_options(
    listener: TcpListener,
    core: GuardCore,
    opts: AdminOptions,
) {
    let opts = Arc::new(opts);
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("admin accept error: {e}");
                continue;
            }
        };
        let c = core.clone();
        let o = opts.clone();
        tokio::spawn(async move {
            let conn = Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    service_fn(move |req: Request<Incoming>| {
                        let cc = c.clone();
                        let oo = o.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(handle_admin(req, &cc, &oo).await)
                        }
                    }),
                )
                .await;
            if let Err(e) = conn {
                eprintln!("admin connection error ({peer}): {e}");
            }
        });
    }
}

fn check_admin_auth(
    req: &Request<Incoming>,
    norm_path: &str,
    opts: &AdminOptions,
    cfg: &guardkit_core::Config,
) -> bool {
    let Some(ref expected) = opts.token else {
        return true;
    };
    if !cfg.obs.auth_health_endpoints && (norm_path == "/healthz" || norm_path == "/readyz") {
        return true;
    }
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            if guardkit_core::obs::constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    if let Some(tok) = req
        .headers()
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
    {
        if guardkit_core::obs::constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    false
}

async fn read_admin_body(body: Incoming) -> Result<Bytes, Response<ProxyBody>> {
    match collect_limited(body, MAX_ADMIN_BODY_BYTES).await {
        Ok(b) => Ok(b),
        Err(BodyReadError::TooLarge) => Err(plain_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Admin payload too large",
        )),
        Err(BodyReadError::Io) => Err(plain_response(
            StatusCode::BAD_REQUEST,
            "Failed to read body",
        )),
    }
}

async fn handle_admin(
    req: Request<Incoming>,
    core: &GuardCore,
    opts: &AdminOptions,
) -> Response<ProxyBody> {
    let cfg = core.config();
    let norm_path = guardkit_core::obs::normalize_path(req.uri().path());
    if !check_admin_auth(&req, &norm_path, opts, &cfg) {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::WWW_AUTHENTICATE, "Bearer realm=\"guardkit-admin\"")
            .body(full_body(r#"{"error":"unauthorized"}"#))
            .unwrap();
    }

    match (req.method().as_str(), norm_path.as_str()) {
        ("GET", "/healthz") => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(r#"{"status":"ok"}"#))
            .unwrap(),
        ("GET", "/readyz") => {
            let snap = core.stats_snapshot();
            let body = serde_json::json!({
                "status": "ready",
                "active_sessions": snap.active_sessions,
                "audit_rows": snap.audit_rows,
                "requests_total": snap.requests_total,
            })
            .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(body))
                .unwrap()
        }
        ("GET", "/traces") => {
            let query = req.uri().query().unwrap_or("");
            let mut limit = 50usize;
            let mut action: Option<String> = None;
            let mut min_score: Option<u32> = None;
            let mut trace_id: Option<String> = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k {
                        "limit" => {
                            if let Ok(n) = v.parse::<usize>() {
                                limit = n;
                            }
                        }
                        "action" if !v.is_empty() => action = Some(v.to_string()),
                        "min_score" => min_score = v.parse::<u32>().ok(),
                        "trace_id" if !v.is_empty() => trace_id = Some(v.to_string()),
                        _ => {}
                    }
                }
            }
            let rows = core.query_traces(
                limit,
                action.as_deref(),
                min_score,
                trace_id.as_deref(),
            );
            let json = serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/reload") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let new_cfg = if !bytes.is_empty() {
                match serde_json::from_slice::<guardkit_core::Config>(&bytes) {
                    Ok(c) => c,
                    Err(e) => {
                        return plain_response(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid config JSON: {e}"),
                        )
                    }
                }
            } else if let Some(ref p) = opts.config_path {
                match std::fs::read_to_string(p) {
                    Ok(txt) => match serde_json::from_str::<guardkit_core::Config>(&txt) {
                        Ok(c) => c,
                        Err(e) => {
                            return plain_response(
                                StatusCode::BAD_REQUEST,
                                format!("Invalid config file '{p}': {e}"),
                            )
                        }
                    },
                    Err(e) => {
                        return plain_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to read config '{p}': {e}"),
                        )
                    }
                }
            } else {
                return plain_response(
                    StatusCode::BAD_REQUEST,
                    "Provide config JSON in body or start with --config PATH",
                );
            };
            core.reload_config(new_cfg);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(r#"{"reloaded":true}"#))
                .unwrap()
        }
        ("POST", "/reload-tls") => {
            #[cfg(feature = "tls")]
            {
                let Some(ref holder) = opts.tls_acceptor else {
                    return plain_response(
                        StatusCode::BAD_REQUEST,
                        "TLS hot-reload is only available when running with --tls-cert/--tls-key",
                    );
                };
                let bytes = match read_admin_body(req.into_body()).await {
                    Ok(b) => b,
                    Err(r) => return r,
                };
                let new_acceptor = if !bytes.is_empty() {
                    let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            return plain_response(
                                StatusCode::BAD_REQUEST,
                                format!("Invalid JSON: {e}"),
                            )
                        }
                    };
                    let cert = v.get("cert_pem").and_then(|x| x.as_str()).unwrap_or("");
                    let key = v.get("key_pem").and_then(|x| x.as_str()).unwrap_or("");
                    if cert.is_empty() || key.is_empty() {
                        return plain_response(
                            StatusCode::BAD_REQUEST,
                            "cert_pem and key_pem are required",
                        );
                    }
                    match crate::tls::build_tls_acceptor_from_pem(cert.as_bytes(), key.as_bytes()) {
                        Ok(a) => a,
                        Err(e) => return plain_response(StatusCode::BAD_REQUEST, e),
                    }
                } else if let (Some(ref cert_p), Some(ref key_p)) =
                    (&opts.tls_cert_path, &opts.tls_key_path)
                {
                    match crate::tls::load_tls_acceptor(cert_p, key_p) {
                        Ok(a) => a,
                        Err(e) => return plain_response(StatusCode::INTERNAL_SERVER_ERROR, e),
                    }
                } else {
                    return plain_response(
                        StatusCode::BAD_REQUEST,
                        "Provide cert_pem/key_pem JSON or start with --tls-cert/--tls-key",
                    );
                };
                *holder.write().unwrap_or_else(|e| e.into_inner()) = new_acceptor;
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(r#"{"tls_reloaded":true}"#))
                    .unwrap()
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = req;
                plain_response(StatusCode::NOT_IMPLEMENTED, "TLS feature disabled")
            }
        }
        ("GET", "/stats") => {
            let snap = core.stats_snapshot();
            let json = serde_json::to_string_pretty(&snap).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("GET", "/metrics") => {
            let prom = core.stats_snapshot().to_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(prom))
                .unwrap()
        }
        ("POST", "/decode") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let (watermarks, attributions) = core.decode_leaked_text(&text);
            let canaries = guardkit_core::watermark::extract_canary_ids(&text);
            let payload = serde_json::json!({
                "watermarks": watermarks,
                "canaries": canaries,
                "attributions": attributions,
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(payload.to_string()))
                .unwrap()
        }
        ("GET", "/state") => {
            let snap = core.export_state();
            let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/sync") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            match serde_json::from_slice::<guardkit_core::StateSnapshot>(&bytes) {
                Ok(snap) => {
                    let merged = core.import_state(snap);
                    let payload = serde_json::json!({ "merged_sessions": merged });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(full_body(payload.to_string()))
                        .unwrap()
                }
                Err(e) => plain_response(StatusCode::BAD_REQUEST, format!("Invalid snapshot: {e}")),
            }
        }
        ("GET", "/audit") => {
            let bundle = core.audit_bundle();
            let json = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("GET", "/consent/evidence") => {
            let query = req.uri().query().unwrap_or("");
            let sid = query
                .split('&')
                .find_map(|pair| pair.split_once('=').filter(|(k, _)| *k == "sid").map(|(_, v)| v))
                .unwrap_or("");
            if sid.is_empty() {
                return plain_response(StatusCode::BAD_REQUEST, "sid query parameter is required");
            }
            let ev = core.consent_evidence(sid);
            let json = serde_json::to_string_pretty(&ev).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/mandates") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let signed: guardkit_core::mandate::SignedMandate = match serde_json::from_slice(&bytes) {
                Ok(m) => m,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid mandate JSON: {e}")),
            };
            match core.register_mandate(signed) {
                Ok(id) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(serde_json::json!({ "mandate_id": id }).to_string()))
                    .unwrap(),
                Err(reason) => plain_response(StatusCode::FORBIDDEN, reason),
            }
        }
        ("POST", "/mandates/revoke") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")),
            };
            let id = v.get("mandate_id").and_then(|x| x.as_str()).unwrap_or("");
            let revoked = core.revoke_mandate(id);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(serde_json::json!({ "revoked": revoked }).to_string()))
                .unwrap()
        }
        ("POST", "/replay") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let candidate: guardkit_core::Config = match serde_json::from_slice(&bytes) {
                Ok(c) => c,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid config JSON: {e}")),
            };
            let diff = core.replay_policy(&candidate);
            let json = serde_json::to_string_pretty(&diff).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/web-bot-auth/keys") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")),
            };
            // Accepts either a JWKS wrapper `{"operator":"...","policy":"allow","jwks":{"keys":[...]}}`
            // or a direct `WebBotKey` JSON object.
            if let Some(jwks) = v.get("jwks") {
                let operator = v.get("operator").and_then(|x| x.as_str()).unwrap_or("unknown");
                let policy = v.get("policy").and_then(|x| x.as_str()).unwrap_or("allow");
                let jwks_str = jwks.to_string();
                match core
                    .lock_web_bot_auth()
                    .register_jwk_directory(&jwks_str, operator, policy)
                {
                    Ok(ids) => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(full_body(serde_json::json!({ "registered_keyids": ids }).to_string()))
                        .unwrap(),
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                }
            } else {
                match serde_json::from_value::<guardkit_core::web_bot_auth::WebBotKey>(v) {
                    Ok(k) => match core.lock_web_bot_auth().register_key(k) {
                        Ok(id) => Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(full_body(serde_json::json!({ "registered_keyids": [id] }).to_string()))
                            .unwrap(),
                        Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                    },
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, format!("Invalid WebBotKey JSON: {e}")),
                }
            }
        }
        ("POST", "/paywall/credits") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")),
            };
            let payer = v.get("payer").and_then(|x| x.as_str()).unwrap_or("");
            let amount = v.get("credits").and_then(|x| x.as_u64()).unwrap_or(0);
            if payer.is_empty() {
                return plain_response(StatusCode::BAD_REQUEST, "payer is required");
            }
            let bal = core.lock_paywall().add_credits(payer, amount);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(
                    serde_json::json!({ "payer": payer, "balance": bal }).to_string(),
                ))
                .unwrap()
        }
        ("POST", "/paywall/receipt") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")),
            };
            let payer = v.get("payer").and_then(|x| x.as_str()).unwrap_or("agent");
            let resource = v.get("resource").and_then(|x| x.as_str()).unwrap_or("*");
            let amount = v
                .get("amount")
                .and_then(|x| x.as_str())
                .unwrap_or(&cfg.paywall.price_usd);
            let ttl = v.get("ttl_s").and_then(|x| x.as_u64()).unwrap_or(300);
            let nonce = v
                .get("nonce")
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| guardkit_core::random_hex(8));
            let token = guardkit_core::paywall::mint_receipt_token(
                payer,
                resource,
                amount,
                guardkit_core::now_s() + ttl,
                &nonce,
                &cfg.paywall.receipt_secret,
            );
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(
                    serde_json::json!({ "payment_signature": token, "nonce": nonce }).to_string(),
                ))
                .unwrap()
        }
        ("GET", "/mcp/pins") => {
            let pins = core.lock_mcp().list_pins();
            let json = serde_json::to_string_pretty(&pins).unwrap_or_else(|_| "[]".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/mcp/pins") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")),
            };
            if v.get("reset").and_then(|x| x.as_bool()) == Some(true) {
                core.lock_mcp().reset_pins();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(r#"{"reset":true}"#))
                    .unwrap();
            }
            let tool = v.get("tool").and_then(|x| x.as_str()).unwrap_or("");
            let sha = v.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
            if tool.is_empty() || sha.is_empty() {
                return plain_response(StatusCode::BAD_REQUEST, "tool and sha256 are required");
            }
            core.lock_mcp().set_pin(tool.to_string(), sha.to_string());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(
                    serde_json::json!({ "pinned": tool, "sha256": sha }).to_string(),
                ))
                .unwrap()
        }
        _ => plain_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mcp_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    client_ip_str: &str,
    tls_meta: Option<&ConnTlsMeta>,
    verdict: &guardkit_core::Verdict,
    verified_agent: Option<&str>,
    paid_payer: Option<&str>,
    payment_response: Option<&str>,
    traceparent: &str,
    h: &Handler,
) -> (Response<ProxyBody>, Option<String>) {
    let cfg = h.core.config();
    let path = guardkit_core::obs::normalize_path(req.uri().path());
    let (parts, body) = req.into_parts();
    let req_bytes = match collect_limited(body, cfg.mcp.max_body_bytes).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return (
                plain_response(StatusCode::PAYLOAD_TOO_LARGE, "MCP payload too large"),
                None,
            )
        }
        Err(BodyReadError::Io) => {
            return (
                plain_response(StatusCode::BAD_REQUEST, "Failed to read MCP body"),
                None,
            )
        }
    };

    let mcp_method_hdr = parts
        .headers
        .get("mcp-method")
        .and_then(|v| v.to_str().ok());
    let mcp_name_hdr = parts.headers.get("mcp-name").and_then(|v| v.to_str().ok());

    let (rpc_method, rpc_id, tool_name) = match h.core.inspect_mcp_request_ex(
        &path,
        &req_bytes,
        &verdict.session_id,
        Some(client_ip_str),
        verified_agent,
        mcp_method_hdr,
        mcp_name_hdr,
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
            );
        }
    };

    // Rebuild upstream request with buffered JSON-RPC payload and normalized path
    let target_str = match parts.uri.query() {
        Some(q) => format!("{}{path}?{q}", h.upstream),
        None => format!("{}{path}", h.upstream),
    };
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(_) => return (plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"), tool_name),
    };
    let mut up_parts = parts;
    strip_hop_by_hop(&mut up_parts.headers);
    up_parts.headers.remove(header::HOST);
    up_parts.headers.remove(header::CONTENT_LENGTH);
    up_parts.headers.remove("x-guard-ja4");
    up_parts.headers.remove("x-guard-tls-browser");
    up_parts.headers.remove("x-guard-score");
    up_parts.headers.remove("x-guard-action");
    up_parts.headers.remove("x-guard-agent");
    up_parts.headers.remove("x-guard-payment");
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
    if let Ok(v) = HeaderValue::from_str(&peer.ip().to_string()) {
        up_parts
            .headers
            .insert(HeaderName::from_static("x-forwarded-for"), v);
    }
    if let Some(agent) = verified_agent {
        if let Ok(v) = HeaderValue::from_str(agent) {
            up_parts
                .headers
                .insert(HeaderName::from_static("x-guard-agent"), v);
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
    }
    up_parts.uri = target_uri;
    let up_req = Request::from_parts(up_parts, Full::new(req_bytes));

    let up_timeout = Duration::from_millis(cfg.proxy.upstream_response_timeout_ms.max(100));
    let up_res = match tokio::time::timeout(up_timeout, h.buffered_client.request(up_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return (plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"), tool_name),
        Err(_) => {
            return (
                plain_response(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"),
                tool_name,
            )
        }
    };
    let (mut res_parts, res_body) = up_res.into_parts();
    strip_hop_by_hop(&mut res_parts.headers);
    if let Some(pay_resp) = payment_response {
        if let Ok(v) = HeaderValue::from_str(pay_resp) {
            res_parts
                .headers
                .insert(HeaderName::from_static("payment-response"), v);
        }
    }

    // For `tools/list`, inspect upstream response (both JSON and Streamable HTTP SSE)
    // for Tool Poisoning & SHA-256 pin mismatches!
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
                )
            }
            Err(BodyReadError::Io) => {
                return (
                    plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                    tool_name,
                )
            }
        };
        let is_sse = res_parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);
        let inspect_out = if is_sse {
            h.core
                .inspect_mcp_tools_list_sse(&path, &res_bytes, &verdict.session_id)
        } else {
            h.core
                .inspect_mcp_tools_list(&path, &res_bytes, &verdict.session_id)
        };
        if let guardkit_core::mcp::McpResponseOutcome::Poisoned {
            tool_name: poisoned_tool,
            reason,
        } = inspect_out
        {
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
            );
        }
        res_parts.headers.remove(header::CONTENT_LENGTH);
        if let Ok(v) = HeaderValue::from_str(&res_bytes.len().to_string()) {
            res_parts.headers.insert(header::CONTENT_LENGTH, v);
        }
        return (Response::from_parts(res_parts, full_body(res_bytes)), tool_name);
    }

    (Response::from_parts(res_parts, res_body.boxed()), tool_name)
}
