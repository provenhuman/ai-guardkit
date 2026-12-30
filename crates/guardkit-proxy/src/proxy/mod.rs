//! Standalone guard front: TLS/JA4 layer 0 + scoring middleware + PoW challenge +
//! traplib injection over a streaming hyper 1.x HTTP/1.1 & HTTP/2 reverse proxy.

mod admin;
mod forward;
mod llm_flow;
mod mcp_flow;
mod paywall_flow;
mod pipeline;
mod routes;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::{Instant, Sleep};

use crate::upstream::UpstreamConnector;

pub use admin::{
    serve_admin, serve_admin_listener, serve_admin_listener_with_options, serve_admin_with_options,
    AdminOptions,
};
pub use guardkit_core::GuardCore;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Whether the proxy attempted and received a response from upstream, independent of whether
/// the gateway subsequently blocked or transformed the response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpstreamOutcome {
    NotReached,
    TransportError,
    Responded(u16),
}

impl UpstreamOutcome {
    pub(crate) fn status_class(self) -> &'static str {
        match self {
            Self::NotReached => "not_reached",
            Self::TransportError => "upstream_error",
            Self::Responded(code) => match code {
                100..=199 => "1xx",
                200..=299 => "2xx",
                300..=399 => "3xx",
                400..=499 => "4xx",
                500..=599 => "5xx",
                _ => "other",
            },
        }
    }
}

pub(crate) const MAX_BEACON_BODY_BYTES: usize = 4 * 1024;
pub(crate) const MAX_ADMIN_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Streaming `hyper::body::Body` adapter splicing GuardKit active deception traps
/// chunk-by-chunk with O(1) memory and no page-size cap (Gap G2).
pub(crate) struct StreamingTrapBody {
    pub(crate) inner: Incoming,
    pub(crate) injector: guardkit_core::stream_inject::HtmlStreamInjector,
    pub(crate) finished: bool,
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
    pub h2fp: Option<String>,
}

pub(crate) fn full_body(b: impl Into<Bytes>) -> ProxyBody {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed()
}

pub(crate) fn plain_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(msg))
        .unwrap()
}

pub(crate) fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap()
}

pub(crate) enum BodyReadError {
    TooLarge,
    Io,
}

pub(crate) async fn collect_limited(body: Incoming, limit: usize) -> Result<Bytes, BodyReadError> {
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

/// Runtime proxy options (proxy header trust & optional custom CA bundle for HTTPS upstreams).
#[derive(Clone, Debug, Default)]
pub struct ProxyOptions {
    pub trust_proxy_headers: bool,
    pub upstream_ca_pem: Option<Vec<u8>>,
}

#[derive(Clone)]
pub(crate) struct Handler {
    pub(crate) upstream: String,
    pub(crate) core: GuardCore,
    pub(crate) client: Client<UpstreamConnector, Incoming>,
    pub(crate) buffered_client: Client<UpstreamConnector, Full<Bytes>>,
    pub(crate) wba_cache: crate::wba_fetch::WbaDirectoryCache,
    pub(crate) tarpit_sem: Arc<Semaphore>,
    pub(crate) trust_proxy_headers: bool,
    pub(crate) redis_credits: Option<crate::redis_sync::RedisCreditLedger>,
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
        let max_conns = cfg.proxy.max_connections.max(1);
        let headroom_cap = if max_conns >= 2 { max_conns / 2 } else { 0 };
        let effective_delay_slots = cfg.tarpit.max_concurrent.min(headroom_cap);
        let redis_credits = crate::redis_sync::RedisCreditLedger::from_config(&cfg.store)?;
        Ok(Self {
            upstream: upstream.trim_end_matches('/').to_string(),
            core,
            client,
            buffered_client,
            wba_cache: crate::wba_fetch::WbaDirectoryCache::new(),
            tarpit_sem: Arc::new(Semaphore::new(effective_delay_slots)),
            trust_proxy_headers: opts.trust_proxy_headers,
            redis_credits,
        })
    }
}

pub(crate) struct DelaySlotGuard<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
    core: &'a GuardCore,
}

impl<'a> DelaySlotGuard<'a> {
    pub(crate) fn try_acquire(sem: &'a Semaphore, core: &'a GuardCore) -> Option<Self> {
        let permit = sem.try_acquire().ok()?;
        core.inc_active_delay_slots();
        Some(Self {
            _permit: permit,
            core,
        })
    }
}

impl Drop for DelaySlotGuard<'_> {
    fn drop(&mut self) {
        self.core.dec_active_delay_slots();
    }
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

/// Per-IP concurrent connection tracker with RAII release (`IpConnPermit`).
/// Bounded mathematically by the global `max_connections` semaphore (entries are removed at 0).
#[derive(Clone)]
struct IpConnTracker {
    limit: usize,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct IpConnPermit {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        let mut g = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get_mut(&self.ip) {
            if *c <= 1 {
                g.remove(&self.ip);
            } else {
                *c -= 1;
            }
        }
    }
}

impl IpConnTracker {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<IpConnPermit> {
        if self.limit == 0 {
            return Some(IpConnPermit {
                ip,
                counts: self.counts.clone(),
            });
        }
        let mut g = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let cur = g.get(&ip).copied().unwrap_or(0);
        if cur >= self.limit {
            return None;
        }
        g.insert(ip, cur + 1);
        Some(IpConnPermit {
            ip,
            counts: self.counts.clone(),
        })
    }
}

/// Wraps an `AsyncRead + AsyncWrite` stream and cleanly terminates it with `TimedOut`
/// if no bytes are read or written for `timeout` (reaps idle keep-alive / slow-hold sockets).
struct IdleTimeoutStream<S> {
    inner: S,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<S> IdleTimeoutStream<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    fn reset_timer(&mut self) {
        self.sleep.as_mut().reset(Instant::now() + self.timeout);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeoutStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut me.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    me.reset_timer();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if me.sleep.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "idle connection timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        match Pin::new(&mut me.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    me.reset_timer();
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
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
    let pcfg = core.config().proxy.clone();
    let max_conns = pcfg.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let ip_tracker = IpConnTracker::new(pcfg.max_connections_per_ip);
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
        let _ = sock.set_nodelay(true);
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            core.record_ingress_rejected_max_connections();
            eprintln!("connection limit ({max_conns}) reached, rejecting {peer}");
            drop(sock);
            continue;
        };
        let Some(ip_permit) = ip_tracker.try_acquire(peer.ip()) else {
            core.record_ingress_rejected_per_ip();
            eprintln!(
                "per-IP connection limit ({}) reached for {}, rejecting",
                pcfg.max_connections_per_ip,
                peer.ip()
            );
            drop(permit);
            drop(sock);
            continue;
        };
        core.record_ingress_accepted();

        let h = handler.clone();
        let inflight = in_flight.clone();
        let notify = drain_notify.clone();
        inflight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_permit = ip_permit;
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
    let pcfg = core.config().proxy.clone();
    let max_conns = pcfg.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let ip_tracker = IpConnTracker::new(pcfg.max_connections_per_ip);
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
        let _ = sock.set_nodelay(true);
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            core.record_ingress_rejected_max_connections();
            eprintln!("connection limit ({max_conns}) reached, rejecting {peer}");
            drop(sock);
            continue;
        };
        let Some(ip_permit) = ip_tracker.try_acquire(peer.ip()) else {
            core.record_ingress_rejected_per_ip();
            eprintln!(
                "per-IP connection limit ({}) reached for {}, rejecting",
                pcfg.max_connections_per_ip,
                peer.ip()
            );
            drop(permit);
            drop(sock);
            continue;
        };
        core.record_ingress_accepted();

        let h = handler.clone();
        let acc = acceptor.read().unwrap_or_else(|e| e.into_inner()).clone();
        let inflight = in_flight.clone();
        let notify = drain_notify.clone();
        inflight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_permit = ip_permit;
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
    let mut h2_cfg = builder.http2();
    h2_cfg
        .timer(TokioTimer::new())
        .max_concurrent_streams(pcfg.http2_max_concurrent_streams.max(1))
        .max_header_list_size(32 * 1024)
        .max_send_buf_size(256 * 1024);
    if pcfg.http2_max_pending_accept_reset_streams > 0 {
        h2_cfg.max_pending_accept_reset_streams(pcfg.http2_max_pending_accept_reset_streams);
    }
    if pcfg.idle_connection_timeout_s > 0 {
        let idle = pcfg.idle_connection_timeout_s.max(2);
        h2_cfg
            .keep_alive_interval(Some(Duration::from_secs((idle / 2).max(1))))
            .keep_alive_timeout(Duration::from_secs(idle.clamp(2, 20)));
    }

    let svc = service_fn(move |req: Request<Incoming>| {
        let hh = h.clone();
        let meta = tls_meta.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                pipeline::handle(req, peer, meta.as_ref().as_ref(), &hh).await,
            )
        }
    });

    let conn_result = if pcfg.idle_connection_timeout_s > 0 {
        let wrapped = IdleTimeoutStream::new(io, Duration::from_secs(pcfg.idle_connection_timeout_s));
        builder
            .serve_connection_with_upgrades(TokioIo::new(wrapped), svc)
            .await
    } else {
        builder
            .serve_connection_with_upgrades(TokioIo::new(io), svc)
            .await
    };

    if let Err(e) = conn_result {
        let msg = e.to_string();
        if !msg.contains("idle connection timeout") {
            eprintln!("connection error ({peer}): {msg}");
        }
    }
}

/// Convert `HeaderMap` to a lowercased `HashMap`, safely merging duplicate headers per RFC 9113
/// (`cookie` joined with `"; "` so HTTP/2 multi-cookie frames never lose `guard_sid`/`guard_consent`,
/// other repeated headers joined with `", "`).
pub(crate) fn headers_map(hm: &HeaderMap) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::with_capacity(hm.len());
    for (k, v) in hm.iter() {
        let Ok(s) = v.to_str() else { continue };
        let key = k.as_str().to_ascii_lowercase();
        let sep = if key == "cookie" { "; " } else { ", " };
        out.entry(key)
            .and_modify(|existing| {
                existing.push_str(sep);
                existing.push_str(s);
            })
            .or_insert_with(|| s.to_string());
    }
    out
}

pub(crate) fn client_ip(
    headers: &HashMap<String, String>,
    peer: SocketAddr,
    trust_proxy: bool,
    trusted_proxy_cidrs: &[String],
) -> String {
    let peer_str = peer.ip().to_string();
    let trusted_peer = trust_proxy
        && (trusted_proxy_cidrs.is_empty()
            || guardkit_core::allowlist::ip_matches_any(&peer_str, trusted_proxy_cidrs));
    if trusted_peer {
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
    peer_str
}

pub(crate) fn attach_response_headers(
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

pub(crate) fn attach_trace_headers(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_map_merges_http2_multiple_cookie_headers() {
        let mut hm = HeaderMap::new();
        hm.append(header::COOKIE, HeaderValue::from_static("a=1"));
        hm.append(header::COOKIE, HeaderValue::from_static("guard_sid=abc.def"));
        hm.append(header::COOKIE, HeaderValue::from_static("guard_consent=xyz"));
        hm.append(header::ACCEPT, HeaderValue::from_static("text/html"));
        hm.append(header::ACCEPT, HeaderValue::from_static("application/xhtml+xml"));

        let map = headers_map(&hm);
        assert_eq!(
            map.get("cookie").map(String::as_str),
            Some("a=1; guard_sid=abc.def; guard_consent=xyz")
        );
        assert_eq!(
            map.get("accept").map(String::as_str),
            Some("text/html, application/xhtml+xml")
        );
    }

    #[test]
    fn ip_conn_tracker_enforces_per_ip_cap_isolates_peers_and_cleans_up_on_drop() {
        let tracker = IpConnTracker::new(2);
        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: IpAddr = "198.51.100.20".parse().unwrap();

        let p1 = tracker.try_acquire(ip1);
        let p2 = tracker.try_acquire(ip1);
        assert!(p1.is_some());
        assert!(p2.is_some());
        // 3rd connection from ip1 rejected
        assert!(tracker.try_acquire(ip1).is_none());
        // ip2 is unaffected by ip1's exhaustion
        let p3 = tracker.try_acquire(ip2);
        assert!(p3.is_some());

        drop(p1);
        // Slot freed cleanly for ip1
        let p4 = tracker.try_acquire(ip1);
        assert!(p4.is_some());
        drop(p2);
        drop(p3);
        drop(p4);
        assert!(tracker.counts.lock().unwrap().is_empty());
    }
}
