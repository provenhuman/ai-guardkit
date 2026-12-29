#![forbid(unsafe_code)]

//! guardkit-axum: Tower middleware for axum apps. Scores each request via guardkit-core,
//! injects traps into html responses, handles guard routes/beacons/probes/PoW-solve,
//! rate limiting, shadow mode, Ed25519 mandates, RFC 9421 Web Bot Auth, and HTTP 402 paywall.
//! Works over any inner service producing an http::Response with a BoxBody.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{header, HeaderMap, Request as HRequest, Response as HResponse, StatusCode};
use futures::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use tokio::sync::Semaphore;
use tower_service::Service;

pub use guardkit_core::GuardCore;

/// Maximum uncompressed HTML size buffered for trap injection (2 MiB).
const MAX_TRAP_HTML_BYTES: usize = 2 * 1024 * 1024;

/// Body type used by the guard layer (full buffered bodies).
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn bok(b: impl Into<Bytes>) -> BoxBody {
    Full::new(b.into()).boxed()
}

fn plain_response(status: StatusCode, body: impl Into<Bytes>) -> HResponse<BoxBody> {
    HResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(bok(body))
        .unwrap()
}

fn empty_response(status: StatusCode) -> HResponse<BoxBody> {
    HResponse::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(bok(Bytes::new()))
        .unwrap()
}

/// Convert `HeaderMap` to a lowercased `HashMap`, safely merging duplicate headers per RFC 9113
/// (`cookie` joined with `"; "` so HTTP/2 multi-cookie frames never lose `guard_sid`/`guard_consent`).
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

fn extract_ip(
    headers: &HashMap<String, String>,
    peer_ip: Option<String>,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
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
    peer_ip.unwrap_or_else(|| "-".into())
}

#[derive(Clone)]
pub struct GuardMiddleware {
    core: GuardCore,
    tarpit_sem: Arc<Semaphore>,
    trust_proxy_headers: bool,
}

impl GuardMiddleware {
    pub fn new(core: GuardCore) -> Self {
        let max_conc = core.config().tarpit.max_concurrent.max(1);
        Self {
            core,
            tarpit_sem: Arc::new(Semaphore::new(max_conc)),
            trust_proxy_headers: false,
        }
    }

    /// Opt-in to trusting `X-Real-IP` / `X-Forwarded-For` when running behind a trusted reverse proxy.
    pub fn with_trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    pub fn core(&self) -> &GuardCore {
        &self.core
    }

    /// Wrap an inner Tower service with GuardKit protection.
    pub fn wrap<S>(&self, inner: S) -> GuardSvc<S> {
        GuardSvc {
            core: self.core.clone(),
            tarpit_sem: self.tarpit_sem.clone(),
            trust_proxy_headers: self.trust_proxy_headers,
            inner,
        }
    }
}

/// Build middleware factory from a shared `GuardCore`.
pub fn guard_middleware(core: GuardCore) -> GuardMiddleware {
    GuardMiddleware::new(core)
}

/// Tower middleware over any inner service producing `http::Response<BoxBody>`.
/// Guard routes (`{prefix}/beacon*`, `{prefix}/probe/*`, `{prefix}/solve`, `{prefix}/labyrinth/*`)
/// are handled before calling the inner service; normal requests run
/// `rate_limit -> mandate -> web_bot_auth -> inspect -> action matrix -> optional trap`.
#[derive(Clone)]
pub struct GuardSvc<S> {
    core: GuardCore,
    tarpit_sem: Arc<Semaphore>,
    trust_proxy_headers: bool,
    inner: S,
}

impl<S> GuardSvc<S> {
    pub fn new(core: GuardCore, inner: S) -> Self {
        let max_conc = core.config().tarpit.max_concurrent.max(1);
        Self {
            core,
            tarpit_sem: Arc::new(Semaphore::new(max_conc)),
            trust_proxy_headers: false,
            inner,
        }
    }

    /// Opt-in to trusting `X-Real-IP` / `X-Forwarded-For` when running behind a trusted reverse proxy.
    pub fn with_trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    pub fn core(&self) -> &GuardCore {
        &self.core
    }
}

fn build_paywall_402(
    cfg: &guardkit_core::paywall::PaywallCfg,
    path: &str,
    reason: &str,
) -> HResponse<BoxBody> {
    let ch = guardkit_core::paywall::build_challenge(cfg, path, reason);
    HResponse::builder()
        .status(StatusCode::PAYMENT_REQUIRED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("payment-required", ch.payment_required_b64)
        .header("crawler-price", ch.crawler_price)
        .body(bok(ch.body_json))
        .unwrap()
}

impl<S, B> Service<HRequest<B>> for GuardSvc<S>
where
    S: Service<HRequest<B>, Response = HResponse<BoxBody>> + Clone + Send + 'static,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = HResponse<BoxBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<HResponse<BoxBody>, S::Error>>;

    fn poll_ready(
        &mut self,
        cx: &mut futures::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HRequest<B>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let core = self.core.clone();
        let tarpit_sem = self.tarpit_sem.clone();
        let trust_proxy = self.trust_proxy_headers;
        let method = req.method().clone();
        let uri = req.uri().clone();
        let norm_path = guardkit_core::obs::normalize_path(uri.path());
        let headers = headers_map(req.headers());
        let proto_label = match req.version() {
            axum::http::Version::HTTP_2 => "h2",
            axum::http::Version::HTTP_3 => "h3",
            axum::http::Version::HTTP_10 => "http/1.0",
            _ => "http/1.1",
        };
        let ja4h = guardkit_core::ja4h::compute_ja4h(
            method.as_str(),
            proto_label,
            req.headers()
                .iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s))),
        );
        let ua = headers.get("user-agent").cloned().unwrap_or_default();
        let peer_ip = req
            .extensions()
            .get::<SocketAddr>()
            .map(|sa| sa.ip().to_string());
        let ip = extract_ip(&headers, peer_ip, trust_proxy);
        let cfg = core.config();
        let shadow_mode = cfg.is_shadow() || core.is_fp_guard_shadow_active();
        let prefix = cfg.honeypot_prefix();

        Box::pin(async move {
            // --- 1) guard routes (matched on canonical normalized path) ---
            if let Some(subpath) = norm_path.strip_prefix(&prefix) {
                if let Some(resp) = try_guard_route(
                    &core,
                    &tarpit_sem,
                    &prefix,
                    &headers,
                    &ip,
                    &norm_path,
                    subpath,
                )
                .await
                {
                    return Ok(resp);
                }
            }

            // --- 1.2) Per-IP token-bucket rate limiter ---
            if let guardkit_core::ratelimit::RateLimitOutcome::Limited { retry_after_s } =
                core.check_rate_limit(&ip, Some(&norm_path), &ua)
            {
                if !shadow_mode || cfg.rate_limit.enforce_in_shadow {
                    return Ok(HResponse::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(header::RETRY_AFTER, retry_after_s.to_string())
                        .body(bok("Too Many Requests"))
                        .unwrap());
                }
            }

            // --- 1.5) Ed25519 agent mandate check (AI Gateway mode) ---
            let prelim_sid = core.resolve_sid(&guardkit_core::Ctx {
                headers: &headers,
                method: method.as_str(),
                ua: &ua,
                ip: &ip,
                session: None,
                ja3_browser: None,
                ja4: None,
                ja4h: Some(&ja4h),
                path: Some(&norm_path),
            });
            match core.check_mandate(&headers, method.as_str(), &norm_path, &prelim_sid) {
                guardkit_core::mandate::MandateOutcome::Allowed { .. } => {
                    return S::call(&mut inner, req).await;
                }
                guardkit_core::mandate::MandateOutcome::Denied { reason, .. } => {
                    if !shadow_mode {
                        let status = if reason == "quota_exceeded" {
                            StatusCode::TOO_MANY_REQUESTS
                        } else {
                            StatusCode::FORBIDDEN
                        };
                        return Ok(plain_response(status, reason));
                    }
                    return S::call(&mut inner, req).await;
                }
                guardkit_core::mandate::MandateOutcome::NotPresent => {}
            }

            // --- 1.6) RFC 9421 Web Bot Auth verification ---
            let authority = headers
                .get("host")
                .map(String::as_str)
                .or_else(|| uri.authority().map(|a| a.as_str()))
                .unwrap_or("localhost");
            let wba_req = guardkit_core::web_bot_auth::HttpSigRequest {
                method: method.as_str(),
                authority,
                scheme: uri.scheme_str().unwrap_or("http"),
                path: uri.path(),
                query: uri.query(),
                headers: &headers,
            };
            match core.check_web_bot_auth(&wba_req, &prelim_sid) {
                guardkit_core::web_bot_auth::WebBotOutcome::NotPresent => {}
                guardkit_core::web_bot_auth::WebBotOutcome::Rejected { reason, .. } => {
                    if !shadow_mode {
                        return Ok(plain_response(StatusCode::FORBIDDEN, reason));
                    }
                    return S::call(&mut inner, req).await;
                }
                guardkit_core::web_bot_auth::WebBotOutcome::Verified {
                    operator, policy, ..
                } => {
                    if shadow_mode {
                        return S::call(&mut inner, req).await;
                    }
                    match policy.as_str() {
                        "block" => return Ok(plain_response(StatusCode::FORBIDDEN, "Forbidden")),
                        "paywall" => {
                            match core.check_paywall(
                                &norm_path,
                                method.as_str(),
                                &headers,
                                &prelim_sid,
                                Some(&operator),
                            ) {
                                guardkit_core::paywall::PaywallOutcome::Free
                                | guardkit_core::paywall::PaywallOutcome::Paid { .. } => {
                                    return S::call(&mut inner, req).await;
                                }
                                guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                                    return Ok(build_paywall_402(&cfg.paywall, &norm_path, reason));
                                }
                            }
                        }
                        "tarpit" => {
                            if let Ok(_permit) = tarpit_sem.try_acquire() {
                                let delay = core.tarpit_delay_ms();
                                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                            }
                            return S::call(&mut inner, req).await;
                        }
                        _ => return S::call(&mut inner, req).await,
                    }
                }
            }

            // --- 2) inspect -> action ---
            let ctx = guardkit_core::Ctx {
                headers: &headers,
                method: method.as_str(),
                ua: &ua,
                ip: &ip,
                session: None,
                ja3_browser: None,
                ja4: None,
                ja4h: Some(&ja4h),
                path: Some(&norm_path),
            };
            let verdict = core.inspect(ctx);
            let sid = verdict.session_id.clone();

            if !shadow_mode {
                match verdict.action {
                    "block" => return Ok(plain_response(StatusCode::FORBIDDEN, "Forbidden")),
                    "paywall" => {
                        match core.check_paywall(&norm_path, method.as_str(), &headers, &sid, None)
                        {
                            guardkit_core::paywall::PaywallOutcome::Free
                            | guardkit_core::paywall::PaywallOutcome::Paid { .. } => {}
                            guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                                return Ok(build_paywall_402(&cfg.paywall, &norm_path, reason));
                            }
                        }
                    }
                    "challenge" => {
                        let target_path = uri
                            .path_and_query()
                            .map(|pq| pq.as_str())
                            .unwrap_or("/");
                        return Ok(challenge_response(&core, &prefix, &sid, target_path));
                    }
                    "tarpit" => {
                        if let Ok(_permit) = tarpit_sem.try_acquire() {
                            let delay = core.tarpit_delay_ms();
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                    }
                    _ => {}
                }
            }

            // --- 3) inner call; trap injection on uncompressed html when action == trap ---
            let res = S::call(&mut inner, req).await?;
            if !shadow_mode && verdict.action == "trap" && is_injectable_html(res.headers()) {
                let (mut parts, body) = res.into_parts();
                let Ok(col) = body.collect().await;
                let bytes = col.to_bytes();
                if bytes.len() <= MAX_TRAP_HTML_BYTES {
                    let count = cfg.honeypot.tokens_per_page;
                    let toks = guardkit_core::traplib::probe_tokens(&sid, count);
                    core.register_probes(&sid, &toks);
                    let wm_pair = if cfg.traps.watermark {
                        Some(core.issue_watermark(&sid, &norm_path, None))
                    } else {
                        None
                    };
                    let lab_seed = if cfg.labyrinth.enabled {
                        let s = guardkit_core::labyrinth::entry_seed(&sid, &norm_path);
                        core.register_labyrinth_seed(&sid, &s);
                        Some(s)
                    } else {
                        None
                    };
                    let html = String::from_utf8_lossy(&bytes);
                    let injected = guardkit_core::traplib::inject_html_rich(
                        &html,
                        &guardkit_core::traplib::TrapContext {
                            prefix: &prefix,
                            tokens: &toks,
                            density: cfg.traps.density,
                            prompt_injection: cfg.traps.prompt_injection,
                            watermark: wm_pair.as_ref().map(|(_, zw)| zw.as_str()),
                            canary_id: wm_pair.as_ref().map(|(cid, _)| cid.as_str()),
                            labyrinth_seed: lab_seed.as_deref(),
                        },
                    );
                    let out_bytes = Bytes::from(injected);
                    parts.headers.remove(header::CONTENT_LENGTH);
                    parts.headers.remove(header::TRANSFER_ENCODING);
                    if let Ok(len_val) = out_bytes.len().to_string().parse() {
                        parts.headers.insert(header::CONTENT_LENGTH, len_val);
                    }
                    return Ok(HResponse::from_parts(parts, bok(out_bytes)));
                }
                return Ok(HResponse::from_parts(parts, bok(bytes)));
            }
            Ok(res)
        })
    }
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

/// Guard routes: `{prefix}/beacon*`, `{prefix}/probe/{tok}`, `{prefix}/solve`, `{prefix}/labyrinth/*`.
async fn try_guard_route(
    core: &GuardCore,
    tarpit_sem: &Arc<Semaphore>,
    prefix: &str,
    headers: &HashMap<String, String>,
    ip: &str,
    full_path: &str,
    subpath: &str,
) -> Option<HResponse<BoxBody>> {
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    let ctx = guardkit_core::Ctx {
        headers,
        method: "GET",
        ua: &ua,
        ip,
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some(full_path),
    };
    let sid = core.resolve_sid(&ctx);

    if let Some(tok) = subpath.strip_prefix("/probe/") {
        if !tok.is_empty() {
            core.note_probe_hit(&sid, tok);
        }
        return Some(
            HResponse::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/gif")
                .header(header::CACHE_CONTROL, "no-store")
                .body(bok(Bytes::from_static(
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
        let telemetry: Option<guardkit_core::BeaconTelemetry> = headers
            .get("x-guard-telemetry")
            .and_then(|raw| serde_json::from_str(raw).ok());
        if !tokens.is_empty() || telemetry.is_some() {
            core.mark_beacon_with_telemetry(&sid, &tokens, telemetry.as_ref());
        }
        return Some(empty_response(StatusCode::NO_CONTENT));
    }

    let cfg = core.config();
    if cfg.labyrinth.enabled && (subpath == "/labyrinth" || subpath.starts_with("/labyrinth/")) {
        let seed = subpath.strip_prefix("/labyrinth/").unwrap_or("root");
        core.note_labyrinth_hit(&sid, seed);
        if cfg.labyrinth.delay_ms > 0 {
            if let Ok(_permit) = tarpit_sem.try_acquire() {
                tokio::time::sleep(std::time::Duration::from_millis(cfg.labyrinth.delay_ms)).await;
            }
        }
        let wm_pair = if cfg.traps.watermark {
            Some(core.issue_watermark(&sid, full_path, None))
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
            HResponse::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header("x-robots-tag", "noindex, nofollow")
                .header(header::CACHE_CONTROL, "no-store")
                .body(bok(page))
                .unwrap(),
        );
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
) -> HResponse<BoxBody> {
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
    let cfg = core.config();
    let html = guardkit_core::traplib::challenge_html_with_mem(
        prefix,
        &tok,
        cfg.pow_difficulty,
        cfg.pow_memory_kib,
        redirect_path,
    );

    let mut b = HResponse::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ck) = set_cookie {
        b = b.header(header::SET_COOKIE, ck);
    }
    b.body(bok(html)).unwrap()
}
