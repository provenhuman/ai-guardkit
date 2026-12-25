//! guardkit-axum: Tower middleware for axum apps. Scores each request via guardkit-core,
//! injects traps into html responses, handles guard routes/beacons/probes/PoW-solve.
//! Works over any inner service producing an http::Response with a Body (no axum Server needed).
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use tower_service::Service;
use axum::http::{HeaderMap, Request as HRequest, Response as HResponse};

// NOTE: the guard layer always works with *buffered* bodies (we read whole html), so both the
// incoming and outgoing body types are Full<Bytes> behind a BoxBody alias.

pub type GuardCore = guardkit_core::GuardCore;

#[derive(Clone)]
pub struct GuardMiddleware { core: Arc<Mutex<GuardCore>> }

/// Build middleware from a shared core (same core may be handed to the proxy).
pub fn guard_middleware(core: Arc<Mutex<GuardCore>>) -> GuardMiddleware { GuardMiddleware { core } }

/// Body type used by the guard layer (full buffered bodies only).
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn bok(b: Vec<u8>) -> BoxBody { Full::new(Bytes::from(b)).boxed() }
fn full(b: Vec<u8>) -> HResponse<BoxBody> { HResponse::new(bok(b)) }

pub(crate) fn headers_map(hm: &HeaderMap) -> HashMap<String, String> {
    hm.iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_lowercase(), s.to_string()))).collect()
}

/// Tower middleware over any inner service with `Response = axum::response::Response`.
/// Guard routes (`/__ghp/beacon`, `/probe/*`, `/__ghp/solve`) are handled before the inner call;
/// non-guard requests get inspect -> action matrix -> optional trap injection.
pub struct GuardSvc<S> { core: Arc<Mutex<GuardCore>>, inner: S }

impl<S, B> Service<HRequest<B>> for GuardSvc<S>
where
    S: Service<HRequest<B>, Response = HResponse<BoxBody>> + Clone + Send + 'static,
    S::Error: Send + 'static,
    S::Future: Send + 'static, // guard futures must cross threads
    B: std::marker::Send + 'static, // request body must be Send (tower hyper contracts)
{
    type Response = HResponse<BoxBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<HResponse<BoxBody>, S::Error>>;

    fn poll_ready(&mut self, _cx: &mut futures::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        // GuardSvc keeps no shared capacity state (inner is cloned per call), so it is always ready.
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HRequest<B>) -> Self::Future {
        let mut inner = self.inner.clone();
        let core = self.core.clone();
        let method = req.method().clone();
        let uri = req.uri().clone();
        let headers = headers_map(req.headers());
        let ua = headers.get("user-agent").cloned().unwrap_or_default();
        let ip = headers.get("x-real-ip").map(String::from)
            .or_else(|| headers.get("x-forwarded-for").map(String::from))
            .unwrap_or_else(|| "-".into());

        Box::pin(async move {
            // --- 1) guard routes (handled before inner call) ---
            if let Some(path) = uri.path().strip_prefix("/__ghp") {
                if path == "/beacon" || path.starts_with("/probe/") || path == "/solve" {
                    return Ok(guard_route(&core, &headers, path));
                }
                // unknown guard subpath: fall through to inner (404 etc.)
            }

            // --- 2) resolve sid + inspect -> action ---
            let sid = {
                let g = core.lock().unwrap();
                let ctx = guardkit_core::Ctx { headers: &headers, method: method.as_str(), ua: &ua, ip: &ip, session: None, ja3_browser: None };
                g.resolve_sid(&ctx)
            };
            let verdict = {
                let mut g = core.lock().unwrap();
                let ctx = guardkit_core::Ctx { headers: &headers, method: method.as_str(), ua: &ua, ip: &ip, session: Some(&sid), ja3_browser: None };
                g.inspect(ctx)
            };
            let sid = verdict.session_id.clone();

            match verdict.action {
                "block" => return Ok(full(vec![])),
                "challenge" => return Ok(challenge_response(&core, &sid)),
                "tarpit" => tokio::time::sleep(std::time::Duration::from_millis(400)).await,
                _ => {}
            }

            // --- 3) inner call; trap injection on html when action == trap ---
            let res = S::call(&mut inner, req).await?;
            if verdict.action == "trap" {
                let ct = res.headers().get("content-type").and_then(|c| c.to_str().ok()).unwrap_or("").contains("text/html");
                if ct {
                    let toks = guardkit_core::traplib::probe_tokens(&sid, 2);
                    core.lock().unwrap().register_probes(&sid, &toks);
                    // res is moved into the body here; on success we return the injected page,
                    // on collect-failure we have no response left -> fall back to empty ok.
                    let collected = res.into_body().collect().await;
                    match collected {
                        Ok(col) => {
                            let bts = col.to_bytes().as_ref().to_vec();
                            let html = String::from_utf8_lossy(&bts).to_string();
                            return Ok(full(guardkit_core::traplib::inject_html(&html, &toks, 0.3, true).into_bytes()));
                        }
                        Err(_) => {} // collect failed: pass through empty page below
                    }
                    return Ok(full(vec![]));
                }
            }
            Ok(res)
        })
    }
}

/// Guard routes: beacon / probe hit / solve (PoW redemption).
fn guard_route(core: &Arc<Mutex<GuardCore>>, headers: &HashMap<String,String>, path: &str) -> HResponse<BoxBody> {
    // resolve sid the same way inspect does (cookie > header > ip)
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    let ip = headers.get("x-real-ip").map(String::from)
        .or_else(|| headers.get("x-forwarded-for").map(String::from))
        .unwrap_or_else(|| "-".into());
    let sid = {
        let g = core.lock().unwrap();
        let ctx = guardkit_core::Ctx { headers, method: "GET", ua: &ua, ip: &ip, session: None, ja3_browser: None };
        g.resolve_sid(&ctx)
    };

    if path == "/beacon" || path.starts_with("/probe/") {
        // mark beacons + record probe hits; body = 204 ack
        let mut g = core.lock().unwrap();
        if path == "/beacon" {
            // beacon: token delivered via header (API clients) or in the path form /__ghp/beacon/pXXXX
            if let Some(t) = headers.get("x-guard-beacon") {
                g.mark_beacons(&sid, &[t.clone()]);
            }
        } else if path.starts_with("/probe/") {
            let tok = path.strip_prefix("/probe/").unwrap_or("").to_string();
            g.note_probe_hit(&sid, &tok);
        }
        return full(vec![]);
    }

    // /solve — PoW redemption: body is nonce string; challenge token resolved from sid store
    if path == "/solve" {
        let tok = headers.get("x-guard-challenge").cloned()
            .or(headers.get("x-guard-token").map(String::from))
            .unwrap_or_default();
        let nonce = headers.get("x-guard-nonce").cloned().unwrap_or_default();
        let ok = !tok.is_empty() && core.lock().unwrap().pow_verify(&tok, &nonce);
        return full(if ok { b"ok".to_vec() } else { b"fail".to_vec() });
    }
    full(vec![])
}

fn challenge_response(core: &Arc<Mutex<GuardCore>>, sid: &str) -> HResponse<BoxBody> {
    let tok = core.lock().unwrap().pow_issue(sid, "/");
    let js = format!(r#"<script>await fetch("/__ghp/solve",{{method:"POST",headers:{{"x-guard-challenge":"{tok}"}}}}</script>"#);
    full(js.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    // minimal inner service for tests
    #[derive(Clone)] struct Echo;
    impl Service<HRequest<Vec<u8>>> for Echo {
        type Response = HResponse<BoxBody>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<'static, Result<HResponse<BoxBody>, std::convert::Infallible>>;
        fn poll_ready(&mut self, _cx: &mut futures::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn call(&mut self, _req: HRequest<Vec<u8>>) -> Self::Future {
            Box::pin(async move { Ok::<_, std::convert::Infallible>(full(vec![])) })
        }
    }
}
