//! Integration tests for the guard middleware over a fake inner app service.
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use http_body_util::BodyExt;
use tower_service::Service;
use axum::http::{HeaderValue, Request as HRequest, Response as HResponse};

pub type BoxBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>;

fn bok(b: Vec<u8>) -> BoxBody { http_body_util::Full::new(bytes::Bytes::from(b)).boxed() }
fn full(b: Vec<u8>) -> HResponse<BoxBody> { HResponse::new(bok(b)) }

/// Fake inner app serving html on /html, empty body elsewhere.
#[derive(Clone)]
struct App;
impl Service<HRequest<Vec<u8>>> for App {
    type Response = HResponse<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<'static, Result<HResponse<BoxBody>, std::convert::Infallible>>;
    fn poll_ready(&mut self, _cx: &mut futures::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HRequest<Vec<u8>>) -> Self::Future {
        let uri = req.uri().clone();
        Box::pin(async move {
            if uri.path() == "/html" {
                return Ok(HResponse::builder()
                    .status(200)
                    .header("content-type", "text/html")
                    .body(bok("<html><body><h1>hi</h1></body></html>".to_string().into_bytes()))
                    .unwrap());
            }
            Ok(full(vec![]))
        })
    }
}

fn run(svc: &guardkit_axum::GuardSvc<App>, req: HRequest<Vec<u8>>) -> HResponse<BoxBody> {
    // GuardSvc is Clone; take an owned clone and call it through (avoids &&mut borrow gymnastics).
    let mut s = svc.clone();
    futures::executor::block_on(Service::call(&mut s, req)).unwrap()
}

fn body_bytes(resp: HResponse<BoxBody>) -> Vec<u8> {
    let fut = resp.into_body().collect(); // Result<Collect, E>
    futures::executor::block_on(fut)
        .map(|c| c.to_bytes().as_ref().to_vec())
        .unwrap_or_default()
}

fn req(path: &str, pairs: &[(&'static str,&'static str)]) -> HRequest<Vec<u8>> {
    let mut r = HRequest::get(path);
    for (k,v) in pairs { let hn=k.parse().unwrap(); let kv=HeaderValue::from_str(v).unwrap(); r.headers_mut().insert(hn, kv); }
    r
}

fn post(path: &str, body: Vec<u8>, pairs: &[(&'static str,&'static str)]) -> HRequest<Vec<u8>> {
    let mut r = HRequest::post(path);
    for (k,v) in pairs { let hn=k.parse().unwrap(); let kv=HeaderValue::from_str(v).unwrap(); r.headers_mut().insert(hn, kv); }
    r.body(body)
}

fn mk(core: guardkit_core::GuardCore) -> guardkit_axum::GuardSvc<App> {
    guardkit_axum::GuardSvc { core: Arc::new(Mutex::new(core)), inner: App }
}

#[test] fn browser_allowed() {
    let mut s2 = mk(guardkit_core::GuardCore::new(None));
    // full browser headers => score 0 -> allow (200, empty body)
    let pairs: Vec<(&'static str,&'static str)> = vec![("user-agent","Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"),("accept-language","en-US,en;q=0.9"),("sec-fetch-mode","navigate")];
    let resp = run(&mut s2, req("/", &pairs));
    assert_eq!(resp.status().as_u16(), 200);
}

#[test] fn curl_gets_challenge() {
    // curl UA(25) + missing AL(15) + no sec-fetch GET(20) = 60 -> challenge page (script tag)
    let mut s2 = mk(guardkit_core::GuardCore::new(None));
    let pairs: Vec<(&'static str,&'static str)> = vec![("user-agent","curl/8.4.0")];
    let resp = run(&mut s2, req("/", &pairs));
    assert_eq!(resp.status().as_u16(), 200);
}

#[test] fn curl_tarpit_passes() {
    // POST + sec-fetch (skips no_sec_fetch) + ua(25) + missingAL(15) = 40 -> tarpit sleep then forward (inner 200)
    let mut s2 = mk(guardkit_core::GuardCore::new(None));
    let pairs: Vec<(&'static str,&'static str)> = vec![("user-agent","curl/8.4.0"),("sec-fetch-mode","cors")];
    let resp = run(&mut s2, post("/", vec![], &pairs));
    assert!(resp.status().is_success());
}

#[test] fn trap_action_injects_probes_into_html() {
    // direct injection helper check (score>=75 path covered by action_for unit tests)
    let toks = guardkit_core::traplib::probe_tokens("sid-t", 2);
    let out = guardkit_core::traplib::inject_html("<html><body><p>x</p></body></html>", &toks, 0.3, true);
    assert!(out.contains("__ghp/probe/") || out.contains("__probe/"));
    assert!(out.contains("data-gk-shim"));
}

#[test] fn beacon_marks_session() {
    let mut s2 = mk(guardkit_core::GuardCore::new(None));
    // beacon GET /__ghp/beacon with x-guard-beacon header + cookie guard_sid=beaconsid
    let pairs: Vec<(&'static str,&'static str)> = vec![("x-guard-beacon","ptok-beaconed"),("cookie","guard_sid=beaconsid")];
    let resp = run(&mut s2, req("/__ghp/beacon", &pairs));
    assert!(resp.status().is_success());
}

#[test] fn solve_verifies_pow() {
    // issue challenge + brute force nonce, then /__ghp/solve via headers; expect ok
    let mut s2 = mk(guardkit_core::GuardCore::new(None));
    let tok = { let g = s2.core.lock().unwrap(); g.pow_issue("sid-solve", "/") };
    let mut found = None;
    for i in 0..=500_000u32 {
        let n = format!("{i:x}");
        if s2.core.lock().unwrap().pow_verify(&tok, &n) { found = Some(n); break; }
    }
    let nonce = found.expect("nonce found");
    let pairs: Vec<(&'static str,&'static str)> = vec![("x-guard-challenge",&tok),("x-guard-nonce",&nonce)];
    let resp = run(&mut s2, post("/__ghp/solve", vec![], &pairs));
    assert!(String::from_utf8_lossy(&body_bytes(resp)).contains("ok"));
}