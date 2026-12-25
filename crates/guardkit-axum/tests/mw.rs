//! Integration tests for the guard middleware over a fake inner app service.

use axum::http::{header, HeaderName, HeaderValue, Request as HRequest, Response as HResponse};
use futures::future::BoxFuture;
use guardkit_axum::{guard_middleware, BoxBody, GuardCore, GuardSvc};
use guardkit_core::{now_ms, Config};
use http_body_util::{BodyExt, Full};
use tower_service::Service;

fn bok(b: impl Into<bytes::Bytes>) -> BoxBody {
    Full::new(b.into()).boxed()
}

fn full(b: Vec<u8>) -> HResponse<BoxBody> {
    HResponse::new(bok(b))
}

/// Fake inner app serving html on /html, empty body elsewhere.
#[derive(Clone)]
struct App;

impl Service<HRequest<Vec<u8>>> for App {
    type Response = HResponse<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<'static, Result<HResponse<BoxBody>, std::convert::Infallible>>;

    fn poll_ready(
        &mut self,
        _cx: &mut futures::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HRequest<Vec<u8>>) -> Self::Future {
        let uri = req.uri().clone();
        Box::pin(async move {
            if uri.path() == "/html" {
                return Ok(HResponse::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header("x-app-header", "preserved")
                    .body(bok(
                        "<html><head><title>App</title></head><body><h1>hi</h1><p>content</p></body></html>",
                    ))
                    .unwrap());
            }
            Ok(full(b"ok-inner".to_vec()))
        })
    }
}

fn run(svc: &GuardSvc<App>, req: HRequest<Vec<u8>>) -> HResponse<BoxBody> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut s = svc.clone();
    rt.block_on(Service::call(&mut s, req)).unwrap()
}

fn body_string(resp: HResponse<BoxBody>) -> String {
    let bytes = futures::executor::block_on(resp.into_body().collect())
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn get(path: &str, pairs: &[(&'static str, &str)]) -> HRequest<Vec<u8>> {
    let mut b = HRequest::get(path);
    for (k, v) in pairs {
        let hn: HeaderName = k.parse().unwrap();
        let kv = HeaderValue::from_str(v).unwrap();
        b = b.header(hn, kv);
    }
    b.body(Vec::new()).unwrap()
}

fn post(path: &str, body: Vec<u8>, pairs: &[(&'static str, &str)]) -> HRequest<Vec<u8>> {
    let mut b = HRequest::post(path);
    for (k, v) in pairs {
        let hn: HeaderName = k.parse().unwrap();
        let kv = HeaderValue::from_str(v).unwrap();
        b = b.header(hn, kv);
    }
    b.body(body).unwrap()
}

fn mk(core: GuardCore) -> GuardSvc<App> {
    guard_middleware(core).wrap(App)
}

#[test]
fn browser_allowed() {
    let svc = mk(GuardCore::new(None));
    let pairs = [
        (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "navigate"),
    ];
    let resp = run(&svc, get("/", &pairs));
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(body_string(resp), "ok-inner");
}

#[test]
fn curl_gets_pow_challenge_page_with_cookie() {
    // curl UA(25) + missing AL(15) + no sec-fetch GET(20) = 60 -> challenge HTML
    let svc = mk(GuardCore::new(None));
    let resp = run(&svc, get("/docs?q=1", &[("user-agent", "curl/8.4.0")]));
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    assert!(resp.headers().contains_key(header::SET_COOKIE));
    let body = body_string(resp);
    assert!(body.contains("data-gk-challenge"));
    assert!(body.contains("/__ghp/solve"));
}

#[test]
fn curl_tarpit_passes() {
    // Use short tarpit config so test stays fast
    let mut cfg = Config::default();
    cfg.tarpit.min_ms = 5;
    cfg.tarpit.max_ms = 10;
    let svc = mk(GuardCore::new(Some(cfg)));
    // POST (skips no_sec_fetch) + ua(25) + missingAL(15) = 40 -> tarpit -> forward
    let resp = run(
        &svc,
        post(
            "/",
            vec![],
            &[("user-agent", "curl/8.4.0"), ("sec-fetch-mode", "cors")],
        ),
    );
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(body_string(resp), "ok-inner");
}

#[test]
fn trap_action_injects_probes_and_preserves_headers() {
    // Lower trap threshold to 60 so curl GET triggers trap directly
    let mut cfg = Config::default();
    cfg.thresholds.trap = 60;
    let svc = mk(GuardCore::new(Some(cfg)));

    let resp = run(&svc, get("/html", &[("user-agent", "curl/8.4.0")]));
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers().get("x-app-header").unwrap().to_str().unwrap(),
        "preserved"
    );
    assert!(resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    let body = body_string(resp);
    assert!(body.contains("/__ghp/probe/"));
    assert!(body.contains("/__ghp/beacon/"));
    assert!(body.contains("/__ghp/labyrinth/"));
    assert!(body.contains("generator-ref"));
    assert!(body.contains("data-gk-shim"));
    assert!(body.contains("data-gk-trap"));
    // Watermark embedded in visible prose decodes back to this session
    let (wms, recs) = svc.core().decode_leaked_text(&body);
    assert_eq!(wms.len(), 1);
    assert!(wms[0].verified);
    assert_eq!(recs.len(), 1);
}

#[test]
fn labyrinth_serves_synthetic_page_and_escalates_session() {
    let mut cfg = Config::default();
    cfg.labyrinth.delay_ms = 0; // fast test
    let svc = mk(GuardCore::new(Some(cfg)));

    let c_crawler = format!("guard_sid={}", svc.core().sign_session_id("crawler1"));
    let lab = run(
        &svc,
        get("/__ghp/labyrinth/idx-seed1", &[("cookie", &c_crawler)]),
    );
    assert_eq!(lab.status().as_u16(), 200);
    assert_eq!(
        lab.headers().get("x-robots-tag").unwrap().to_str().unwrap(),
        "noindex, nofollow"
    );
    let lab_html = body_string(lab);
    assert!(lab_html.contains("/__ghp/labyrinth/sec-"));
    let (wms, _) = svc.core().decode_leaked_text(&lab_html);
    assert_eq!(wms.len(), 1);
    assert_eq!(wms[0].sid_tag, "ck:crawler1");

    // Next normal browser request from that crawler session gets challenged (labyrinth_hit=70 >= 60)
    let next = run(
        &svc,
        get(
            "/",
            &[
                ("user-agent", "Mozilla/5.0 Chrome/126.0"),
                ("accept-language", "en-US"),
                ("sec-fetch-mode", "navigate"),
                ("cookie", &c_crawler),
            ],
        ),
    );
    assert!(body_string(next).contains("data-gk-challenge"));
}

#[test]
fn beacon_telemetry_flags_webdriver_headless_agent() {
    let mut cfg = Config::default();
    cfg.tarpit.min_ms = 1;
    cfg.tarpit.max_ms = 2;
    cfg.thresholds.block = 45;
    let svc = mk(GuardCore::new(Some(cfg)));

    let c_pw = format!("guard_sid={}", svc.core().sign_session_id("pw1"));
    let b = run(
        &svc,
        post(
            "/__ghp/beacon/ptok9",
            vec![],
            &[
                ("cookie", &c_pw),
                ("x-guard-telemetry", r#"{"wd":true,"hl":false,"pl":false,"zs":false}"#),
            ],
        ),
    );
    assert_eq!(b.status().as_u16(), 204);

    // Subsequent request with perfect browser headers still gets blocked (headless_js=45 >= 45)
    let resp = run(
        &svc,
        get(
            "/",
            &[
                ("user-agent", "Mozilla/5.0 Chrome/126.0"),
                ("accept-language", "en-US"),
                ("sec-fetch-mode", "navigate"),
                ("cookie", &c_pw),
            ],
        ),
    );
    assert_eq!(resp.status().as_u16(), 403);
}

#[test]
fn block_returns_403() {
    let mut cfg = Config::default();
    cfg.thresholds.block = 60;
    let svc = mk(GuardCore::new(Some(cfg)));
    let resp = run(&svc, get("/", &[("user-agent", "curl/8.4.0")]));
    assert_eq!(resp.status().as_u16(), 403);
}

#[test]
fn probe_hit_without_beacon_escalates_and_beacon_clears_it() {
    let core = GuardCore::new(None);
    let svc = mk(core.clone());

    // Record probe hit via route
    let c_bot = format!("guard_sid={}", core.sign_session_id("bot1"));
    let probe_resp = run(
        &svc,
        get("/__ghp/probe/ptok-1", &[("cookie", &c_bot)]),
    );
    assert_eq!(probe_resp.status().as_u16(), 200);
    assert_eq!(
        probe_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "image/gif"
    );

    // Backdate hit past grace window
    let stale_ts = now_ms().saturating_sub(core.config().evidence_grace_ms + 500);
    core.note_probe_hit_at("ck:bot1", "ptok-1", stale_ts);

    // Normal browser headers + probe_hit_no_beacon(60) => challenge (60)
    let browser_headers = [
        ("user-agent", "Mozilla/5.0 Chrome/126.0"),
        ("accept-language", "en-US"),
        ("sec-fetch-mode", "navigate"),
        ("cookie", c_bot.as_str()),
    ];
    let resp_challenged = run(&svc, get("/", &browser_headers));
    assert!(body_string(resp_challenged).contains("data-gk-challenge"));

    // Now JS beacon arrives via path form /__ghp/beacon/ptok-1
    let beacon_resp = run(
        &svc,
        post(
            "/__ghp/beacon/ptok-1",
            vec![],
            &[("cookie", c_bot.as_str())],
        ),
    );
    assert_eq!(beacon_resp.status().as_u16(), 204);

    // Next request is allowed again!
    let resp_ok = run(&svc, get("/", &browser_headers));
    assert_eq!(body_string(resp_ok), "ok-inner");
}

#[test]
fn solve_verifies_pow_and_grants_grace() {
    let svc = mk(GuardCore::new(None));
    let tok = svc.core().pow_issue("ck:solver1", "/");
    let mut found = None;
    for i in 0..=500_000u32 {
        let n = format!("{i:x}");
        let hex = guardkit_core::sha256hex(&format!("{tok}{n}"));
        if hex.starts_with("000") {
            found = Some(n);
            break;
        }
    }
    let nonce = found.expect("nonce found");
    let c_solver = format!("guard_sid={}", svc.core().sign_session_id("solver1"));
    let resp = run(
        &svc,
        post(
            "/__ghp/solve",
            vec![],
            &[
                ("x-guard-challenge", &tok),
                ("x-guard-nonce", &nonce),
                ("cookie", &c_solver),
            ],
        ),
    );
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(body_string(resp), "ok");

    // Subsequent curl request with the same cookie is downgraded from challenge -> warn (forwarded)
    let next = run(
        &svc,
        get(
            "/",
            &[("user-agent", "curl/8.4.0"), ("cookie", &c_solver)],
        ),
    );
    assert_eq!(next.status().as_u16(), 200);
    assert_eq!(body_string(next), "ok-inner");
}

#[test]
fn axum_hardening_blocks_path_traversal_untrusted_xff_and_honors_shadow_mode() {
    let mut cfg = Config::default();
    cfg.allowlist.paths.push("/healthz".into());
    cfg.allowlist.ips.push("10.0.0.1".into());
    let svc = mk(GuardCore::new(Some(cfg)));

    // 1) Traversal /healthz/../secret must NOT bypass via /healthz allowlist
    let r_trav = run(&svc, get("/healthz/../secret", &[("user-agent", "curl/8.4.0")]));
    assert!(body_string(r_trav).contains("data-gk-challenge"));

    // 2) Spoofed X-Forwarded-For: 10.0.0.1 must NOT bypass IP allowlist when trust_proxy_headers=false
    let r_xff = run(
        &svc,
        get(
            "/secret",
            &[("user-agent", "curl/8.4.0"), ("x-forwarded-for", "10.0.0.1")],
        ),
    );
    assert!(body_string(r_xff).contains("data-gk-challenge"));

    // 3) Shadow mode forwards curl without challenge/block
    let mut sh_cfg = Config {
        mode: "shadow".into(),
        ..Default::default()
    };
    sh_cfg.thresholds.block = 60;
    let sh_svc = mk(GuardCore::new(Some(sh_cfg)));
    let r_sh = run(&sh_svc, get("/secret", &[("user-agent", "curl/8.4.0")]));
    assert_eq!(r_sh.status().as_u16(), 200);
    assert_eq!(body_string(r_sh), "ok-inner");
}
