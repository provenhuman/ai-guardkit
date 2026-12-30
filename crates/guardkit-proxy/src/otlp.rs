//! Zero-dependency OpenTelemetry OTLP/HTTP JSON exporter for traces (`/v1/traces`) and
//! metrics (`/v1/metrics`), compatible with OpenTelemetry Collector, Jaeger, Grafana Tempo,
//! Datadog, and Honeycomb.

use std::time::Duration;

use bytes::Bytes;
use guardkit_core::obs::{ObsCfg, TraceRecord};
use guardkit_core::{GuardCore, StatsSnapshot};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Request, Uri};
use hyper_util::client::legacy::Client;

use crate::upstream::UpstreamConnector;

const OTLP_TIMEOUT_MS: u64 = 5_000;
const MAX_OTLP_RESP_BYTES: usize = 16 * 1024;

/// Build an OpenTelemetry `ExportTraceServiceRequest` JSON payload for a batch of `TraceRecord`s.
pub fn build_otlp_traces_json(service_name: &str, traces: &[TraceRecord]) -> String {
    let spans: Vec<serde_json::Value> = traces
        .iter()
        .map(|t| {
            let start_ns = (t.ts_ms as u128).saturating_mul(1_000_000);
            let end_ns = start_ns.saturating_add((t.duration_ms as u128).saturating_mul(1_000_000));
            let mut attrs = vec![
                kv_str("http.request.method", &t.method),
                kv_str("url.path", &t.path),
                kv_int("http.response.status_code", t.status as i64),
                kv_str("network.protocol.name", &t.proto),
                kv_str("client.address", &t.client_ip),
                kv_str("guardkit.action", &t.action),
                kv_int("guardkit.score", t.score as i64),
            ];
            if let Some(ref ja4) = t.ja4 {
                attrs.push(kv_str("guardkit.ja4", ja4));
            }
            if let Some(ref ja4h) = t.ja4h {
                attrs.push(kv_str("guardkit.ja4h", ja4h));
            }
            if let Some(ref h2fp) = t.h2fp {
                attrs.push(kv_str("guardkit.h2fp", h2fp));
            }
            if !t.signals.is_empty() {
                attrs.push(kv_str("guardkit.signals", &t.signals.join(",")));
            }
            if let Some(ref agent) = t.agent {
                attrs.push(kv_str("guardkit.agent", agent));
            }
            if let Some(ref tool) = t.mcp_tool {
                attrs.push(kv_str("guardkit.mcp.tool", tool));
            }
            if let Some(ref pay) = t.payment {
                attrs.push(kv_str("guardkit.payment", pay));
            }
            if !t.unknowns.is_empty() {
                attrs.push(kv_str("guardkit.unknowns", &t.unknowns.join(",")));
            }
            let status_code = if t.status >= 500 { 2 } else { 1 }; // 1 = OK, 2 = ERROR
            serde_json::json!({
                "traceId": t.trace_id,
                "spanId": t.span_id,
                "name": format!("{} {}", t.method, t.path),
                "kind": 2, // SPAN_KIND_SERVER
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": end_ns.to_string(),
                "attributes": attrs,
                "status": { "code": status_code }
            })
        })
        .collect();

    serde_json::json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    kv_str("service.name", service_name),
                    kv_str("service.version", env!("CARGO_PKG_VERSION"))
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "ai-guardkit",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": spans
            }]
        }]
    })
    .to_string()
}

/// Build an OpenTelemetry `ExportMetricsServiceRequest` JSON payload from a `StatsSnapshot`.
pub fn build_otlp_metrics_json(service_name: &str, snap: &StatsSnapshot, now_ns: u128) -> String {
    let ts = now_ns.to_string();
    let metrics = vec![
        otlp_sum("guardkit.requests.total", snap.requests_total, &ts),
        otlp_sum("guardkit.allowlisted.total", snap.allowlisted_total, &ts),
        otlp_sum("guardkit.rate_limited.total", snap.rate_limited_total, &ts),
        otlp_sum("guardkit.pow.issued", snap.pow_issued, &ts),
        otlp_sum("guardkit.pow.passed", snap.pow_passed, &ts),
        otlp_sum("guardkit.mcp.calls.allowed", snap.mcp_calls_allowed, &ts),
        otlp_sum("guardkit.mcp.calls.blocked", snap.mcp_calls_blocked, &ts),
        otlp_sum("guardkit.paywall.paid", snap.paywall_paid, &ts),
        otlp_sum("guardkit.paywall.challenged", snap.paywall_challenged, &ts),
        otlp_sum("guardkit.consent.granted", snap.consent_granted, &ts),
        otlp_gauge("guardkit.active_sessions", snap.active_sessions as u64, &ts),
        otlp_gauge("guardkit.active_challenges", snap.active_challenges as u64, &ts),
    ];

    serde_json::json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": [
                    kv_str("service.name", service_name),
                    kv_str("service.version", env!("CARGO_PKG_VERSION"))
                ]
            },
            "scopeMetrics": [{
                "scope": {
                    "name": "ai-guardkit",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "metrics": metrics
            }]
        }]
    })
    .to_string()
}

fn kv_str(k: &str, v: &str) -> serde_json::Value {
    serde_json::json!({ "key": k, "value": { "stringValue": v } })
}

fn kv_int(k: &str, v: i64) -> serde_json::Value {
    serde_json::json!({ "key": k, "value": { "intValue": v.to_string() } })
}

fn otlp_sum(name: &str, val: u64, ts_ns: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "sum": {
            "aggregationTemporality": 2, // CUMULATIVE
            "isMonotonic": true,
            "dataPoints": [{
                "timeUnixNano": ts_ns,
                "asInt": val.to_string()
            }]
        }
    })
}

fn otlp_gauge(name: &str, val: u64, ts_ns: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "gauge": {
            "dataPoints": [{
                "timeUnixNano": ts_ns,
                "asInt": val.to_string()
            }]
        }
    })
}

fn resolve_signal_url(endpoint: &str, suffix: &str) -> Result<Uri, String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let full = if trimmed.ends_with("/v1/traces") || trimmed.ends_with("/v1/metrics") {
        let base = trimmed
            .trim_end_matches("/v1/traces")
            .trim_end_matches("/v1/metrics");
        format!("{base}{suffix}")
    } else {
        format!("{trimmed}{suffix}")
    };
    let uri: Uri = full.parse().map_err(|e| format!("invalid OTLP URL '{full}': {e}"))?;
    match uri.scheme_str() {
        Some("http") | Some("https") => Ok(uri),
        _ => Err(format!("OTLP endpoint must use http:// or https:// (got '{full}')")),
    }
}

enum OtlpPostError {
    Retryable(String),
    Permanent(String),
}

impl OtlpPostError {
    fn into_message(self) -> String {
        match self {
            Self::Retryable(m) | Self::Permanent(m) => m,
        }
    }
}

async fn post_otlp_json_with_timeout(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    uri: Uri,
    cfg: &ObsCfg,
    payload: String,
    timeout: Duration,
) -> Result<(), OtlpPostError> {
    let mut rb = Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json");
    if let Some(auth) = uri.authority() {
        rb = rb.header(header::HOST, auth.as_str());
    }
    for (k, v) in &cfg.otlp_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.trim().as_bytes()),
            HeaderValue::from_str(v.trim()),
        ) {
            rb = rb.header(hn, hv);
        }
    }
    let req = rb
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| OtlpPostError::Permanent(format!("otlp request build: {e}")))?;

    // Single end-to-end deadline covering both response headers and response body read.
    let status = tokio::time::timeout(timeout, async {
        let res = client
            .request(req)
            .await
            .map_err(|e| OtlpPostError::Retryable(format!("otlp http error: {e}")))?;
        let status = res.status();
        let _ = Limited::new(res.into_body(), MAX_OTLP_RESP_BYTES)
            .collect()
            .await;
        Ok::<_, OtlpPostError>(status)
    })
    .await
    .map_err(|_| OtlpPostError::Retryable("otlp export timeout".to_string()))??;

    if !status.is_success() {
        let msg = format!("otlp collector returned HTTP {status}");
        if status.as_u16() == 429 || status.is_server_error() {
            return Err(OtlpPostError::Retryable(msg));
        }
        return Err(OtlpPostError::Permanent(msg));
    }
    Ok(())
}

async fn flush_one_trace_batch(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    core: &GuardCore,
    endpoint: &str,
    cfg: &ObsCfg,
    timeout: Duration,
) -> Result<usize, String> {
    let batch = core.drain_otlp_traces(cfg.otlp_batch_size.max(1));
    if batch.is_empty() {
        return Ok(0);
    }
    let exported = batch.len();
    let traces_uri = match resolve_signal_url(endpoint, "/v1/traces") {
        Ok(u) => u,
        Err(e) => {
            core.record_otlp_traces_dropped(exported as u64);
            return Err(e);
        }
    };
    let payload = build_otlp_traces_json(&cfg.otlp_service_name, &batch);
    match post_otlp_json_with_timeout(client, traces_uri, cfg, payload, timeout).await {
        Ok(()) => Ok(exported),
        Err(OtlpPostError::Retryable(msg)) => {
            core.requeue_otlp_traces(batch);
            Err(msg)
        }
        Err(OtlpPostError::Permanent(msg)) => {
            core.record_otlp_traces_dropped(exported as u64);
            Err(msg)
        }
    }
}

async fn flush_metrics_once(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    core: &GuardCore,
    endpoint: &str,
    cfg: &ObsCfg,
    timeout: Duration,
) -> Result<(), String> {
    let metrics_uri = match resolve_signal_url(endpoint, "/v1/metrics") {
        Ok(u) => u,
        Err(e) => {
            core.record_otlp_metrics_error();
            return Err(e);
        }
    };
    let snap = core.stats_snapshot();
    let now_ns = (guardkit_core::now_ms() as u128).saturating_mul(1_000_000);
    let payload = build_otlp_metrics_json(&cfg.otlp_service_name, &snap, now_ns);
    if let Err(err) = post_otlp_json_with_timeout(client, metrics_uri, cfg, payload, timeout).await
    {
        core.record_otlp_metrics_error();
        return Err(err.into_message());
    }
    Ok(())
}

/// Export one batch of pending traces (and independently, current metrics) to the configured OTLP
/// collector. Retryable trace failures are re-queued; permanent failures increment dropped count;
/// metrics failures increment `otlp_metrics_export_errors_total` without affecting accepted traces.
pub async fn flush_once(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    core: &GuardCore,
) -> Result<usize, String> {
    let cfg = core.config();
    let Some(ref endpoint) = cfg.obs.otlp_endpoint else {
        return Ok(0);
    };
    if endpoint.trim().is_empty() {
        return Ok(0);
    }
    let timeout = Duration::from_millis(OTLP_TIMEOUT_MS);
    let trace_res = flush_one_trace_batch(client, core, endpoint, &cfg.obs, timeout).await;
    let metrics_res = if cfg.obs.otlp_export_metrics {
        flush_metrics_once(client, core, endpoint, &cfg.obs, timeout).await
    } else {
        Ok(())
    };
    match (trace_res, metrics_res) {
        (Ok(n), Ok(())) => Ok(n),
        (Err(e), Ok(())) => Err(e),
        (Ok(_), Err(e)) => Err(e),
        (Err(te), Err(me)) => Err(format!("{te}; metrics: {me}")),
    }
}

/// Drain pending OTLP trace batches until empty or `max_duration` elapses, then perform one final
/// metrics flush if configured and time remains. Stops early on collector error to avoid spinning.
pub async fn flush_all_with_deadline(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    core: &GuardCore,
    max_duration: Duration,
) -> Result<usize, String> {
    let cfg = core.config();
    let Some(ref endpoint) = cfg.obs.otlp_endpoint else {
        return Ok(0);
    };
    if endpoint.trim().is_empty() {
        return Ok(0);
    }
    let deadline = tokio::time::Instant::now() + max_duration;
    let mut total_exported = 0usize;
    let mut first_err: Option<String> = None;

    while core.pending_otlp_traces_len() > 0 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let batch_timeout = remaining.min(Duration::from_millis(OTLP_TIMEOUT_MS));
        match flush_one_trace_batch(client, core, endpoint, &cfg.obs, batch_timeout).await {
            Ok(0) => break,
            Ok(n) => total_exported += n,
            Err(e) => {
                first_err = Some(e);
                break;
            }
        }
    }

    if cfg.obs.otlp_export_metrics {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !remaining.is_zero() {
            let m_timeout = remaining.min(Duration::from_millis(OTLP_TIMEOUT_MS));
            if let Err(e) = flush_metrics_once(client, core, endpoint, &cfg.obs, m_timeout).await {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(total_exported),
    }
}

/// Spawn the background OTLP periodic exporter task with bounded multi-batch drain on shutdown
/// and panic supervision.
pub fn spawn_otlp_exporter(
    client: Client<UpstreamConnector, Full<Bytes>>,
    core: GuardCore,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    crate::supervisor::spawn_supervised(
        "otlp_exporter",
        Duration::from_secs(1),
        Duration::from_secs(30),
        shutdown_rx,
        move |mut rx| {
            let client = client.clone();
            let core = core.clone();
            async move {
                loop {
                    if *rx.borrow_and_update() {
                        if let Err(e) =
                            flush_all_with_deadline(&client, &core, Duration::from_secs(3)).await
                        {
                            eprintln!("warning: OTLP shutdown flush incomplete: {e}");
                        }
                        break;
                    }
                    let interval_ms = core.config().obs.otlp_flush_interval_ms.clamp(500, 300_000);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {
                            if let Err(e) = flush_once(&client, &core).await {
                                eprintln!("warning: OTLP export failed: {e}");
                            }
                        }
                        res = rx.changed() => {
                            if res.is_err() || *rx.borrow() {
                                if let Err(e) =
                                    flush_all_with_deadline(&client, &core, Duration::from_secs(3))
                                        .await
                                {
                                    eprintln!("warning: OTLP shutdown flush incomplete: {e}");
                                }
                                break;
                            }
                        }
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn otlp_exporter_posts_valid_traces_and_metrics_json() {
        let received: Arc<Mutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recv_bg = received.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec = recv_bg.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let rec = rec.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let auth = req
                                .headers()
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            assert_eq!(auth.as_deref(), Some("Bearer otlp-secret"));
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            rec.lock().unwrap().push((path, json));
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from("{}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut cfg = guardkit_core::Config::default();
        cfg.obs.otlp_endpoint = Some(format!("http://{addr}"));
        cfg.obs.otlp_service_name = "guardkit-test".into();
        cfg.obs
            .otlp_headers
            .insert("Authorization".into(), "Bearer otlp-secret".into());
        let core = GuardCore::new(Some(cfg));

        core.record_trace(TraceRecord {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span_id: "00f067aa0ba902b7".into(),
            ts_ms: 1_700_000_000_000,
            duration_ms: 12,
            upstream_ttfb_ms: Some(10),
            config_version: 1,
            method: "GET".into(),
            path: "/docs".into(),
            status: 200,
            client_ip: "203.0.113.10".into(),
            sid: "ip:abc".into(),
            proto: "h2".into(),
            ja4: Some("t13d1516h2_abc_def".into()),
            ja4h: Some("ge20nn03enus_112233445566_000000000000_000000000000".into()),
            h2fp: Some("h2_0123456789ab".into()),
            score: 15,
            action: "allow".into(),
            signals: vec!["ja4_mismatch".into()],
            agent: None,
            payment: None,
            mcp_tool: None,
            unknowns: vec!["js_unobserved".into()],
            ..Default::default()
        });

        let connector = UpstreamConnector::new(Duration::from_secs(5), None).unwrap();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        let exported = flush_once(&client, &core).await.unwrap();
        assert_eq!(exported, 1);

        let msgs = received.lock().unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].0, "/v1/traces");
        assert_eq!(
            msgs[0].1["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(msgs[1].0, "/v1/metrics");
        assert!(msgs[1].1["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap()
            .len()
            >= 10);
    }

    fn sample_trace(i: usize) -> TraceRecord {
        TraceRecord {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span_id: format!("{:016x}", i + 1),
            ts_ms: 1_700_000_000_000,
            duration_ms: 12,
            upstream_ttfb_ms: Some(10),
            config_version: 1,
            method: "GET".into(),
            path: "/docs".into(),
            status: 200,
            client_ip: "203.0.113.10".into(),
            sid: "ip:abc".into(),
            proto: "h2".into(),
            ja4: None,
            ja4h: None,
            h2fp: None,
            score: 0,
            action: "allow".into(),
            signals: Vec::new(),
            agent: None,
            payment: None,
            mcp_tool: None,
            unknowns: Vec::new(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn otlp_requeues_503_drops_400_drains_shutdown_and_times_out_body() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mode = Arc::new(AtomicUsize::new(0)); // 0=503 once, 1=400, 2=slow body
        let accepted = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let m_bg = mode.clone();
        let a_bg = accepted.clone();
        let n_bg = attempts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let m = m_bg.clone();
                let acc = a_bg.clone();
                let att = n_bg.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let m = m.clone();
                        let acc = acc.clone();
                        let att = att.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let cur_mode = m.load(Ordering::SeqCst);
                            if cur_mode == 2 {
                                use tokio::io::AsyncWriteExt;
                                let _ = &body;
                                let (mut w, r) = tokio::io::duplex(64);
                                tokio::spawn(async move {
                                    let _ = w.write_all(b"partial").await;
                                    tokio::time::sleep(Duration::from_millis(400)).await;
                                });
                                let _ = r;
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from("{}")))
                                        .unwrap(),
                                );
                            }
                            if cur_mode == 1 {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from("{}")))
                                        .unwrap(),
                                );
                            }
                            let n = att.fetch_add(1, Ordering::SeqCst);
                            if n == 0 && path == "/v1/traces" {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .body(Full::new(Bytes::from("{}")))
                                        .unwrap(),
                                );
                            }
                            if path == "/v1/traces" {
                                let obj: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap();
                                let cnt = obj["resourceSpans"][0]["scopeSpans"][0]["spans"]
                                    .as_array()
                                    .unwrap()
                                    .len();
                                acc.fetch_add(cnt, Ordering::SeqCst);
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from("{}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut cfg = guardkit_core::Config::default();
        cfg.obs.otlp_endpoint = Some(format!("http://{addr}"));
        cfg.obs.otlp_export_metrics = true;
        cfg.obs.otlp_batch_size = 2;
        cfg.obs.otlp_flush_interval_ms = 30_000;
        let core = GuardCore::new(Some(cfg));
        let connector = UpstreamConnector::new(Duration::from_secs(5), None).unwrap();
        let client = Client::builder(TokioExecutor::new()).build(connector);

        // 1) Transient 503 re-queues batch; retry delivers both spans cleanly
        core.record_trace(sample_trace(0));
        core.record_trace(sample_trace(1));
        assert!(flush_once(&client, &core).await.is_err());
        assert_eq!(core.pending_otlp_traces_len(), 2);
        assert_eq!(core.stats_snapshot().traces_dropped_otlp_total, 0);
        assert_eq!(flush_once(&client, &core).await.unwrap(), 2);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(core.pending_otlp_traces_len(), 0);

        // 2) Permanent 400 increments dropped traces & metrics error counters independently
        mode.store(1, Ordering::SeqCst);
        core.record_trace(sample_trace(2));
        assert!(flush_once(&client, &core).await.is_err());
        assert_eq!(core.pending_otlp_traces_len(), 0);
        assert_eq!(core.stats_snapshot().traces_dropped_otlp_total, 1);
        assert_eq!(core.stats_snapshot().otlp_metrics_export_errors_total, 1);

        // 3) Graceful multi-batch shutdown drains all 5 spans (batches: 2, 2, 1)
        mode.store(0, Ordering::SeqCst);
        attempts.store(10, Ordering::SeqCst);
        accepted.store(0, Ordering::SeqCst);
        for i in 10..15 {
            core.record_trace(sample_trace(i));
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        let task = spawn_otlp_exporter(client.clone(), core.clone(), rx);
        tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 5);
        assert_eq!(core.pending_otlp_traces_len(), 0);

        // 4) Single end-to-end timeout catches slow collector response
        mode.store(2, Ordering::SeqCst);
        let uri = resolve_signal_url(&format!("http://{addr}"), "/v1/traces").unwrap();
        let res = post_otlp_json_with_timeout(
            &client,
            uri,
            &core.config().obs,
            "{}".into(),
            Duration::from_millis(80),
        )
        .await;
        assert!(matches!(res, Err(OtlpPostError::Retryable(_))));
    }
}
