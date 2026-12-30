//! Internal observability, forensics, hot-reload, and policy administration HTTP server.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use guardkit_core::GuardCore;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{header, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use tokio::net::TcpListener;

use super::{collect_limited, full_body, plain_response, BodyReadError, ProxyBody, MAX_ADMIN_BODY_BYTES};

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
        let _ = sock.set_nodelay(true);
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
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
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
            if core.is_state_degraded() {
                let body = serde_json::json!({
                    "status": "degraded",
                    "state_degraded": true,
                })
                .to_string();
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body(body))
                    .unwrap()
            } else {
                let body = serde_json::json!({
                    "status": "ready",
                    "state_degraded": false,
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
            let rows = core.query_traces(limit, action.as_deref(), min_score, trace_id.as_deref());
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
            match core.try_reload_config(new_cfg) {
                Ok(out) => {
                    let body = serde_json::json!({
                        "reloaded": true,
                        "config_version": out.config_version,
                        "model_source": out.model_source,
                    })
                    .to_string();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(full_body(body))
                        .unwrap()
                }
                Err(reason) => {
                    let body = serde_json::json!({
                        "reloaded": false,
                        "error": reason,
                        "active_config_version": core.config_version(),
                        "active_model_source": core.model_source(),
                    })
                    .to_string();
                    Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(full_body(body))
                        .unwrap()
                }
            }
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
                .header(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )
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
                    if core.has_state_file() {
                        match core.flush_state_if_configured() {
                            Ok(_) => {
                                if let Err(e) = core.clear_state_degraded_marker_if_configured() {
                                    let payload = serde_json::json!({
                                        "merged_sessions": merged,
                                        "persisted": true,
                                        "state_degraded": core.is_state_degraded(),
                                        "persist_error": format!("failed to clear degraded marker: {e}"),
                                    });
                                    return Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .body(full_body(payload.to_string()))
                                        .unwrap();
                                }
                                core.clear_state_degraded();
                                let payload = serde_json::json!({
                                    "merged_sessions": merged,
                                    "persisted": true,
                                    "state_degraded": false,
                                });
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header(header::CACHE_CONTROL, "no-store")
                                    .body(full_body(payload.to_string()))
                                    .unwrap()
                            }
                            Err(e) => {
                                let payload = serde_json::json!({
                                    "merged_sessions": merged,
                                    "persisted": false,
                                    "state_degraded": core.is_state_degraded(),
                                    "persist_error": e.to_string(),
                                });
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header(header::CACHE_CONTROL, "no-store")
                                    .body(full_body(payload.to_string()))
                                    .unwrap()
                            }
                        }
                    } else {
                        core.clear_state_degraded();
                        let payload = serde_json::json!({
                            "merged_sessions": merged,
                            "persisted": false,
                            "state_degraded": false,
                        });
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(full_body(payload.to_string()))
                            .unwrap()
                    }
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
        ("GET", "/compliance/report") => {
            let query = req.uri().query().unwrap_or("");
            let max_v = query
                .split('&')
                .find_map(|pair| {
                    pair.split_once('=')
                        .filter(|(k, _)| *k == "max_violations")
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                })
                .unwrap_or(200);
            let report = core.compliance_report(max_v);
            let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into());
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
                .find_map(|pair| {
                    pair.split_once('=')
                        .filter(|(k, _)| *k == "sid")
                        .map(|(_, v)| v)
                })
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
            let signed: guardkit_core::mandate::SignedMandate =
                match serde_json::from_slice(&bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        return plain_response(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid mandate JSON: {e}"),
                        )
                    }
                };
            match core.register_mandate(signed) {
                Ok(id) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(
                        serde_json::json!({ "mandate_id": id }).to_string(),
                    ))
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
                .body(full_body(
                    serde_json::json!({ "revoked": revoked }).to_string(),
                ))
                .unwrap()
        }
        ("POST", "/replay") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let candidate: guardkit_core::Config = match serde_json::from_slice(&bytes) {
                Ok(c) => c,
                Err(e) => {
                    return plain_response(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid config JSON: {e}"),
                    )
                }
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
            if let Some(jwks) = v.get("jwks") {
                let operator = v
                    .get("operator")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unknown");
                let policy = v.get("policy").and_then(|x| x.as_str()).unwrap_or("allow");
                let jwks_str = jwks.to_string();
                match core
                    .lock_web_bot_auth()
                    .register_jwk_directory(&jwks_str, operator, policy)
                {
                    Ok(ids) => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(full_body(
                            serde_json::json!({ "registered_keyids": ids }).to_string(),
                        ))
                        .unwrap(),
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                }
            } else {
                match serde_json::from_value::<guardkit_core::web_bot_auth::WebBotKey>(v) {
                    Ok(k) => match core.lock_web_bot_auth().register_key(k) {
                        Ok(id) => Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(full_body(
                                serde_json::json!({ "registered_keyids": [id] }).to_string(),
                            ))
                            .unwrap(),
                        Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                    },
                    Err(e) => plain_response(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid WebBotKey JSON: {e}"),
                    ),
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
            let (bal, persisted, persist_status, persist_error) =
                match crate::redis_sync::RedisCreditLedger::from_config(&cfg.store) {
                    Ok(Some(ledger)) => match ledger.add_credits(payer, amount).await {
                        Ok(b) => (b, true, "redis_atomic", None),
                        Err(e) => {
                            return plain_response(
                                StatusCode::BAD_GATEWAY,
                                format!("redis credit grant failed: {e}"),
                            );
                        }
                    },
                    Ok(None) => {
                        let b = core.lock_paywall().add_credits(payer, amount);
                        core.mark_billing_dirty();
                        let (p, ps, pe) = match core.flush_state_if_configured() {
                            Ok(true) => (true, "persisted", None),
                            Ok(false) => (false, "not_configured", None),
                            Err(e) => {
                                eprintln!(
                                    "warning: immediate state flush after credit grant failed: {e}"
                                );
                                (false, "error", Some(e.to_string()))
                            }
                        };
                        (b, p, ps, pe)
                    }
                    Err(e) => {
                        return plain_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("invalid redis config: {e}"),
                        );
                    }
                };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(
                    serde_json::json!({
                        "payer": payer,
                        "balance": bal,
                        "persisted": persisted,
                        "persist_status": persist_status,
                        "persist_error": persist_error,
                    })
                    .to_string(),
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
        ("GET", "/feed") => {
            let summary = core.threat_feed_summary();
            let json = serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(json))
                .unwrap()
        }
        ("POST", "/feed") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let signed: guardkit_core::threat_feed::SignedThreatFeed =
                match serde_json::from_slice(&bytes) {
                    Ok(f) => f,
                    Err(e) => {
                        return plain_response(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid threat feed JSON: {e}"),
                        )
                    }
                };
            match core.load_threat_feed(signed) {
                Ok(rules_loaded) => {
                    let mut summary = core.threat_feed_summary();
                    if let Some(obj) = summary.as_object_mut() {
                        obj.insert("rules_loaded".into(), serde_json::json!(rules_loaded));
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(full_body(summary.to_string()))
                        .unwrap()
                }
                Err(reason) => plain_response(StatusCode::FORBIDDEN, reason),
            }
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
        ("GET", "/mcp/catalogs") => {
            let catalogs = core.lock_mcp().list_catalogs();
            let json = serde_json::to_string_pretty(&catalogs).unwrap_or_else(|_| "[]".into());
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
                let _ = core.flush_state_if_configured();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body(r#"{"reset":true}"#))
                    .unwrap();
            }
            if let Some(scope) = v.get("approve_scope").and_then(|x| x.as_str()) {
                let res = core.lock_mcp().approve_pending_catalog(scope);
                return match res {
                    Ok(ver) => {
                        let _ = core.publish_manifest_if_enabled();
                        let _ = core.flush_state_if_configured();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(full_body(
                                serde_json::json!({ "approved_scope": scope, "version": ver })
                                    .to_string(),
                            ))
                            .unwrap()
                    }
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                };
            }
            if let Some(scope) = v.get("restore_scope").and_then(|x| x.as_str()) {
                let target_ver = v.get("version").and_then(|x| x.as_u64()).unwrap_or(0);
                let res = core.lock_mcp().restore_catalog_version(scope, target_ver);
                return match res {
                    Ok(snap) => {
                        let _ = core.publish_manifest_if_enabled();
                        let _ = core.flush_state_if_configured();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(full_body(
                                serde_json::json!({
                                    "restored_scope": scope,
                                    "version": snap.version,
                                    "catalog_sha256": snap.catalog_sha256,
                                })
                                .to_string(),
                            ))
                            .unwrap()
                    }
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                };
            }
            if let Some(scope) = v.get("revoke_scope").and_then(|x| x.as_str()) {
                let res = core.lock_mcp().revoke_catalog_scope(scope);
                return match res {
                    Ok(()) => {
                        let _ = core.publish_manifest_if_enabled();
                        let _ = core.flush_state_if_configured();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(full_body(
                                serde_json::json!({ "revoked_scope": scope }).to_string(),
                            ))
                            .unwrap()
                    }
                    Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
                };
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
        ("GET", "/manifest") => {
            let catalogs = core.lock_mcp().list_catalogs();
            let ms = core.lock_manifest();
            let manifest_stale = cfg.manifest.enabled && !ms.matches_runtime_state(&cfg, &catalogs);
            let payload = serde_json::json!({
                "enabled": cfg.manifest.enabled,
                "current": ms.current(),
                "history_count": ms.history().len(),
                "manifest_stale": manifest_stale,
                "jwks": ms.key_directory(),
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
                ))
                .unwrap()
        }
        ("POST", "/manifest/publish") => match core.publish_manifest_if_enabled() {
            Ok(Some(signed)) => {
                let _ = core.flush_state_if_configured();
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body(
                        serde_json::to_string_pretty(&signed).unwrap_or_else(|_| "{}".into()),
                    ))
                    .unwrap()
            }
            Ok(None) => plain_response(StatusCode::BAD_REQUEST, "manifest.enabled is false"),
            Err(e) => plain_response(StatusCode::BAD_REQUEST, e),
        },
        ("POST", "/manifest/keys/rotate") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = if bytes.is_empty() {
                serde_json::json!({})
            } else {
                match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return plain_response(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid JSON: {e}"),
                        )
                    }
                }
            };
            let secret_hex = v.get("secret_hex").and_then(|x| x.as_str());
            let new_kid = v.get("kid").and_then(|x| x.as_str());
            let (active_key, had_manifest) = {
                let mut ms = core.lock_manifest();
                let had = ms.current().is_some();
                match ms.rotate_key(secret_hex, new_kid) {
                    Ok(k) => (k, had),
                    Err(e) => return plain_response(StatusCode::BAD_REQUEST, e),
                }
            };
            let republished = if had_manifest && cfg.manifest.enabled {
                core.publish_manifest_if_enabled().ok().flatten()
            } else {
                None
            };
            let _ = core.flush_state_if_configured();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(
                    serde_json::json!({
                        "rotated": true,
                        "active_key": active_key,
                        "manifest": republished,
                    })
                    .to_string(),
                ))
                .unwrap()
        }
        ("POST", "/manifest/keys/revoke") => {
            let bytes = match read_admin_body(req.into_body()).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let v: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => {
                    return plain_response(StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}"))
                }
            };
            let kid = v.get("kid").and_then(|x| x.as_str()).unwrap_or("");
            let reason = v.get("reason").and_then(|x| x.as_str()).unwrap_or("");
            if kid.is_empty() {
                return plain_response(StatusCode::BAD_REQUEST, "kid is required");
            }
            if let Err(e) = core.lock_manifest().revoke_key(kid, reason) {
                return plain_response(StatusCode::BAD_REQUEST, e);
            }
            let _ = core.flush_state_if_configured();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(
                    serde_json::json!({ "revoked": true, "kid": kid }).to_string(),
                ))
                .unwrap()
        }
        _ => plain_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}
