//! guardkit proxy CLI:
//! `guardkit --listen 0.0.0.0:8443 --upstream http://127.0.0.1:3000 --tls-cert cert.pem --tls-key key.pem --admin-listen 127.0.0.1:9090 --admin-token SECRET`

use guardkit_proxy::proxy;

fn usage_text() -> &'static str {
    "Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH]\n\
     \x20               [--tls-cert PEM --tls-key PEM] [--admin-listen ADDR]\n\
     \x20               [--admin-token TOKEN] [--state-file PATH] [--log-json] [--trust-proxy]\n\
     \x20      guardkit --decode-watermark TEXT [--config PATH]\n\
     \x20      guardkit --decode-watermark-file PATH [--config PATH]\n\
     \x20      guardkit --keygen\n\
     \x20      guardkit --verify-audit FILE\n\
     \n\
     Options:\n\
     \x20 --listen ADDR               Bind address (default: 0.0.0.0:8080)\n\
     \x20 --upstream URL              Upstream HTTP base URL (default: http://127.0.0.1:3000)\n\
     \x20 --config PATH               Optional JSON config file for guardkit-core\n\
     \x20 --tls-cert PATH             TLS certificate chain PEM (enables TLS termination + JA4 + HTTP/2)\n\
     \x20 --tls-key PATH              TLS private key PEM (requires --tls-cert)\n\
     \x20 --admin-listen ADDR         Internal admin/observability address (/healthz, /readyz, /stats, /metrics, /traces, /audit, /decode, /state, /sync, /reload, /mandates, /web-bot-auth/keys, /paywall/*, /mcp/pins)\n\
     \x20 --admin-token TOKEN         Require Bearer / X-Admin-Token on admin endpoints (or env GUARDKIT_ADMIN_TOKEN)\n\
     \x20 --state-file PATH           Persist sessions, credits, mandate usage & MCP pins across restarts (flushed every 30s & on Ctrl+C)\n\
     \x20 --log-json                  Emit one structured JSON log line to stdout per handled request\n\
     \x20 --trust-proxy               Trust X-Real-IP / X-Forwarded-For headers for client IP\n\
     \x20 --strict-secrets            Refuse to start on non-loopback interfaces with default crypto secrets (or env GUARDKIT_STRICT_SECRETS=1)\n\
     \x20 --decode-watermark TEXT     Decode zero-width watermarks & canary IDs from leaked text\n\
     \x20 --decode-watermark-file F   Read leaked text from file F and decode watermarks/canaries\n\
     \x20 --keygen                    Generate a fresh Ed25519 keypair (JSON) for agent mandates\n\
     \x20 --verify-audit FILE         Verify an exported /audit JSON hash-chain offline"
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut listen = "0.0.0.0:8080".to_string();
    let mut upstream = "http://127.0.0.1:3000".to_string();
    let mut config: Option<String> = None;
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut admin_listen: Option<String> = None;
    let mut admin_token: Option<String> = std::env::var("GUARDKIT_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut state_file: Option<String> = None;
    let mut log_json = false;
    let mut trust_proxy = false;
    let mut strict_secrets = std::env::var("GUARDKIT_STRICT_SECRETS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut decode_text: Option<String> = None;
    let mut decode_file: Option<String> = None;
    let mut keygen = false;
    let mut verify_audit_file: Option<String> = None;

    let mut it = args.into_iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => {
                listen = it.next().unwrap_or_else(|| {
                    eprintln!("error: --listen requires a value");
                    std::process::exit(2);
                });
            }
            "--upstream" => {
                upstream = it.next().unwrap_or_else(|| {
                    eprintln!("error: --upstream requires a value");
                    std::process::exit(2);
                });
            }
            "--config" => {
                config = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --config requires a value");
                    std::process::exit(2);
                }));
            }
            "--tls-cert" => {
                tls_cert = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --tls-cert requires a value");
                    std::process::exit(2);
                }));
            }
            "--tls-key" => {
                tls_key = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --tls-key requires a value");
                    std::process::exit(2);
                }));
            }
            "--admin-listen" => {
                admin_listen = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --admin-listen requires a value");
                    std::process::exit(2);
                }));
            }
            "--admin-token" => {
                admin_token = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --admin-token requires a value");
                    std::process::exit(2);
                }));
            }
            "--state-file" => {
                state_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --state-file requires a value");
                    std::process::exit(2);
                }));
            }
            "--log-json" => log_json = true,
            "--trust-proxy" => trust_proxy = true,
            "--strict-secrets" => strict_secrets = true,
            "--decode-watermark" => {
                decode_text = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --decode-watermark requires a value");
                    std::process::exit(2);
                }));
            }
            "--decode-watermark-file" => {
                decode_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --decode-watermark-file requires a path");
                    std::process::exit(2);
                }));
            }
            "--keygen" => keygen = true,
            "--verify-audit" => {
                verify_audit_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --verify-audit requires a path");
                    std::process::exit(2);
                }));
            }
            "-h" | "--help" => {
                println!("{}", usage_text());
                return;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                eprintln!("{}", usage_text());
                std::process::exit(2);
            }
        }
    }

    if keygen {
        let (pk, sk) = guardkit_core::mandate::generate_keypair();
        println!(
            "{}",
            serde_json::json!({ "public_hex": pk, "secret_hex": sk })
        );
        return;
    }

    if let Some(path) = verify_audit_file {
        let txt = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("error: failed to read '{path}': {e}");
            std::process::exit(1);
        });
        let bundle: guardkit_core::mandate::AuditBundle =
            serde_json::from_str(&txt).unwrap_or_else(|e| {
                eprintln!("error: invalid audit bundle JSON: {e}");
                std::process::exit(1);
            });
        match guardkit_core::mandate::verify_audit_chain(&bundle.rows, &bundle.gate_pk) {
            Ok(n) => {
                println!("audit chain VALID ({n} rows, gate_pk={})", bundle.gate_pk);
                return;
            }
            Err(e) => {
                eprintln!("audit chain INVALID: {e}");
                std::process::exit(1);
            }
        }
    }

    if tls_cert.is_some() != tls_key.is_some() {
        eprintln!("error: --tls-cert and --tls-key must be provided together");
        std::process::exit(2);
    }

    let mut core_cfg = config.as_deref().map(|path| {
        let txt = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("error: failed to read config '{path}': {e}");
            std::process::exit(2);
        });
        guardkit_core::Config::try_from_json(&txt).unwrap_or_else(|e| {
            eprintln!("error: invalid JSON in config '{path}': {e}");
            std::process::exit(2);
        })
    });

    if log_json {
        let mut c = core_cfg.unwrap_or_default();
        c.obs.json_logs = true;
        core_cfg = Some(c);
    }

    if decode_text.is_some() || decode_file.is_some() {
        let cfg = core_cfg.unwrap_or_default();
        let text = match (decode_text, decode_file) {
            (Some(t), _) => t,
            (None, Some(path)) => std::fs::read_to_string(&path).unwrap_or_else(|e| {
                eprintln!("error: failed to read '{path}': {e}");
                std::process::exit(1);
            }),
            (None, None) => unreachable!(),
        };
        let wms = guardkit_core::watermark::extract_watermarks(
            &text,
            Some(&cfg.traps.watermark_secret),
        );
        let canaries = guardkit_core::watermark::extract_canary_ids(&text);
        println!("watermarks_found={}", wms.len());
        for wm in &wms {
            println!(
                "  sid={} ts={} ja4_hint={} verified={} mac={}",
                wm.sid_tag,
                wm.ts_s,
                wm.ja4_hint.as_deref().unwrap_or("-"),
                wm.verified,
                wm.mac
            );
        }
        println!("canaries_found={}", canaries.len());
        for c in &canaries {
            println!("  canary={c}");
        }
        return;
    }

    let core = proxy::GuardCore::new(core_cfg);

    if let Some(ref path_str) = state_file {
        let p = std::path::Path::new(path_str);
        if p.exists() {
            match core.load_state_file(p) {
                Ok(n) => eprintln!("loaded {n} persisted sessions from {path_str}"),
                Err(e) => eprintln!("warning: failed to load state file '{path_str}': {e}"),
            }
        }
    }

    let addr: std::net::SocketAddr = listen.parse().unwrap_or_else(|e| {
        eprintln!("error: invalid --listen address '{listen}': {e}");
        std::process::exit(2);
    });

    if !addr.ip().is_loopback() {
        let default_secrets = core.config().default_secret_warnings();
        if !default_secrets.is_empty() {
            let joined = default_secrets.join(", ");
            if strict_secrets {
                eprintln!(
                    "error: refusing to bind public address {addr} with built-in default secrets: {joined} (override them in --config)"
                );
                std::process::exit(2);
            } else {
                eprintln!(
                    "SECURITY WARNING: binding non-loopback address {addr} with default secrets: {joined} (override in --config or pass --strict-secrets to enforce)"
                );
            }
        }
    }

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    if let Some(ref path_str) = state_file {
        let save_core = core.clone();
        let save_path = path_str.clone();
        rt.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Err(e) = save_core.save_state_file(std::path::Path::new(&save_path)) {
                    eprintln!("warning: failed to save state file '{save_path}': {e}");
                }
            }
        });
    }

    if let Some(admin_str) = admin_listen {
        let admin_addr: std::net::SocketAddr = admin_str.parse().unwrap_or_else(|e| {
            eprintln!("error: invalid --admin-listen address '{admin_str}': {e}");
            std::process::exit(2);
        });
        let admin_core = core.clone();
        let auth_enabled = admin_token.is_some();
        let admin_opts = proxy::AdminOptions {
            token: admin_token,
            config_path: config.clone(),
        };
        eprintln!(
            "guardkit admin listening on http://{admin_addr} (auth_required={auth_enabled})"
        );
        rt.spawn(async move {
            if let Err(e) = proxy::serve_admin_with_options(admin_addr, admin_core, admin_opts).await
            {
                eprintln!("admin server error: {e}");
            }
        });
    }

    let shutdown_core = core.clone();
    let shutdown_state = state_file.clone();

    let server_res: Result<(), String> = rt.block_on(async move {
        let serve_fut: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>>>> =
            match (tls_cert, tls_key) {
                (Some(cert), Some(key)) => {
                    #[cfg(feature = "tls")]
                    {
                        let acceptor = guardkit_proxy::tls::load_tls_acceptor(&cert, &key)?;
                        eprintln!(
                            "guardkit proxy (TLS + JA4 + HTTP/2) listening on https://{addr} -> {upstream} (trust_proxy={trust_proxy})"
                        );
                        Box::pin(proxy::serve_tls(addr, upstream, core, trust_proxy, acceptor))
                    }
                    #[cfg(not(feature = "tls"))]
                    {
                        let _ = (cert, key);
                        return Err("guardkit was compiled without the 'tls' feature".into());
                    }
                }
                _ => {
                    eprintln!(
                        "guardkit proxy listening on http://{addr} -> {upstream} (trust_proxy={trust_proxy})"
                    );
                    Box::pin(proxy::serve(addr, upstream, core, trust_proxy))
                }
            };

        tokio::select! {
            res = serve_fut => res.map_err(|e| e.to_string()),
            _ = tokio::signal::ctrl_c() => {
                eprintln!("guardkit received shutdown signal (Ctrl+C), flushing state...");
                if let Some(ref path_str) = shutdown_state {
                    if let Err(e) = shutdown_core.save_state_file(std::path::Path::new(path_str)) {
                        eprintln!("warning: failed to flush state file '{path_str}': {e}");
                    } else {
                        eprintln!("flushed state to {path_str}");
                    }
                }
                Ok(())
            }
        }
    });

    if let Err(e) = server_res {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}
