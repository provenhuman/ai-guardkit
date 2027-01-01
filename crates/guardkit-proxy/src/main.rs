#![forbid(unsafe_code)]

//! guardkit proxy CLI:
//! `guardkit --listen 0.0.0.0:8443 --upstream http://127.0.0.1:3000 --tls-cert cert.pem --tls-key key.pem --admin-listen 127.0.0.1:9090 --admin-token SECRET`

use guardkit_proxy::proxy;

fn usage_text() -> &'static str {
    "Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH]\n\
     \x20               [--tls-cert PEM --tls-key PEM] [--upstream-ca PEM]\n\
     \x20               [--admin-listen ADDR] [--admin-token TOKEN] [--state-file PATH] [--require-state-file] [--audit-file PATH]\n\
     \x20               [--redis-url URL] [--otlp-endpoint URL]\n\
     \x20               [--log-json] [--shadow] [--trust-proxy] [--strict] [--allow-insecure-defaults]\n\
     \x20      guardkit init --preset <anti-scraper|publisher|mcp-gateway|agent-gateway|llm-gateway> [--output PATH]\n\
     \x20      guardkit doctor [--config PATH] [--listen ADDR] [--upstream URL] [--admin-listen ADDR]\n\
     \x20                      [--tls-cert PEM --tls-key PEM] [--trust-proxy] [--log-json]\n\
     \x20                      [--otlp-endpoint URL] [--state-file PATH] [--audit-file PATH]\n\
     \x20      guardkit replay-logs --logs FILE --config CANDIDATE.json [--json]\n\
     \x20      guardkit explain --logs FILE [--trace-id ID] [--only-flagged] [--limit N]\n\
     \x20      guardkit verify [--url URL] [--manifest FILE --jwks FILE] [--observation FILE ...]\n\
     \x20      guardkit --decode-watermark TEXT [--config PATH]\n\
     \x20      guardkit --decode-watermark-file PATH [--config PATH]\n\
     \x20      guardkit --keygen\n\
     \x20      guardkit --verify-audit FILE\n\
     \x20      guardkit --verify-manifest FILE --jwks FILE [--origin URL]\n\
     \n\
     Options:\n\
     \x20 --listen ADDR               Bind address (default: 127.0.0.1:8080)\n\
     \x20 --upstream URL              Upstream HTTP or HTTPS base URL (default: http://127.0.0.1:3000)\n\
     \x20 --upstream-ca PATH          Additional trusted CA PEM bundle for HTTPS upstreams\n\
     \x20 --config PATH               Optional JSON config file for guardkit-core\n\
     \x20 --tls-cert PATH             TLS certificate chain PEM (enables TLS termination + JA4 + HTTP/2)\n\
     \x20 --tls-key PATH              TLS private key PEM (requires --tls-cert)\n\
     \x20 --admin-listen ADDR         Internal admin/observability address (/healthz, /readyz, /stats, /metrics, /traces, /audit, /decode, /state, /sync, /reload, /mandates, /web-bot-auth/keys, /paywall/*, /mcp/pins)\n\
     \x20 --admin-token TOKEN         Require Bearer / X-Admin-Token on admin endpoints (or env GUARDKIT_ADMIN_TOKEN)\n\
     \x20 --state-file PATH           Persist sessions, credits, mandate usage & MCP pins across restarts (flushed when dirty/30s & on shutdown)\n\
     \x20 --require-state-file        Refuse startup if --state-file is missing (prevents silent cold-start after wiped storage)\n\
     \x20 --audit-file PATH           Append-only Ed25519 hash-chained NDJSON audit log written asynchronously off the hot path\n\
     \x20 --redis-url URL             Redis / Valkey state sync backend (redis://[user:pass@]host[:port][/db] or env GUARDKIT_REDIS_URL)\n\
     \x20 --otlp-endpoint URL         OpenTelemetry OTLP/HTTP base URL for traces & metrics (e.g. http://127.0.0.1:4318 or env GUARDKIT_OTLP_ENDPOINT)\n\
     \x20 --log-json                  Emit one structured JSON log line to stdout per handled request\n\
     \x20 --shadow                    Observe-only mode: score, log, and trace without blocking/challenging/trapping\n\
     \x20 --trust-proxy               Trust X-Real-IP / X-Forwarded-For headers for client IP\n\
     \x20 --strict-secrets            Refuse to start on non-loopback interfaces with default crypto secrets (or env GUARDKIT_STRICT_SECRETS=1)\n\
     \x20 --allow-insecure-defaults   Lab-only override: downgrade non-loopback default-secret, unauth-admin, and unscoped trust-proxy refusals to warnings (ignored under --strict/--strict-secrets)\n\
     \x20 --strict                    Fail-closed production preflight (implies --strict-secrets + blocks root, world-readable keys/config, public unauth admin, unscoped trust-proxy; or env GUARDKIT_STRICT=1)\n\
     \x20 --decode-watermark TEXT     Decode zero-width watermarks & canary IDs from leaked text\n\
     \x20 --decode-watermark-file F   Read leaked text from file F and decode watermarks/canaries\n\
     \x20 --keygen                    Generate a fresh Ed25519 keypair (JSON) for agent mandates\n\
     \x20 --verify-audit FILE         Verify an exported /audit JSON hash-chain offline\n\
     \x20 --verify-manifest FILE      Verify a signed publisher manifest JSON offline against --jwks\n\
     \x20 -V, --version               Print guardkit version and exit"
}

fn normalize_non_empty_token(tok: Option<String>) -> Option<String> {
    tok.and_then(|s| {
        let t = s.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if matches!(args.get(1).map(String::as_str), Some("-V" | "--version")) {
        println!("guardkit {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    // Subcommand: `guardkit init --preset <name> [--output PATH]`
    if args.get(1).map(String::as_str) == Some("init") {
        let mut preset = "anti-scraper".to_string();
        let mut output: Option<String> = None;
        let mut it = args.into_iter().skip(2);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--preset" => {
                    preset = it.next().unwrap_or_else(|| {
                        eprintln!("error: --preset requires a value");
                        std::process::exit(2);
                    });
                }
                "--output" | "-o" => {
                    output = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --output requires a path");
                        std::process::exit(2);
                    }));
                }
                "-h" | "--help" => {
                    println!("Usage: guardkit init --preset <anti-scraper|publisher|mcp-gateway|agent-gateway|llm-gateway> [--output PATH]");
                    return;
                }
                other => {
                    eprintln!("error: unknown init argument: {other}");
                    std::process::exit(2);
                }
            }
        }
        let json = guardkit_core::Config::preset_json(&preset).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        });
        let suggested_admin_token = guardkit_core::random_hex(24);
        if let Some(path) = output {
            let write_res = (|| -> std::io::Result<()> {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(&path)?;
                f.write_all(format!("{json}\n").as_bytes())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
                Ok(())
            })();
            if let Err(e) = write_res {
                eprintln!("error: failed to write '{path}': {e}");
                std::process::exit(1);
            }
            eprintln!("wrote '{preset}' preset config with fresh secrets (mode 0600) to {path}");
        } else {
            println!("{json}");
        }
        eprintln!("tip: export GUARDKIT_ADMIN_TOKEN={suggested_admin_token}");
        return;
    }

    // Subcommand: `guardkit verify ...` (read-only buyer & directory pre-pay verification)
    if args.get(1).map(String::as_str) == Some("verify") {
        let code = guardkit_proxy::verify_cli::run_verify_cli(&args[2..]);
        std::process::exit(code);
    }

    // Subcommand: `guardkit replay-logs --logs FILE --config CANDIDATE.json [--json]`
    if args.get(1).map(String::as_str) == Some("replay-logs") {
        let mut logs_path: Option<String> = None;
        let mut cfg_path: Option<String> = None;
        let mut as_json = false;
        let mut it = args.into_iter().skip(2);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--logs" => {
                    logs_path = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --logs requires a path");
                        std::process::exit(2);
                    }));
                }
                "--config" => {
                    cfg_path = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --config requires a path");
                        std::process::exit(2);
                    }));
                }
                "--json" => as_json = true,
                "-h" | "--help" => {
                    println!("Usage: guardkit replay-logs --logs <ndjson-or-traces.json> --config <candidate.json> [--json]");
                    return;
                }
                other => {
                    eprintln!("error: unknown replay-logs argument: {other}");
                    std::process::exit(2);
                }
            }
        }
        let logs_p = logs_path.unwrap_or_else(|| {
            eprintln!("error: --logs <file> is required");
            std::process::exit(2);
        });
        let cfg_p = cfg_path.unwrap_or_else(|| {
            eprintln!("error: --config <candidate.json> is required");
            std::process::exit(2);
        });
        let raw_logs = std::fs::read_to_string(&logs_p).unwrap_or_else(|e| {
            eprintln!("error: failed to read logs '{logs_p}': {e}");
            std::process::exit(1);
        });
        let raw_cfg = std::fs::read_to_string(&cfg_p).unwrap_or_else(|e| {
            eprintln!("error: failed to read config '{cfg_p}': {e}");
            std::process::exit(1);
        });
        let candidate = guardkit_core::Config::try_from_json(&raw_cfg).unwrap_or_else(|e| {
            eprintln!("error: invalid candidate JSON '{cfg_p}': {e}");
            std::process::exit(2);
        });
        let (rows, errs) = guardkit_proxy::ops_cli::parse_log_rows(&raw_logs);
        let rep = guardkit_proxy::ops_cli::replay_log_rows(&rows, errs, &candidate);
        if as_json {
            println!("{}", serde_json::to_string_pretty(&rep.to_json()).unwrap());
        } else {
            print!("{}", guardkit_proxy::ops_cli::format_replay_report(&rep));
        }
        return;
    }

    // Subcommand: `guardkit explain --logs FILE [--trace-id ID] [--only-flagged] [--limit N]`
    if args.get(1).map(String::as_str) == Some("explain") {
        let mut logs_path: Option<String> = None;
        let mut trace_id: Option<String> = None;
        let mut only_flagged = false;
        let mut limit: usize = 10;
        let mut it = args.into_iter().skip(2);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--logs" => {
                    logs_path = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --logs requires a path");
                        std::process::exit(2);
                    }));
                }
                "--trace-id" => {
                    trace_id = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --trace-id requires a value");
                        std::process::exit(2);
                    }));
                }
                "--only-flagged" => only_flagged = true,
                "--limit" => {
                    let raw = it.next().unwrap_or_else(|| {
                        eprintln!("error: --limit requires a positive integer");
                        std::process::exit(2);
                    });
                    limit = raw
                        .parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .unwrap_or_else(|| {
                            eprintln!("error: invalid --limit '{raw}' (expected positive integer)");
                            std::process::exit(2);
                        });
                }
                "-h" | "--help" => {
                    println!("Usage: guardkit explain --logs <ndjson-or-traces.json> [--trace-id ID] [--only-flagged] [--limit N]");
                    return;
                }
                other => {
                    eprintln!("error: unknown explain argument: {other}");
                    std::process::exit(2);
                }
            }
        }
        let logs_p = logs_path.unwrap_or_else(|| {
            eprintln!("error: --logs <file> is required");
            std::process::exit(2);
        });
        let raw_logs = std::fs::read_to_string(&logs_p).unwrap_or_else(|e| {
            eprintln!("error: failed to read logs '{logs_p}': {e}");
            std::process::exit(1);
        });
        let (rows, _) = guardkit_proxy::ops_cli::parse_log_rows(&raw_logs);
        let matched: Vec<_> = rows
            .iter()
            .rev()
            .filter(|r| {
                if let Some(ref tid) = trace_id {
                    r.trace_id == *tid
                } else if only_flagged {
                    r.action != "allow" && r.action != "allow_with_notice"
                } else {
                    true
                }
            })
            .take(limit)
            .collect();
        if matched.is_empty() {
            println!("No matching traces found in '{logs_p}'.");
        } else {
            for r in matched {
                println!("{}", guardkit_proxy::ops_cli::explain_trace_row(r));
            }
        }
        return;
    }

    // Subcommand: `guardkit doctor [--config PATH] ...`
    if args.get(1).map(String::as_str) == Some("doctor") {
        let mut d_listen = "0.0.0.0:443".to_string();
        let mut d_upstream = "http://127.0.0.1:3000".to_string();
        let mut d_config: Option<String> = None;
        let mut d_tls_cert: Option<String> = None;
        let mut d_tls_key: Option<String> = None;
        let mut d_admin: Option<String> = None;
        let mut d_admin_token: Option<String> = std::env::var("GUARDKIT_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let mut d_trust_proxy = false;
        let mut d_log_json = false;
        let mut d_otlp: Option<String> = std::env::var("GUARDKIT_OTLP_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let mut d_state_file: Option<String> = None;
        let mut d_audit_file: Option<String> = None;
        let mut it = args.into_iter().skip(2);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--listen" => {
                    d_listen = it.next().unwrap_or_else(|| {
                        eprintln!("error: --listen requires a value");
                        std::process::exit(2);
                    });
                }
                "--upstream" => {
                    d_upstream = it.next().unwrap_or_else(|| {
                        eprintln!("error: --upstream requires a value");
                        std::process::exit(2);
                    });
                }
                "--config" => {
                    d_config = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --config requires a path");
                        std::process::exit(2);
                    }));
                }
                "--tls-cert" => {
                    d_tls_cert = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --tls-cert requires a path");
                        std::process::exit(2);
                    }));
                }
                "--tls-key" => {
                    d_tls_key = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --tls-key requires a path");
                        std::process::exit(2);
                    }));
                }
                "--admin-listen" => {
                    d_admin = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --admin-listen requires a value");
                        std::process::exit(2);
                    }));
                }
                "--admin-token" => {
                    d_admin_token = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --admin-token requires a value");
                        std::process::exit(2);
                    }));
                }
                "--trust-proxy" => d_trust_proxy = true,
                "--log-json" => d_log_json = true,
                "--otlp-endpoint" => {
                    d_otlp = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --otlp-endpoint requires an http(s):// URL");
                        std::process::exit(2);
                    }));
                }
                "--state-file" => {
                    d_state_file = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --state-file requires a path");
                        std::process::exit(2);
                    }));
                }
                "--audit-file" => {
                    d_audit_file = Some(it.next().unwrap_or_else(|| {
                        eprintln!("error: --audit-file requires a path");
                        std::process::exit(2);
                    }));
                }
                "-h" | "--help" => {
                    println!("Usage: guardkit doctor [--config PATH] [--listen ADDR] [--upstream URL] [--admin-listen ADDR] [--admin-token TOK] [--tls-cert PEM --tls-key PEM] [--trust-proxy] [--log-json] [--otlp-endpoint URL] [--state-file PATH] [--audit-file PATH]");
                    return;
                }
                other => {
                    eprintln!("error: unknown doctor argument: {other}");
                    std::process::exit(2);
                }
            }
        }
        let mut cfg = d_config
            .as_deref()
            .map(|p| {
                let txt = std::fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("error: failed to read config '{p}': {e}");
                    std::process::exit(2);
                });
                guardkit_core::Config::try_from_json(&txt).unwrap_or_else(|e| {
                    eprintln!("error: invalid JSON in config '{p}': {e}");
                    std::process::exit(2);
                })
            })
            .unwrap_or_default();
        if d_log_json {
            cfg.obs.json_logs = true;
        }
        if let Some(ref otlp) = d_otlp {
            cfg.obs.otlp_endpoint = Some(otlp.clone());
        }
        if let Some(ref af) = d_audit_file {
            cfg.mandates.audit_file = Some(af.clone());
        }
        let d_admin_token = normalize_non_empty_token(d_admin_token);
        let checks = guardkit_proxy::doctor::run_checks(
            &cfg,
            &guardkit_proxy::doctor::DoctorInput {
                listen: &d_listen,
                upstream: &d_upstream,
                config_path: d_config.as_deref(),
                tls_cert: d_tls_cert.as_deref(),
                tls_key: d_tls_key.as_deref(),
                admin_listen: d_admin.as_deref(),
                admin_token_set: d_admin_token.is_some(),
                trust_proxy: d_trust_proxy,
                log_json: d_log_json,
                otlp_endpoint: d_otlp.as_deref(),
                state_file: d_state_file.as_deref(),
                audit_file: d_audit_file.as_deref(),
            },
        );
        guardkit_proxy::doctor::print_report(&checks);
        if guardkit_proxy::doctor::has_failures(&checks) {
            std::process::exit(1);
        }
        return;
    }

    let mut listen = "127.0.0.1:8080".to_string();
    let mut upstream = "http://127.0.0.1:3000".to_string();
    let mut upstream_ca: Option<String> = None;
    let mut config: Option<String> = None;
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut admin_listen: Option<String> = None;
    let mut admin_token: Option<String> = std::env::var("GUARDKIT_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut state_file: Option<String> = None;
    let mut audit_file: Option<String> = None;
    let mut redis_url: Option<String> = std::env::var("GUARDKIT_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut otlp_endpoint: Option<String> = std::env::var("GUARDKIT_OTLP_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut log_json = false;
    let mut shadow = false;
    let mut trust_proxy = false;
    let mut strict_secrets = std::env::var("GUARDKIT_STRICT_SECRETS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut allow_insecure_defaults = std::env::var("GUARDKIT_ALLOW_INSECURE_DEFAULTS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut strict_env = std::env::var("GUARDKIT_STRICT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut require_state_file = false;
    let mut decode_text: Option<String> = None;
    let mut decode_file: Option<String> = None;
    let mut keygen = false;
    let mut verify_audit_file: Option<String> = None;
    let mut verify_manifest_file: Option<String> = None;
    let mut jwks_file: Option<String> = None;
    let mut expected_origin: Option<String> = None;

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
            "--upstream-ca" => {
                upstream_ca = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --upstream-ca requires a path");
                    std::process::exit(2);
                }));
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
            "--require-state-file" => require_state_file = true,
            "--audit-file" => {
                audit_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --audit-file requires a path");
                    std::process::exit(2);
                }));
            }
            "--redis-url" => {
                redis_url = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --redis-url requires a redis:// URL");
                    std::process::exit(2);
                }));
            }
            "--otlp-endpoint" => {
                otlp_endpoint = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --otlp-endpoint requires an http(s):// URL");
                    std::process::exit(2);
                }));
            }
            "--log-json" => log_json = true,
            "--shadow" => shadow = true,
            "--trust-proxy" => trust_proxy = true,
            "--strict-secrets" => strict_secrets = true,
            "--allow-insecure-defaults" => allow_insecure_defaults = true,
            "--strict" => {
                strict_env = true;
                strict_secrets = true;
            }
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
            "--verify-manifest" => {
                verify_manifest_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --verify-manifest requires a path");
                    std::process::exit(2);
                }));
            }
            "--jwks" => {
                jwks_file = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --jwks requires a path");
                    std::process::exit(2);
                }));
            }
            "--origin" => {
                expected_origin = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --origin requires a URL");
                    std::process::exit(2);
                }));
            }
            "-V" | "--version" => {
                println!("guardkit {}", env!("CARGO_PKG_VERSION"));
                return;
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
        if let Ok(bundle) = serde_json::from_str::<guardkit_core::mandate::AuditBundle>(&txt) {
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
        match guardkit_core::mandate::verify_audit_ndjson(&txt) {
            Ok((pk, n)) => {
                println!("audit NDJSON chain VALID ({n} rows, gate_pk={pk})");
                return;
            }
            Err(e) => {
                eprintln!("audit chain INVALID: {e}");
                std::process::exit(1);
            }
        }
    }

    if let Some(m_path) = verify_manifest_file {
        let j_path = jwks_file.unwrap_or_else(|| {
            eprintln!("error: --jwks FILE is required with --verify-manifest");
            std::process::exit(2);
        });
        let m_txt = std::fs::read_to_string(&m_path).unwrap_or_else(|e| {
            eprintln!("error: failed to read manifest '{m_path}': {e}");
            std::process::exit(1);
        });
        let j_txt = std::fs::read_to_string(&j_path).unwrap_or_else(|e| {
            eprintln!("error: failed to read JWKS '{j_path}': {e}");
            std::process::exit(1);
        });
        let signed: guardkit_core::manifest::SignedPublisherManifest =
            serde_json::from_str(&m_txt).unwrap_or_else(|e| {
                eprintln!("error: invalid manifest JSON '{m_path}': {e}");
                std::process::exit(1);
            });
        let dir: guardkit_core::manifest::ManifestKeyDirectory = serde_json::from_str(&j_txt)
            .unwrap_or_else(|e| {
                eprintln!("error: invalid JWKS JSON '{j_path}': {e}");
                std::process::exit(1);
            });
        match guardkit_core::manifest::verify_publisher_manifest(
            &signed,
            &dir.keys,
            expected_origin.as_deref(),
        ) {
            Ok(()) => {
                println!(
                    "manifest VALID (origin={}, revision={}, profiles={}, digest={}, kid={})",
                    signed.manifest.origin,
                    signed.manifest.revision,
                    signed.manifest.profiles.join(","),
                    signed.manifest_digest,
                    signed.kid
                );
                return;
            }
            Err(e) => {
                eprintln!("manifest INVALID: {e}");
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

    if log_json || shadow || audit_file.is_some() || redis_url.is_some() || otlp_endpoint.is_some() {
        let mut c = core_cfg.unwrap_or_default();
        if log_json {
            c.obs.json_logs = true;
        }
        if shadow {
            c.mode = "shadow".into();
        }
        if let Some(ref af) = audit_file {
            c.mandates.audit_file = Some(af.clone());
        }
        if let Some(ref rurl) = redis_url {
            c.store.redis_url = Some(rurl.clone());
        }
        if let Some(ref otlp) = otlp_endpoint {
            c.obs.otlp_endpoint = Some(otlp.clone());
        }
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

    if let Some(ref cfg) = core_cfg {
        if let Err(e) = cfg.validate() {
            eprintln!("error: invalid configuration: {e}");
            std::process::exit(2);
        }
    }

    let core = proxy::GuardCore::new(core_cfg);

    if let Some(ref path_str) = state_file {
        let p = std::path::Path::new(path_str);
        core.set_state_file(Some(p.to_path_buf()));
        match core.load_or_quarantine_state_file_with_options(p, strict_env, require_state_file) {
            Ok(guardkit_core::StateLoadOutcome::Fresh) => {}
            Ok(guardkit_core::StateLoadOutcome::Loaded(n)) => {
                eprintln!("loaded {n} persisted sessions from {path_str}");
            }
            Ok(guardkit_core::StateLoadOutcome::Degraded { error, backup_path }) => {
                eprintln!(
                    "SECURITY WARNING: state file '{path_str}' is corrupt/unreadable ({error}); quarantined to {backup_path:?}; running in degraded readiness (/readyz=503) and suppressing automatic state overwrites until recovered via POST /sync or clean restart"
                );
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                std::process::exit(2);
            }
        }
    }

    // Normalize empty/whitespace admin tokens so `--admin-token ""` cannot bypass auth guards.
    let admin_token = normalize_non_empty_token(admin_token);

    let addr: std::net::SocketAddr = listen.parse().unwrap_or_else(|e| {
        eprintln!("error: invalid --listen address '{listen}': {e}");
        std::process::exit(2);
    });

    let admin_addr: Option<std::net::SocketAddr> = admin_listen.as_deref().map(|admin_str| {
        admin_str.parse().unwrap_or_else(|e| {
            eprintln!("error: invalid --admin-listen address '{admin_str}': {e}");
            std::process::exit(2);
        })
    });

    let has_public_admin = admin_addr.is_some_and(|a| !a.ip().is_loopback());
    if !addr.ip().is_loopback() || has_public_admin || strict_env {
        let checks = guardkit_proxy::doctor::run_checks(
            &core.config(),
            &guardkit_proxy::doctor::DoctorInput {
                listen: &listen,
                upstream: &upstream,
                config_path: config.as_deref(),
                tls_cert: tls_cert.as_deref(),
                tls_key: tls_key.as_deref(),
                admin_listen: admin_listen.as_deref(),
                admin_token_set: admin_token.is_some(),
                trust_proxy,
                log_json,
                otlp_endpoint: otlp_endpoint.as_deref(),
                state_file: state_file.as_deref(),
                audit_file: audit_file.as_deref(),
            },
        );
        if strict_env && guardkit_proxy::doctor::has_failures(&checks) {
            guardkit_proxy::doctor::print_report(&checks);
            eprintln!("error: --strict preflight failed; resolve [FAIL] findings above before starting");
            std::process::exit(2);
        }
    }

    match guardkit_proxy::doctor::validate_startup_guards(
        &guardkit_proxy::doctor::StartupGuardInput {
            listen_addr: addr,
            admin_addr,
            admin_token_set: admin_token.is_some(),
            trust_proxy,
            allow_insecure_defaults,
            strict_secrets,
            strict_env,
            config: &core.config(),
        },
    ) {
        Ok(warnings) => {
            for w in warnings {
                eprintln!("{w}");
            }
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            std::process::exit(2);
        }
    }

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    #[cfg(feature = "tls")]
    let shared_tls_acceptor: Option<std::sync::Arc<std::sync::RwLock<tokio_rustls::TlsAcceptor>>> =
        match (&tls_cert, &tls_key) {
            (Some(cert), Some(key)) => {
                let acc = guardkit_proxy::tls::load_tls_acceptor(cert, key).unwrap_or_else(|e| {
                    eprintln!("fatal: {e}");
                    std::process::exit(1);
                });
                Some(std::sync::Arc::new(std::sync::RwLock::new(acc)))
            }
            _ => None,
        };

    if let Some(admin_addr) = admin_addr {
        let admin_core = core.clone();
        let auth_enabled = admin_token.is_some();
        let admin_opts = proxy::AdminOptions {
            token: admin_token,
            config_path: config.clone(),
            #[cfg(feature = "tls")]
            tls_acceptor: shared_tls_acceptor.clone(),
            #[cfg(feature = "tls")]
            tls_cert_path: tls_cert.clone(),
            #[cfg(feature = "tls")]
            tls_key_path: tls_key.clone(),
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

    let upstream_ca_pem = upstream_ca.as_deref().map(|path| {
        std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("error: failed to read --upstream-ca '{path}': {e}");
            std::process::exit(2);
        })
    });
    let otlp_ca_pem = upstream_ca_pem.clone();
    let proxy_opts = proxy::ProxyOptions {
        trust_proxy_headers: trust_proxy,
        upstream_ca_pem,
    };

    let shutdown_core = core.clone();
    let shutdown_state = state_file.clone();
    let mode_label = core.config().mode.clone();

    let server_res: Result<(), String> = rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (bg_shutdown_tx, bg_shutdown_rx) = tokio::sync::watch::channel(false);

        // Supervised periodic state-file flusher (exits cleanly on shutdown)
        let state_flush_handle = state_file.clone().map(|save_path| {
            let save_core = core.clone();
            guardkit_proxy::supervisor::spawn_supervised(
                "state_flusher",
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(30),
                bg_shutdown_rx.clone(),
                move |mut rx| {
                    let save_core = save_core.clone();
                    let save_path = save_path.clone();
                    async move {
                        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
                        interval.tick().await;
                        let mut ticks_since_full = 0u64;
                        let mut last_billing_rev = save_core.billing_dirty_rev();
                        loop {
                            if *rx.borrow_and_update() {
                                break;
                            }
                            tokio::select! {
                                _ = interval.tick() => {
                                    ticks_since_full += 1;
                                    let cur_billing_rev = save_core.billing_dirty_rev();
                                    let billing_changed = cur_billing_rev != last_billing_rev;
                                    if billing_changed || ticks_since_full >= 30 {
                                        if save_core.is_state_degraded() {
                                            // Suppress automatic overwrite until operator recovers degraded state.
                                            continue;
                                        }
                                        if let Err(e) = save_core.save_state_file(std::path::Path::new(&save_path)) {
                                            eprintln!("warning: failed to save state file '{save_path}': {e}");
                                        } else {
                                            last_billing_rev = cur_billing_rev;
                                            ticks_since_full = 0;
                                        }
                                    }
                                }
                                res = rx.changed() => {
                                    if res.is_err() || *rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                },
            )
        });

        // Optional Redis / Valkey state sync backend
        let redis_handle = if let Some(ref rurl) = core.config().store.redis_url {
            if core.config().paywall.enabled && !core.config().store.redis_atomic_credits {
                eprintln!(
                    "SECURITY WARNING: paywall.enabled=true with store.redis_url set; Redis snapshot sync does not provide atomic multi-node prepaid credit billing (enable store.redis_atomic_credits=true, use a single active writer, or use external x402 facilitator settlement)"
                );
            }
            let ep = guardkit_proxy::redis_sync::parse_redis_url(rurl)?;
            let rkey = core.config().store.redis_key.clone();
            let rttl = core.config().store.redis_ttl_s;
            let rint = core.config().store.redis_sync_interval_s;
            match guardkit_proxy::redis_sync::restore_from_redis(&ep, &rkey, &core).await {
                Ok(n) => eprintln!(
                    "guardkit redis state backend connected ({}:{}, key='{}', restored_sessions={n})",
                    ep.host, ep.port, rkey
                ),
                Err(e) => eprintln!(
                    "warning: initial redis state restore failed ({}:{}): {e} (running with local sharded store)",
                    ep.host, ep.port
                ),
            }
            Some(guardkit_proxy::redis_sync::spawn_redis_sync(
                ep,
                rkey,
                rttl,
                rint,
                core.clone(),
                bg_shutdown_rx.clone(),
            ))
        } else {
            None
        };

        // Optional OpenTelemetry OTLP/HTTP trace & metric exporter
        let otlp_handle = if let Some(ref ep) = core.config().obs.otlp_endpoint {
            if !ep.trim().is_empty() {
                let conn = guardkit_proxy::upstream::UpstreamConnector::new(
                    std::time::Duration::from_secs(5),
                    otlp_ca_pem.as_deref(),
                )?;
                let otlp_client =
                    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                        .build(conn);
                eprintln!("guardkit OTLP exporter enabled -> {ep}");
                Some(guardkit_proxy::otlp::spawn_otlp_exporter(
                    otlp_client,
                    core.clone(),
                    bg_shutdown_rx,
                ))
            } else {
                None
            }
        } else {
            None
        };

        let serve_fut: std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>>>> =
            match (tls_cert, tls_key) {
                (Some(_cert), Some(_key)) => {
                    #[cfg(feature = "tls")]
                    {
                        let acceptor = shared_tls_acceptor.expect("tls acceptor preloaded");
                        eprintln!(
                            "guardkit proxy (TLS + JA4 + HTTP/2, mode={mode_label}) listening on https://{addr} -> {upstream} (trust_proxy={trust_proxy})"
                        );
                        Box::pin(proxy::serve_tls_with_reload(
                            addr,
                            upstream,
                            core,
                            proxy_opts,
                            acceptor,
                            shutdown_rx,
                        ))
                    }
                    #[cfg(not(feature = "tls"))]
                    {
                        let _ = (proxy_opts, shutdown_rx);
                        return Err("guardkit was compiled without the 'tls' feature".into());
                    }
                }
                _ => {
                    eprintln!(
                        "guardkit proxy (mode={mode_label}) listening on http://{addr} -> {upstream} (trust_proxy={trust_proxy})"
                    );
                    Box::pin(proxy::serve_with_shutdown(
                        addr,
                        upstream,
                        core,
                        proxy_opts,
                        shutdown_rx,
                    ))
                }
            };

        tokio::spawn(async move {
            wait_shutdown_signal().await;
            eprintln!("guardkit received shutdown signal, starting graceful drain...");
            let _ = shutdown_tx.send(true);
        });

        let res = serve_fut.await.map_err(|e| e.to_string());
        // Signal background exporters/sync AFTER active HTTP requests have finished draining.
        let _ = bg_shutdown_tx.send(true);
        shutdown_core.flush_audit();
        if let Some(h) = otlp_handle {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(4), h).await;
        }
        if let Some(h) = redis_handle {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), h).await;
        }
        if let Some(h) = state_flush_handle {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), h).await;
        }
        if let Some(ref path_str) = shutdown_state {
            if shutdown_core.is_state_degraded() {
                eprintln!(
                    "warning: skipping shutdown state flush to '{path_str}' because node is in degraded state (corrupt startup state preserved)"
                );
            } else if let Err(e) = shutdown_core.save_state_file(std::path::Path::new(path_str)) {
                eprintln!("warning: failed to flush state file '{path_str}': {e}");
            } else {
                eprintln!("flushed state to {path_str}");
            }
        }
        res
    });

    if let Err(e) = server_res {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
