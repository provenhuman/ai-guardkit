//! `guardkit doctor` & `--strict` production preflight security auditor.
//!
//! Defends deployments against host, permission, reverse-proxy, and MCP misconfigurations
//! without sacrificing local development ergonomics (warnings in dev, fail-closed in `--strict`).

use std::net::SocketAddr;
use std::path::Path;

use guardkit_core::Config;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Debug)]
pub struct DoctorCheck {
    pub level: CheckLevel,
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct DoctorInput<'a> {
    pub listen: &'a str,
    pub upstream: &'a str,
    pub config_path: Option<&'a str>,
    pub tls_cert: Option<&'a str>,
    pub tls_key: Option<&'a str>,
    pub admin_listen: Option<&'a str>,
    pub admin_token_set: bool,
    pub trust_proxy: bool,
    pub log_json: bool,
    pub otlp_endpoint: Option<&'a str>,
    pub state_file: Option<&'a str>,
    pub audit_file: Option<&'a str>,
}

pub fn run_checks(cfg: &Config, input: &DoctorInput<'_>) -> Vec<DoctorCheck> {
    let mut out = Vec::new();

    // 0) Core configuration invariants, listen address & upstream URL
    if let Err(e) = cfg.validate() {
        out.push(DoctorCheck {
            level: CheckLevel::Fail,
            code: "config_invalid",
            message: format!("invalid configuration: {e}"),
        });
    }
    if let Err(e) = input.listen.parse::<SocketAddr>() {
        out.push(DoctorCheck {
            level: CheckLevel::Fail,
            code: "invalid_listen_addr",
            message: format!("invalid --listen '{}': {e}", input.listen),
        });
    }
    let upstream_ok = input.upstream.parse::<hyper::Uri>().ok().is_some_and(|u| {
        matches!(u.scheme_str(), Some("http" | "https")) && u.authority().is_some()
    });
    if !upstream_ok {
        out.push(DoctorCheck {
            level: CheckLevel::Fail,
            code: "invalid_upstream_url",
            message: format!(
                "invalid --upstream '{}' (expected http:// or https:// URL with host)",
                input.upstream
            ),
        });
    }
    let th = &cfg.thresholds;
    if th.warn > th.tarpit || th.tarpit > th.challenge || th.challenge > th.trap || th.trap > th.block {
        out.push(DoctorCheck {
            level: CheckLevel::Warn,
            code: "inverted_thresholds",
            message: format!(
                "thresholds are not monotonically non-decreasing (warn={}, tarpit={}, challenge={}, trap={}, block={})",
                th.warn, th.tarpit, th.challenge, th.trap, th.block
            ),
        });
    }
    if cfg.paywall.enabled
        && cfg
            .paywall
            .pay_to
            .trim()
            .eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        out.push(DoctorCheck {
            level: CheckLevel::Warn,
            code: "paywall_placeholder_address",
            message: "paywall.enabled=true with placeholder zero pay_to address; configure your real recipient address before accepting payments".into(),
        });
    }

    // 1) Cryptographic secrets hygiene
    let weak = cfg.default_secret_warnings();
    if weak.is_empty() {
        out.push(DoctorCheck {
            level: CheckLevel::Pass,
            code: "secrets",
            message: "all cryptographic secrets are customized (non-default)".into(),
        });
    } else {
        out.push(DoctorCheck {
            level: CheckLevel::Fail,
            code: "default_secrets",
            message: format!(
                "default/weak secrets detected: {} (run `guardkit init` to generate fresh random keys)",
                weak.join(", ")
            ),
        });
    }

    // 2) Admin listener binding & authentication (CVE-2026-102288 class)
    if let Some(admin_str) = input.admin_listen {
        match admin_str.parse::<SocketAddr>() {
            Ok(addr) => {
                if !addr.ip().is_loopback() && !input.admin_token_set {
                    out.push(DoctorCheck {
                        level: CheckLevel::Fail,
                        code: "public_unauth_admin",
                        message: format!(
                            "admin listener '{admin_str}' is bound to a non-loopback interface WITHOUT --admin-token / GUARDKIT_ADMIN_TOKEN"
                        ),
                    });
                } else if !addr.ip().is_loopback() {
                    out.push(DoctorCheck {
                        level: CheckLevel::Warn,
                        code: "public_admin_bind",
                        message: format!(
                            "admin listener '{admin_str}' is non-loopback; prefer 127.0.0.1:9090 behind SSH tunnel or private mesh"
                        ),
                    });
                } else if !input.admin_token_set {
                    out.push(DoctorCheck {
                        level: CheckLevel::Warn,
                        code: "loopback_unauth_admin",
                        message: format!(
                            "admin listener '{admin_str}' has no GUARDKIT_ADMIN_TOKEN; compromised local apps on this host can call /reload or /audit"
                        ),
                    });
                } else {
                    out.push(DoctorCheck {
                        level: CheckLevel::Pass,
                        code: "admin_hardened",
                        message: format!(
                            "admin listener '{admin_str}' is loopback-only with Bearer token auth"
                        ),
                    });
                }
            }
            Err(e) => {
                out.push(DoctorCheck {
                    level: CheckLevel::Fail,
                    code: "invalid_admin_addr",
                    message: format!("invalid --admin-listen '{admin_str}': {e}"),
                });
            }
        }
    }

    let is_public_listen = input
        .listen
        .parse::<SocketAddr>()
        .map(|a| !a.ip().is_loopback())
        .unwrap_or(true);

    // 3) Proxy header trust vs trusted_proxy_cidrs (XFF spoofing defense)
    if input.trust_proxy {
        if cfg.proxy.trusted_proxy_cidrs.is_empty() {
            if is_public_listen {
                out.push(DoctorCheck {
                    level: CheckLevel::Fail,
                    code: "unscoped_trust_proxy",
                    message: "--trust-proxy is enabled on non-loopback listener without proxy.trusted_proxy_cidrs; any direct client can spoof X-Forwarded-For / X-Real-IP".into(),
                });
            } else {
                out.push(DoctorCheck {
                    level: CheckLevel::Warn,
                    code: "unscoped_trust_proxy",
                    message: "--trust-proxy is enabled on loopback without proxy.trusted_proxy_cidrs; set proxy.trusted_proxy_cidrs (e.g. [\"127.0.0.1/32\", \"::1/128\"]) to harden".into(),
                });
            }
        } else {
            out.push(DoctorCheck {
                level: CheckLevel::Pass,
                code: "scoped_trust_proxy",
                message: format!(
                    "--trust-proxy is scoped to {} trusted CIDR(s)",
                    cfg.proxy.trusted_proxy_cidrs.len()
                ),
            });
        }
    } else {
        out.push(DoctorCheck {
            level: CheckLevel::Pass,
            code: "trust_proxy_off",
            message: "proxy header trust disabled (immune to client X-Forwarded-For spoofing)".into(),
        });
    }

    // 4) Effective data/export channels inventory (never emits secrets, tokens, or OTLP URL credentials)
    let otlp_on = input
        .otlp_endpoint
        .or(cfg.obs.otlp_endpoint.as_deref())
        .is_some_and(|s| !s.trim().is_empty());
    let feat_on = cfg
        .obs
        .shadow_feature_export_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let state_on = input.state_file.is_some_and(|s| !s.trim().is_empty());
    let audit_on = input
        .audit_file
        .or(cfg.mandates.audit_file.as_deref())
        .is_some_and(|s| !s.trim().is_empty());
    let json_on = input.log_json || cfg.obs.json_logs;
    let on_off = |b: bool| if b { "on" } else { "off" };
    out.push(DoctorCheck {
        level: CheckLevel::Pass,
        code: "export_channels",
        message: format!(
            "privacy_profile={} stdout_json_logs={} trace_ring_buffer={} otlp={} shadow_feature_export={} state_file={} persist_session_history={} audit_file={} origin_context_headers={} trust_session_header={}",
            cfg.obs.privacy_profile.trim().to_ascii_lowercase(),
            on_off(json_on),
            cfg.obs.max_traces,
            on_off(otlp_on),
            on_off(feat_on),
            on_off(state_on),
            on_off(cfg.store.persist_session_history),
            on_off(audit_on),
            on_off(cfg.proxy.forward_context_headers),
            on_off(cfg.store.trust_session_header),
        ),
    });
    if cfg.obs.privacy_profile.eq_ignore_ascii_case("minimized")
        && cfg.proxy.forward_context_headers
    {
        out.push(DoctorCheck {
            level: CheckLevel::Warn,
            code: "minimized_origin_context_headers",
            message: "obs.privacy_profile='minimized' still forwards X-Forwarded-For / X-Guard-* context headers to upstream; set proxy.forward_context_headers=false to suppress them".into(),
        });
    }

    // 5) TLS / JA4 listener posture
    match (input.tls_cert, input.tls_key) {
        (Some(c), Some(k)) => {
            if !Path::new(c).is_file() || !Path::new(k).is_file() {
                out.push(DoctorCheck {
                    level: CheckLevel::Fail,
                    code: "tls_files_missing",
                    message: format!("TLS cert/key file not found (cert='{c}', key='{k}')"),
                });
            } else {
                out.push(DoctorCheck {
                    level: CheckLevel::Pass,
                    code: "tls_ja4_enabled",
                    message: "TLS termination + pre-handshake FoxIO JA4 enabled".into(),
                });
            }
        }
        (None, None) if is_public_listen => {
            out.push(DoctorCheck {
                level: CheckLevel::Warn,
                code: "plaintext_public_listen",
                message: format!(
                    "listening plaintext HTTP on '{}'; TLS/JA4 fingerprinting is inactive without --tls-cert/--tls-key",
                    input.listen
                ),
            });
        }
        (None, None) => {}
        _ => {
            out.push(DoctorCheck {
                level: CheckLevel::Fail,
                code: "tls_partial_args",
                message: "both --tls-cert and --tls-key must be provided together".into(),
            });
        }
    }

    // 5) MCP gateway least-agency posture (CVE-2025-49596 / OWASP MCP Top 10)
    if cfg.mcp.enabled {
        if cfg.mcp.allowed_tools.is_empty() && !cfg.mcp.require_verified_agent {
            out.push(DoctorCheck {
                level: CheckLevel::Warn,
                code: "mcp_open_tools",
                message: "mcp.enabled=true with empty allowed_tools and require_verified_agent=false; define an explicit allowed_tools allowlist".into(),
            });
        } else {
            out.push(DoctorCheck {
                level: CheckLevel::Pass,
                code: "mcp_hardened",
                message: format!(
                    "MCP gateway active (allowed_tools={}, pin={}, scan_args={})",
                    cfg.mcp.allowed_tools.len(),
                    cfg.mcp.pin_tool_definitions,
                    cfg.mcp.scan_tool_arguments
                ),
            });
        }
    }

    // 5.5) Declarative Policy-as-Data validation
    if !cfg.policies.is_empty() {
        let errs = guardkit_core::policy_dsl::validate_policies(&cfg.policies);
        if errs.is_empty() {
            out.push(DoctorCheck {
                level: CheckLevel::Pass,
                code: "policies_valid",
                message: format!("{} declarative policy rule(s) validated", cfg.policies.len()),
            });
        } else {
            out.push(DoctorCheck {
                level: CheckLevel::Fail,
                code: "invalid_policy_rules",
                message: format!("policy validation failed: {}", errs.join("; ")),
            });
        }
    }

    // 5.6) Redis + paywall prepaid credit boundary
    if cfg.paywall.enabled && cfg.store.redis_url.is_some() {
        if cfg.store.redis_atomic_credits {
            out.push(DoctorCheck {
                level: CheckLevel::Pass,
                code: "redis_paywall_atomic",
                message: "paywall.enabled=true with store.redis_atomic_credits=true: multi-node prepaid credits use atomic Redis/Valkey Lua reservations".into(),
            });
        } else {
            out.push(DoctorCheck {
                level: CheckLevel::Warn,
                code: "redis_paywall_single_writer",
                message: "paywall.enabled=true with store.redis_url configured: Redis snapshot sync is not atomic multi-node prepaid credit billing; enable store.redis_atomic_credits=true, run a single active writer, or use an external x402 facilitator".into(),
            });
        }
    }

    // 5.7) Publisher verified manifest posture
    if cfg.manifest.enabled {
        match cfg.manifest.validate(&cfg.paywall) {
            Err(e) => {
                out.push(DoctorCheck {
                    level: CheckLevel::Fail,
                    code: "manifest_invalid",
                    message: format!("manifest configuration invalid: {e}"),
                });
            }
            Ok(()) => {
                let has_key = cfg
                    .manifest
                    .signing_key_hex
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                if has_key {
                    out.push(DoctorCheck {
                        level: CheckLevel::Pass,
                        code: "manifest_enabled",
                        message: "publisher verified manifest enabled with persistent Ed25519 signing key".into(),
                    });
                } else {
                    out.push(DoctorCheck {
                        level: CheckLevel::Warn,
                        code: "manifest_ephemeral_key",
                        message: "manifest.enabled=true without persistent manifest.signing_key_hex; key will change on every restart (run `guardkit --keygen` to configure a persistent key)".into(),
                    });
                }
            }
        }
    }

    // 6) Upstream direct-bypass hint
    if !input.upstream.contains("127.0.0.1")
        && !input.upstream.contains("localhost")
        && !input.upstream.contains("[::1]")
        && cfg.proxy.origin_token.is_none()
    {
        out.push(DoctorCheck {
            level: CheckLevel::Warn,
            code: "remote_upstream_no_origin_token",
            message: format!(
                "upstream '{}' is non-loopback without proxy.origin_token; configure firewall or origin_token so attackers cannot bypass GuardKit",
                input.upstream
            ),
        });
    }

    // 7) Unix host hardening checks: non-root execution & file permissions (0640 / 0600)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if is_running_as_root_unix() {
            out.push(DoctorCheck {
                level: CheckLevel::Fail,
                code: "running_as_root",
                message: "running as root (uid=0); run under a dedicated unprivileged user with CAP_NET_BIND_SERVICE".into(),
            });
        } else {
            out.push(DoctorCheck {
                level: CheckLevel::Pass,
                code: "non_root",
                message: "process is running as an unprivileged user".into(),
            });
        }

        for (label, maybe_path) in [("config", input.config_path), ("tls_key", input.tls_key)] {
            if let Some(p) = maybe_path {
                if let Ok(meta) = std::fs::metadata(p) {
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o004) != 0 || (mode & 0o002) != 0 {
                        out.push(DoctorCheck {
                            level: CheckLevel::Fail,
                            code: "world_readable_secret_file",
                            message: format!(
                                "{label} file '{p}' has overly permissive mode {mode:04o}; restrict to 0600 or 0640 so compromised local apps cannot read secrets"
                            ),
                        });
                    }
                }
            }
        }
    }

    out
}

#[cfg(unix)]
fn is_running_as_root_unix() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid) = rest.split_whitespace().nth(1) {
                    return euid == "0";
                }
            }
        }
    }
    false
}

pub struct StartupGuardInput<'a> {
    pub listen_addr: SocketAddr,
    pub admin_addr: Option<SocketAddr>,
    pub admin_token_set: bool,
    pub trust_proxy: bool,
    pub allow_insecure_defaults: bool,
    pub strict_secrets: bool,
    pub strict_env: bool,
    pub config: &'a Config,
}

/// Enforces fail-closed startup invariants for non-loopback binds.
/// Returns `Ok(warnings)` if startup may proceed, or `Err(fatal_message)` to refuse startup.
pub fn validate_startup_guards(input: &StartupGuardInput<'_>) -> Result<Vec<String>, String> {
    let bypass_allowed =
        input.allow_insecure_defaults && !input.strict_secrets && !input.strict_env;
    let mut warnings = Vec::new();

    // A) Built-in default cryptographic secrets on non-loopback proxy listener
    if !input.listen_addr.ip().is_loopback() {
        let default_secrets = input.config.default_secret_warnings();
        if !default_secrets.is_empty() {
            let joined = default_secrets.join(", ");
            if bypass_allowed {
                warnings.push(format!(
                    "SECURITY WARNING: binding non-loopback address {} with built-in default secrets: {joined} (--allow-insecure-defaults set)",
                    input.listen_addr
                ));
            } else {
                return Err(format!(
                    "refusing to bind non-loopback address {} with built-in default secrets: {joined}\n  generate a config with fresh secrets via `guardkit init --preset anti-scraper --output guard.json`, or pass --allow-insecure-defaults for local lab use only",
                    input.listen_addr
                ));
            }
        }
    }

    // B) Unauthenticated non-loopback admin listener (checked even when --listen is loopback)
    if let Some(admin_addr) = input.admin_addr {
        if !admin_addr.ip().is_loopback() && !input.admin_token_set {
            if bypass_allowed {
                warnings.push(format!(
                    "SECURITY WARNING: binding non-loopback admin address {admin_addr} without --admin-token / GUARDKIT_ADMIN_TOKEN (--allow-insecure-defaults set)"
                ));
            } else {
                return Err(format!(
                    "refusing to bind non-loopback admin address {admin_addr} without --admin-token / GUARDKIT_ADMIN_TOKEN\n  bind admin to 127.0.0.1:9090, set --admin-token / GUARDKIT_ADMIN_TOKEN, or pass --allow-insecure-defaults for local lab use only"
                ));
            }
        }
    }

    // C) Unscoped --trust-proxy on non-loopback listener (XFF / X-Real-IP spoofing)
    if !input.listen_addr.ip().is_loopback()
        && input.trust_proxy
        && input.config.proxy.trusted_proxy_cidrs.is_empty()
    {
        if bypass_allowed {
            warnings.push(format!(
                "SECURITY WARNING: --trust-proxy is enabled on non-loopback {} with empty proxy.trusted_proxy_cidrs; any peer can spoof X-Forwarded-For (--allow-insecure-defaults set)",
                input.listen_addr
            ));
        } else {
            return Err(format!(
                "refusing to start with --trust-proxy on non-loopback address {} and empty proxy.trusted_proxy_cidrs (any peer could spoof X-Forwarded-For / X-Real-IP)\n  set proxy.trusted_proxy_cidrs in --config (e.g. [\"127.0.0.1/32\", \"10.0.0.0/8\"]), omit --trust-proxy, or pass --allow-insecure-defaults for local lab use only",
                input.listen_addr
            ));
        }
    }

    Ok(warnings)
}

pub fn has_failures(checks: &[DoctorCheck]) -> bool {
    checks.iter().any(|c| c.level == CheckLevel::Fail)
}

pub fn print_report(checks: &[DoctorCheck]) {
    for c in checks {
        let tag = match c.level {
            CheckLevel::Pass => "[PASS]",
            CheckLevel::Warn => "[WARN]",
            CheckLevel::Fail => "[FAIL]",
        };
        eprintln!("{tag} {:<28} {}", c.code, c.message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_flags_default_secrets_and_public_unauth_admin() {
        let cfg = Config::default();
        let checks = run_checks(
            &cfg,
            &DoctorInput {
                listen: "0.0.0.0:443",
                upstream: "http://127.0.0.1:3000",
                config_path: None,
                tls_cert: None,
                tls_key: None,
                admin_listen: Some("0.0.0.0:9090"),
                admin_token_set: false,
                trust_proxy: true,
                ..DoctorInput::default()
            },
        );
        assert!(checks.iter().any(|c| c.code == "default_secrets" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "public_unauth_admin" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "unscoped_trust_proxy" && c.level == CheckLevel::Fail));
        assert!(has_failures(&checks));

        // On loopback, unscoped --trust-proxy remains a Warn (not Fail) for local reverse-proxy setups.
        let loopback_checks = run_checks(
            &cfg,
            &DoctorInput {
                listen: "127.0.0.1:8080",
                upstream: "http://127.0.0.1:3000",
                config_path: None,
                tls_cert: None,
                tls_key: None,
                admin_listen: None,
                admin_token_set: false,
                trust_proxy: true,
                ..DoctorInput::default()
            },
        );
        assert!(loopback_checks
            .iter()
            .any(|c| c.code == "unscoped_trust_proxy" && c.level == CheckLevel::Warn));
    }

    #[test]
    fn startup_guards_refuse_public_unauth_admin_and_unscoped_trust_proxy() {
        let preset_json = Config::preset_json("anti-scraper").unwrap();
        let cfg: Config = serde_json::from_str(&preset_json).unwrap();
        assert!(cfg.default_secret_warnings().is_empty());
        assert!(cfg.proxy.trusted_proxy_cidrs.is_empty());

        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let public_admin: SocketAddr = "0.0.0.0:9090".parse().unwrap();

        // Loopback --listen + non-loopback --admin-listen without token -> refuse
        let err = validate_startup_guards(&StartupGuardInput {
            listen_addr: loopback,
            admin_addr: Some(public_admin),
            admin_token_set: false,
            trust_proxy: false,
            allow_insecure_defaults: false,
            strict_secrets: false,
            strict_env: false,
            config: &cfg,
        })
        .unwrap_err();
        assert!(err.contains("refusing to bind non-loopback admin address"));

        // Non-loopback --admin-listen WITH token -> allow
        assert!(validate_startup_guards(&StartupGuardInput {
            listen_addr: loopback,
            admin_addr: Some(public_admin),
            admin_token_set: true,
            trust_proxy: false,
            allow_insecure_defaults: false,
            strict_secrets: false,
            strict_env: false,
            config: &cfg,
        })
        .unwrap()
        .is_empty());

        // Non-loopback --listen + --trust-proxy + empty CIDRs (even with custom secrets) -> refuse
        let err = validate_startup_guards(&StartupGuardInput {
            listen_addr: public,
            admin_addr: None,
            admin_token_set: false,
            trust_proxy: true,
            allow_insecure_defaults: false,
            strict_secrets: false,
            strict_env: false,
            config: &cfg,
        })
        .unwrap_err();
        assert!(err.contains("refusing to start with --trust-proxy on non-loopback address"));

        // Non-loopback --listen + --trust-proxy + scoped CIDRs -> allow
        let mut scoped_cfg = cfg.clone();
        scoped_cfg.proxy.trusted_proxy_cidrs = vec!["10.0.0.0/8".into()];
        assert!(validate_startup_guards(&StartupGuardInput {
            listen_addr: public,
            admin_addr: Some(public_admin),
            admin_token_set: true,
            trust_proxy: true,
            allow_insecure_defaults: false,
            strict_secrets: false,
            strict_env: false,
            config: &scoped_cfg,
        })
        .unwrap()
        .is_empty());

        // --allow-insecure-defaults turns both into warnings (without strict flags)
        let warnings = validate_startup_guards(&StartupGuardInput {
            listen_addr: public,
            admin_addr: Some(public_admin),
            admin_token_set: false,
            trust_proxy: true,
            allow_insecure_defaults: true,
            strict_secrets: false,
            strict_env: false,
            config: &cfg,
        })
        .unwrap();
        assert_eq!(warnings.len(), 2);

        // --strict / --strict-secrets override --allow-insecure-defaults
        assert!(validate_startup_guards(&StartupGuardInput {
            listen_addr: public,
            admin_addr: Some(public_admin),
            admin_token_set: false,
            trust_proxy: true,
            allow_insecure_defaults: true,
            strict_secrets: true,
            strict_env: false,
            config: &cfg,
        })
        .is_err());
        assert!(validate_startup_guards(&StartupGuardInput {
            listen_addr: public,
            admin_addr: Some(public_admin),
            admin_token_set: false,
            trust_proxy: true,
            allow_insecure_defaults: true,
            strict_secrets: false,
            strict_env: true,
            config: &cfg,
        })
        .is_err());
    }

    #[test]
    fn doctor_passes_for_hardened_preset_config() {
        let json = Config::preset_json("publisher").unwrap();
        let cfg: Config = serde_json::from_str(&json).unwrap();
        let checks = run_checks(
            &cfg,
            &DoctorInput {
                listen: "127.0.0.1:8080",
                upstream: "http://127.0.0.1:3000",
                config_path: None,
                tls_cert: None,
                tls_key: None,
                admin_listen: Some("127.0.0.1:9090"),
                admin_token_set: true,
                trust_proxy: false,
                ..DoctorInput::default()
            },
        );
        assert!(!has_failures(&checks), "unexpected failures: {checks:?}");
    }

    #[test]
    fn doctor_validates_all_presets_urls_thresholds_and_paywall_placeholder() {
        for preset in ["anti-scraper", "publisher", "mcp-gateway", "agent-gateway", "llm-gateway"] {
            let json = Config::preset_json(preset).unwrap();
            let cfg = Config::try_from_json(&json).unwrap();
            let checks = run_checks(
                &cfg,
                &DoctorInput {
                    listen: "127.0.0.1:8080",
                    upstream: "http://127.0.0.1:3000",
                    config_path: None,
                    tls_cert: None,
                    tls_key: None,
                    admin_listen: Some("127.0.0.1:9090"),
                    admin_token_set: true,
                    trust_proxy: false,
                    ..DoctorInput::default()
                },
            );
            assert!(!has_failures(&checks), "preset {preset} failed doctor: {checks:?}");
            if preset == "publisher" {
                assert!(checks.iter().any(|c| c.code == "paywall_placeholder_address"));
            }
        }

        let mut bad = Config {
            mode: "enforced".into(),
            ..Default::default()
        };
        bad.thresholds.warn = 80;
        bad.thresholds.block = 20;
        let checks = run_checks(
            &bad,
            &DoctorInput {
                listen: "not-an-addr",
                upstream: "ftp://bad-scheme",
                ..DoctorInput::default()
            },
        );
        assert!(checks.iter().any(|c| c.code == "config_invalid" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "invalid_listen_addr" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "invalid_upstream_url" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "inverted_thresholds" && c.level == CheckLevel::Warn));
    }

    #[test]
    fn doctor_reports_effective_export_channels_without_secrets_and_enforces_minimized_profile() {
        let secret_val = "super-secret-otlp-token-value";
        let json = Config::preset_json("anti-scraper").unwrap();
        let mut cfg = Config::try_from_json(&json).unwrap();
        cfg.obs.privacy_profile = "minimized".into();
        cfg.obs.json_logs = false;
        cfg.obs.max_traces = 0;
        cfg.obs.otlp_endpoint = None;
        cfg.obs.otlp_headers.insert("Authorization".into(), format!("Bearer {secret_val}"));
        cfg.obs.shadow_feature_export_path = None;
        cfg.store.persist_session_history = false;
        cfg.proxy.forward_context_headers = true;

        let checks = run_checks(
            &cfg,
            &DoctorInput {
                listen: "127.0.0.1:8080",
                upstream: "http://127.0.0.1:3000",
                admin_listen: Some("127.0.0.1:9090"),
                admin_token_set: true,
                state_file: Some("/var/lib/guardkit/state.json"),
                audit_file: Some("/var/lib/guardkit/audit.ndjson"),
                ..DoctorInput::default()
            },
        );
        let exp = checks.iter().find(|c| c.code == "export_channels").expect("export_channels check");
        assert_eq!(exp.level, CheckLevel::Pass);
        assert!(exp.message.contains("privacy_profile=minimized"));
        assert!(exp.message.contains("stdout_json_logs=off"));
        assert!(exp.message.contains("trace_ring_buffer=0"));
        assert!(exp.message.contains("otlp=off"));
        assert!(exp.message.contains("state_file=on"));
        assert!(exp.message.contains("persist_session_history=off"));
        assert!(exp.message.contains("audit_file=on"));
        assert!(exp.message.contains("origin_context_headers=on"));
        assert!(!exp.message.contains(secret_val));
        assert!(checks.iter().any(|c| c.code == "minimized_origin_context_headers" && c.level == CheckLevel::Warn));
        assert!(!has_failures(&checks));

        // Incompatible minimized config fails doctor
        cfg.obs.otlp_endpoint = Some(format!("https://user:{secret_val}@otlp.example/v1"));
        let bad_checks = run_checks(
            &cfg,
            &DoctorInput {
                listen: "127.0.0.1:8080",
                upstream: "http://127.0.0.1:3000",
                otlp_endpoint: cfg.obs.otlp_endpoint.as_deref(),
                ..DoctorInput::default()
            },
        );
        assert!(bad_checks.iter().any(|c| c.code == "config_invalid" && c.level == CheckLevel::Fail));
        assert!(bad_checks.iter().all(|c| !c.message.contains(secret_val)));
    }
}
