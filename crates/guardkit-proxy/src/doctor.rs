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

    // 3) Proxy header trust vs trusted_proxy_cidrs (XFF spoofing defense)
    if input.trust_proxy {
        if cfg.proxy.trusted_proxy_cidrs.is_empty() {
            out.push(DoctorCheck {
                level: CheckLevel::Warn,
                code: "unscoped_trust_proxy",
                message: "--trust-proxy is enabled without proxy.trusted_proxy_cidrs; any direct client can spoof X-Forwarded-For / X-Real-IP".into(),
            });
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

    // 4) TLS / JA4 listener posture
    let is_public_listen = input
        .listen
        .parse::<SocketAddr>()
        .map(|a| !a.ip().is_loopback())
        .unwrap_or(true);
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
            },
        );
        assert!(checks.iter().any(|c| c.code == "default_secrets" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "public_unauth_admin" && c.level == CheckLevel::Fail));
        assert!(checks.iter().any(|c| c.code == "unscoped_trust_proxy" && c.level == CheckLevel::Warn));
        assert!(has_failures(&checks));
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
}
