//! Allowlist matching (IPv4/IPv6 exact & CIDR, path exact & prefix glob, UA substring)
//! for false-positive reduction (Gap G3) — pure Rust, zero external crates.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Deserialize;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AllowlistCfg {
    /// Exact IPs (`127.0.0.1`, `::1`) or CIDRs (`10.0.0.0/8`, `192.168.0.0/16`, `fd00::/8`).
    pub ips: Vec<String>,
    /// Exact paths (`/healthz`) or prefix patterns ending with `*` (`/api/webhooks/*`).
    pub paths: Vec<String>,
    /// Case-insensitive User-Agent substrings to allowlist (e.g. trusted monitoring probes).
    pub user_agents: Vec<String>,
}

impl AllowlistCfg {
    pub fn is_allowed(&self, ip: &str, path: Option<&str>, ua: &str) -> bool {
        if !self.ips.is_empty() && ip_matches_any(ip, &self.ips) {
            return true;
        }
        if let Some(p) = path {
            if !self.paths.is_empty() && path_matches_any(p, &self.paths) {
                return true;
            }
        }
        !self.user_agents.is_empty() && ua_matches_any(ua, &self.user_agents)
    }
}

pub fn ip_matches_any(ip_str: &str, rules: &[String]) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    rules.iter().any(|rule| ip_matches_rule(ip, rule.trim()))
}

pub(crate) fn ip_matches_rule(ip: IpAddr, rule: &str) -> bool {
    if rule.is_empty() {
        return false;
    }
    if let Some((net_str, prefix_str)) = rule.split_once('/') {
        let (Ok(net_ip), Ok(prefix)) = (net_str.trim().parse::<IpAddr>(), prefix_str.trim().parse::<u32>()) else {
            return false;
        };
        match (ip, net_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => ipv4_in_cidr(a, b, prefix),
            (IpAddr::V6(a), IpAddr::V6(b)) => ipv6_in_cidr(a, b, prefix),
            _ => false,
        }
    } else {
        rule.parse::<IpAddr>().map(|r| r == ip).unwrap_or(false)
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u32) -> bool {
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    if prefix > 128 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = !0u128 << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

pub fn path_matches_any(path: &str, rules: &[String]) -> bool {
    let norm = crate::obs::normalize_path(path);
    rules.iter().any(|rule| {
        let r = rule.trim();
        if r.is_empty() {
            return false;
        }
        if let Some(prefix) = r.strip_suffix('*') {
            norm.starts_with(prefix)
        } else {
            norm == r
        }
    })
}

pub fn ua_matches_any(ua: &str, rules: &[String]) -> bool {
    if ua.is_empty() {
        return false;
    }
    let low = ua.to_ascii_lowercase();
    rules.iter().any(|rule| {
        let r = rule.trim();
        !r.is_empty() && low.contains(&r.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_exact_ip_matching() {
        let cfg = AllowlistCfg {
            ips: vec![
                "127.0.0.1".into(),
                "10.0.0.0/8".into(),
                "192.168.1.0/24".into(),
                "fd00::/8".into(),
            ],
            ..Default::default()
        };
        assert!(cfg.is_allowed("127.0.0.1", None, ""));
        assert!(cfg.is_allowed("10.25.44.9", None, ""));
        assert!(cfg.is_allowed("192.168.1.254", None, ""));
        assert!(!cfg.is_allowed("192.168.2.1", None, ""));
        assert!(cfg.is_allowed("fd12:3456::1", None, ""));
        assert!(!cfg.is_allowed("2001:db8::1", None, ""));
    }

    #[test]
    fn path_and_ua_allowlist() {
        let cfg = AllowlistCfg {
            paths: vec!["/healthz".into(), "/api/webhooks/*".into()],
            user_agents: vec!["UptimeRobot".into()],
            ..Default::default()
        };
        assert!(cfg.is_allowed("8.8.8.8", Some("/healthz"), "curl/8.4.0"));
        assert!(cfg.is_allowed("8.8.8.8", Some("/api/webhooks/stripe"), "curl/8.4.0"));
        assert!(!cfg.is_allowed("8.8.8.8", Some("/api/users"), "curl/8.4.0"));
        assert!(cfg.is_allowed("8.8.8.8", Some("/"), "Mozilla/5.0 UptimeRobot/2.0"));
    }
}
