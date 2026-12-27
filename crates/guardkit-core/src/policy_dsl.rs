//! Declarative Policy-as-Data rule engine (`guard.json` `"policies": [...]`).
//!
//! Zero-dependency, deterministic, memory- and depth-bounded policy evaluator designed for
//! hot-reload (`POST /reload`), offline policy validation (`guardkit doctor`), and side-effect-free
//! what-if replay (`POST /replay`) without recompiling GuardKit or bundling a heavy WASM/CEL VM.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::allowlist::{ip_matches_rule, path_matches_any};

pub const MAX_POLICY_RULES: usize = 256;
pub const MAX_EXPR_DEPTH: usize = 8;

/// A single declarative policy rule configured in `guard.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRule {
    pub id: String,
    pub enabled: bool,
    /// Lower numbers evaluate first (default: 100).
    pub priority: i32,
    /// Boolean expression tree evaluated against the request + current verdict context.
    pub when: PolicyExpr,
    /// Effect applied when `when` evaluates to `true`.
    pub then: PolicyEffect,
}

impl Default for PolicyRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            priority: 100,
            when: PolicyExpr::All { all: Vec::new() },
            then: PolicyEffect::default(),
        }
    }
}

/// Composable, depth-bounded predicate AST (no regex/ReDoS, no dynamic eval).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyExpr {
    All { all: Vec<PolicyExpr> },
    Any { any: Vec<PolicyExpr> },
    Not { not: Box<PolicyExpr> },
    Match(FieldMatch),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldMatch {
    /// Supported fields: `path`, `method`, `ua`, `ip`, `ja4`, `ja4h`, `tls_browser`, `score`,
    /// `action`, `session_verified`, `signal`, `unknown`, or `header:<lowercase-name>`.
    pub field: String,
    /// Supported ops: `eq`, `neq`, `prefix`, `contains`, `glob`, `cidr`, `in`, `gte`, `lte`,
    /// `gt`, `lt`, `exists`.
    pub op: String,
    #[serde(default)]
    pub value: Value,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyEffect {
    /// Optional action override: `allow`, `warn`, `tarpit`, `challenge`, `paywall`, `trap`, `block`.
    pub action: Option<String>,
    /// Optional bounded score adjustment applied before final action check (`-100..=100`).
    pub score_delta: i32,
    /// Optional human-readable reason recorded in audit/traces.
    pub reason: Option<String>,
    /// Stop evaluating further lower-priority rules after this rule matches (default: `true`).
    #[serde(default = "default_stop")]
    pub stop: bool,
}

fn default_stop() -> bool {
    true
}

/// Immutable evaluation context passed from `GuardCore::inspect` into the policy engine.
pub struct PolicyInput<'a> {
    pub path: &'a str,
    pub method: &'a str,
    pub ua: &'a str,
    pub ip: &'a str,
    pub ja4: Option<&'a str>,
    pub ja4h: Option<&'a str>,
    pub tls_browser: Option<bool>,
    pub headers: &'a HashMap<String, String>,
    pub score: u32,
    pub action: &'a str,
    pub signals: &'a [&'static str],
    pub unknowns: &'a [&'static str],
    pub session_verified: bool,
}

/// Aggregate result of evaluating all enabled `policies` in priority order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyOutcome {
    pub matched_rules: Vec<String>,
    pub score: u32,
    pub action_override: Option<&'static str>,
    pub reason: Option<String>,
}

pub fn normalize_action(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Some("allow"),
        "allow_with_notice" => Some("allow_with_notice"),
        "warn" => Some("warn"),
        "tarpit" => Some("tarpit"),
        "challenge" => Some("challenge"),
        "paywall" => Some("paywall"),
        "trap" => Some("trap"),
        "block" => Some("block"),
        _ => None,
    }
}

/// Validate a slice of policy rules (used by `guardkit doctor` and config lint tests).
pub fn validate_policies(rules: &[PolicyRule]) -> Vec<String> {
    let mut errs = Vec::new();
    if rules.len() > MAX_POLICY_RULES {
        errs.push(format!(
            "policies count {} exceeds maximum {}",
            rules.len(),
            MAX_POLICY_RULES
        ));
    }
    for (idx, r) in rules.iter().enumerate() {
        let label = if r.id.trim().is_empty() {
            format!("policies[{idx}]")
        } else {
            format!("policy '{}'", r.id)
        };
        if r.id.trim().is_empty() {
            errs.push(format!("{label}: missing non-empty id"));
        }
        if let Some(ref act) = r.then.action {
            if normalize_action(act).is_none() {
                errs.push(format!("{label}: invalid action '{act}'"));
            }
        }
        if r.then.score_delta.abs() > 100 {
            errs.push(format!(
                "{label}: score_delta {} out of range -100..=100",
                r.then.score_delta
            ));
        }
        validate_expr(&r.when, 0, &label, &mut errs);
    }
    errs
}

fn validate_expr(expr: &PolicyExpr, depth: usize, label: &str, errs: &mut Vec<String>) {
    if depth > MAX_EXPR_DEPTH {
        errs.push(format!("{label}: expression depth exceeds {MAX_EXPR_DEPTH}"));
        return;
    }
    match expr {
        PolicyExpr::All { all } => {
            for e in all {
                validate_expr(e, depth + 1, label, errs);
            }
        }
        PolicyExpr::Any { any } => {
            for e in any {
                validate_expr(e, depth + 1, label, errs);
            }
        }
        PolicyExpr::Not { not } => validate_expr(not, depth + 1, label, errs),
        PolicyExpr::Match(m) => {
            let f = m.field.trim().to_ascii_lowercase();
            let valid_field = matches!(
                f.as_str(),
                "path"
                    | "method"
                    | "ua"
                    | "ip"
                    | "ja4"
                    | "ja4h"
                    | "tls_browser"
                    | "score"
                    | "action"
                    | "session_verified"
                    | "signal"
                    | "unknown"
            ) || (f.starts_with("header:") && f.len() > "header:".len());
            if !valid_field {
                errs.push(format!("{label}: unsupported field '{}'", m.field));
            }
            let op = m.op.trim().to_ascii_lowercase();
            let valid_op = matches!(
                op.as_str(),
                "eq" | "neq"
                    | "prefix"
                    | "contains"
                    | "glob"
                    | "cidr"
                    | "in"
                    | "gte"
                    | "lte"
                    | "gt"
                    | "lt"
                    | "exists"
            );
            if !valid_op {
                errs.push(format!("{label}: unsupported op '{}'", m.op));
            }
        }
    }
}

/// Evaluate enabled policies sorted by `(priority, original_index)`.
pub fn evaluate_policies(rules: &[PolicyRule], input: &PolicyInput<'_>) -> PolicyOutcome {
    let mut out = PolicyOutcome {
        score: input.score,
        ..Default::default()
    };
    if rules.is_empty() {
        return out;
    }
    let mut order: Vec<(i32, usize)> = rules
        .iter()
        .take(MAX_POLICY_RULES)
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .map(|(idx, r)| (r.priority, idx))
        .collect();
    order.sort_by_key(|&(prio, idx)| (prio, idx));

    let mut cur_score = input.score;
    let mut cur_action = input.action;

    for (_, idx) in order {
        let rule = &rules[idx];
        let step_input = PolicyInput {
            score: cur_score,
            action: cur_action,
            ..*input
        };
        if eval_expr(&rule.when, &step_input, 0) {
            out.matched_rules.push(rule.id.clone());
            if rule.then.score_delta != 0 {
                let adj = (cur_score as i64) + (rule.then.score_delta as i64);
                cur_score = adj.clamp(0, 100) as u32;
                out.score = cur_score;
            }
            if let Some(ref raw_act) = rule.then.action {
                if let Some(norm) = normalize_action(raw_act) {
                    cur_action = norm;
                    out.action_override = Some(norm);
                }
            }
            if let Some(ref reason) = rule.then.reason {
                out.reason = Some(reason.clone());
            }
            if rule.then.stop {
                break;
            }
        }
    }
    out.score = cur_score;
    out
}

fn eval_expr(expr: &PolicyExpr, input: &PolicyInput<'_>, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    match expr {
        PolicyExpr::All { all } => !all.is_empty() && all.iter().all(|e| eval_expr(e, input, depth + 1)),
        PolicyExpr::Any { any } => any.iter().any(|e| eval_expr(e, input, depth + 1)),
        PolicyExpr::Not { not } => !eval_expr(not, input, depth + 1),
        PolicyExpr::Match(m) => eval_match(m, input),
    }
}

fn header_ci<'a>(headers: &'a HashMap<String, String>, key_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key_lower))
        .map(|(_, v)| v.as_str())
}

fn eval_match(m: &FieldMatch, input: &PolicyInput<'_>) -> bool {
    let f = m.field.trim().to_ascii_lowercase();
    let op = m.op.trim().to_ascii_lowercase();

    match f.as_str() {
        "signal" => eval_set_field(input.signals, &op, &m.value),
        "unknown" => eval_set_field(input.unknowns, &op, &m.value),
        "score" => eval_num_field(input.score as i64, &op, &m.value),
        "session_verified" => eval_bool_field(Some(input.session_verified), &op, &m.value),
        "tls_browser" => eval_bool_field(input.tls_browser, &op, &m.value),
        "path" => eval_str_field(Some(input.path), &op, &m.value, false),
        "method" => eval_str_field(Some(input.method), &op, &m.value, true),
        "ua" => eval_str_field(Some(input.ua), &op, &m.value, true),
        "action" => eval_str_field(Some(input.action), &op, &m.value, true),
        "ja4" => eval_str_field(input.ja4, &op, &m.value, false),
        "ja4h" => eval_str_field(input.ja4h, &op, &m.value, false),
        "ip" => {
            if op == "cidr" {
                let Ok(parsed_ip) = input.ip.parse::<IpAddr>() else {
                    return false;
                };
                match &m.value {
                    Value::String(rule) => ip_matches_rule(parsed_ip, rule),
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|rule| ip_matches_rule(parsed_ip, rule)),
                    _ => false,
                }
            } else {
                eval_str_field(Some(input.ip), &op, &m.value, false)
            }
        }
        other if other.starts_with("header:") => {
            let hname = &other["header:".len()..];
            let hval = header_ci(input.headers, hname);
            eval_str_field(hval, &op, &m.value, true)
        }
        _ => false,
    }
}

fn eval_set_field(items: &[&'static str], op: &str, val: &Value) -> bool {
    match op {
        "exists" => {
            let want = val.as_bool().unwrap_or(true);
            (!items.is_empty()) == want
        }
        "eq" | "contains" => val
            .as_str()
            .is_some_and(|s| items.iter().any(|it| it.eq_ignore_ascii_case(s))),
        "neq" => val
            .as_str()
            .is_some_and(|s| !items.iter().any(|it| it.eq_ignore_ascii_case(s))),
        "in" => val.as_array().is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|s| items.iter().any(|it| it.eq_ignore_ascii_case(s)))
        }),
        _ => false,
    }
}

fn eval_num_field(actual: i64, op: &str, val: &Value) -> bool {
    let Some(target) = val.as_i64() else {
        return false;
    };
    match op {
        "eq" => actual == target,
        "neq" => actual != target,
        "gte" => actual >= target,
        "lte" => actual <= target,
        "gt" => actual > target,
        "lt" => actual < target,
        _ => false,
    }
}

fn eval_bool_field(actual: Option<bool>, op: &str, val: &Value) -> bool {
    match op {
        "exists" => actual.is_some() == val.as_bool().unwrap_or(true),
        "eq" => actual.is_some_and(|a| val.as_bool() == Some(a)),
        "neq" => actual.is_some_and(|a| val.as_bool() != Some(a)),
        _ => false,
    }
}

fn eval_str_field(actual: Option<&str>, op: &str, val: &Value, ci: bool) -> bool {
    if op == "exists" {
        return actual.is_some_and(|s| !s.is_empty()) == val.as_bool().unwrap_or(true);
    }
    let Some(act) = actual else {
        return op == "neq";
    };
    match op {
        "eq" => val.as_str().is_some_and(|v| {
            if ci {
                act.eq_ignore_ascii_case(v)
            } else {
                act == v
            }
        }),
        "neq" => val.as_str().is_some_and(|v| {
            if ci {
                !act.eq_ignore_ascii_case(v)
            } else {
                act != v
            }
        }),
        "prefix" => val.as_str().is_some_and(|v| {
            if ci {
                act.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase())
            } else {
                act.starts_with(v)
            }
        }),
        "contains" => val.as_str().is_some_and(|v| {
            if ci {
                act.to_ascii_lowercase().contains(&v.to_ascii_lowercase())
            } else {
                act.contains(v)
            }
        }),
        "glob" => match val {
            Value::String(p) => path_matches_any(act, std::slice::from_ref(p)),
            Value::Array(arr) => {
                let pats: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                path_matches_any(act, &pats)
            }
            _ => false,
        },
        "in" => val.as_array().is_some_and(|arr| {
            arr.iter().filter_map(Value::as_str).any(|v| {
                if ci {
                    act.eq_ignore_ascii_case(v)
                } else {
                    act == v
                }
            })
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_dsl_evaluates_priority_cidr_headers_and_stop_chaining() {
        let json = r#"[
            {
                "id": "allow-partner-cidr",
                "priority": 10,
                "when": {
                    "all": [
                        { "field": "ip", "op": "cidr", "value": ["198.51.100.0/24"] },
                        { "field": "header:x-partner-tier", "op": "eq", "value": "enterprise" }
                    ]
                },
                "then": { "action": "allow", "score_delta": -100, "reason": "partner_override", "stop": true }
            },
            {
                "id": "strict-api-paywall",
                "priority": 20,
                "when": {
                    "all": [
                        { "field": "path", "op": "glob", "value": "/api/premium/*" },
                        { "field": "score", "op": "gte", "value": 40 },
                        { "not": { "field": "tls_browser", "op": "eq", "value": true } }
                    ]
                },
                "then": { "action": "paywall", "reason": "api_bot_paywall", "stop": true }
            }
        ]"#;
        let rules: Vec<PolicyRule> = serde_json::from_str(json).unwrap();
        assert!(validate_policies(&rules).is_empty());

        // 1) Enterprise partner CIDR + header overrides high score -> allow (0)
        let mut h_partner = HashMap::new();
        h_partner.insert("x-partner-tier".into(), "Enterprise".into());
        let out1 = evaluate_policies(
            &rules,
            &PolicyInput {
                path: "/api/premium/feed",
                method: "GET",
                ua: "python-requests/2.32",
                ip: "198.51.100.42",
                ja4: None,
                ja4h: None,
                tls_browser: Some(false),
                headers: &h_partner,
                score: 75,
                action: "trap",
                signals: &["ua_suspicious"],
                unknowns: &["session_unverified"],
                session_verified: false,
            },
        );
        assert_eq!(out1.matched_rules, vec!["allow-partner-cidr"]);
        assert_eq!(out1.score, 0);
        assert_eq!(out1.action_override, Some("allow"));

        // 2) Non-partner scraper on /api/premium/* -> paywall
        let h_empty = HashMap::new();
        let out2 = evaluate_policies(
            &rules,
            &PolicyInput {
                path: "/api/premium/feed",
                method: "GET",
                ua: "python-requests/2.32",
                ip: "203.0.113.9",
                ja4: None,
                ja4h: None,
                tls_browser: Some(false),
                headers: &h_empty,
                score: 55,
                action: "tarpit",
                signals: &["ua_suspicious"],
                unknowns: &["session_unverified"],
                session_verified: false,
            },
        );
        assert_eq!(out2.matched_rules, vec!["strict-api-paywall"]);
        assert_eq!(out2.action_override, Some("paywall"));
    }

    #[test]
    fn policy_validator_catches_bad_actions_fields_and_excessive_depth() {
        let bad: Vec<PolicyRule> = serde_json::from_str(
            r#"[{"id": "", "when": {"field": "bogus", "op": "magic", "value": 1}, "then": {"action": "nuke", "score_delta": 500}}]"#,
        )
        .unwrap();
        let errs = validate_policies(&bad);
        assert!(errs.len() >= 4, "expected validation errors, got: {errs:?}");
    }
}
