//! Offline operator tuning & incident diagnosis CLI commands:
//! - `guardkit replay-logs --logs <file.ndjson> --config <candidate.json> [--json]`
//! - `guardkit explain --logs <file.ndjson> [--trace-id <id>] [--only-flagged] [--limit N]`

use std::collections::{BTreeMap, HashMap};

use guardkit_core::policy_dsl::{evaluate_policies, PolicyExpr, PolicyInput};
use guardkit_core::Config;
use serde_json::{json, Value};

/// Minimal trace/log record compatible with `--log-json` NDJSON lines and `GET /traces` JSON arrays.
#[derive(Clone, Debug, Default)]
pub struct LogTraceRow {
    pub trace_id: String,
    pub ts_ms: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub client_ip: String,
    pub sid: String,
    pub ja4: Option<String>,
    pub ja4h: Option<String>,
    pub h2fp: Option<String>,
    pub proto: Option<String>,
    pub score: u32,
    pub action: String,
    pub signals: Vec<String>,
    pub unknowns: Vec<String>,
    pub agent: Option<String>,
}

impl LogTraceRow {
    fn from_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let get_str = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let get_opt_str = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_string);
        let get_str_vec = |k: &str| -> Vec<String> {
            obj.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            trace_id: get_str("trace_id"),
            ts_ms: obj.get("ts_ms").and_then(Value::as_u64).unwrap_or(0),
            method: get_str("method"),
            path: get_str("path"),
            status: obj.get("status").and_then(Value::as_u64).unwrap_or(0) as u16,
            client_ip: get_str("client_ip"),
            sid: get_str("sid"),
            ja4: get_opt_str("ja4"),
            ja4h: get_opt_str("ja4h"),
            h2fp: get_opt_str("h2fp"),
            proto: get_opt_str("proto"),
            score: obj.get("score").and_then(Value::as_u64).unwrap_or(0) as u32,
            action: get_str("action"),
            signals: get_str_vec("signals"),
            unknowns: get_str_vec("unknowns"),
            agent: get_opt_str("agent"),
        })
    }
}

#[derive(Clone, Debug)]
pub struct ReplayChangeSample {
    pub trace_id: String,
    pub path: String,
    pub client_ip: String,
    pub old_action: String,
    pub old_score: u32,
    pub new_action: String,
    pub new_score: u32,
    pub signals: Vec<String>,
    pub matched_policies: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ReplayLogsReport {
    pub total_rows: usize,
    pub reproducible: usize,
    pub unreproducible: usize,
    pub unreproducible_reasons: BTreeMap<String, usize>,
    pub parse_errors: usize,
    pub unchanged: usize,
    pub escalated: usize,
    pub downgraded: usize,
    pub allow_to_enforced: usize,
    pub enforced_to_allow: usize,
    pub transitions: BTreeMap<String, usize>,
    pub samples: Vec<ReplayChangeSample>,
}

impl ReplayLogsReport {
    pub fn to_json(&self) -> Value {
        json!({
            "total_rows": self.total_rows,
            "reproducible": self.reproducible,
            "unreproducible": self.unreproducible,
            "unreproducible_reasons": self.unreproducible_reasons,
            "parse_errors": self.parse_errors,
            "unchanged": self.unchanged,
            "escalated": self.escalated,
            "downgraded": self.downgraded,
            "allow_to_enforced": self.allow_to_enforced,
            "enforced_to_allow": self.enforced_to_allow,
            "transitions": self.transitions,
            "samples": self.samples.iter().map(|s| json!({
                "trace_id": s.trace_id,
                "path": s.path,
                "client_ip": s.client_ip,
                "old_action": s.old_action,
                "old_score": s.old_score,
                "new_action": s.new_action,
                "new_score": s.new_score,
                "signals": s.signals,
                "matched_policies": s.matched_policies,
            })).collect::<Vec<_>>(),
        })
    }
}

fn action_rank(a: &str) -> u8 {
    match a {
        "allow" | "allow_with_notice" => 0,
        "warn" => 1,
        "tarpit" => 2,
        "paywall" => 3,
        "challenge" => 4,
        "trap" => 5,
        "block" => 6,
        _ => 0,
    }
}

fn is_enforced(a: &str) -> bool {
    matches!(a, "tarpit" | "paywall" | "challenge" | "trap" | "block")
}

fn weight_for_signal(cfg: &Config, name: &str) -> u32 {
    let w = &cfg.signals;
    match name {
        "ua_suspicious" => w.ua_suspicious,
        "recon_probe" => w.recon_probe,
        "missing_accept_language" => w.missing_accept_language,
        "no_sec_fetch" => w.no_sec_fetch,
        "ja4_mismatch" | "ja3_mismatch" => w.ja3_mismatch,
        "uniform_jitter" => w.uniform_jitter,
        "nav_velocity_linear" => w.nav_velocity_linear,
        "probe_hit_no_beacon" => w.probe_hit_no_beacon,
        "labyrinth_hit" => w.labyrinth_hit,
        "headless_js" => w.headless_js,
        "clock_skew_js" => w.clock_skew_js,
        "cross_surface" => w.cross_surface,
        "consent_misrepresentation" => w.consent_misrepresentation,
        "threat_feed_hit" => w.threat_feed_hit,
        _ => 0,
    }
}

fn threshold_action(cfg: &Config, score: u32) -> &'static str {
    let th = &cfg.thresholds;
    let s = score.min(100);
    if s >= th.block {
        "block"
    } else if s >= th.trap {
        "trap"
    } else if cfg.paywall.enabled && cfg.paywall.trigger_score.is_some_and(|t| s >= t) {
        "paywall"
    } else if s >= th.challenge {
        "challenge"
    } else if s >= th.tarpit {
        "tarpit"
    } else if s >= th.warn {
        "warn"
    } else {
        "allow"
    }
}

/// Parse either NDJSON (`--log-json`) or a JSON array (`GET /traces`) into `LogTraceRow`s.
pub fn parse_log_rows(content: &str) -> (Vec<LogTraceRow>, usize) {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0);
    }
    if trimmed.starts_with('[') {
        match serde_json::from_str::<Vec<Value>>(trimmed) {
            Ok(vals) => {
                let rows = vals
                    .iter()
                    .filter_map(LogTraceRow::from_value)
                    .filter(|r| !r.action.is_empty())
                    .collect();
                return (rows, 0);
            }
            Err(_) => return (Vec::new(), 1),
        }
    }
    let mut rows = Vec::new();
    let mut errors = 0usize;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || !l.starts_with('{') {
            continue;
        }
        match serde_json::from_str::<Value>(l) {
            Ok(v) => {
                if let Some(r) = LogTraceRow::from_value(&v) {
                    if !r.action.is_empty() {
                        rows.push(r);
                    }
                }
            }
            Err(_) => errors += 1,
        }
    }
    (rows, errors)
}

fn policy_uses_unavailable_log_field(expr: &PolicyExpr) -> bool {
    match expr {
        PolicyExpr::All { all } => all.iter().any(policy_uses_unavailable_log_field),
        PolicyExpr::Any { any } => any.iter().any(policy_uses_unavailable_log_field),
        PolicyExpr::Not { not } => policy_uses_unavailable_log_field(not),
        PolicyExpr::Match(m) => {
            let f = m.field.trim().to_ascii_lowercase();
            f == "ua" || f.starts_with("header:")
        }
    }
}

fn is_known_weight_signal(name: &str) -> bool {
    matches!(
        name,
        "ua_suspicious"
            | "recon_probe"
            | "missing_accept_language"
            | "no_sec_fetch"
            | "ja4_mismatch"
            | "ja3_mismatch"
            | "uniform_jitter"
            | "nav_velocity_linear"
            | "probe_hit_no_beacon"
            | "labyrinth_hit"
            | "headless_js"
            | "clock_skew_js"
            | "cross_surface"
            | "consent_misrepresentation"
            | "threat_feed_hit"
    )
}

/// Replay recorded `--log-json` / `/traces` rows against a candidate `Config`
/// (re-evaluating allowlist, signal weights, thresholds, and declarative `policies`).
/// Rows whose original or candidate evaluation depends on fields missing from compact logs
/// (e.g. `ml_behavioral_score`, `policy_rule`, `header:*`/`ua` policies, or unknown signals)
/// are segregated into `unreproducible` so they never distort reproducible diff totals.
pub fn replay_log_rows(rows: &[LogTraceRow], parse_errors: usize, candidate: &Config) -> ReplayLogsReport {
    let mut reproducible = 0usize;
    let mut unreproducible = 0usize;
    let mut unreproducible_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut unchanged = 0usize;
    let mut escalated = 0usize;
    let mut downgraded = 0usize;
    let mut allow_to_enforced = 0usize;
    let mut enforced_to_allow = 0usize;
    let mut transitions: BTreeMap<String, usize> = BTreeMap::new();
    let mut samples = Vec::new();
    let empty_headers: HashMap<String, String> = HashMap::new();
    let candidate_policies_need_headers_or_ua = candidate
        .policies
        .iter()
        .any(|p| p.enabled && policy_uses_unavailable_log_field(&p.when));
    let candidate_allowlist_uses_ua = !candidate.allowlist.user_agents.is_empty();

    for r in rows {
        let old_act = if r.action.is_empty() {
            "allow"
        } else {
            r.action.as_str()
        };

        let unrepro_reason = if r.signals.iter().any(|s| s == "ml_behavioral_score") {
            Some("ml_behavioral_score_in_row")
        } else if candidate.classifier.enabled {
            Some("candidate_ml_classifier_enabled")
        } else if r.signals.iter().any(|s| s == "policy_rule") && candidate.policies.is_empty() {
            Some("historical_policy_rule_unreproducible")
        } else if candidate_policies_need_headers_or_ua {
            Some("candidate_policy_requires_headers_or_ua")
        } else if candidate_allowlist_uses_ua {
            Some("candidate_allowlist_requires_ua")
        } else if r
            .signals
            .iter()
            .any(|s| s != "policy_rule" && !is_known_weight_signal(s))
        {
            Some("unknown_signal_in_row")
        } else {
            None
        };

        if let Some(reason) = unrepro_reason {
            unreproducible += 1;
            *unreproducible_reasons
                .entry(reason.to_string())
                .or_insert(0) += 1;
            continue;
        }
        reproducible += 1;
        let (new_score, new_act, matched_policies) = if candidate
            .allowlist
            .is_allowed(&r.client_ip, Some(&r.path), "")
        {
            (0u32, "allow", Vec::new())
        } else {
            let mut score = r
                .signals
                .iter()
                .map(|s| weight_for_signal(candidate, s))
                .sum::<u32>()
                .min(100);
            let mut act = threshold_action(candidate, score);
            let mut matched = Vec::new();

            if !candidate.policies.is_empty() {
                let tls_browser = r.ja4.as_ref().map(|_| {
                    !r.signals
                        .iter()
                        .any(|s| s == "ja4_mismatch" || s == "ja3_mismatch")
                });
                let sig_static: Vec<&'static str> = r
                    .signals
                    .iter()
                    .filter_map(|s| static_signal_name(s))
                    .collect();
                let unk_static: Vec<&'static str> = r
                    .unknowns
                    .iter()
                    .filter_map(|u| static_unknown_name(u))
                    .collect();
                let session_verified = !r.unknowns.iter().any(|u| u == "session_unverified");
                let pol = evaluate_policies(
                    &candidate.policies,
                    &PolicyInput {
                        path: &r.path,
                        method: &r.method,
                        ua: "",
                        ip: &r.client_ip,
                        ja4: r.ja4.as_deref(),
                        ja4h: r.ja4h.as_deref(),
                        tls_browser,
                        headers: &empty_headers,
                        score,
                        action: act,
                        signals: &sig_static,
                        unknowns: &unk_static,
                        session_verified,
                    },
                );
                if !pol.matched_rules.is_empty() {
                    matched = pol.matched_rules;
                    let score_changed = pol.score != score;
                    score = pol.score;
                    if let Some(ov) = pol.action_override {
                        act = ov;
                    } else if score_changed {
                        act = threshold_action(candidate, score);
                    }
                }
            }
            (score, act, matched)
        };

        *transitions
            .entry(format!("{old_act} -> {new_act}"))
            .or_insert(0) += 1;

        let old_r = action_rank(old_act);
        let new_r = action_rank(new_act);
        if old_act == new_act {
            unchanged += 1;
        } else {
            if new_r > old_r {
                escalated += 1;
            } else if new_r < old_r {
                downgraded += 1;
            }
            if !is_enforced(old_act) && is_enforced(new_act) {
                allow_to_enforced += 1;
            } else if is_enforced(old_act) && !is_enforced(new_act) {
                enforced_to_allow += 1;
            }
            if samples.len() < 15 {
                samples.push(ReplayChangeSample {
                    trace_id: r.trace_id.clone(),
                    path: r.path.clone(),
                    client_ip: r.client_ip.clone(),
                    old_action: old_act.to_string(),
                    old_score: r.score,
                    new_action: new_act.to_string(),
                    new_score,
                    signals: r.signals.clone(),
                    matched_policies,
                });
            }
        }
    }

    ReplayLogsReport {
        total_rows: rows.len(),
        reproducible,
        unreproducible,
        unreproducible_reasons,
        parse_errors,
        unchanged,
        escalated,
        downgraded,
        allow_to_enforced,
        enforced_to_allow,
        transitions,
        samples,
    }
}

fn static_signal_name(s: &str) -> Option<&'static str> {
    Some(match s {
        "ua_suspicious" => "ua_suspicious",
        "recon_probe" => "recon_probe",
        "missing_accept_language" => "missing_accept_language",
        "no_sec_fetch" => "no_sec_fetch",
        "ja4_mismatch" => "ja4_mismatch",
        "ja3_mismatch" => "ja3_mismatch",
        "uniform_jitter" => "uniform_jitter",
        "nav_velocity_linear" => "nav_velocity_linear",
        "probe_hit_no_beacon" => "probe_hit_no_beacon",
        "labyrinth_hit" => "labyrinth_hit",
        "headless_js" => "headless_js",
        "clock_skew_js" => "clock_skew_js",
        "cross_surface" => "cross_surface",
        "consent_misrepresentation" => "consent_misrepresentation",
        "threat_feed_hit" => "threat_feed_hit",
        "policy_rule" => "policy_rule",
        "ml_behavioral_score" => "ml_behavioral_score",
        _ => return None,
    })
}

fn static_unknown_name(u: &str) -> Option<&'static str> {
    Some(match u {
        "session_unverified" => "session_unverified",
        "tls_unterminated" => "tls_unterminated",
        "js_unobserved" => "js_unobserved",
        "js_env_unobserved" => "js_env_unobserved",
        "js_clock_unobserved" => "js_clock_unobserved",
        "timing_insufficient" => "timing_insufficient",
        "consent_order_ambiguous" => "consent_order_ambiguous",
        "classifier_insufficient_features" => "classifier_insufficient_features",
        _ => return None,
    })
}

pub fn format_replay_report(rep: &ReplayLogsReport) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "AI GuardKit Offline Log Replay Summary");
    let _ = writeln!(
        out,
        "  rows={} (reproducible={}, unreproducible={}, parse_errors={}) | unchanged={} | escalated={} | downgraded={}",
        rep.total_rows,
        rep.reproducible,
        rep.unreproducible,
        rep.parse_errors,
        rep.unchanged,
        rep.escalated,
        rep.downgraded
    );
    if !rep.unreproducible_reasons.is_empty() {
        let _ = writeln!(out, "  unreproducible breakdown: {:?}", rep.unreproducible_reasons);
    }
    let _ = writeln!(
        out,
        "  FP-risk delta (allow/warn -> enforced): {} | relaxed (enforced -> allow/warn): {}",
        rep.allow_to_enforced, rep.enforced_to_allow
    );
    if !rep.transitions.is_empty() {
        let _ = writeln!(out, "\nAction Transitions:");
        for (k, v) in &rep.transitions {
            let _ = writeln!(out, "  {k:24} : {v}");
        }
    }
    if !rep.samples.is_empty() {
        let _ = writeln!(out, "\nSample Changed Requests (up to 15):");
        for s in &rep.samples {
            let _ = writeln!(
                out,
                "  trace={} ip={} path={} | {}({}) -> {}({}) signals={:?} policies={:?}",
                s.trace_id,
                s.client_ip,
                s.path,
                s.old_action,
                s.old_score,
                s.new_action,
                s.new_score,
                s.signals,
                s.matched_policies
            );
        }
    }
    out
}

/// Produce a human-readable operator diagnosis & tuning suggestion for a single trace record.
pub fn explain_trace_row(r: &LogTraceRow) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Trace {} | {} {} -> HTTP {} | action={} score={}",
        r.trace_id, r.method, r.path, r.status, r.action, r.score
    );
    let _ = writeln!(
        out,
        "  client_ip={} sid={} proto={} ja4={} ja4h={} h2fp={}",
        r.client_ip,
        r.sid,
        r.proto.as_deref().unwrap_or("-"),
        r.ja4.as_deref().unwrap_or("-"),
        r.ja4h.as_deref().unwrap_or("-"),
        r.h2fp.as_deref().unwrap_or("-")
    );
    if r.signals.is_empty() {
        let _ = writeln!(out, "  signals: (none — clean pass)");
    } else {
        let _ = writeln!(out, "  signals:");
        for s in &r.signals {
            let desc = match s.as_str() {
                "ua_suspicious" => "automated HTTP client or headless UA pattern",
                "recon_probe" => "vulnerability/secret recon path probe (e.g. /.env, phpinfo)",
                "missing_accept_language" => "request omitted Accept-Language header",
                "no_sec_fetch" => "GET request omitted Sec-Fetch-* browser metadata headers",
                "ja4_mismatch" | "ja3_mismatch" => "TLS ClientHello JA4 did not match browser profile",
                "uniform_jitter" => "inter-arrival timing deltas showed low variance (machine cadence)",
                "nav_velocity_linear" => "rapid traversal of unique content pages within sliding window",
                "probe_hit_no_beacon" => "loaded injected probe resource without executing JS beacon",
                "labyrinth_hit" => "crawled hidden rel=nofollow AI labyrinth honeypot link",
                "headless_js" => "JS beacon reported webdriver/zero-screen/headless traits (reused per verified session)",
                "clock_skew_js" => "client performance.now/rAF contradicted server elapsed time",
                "cross_surface" => "token issued to one session was replayed from another session",
                "consent_misrepresentation" => "confirmed human consent then triggered bot-only evidence",
                "threat_feed_hit" => "matched active Ed25519-signed Threat Feed rule",
                "policy_rule" => "matched declarative Policy-as-Data rule in guard.json",
                "ml_behavioral_score" => "optional local behavioral classifier exceeded threshold",
                _ => "custom/gateway enforcement signal",
            };
            let _ = writeln!(out, "    - {s}: {desc}");
        }
    }
    if !r.unknowns.is_empty() {
        let _ = writeln!(out, "  unknowns (unobserved channels — never auto-penalized):");
        for u in &r.unknowns {
            let desc = match u.as_str() {
                "session_unverified" => "no signed guard_sid cookie; per-visitor history isolated from shared IP",
                "tls_unterminated" => "TLS terminated upstream (no Layer-0 JA4); use Pattern A for full JA4",
                "js_unobserved" => "no bound client JS telemetry measurement observed for this session",
                "timing_insufficient" => "fewer than 6 verified-session timestamps for jitter CV",
                "classifier_insufficient_features" => "too few observed channels for local ML classifier",
                _ => "unobserved or ambiguous channel",
            };
            let _ = writeln!(out, "    - {u}: {desc}");
        }
    }
    let _ = writeln!(out, "  tuning hints:");
    if r.signals.iter().any(|s| s == "ja4_mismatch") {
        let _ = writeln!(
            out,
            "    * If this is a legitimate browser/app, add its JA4 to `tls.browser_ja4_allowlist` or signed Threat Feed."
        );
    }
    if is_enforced(&r.action) {
        let _ = writeln!(
            out,
            "    * If this is a trusted partner/crawler IP, add `{}/32` (or its published CIDR) to `allowlist.ips`.",
            r.client_ip
        );
        let _ = writeln!(
            out,
            "    * To test a config adjustment safely before live reload, run `guardkit replay-logs --logs <file> --config <new.json>`."
        );
    } else if r.unknowns.iter().any(|u| u == "tls_unterminated") {
        let _ = writeln!(
            out,
            "    * TLS is not terminated by GuardKit here; move GuardKit in front of TLS (Pattern A) to enable Layer-0 JA4."
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_logs_computes_transition_matrix_for_weights_allowlist_and_policies() {
        let ndjson = concat!(
            r#"{"trace_id":"t1","method":"GET","path":"/docs","status":200,"client_ip":"198.51.100.10","sid":"ip:1","ja4":"t13d_browser","score":0,"action":"allow","signals":[],"unknowns":["session_unverified","js_unobserved"]}"#,
            "\n",
            r#"{"trace_id":"t2","method":"GET","path":"/api/export","status":200,"client_ip":"203.0.113.50","sid":"ip:2","ja4":"t13d_bot","score":35,"action":"warn","signals":["ja4_mismatch","no_sec_fetch"],"unknowns":["session_unverified"]}"#,
            "\n",
            r#"{"trace_id":"t3","method":"GET","path":"/docs","status":403,"client_ip":"66.249.68.70","sid":"ip:3","ja4":"t13d_gbot","score":90,"action":"block","signals":["ua_suspicious","no_sec_fetch","missing_accept_language","ja4_mismatch","labyrinth_hit"],"unknowns":[]}"#,
            "\n"
        );
        let (rows, errs) = parse_log_rows(ndjson);
        assert_eq!(rows.len(), 3);
        assert_eq!(errs, 0);

        let candidate = Config::try_from_json(
            r#"{
                "allowlist": { "ips": ["66.249.68.0/24"] },
                "policies": [
                    {
                        "id": "challenge-api-non-browser",
                        "priority": 10,
                        "when": {
                            "all": [
                                { "field": "path", "op": "prefix", "value": "/api/" },
                                { "field": "tls_browser", "op": "eq", "value": false }
                            ]
                        },
                        "then": { "action": "challenge", "stop": true }
                    }
                ]
            }"#,
        )
        .unwrap();

        let rep = replay_log_rows(&rows, errs, &candidate);
        assert_eq!(rep.total_rows, 3);
        assert_eq!(rep.unchanged, 1); // t1 stays allow
        assert_eq!(rep.escalated, 1); // t2 warn -> challenge via policy
        assert_eq!(rep.downgraded, 1); // t3 block -> allow via Googlebot CIDR allowlist
        assert_eq!(rep.allow_to_enforced, 1);
        assert_eq!(rep.enforced_to_allow, 1);
        assert_eq!(rep.transitions.get("warn -> challenge"), Some(&1));
        assert_eq!(rep.transitions.get("block -> allow"), Some(&1));

        let explanation = explain_trace_row(&rows[1]);
        assert!(explanation.contains("ja4_mismatch"));
        assert!(explanation.contains("session_unverified"));
    }

    #[test]
    fn replay_logs_segregates_ml_and_header_policy_rows_as_unreproducible() {
        let ndjson = r#"
{"trace_id":"t_ml","ts_ms":1,"method":"GET","path":"/a","status":403,"client_ip":"198.51.100.1","sid":"ck:1","score":80,"action":"trap","signals":["ja4_mismatch","ml_behavioral_score"],"unknowns":[]}
{"trace_id":"t_ok","ts_ms":2,"method":"GET","path":"/b","status":200,"client_ip":"198.51.100.2","sid":"ck:2","score":0,"action":"allow","signals":[],"unknowns":[]}
"#;
        let (rows, errs) = parse_log_rows(ndjson);
        let rep = replay_log_rows(&rows, errs, &Config::default());
        assert_eq!(rep.total_rows, 2);
        assert_eq!(rep.reproducible, 1);
        assert_eq!(rep.unreproducible, 1);
        assert_eq!(rep.unchanged, 1);
        assert_eq!(rep.escalated, 0);
        assert_eq!(rep.downgraded, 0);
        assert_eq!(
            rep.unreproducible_reasons.get("ml_behavioral_score_in_row"),
            Some(&1)
        );

        // Candidate policy referencing `header:*` marks rows unreproducible instead of false diffs
        let hdr_cfg = Config::try_from_json(
            r#"{
                "policies": [{
                    "id": "check-hdr",
                    "when": { "field": "header:x-custom", "op": "eq", "value": "1" },
                    "then": { "action": "block" }
                }]
            }"#,
        )
        .unwrap();
        let rep2 = replay_log_rows(&rows, errs, &hdr_cfg);
        assert_eq!(rep2.reproducible, 0);
        assert_eq!(rep2.unreproducible, 2);
    }

    #[test]
    fn explain_trace_row_displays_proto_and_h2fp() {
        let line = r#"{"trace_id":"t_h2","ts_ms":1,"method":"GET","path":"/docs","status":200,"client_ip":"198.51.100.3","sid":"ck:3","proto":"h2","ja4":"t13d_a_b","ja4h":"ge20_x","h2fp":"h2_deadbeef1234","score":0,"action":"allow","signals":[],"unknowns":[]}"#;
        let (rows, errs) = parse_log_rows(line);
        assert_eq!(errs, 0);
        assert_eq!(rows.len(), 1);
        let explained = explain_trace_row(&rows[0]);
        assert!(explained.contains("proto=h2"));
        assert!(explained.contains("h2fp=h2_deadbeef1234"));
    }
}
