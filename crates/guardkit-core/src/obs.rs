//! Structured observability: W3C `traceparent` propagation, JSON access/security logs,
//! bounded in-memory trace ring buffer (`GET /traces`), and constant-time admin auth.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::{now_ms, random_hex};

const MAX_PENDING_OTLP_TRACES: usize = 2048;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ObsCfg {
    /// Emit one structured JSON log line to stdout for every handled request.
    pub json_logs: bool,
    /// Maximum recent request traces kept in memory for `GET /traces`.
    pub max_traces: usize,
    /// Require admin bearer token on `/healthz` and `/readyz` too (default: false for k8s probes).
    pub auth_health_endpoints: bool,
    /// Optional OTLP/HTTP base URL (e.g. `http://127.0.0.1:4318`) for OpenTelemetry trace & metric export.
    pub otlp_endpoint: Option<String>,
    /// Optional extra HTTP headers sent on OTLP requests (e.g. `Authorization: Bearer ...`).
    pub otlp_headers: HashMap<String, String>,
    /// OpenTelemetry `service.name` resource attribute (default: `"ai-guardkit"`).
    pub otlp_service_name: String,
    /// Background OTLP flush interval in milliseconds (default: 5000).
    pub otlp_flush_interval_ms: u64,
    /// Maximum spans exported per OTLP/HTTP POST batch (default: 64).
    pub otlp_batch_size: usize,
    /// Also export periodic OTLP/HTTP metrics alongside traces when `otlp_endpoint` is set (default: true).
    pub otlp_export_metrics: bool,
    /// Optional local JSONL file path for opt-in pre-decision shadow feature export
    /// (`schema: "guardkit.features.v1"`, written before ML classifier & declarative policies).
    #[serde(default)]
    pub shadow_feature_export_path: Option<String>,
    /// Privacy profile (`"standard"` default, or `"minimized"` which rejects stdout JSON logs,
    /// in-memory trace buffer > 0, OTLP export, shadow feature export, and persisted session history).
    #[serde(default = "default_privacy_profile")]
    pub privacy_profile: String,
}

fn default_privacy_profile() -> String {
    "standard".to_string()
}

impl Default for ObsCfg {
    fn default() -> Self {
        Self {
            json_logs: false,
            max_traces: 1000,
            auth_health_endpoints: false,
            otlp_endpoint: None,
            otlp_headers: HashMap::new(),
            otlp_service_name: "ai-guardkit".to_string(),
            otlp_flush_interval_ms: 5_000,
            otlp_batch_size: 64,
            otlp_export_metrics: true,
            shadow_feature_export_path: None,
            privacy_profile: default_privacy_profile(),
        }
    }
}

/// Pre-decision feature snapshot exported to JSONL when `obs.shadow_feature_export_path` is set.
/// Captures strictly pre-policy / pre-classifier observed features with explicit `None` missingness.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreDecisionFeatureSnapshot {
    pub schema: String,
    pub ts_ms: u64,
    pub config_version: u64,
    pub method: String,
    pub path: String,
    pub ja4: Option<String>,
    pub ja4h: Option<String>,
    pub h2fp: Option<String>,
    pub tls_browser: Option<bool>,
    pub session_verified: bool,
    pub observed_features: std::collections::BTreeMap<String, Option<f32>>,
    pub unknowns: Vec<String>,
    pub base_signals: Vec<String>,
}

/// One structured request trace stored in memory and optionally emitted as JSON log line.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TraceRecord {
    pub trace_id: String,
    pub span_id: String,
    pub ts_ms: u64,
    pub duration_ms: u64,
    /// Time until upstream response headers arrived (ms), distinct from total `duration_ms`.
    #[serde(default)]
    pub upstream_ttfb_ms: Option<u64>,
    /// Active monotonic config/model bundle version at evaluation time.
    #[serde(default)]
    pub config_version: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub client_ip: String,
    pub sid: String,
    pub proto: String,
    pub ja4: Option<String>,
    #[serde(default)]
    pub ja4h: Option<String>,
    #[serde(default)]
    pub h2fp: Option<String>,
    pub score: u32,
    /// Legacy trace label preserved for compatibility; see `core_decision`, `policy_action`,
    /// `enforced_action`, `enforcement_source`, and `upstream_status_class` for stage breakdown.
    pub action: String,
    #[serde(default)]
    pub core_decision: String,
    #[serde(default)]
    pub policy_action: String,
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default)]
    pub enforced_action: String,
    #[serde(default)]
    pub enforcement_source: String,
    #[serde(default)]
    pub upstream_status_class: String,
    pub signals: Vec<String>,
    pub agent: Option<String>,
    pub payment: Option<String>,
    pub mcp_tool: Option<String>,
    pub unknowns: Vec<String>,
}

/// Bounded in-memory ring buffer of recent request traces (+ optional bounded OTLP export queue).
pub struct TraceBuffer {
    rows: VecDeque<TraceRecord>,
    pending_otlp: VecDeque<TraceRecord>,
    max_rows: usize,
    dropped_otlp: u64,
}

impl TraceBuffer {
    pub fn new(max_rows: usize) -> Self {
        Self {
            rows: VecDeque::new(),
            pending_otlp: VecDeque::new(),
            max_rows,
            dropped_otlp: 0,
        }
    }

    /// Update the in-memory ring-buffer capacity immediately (clearing all stored rows when `0`).
    pub fn set_max_rows(&mut self, max_rows: usize) {
        self.max_rows = max_rows;
        if max_rows == 0 {
            self.rows.clear();
        } else {
            while self.rows.len() > max_rows {
                self.rows.pop_front();
            }
        }
    }

    pub fn dropped_otlp_count(&self) -> u64 {
        self.dropped_otlp
    }

    pub fn push(&mut self, rec: TraceRecord, max_rows: usize) {
        self.push_with_otlp(rec, max_rows, false);
    }

    pub fn push_with_otlp(&mut self, rec: TraceRecord, max_rows: usize, enqueue_otlp: bool) {
        self.max_rows = max_rows;
        if enqueue_otlp {
            while self.pending_otlp.len() >= MAX_PENDING_OTLP_TRACES {
                self.pending_otlp.pop_front();
                self.dropped_otlp = self.dropped_otlp.saturating_add(1);
            }
            self.pending_otlp.push_back(rec.clone());
        }
        if max_rows == 0 {
            self.rows.clear();
            return;
        }
        while self.rows.len() >= max_rows {
            self.rows.pop_front();
        }
        self.rows.push_back(rec);
    }

    pub fn drain_otlp(&mut self, max_batch: usize) -> Vec<TraceRecord> {
        let n = max_batch.max(1).min(self.pending_otlp.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(r) = self.pending_otlp.pop_front() {
                out.push(r);
            }
        }
        out
    }

    pub fn pending_otlp_len(&self) -> usize {
        self.pending_otlp.len()
    }

    pub fn record_otlp_dropped(&mut self, count: u64) {
        self.dropped_otlp = self.dropped_otlp.saturating_add(count);
    }

    /// Re-queue a transiently failed OTLP batch at the front in original order while enforcing
    /// `MAX_PENDING_OTLP_TRACES`. Any excess oldest records are counted in `dropped_otlp`.
    pub fn requeue_otlp_front(&mut self, batch: Vec<TraceRecord>) {
        for rec in batch.into_iter().rev() {
            if self.pending_otlp.len() >= MAX_PENDING_OTLP_TRACES {
                self.dropped_otlp = self.dropped_otlp.saturating_add(1);
                continue;
            }
            self.pending_otlp.push_front(rec);
        }
    }

    pub fn query(
        &self,
        limit: usize,
        action_filter: Option<&str>,
        min_score: Option<u32>,
        trace_id_filter: Option<&str>,
    ) -> Vec<TraceRecord> {
        if self.max_rows == 0 || self.rows.is_empty() {
            return Vec::new();
        }
        let lim = limit.clamp(1, self.max_rows);
        self.rows
            .iter()
            .rev()
            .filter(|r| action_filter.is_none_or(|a| r.action.eq_ignore_ascii_case(a)))
            .filter(|r| min_score.is_none_or(|ms| r.score >= ms))
            .filter(|r| trace_id_filter.is_none_or(|tid| r.trace_id == tid))
            .take(lim)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Parse an incoming W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) to preserve
/// distributed `trace_id`, or mint a fresh 128-bit `trace_id`. Always mints a fresh 64-bit `span_id`.
/// Returns `(trace_id, span_id, outbound_traceparent)`.
pub fn parse_or_new_traceparent(header_val: Option<&str>) -> (String, String, String) {
    let trace_id = header_val
        .and_then(extract_w3c_trace_id)
        .unwrap_or_else(|| random_hex(16));
    let span_id = random_hex(8);
    let traceparent = format!("00-{trace_id}-{span_id}-01");
    (trace_id, span_id, traceparent)
}

fn extract_w3c_trace_id(val: &str) -> Option<String> {
    let parts: Vec<&str> = val.trim().split('-').collect();
    if parts.len() != 4 {
        return None;
    }
    let tid = parts[1];
    if tid.len() == 32
        && tid.bytes().all(|b| b.is_ascii_hexdigit())
        && !tid.bytes().all(|b| b == b'0')
    {
        Some(tid.to_ascii_lowercase())
    } else {
        None
    }
}

/// Constant-time byte comparison for admin Bearer/API tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Normalize an HTTP request path before allowlist, MCP, mandate, or paywall matching:
/// - decodes single- and double-encoded traversal tricks (`%2e`, `%2f`, `%5c`, `%252e`, `%252f`)
/// - strips NUL bytes (`\0` / `%00` / `%2500`)
/// - collapses duplicate slashes (`//`) and backslashes (`\`)
/// - resolves `.` and `..` segments safely (idempotent)
pub fn normalize_path(raw: &str) -> String {
    // Two decoding passes neutralize double-encoded traversal (%252e%252e%252f)
    // while keeping decoding strictly bounded.
    let pass1 = decode_traversal_pct(raw);
    let decoded = decode_traversal_pct(&pass1);
    let mut segs: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn decode_traversal_pct(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0 {
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded == 0 {
                    i += 3;
                    continue;
                }
                if matches!(
                    decoded,
                    b'%' | b'.' | b'/' | b'\\' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'~'
                ) {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format a structured JSON log line for stdout (compatible with Loki / Datadog / Elastic).
pub fn format_json_log(rec: &TraceRecord) -> String {
    serde_json::json!({
        "ts_ms": if rec.ts_ms > 0 { rec.ts_ms } else { now_ms() },
        "level": if rec.action == "block" || rec.status >= 500 { "warn" } else { "info" },
        "event": "guardkit_request",
        "trace_id": rec.trace_id,
        "span_id": rec.span_id,
        "duration_ms": rec.duration_ms,
        "config_version": rec.config_version,
        "method": rec.method,
        "path": rec.path,
        "status": rec.status,
        "client_ip": rec.client_ip,
        "sid": rec.sid,
        "proto": rec.proto,
        "ja4": rec.ja4,
        "ja4h": rec.ja4h,
        "h2fp": rec.h2fp,
        "score": rec.score,
        "action": rec.action,
        "core_decision": rec.core_decision,
        "policy_action": rec.policy_action,
        "shadow_mode": rec.shadow_mode,
        "enforced_action": rec.enforced_action,
        "enforcement_source": rec.enforcement_source,
        "upstream_status_class": rec.upstream_status_class,
        "signals": rec.signals,
        "agent": rec.agent,
        "payment": rec.payment,
        "mcp_tool": rec.mcp_tool,
        "unknowns": rec.unknowns,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_valid_w3c_traceparent_and_mints_fresh_span() {
        let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (tid, sid, tp) = parse_or_new_traceparent(Some(incoming));
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(sid.len(), 16);
        assert_ne!(sid, "00f067aa0ba902b7");
        assert_eq!(tp, format!("00-{tid}-{sid}-01"));

        // Invalid / all-zero traceparent mints fresh IDs
        let (tid2, _, _) = parse_or_new_traceparent(Some("00-00000000000000000000000000000000-1111111111111111-01"));
        assert_eq!(tid2.len(), 32);
        assert_ne!(tid2, "00000000000000000000000000000000");
    }

    #[test]
    fn normalizes_path_traversal_and_encoded_bypass_attempts() {
        assert_eq!(normalize_path("//healthz"), "/healthz");
        assert_eq!(normalize_path("/healthz/../admin"), "/admin");
        assert_eq!(normalize_path("/%2e%2e/secret"), "/secret");
        assert_eq!(normalize_path("/mcp/%2e/call"), "/mcp/call");
        assert_eq!(normalize_path("/healthz/..%2fadmin"), "/admin");
        assert_eq!(normalize_path("/a/b/../../.."), "/");
        assert_eq!(normalize_path("/статья/обзор/../финал"), "/статья/финал");
        // Double-encoded traversal & null-byte injection
        assert_eq!(normalize_path("/healthz/%252e%252e/admin"), "/admin");
        assert_eq!(normalize_path("/%252e%252e%252f.env"), "/.env");
        assert_eq!(normalize_path("/healthz%00/../admin"), "/admin");
        assert_eq!(normalize_path("/%2500.env"), "/.env");
        // Idempotency across fuzzed paths
        for p in [
            "/healthz/%252e%252e/admin",
            "/a/..%5c..%5c.git/config",
            "/....//....//etc/passwd",
            "/mcp/%2e%2e%2f%00secret",
        ] {
            let n1 = normalize_path(p);
            assert_eq!(n1, normalize_path(&n1), "normalize_path must be idempotent for {p}");
            assert!(!n1.contains('\0'));
        }
    }

    #[test]
    fn constant_time_token_check() {
        assert!(constant_time_eq(b"supersecret", b"supersecret"));
        assert!(!constant_time_eq(b"supersecret", b"supersecreX"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }
}
