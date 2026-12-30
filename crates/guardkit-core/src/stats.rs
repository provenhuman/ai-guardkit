//! Observability counters and Prometheus 0.0.4 exposition rendering for `guardkit-core`.

use std::collections::HashMap;

use serde::Serialize;

#[derive(Default, Clone, Debug)]
pub struct Stats {
    pub requests_total: u64,
    pub allowlisted_total: u64,
    /// Ordinary `inspect()` decisions ending in `allow` or `allow_with_notice` (exact
    /// denominator for `allow_unverified_session_total`, excluding allowlist/mandate/WBA).
    pub inspected_allow_total: u64,
    pub allow_unverified_session_total: u64,
    pub html_responses_injectable_total: u64,
    pub js_trap_pages_injected_total: u64,
    pub js_beacons_received: u64,
    pub js_measurements_received: u64,
    pub js_measurements_bound: u64,
    pub js_measurements_unbound: u64,
    pub actions: HashMap<String, u64>,
    pub signals: HashMap<String, u64>,
    pub pow_issued: u64,
    pub pow_passed: u64,
    pub pow_failed: u64,
    pub labyrinth_pages_served: u64,
    pub watermarks_issued: u64,
    pub mandate_allowed: u64,
    pub mandate_denied: u64,
    pub web_bot_verified: u64,
    pub web_bot_rejected: u64,
    pub paywall_challenged: u64,
    pub paywall_paid: u64,
    pub mcp_calls_allowed: u64,
    pub mcp_calls_blocked: u64,
    pub mcp_poisoning_detected: u64,
    pub llm_requests_allowed: u64,
    pub llm_requests_blocked: u64,
    pub llm_dlp_triggered: u64,
    pub llm_tokens_estimated: u64,
    pub consent_granted: u64,
    pub consent_misrepresented: u64,
    pub rate_limited_total: u64,
    pub fp_guard_trips: u64,
    pub ingress_connections_accepted: u64,
    pub ingress_rejected_max_connections: u64,
    pub ingress_rejected_per_ip_limit: u64,
    pub requests_completed_total: u64,
    pub upstream_errors_total: u64,
    pub state_save_errors_total: u64,
    pub state_last_saved_s: u64,
    pub otlp_metrics_export_errors_total: u64,
    pub delay_assigned_total: u64,
    pub delay_applied_total: u64,
    pub delay_completed_total: u64,
    pub delay_skipped_capacity_total: u64,
    pub mcp_pin_sync_conflicts_total: u64,
    pub stage_core_decisions: HashMap<String, u64>,
    pub stage_policy_actions: HashMap<String, u64>,
    pub stage_enforced_actions: HashMap<String, u64>,
    pub stage_enforcement_sources: HashMap<String, u64>,
    pub stage_upstream_status_classes: HashMap<String, u64>,
    pub stage_shadow_requests_total: u64,
    pub stage_shadow_rate_limited_enforced_total: u64,
    pub ja4_counts: HashMap<String, u64>,
}

/// Serializable point-in-time snapshot of GuardCore observability metrics.
#[derive(Clone, Debug, Serialize)]
pub struct StatsSnapshot {
    pub process_epoch: String,
    pub process_started_at_s: u64,
    pub config_changed_at_s: u64,
    pub counters_scope: String,
    pub requests_total: u64,
    pub allowlisted_total: u64,
    pub inspected_allow_total: u64,
    pub allow_unverified_session_total: u64,
    pub html_responses_injectable_total: u64,
    pub js_trap_pages_injected_total: u64,
    pub js_beacons_received: u64,
    pub js_measurements_received: u64,
    pub js_measurements_bound: u64,
    pub js_measurements_unbound: u64,
    pub actions: HashMap<String, u64>,
    pub signals: HashMap<String, u64>,
    pub pow_issued: u64,
    pub pow_passed: u64,
    pub pow_failed: u64,
    pub labyrinth_pages_served: u64,
    pub watermarks_issued: u64,
    pub mandate_allowed: u64,
    pub mandate_denied: u64,
    pub web_bot_verified: u64,
    pub web_bot_rejected: u64,
    pub paywall_challenged: u64,
    pub paywall_paid: u64,
    pub mcp_calls_allowed: u64,
    pub mcp_calls_blocked: u64,
    pub mcp_poisoning_detected: u64,
    pub llm_requests_allowed: u64,
    pub llm_requests_blocked: u64,
    pub llm_dlp_triggered: u64,
    pub llm_tokens_estimated: u64,
    pub consent_granted: u64,
    pub consent_misrepresented: u64,
    pub rate_limited_total: u64,
    pub fp_guard_trips: u64,
    pub fp_guard_active: bool,
    pub ingress_connections_accepted: u64,
    pub ingress_rejected_max_connections: u64,
    pub ingress_rejected_per_ip_limit: u64,
    pub requests_completed_total: u64,
    pub upstream_errors_total: u64,
    pub state_save_errors_total: u64,
    pub state_last_saved_s: u64,
    pub state_degraded: bool,
    pub state_load_error: Option<String>,
    pub state_corrupt_backup: Option<String>,
    pub delay_assigned_total: u64,
    pub delay_applied_total: u64,
    pub delay_completed_total: u64,
    pub delay_skipped_capacity_total: u64,
    pub active_delay_slots: usize,
    pub mcp_pin_sync_conflicts_total: u64,
    pub sessions_evicted_total: u64,
    pub traces_dropped_otlp_total: u64,
    pub otlp_metrics_export_errors_total: u64,
    pub audit_dropped_total: u64,
    pub config_version: u64,
    pub stage_core_decisions: HashMap<String, u64>,
    pub stage_policy_actions: HashMap<String, u64>,
    pub stage_enforced_actions: HashMap<String, u64>,
    pub stage_enforcement_sources: HashMap<String, u64>,
    pub stage_upstream_status_classes: HashMap<String, u64>,
    pub stage_shadow_requests_total: u64,
    pub stage_shadow_rate_limited_enforced_total: u64,
    pub model_source: String,
    pub active_sessions: usize,
    pub active_challenges: usize,
    pub stored_attributions: usize,
    pub audit_rows: usize,
    pub top_ja4: Vec<(String, u64)>,
}

impl StatsSnapshot {
    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "# HELP guardkit_requests_total Total inspected HTTP requests.");
        let _ = writeln!(out, "# TYPE guardkit_requests_total counter");
        let _ = writeln!(out, "guardkit_requests_total {}", self.requests_total);

        let _ = writeln!(out, "# HELP guardkit_allowlisted_total Requests bypassed via allowlist.");
        let _ = writeln!(out, "# TYPE guardkit_allowlisted_total counter");
        let _ = writeln!(out, "guardkit_allowlisted_total {}", self.allowlisted_total);

        let _ = writeln!(
            out,
            "# HELP guardkit_allow_unverified_session_total Requests allowed with no triggered risk signals while session_unverified (no verified session cookie)."
        );
        let _ = writeln!(out, "# TYPE guardkit_allow_unverified_session_total counter");
        let _ = writeln!(
            out,
            "guardkit_allow_unverified_session_total {}",
            self.allow_unverified_session_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_js_beacons_received_total Total JS beacon deliveries accepted (empty and measured payloads)."
        );
        let _ = writeln!(out, "# TYPE guardkit_js_beacons_received_total counter");
        let _ = writeln!(
            out,
            "guardkit_js_beacons_received_total {}",
            self.js_beacons_received
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_js_measurements_total Accepted server-side JS telemetry deliveries by session binding (unit: per-token beacon delivery, not unique page script runs — a trap page with tokens_per_page=2 sends two deliveries for one measurement; bound state persists within session TTL and guardkit_signals_total counts per-request decisions)."
        );
        let _ = writeln!(out, "# TYPE guardkit_js_measurements_total counter");
        let _ = writeln!(
            out,
            "guardkit_js_measurements_total{{binding=\"received\"}} {}",
            self.js_measurements_received
        );
        let _ = writeln!(
            out,
            "guardkit_js_measurements_total{{binding=\"bound\"}} {}",
            self.js_measurements_bound
        );
        let _ = writeln!(
            out,
            "guardkit_js_measurements_total{{binding=\"unbound\"}} {}",
            self.js_measurements_unbound
        );

        let _ = writeln!(out, "# HELP guardkit_actions_total Verdicts by action.");
        let _ = writeln!(out, "# TYPE guardkit_actions_total counter");
        for action in ["allow", "warn", "tarpit", "challenge", "paywall", "trap", "block"] {
            let v = self.actions.get(action).copied().unwrap_or(0);
            let _ = writeln!(out, "guardkit_actions_total{{action=\"{action}\"}} {v}");
        }

        let _ = writeln!(out, "# HELP guardkit_signals_total Triggered detection signals.");
        let _ = writeln!(out, "# TYPE guardkit_signals_total counter");
        let mut sigs: Vec<(&String, &u64)> = self.signals.iter().collect();
        sigs.sort_by(|a, b| a.0.cmp(b.0));
        for (name, v) in sigs {
            let _ = writeln!(out, "guardkit_signals_total{{signal=\"{name}\"}} {v}");
        }

        let _ = writeln!(out, "# HELP guardkit_pow_total Proof-of-Work challenge counters.");
        let _ = writeln!(out, "# TYPE guardkit_pow_total counter");
        let _ = writeln!(out, "guardkit_pow_total{{result=\"issued\"}} {}", self.pow_issued);
        let _ = writeln!(out, "guardkit_pow_total{{result=\"passed\"}} {}", self.pow_passed);
        let _ = writeln!(out, "guardkit_pow_total{{result=\"failed\"}} {}", self.pow_failed);

        let _ = writeln!(out, "# HELP guardkit_labyrinth_pages_total Synthetic labyrinth pages served.");
        let _ = writeln!(out, "# TYPE guardkit_labyrinth_pages_total counter");
        let _ = writeln!(out, "guardkit_labyrinth_pages_total {}", self.labyrinth_pages_served);

        let _ = writeln!(out, "# HELP guardkit_watermarks_issued_total Per-session watermarks embedded.");
        let _ = writeln!(out, "# TYPE guardkit_watermarks_issued_total counter");
        let _ = writeln!(out, "guardkit_watermarks_issued_total {}", self.watermarks_issued);

        let _ = writeln!(out, "# HELP guardkit_mandate_total Ed25519 agent mandate evaluations.");
        let _ = writeln!(out, "# TYPE guardkit_mandate_total counter");
        let _ = writeln!(out, "guardkit_mandate_total{{result=\"allowed\"}} {}", self.mandate_allowed);
        let _ = writeln!(out, "guardkit_mandate_total{{result=\"denied\"}} {}", self.mandate_denied);

        let _ = writeln!(out, "# HELP guardkit_web_bot_auth_total RFC 9421 Web Bot Auth evaluations.");
        let _ = writeln!(out, "# TYPE guardkit_web_bot_auth_total counter");
        let _ = writeln!(out, "guardkit_web_bot_auth_total{{result=\"verified\"}} {}", self.web_bot_verified);
        let _ = writeln!(out, "guardkit_web_bot_auth_total{{result=\"rejected\"}} {}", self.web_bot_rejected);

        let _ = writeln!(out, "# HELP guardkit_paywall_total HTTP 402 / x402 paywall counters.");
        let _ = writeln!(out, "# TYPE guardkit_paywall_total counter");
        let _ = writeln!(out, "guardkit_paywall_total{{result=\"challenged\"}} {}", self.paywall_challenged);
        let _ = writeln!(out, "guardkit_paywall_total{{result=\"paid\"}} {}", self.paywall_paid);

        let _ = writeln!(out, "# HELP guardkit_mcp_total MCP Security Gateway inspection counters.");
        let _ = writeln!(out, "# TYPE guardkit_mcp_total counter");
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"allowed\"}} {}", self.mcp_calls_allowed);
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"blocked\"}} {}", self.mcp_calls_blocked);
        let _ = writeln!(out, "guardkit_mcp_total{{result=\"poisoning_detected\"}} {}", self.mcp_poisoning_detected);

        let _ = writeln!(out, "# HELP guardkit_llm_total Self-hosted LLM Gateway inspection counters.");
        let _ = writeln!(out, "# TYPE guardkit_llm_total counter");
        let _ = writeln!(out, "guardkit_llm_total{{result=\"allowed\"}} {}", self.llm_requests_allowed);
        let _ = writeln!(out, "guardkit_llm_total{{result=\"blocked\"}} {}", self.llm_requests_blocked);
        let _ = writeln!(out, "guardkit_llm_total{{result=\"dlp_triggered\"}} {}", self.llm_dlp_triggered);

        let _ = writeln!(out, "# HELP guardkit_llm_tokens_estimated_total Estimated LLM tokens processed through gateway.");
        let _ = writeln!(out, "# TYPE guardkit_llm_tokens_estimated_total counter");
        let _ = writeln!(out, "guardkit_llm_tokens_estimated_total {}", self.llm_tokens_estimated);

        let _ = writeln!(out, "# HELP guardkit_consent_total Explicit human consent & misrepresentation counters.");
        let _ = writeln!(out, "# TYPE guardkit_consent_total counter");
        let _ = writeln!(out, "guardkit_consent_total{{result=\"granted\"}} {}", self.consent_granted);
        let _ = writeln!(out, "guardkit_consent_total{{result=\"misrepresented\"}} {}", self.consent_misrepresented);

        let _ = writeln!(out, "# HELP guardkit_rate_limited_total Requests rejected by per-IP token-bucket rate limiter.");
        let _ = writeln!(out, "# TYPE guardkit_rate_limited_total counter");
        let _ = writeln!(out, "guardkit_rate_limited_total {}", self.rate_limited_total);

        let _ = writeln!(out, "# HELP guardkit_active_sessions Active tracked sessions in memory.");
        let _ = writeln!(out, "# TYPE guardkit_active_sessions gauge");
        let _ = writeln!(out, "guardkit_active_sessions {}", self.active_sessions);

        let _ = writeln!(out, "# HELP guardkit_active_challenges Active pending PoW challenges.");
        let _ = writeln!(out, "# TYPE guardkit_active_challenges gauge");
        let _ = writeln!(out, "guardkit_active_challenges {}", self.active_challenges);

        let _ = writeln!(
            out,
            "# HELP guardkit_fp_guard_trips_total Total false-positive spike circuit-breaker trips."
        );
        let _ = writeln!(out, "# TYPE guardkit_fp_guard_trips_total counter");
        let _ = writeln!(out, "guardkit_fp_guard_trips_total {}", self.fp_guard_trips);

        let _ = writeln!(
            out,
            "# HELP guardkit_fp_guard_active Whether FP circuit-breaker cooldown is currently active (1=tripped, 0=normal)."
        );
        let _ = writeln!(out, "# TYPE guardkit_fp_guard_active gauge");
        let _ = writeln!(
            out,
            "guardkit_fp_guard_active {}",
            if self.fp_guard_active { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_ingress_connections_total Ingress TCP connections accepted or rejected by capacity limits before inspection."
        );
        let _ = writeln!(out, "# TYPE guardkit_ingress_connections_total counter");
        let _ = writeln!(
            out,
            "guardkit_ingress_connections_total{{result=\"accepted\"}} {}",
            self.ingress_connections_accepted
        );
        let _ = writeln!(
            out,
            "guardkit_ingress_connections_total{{result=\"rejected_max_connections\"}} {}",
            self.ingress_rejected_max_connections
        );
        let _ = writeln!(
            out,
            "guardkit_ingress_connections_total{{result=\"rejected_per_ip_limit\"}} {}",
            self.ingress_rejected_per_ip_limit
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_requests_completed_total HTTP responses finalized and handed to hyper for transmission (headers ready; body streaming may still be in flight)."
        );
        let _ = writeln!(out, "# TYPE guardkit_requests_completed_total counter");
        let _ = writeln!(
            out,
            "guardkit_requests_completed_total {}",
            self.requests_completed_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_upstream_errors_total Upstream proxy errors (timeouts/connect failures)."
        );
        let _ = writeln!(out, "# TYPE guardkit_upstream_errors_total counter");
        let _ = writeln!(
            out,
            "guardkit_upstream_errors_total {}",
            self.upstream_errors_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_telemetry_losses_total Evicted sessions and dropped async telemetry rows."
        );
        let _ = writeln!(out, "# TYPE guardkit_telemetry_losses_total counter");
        let _ = writeln!(
            out,
            "guardkit_telemetry_losses_total{{kind=\"sessions_evicted\"}} {}",
            self.sessions_evicted_total
        );
        let _ = writeln!(
            out,
            "guardkit_telemetry_losses_total{{kind=\"otlp_traces_dropped\"}} {}",
            self.traces_dropped_otlp_total
        );
        let _ = writeln!(
            out,
            "guardkit_telemetry_losses_total{{kind=\"audit_rows_dropped\"}} {}",
            self.audit_dropped_total
        );
        let _ = writeln!(
            out,
            "# HELP guardkit_otlp_metrics_export_errors_total Total failed OTLP metrics export attempts."
        );
        let _ = writeln!(out, "# TYPE guardkit_otlp_metrics_export_errors_total counter");
        let _ = writeln!(
            out,
            "guardkit_otlp_metrics_export_errors_total {}",
            self.otlp_metrics_export_errors_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_state_save_errors_total Total failed --state-file persistence attempts."
        );
        let _ = writeln!(out, "# TYPE guardkit_state_save_errors_total counter");
        let _ = writeln!(
            out,
            "guardkit_state_save_errors_total {}",
            self.state_save_errors_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_state_last_saved_timestamp_seconds Unix timestamp of the last successful fsynced --state-file save (0 if never saved)."
        );
        let _ = writeln!(
            out,
            "# TYPE guardkit_state_last_saved_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "guardkit_state_last_saved_timestamp_seconds {}",
            self.state_last_saved_s
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_state_degraded 1 when --state-file was corrupt/unreadable at startup and automatic overwrites are paused."
        );
        let _ = writeln!(out, "# TYPE guardkit_state_degraded gauge");
        let _ = writeln!(
            out,
            "guardkit_state_degraded {}",
            if self.state_degraded { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_delay_assigned_total Total tarpit/labyrinth delays assigned by policy."
        );
        let _ = writeln!(out, "# TYPE guardkit_delay_assigned_total counter");
        let _ = writeln!(
            out,
            "guardkit_delay_assigned_total {}",
            self.delay_assigned_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_delay_applied_total Total tarpit/labyrinth delays started using an acquired delay slot."
        );
        let _ = writeln!(out, "# TYPE guardkit_delay_applied_total counter");
        let _ = writeln!(
            out,
            "guardkit_delay_applied_total {}",
            self.delay_applied_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_delay_completed_total Total tarpit/labyrinth delays that completed sleeping."
        );
        let _ = writeln!(out, "# TYPE guardkit_delay_completed_total counter");
        let _ = writeln!(
            out,
            "guardkit_delay_completed_total {}",
            self.delay_completed_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_delay_skipped_capacity_total Total tarpit/labyrinth delays skipped because delay slots were saturated."
        );
        let _ = writeln!(out, "# TYPE guardkit_delay_skipped_capacity_total counter");
        let _ = writeln!(
            out,
            "guardkit_delay_skipped_capacity_total {}",
            self.delay_skipped_capacity_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_active_delay_slots Currently occupied tarpit/labyrinth delay slots."
        );
        let _ = writeln!(out, "# TYPE guardkit_active_delay_slots gauge");
        let _ = writeln!(out, "guardkit_active_delay_slots {}", self.active_delay_slots);

        let _ = writeln!(
            out,
            "# HELP guardkit_mcp_pin_sync_conflicts_total Conflicting MCP tool pin or catalog entries observed during state sync (local entry retained)."
        );
        let _ = writeln!(out, "# TYPE guardkit_mcp_pin_sync_conflicts_total counter");
        let _ = writeln!(
            out,
            "guardkit_mcp_pin_sync_conflicts_total {}",
            self.mcp_pin_sync_conflicts_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_config_version Active monotonic configuration & model bundle version."
        );
        let _ = writeln!(out, "# TYPE guardkit_config_version gauge");
        let _ = writeln!(out, "guardkit_config_version {}", self.config_version);

        let _ = writeln!(
            out,
            "# HELP guardkit_inspected_allow_total Ordinary inspect() decisions resulting in allow or allow_with_notice (exact denominator for guardkit_allow_unverified_session_total)."
        );
        let _ = writeln!(out, "# TYPE guardkit_inspected_allow_total counter");
        let _ = writeln!(
            out,
            "guardkit_inspected_allow_total {}",
            self.inspected_allow_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_html_responses_injectable_total Upstream responses eligible for HTML injection."
        );
        let _ = writeln!(out, "# TYPE guardkit_html_responses_injectable_total counter");
        let _ = writeln!(
            out,
            "guardkit_html_responses_injectable_total {}",
            self.html_responses_injectable_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_js_trap_pages_injected_total Responses where trap/JS beacon HTML was actually injected."
        );
        let _ = writeln!(out, "# TYPE guardkit_js_trap_pages_injected_total counter");
        let _ = writeln!(
            out,
            "guardkit_js_trap_pages_injected_total {}",
            self.js_trap_pages_injected_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_process_started_timestamp_seconds Unix timestamp when this GuardCore process instance started."
        );
        let _ = writeln!(
            out,
            "# TYPE guardkit_process_started_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "guardkit_process_started_timestamp_seconds {}",
            self.process_started_at_s
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_config_changed_timestamp_seconds Unix timestamp when the active configuration version was activated."
        );
        let _ = writeln!(
            out,
            "# TYPE guardkit_config_changed_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "guardkit_config_changed_timestamp_seconds {}",
            self.config_changed_at_s
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_stage_shadow_requests_total Requests evaluated while shadow mode was active."
        );
        let _ = writeln!(out, "# TYPE guardkit_stage_shadow_requests_total counter");
        let _ = writeln!(
            out,
            "guardkit_stage_shadow_requests_total {}",
            self.stage_shadow_requests_total
        );

        let _ = writeln!(
            out,
            "# HELP guardkit_stage_shadow_rate_limited_enforced_total Capacity rate-limit rejections enforced while shadow mode was active."
        );
        let _ = writeln!(
            out,
            "# TYPE guardkit_stage_shadow_rate_limited_enforced_total counter"
        );
        let _ = writeln!(
            out,
            "guardkit_stage_shadow_rate_limited_enforced_total {}",
            self.stage_shadow_rate_limited_enforced_total
        );

        out
    }
}
