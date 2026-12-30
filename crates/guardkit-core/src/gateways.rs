//! Gateway & compliance subsystem methods on `GuardCore` (LLM, MCP, Paywall, WBA, Mandates, Consent).

use std::collections::HashMap;

use crate::inspect::next_event_seq;
use crate::{
    consent, llm, mandate, mcp, now_ms, now_s, paywall, sha256hex, watermark, web_bot_auth,
    Config, GuardCore, StatsSnapshot,
};

impl GuardCore {
    /// Inspect an inbound Self-Hosted LLM Gateway request (`/v1/*`, Ollama `/api/*`, vLLM),
    /// updating metrics and Ed25519 hash-chained audit log.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_llm_request(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        auth_header: Option<&str>,
        x_api_key_header: Option<&str>,
        verified_agent: Option<&str>,
        client_ip: &str,
    ) -> llm::LlmOutcome {
        let cfg = self.config();
        let out = self.lock_llm().inspect_request(
            &cfg.llm,
            body,
            auth_header,
            x_api_key_header,
            verified_agent,
            client_ip,
        );
        match &out {
            llm::LlmOutcome::Allow {
                key_id,
                model,
                estimated_tokens,
                dlp_findings,
                ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.llm_requests_allowed += 1;
                    g.stats.llm_tokens_estimated =
                        g.stats.llm_tokens_estimated.saturating_add(*estimated_tokens);
                    if !dlp_findings.is_empty() {
                        g.stats.llm_dlp_triggered += 1;
                    }
                }
                self.enqueue_audit(
                    "llm",
                    sid,
                    "POST",
                    path,
                    0,
                    "allow",
                    dlp_findings.iter().map(|s| (*s).to_string()).collect(),
                    Some(format!("llm:{key_id}")),
                    model.clone(),
                );
            }
            llm::LlmOutcome::Block {
                code,
                key_id,
                model,
                dlp_hit,
                ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.llm_requests_blocked += 1;
                    if *dlp_hit {
                        g.stats.llm_dlp_triggered += 1;
                    }
                }
                self.enqueue_audit(
                    "llm",
                    sid,
                    "POST",
                    path,
                    100,
                    "block",
                    vec![(*code).to_string()],
                    key_id.as_ref().map(|k| format!("llm:{k}")),
                    model.clone().or_else(|| Some((*code).to_string())),
                );
            }
        }
        out
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request, updating metrics & audit chain.
    pub fn inspect_mcp_request(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        verified_agent: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        self.inspect_mcp_request_ex(path, body, sid, None, verified_agent, None, None)
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request with full client IP and MCP 2026-07-28 headers.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_request_ex(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        self.inspect_mcp_request_with_version(
            path,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            None,
        )
    }

    /// Inspect an inbound MCP JSON-RPC 2.0 request including `MCP-Protocol-Version` validation.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_request_with_version(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
        protocol_version_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        let cfg = self.config();
        let out = self.lock_mcp().inspect_request_with_version(
            &cfg.mcp,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            protocol_version_hdr,
        );
        match &out {
            mcp::McpRequestOutcome::Allow {
                rpc_method,
                tool_name,
                ..
            } => {
                if rpc_method == "tools/call" {
                    self.lock().stats.mcp_calls_allowed += 1;
                    self.enqueue_audit(
                        "mcp",
                        sid,
                        "POST",
                        path,
                        0,
                        "allow",
                        Vec::new(),
                        verified_agent.map(str::to_string),
                        tool_name.clone(),
                    );
                }
            }
            mcp::McpRequestOutcome::Block {
                tool_name, reason, ..
            } => {
                self.lock().stats.mcp_calls_blocked += 1;
                self.enqueue_audit(
                    "mcp",
                    sid,
                    "POST",
                    path,
                    100,
                    "block",
                    vec![(*reason).to_string()],
                    verified_agent.map(str::to_string),
                    tool_name.clone().or_else(|| Some((*reason).to_string())),
                );
            }
        }
        out
    }

    /// Read-only MCP policy, version, and argument check WITHOUT checking execution quota.
    /// Allows pending-settlement confirmation retries to retrieve already-executed cached results
    /// even when the original call consumed the caller's final quota unit.
    #[allow(clippy::too_many_arguments)]
    pub fn check_mcp_policy_only_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        body: &[u8],
        sid: &str,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
        protocol_version_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        let out = self.lock_mcp().check_request_policy_only(
            &cfg.mcp,
            body,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            protocol_version_hdr,
        );
        if let mcp::McpRequestOutcome::Block {
            ref tool_name,
            reason,
            ..
        } = out
        {
            self.lock().stats.mcp_calls_blocked += 1;
            self.enqueue_audit(
                "mcp_policy",
                sid,
                "POST",
                path,
                100,
                "block",
                vec![reason.to_string()],
                verified_agent.map(str::to_string),
                tool_name.clone().or_else(|| Some(reason.to_string())),
            );
        }
        out
    }

    /// Read-only quota check for a brand-new `tools/call` invocation (never increments counters).
    #[allow(clippy::too_many_arguments)]
    pub fn check_mcp_quota_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        tool_name: Option<&str>,
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
    ) -> Result<(), &'static str> {
        let res = self
            .lock_mcp()
            .check_call_quota_readonly(&cfg.mcp, sid, client_ip, verified_agent);
        if let Err(reason) = res {
            self.lock().stats.mcp_calls_blocked += 1;
            self.enqueue_audit(
                "mcp_policy",
                sid,
                "POST",
                path,
                100,
                "block",
                vec![reason.to_string()],
                verified_agent.map(str::to_string),
                tool_name.map(str::to_string).or_else(|| Some(reason.to_string())),
            );
        }
        res
    }

    /// Read-only MCP policy check using the request's immutable config snapshot (does NOT increment
    /// execution quota or `mcp_calls_allowed` until `commit_mcp_execution_with_cfg` runs).
    #[allow(clippy::too_many_arguments)]
    pub fn check_mcp_request_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        body: &[u8],
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
        mcp_method_hdr: Option<&str>,
        mcp_name_hdr: Option<&str>,
        protocol_version_hdr: Option<&str>,
    ) -> mcp::McpRequestOutcome {
        let out = self.lock_mcp().check_request_with_version(
            &cfg.mcp,
            body,
            sid,
            client_ip,
            verified_agent,
            mcp_method_hdr,
            mcp_name_hdr,
            protocol_version_hdr,
        );
        if let mcp::McpRequestOutcome::Block {
            ref tool_name,
            reason,
            ..
        } = out
        {
            self.lock().stats.mcp_calls_blocked += 1;
            self.enqueue_audit(
                "mcp_policy",
                sid,
                "POST",
                path,
                100,
                "block",
                vec![reason.to_string()],
                verified_agent.map(str::to_string),
                tool_name.clone().or_else(|| Some(reason.to_string())),
            );
        }
        out
    }

    /// Atomically consume 1 unit of MCP `tools/call` execution quota and record execution admission
    /// (called ONLY after OAuth 2.1, per-tool scopes, and paywall authorization succeed).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_mcp_execution_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        tool_name: Option<&str>,
        sid: &str,
        client_ip: Option<&str>,
        verified_agent: Option<&str>,
    ) -> Result<(), &'static str> {
        let res = self
            .lock_mcp()
            .commit_call_execution(&cfg.mcp, sid, client_ip, verified_agent);
        match res {
            Ok(()) => {
                self.lock().stats.mcp_calls_allowed += 1;
                self.enqueue_audit(
                    "mcp_execution",
                    sid,
                    "POST",
                    path,
                    0,
                    "allow",
                    Vec::new(),
                    verified_agent.map(str::to_string),
                    tool_name.map(str::to_string),
                );
                Ok(())
            }
            Err(reason) => {
                self.lock().stats.mcp_calls_blocked += 1;
                self.enqueue_audit(
                    "mcp_policy",
                    sid,
                    "POST",
                    path,
                    100,
                    "block",
                    vec![reason.to_string()],
                    verified_agent.map(str::to_string),
                    tool_name.map(str::to_string).or_else(|| Some(reason.to_string())),
                );
                Err(reason)
            }
        }
    }

    /// Inspect an outbound MCP `tools/list` response (JSON) with full catalog context & pagination cursor.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_tools_list_ctx(
        &self,
        cfg: &Config,
        ctx: &mcp::McpCatalogContext,
        sid: &str,
        request_cursor: Option<&str>,
        body: &[u8],
    ) -> mcp::McpResponseOutcome {
        let out = self.lock_mcp().inspect_tools_list_response_with_context(
            &cfg.mcp,
            ctx,
            sid,
            request_cursor,
            body,
        );
        self.record_mcp_response_outcome(&ctx.route, sid, &out);
        out
    }

    /// Inspect an outbound MCP `tools/list` SSE response with full catalog context & pagination cursor.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_tools_list_sse_ctx(
        &self,
        cfg: &Config,
        ctx: &mcp::McpCatalogContext,
        sid: &str,
        request_cursor: Option<&str>,
        sse_body: &[u8],
    ) -> mcp::McpResponseOutcome {
        let out = self.lock_mcp().inspect_tools_list_sse_with_context(
            &cfg.mcp,
            ctx,
            sid,
            request_cursor,
            sse_body,
        );
        self.record_mcp_response_outcome(&ctx.route, sid, &out);
        out
    }

    /// Inspect an outbound MCP `tools/list` response (JSON) using the request's config snapshot.
    pub fn inspect_mcp_tools_list_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let ctx = mcp::McpCatalogContext::from_parts(path, None, None);
        self.inspect_mcp_tools_list_ctx(cfg, &ctx, sid, None, body)
    }

    /// Inspect an outbound MCP `tools/list` SSE response using the request's config snapshot.
    pub fn inspect_mcp_tools_list_sse_with_cfg(
        &self,
        cfg: &Config,
        path: &str,
        sse_body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let ctx = mcp::McpCatalogContext::from_parts(path, None, None);
        self.inspect_mcp_tools_list_sse_ctx(cfg, &ctx, sid, None, sse_body)
    }

    /// Inspect an outbound MCP `tools/list` response (JSON) for Tool Poisoning & atomic scoped rug-pulls.
    pub fn inspect_mcp_tools_list(
        &self,
        path: &str,
        body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let cfg = self.config();
        self.inspect_mcp_tools_list_with_cfg(&cfg, path, body, sid)
    }

    /// Inspect an outbound MCP `tools/list` Streamable HTTP SSE (`text/event-stream`) response.
    pub fn inspect_mcp_tools_list_sse(
        &self,
        path: &str,
        sse_body: &[u8],
        sid: &str,
    ) -> mcp::McpResponseOutcome {
        let cfg = self.config();
        self.inspect_mcp_tools_list_sse_with_cfg(&cfg, path, sse_body, sid)
    }

    fn record_mcp_response_outcome(
        &self,
        path: &str,
        sid: &str,
        out: &mcp::McpResponseOutcome,
    ) {
        if let mcp::McpResponseOutcome::Poisoned {
            ref tool_name,
            reason,
        } = out
        {
            self.lock().stats.mcp_poisoning_detected += 1;
            self.enqueue_audit(
                "mcp_poisoning",
                sid,
                "POST",
                path,
                100,
                "block",
                vec![reason.to_string()],
                None,
                Some(format!("tool:{tool_name}")),
            );
        }
    }

    /// Check free-path rules and prepaid credits only (without incrementing `paywall_challenged`),
    /// returning `Some(Free | Paid)` when satisfied, or `None` when a payment header/facilitator check is needed.
    pub fn check_paywall_prepaid(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        verified_operator: Option<&str>,
    ) -> Option<paywall::PaywallOutcome> {
        let cfg = self.config();
        let outcome =
            self.lock_paywall()
                .check_free_or_prepaid(&cfg.paywall, path, verified_operator, Some(sid))?;
        if let paywall::PaywallOutcome::Paid {
            ref payer,
            settled_via,
            ..
        } = outcome
        {
            self.mark_billing_dirty();
            self.lock().stats.paywall_paid += 1;
            self.enqueue_audit(
                "paywall",
                sid,
                method,
                path,
                0,
                "allow",
                Vec::new(),
                Some(format!("paid:{payer}")),
                Some(settled_via.to_string()),
            );
        }
        Some(outcome)
    }

    /// Record a rejected / unfulfilled paywall challenge in metrics & audit chain.
    pub fn record_paywall_challenged(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        verified_operator: Option<&str>,
        reason: &str,
    ) {
        self.lock().stats.paywall_challenged += 1;
        self.enqueue_audit(
            "paywall",
            sid,
            method,
            path,
            0,
            "paywall",
            vec!["payment_required".to_string()],
            verified_operator.map(|o| format!("wba:{o}")),
            Some(reason.to_string()),
        );
    }

    /// Evaluate HTTP 402 payment headers / prepaid credits, updating stats & audit chain.
    pub fn check_paywall(
        &self,
        path: &str,
        method: &str,
        headers: &HashMap<String, String>,
        sid: &str,
        verified_operator: Option<&str>,
    ) -> paywall::PaywallOutcome {
        let cfg = self.config();
        let outcome = self.lock_paywall().check_payment_with_sid(
            &cfg.paywall,
            path,
            headers,
            verified_operator,
            Some(sid),
        );
        match &outcome {
            paywall::PaywallOutcome::Free => {}
            paywall::PaywallOutcome::Paid {
                payer, settled_via, ..
            } => {
                self.mark_billing_dirty();
                self.lock().stats.paywall_paid += 1;
                self.enqueue_audit(
                    "paywall",
                    sid,
                    method,
                    path,
                    0,
                    "allow",
                    Vec::new(),
                    Some(format!("paid:{payer}")),
                    Some((*settled_via).to_string()),
                );
            }
            paywall::PaywallOutcome::Required { reason } => {
                self.record_paywall_challenged(path, method, sid, verified_operator, reason);
            }
        }
        outcome
    }

    /// Record a confirmed paywall settlement with explicit payment method (`x402_facilitator`,
    /// `prepaid_credits`, `signed_receipt`) in metrics & tamper-evident audit chain.
    #[allow(clippy::too_many_arguments)]
    pub fn record_paywall_settlement(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        payer: &str,
        payment_method: &'static str,
        tx_hash: Option<&str>,
    ) {
        self.mark_billing_dirty();
        self.lock().stats.paywall_paid += 1;
        let detail = match tx_hash {
            Some(t) => format!("method:{payment_method}|tx:{t}"),
            None => format!("method:{payment_method}"),
        };
        self.enqueue_audit(
            "paywall_settled",
            sid,
            method,
            path,
            0,
            "allow",
            vec![payment_method.to_string(), "settled".to_string()],
            Some(format!("settled:{payer}")),
            Some(detail),
        );
    }

    /// Record a successful external x402 facilitator settlement (compatibility wrapper).
    pub fn record_external_paywall_settlement(
        &self,
        path: &str,
        method: &str,
        sid: &str,
        payer: &str,
        tx_hash: Option<&str>,
    ) {
        self.record_paywall_settlement(path, method, sid, payer, "x402_facilitator", tx_hash);
    }

    /// Verify RFC 9421 Web Bot Auth headers, updating metrics and tamper-evident audit log.
    pub fn check_web_bot_auth(
        &self,
        req: &web_bot_auth::HttpSigRequest<'_>,
        sid: &str,
    ) -> web_bot_auth::WebBotOutcome {
        let cfg = self.config();
        let outcome = self.lock_web_bot_auth().verify(req, &cfg.web_bot_auth);
        match &outcome {
            web_bot_auth::WebBotOutcome::NotPresent => {}
            web_bot_auth::WebBotOutcome::Verified {
                operator, policy, ..
            } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.web_bot_verified += 1;
                    *g.stats.actions.entry(policy.clone()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "web_bot_auth",
                    sid,
                    req.method,
                    req.path,
                    0,
                    policy,
                    Vec::new(),
                    Some(format!("wba:{operator}")),
                    None,
                );
            }
            web_bot_auth::WebBotOutcome::Rejected { keyid, reason } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.web_bot_rejected += 1;
                    *g.stats.actions.entry("block".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "web_bot_auth",
                    sid,
                    req.method,
                    req.path,
                    100,
                    "block",
                    vec!["web_bot_auth_rejected".to_string()],
                    keyid.clone(),
                    Some((*reason).to_string()),
                );
            }
        }
        outcome
    }

    /// Register a signed Ed25519 agent mandate (verifies owner signature against `trusted_owners`).
    pub fn register_mandate(&self, signed: mandate::SignedMandate) -> Result<String, &'static str> {
        let cfg = self.config();
        self.lock_mandates()
            .register_mandate(signed, &cfg.mandates.trusted_owners)
    }

    /// Revoke a registered mandate immediately.
    pub fn revoke_mandate(&self, mandate_id: &str) -> bool {
        self.lock_mandates().revoke_mandate(mandate_id)
    }

    /// Verify incoming Ed25519 agent mandate headers, update stats & hash-chained audit log.
    pub fn check_mandate(
        &self,
        headers: &HashMap<String, String>,
        method: &str,
        path: &str,
        sid: &str,
    ) -> mandate::MandateOutcome {
        let cfg = self.config();
        let outcome = self.lock_mandates().verify_request_headers(
            headers,
            method,
            path,
            cfg.mandates.clock_skew_s,
        );
        match &outcome {
            mandate::MandateOutcome::NotPresent => {}
            mandate::MandateOutcome::Allowed { mandate_id, .. } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.mandate_allowed += 1;
                    *g.stats.actions.entry("allow".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "mandate",
                    sid,
                    method,
                    path,
                    0,
                    "allow",
                    Vec::new(),
                    Some(mandate_id.clone()),
                    None,
                );
            }
            mandate::MandateOutcome::Denied { mandate_id, reason } => {
                {
                    let mut g = self.lock();
                    g.stats.requests_total += 1;
                    g.stats.mandate_denied += 1;
                    *g.stats.actions.entry("block".to_string()).or_insert(0) += 1;
                }
                self.enqueue_audit(
                    "mandate",
                    sid,
                    method,
                    path,
                    100,
                    "block",
                    vec!["mandate_denied".to_string()],
                    Some(mandate_id.clone()),
                    Some((*reason).to_string()),
                );
            }
        }
        outcome
    }

    /// Export the Ed25519-signed hash-chained audit log (flushes pending async writes first).
    pub fn audit_bundle(&self) -> mandate::AuditBundle {
        self.flush_audit();
        self.lock_mandates().audit_bundle()
    }

    /// Run a what-if policy replay of recorded audit rows against a candidate `Config`.
    pub fn replay_policy(&self, candidate: &Config) -> mandate::ReplayDiff {
        self.flush_audit();
        let mut m = self.lock_mandates();
        let slice = m.rows.make_contiguous();
        mandate::replay_compare(slice, candidate)
    }

    /// Snapshot current counters, active store sizes, and top JA4 fingerprints.
    pub fn stats_snapshot(&self) -> StatsSnapshot {
        self.flush_audit();
        let rt = self.runtime_snapshot();
        let active_sessions = self.sessions.len();
        let sessions_evicted_total = self.sessions.evicted_count();
        let traces_dropped_otlp_total = self
            .traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_otlp_count();
        let audit_dropped_total = self.audit_dropped_count();
        let g = self.lock();
        let mut top_ja4: Vec<(String, u64)> = g
            .stats
            .ja4_counts
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_ja4.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_ja4.truncate(20);

        let audit_rows = self.lock_mandates().rows.len();
        let degraded_info = self.state_degraded_info();
        let (state_load_error, state_corrupt_backup) = match degraded_info {
            Some((err, backup)) => (Some(err), backup),
            None => (None, None),
        };
        StatsSnapshot {
            process_epoch: self.instance_id.clone(),
            process_started_at_s: self.started_at_s,
            config_changed_at_s: self
                .config_changed_at_s
                .load(std::sync::atomic::Ordering::Relaxed),
            counters_scope: "process_cumulative".to_string(),
            requests_total: g.stats.requests_total,
            allowlisted_total: g.stats.allowlisted_total,
            inspected_allow_total: g.stats.inspected_allow_total,
            allow_unverified_session_total: g.stats.allow_unverified_session_total,
            html_responses_injectable_total: g.stats.html_responses_injectable_total,
            js_trap_pages_injected_total: g.stats.js_trap_pages_injected_total,
            js_beacons_received: g.stats.js_beacons_received,
            js_measurements_received: g.stats.js_measurements_received,
            js_measurements_bound: g.stats.js_measurements_bound,
            js_measurements_unbound: g.stats.js_measurements_unbound,
            actions: g.stats.actions.clone(),
            signals: g.stats.signals.clone(),
            pow_issued: g.stats.pow_issued,
            pow_passed: g.stats.pow_passed,
            pow_failed: g.stats.pow_failed,
            labyrinth_pages_served: g.stats.labyrinth_pages_served,
            watermarks_issued: g.stats.watermarks_issued,
            mandate_allowed: g.stats.mandate_allowed,
            mandate_denied: g.stats.mandate_denied,
            web_bot_verified: g.stats.web_bot_verified,
            web_bot_rejected: g.stats.web_bot_rejected,
            paywall_challenged: g.stats.paywall_challenged,
            paywall_paid: g.stats.paywall_paid,
            mcp_calls_allowed: g.stats.mcp_calls_allowed,
            mcp_calls_blocked: g.stats.mcp_calls_blocked,
            mcp_poisoning_detected: g.stats.mcp_poisoning_detected,
            llm_requests_allowed: g.stats.llm_requests_allowed,
            llm_requests_blocked: g.stats.llm_requests_blocked,
            llm_dlp_triggered: g.stats.llm_dlp_triggered,
            llm_tokens_estimated: g.stats.llm_tokens_estimated,
            consent_granted: g.stats.consent_granted,
            consent_misrepresented: g.stats.consent_misrepresented,
            rate_limited_total: g.stats.rate_limited_total,
            fp_guard_trips: g.stats.fp_guard_trips,
            fp_guard_active: self.is_fp_guard_tripped(),
            ingress_connections_accepted: g.stats.ingress_connections_accepted,
            ingress_rejected_max_connections: g.stats.ingress_rejected_max_connections,
            ingress_rejected_per_ip_limit: g.stats.ingress_rejected_per_ip_limit,
            requests_completed_total: g.stats.requests_completed_total,
            upstream_errors_total: g.stats.upstream_errors_total,
            state_save_errors_total: g.stats.state_save_errors_total,
            state_last_saved_s: g.stats.state_last_saved_s,
            state_degraded: self.is_state_degraded(),
            state_load_error,
            state_corrupt_backup,
            delay_assigned_total: g.stats.delay_assigned_total,
            delay_applied_total: g.stats.delay_applied_total,
            delay_completed_total: g.stats.delay_completed_total,
            delay_skipped_capacity_total: g.stats.delay_skipped_capacity_total,
            active_delay_slots: self
                .active_delay_slots
                .load(std::sync::atomic::Ordering::Relaxed),
            mcp_pin_sync_conflicts_total: g.stats.mcp_pin_sync_conflicts_total,
            sessions_evicted_total,
            traces_dropped_otlp_total,
            otlp_metrics_export_errors_total: g.stats.otlp_metrics_export_errors_total,
            audit_dropped_total,
            config_version: rt.version,
            stage_core_decisions: g.stats.stage_core_decisions.clone(),
            stage_policy_actions: g.stats.stage_policy_actions.clone(),
            stage_enforced_actions: g.stats.stage_enforced_actions.clone(),
            stage_enforcement_sources: g.stats.stage_enforcement_sources.clone(),
            stage_upstream_status_classes: g.stats.stage_upstream_status_classes.clone(),
            stage_shadow_requests_total: g.stats.stage_shadow_requests_total,
            stage_shadow_rate_limited_enforced_total: g
                .stats
                .stage_shadow_rate_limited_enforced_total,
            model_source: rt.model_source.clone(),
            active_sessions,
            active_challenges: g.challenges.len(),
            stored_attributions: g.attributions.len(),
            audit_rows,
            top_ja4,
        }
    }

    /// Verify whether `sid` already holds a valid, unexpired, HMAC-signed human consent cookie
    /// (or a recorded consent grant in the active session store for a verified individual session).
    pub fn has_valid_consent(&self, headers: &HashMap<String, String>, sid: &str) -> bool {
        if !Self::is_verified_session(sid) {
            return false;
        }
        let cfg = self.config();
        if let Some(ck) = consent::extract_consent_cookie(headers) {
            if consent::verify_consent_cookie(
                ck,
                &cfg.consent.terms_hash(),
                cfg.consent.cookie_ttl_days,
                sid,
                &cfg.store.session_secret,
            )
            .is_some()
            {
                return true;
            }
        }
        self.sessions
            .with_session(sid, |opt| opt.is_some_and(|s| s.consent_granted_s > 0))
    }

    /// Record explicit human consent ("I am human, continue"), mint a signed `guard_consent` cookie,
    /// store minimized evidence (IP hash only, never raw IP), and append to the Ed25519 audit chain.
    pub fn record_consent(
        &self,
        sid: &str,
        ip: &str,
        ja4: Option<&str>,
        ua: &str,
        lang: &str,
    ) -> (String, consent::ConsentRecord) {
        let cfg = self.config();
        let ts_s = now_s();
        let terms_hash = cfg.consent.terms_hash();
        let ip_hash = sha256hex(ip)[..16].to_string();
        let cookie_val = consent::sign_consent_cookie(
            &terms_hash,
            ts_s,
            sid,
            &cfg.store.session_secret,
        );
        let rec = consent::ConsentRecord {
            sid: sid.to_string(),
            granted_s: ts_s,
            terms_version: cfg.consent.terms_version.clone(),
            terms_hash: terms_hash.clone(),
            ip_hash: ip_hash.clone(),
            ja4: ja4.map(str::to_string),
            ua: ua.chars().take(256).collect(),
            lang: lang.to_string(),
        };
        self.sessions.with_session_mut(sid, ts_s, &cfg.store, |st| {
            let seq = next_event_seq(st);
            st.consent_granted_s = ts_s;
            st.consent_granted_ms = now_ms();
            st.consent_granted_seq = seq;
        });
        {
            let mut g = self.lock();
            g.consents.insert(sid.to_string(), rec.clone());
            g.stats.consent_granted += 1;
            g.maybe_cleanup(&cfg.store, cfg.consent.cookie_ttl_days, ts_s);
        }
        self.enqueue_audit(
            "consent_granted",
            sid,
            "POST",
            &format!("{}/consent", cfg.honeypot_prefix()),
            0,
            "allow",
            Vec::new(),
            None,
            Some(format!(
                "terms={}:{};ip_hash={};ja4={};lang={}",
                cfg.consent.terms_version,
                terms_hash,
                ip_hash,
                ja4.unwrap_or("-"),
                lang
            )),
        );
        (cookie_val, rec)
    }

    /// Export a verifiable evidence bundle for a given session ID (`GET /consent/evidence?sid=`).
    pub fn consent_evidence(&self, sid: &str) -> serde_json::Value {
        let (consent_rec, watermarks) = {
            let g = self.lock();
            let c = g.consents.get(sid).cloned();
            let wms: Vec<watermark::AttributionRecord> = g
                .attributions
                .values()
                .filter(|r| r.sid == sid)
                .cloned()
                .collect();
            (c, wms)
        };
        let bundle = self.audit_bundle();
        let rows: Vec<mandate::AuditRow> = bundle
            .rows
            .into_iter()
            .filter(|r| r.sid == sid)
            .collect();
        serde_json::json!({
            "sid": sid,
            "consent": consent_rec,
            "audit_gate_pk": bundle.gate_pk,
            "audit_chain_verified": bundle.verified,
            "audit_rows": rows,
            "watermarks": watermarks,
        })
    }

    /// Generate a verifiable compliance & enforcement evidence report (`GET /compliance/report`)
    /// covering EU AI Act Art. 53(1)(c) / EU DSM Directive 2019/790 Art. 4 TDM opt-out notices,
    /// privacy-minimized consent totals, and Ed25519 hash-chained violation records.
    pub fn compliance_report(&self, max_violations: usize) -> serde_json::Value {
        let cfg = self.config();
        let snap = self.stats_snapshot();
        let bundle = self.audit_bundle();
        let (consents_total, consents_by_lang) = {
            let g = self.lock();
            let mut by_lang: HashMap<String, usize> = HashMap::new();
            for rec in g.consents.values() {
                *by_lang.entry(rec.lang.clone()).or_insert(0) += 1;
            }
            (g.consents.len(), by_lang)
        };
        let cap = max_violations.clamp(1, 2000);
        let matching_iter = bundle.rows.iter().rev().filter(|r| {
            r.action == "block"
                || r.kind == "mcp_poisoning"
                || r.signals.iter().any(|s| {
                    matches!(
                        s.as_str(),
                        "consent_misrepresentation"
                            | "labyrinth_hit"
                            | "threat_feed_hit"
                            | "dlp_secret_detected"
                            | "prompt_injection_detected"
                            | "web_bot_auth_rejected"
                    )
                })
        });
        let matched_rows: Vec<&mandate::AuditRow> = matching_iter.collect();
        let matched_total = matched_rows.len();
        let truncated = matched_total > cap;
        let violations: Vec<serde_json::Value> = matched_rows
            .into_iter()
            .take(cap)
            .map(|r| {
                serde_json::json!({
                    "seq": r.seq,
                    "ts_s": r.ts_s,
                    "kind": r.kind,
                    "method": r.method,
                    "path": r.path,
                    "action": r.action,
                    "score": r.score,
                    "signals": r.signals,
                    "reason": r.reason,
                    "row_hash": r.row_hash,
                })
            })
            .collect();
        let returned_count = violations.len();

        let headers_enforced: Vec<serde_json::Value> = consent::machine_headers(&cfg.consent)
            .into_iter()
            .map(|(k, v)| serde_json::json!({ "header": k, "value": v }))
            .collect();

        serde_json::json!({
            "schema": "guardkit.compliance.v1",
            "generated_s": now_s(),
            "policy": {
                "enforcement_mode": cfg.mode,
                "consent_mode": cfg.consent.mode,
                "terms_version": cfg.consent.terms_version,
                "terms_hash": cfg.consent.terms_hash(),
                "terms_url": cfg.consent.terms_url,
                "ai_usage_policy": cfg.consent.ai_usage_policy,
                "tdm_reservation": cfg.consent.tdm_reservation,
                "content_signals_robots": cfg.consent.content_signals_robots,
                "rsl_license_url": cfg.consent.rsl_license_url,
                "purpose_policies": {
                    "train": cfg.consent.purpose_policies.train,
                    "ai_input": cfg.consent.purpose_policies.ai_input,
                    "search": cfg.consent.purpose_policies.search,
                    "user_triggered": cfg.consent.user_triggered_policy,
                }
            },
            "machine_headers_enforced": headers_enforced,
            "totals": {
                "requests_total": snap.requests_total,
                "allow_unverified_session_total": snap.allow_unverified_session_total,
                "consent_granted": snap.consent_granted,
                "consent_misrepresented": snap.consent_misrepresented,
                "labyrinth_pages_served": snap.labyrinth_pages_served,
                "watermarks_issued": snap.watermarks_issued,
                "web_bot_verified": snap.web_bot_verified,
                "web_bot_rejected": snap.web_bot_rejected,
                "paywall_challenged": snap.paywall_challenged,
                "paywall_paid": snap.paywall_paid,
                "mcp_calls_allowed": snap.mcp_calls_allowed,
                "mcp_calls_blocked": snap.mcp_calls_blocked,
                "mcp_poisoning_detected": snap.mcp_poisoning_detected,
                "llm_requests_allowed": snap.llm_requests_allowed,
                "llm_requests_blocked": snap.llm_requests_blocked,
                "llm_dlp_triggered": snap.llm_dlp_triggered,
            },
            "consents": {
                "active_records": consents_total,
                "by_lang": consents_by_lang,
                "raw_ip_stored": false,
            },
            "audit_integrity": {
                "gate_pk": bundle.gate_pk,
                "total_rows": bundle.count,
                "chain_verified": bundle.verified,
            },
            "events_matched_total": matched_total,
            "events_returned": returned_count,
            "events_limit": cap,
            "events_truncated": truncated,
            "violations_count": returned_count,
            "violations": violations,
            "disclaimer": "Technical evidence bundle of automated policy/signal events for operational and compliance documentation (e.g. EU AI Act Art. 53 / TDM opt-out); automated signals are not human-verified legal violations and this report does not constitute legal advice.",
        })
    }

}
