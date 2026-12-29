//! Unified HTTP 402 / x402 v2 paywall evaluation shared across Web Bot Auth, AI purpose
//! policies, MCP `tools/call`, and risk-score paywall triggers.
//!
//! Splits payment into two phases with RAII drop-safety:
//! 1. `authorize_paywall`: checks free paths, atomically reserves 1 prepaid credit (preventing
//!    parallel double-execution), reserves a local HMAC receipt without permanently consuming it,
//!    or runs external facilitator `POST /verify` (without settling).
//! 2. `finalize_authorized_paywall`: commits the reservation or dispatches external `POST /settle`,
//!    persisting `pending` / `uncertain` / `settled` records in the durable settlement journal so
//!    retries and process restarts never cause double execution or double settlement.

use std::collections::HashMap;

use guardkit_core::paywall::{
    decimal_to_atomic_units, external_claim_key, PaymentStatus, ReservedLocalReceipt,
    SettlementJournalEntry, SettlementJournalStatus,
};
use guardkit_core::{now_s, GuardCore};
use hyper::{header, Response, StatusCode};

use super::{full_body, plain_response, Handler, ProxyBody};
use crate::x402::{FacilitatorError, ReconcileOutcome, VerifiedExternalPayment};

pub(crate) enum PaywallDecision {
    Allow {
        payer: Option<String>,
        payment_method: Option<&'static str>,
        payment_response_b64: Option<String>,
    },
    Challenge(Response<ProxyBody>),
}

/// Drop-safe payment authorization handle: if an async task is cancelled/dropped before
/// `finalize_authorized_paywall` or `abort_authorized_paywall`, any in-flight prepaid credit
/// reservation, local receipt nonce, or `/verify`-only claim is automatically released.
pub(crate) struct AuthorizedPayment {
    core: GuardCore,
    inner: AuthorizedPaymentInner,
    disarmed: bool,
}

enum AuthorizedPaymentInner {
    Free,
    PrepaidReserved {
        payer: String,
    },
    RedisPrepaidReserved {
        payer: String,
        ledger: crate::redis_sync::RedisCreditLedger,
    },
    LocalReceiptReserved {
        receipt: ReservedLocalReceipt,
    },
    ExternalPending {
        claim_key: String,
        verified: Box<VerifiedExternalPayment>,
        amount_decimal: String,
        intent_hash: String,
    },
}

impl Drop for AuthorizedPayment {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        match &self.inner {
            AuthorizedPaymentInner::Free => {}
            AuthorizedPaymentInner::PrepaidReserved { payer } => {
                self.core.lock_paywall().refund_prepaid_reservation(payer);
            }
            AuthorizedPaymentInner::RedisPrepaidReserved { payer, ledger } => {
                let l = ledger.clone();
                let p = payer.clone();
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        if let Err(e) = l.refund_reservation(&p).await {
                            eprintln!("warning: redis prepaid credit refund failed for '{p}': {e}");
                        }
                    });
                }
            }
            AuthorizedPaymentInner::LocalReceiptReserved { receipt } => {
                self.core.lock_paywall().release_local_receipt(receipt);
            }
            AuthorizedPaymentInner::ExternalPending { claim_key, .. } => {
                self.core.lock_paywall().release_external_payment(claim_key);
            }
        }
    }
}

impl AuthorizedPayment {
    /// Upstream `X-Guard-Payment` value reflecting pre-settlement state honestly
    /// (`reserved:<payer>` or `authorized:<payer>`, NEVER `paid:<payer>` before settlement!).
    pub(crate) fn upstream_payment_header(&self) -> Option<(String, PaymentStatus, &'static str)> {
        match &self.inner {
            AuthorizedPaymentInner::Free => None,
            AuthorizedPaymentInner::PrepaidReserved { payer }
            | AuthorizedPaymentInner::RedisPrepaidReserved { payer, .. } => Some((
                format!("reserved:{payer}"),
                PaymentStatus::Reserved,
                "prepaid_credits",
            )),
            AuthorizedPaymentInner::LocalReceiptReserved { receipt } => Some((
                format!("authorized:{}", receipt.payer),
                PaymentStatus::Authorized,
                "signed_receipt",
            )),
            AuthorizedPaymentInner::ExternalPending { verified, .. } => {
                let p = verified.payer_hint.as_deref().unwrap_or("x402-payer");
                Some((
                    format!("authorized:{p}"),
                    PaymentStatus::Authorized,
                    "x402_facilitator",
                ))
            }
        }
    }

    pub(crate) fn abort(mut self) {
        // Let Drop release the reservation/claim cleanly
        self.disarmed = false;
        drop(self);
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum AuthorizePaywallOutcome {
    Authorized(AuthorizedPayment),
    Challenge(Response<ProxyBody>),
}

/// Outcome of inspecting an existing durable `settlement_journal` entry before running upstream.
pub(crate) enum JournalReplayOutcome {
    /// No prior journal record exists for this signature; proceed normally.
    Proceed,
    /// Pending settlement was reconciled and confirmed — return cached result / response immediately!
    ConfirmedCached {
        payer: String,
        payment_response_b64: String,
        cached_body: Option<String>,
        cached_content_type: Option<String>,
        persist_status: &'static str,
    },
    /// Return an immediate HTTP response (`202 Pending`, `402 Replay`, `402 Rejected`, etc.).
    Immediate(Response<ProxyBody>),
}

/// Finalization result for an authorized payment after execution succeeds.
pub(crate) enum FinalizePaywallOutcome {
    Settled {
        payer: Option<String>,
        method: Option<&'static str>,
        payment_response_b64: Option<String>,
        persist_status: &'static str,
    },
    /// Facilitator returned `settlement_pending` — caller must persist cached result and return `202`.
    Pending(Response<ProxyBody>),
    /// Uncertain post-dispatch `/settle` failure — claim remains locked (`>=24h`), returns `502`.
    Uncertain(Response<ProxyBody>),
    /// Explicit rejection before transfer — returns `402`.
    Rejected(Response<ProxyBody>),
}

pub(crate) fn flush_state_with_status(core: &GuardCore, context: &str) -> (bool, &'static str, Option<String>) {
    match core.flush_state_if_configured() {
        Ok(true) => (true, "persisted", None),
        Ok(false) => (false, "not_configured", None),
        Err(e) => {
            eprintln!("warning: state flush failed during {context}: {e}");
            (false, "error", Some(e.to_string()))
        }
    }
}

/// Check the durable `settlement_journal` for an existing external `PAYMENT-SIGNATURE` BEFORE
/// running `/verify` or upstream tool execution.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_settlement_journal_retry(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    intent_hash: &str,
    amount_decimal: &str,
) -> JournalReplayOutcome {
    if cfg.paywall.facilitator_url.is_none() {
        return JournalReplayOutcome::Proceed;
    }
    let Some(raw_sig) = guardkit_core::paywall::extract_payment_signature(headers) else {
        return JournalReplayOutcome::Proceed;
    };
    let claim_key = external_claim_key(raw_sig);
    let Some(entry) = h.core.lock_paywall().get_settlement_journal(&claim_key) else {
        return JournalReplayOutcome::Proceed;
    };

    // Never allow re-using a signature for a different operation / MCP tool
    if entry.intent_hash != intent_hash {
        h.core
            .record_paywall_challenged(norm_path, method, sid, None, "payment_replay");
        return JournalReplayOutcome::Immediate(build_402_response(
            &cfg.paywall,
            norm_path,
            "payment_replay",
        ));
    }

    match entry.status {
        SettlementJournalStatus::Pending => {
            match crate::x402::reconcile_pending_settlement(
                &h.buffered_client,
                &cfg.paywall,
                norm_path,
                amount_decimal,
                &entry,
            )
            .await
            {
                ReconcileOutcome::Confirmed(s) => {
                    // Atomic CAS: only ONE concurrent confirmation wins Pending -> Settled!
                    let cas = h.core.lock_paywall().try_confirm_pending_settlement(
                        &claim_key,
                        s.payer.clone(),
                        s.network.clone(),
                        s.transaction.clone(),
                        s.payment_response_b64.clone(),
                        None,
                    );
                    let Some((cached_body, cached_ct, _)) = cas else {
                        // Another concurrent request already confirmed and delivered this result!
                        h.core.record_paywall_challenged(
                            norm_path,
                            method,
                            sid,
                            None,
                            "payment_replay",
                        );
                        return JournalReplayOutcome::Immediate(build_402_response(
                            &cfg.paywall,
                            norm_path,
                            "payment_replay",
                        ));
                    };
                    let (_, persist_status, persist_error) =
                        flush_state_with_status(&h.core, "pending_settlement_confirm");
                    if persist_status == "error" {
                        // Fail-closed for single-delivery guarantee when --state-file is configured:
                        // revert in-memory Pending state (keeping cached payload intact) and return 503
                        // without leaking the payload, so retry after storage recovery or restart
                        // completes durable confirmation and delivers strictly once.
                        h.core.lock_paywall().revert_pending_confirmation(
                            &claim_key,
                            cached_body,
                            cached_ct,
                            None,
                        );
                        return JournalReplayOutcome::Immediate(
                            build_persist_failure_retry_response(
                                norm_path,
                                s.transaction.as_deref(),
                                persist_error.as_deref(),
                            ),
                        );
                    }
                    h.core.record_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        &s.payer,
                        "x402_facilitator",
                        s.transaction.as_deref(),
                    );
                    JournalReplayOutcome::ConfirmedCached {
                        payer: s.payer,
                        payment_response_b64: s.payment_response_b64,
                        cached_body,
                        cached_content_type: cached_ct,
                        persist_status,
                    }
                }
                ReconcileOutcome::StillPending => {
                    JournalReplayOutcome::Immediate(build_pending_settlement_response(
                        norm_path,
                        entry.transaction.as_deref(),
                        entry.network.as_deref(),
                        None,
                    ))
                }
                ReconcileOutcome::Rejected => {
                    if h.core
                        .lock_paywall()
                        .try_reject_pending_settlement(&claim_key)
                    {
                        let _ = flush_state_with_status(&h.core, "pending_settlement_reject");
                    }
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        None,
                        "facilitator_settlement_failed",
                    );
                    JournalReplayOutcome::Immediate(build_402_response(
                        &cfg.paywall,
                        norm_path,
                        "facilitator_settlement_failed",
                    ))
                }
            }
        }
        SettlementJournalStatus::Uncertain | SettlementJournalStatus::Settled => {
            h.core
                .record_paywall_challenged(norm_path, method, sid, None, "payment_replay");
            JournalReplayOutcome::Immediate(build_402_response(
                &cfg.paywall,
                norm_path,
                "payment_replay",
            ))
        }
        SettlementJournalStatus::Rejected => JournalReplayOutcome::Proceed,
    }
}

/// Phase 1: Authorize payment atomically (reserves 1 prepaid credit, reserves local HMAC nonce,
/// or verifies external x402 payment via `/verify` WITHOUT settling).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    verified_wba_operator: Option<&str>,
    intent_hash: &str,
) -> AuthorizePaywallOutcome {
    // 1) Free paths & atomic prepaid credit reservation (prevents concurrent double-execution!)
    {
        let mut pw = h.core.lock_paywall();
        if pw.is_path_free(&cfg.paywall, norm_path) {
            return AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
                core: h.core.clone(),
                inner: AuthorizedPaymentInner::Free,
                disarmed: true,
            });
        }
        if h.redis_credits.is_none() {
            if let Some(payer) = pw.reserve_prepaid_credit(verified_wba_operator, Some(sid)) {
                return AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
                    core: h.core.clone(),
                    inner: AuthorizedPaymentInner::PrepaidReserved { payer },
                    disarmed: false,
                });
            }
        }
    }
    if let Some(ref ledger) = h.redis_credits {
        for candidate in [verified_wba_operator, Some(sid)].into_iter().flatten() {
            match ledger.reserve_credit(candidate).await {
                Ok(true) => {
                    return AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
                        core: h.core.clone(),
                        inner: AuthorizedPaymentInner::RedisPrepaidReserved {
                            payer: candidate.to_string(),
                            ledger: ledger.clone(),
                        },
                        disarmed: false,
                    });
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!("warning: redis atomic credit reserve failed for '{candidate}': {e}");
                    break;
                }
            }
        }
    }

    // 2) External x402 v2 facilitator: claim replay key + POST /verify only (no /settle yet)
    if cfg.paywall.facilitator_url.is_some() {
        if let Some(raw_sig) = guardkit_core::paywall::extract_payment_signature(headers) {
            let claim = h.core.lock_paywall().claim_external_payment(raw_sig, 3600);
            let Some(claim_key) = claim else {
                h.core.record_paywall_challenged(
                    norm_path,
                    method,
                    sid,
                    verified_wba_operator,
                    "payment_replay",
                );
                return AuthorizePaywallOutcome::Challenge(build_402_response(
                    &cfg.paywall,
                    norm_path,
                    "payment_replay",
                ));
            };
            match crate::x402::verify_payment(
                &h.buffered_client,
                &cfg.paywall,
                norm_path,
                &cfg.paywall.price_usd,
                raw_sig,
            )
            .await
            {
                Ok(verified) => {
                    return AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
                        core: h.core.clone(),
                        inner: AuthorizedPaymentInner::ExternalPending {
                            claim_key,
                            verified: Box::new(verified),
                            amount_decimal: cfg.paywall.price_usd.clone(),
                            intent_hash: intent_hash.to_string(),
                        },
                        disarmed: false,
                    });
                }
                Err(fac_err) => {
                    // /settle was never dispatched -> safe to release replay claim
                    h.core.lock_paywall().release_external_payment(&claim_key);

                    // Fallback: allow self-hosted base64url HMAC receipt if a local admin issued one
                    if let Ok(reserved) = h
                        .core
                        .lock_paywall()
                        .reserve_local_receipt(&cfg.paywall, norm_path, headers)
                    {
                        return AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
                            core: h.core.clone(),
                            inner: AuthorizedPaymentInner::LocalReceiptReserved {
                                receipt: reserved,
                            },
                            disarmed: false,
                        });
                    }
                    let reason = fac_err.as_reason();
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        reason,
                    );
                    return AuthorizePaywallOutcome::Challenge(build_402_response(
                        &cfg.paywall,
                        norm_path,
                        reason,
                    ));
                }
            }
        }
    }

    // 3) Self-hosted HMAC receipt reservation / missing header path
    match h
        .core
        .lock_paywall()
        .reserve_local_receipt(&cfg.paywall, norm_path, headers)
    {
        Ok(reserved) => AuthorizePaywallOutcome::Authorized(AuthorizedPayment {
            core: h.core.clone(),
            inner: AuthorizedPaymentInner::LocalReceiptReserved { receipt: reserved },
            disarmed: false,
        }),
        Err(reason) => {
            h.core.record_paywall_challenged(
                norm_path,
                method,
                sid,
                verified_wba_operator,
                reason,
            );
            AuthorizePaywallOutcome::Challenge(build_402_response(&cfg.paywall, norm_path, reason))
        }
    }
}

/// Phase 2: Finalize an authorized payment after execution succeeds.
/// `cached_result` optionally stores the confirmed upstream response body + content-type so
/// `settlement_pending` retries can deliver the result once confirmed without re-running upstream.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_authorized_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    sid: &str,
    verified_wba_operator: Option<&str>,
    mut auth: AuthorizedPayment,
    cached_result: Option<(String, Option<String>)>,
) -> FinalizePaywallOutcome {
    auth.disarmed = true;
    match &auth.inner {
        AuthorizedPaymentInner::Free => FinalizePaywallOutcome::Settled {
            payer: None,
            method: None,
            payment_response_b64: None,
            persist_status: "not_applicable",
        },
        AuthorizedPaymentInner::PrepaidReserved { payer } => {
            let outcome = h
                .core
                .lock_paywall()
                .commit_prepaid_reservation(&cfg.paywall, payer, norm_path);
            match outcome {
                guardkit_core::paywall::PaywallOutcome::Paid {
                    payer,
                    settled_via,
                    payment_response_b64,
                } => {
                    h.core.record_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        &payer,
                        settled_via,
                        None,
                    );
                    FinalizePaywallOutcome::Settled {
                        payer: Some(payer),
                        method: Some(settled_via),
                        payment_response_b64: Some(payment_response_b64),
                        persist_status: "deferred_poll",
                    }
                }
                _ => FinalizePaywallOutcome::Rejected(build_402_response(
                    &cfg.paywall,
                    norm_path,
                    "payment_required",
                )),
            }
        }
        AuthorizedPaymentInner::RedisPrepaidReserved { payer, ledger } => {
            match ledger.commit_reservation(payer).await {
                Ok(true) => {
                    let remaining = ledger.balance_of(payer).await.unwrap_or(0);
                    let resp_json = serde_json::json!({
                        "x402Version": 2,
                        "success": true,
                        "settled": true,
                        "method": "prepaid_credits",
                        "payer": payer,
                        "remainingCredits": remaining,
                        "resource": norm_path,
                    })
                    .to_string();
                    let payment_response_b64 =
                        guardkit_core::web_bot_auth::base64_std_encode(resp_json.as_bytes());
                    h.core.record_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        payer,
                        "prepaid_credits",
                        None,
                    );
                    FinalizePaywallOutcome::Settled {
                        payer: Some(payer.clone()),
                        method: Some("prepaid_credits"),
                        payment_response_b64: Some(payment_response_b64),
                        persist_status: "redis_atomic",
                    }
                }
                Ok(false) | Err(_) => FinalizePaywallOutcome::Rejected(build_402_response(
                    &cfg.paywall,
                    norm_path,
                    "payment_required",
                )),
            }
        }
        AuthorizedPaymentInner::LocalReceiptReserved { receipt } => {
            let outcome = h
                .core
                .lock_paywall()
                .commit_local_receipt(&cfg.paywall, norm_path, receipt);
            match outcome {
                guardkit_core::paywall::PaywallOutcome::Paid {
                    payer,
                    settled_via,
                    payment_response_b64,
                } => {
                    h.core.record_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        &payer,
                        settled_via,
                        Some(&receipt.nonce),
                    );
                    FinalizePaywallOutcome::Settled {
                        payer: Some(payer),
                        method: Some(settled_via),
                        payment_response_b64: Some(payment_response_b64),
                        persist_status: "deferred_poll",
                    }
                }
                _ => FinalizePaywallOutcome::Rejected(build_402_response(
                    &cfg.paywall,
                    norm_path,
                    "payment_required",
                )),
            }
        }
        AuthorizedPaymentInner::ExternalPending {
            claim_key,
            verified,
            amount_decimal,
            intent_hash,
        } => {
            let amount_atomic =
                decimal_to_atomic_units(amount_decimal, cfg.paywall.asset_decimals)
                    .unwrap_or_else(|_| amount_decimal.clone());
            let resource_url =
                guardkit_core::paywall::canonical_resource_url(&cfg.paywall, norm_path);
            match crate::x402::settle_payment(
                &h.buffered_client,
                &cfg.paywall,
                norm_path,
                amount_decimal,
                verified,
            )
            .await
            {
                Ok(s) => {
                    let now = now_s();
                    h.core
                        .lock_paywall()
                        .upsert_settlement_journal(SettlementJournalEntry {
                            claim_key: claim_key.clone(),
                            status: SettlementJournalStatus::Settled,
                            intent_hash: intent_hash.clone(),
                            resource: resource_url,
                            amount_atomic,
                            asset: Some(cfg.paywall.asset.clone()),
                            payer: Some(s.payer.clone()),
                            network: Some(s.network.clone()),
                            transaction: s.transaction.clone(),
                            payment_response_b64: Some(s.payment_response_b64.clone()),
                            cached_result_body: None,
                            cached_result_content_type: None,
                            topup_sid: None,
                            topup_credits: None,
                            delivered: true,
                            created_s: now,
                            updated_s: now,
                            expires_s: now.saturating_add(86_400),
                        });
                    h.core.record_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        &s.payer,
                        "x402_facilitator",
                        s.transaction.as_deref(),
                    );
                    let (_, persist_status, _) =
                        flush_state_with_status(&h.core, "external_settlement_settled");
                    FinalizePaywallOutcome::Settled {
                        payer: Some(s.payer),
                        method: Some("x402_facilitator"),
                        payment_response_b64: Some(s.payment_response_b64),
                        persist_status,
                    }
                }
                Err(FacilitatorError::SettlePending {
                    transaction,
                    network,
                    payer,
                }) => {
                    let now = now_s();
                    let (cached_body, cached_ct) = match cached_result {
                        Some((b, ct)) => (Some(b), ct),
                        None => (None, None),
                    };
                    h.core
                        .lock_paywall()
                        .upsert_settlement_journal(SettlementJournalEntry {
                            claim_key: claim_key.clone(),
                            status: SettlementJournalStatus::Pending,
                            intent_hash: intent_hash.clone(),
                            resource: resource_url,
                            amount_atomic,
                            asset: Some(cfg.paywall.asset.clone()),
                            payer,
                            network: network.clone(),
                            transaction: transaction.clone(),
                            payment_response_b64: None,
                            cached_result_body: cached_body,
                            cached_result_content_type: cached_ct,
                            topup_sid: None,
                            topup_credits: None,
                            delivered: false,
                            created_s: now,
                            updated_s: now,
                            expires_s: now.saturating_add(86_400),
                        });
                    let persist_info =
                        flush_state_with_status(&h.core, "external_settlement_pending");
                    FinalizePaywallOutcome::Pending(build_pending_settlement_response(
                        norm_path,
                        transaction.as_deref(),
                        network.as_deref(),
                        Some(persist_info),
                    ))
                }
                Err(FacilitatorError::SettleUncertain) => {
                    let now = now_s();
                    h.core
                        .lock_paywall()
                        .upsert_settlement_journal(SettlementJournalEntry {
                            claim_key: claim_key.clone(),
                            status: SettlementJournalStatus::Uncertain,
                            intent_hash: intent_hash.clone(),
                            resource: resource_url,
                            amount_atomic,
                            asset: Some(cfg.paywall.asset.clone()),
                            payer: verified.payer_hint.clone(),
                            network: Some(guardkit_core::paywall::canonical_x402_network(
                                &cfg.paywall.network,
                            )),
                            transaction: None,
                            payment_response_b64: None,
                            cached_result_body: None,
                            cached_result_content_type: None,
                            topup_sid: None,
                            topup_credits: None,
                            delivered: false,
                            created_s: now,
                            updated_s: now,
                            expires_s: now.saturating_add(86_400),
                        });
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        "facilitator_settle_uncertain",
                    );
                    let persist_info =
                        flush_state_with_status(&h.core, "external_settlement_uncertain");
                    FinalizePaywallOutcome::Uncertain(build_uncertain_settlement_response(
                        norm_path,
                        Some(persist_info),
                    ))
                }
                Err(fac_err) => {
                    let reason = fac_err.as_reason();
                    h.core.lock_paywall().release_external_payment(claim_key);
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        reason,
                    );
                    FinalizePaywallOutcome::Rejected(build_402_response(
                        &cfg.paywall,
                        norm_path,
                        reason,
                    ))
                }
            }
        }
    }
}

/// Single-step paywall evaluation for standard HTTP routes (runs journal check + `authorize_paywall`
/// + `finalize_authorized_paywall` with pending/uncertain journal persistence).
pub(crate) async fn evaluate_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    verified_wba_operator: Option<&str>,
) -> PaywallDecision {
    let intent_hash = guardkit_core::paywall::compute_intent_hash(method, norm_path, b"");
    match check_settlement_journal_retry(
        h,
        cfg,
        norm_path,
        method,
        headers,
        sid,
        &intent_hash,
        &cfg.paywall.price_usd,
    )
    .await
    {
        JournalReplayOutcome::Proceed => {}
        JournalReplayOutcome::ConfirmedCached {
            payer,
            payment_response_b64,
            ..
        } => {
            return PaywallDecision::Allow {
                payer: Some(payer),
                payment_method: Some("x402_facilitator"),
                payment_response_b64: Some(payment_response_b64),
            };
        }
        JournalReplayOutcome::Immediate(r) => return PaywallDecision::Challenge(r),
    }

    match authorize_paywall(
        h,
        cfg,
        norm_path,
        method,
        headers,
        sid,
        verified_wba_operator,
        &intent_hash,
    )
    .await
    {
        AuthorizePaywallOutcome::Challenge(r) => PaywallDecision::Challenge(r),
        AuthorizePaywallOutcome::Authorized(auth) => {
            match finalize_authorized_paywall(
                h,
                cfg,
                norm_path,
                method,
                sid,
                verified_wba_operator,
                auth,
                None,
            )
            .await
            {
                FinalizePaywallOutcome::Settled {
                    payer,
                    method: pm,
                    payment_response_b64,
                    ..
                } => PaywallDecision::Allow {
                    payer,
                    payment_method: pm,
                    payment_response_b64,
                },
                FinalizePaywallOutcome::Pending(r)
                | FinalizePaywallOutcome::Uncertain(r)
                | FinalizePaywallOutcome::Rejected(r) => PaywallDecision::Challenge(r),
            }
        }
    }
}

pub(crate) fn build_402_response(
    cfg: &guardkit_core::paywall::PaywallCfg,
    norm_path: &str,
    reason: &str,
) -> Response<ProxyBody> {
    let Ok(ch) = guardkit_core::paywall::try_build_challenge(cfg, norm_path, reason) else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-guard-reason", "invalid_paywall_config")
            .header("x-guard-payment-status", PaymentStatus::Rejected.as_str())
            .body(full_body(
                r#"{"error":"invalid_paywall_config","message":"Paywall price or asset configuration is invalid"}"#,
            ))
            .unwrap();
    };
    Response::builder()
        .status(StatusCode::PAYMENT_REQUIRED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("payment-required", ch.payment_required_b64)
        .header("crawler-price", ch.crawler_price)
        .header("x-guard-payment-status", PaymentStatus::Required.as_str())
        .body(full_body(ch.body_json))
        .unwrap()
}

pub(crate) fn build_pending_settlement_response(
    norm_path: &str,
    transaction: Option<&str>,
    network: Option<&str>,
    persist_info: Option<(bool, &'static str, Option<String>)>,
) -> Response<ProxyBody> {
    let (persisted, persist_status, persist_error) = match persist_info {
        Some(p) => p,
        None => (false, "not_applicable", None),
    };
    let body = serde_json::json!({
        "status": "pending",
        "error": "settlement_pending",
        "resource": norm_path,
        "transaction": transaction,
        "network": network,
        "retryable": true,
        "persisted": persisted,
        "persist_status": persist_status,
        "persist_error": persist_error,
        "message": "Facilitator settlement is pending confirmation; retry the identical request with the same PAYMENT-SIGNATURE to retrieve the result without re-executing or double-settling.",
    })
    .to_string();
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-guard-reason", "settlement_pending")
        .header("x-guard-payment-status", PaymentStatus::Pending.as_str())
        .header("x-guard-persist-status", persist_status)
        .body(full_body(body))
        .unwrap()
}

pub(crate) fn build_uncertain_settlement_response(
    norm_path: &str,
    persist_info: Option<(bool, &'static str, Option<String>)>,
) -> Response<ProxyBody> {
    let (persisted, persist_status, persist_error) = match persist_info {
        Some(p) => p,
        None => (false, "not_applicable", None),
    };
    let body = serde_json::json!({
        "status": "pending",
        "error": "facilitator_settle_uncertain",
        "resource": norm_path,
        "persisted": persisted,
        "persist_status": persist_status,
        "persist_error": persist_error,
        "message": "Facilitator settlement outcome is uncertain; payment claim remains locked to prevent duplicate settlement.",
    })
    .to_string();
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-guard-reason", "facilitator_settle_uncertain")
        .header("x-guard-payment-status", PaymentStatus::Pending.as_str())
        .header("x-guard-persist-status", persist_status)
        .body(full_body(body))
        .unwrap()
}

pub(crate) fn build_persist_failure_retry_response(
    norm_path: &str,
    transaction: Option<&str>,
    persist_error: Option<&str>,
) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "status": "pending",
        "error": "state_persist_failed",
        "resource": norm_path,
        "transaction": transaction,
        "retryable": true,
        "persisted": false,
        "persist_status": "error",
        "persist_error": persist_error,
        "message": "Settlement confirmed by facilitator, but durable state persistence failed; payload withheld until state file is writable. Retry the identical request without re-paying.",
    })
    .to_string();
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-guard-reason", "state_persist_failed")
        .header("x-guard-payment-status", PaymentStatus::Pending.as_str())
        .header("x-guard-persist-status", "error")
        .body(full_body(body))
        .unwrap()
}

pub(crate) fn build_topup_402_or_500(
    cfg: &guardkit_core::paywall::PaywallCfg,
    topup_path: &str,
    reason: &str,
) -> Response<ProxyBody> {
    let Ok(ch) = guardkit_core::paywall::try_build_topup_challenge(cfg, topup_path, reason) else {
        return plain_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid paywall topup configuration",
        );
    };
    Response::builder()
        .status(StatusCode::PAYMENT_REQUIRED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("payment-required", ch.payment_required_b64)
        .header("crawler-price", ch.crawler_price)
        .header("x-guard-payment-status", PaymentStatus::Required.as_str())
        .body(full_body(ch.body_json))
        .unwrap()
}
