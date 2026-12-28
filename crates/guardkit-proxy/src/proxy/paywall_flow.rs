//! Unified HTTP 402 / x402 v2 paywall evaluation shared across Web Bot Auth, AI purpose
//! policies, MCP `tools/call`, and risk-score paywall triggers.
//!
//! Splits payment into two phases:
//! 1. `authorize_paywall`: checks free paths, peeks prepaid credits (without deducting), or
//!    runs external facilitator `POST /verify` (without settling).
//! 2. `finalize_authorized_paywall`: deducts 1 prepaid credit or runs external `POST /settle`,
//!    locking anti-replay claims permanently on uncertain `/settle` failures so retries cannot
//!    double-settle.

use std::collections::HashMap;

use hyper::{header, Response, StatusCode};

use super::{full_body, Handler, ProxyBody};
use crate::x402::{FacilitatorError, VerifiedExternalPayment};

pub(crate) enum PaywallDecision {
    Allow {
        payer: Option<String>,
        payment_response_b64: Option<String>,
    },
    Challenge(Response<ProxyBody>),
}

pub(crate) enum AuthorizedPayment {
    Free,
    PrepaidPending {
        payer: String,
    },
    LocalReceipt {
        payer: String,
        payment_response_b64: String,
    },
    ExternalPending {
        claim_key: String,
        verified: VerifiedExternalPayment,
        amount_decimal: String,
    },
}

impl AuthorizedPayment {
    pub(crate) fn payer_hint(&self) -> Option<&str> {
        match self {
            Self::Free => None,
            Self::PrepaidPending { payer } | Self::LocalReceipt { payer, .. } => Some(payer.as_str()),
            Self::ExternalPending { verified, .. } => verified.payer_hint.as_deref(),
        }
    }
}

pub(crate) enum AuthorizePaywallOutcome {
    Authorized(AuthorizedPayment),
    Challenge(Response<ProxyBody>),
}

/// Phase 1: Authorize payment without deducting prepaid credits or dispatching `/settle`.
pub(crate) async fn authorize_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    verified_wba_operator: Option<&str>,
) -> AuthorizePaywallOutcome {
    // 1) Free paths & prepaid credits (peek only, no deduction yet)
    {
        let pw = h.core.lock_paywall();
        if pw.is_path_free(&cfg.paywall, norm_path) {
            return AuthorizePaywallOutcome::Authorized(AuthorizedPayment::Free);
        }
        if let Some(payer) = pw.peek_prepaid_payer(verified_wba_operator, Some(sid)) {
            return AuthorizePaywallOutcome::Authorized(AuthorizedPayment::PrepaidPending { payer });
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
                    return AuthorizePaywallOutcome::Authorized(
                        AuthorizedPayment::ExternalPending {
                            claim_key,
                            verified,
                            amount_decimal: cfg.paywall.price_usd.clone(),
                        },
                    );
                }
                Err(fac_err) => {
                    // /settle was never dispatched -> safe to release replay claim
                    h.core.lock_paywall().release_external_payment(&claim_key);

                    // Fallback: allow self-hosted HMAC receipt if a local admin issued one
                    if let guardkit_core::paywall::PaywallOutcome::Paid {
                        payer,
                        payment_response_b64,
                        ..
                    } = h
                        .core
                        .lock_paywall()
                        .check_payment_with_sid(&cfg.paywall, norm_path, headers, None, None)
                    {
                        h.core.record_external_paywall_settlement(
                            norm_path,
                            method,
                            sid,
                            &payer,
                            Some("signed_receipt"),
                        );
                        return AuthorizePaywallOutcome::Authorized(
                            AuthorizedPayment::LocalReceipt {
                                payer,
                                payment_response_b64,
                            },
                        );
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

    // 3) Self-hosted HMAC receipt / missing header path
    match h
        .core
        .check_paywall(norm_path, method, headers, sid, verified_wba_operator)
    {
        guardkit_core::paywall::PaywallOutcome::Free => {
            AuthorizePaywallOutcome::Authorized(AuthorizedPayment::Free)
        }
        guardkit_core::paywall::PaywallOutcome::Paid {
            payer,
            payment_response_b64,
            ..
        } => AuthorizePaywallOutcome::Authorized(AuthorizedPayment::LocalReceipt {
            payer,
            payment_response_b64,
        }),
        guardkit_core::paywall::PaywallOutcome::Required { reason } => {
            AuthorizePaywallOutcome::Challenge(build_402_response(&cfg.paywall, norm_path, reason))
        }
    }
}

/// Phase 2: Finalize an authorized payment (deduct prepaid credit or dispatch `POST /settle`).
/// On `FacilitatorError::SettleUncertain`, locks the replay claim permanently (`>= 24h`) and
/// returns `502 Bad Gateway` so retries cannot trigger double settlement.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_authorized_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    sid: &str,
    verified_wba_operator: Option<&str>,
    auth: AuthorizedPayment,
) -> Result<(Option<String>, Option<String>), Response<ProxyBody>> {
    match auth {
        AuthorizedPayment::Free => Ok((None, None)),
        AuthorizedPayment::LocalReceipt {
            payer,
            payment_response_b64,
        } => Ok((Some(payer), Some(payment_response_b64))),
        AuthorizedPayment::PrepaidPending { payer } => {
            let outcome = h
                .core
                .lock_paywall()
                .consume_prepaid_credit(&cfg.paywall, &payer, norm_path);
            match outcome {
                Some(guardkit_core::paywall::PaywallOutcome::Paid {
                    payer,
                    payment_response_b64,
                    ..
                }) => {
                    h.core.record_external_paywall_settlement(
                        norm_path,
                        method,
                        sid,
                        &payer,
                        Some("prepaid_credits"),
                    );
                    Ok((Some(payer), Some(payment_response_b64)))
                }
                _ => {
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        "payment_required",
                    );
                    Err(build_402_response(
                        &cfg.paywall,
                        norm_path,
                        "payment_required",
                    ))
                }
            }
        }
        AuthorizedPayment::ExternalPending {
            claim_key,
            verified,
            amount_decimal,
        } => match crate::x402::settle_payment(
            &h.buffered_client,
            &cfg.paywall,
            norm_path,
            &amount_decimal,
            &verified,
        )
        .await
        {
            Ok(s) => {
                h.core.record_external_paywall_settlement(
                    norm_path,
                    method,
                    sid,
                    &s.payer,
                    s.transaction.as_deref(),
                );
                Ok((Some(s.payer), Some(s.payment_response_b64)))
            }
            Err(fac_err) => {
                let reason = fac_err.as_reason();
                if fac_err == FacilitatorError::SettleUncertain {
                    // NEVER release claim after uncertain /settle!
                    h.core
                        .lock_paywall()
                        .mark_external_payment_uncertain(&claim_key, 86_400);
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        reason,
                    );
                    Err(build_uncertain_settlement_response(norm_path))
                } else {
                    h.core.lock_paywall().release_external_payment(&claim_key);
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        reason,
                    );
                    Err(build_402_response(&cfg.paywall, norm_path, reason))
                }
            }
        },
    }
}

/// Abort a verified-but-unsettled payment when upstream execution fails before `/settle`.
pub(crate) fn abort_authorized_paywall(h: &Handler, auth: AuthorizedPayment) {
    if let AuthorizedPayment::ExternalPending { claim_key, .. } = auth {
        h.core.lock_paywall().release_external_payment(&claim_key);
    }
}

/// Single-step paywall evaluation for standard HTTP routes (runs `authorize_paywall` +
/// `finalize_authorized_paywall` with uncertain-settle claim locking).
pub(crate) async fn evaluate_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    verified_wba_operator: Option<&str>,
) -> PaywallDecision {
    match authorize_paywall(h, cfg, norm_path, method, headers, sid, verified_wba_operator).await {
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
            )
            .await
            {
                Ok((payer, payment_response_b64)) => PaywallDecision::Allow {
                    payer,
                    payment_response_b64,
                },
                Err(r) => PaywallDecision::Challenge(r),
            }
        }
    }
}

pub(crate) fn build_402_response(
    cfg: &guardkit_core::paywall::PaywallCfg,
    norm_path: &str,
    reason: &str,
) -> Response<ProxyBody> {
    let ch = guardkit_core::paywall::build_challenge(cfg, norm_path, reason);
    Response::builder()
        .status(StatusCode::PAYMENT_REQUIRED)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("payment-required", ch.payment_required_b64)
        .header("crawler-price", ch.crawler_price)
        .body(full_body(ch.body_json))
        .unwrap()
}

pub(crate) fn build_uncertain_settlement_response(norm_path: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": "facilitator_settle_uncertain",
        "resource": norm_path,
        "message": "Facilitator settlement outcome is uncertain; payment claim remains locked to prevent duplicate settlement.",
    })
    .to_string();
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-guard-reason", "facilitator_settle_uncertain")
        .body(full_body(body))
        .unwrap()
}
