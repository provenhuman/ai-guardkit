//! Unified HTTP 402 / x402 v2 paywall evaluation shared across Web Bot Auth, AI purpose
//! policies, and risk-score paywall triggers (with zero double-counting for external facilitators).

use std::collections::HashMap;

use hyper::{header, Response, StatusCode};

use super::{full_body, Handler, ProxyBody};

pub(crate) enum PaywallDecision {
    Allow {
        payer: Option<String>,
        payment_response_b64: Option<String>,
    },
    Challenge(Response<ProxyBody>),
}

/// Evaluate paywall admission in one canonical path:
/// 1) Free paths & prepaid operator/session credits (without false failure metrics)
/// 2) External x402 v2 facilitator (`POST /verify` + `POST /settle`) when configured and header present
/// 3) Self-hosted HMAC-SHA256 `PAYMENT-SIGNATURE` receipt fallback
/// 4) Emit HTTP 402 challenge & record single `paywall_challenged` metric/audit row on failure
pub(crate) async fn evaluate_paywall(
    h: &Handler,
    cfg: &guardkit_core::Config,
    norm_path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    sid: &str,
    verified_wba_operator: Option<&str>,
) -> PaywallDecision {
    // 1) Free paths & prepaid credits first (never logs a false rejection)
    if let Some(outcome) = h
        .core
        .check_paywall_prepaid(norm_path, method, sid, verified_wba_operator)
    {
        return match outcome {
            guardkit_core::paywall::PaywallOutcome::Free => PaywallDecision::Allow {
                payer: None,
                payment_response_b64: None,
            },
            guardkit_core::paywall::PaywallOutcome::Paid {
                payer,
                payment_response_b64,
                ..
            } => PaywallDecision::Allow {
                payer: Some(payer),
                payment_response_b64: Some(payment_response_b64),
            },
            guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                PaywallDecision::Challenge(build_402_response(&cfg.paywall, norm_path, reason))
            }
        };
    }

    // 2) If external x402 facilitator is configured & payment header is present, settle externally first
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
                return PaywallDecision::Challenge(build_402_response(
                    &cfg.paywall,
                    norm_path,
                    "payment_replay",
                ));
            };
            match crate::x402::verify_and_settle(
                &h.buffered_client,
                &cfg.paywall,
                norm_path,
                &cfg.paywall.price_usd,
                raw_sig,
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
                    return PaywallDecision::Allow {
                        payer: Some(s.payer),
                        payment_response_b64: Some(s.payment_response_b64),
                    };
                }
                Err(fac_err) => {
                    if matches!(
                        fac_err,
                        "facilitator_verify_error" | "facilitator_settle_error"
                    ) {
                        h.core.lock_paywall().release_external_payment(&claim_key);
                    }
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
                        return PaywallDecision::Allow {
                            payer: Some(payer),
                            payment_response_b64: Some(payment_response_b64),
                        };
                    }
                    h.core.record_paywall_challenged(
                        norm_path,
                        method,
                        sid,
                        verified_wba_operator,
                        fac_err,
                    );
                    return PaywallDecision::Challenge(build_402_response(
                        &cfg.paywall,
                        norm_path,
                        fac_err,
                    ));
                }
            }
        }
    }

    // 3) Self-hosted receipt / missing header path
    match h
        .core
        .check_paywall(norm_path, method, headers, sid, verified_wba_operator)
    {
        guardkit_core::paywall::PaywallOutcome::Free => PaywallDecision::Allow {
            payer: None,
            payment_response_b64: None,
        },
        guardkit_core::paywall::PaywallOutcome::Paid {
            payer,
            payment_response_b64,
            ..
        } => PaywallDecision::Allow {
            payer: Some(payer),
            payment_response_b64: Some(payment_response_b64),
        },
        guardkit_core::paywall::PaywallOutcome::Required { reason } => {
            PaywallDecision::Challenge(build_402_response(&cfg.paywall, norm_path, reason))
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
