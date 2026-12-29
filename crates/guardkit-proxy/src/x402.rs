//! x402 v2 Facilitator HTTP/HTTPS client (`POST /verify`, `POST /settle`, and `GET /status/{tx}`).
//!
//! Enables real permissionless on-chain USDC settlement (e.g. Base / Solana via Coinbase CDP,
//! Stripe x402, PayAI, or a self-hosted facilitator) with zero merchant private keys inside GuardKit.
//!
//! Splits verification (`verify_payment`) and settlement (`settle_payment`) so callers can
//! authorize protected actions (e.g. MCP OAuth + tool policy + upstream execution) BEFORE moving
//! funds, distinguishes definite rejections from `settlement_pending` and uncertain post-dispatch
//! `/settle` outcomes, and enforces a single end-to-end timeout covering both headers and body.

use std::time::Duration;

use bytes::Bytes;
use guardkit_core::paywall::{
    build_facilitator_request_json, build_facilitator_response_b64,
    build_facilitator_response_from_atomic_b64, canonical_x402_network, PaywallCfg,
    SettlementJournalEntry,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header, Request, Uri};
use hyper_util::client::legacy::Client;

use crate::upstream::UpstreamConnector;

const MAX_FACILITATOR_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct VerifiedExternalPayment {
    pub base_url: String,
    pub req_body: String,
    pub payer_hint: Option<String>,
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct FacilitatorSettlement {
    pub payer: String,
    pub network: String,
    pub transaction: Option<String>,
    pub payment_response_b64: String,
}

/// Typed facilitator failure distinguishing definitely-unsettled errors from `settlement_pending`
/// and uncertain post-dispatch `/settle` errors (where replay claims MUST stay locked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FacilitatorError {
    NotConfigured,
    InvalidPayload(&'static str),
    VerifyTransport,
    VerifyRejected,
    SettleRejected,
    SettlePending {
        transaction: Option<String>,
        network: Option<String>,
        payer: Option<String>,
    },
    SettleUncertain,
}

impl FacilitatorError {
    pub fn as_reason(&self) -> &'static str {
        match self {
            Self::NotConfigured => "facilitator_not_configured",
            Self::InvalidPayload(r) => r,
            Self::VerifyTransport => "facilitator_verify_error",
            Self::VerifyRejected => "facilitator_payment_invalid",
            Self::SettleRejected => "facilitator_settlement_failed",
            Self::SettlePending { .. } => "settlement_pending",
            Self::SettleUncertain => "facilitator_settle_uncertain",
        }
    }

    pub fn is_pending_or_uncertain(&self) -> bool {
        matches!(self, Self::SettlePending { .. } | Self::SettleUncertain)
    }
}

/// Outcome of polling/reconciling a previously recorded `settlement_pending` transaction.
#[derive(Clone, Debug)]
pub enum ReconcileOutcome {
    Confirmed(FacilitatorSettlement),
    StillPending,
    Rejected,
}

enum HttpJsonError {
    Transport,
    ClientStatus,
    ServerStatus,
    InvalidJson,
}

/// Step 1 of x402 v2 external payment: validate payload locally and call `POST /verify`
/// without settling funds.
pub async fn verify_payment(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    raw_sig: &str,
) -> Result<VerifiedExternalPayment, FacilitatorError> {
    let Some(base_url) = cfg
        .facilitator_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(FacilitatorError::NotConfigured);
    };
    let base = base_url.trim_end_matches('/').to_string();
    let req_body = build_facilitator_request_json(cfg, path, amount, raw_sig)
        .map_err(FacilitatorError::InvalidPayload)?;
    let timeout = Duration::from_millis(cfg.facilitator_timeout_ms.max(500));

    let verify_json = request_json(
        client,
        "POST",
        &format!("{base}/verify"),
        cfg.facilitator_auth_bearer.as_deref(),
        Some(&req_body),
        timeout,
    )
    .await
    .map_err(|e| match e {
        HttpJsonError::ClientStatus => FacilitatorError::VerifyRejected,
        HttpJsonError::Transport | HttpJsonError::ServerStatus | HttpJsonError::InvalidJson => {
            FacilitatorError::VerifyTransport
        }
    })?;

    let Some(is_valid) = verify_json.get("isValid").and_then(|v| v.as_bool()) else {
        return Err(FacilitatorError::VerifyTransport);
    };
    if !is_valid {
        return Err(FacilitatorError::VerifyRejected);
    }

    let payer_hint = verify_json
        .get("payer")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(VerifiedExternalPayment {
        base_url: base,
        req_body,
        payer_hint,
        timeout,
    })
}

/// Step 2 of x402 v2 external payment: call `POST /settle` for a previously verified payment.
/// Distinguishes:
/// - `SettlePending`: facilitator returned `errorReason: "settlement_pending"` (or status=pending)
/// - `SettleUncertain`: timeout, transport drop, 5xx, or unreadable response after dispatch
/// - `SettleRejected`: explicit definite rejection before settlement
pub async fn settle_payment(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    verified: &VerifiedExternalPayment,
) -> Result<FacilitatorSettlement, FacilitatorError> {
    let settle_json = request_json(
        client,
        "POST",
        &format!("{}/settle", verified.base_url),
        cfg.facilitator_auth_bearer.as_deref(),
        Some(&verified.req_body),
        verified.timeout,
    )
    .await
    .map_err(|e| match e {
        HttpJsonError::ClientStatus => FacilitatorError::SettleRejected,
        HttpJsonError::Transport | HttpJsonError::ServerStatus | HttpJsonError::InvalidJson => {
            FacilitatorError::SettleUncertain
        }
    })?;

    let settled_opt = settle_json
        .get("success")
        .or_else(|| settle_json.get("settled"))
        .and_then(|v| v.as_bool());

    let tx_hash = settle_json
        .get("transaction")
        .or_else(|| settle_json.get("txHash"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let network = settle_json
        .get("network")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(canonical_x402_network)
        .unwrap_or_else(|| canonical_x402_network(&cfg.network));
    let payer_opt = settle_json
        .get("payer")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or(verified.payer_hint.as_deref())
        .map(str::to_string);

    match settled_opt {
        Some(true) => {
            let payer = payer_opt.unwrap_or_else(|| "x402-payer".to_string());
            let payment_response_b64 =
                build_facilitator_response_b64(cfg, path, amount, &payer, tx_hash.as_deref());
            Ok(FacilitatorSettlement {
                payer,
                network,
                transaction: tx_hash,
                payment_response_b64,
            })
        }
        Some(false) => {
            if is_pending_reason(&settle_json) {
                return Err(FacilitatorError::SettlePending {
                    transaction: tx_hash,
                    network: Some(network),
                    payer: payer_opt,
                });
            }
            Err(FacilitatorError::SettleRejected)
        }
        None => {
            if is_pending_reason(&settle_json) {
                return Err(FacilitatorError::SettlePending {
                    transaction: tx_hash,
                    network: Some(network),
                    payer: payer_opt,
                });
            }
            // Unrecognized/missing boolean after /settle was dispatched -> treat as uncertain
            Err(FacilitatorError::SettleUncertain)
        }
    }
}

/// Reconcile an existing `settlement_pending` journal entry against the facilitator without
/// re-running `/verify`, `/settle`, or upstream tool execution.
/// Builds `PAYMENT-RESPONSE` strictly from the original agreed terms persisted in `entry`
/// (amount_atomic, asset, network, resource) and verifies returned `transaction`/`network`.
pub async fn reconcile_pending_settlement(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    _path: &str,
    _amount: &str,
    entry: &SettlementJournalEntry,
) -> ReconcileOutcome {
    let Some(base_url) = cfg
        .facilitator_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ReconcileOutcome::StillPending;
    };
    let Some(expected_tx) = entry.transaction.as_deref().filter(|s| !s.is_empty()) else {
        return ReconcileOutcome::StillPending;
    };
    let base = base_url.trim_end_matches('/');
    let timeout = Duration::from_millis(cfg.facilitator_timeout_ms.max(500));

    let res = request_json(
        client,
        "GET",
        &format!("{base}/status/{expected_tx}"),
        cfg.facilitator_auth_bearer.as_deref(),
        None,
        timeout,
    )
    .await;

    let Ok(json) = res else {
        return ReconcileOutcome::StillPending;
    };

    let status_str = json
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let confirmed = json
        .get("success")
        .or_else(|| json.get("settled"))
        .and_then(|v| v.as_bool())
        == Some(true)
        || matches!(status_str.as_deref(), Some("settled" | "confirmed" | "finalized"));

    if confirmed {
        // Verify returned transaction & network match the original pending journal record
        if let Some(ret_tx) = json
            .get("transaction")
            .or_else(|| json.get("txHash"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            if ret_tx != expected_tx {
                return ReconcileOutcome::StillPending;
            }
        }
        let expected_net = entry
            .network
            .as_deref()
            .map(canonical_x402_network)
            .unwrap_or_else(|| canonical_x402_network(&cfg.network));
        if let Some(ret_net) = json
            .get("network")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            if canonical_x402_network(ret_net) != expected_net {
                return ReconcileOutcome::StillPending;
            }
        }

        let payer = json
            .get("payer")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| entry.payer.clone())
            .unwrap_or_else(|| "x402-payer".to_string());
        let asset = entry.asset.as_deref().unwrap_or(&cfg.asset);
        let payment_response_b64 = build_facilitator_response_from_atomic_b64(
            &expected_net,
            asset,
            &entry.resource,
            &entry.amount_atomic,
            &payer,
            Some(expected_tx),
        );
        return ReconcileOutcome::Confirmed(FacilitatorSettlement {
            payer,
            network: expected_net,
            transaction: Some(expected_tx.to_string()),
            payment_response_b64,
        });
    }

    if is_pending_reason(&json) {
        return ReconcileOutcome::StillPending;
    }

    let explicitly_failed = matches!(
        status_str.as_deref(),
        Some("failed" | "rejected" | "reverted" | "expired")
    ) || json.get("success").and_then(|v| v.as_bool()) == Some(false)
        || json.get("failed").and_then(|v| v.as_bool()) == Some(true);
    if explicitly_failed {
        ReconcileOutcome::Rejected
    } else {
        ReconcileOutcome::StillPending
    }
}

/// Verify and immediately settle an x402 `PAYMENT-SIGNATURE` header (used for top-up & non-MCP
/// direct settlement flows).
pub async fn verify_and_settle(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    raw_sig: &str,
) -> Result<FacilitatorSettlement, FacilitatorError> {
    let verified = verify_payment(client, cfg, path, amount, raw_sig).await?;
    settle_payment(client, cfg, path, amount, &verified).await
}

fn is_pending_reason(v: &serde_json::Value) -> bool {
    for key in ["errorReason", "reason", "status", "error"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
            let low = s.to_ascii_lowercase();
            if low == "pending" || low.contains("settlement_pending") || low.contains("pending") {
                return true;
            }
        }
    }
    false
}

/// Execute an HTTP JSON call against the facilitator with ONE end-to-end timeout covering
/// connection, headers, AND full response body download (preventing slow-body hangs).
async fn request_json(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    method: &str,
    url: &str,
    bearer: Option<&str>,
    body: Option<&str>,
    timeout: Duration,
) -> Result<serde_json::Value, HttpJsonError> {
    let uri: Uri = url.parse().map_err(|_| HttpJsonError::Transport)?;
    let mut rb = Request::builder()
        .method(method)
        .uri(uri.clone())
        .header(header::ACCEPT, "application/json");
    if body.is_some() {
        rb = rb.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(auth) = uri.authority() {
        rb = rb.header(header::HOST, auth.as_str());
    }
    if let Some(tok) = bearer.map(str::trim).filter(|s| !s.is_empty()) {
        rb = rb.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = rb
        .body(Full::new(Bytes::from(body.unwrap_or("").to_string())))
        .map_err(|_| HttpJsonError::Transport)?;

    let fut = async move {
        let res = client
            .request(req)
            .await
            .map_err(|_| HttpJsonError::Transport)?;

        let status = res.status();
        if status.is_client_error() {
            return Err(HttpJsonError::ClientStatus);
        }
        if !status.is_success() {
            return Err(HttpJsonError::ServerStatus);
        }
        let bytes = Limited::new(res.into_body(), MAX_FACILITATOR_BODY_BYTES)
            .collect()
            .await
            .map_err(|_| HttpJsonError::Transport)?
            .to_bytes();
        serde_json::from_slice(&bytes).map_err(|_| HttpJsonError::InvalidJson)
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| HttpJsonError::Transport)?
}
