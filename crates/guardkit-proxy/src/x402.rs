//! x402 v2 Facilitator HTTP/HTTPS client (`POST /verify` and `POST /settle`).
//!
//! Enables real permissionless on-chain USDC settlement (e.g. Base / Solana via Coinbase CDP,
//! Stripe x402, PayAI, or a self-hosted facilitator) with zero merchant private keys inside GuardKit.
//!
//! Splits verification (`verify_payment`) and settlement (`settle_payment`) so callers can
//! authorize protected actions (e.g. MCP OAuth + tool policy + upstream execution) BEFORE moving
//! funds, and distinguishes pre-settlement failures from uncertain post-dispatch `/settle` failures.

use std::time::Duration;

use bytes::Bytes;
use guardkit_core::paywall::{
    build_facilitator_request_json, build_facilitator_response_b64, PaywallCfg,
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
    pub transaction: Option<String>,
    pub payment_response_b64: String,
}

/// Typed facilitator failure distinguishing definitely-unsettled errors from uncertain post-dispatch
/// `/settle` errors (where funds may already have settled on-chain and replay claims MUST stay locked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacilitatorError {
    NotConfigured,
    InvalidPayload(&'static str),
    VerifyTransport,
    VerifyRejected,
    SettleRejected,
    SettleUncertain,
}

impl FacilitatorError {
    pub fn as_reason(self) -> &'static str {
        match self {
            Self::NotConfigured => "facilitator_not_configured",
            Self::InvalidPayload(r) => r,
            Self::VerifyTransport => "facilitator_verify_error",
            Self::VerifyRejected => "facilitator_payment_invalid",
            Self::SettleRejected => "facilitator_settlement_failed",
            Self::SettleUncertain => "facilitator_settle_uncertain",
        }
    }

    /// True ONLY when no `/settle` request could have resulted in an uncertain on-chain transfer.
    pub fn is_safe_to_release_claim(self) -> bool {
        !matches!(self, Self::SettleUncertain)
    }
}

enum PostJsonError {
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

    let verify_json = post_json(
        client,
        &format!("{base}/verify"),
        cfg.facilitator_auth_bearer.as_deref(),
        &req_body,
        timeout,
    )
    .await
    .map_err(|e| match e {
        PostJsonError::ClientStatus => FacilitatorError::VerifyRejected,
        PostJsonError::Transport | PostJsonError::ServerStatus | PostJsonError::InvalidJson => {
            FacilitatorError::VerifyTransport
        }
    })?;

    let is_valid = verify_json
        .get("isValid")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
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
/// Transport drops, timeouts, 5xx responses, and unreadable responses after dispatching `/settle`
/// return `FacilitatorError::SettleUncertain` so callers keep the anti-replay claim locked.
pub async fn settle_payment(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    verified: &VerifiedExternalPayment,
) -> Result<FacilitatorSettlement, FacilitatorError> {
    let settle_json = post_json(
        client,
        &format!("{}/settle", verified.base_url),
        cfg.facilitator_auth_bearer.as_deref(),
        &verified.req_body,
        verified.timeout,
    )
    .await
    .map_err(|e| match e {
        PostJsonError::ClientStatus => FacilitatorError::SettleRejected,
        PostJsonError::Transport | PostJsonError::ServerStatus | PostJsonError::InvalidJson => {
            FacilitatorError::SettleUncertain
        }
    })?;

    let settled = settle_json
        .get("success")
        .or_else(|| settle_json.get("settled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !settled {
        return Err(FacilitatorError::SettleRejected);
    }

    let payer = settle_json
        .get("payer")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or(verified.payer_hint.as_deref())
        .unwrap_or("x402-payer")
        .to_string();
    let tx_hash = settle_json
        .get("transaction")
        .or_else(|| settle_json.get("txHash"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let payment_response_b64 =
        build_facilitator_response_b64(cfg, path, amount, &payer, tx_hash.as_deref());

    Ok(FacilitatorSettlement {
        payer,
        transaction: tx_hash,
        payment_response_b64,
    })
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

async fn post_json(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    url: &str,
    bearer: Option<&str>,
    body: &str,
    timeout: Duration,
) -> Result<serde_json::Value, PostJsonError> {
    let uri: Uri = url.parse().map_err(|_| PostJsonError::Transport)?;
    let mut rb = Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json");
    if let Some(auth) = uri.authority() {
        rb = rb.header(header::HOST, auth.as_str());
    }
    if let Some(tok) = bearer.map(str::trim).filter(|s| !s.is_empty()) {
        rb = rb.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = rb
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|_| PostJsonError::Transport)?;

    let res = tokio::time::timeout(timeout, client.request(req))
        .await
        .map_err(|_| PostJsonError::Transport)?
        .map_err(|_| PostJsonError::Transport)?;

    let status = res.status();
    if status.is_client_error() {
        return Err(PostJsonError::ClientStatus);
    }
    if !status.is_success() {
        return Err(PostJsonError::ServerStatus);
    }
    let bytes = Limited::new(res.into_body(), MAX_FACILITATOR_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| PostJsonError::Transport)?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| PostJsonError::InvalidJson)
}
