//! x402 v2 Facilitator HTTP/HTTPS client (`POST /verify` and `POST /settle`).
//!
//! Enables real permissionless on-chain USDC settlement (e.g. Base / Solana via Coinbase CDP,
//! Stripe x402, PayAI, or a self-hosted facilitator) with zero merchant private keys inside GuardKit.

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
pub struct FacilitatorSettlement {
    pub payer: String,
    pub transaction: Option<String>,
    pub payment_response_b64: String,
}

/// Verify and settle an x402 `PAYMENT-SIGNATURE` header against the configured x402 v2 facilitator.
pub async fn verify_and_settle(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    raw_sig: &str,
) -> Result<FacilitatorSettlement, &'static str> {
    let Some(base_url) = cfg.facilitator_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("facilitator_not_configured");
    };
    let base = base_url.trim_end_matches('/');
    let req_body = build_facilitator_request_json(cfg, path, amount, raw_sig);
    let timeout = Duration::from_millis(cfg.facilitator_timeout_ms.max(500));

    // 1) POST /verify
    let verify_json = post_json(
        client,
        &format!("{base}/verify"),
        cfg.facilitator_auth_bearer.as_deref(),
        &req_body,
        timeout,
    )
    .await
    .map_err(|_| "facilitator_verify_error")?;

    let is_valid = verify_json
        .get("isValid")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !is_valid {
        return Err("facilitator_payment_invalid");
    }

    // 2) POST /settle
    let settle_json = post_json(
        client,
        &format!("{base}/settle"),
        cfg.facilitator_auth_bearer.as_deref(),
        &req_body,
        timeout,
    )
    .await
    .map_err(|_| "facilitator_settle_error")?;

    let settled = settle_json
        .get("success")
        .or_else(|| settle_json.get("settled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !settled {
        return Err("facilitator_settlement_failed");
    }

    let payer = settle_json
        .get("payer")
        .or_else(|| verify_json.get("payer"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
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

async fn post_json(
    client: &Client<UpstreamConnector, Full<Bytes>>,
    url: &str,
    bearer: Option<&str>,
    body: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let uri: Uri = url.parse().map_err(|e| format!("bad url: {e}"))?;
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
        .map_err(|e| format!("request build error: {e}"))?;

    let res = tokio::time::timeout(timeout, client.request(req))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("http error: {e}"))?;

    if !res.status().is_success() {
        return Err(format!("facilitator status {}", res.status()));
    }
    let bytes = Limited::new(res.into_body(), MAX_FACILITATOR_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| "body read error".to_string())?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid json: {e}"))
}
