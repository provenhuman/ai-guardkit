//! HTTP 402 Payment Required / x402 v2 + Pay-Per-Crawl monetization engine (no I/O).
//!
//! Enables tiered AI agent monetization:
//! - Returns `HTTP 402 Payment Required` with x402 v2 `PAYMENT-REQUIRED` (base64 JSON) and
//!   Pay-Per-Crawl `Crawler-Price` headers.
//! - Verifies self-hosted MAC-signed `PAYMENT-SIGNATURE` receipts (with anti-replay & expiry)
//!   or deducts from prepaid operator credits (seamless with RFC 9421 Web Bot Auth `policy="paywall"`).
//! - Emits x402 v2 `PAYMENT-RESPONSE` settlement headers on paid requests.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::allowlist::path_matches_any;
use crate::web_bot_auth::{base64_std_encode, base64url_decode, base64url_encode};
use crate::{hmac_sha256_hex, now_s};

const MAX_REPLAY_RECEIPTS: usize = 8192;
pub const DEFAULT_PAYWALL_SECRET: &str = "guardkit-paywall-secret";

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct PaywallCfg {
    /// Enable HTTP 402 paywall enforcement.
    pub enabled: bool,
    /// Price string per request (e.g. `"0.001"` USD).
    pub price_usd: String,
    /// Payment asset identifier (e.g. `"USDC"` or `"USD"`).
    pub asset: String,
    /// Settlement network or rail (e.g. `"base"`, `"solana"`, `"prepaid"`).
    pub network: String,
    /// Merchant wallet address or billing recipient ID.
    pub pay_to: String,
    /// Paths that are always free (default: robots.txt, sitemap.xml, .well-known/*).
    pub free_paths: Vec<String>,
    /// Optional subset of paths subject to paywall (empty = all non-free paths).
    pub protected_paths: Vec<String>,
    /// Secret used to verify self-hosted signed `PAYMENT-SIGNATURE` receipts.
    pub receipt_secret: String,
    /// Optional risk-score threshold that triggers `paywall` (402) instead of `challenge`.
    pub trigger_score: Option<u32>,
    /// Optional external x402 v2 facilitator base URL (e.g. `https://x402.org/facilitator`)
    /// supporting `POST /verify` and `POST /settle` for on-chain USDC settlement.
    pub facilitator_url: Option<String>,
    /// Optional Bearer token sent to the x402 facilitator (`Authorization: Bearer ...`).
    pub facilitator_auth_bearer: Option<String>,
    /// Timeout for facilitator `/verify` and `/settle` HTTP calls (milliseconds, default: 5000).
    pub facilitator_timeout_ms: u64,
    /// Number of local prepaid credits granted per hybrid `POST /__ghp/topup` x402 payment.
    pub topup_pack_credits: u64,
    /// Price in USD for one hybrid `POST /__ghp/topup` credit pack (e.g. `"0.10"`).
    pub topup_price_usd: String,
}

impl Default for PaywallCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            price_usd: "0.001".to_string(),
            asset: "USDC".to_string(),
            network: "base".to_string(),
            pay_to: "0x0000000000000000000000000000000000000000".to_string(),
            free_paths: vec![
                "/robots.txt".into(),
                "/sitemap.xml".into(),
                "/.well-known/*".into(),
            ],
            protected_paths: Vec::new(),
            receipt_secret: DEFAULT_PAYWALL_SECRET.to_string(),
            trigger_score: None,
            facilitator_url: None,
            facilitator_auth_bearer: None,
            facilitator_timeout_ms: 5_000,
            topup_pack_credits: 100,
            topup_price_usd: "0.10".to_string(),
        }
    }
}

/// Self-hosted MAC-signed x402 payment receipt payload encoded as base64url in `PAYMENT-SIGNATURE`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub payer: String,
    pub resource: String, // exact path or "*"
    pub amount: String,
    pub exp_s: u64,
    pub nonce: String,
    pub mac: String,
}

/// Generated HTTP 402 challenge metadata (x402 v2 + Pay-Per-Crawl headers + JSON body).
#[derive(Clone, Debug)]
pub struct PaymentChallenge {
    pub payment_required_b64: String,
    pub crawler_price: String,
    pub body_json: String,
}

/// Result of evaluating a request against the HTTP 402 paywall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaywallOutcome {
    /// Path is free (e.g. `/robots.txt` or outside `protected_paths`).
    Free,
    /// Payment verified (either signed `PAYMENT-SIGNATURE` receipt or prepaid operator credit).
    Paid {
        payer: String,
        settled_via: &'static str,
        payment_response_b64: String,
    },
    /// Payment required (`HTTP 402`) — client must pay and retry.
    Required { reason: &'static str },
}

/// Runtime replay protection & prepaid credit ledger for HTTP 402 paywall.
#[derive(Default)]
pub struct PaywallEngine {
    credits: HashMap<String, u64>,
    /// Seen receipt nonces mapped to their expiry unix timestamp (`exp_s`).
    seen_nonces: HashMap<String, u64>,
}

impl PaywallEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add prepaid crawl/API credits for a verified operator or payer ID.
    pub fn add_credits(&mut self, payer: &str, amount: u64) -> u64 {
        let entry = self.credits.entry(payer.to_string()).or_insert(0);
        *entry = entry.saturating_add(amount);
        *entry
    }

    pub fn credits_of(&self, payer: &str) -> u64 {
        self.credits.get(payer).copied().unwrap_or(0)
    }

    pub fn export_credits(&self) -> HashMap<String, u64> {
        self.credits.clone()
    }

    pub fn import_credits(&mut self, incoming: HashMap<String, u64>) {
        for (k, v) in incoming {
            self.credits
                .entry(k)
                .and_modify(|e| *e = (*e).max(v))
                .or_insert(v);
        }
    }

    /// Check if `path` is exempt or subject to paywall, then verify `PAYMENT-SIGNATURE`
    /// or deduct a prepaid credit for `verified_operator` (or `session_id` after x402 top-up).
    pub fn check_payment(
        &mut self,
        cfg: &PaywallCfg,
        path: &str,
        headers: &HashMap<String, String>,
        verified_operator: Option<&str>,
    ) -> PaywallOutcome {
        self.check_payment_with_sid(cfg, path, headers, verified_operator, None)
    }

    /// Check free-path rules and prepaid credit balance without evaluating or rejecting
    /// `PAYMENT-SIGNATURE` headers (used before calling an external x402 facilitator so valid
    /// external payments do not log a false local rejection).
    pub fn check_free_or_prepaid(
        &mut self,
        cfg: &PaywallCfg,
        path: &str,
        verified_operator: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<PaywallOutcome> {
        if path_matches_any(path, &cfg.free_paths) {
            return Some(PaywallOutcome::Free);
        }
        if !cfg.protected_paths.is_empty() && !path_matches_any(path, &cfg.protected_paths) {
            return Some(PaywallOutcome::Free);
        }
        for candidate in [verified_operator, session_id].into_iter().flatten() {
            if let Some(bal) = self.credits.get_mut(candidate) {
                if *bal > 0 {
                    *bal -= 1;
                    let remaining = *bal;
                    let resp_json = serde_json::json!({
                        "x402Version": 2,
                        "settled": true,
                        "method": "prepaid_credits",
                        "payer": candidate,
                        "remainingCredits": remaining,
                        "resource": path,
                    })
                    .to_string();
                    return Some(PaywallOutcome::Paid {
                        payer: candidate.to_string(),
                        settled_via: "prepaid_credits",
                        payment_response_b64: base64_std_encode(resp_json.as_bytes()),
                    });
                }
            }
        }
        None
    }

    /// Same as `check_payment`, also checking prepaid credit balances held by `session_id`
    /// (populated via hybrid `POST /__ghp/topup`).
    pub fn check_payment_with_sid(
        &mut self,
        cfg: &PaywallCfg,
        path: &str,
        headers: &HashMap<String, String>,
        verified_operator: Option<&str>,
        session_id: Option<&str>,
    ) -> PaywallOutcome {
        if let Some(out) = self.check_free_or_prepaid(cfg, path, verified_operator, session_id) {
            return out;
        }

        // 2) Check x402 `PAYMENT-SIGNATURE` (or legacy `X-Payment`) header
        let raw_sig = header_ci(headers, "payment-signature")
            .or_else(|| header_ci(headers, "x-payment"));
        let Some(token) = raw_sig.map(str::trim).filter(|s| !s.is_empty()) else {
            return PaywallOutcome::Required {
                reason: "payment_required",
            };
        };

        let Ok(bytes) = base64url_decode(token) else {
            return PaywallOutcome::Required {
                reason: "invalid_payment_encoding",
            };
        };
        let Ok(receipt) = serde_json::from_slice::<PaymentReceipt>(&bytes) else {
            return PaywallOutcome::Required {
                reason: "invalid_payment_payload",
            };
        };

        if receipt.exp_s <= now_s() {
            return PaywallOutcome::Required {
                reason: "payment_expired",
            };
        }
        if receipt.resource != "*" && receipt.resource != path {
            return PaywallOutcome::Required {
                reason: "payment_resource_mismatch",
            };
        }
        if !amount_sufficient(&receipt.amount, &cfg.price_usd) {
            return PaywallOutcome::Required {
                reason: "payment_insufficient_amount",
            };
        }
        let expected_mac = receipt_mac(
            &receipt.payer,
            &receipt.resource,
            &receipt.amount,
            receipt.exp_s,
            &receipt.nonce,
            &cfg.receipt_secret,
        );
        if !crate::obs::constant_time_eq(receipt.mac.as_bytes(), expected_mac.as_bytes()) {
            return PaywallOutcome::Required {
                reason: "invalid_payment_signature",
            };
        }
        let replay_key = format!("{}|{}", receipt.payer, receipt.nonce);
        let now = now_s();
        if self
            .seen_nonces
            .get(&replay_key)
            .is_some_and(|&exp| exp > now)
        {
            return PaywallOutcome::Required {
                reason: "payment_replay",
            };
        }

        self.evict_seen_nonces_if_full(now);
        self.seen_nonces.insert(replay_key, receipt.exp_s);

        let resp_json = serde_json::json!({
            "x402Version": 2,
            "settled": true,
            "method": "signed_receipt",
            "payer": receipt.payer,
            "amount": receipt.amount,
            "asset": cfg.asset,
            "network": cfg.network,
            "resource": path,
            "nonce": receipt.nonce,
        })
        .to_string();

        PaywallOutcome::Paid {
            payer: receipt.payer,
            settled_via: "signed_receipt",
            payment_response_b64: base64_std_encode(resp_json.as_bytes()),
        }
    }

    /// Atomically claim an external x402 `PAYMENT-SIGNATURE` before calling an async facilitator.
    /// Prevents concurrent HTTP/2 streams from racing `/verify` + `/settle` or double-crediting
    /// `POST /__ghp/topup` with the same payment signature. Returns `Some(claim_key)` on first
    /// claim or `None` if the signature is already in-flight or settled.
    pub fn claim_external_payment(&mut self, raw_sig: &str, ttl_s: u64) -> Option<String> {
        let trimmed = raw_sig.trim();
        if trimmed.is_empty() {
            return None;
        }
        let now = now_s();
        let key = format!("ext:{}", crate::sha256hex(trimmed));
        if self.seen_nonces.get(&key).is_some_and(|&exp| exp > now) {
            return None;
        }
        self.evict_seen_nonces_if_full(now);
        self.seen_nonces
            .insert(key.clone(), now.saturating_add(ttl_s.max(60)));
        Some(key)
    }

    /// Release an in-flight external payment claim after a transient facilitator network error so
    /// a legitimate caller can retry.
    pub fn release_external_payment(&mut self, claim_key: &str) {
        self.seen_nonces.remove(claim_key);
    }

    fn evict_seen_nonces_if_full(&mut self, now: u64) {
        if self.seen_nonces.len() >= MAX_REPLAY_RECEIPTS {
            // Evict expired receipts first so active unexpired receipts remain replay-protected
            self.seen_nonces.retain(|_, exp| *exp > now);
            if self.seen_nonces.len() >= MAX_REPLAY_RECEIPTS {
                // If still full, evict oldest-expiring entries (25% headroom)
                let evict_n = (MAX_REPLAY_RECEIPTS / 4).max(1);
                let mut by_exp: Vec<(String, u64)> = self
                    .seen_nonces
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                by_exp.sort_by_key(|(_, exp)| *exp);
                for (k, _) in by_exp.into_iter().take(evict_n) {
                    self.seen_nonces.remove(&k);
                }
            }
        }
    }
}

/// Build an x402 v2 + Pay-Per-Crawl HTTP 402 Payment Required challenge.
pub fn build_challenge(cfg: &PaywallCfg, path: &str, reason: &str) -> PaymentChallenge {
    build_challenge_with_price(
        cfg,
        path,
        &cfg.price_usd,
        reason,
        "Automated access requires x402 payment or prepaid operator credits",
    )
}

/// Build an x402 v2 HTTP 402 challenge for purchasing a hybrid credit pack via `POST /__ghp/topup`.
pub fn build_topup_challenge(cfg: &PaywallCfg, topup_path: &str, reason: &str) -> PaymentChallenge {
    let desc = format!(
        "Purchase a pack of {} local crawl credits via x402",
        cfg.topup_pack_credits
    );
    build_challenge_with_price(cfg, topup_path, &cfg.topup_price_usd, reason, &desc)
}

fn build_challenge_with_price(
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    reason: &str,
    description: &str,
) -> PaymentChallenge {
    let payload = serde_json::json!({
        "x402Version": 2,
        "error": reason,
        "accepts": [{
            "scheme": "exact",
            "network": cfg.network,
            "asset": cfg.asset,
            "amount": amount,
            "payTo": cfg.pay_to,
            "resource": path,
            "description": description,
            "topupPackCredits": cfg.topup_pack_credits,
            "topupPriceUsd": cfg.topup_price_usd
        }]
    });
    let body_json = payload.to_string();
    let payment_required_b64 = base64_std_encode(body_json.as_bytes());
    PaymentChallenge {
        payment_required_b64,
        crawler_price: amount.to_string(),
        body_json,
    }
}

/// Build the standard x402 v2 facilitator `/verify` or `/settle` JSON request body.
pub fn build_facilitator_request_json(
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    raw_payment_signature: &str,
) -> String {
    let decoded_payload: serde_json::Value = base64url_decode(raw_payment_signature.trim())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .or_else(|| serde_json::from_str(raw_payment_signature.trim()).ok())
        .unwrap_or_else(|| serde_json::Value::String(raw_payment_signature.trim().to_string()));

    serde_json::json!({
        "x402Version": 2,
        "paymentPayload": decoded_payload,
        "paymentRequirements": {
            "scheme": "exact",
            "network": cfg.network,
            "asset": cfg.asset,
            "amount": amount,
            "payTo": cfg.pay_to,
            "resource": path,
        }
    })
    .to_string()
}

/// Build a base64 `PAYMENT-RESPONSE` header for an externally settled x402 facilitator transaction.
pub fn build_facilitator_response_b64(
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    payer: &str,
    tx_hash: Option<&str>,
) -> String {
    let resp_json = serde_json::json!({
        "x402Version": 2,
        "settled": true,
        "method": "x402_facilitator",
        "payer": payer,
        "amount": amount,
        "asset": cfg.asset,
        "network": cfg.network,
        "resource": path,
        "transaction": tx_hash,
    })
    .to_string();
    base64_std_encode(resp_json.as_bytes())
}

/// Extract raw `PAYMENT-SIGNATURE` (or legacy `X-Payment`) header from a request header map.
pub fn extract_payment_signature(headers: &HashMap<String, String>) -> Option<&str> {
    header_ci(headers, "payment-signature")
        .or_else(|| header_ci(headers, "x-payment"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Mint a signed self-hosted `PAYMENT-SIGNATURE` token for testing or billing facilitators.
pub fn mint_receipt_token(
    payer: &str,
    resource: &str,
    amount: &str,
    exp_s: u64,
    nonce: &str,
    secret: &str,
) -> String {
    let mac = receipt_mac(payer, resource, amount, exp_s, nonce, secret);
    let receipt = PaymentReceipt {
        payer: payer.to_string(),
        resource: resource.to_string(),
        amount: amount.to_string(),
        exp_s,
        nonce: nonce.to_string(),
        mac,
    };
    let json = serde_json::to_vec(&receipt).unwrap_or_default();
    base64url_encode(&json)
}

fn receipt_mac(
    payer: &str,
    resource: &str,
    amount: &str,
    exp_s: u64,
    nonce: &str,
    secret: &str,
) -> String {
    // Standard RFC 2104 HMAC-SHA256 over an unambiguous JSON tuple.
    let canonical = serde_json::json!(["x402v2", payer, resource, amount, exp_s, nonce])
        .to_string();
    hmac_sha256_hex(secret.as_bytes(), canonical.as_bytes())[..32].to_string()
}

fn amount_sufficient(paid: &str, required: &str) -> bool {
    let Ok(p) = paid.trim().parse::<f64>() else {
        return false;
    };
    let Ok(r) = required.trim().parse::<f64>() else {
        return false;
    };
    p.is_finite() && r.is_finite() && p + 1e-12 >= r
}

fn header_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(v) = headers.get(name) {
        return Some(v.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x402_receipt_verification_anti_replay_and_free_paths() {
        let cfg = PaywallCfg {
            enabled: true,
            price_usd: "0.005".into(),
            ..Default::default()
        };
        let mut eng = PaywallEngine::new();
        let empty = HashMap::new();

        // /robots.txt stays free
        assert_eq!(
            eng.check_payment(&cfg, "/robots.txt", &empty, None),
            PaywallOutcome::Free
        );

        // /article requires payment
        assert_eq!(
            eng.check_payment(&cfg, "/article", &empty, None),
            PaywallOutcome::Required {
                reason: "payment_required"
            }
        );

        // Valid signed receipt succeeds once
        let tok = mint_receipt_token(
            "agent-wallet-1",
            "/article",
            "0.005",
            now_s() + 300,
            "pay-nonce-1",
            &cfg.receipt_secret,
        );
        let mut hdrs = HashMap::new();
        hdrs.insert("payment-signature".into(), tok);
        assert!(matches!(
            eng.check_payment(&cfg, "/article", &hdrs, None),
            PaywallOutcome::Paid {
                settled_via: "signed_receipt",
                ..
            }
        ));

        // Replaying the same receipt fails
        assert_eq!(
            eng.check_payment(&cfg, "/article", &hdrs, None),
            PaywallOutcome::Required {
                reason: "payment_replay"
            }
        );
    }

    #[test]
    fn prepaid_credits_settle_verified_web_bot_operator() {
        let cfg = PaywallCfg {
            enabled: true,
            ..Default::default()
        };
        let mut eng = PaywallEngine::new();
        assert_eq!(eng.add_credits("perplexity", 1), 1);

        let empty = HashMap::new();
        assert!(matches!(
            eng.check_payment(&cfg, "/article", &empty, Some("perplexity")),
            PaywallOutcome::Paid {
                settled_via: "prepaid_credits",
                ..
            }
        ));
        // Second request with 0 remaining credits requires payment
        assert_eq!(
            eng.check_payment(&cfg, "/article", &empty, Some("perplexity")),
            PaywallOutcome::Required {
                reason: "payment_required"
            }
        );
    }
}
