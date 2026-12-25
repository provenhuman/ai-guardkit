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
    /// or deduct a prepaid credit for `verified_operator`.
    pub fn check_payment(
        &mut self,
        cfg: &PaywallCfg,
        path: &str,
        headers: &HashMap<String, String>,
        verified_operator: Option<&str>,
    ) -> PaywallOutcome {
        if path_matches_any(path, &cfg.free_paths) {
            return PaywallOutcome::Free;
        }
        if !cfg.protected_paths.is_empty() && !path_matches_any(path, &cfg.protected_paths) {
            return PaywallOutcome::Free;
        }

        // 1) Check prepaid credit balance for a cryptographically verified operator (Web Bot Auth)
        if let Some(op) = verified_operator {
            if let Some(bal) = self.credits.get_mut(op) {
                if *bal > 0 {
                    *bal -= 1;
                    let remaining = *bal;
                    let resp_json = serde_json::json!({
                        "x402Version": 2,
                        "settled": true,
                        "method": "prepaid_credits",
                        "payer": op,
                        "remainingCredits": remaining,
                        "resource": path,
                    })
                    .to_string();
                    return PaywallOutcome::Paid {
                        payer: op.to_string(),
                        settled_via: "prepaid_credits",
                        payment_response_b64: base64_std_encode(resp_json.as_bytes()),
                    };
                }
            }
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
        if self.seen_nonces.contains_key(&replay_key) {
            return PaywallOutcome::Required {
                reason: "payment_replay",
            };
        }

        if self.seen_nonces.len() >= MAX_REPLAY_RECEIPTS {
            let now = now_s();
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
}

/// Build an x402 v2 + Pay-Per-Crawl HTTP 402 Payment Required challenge.
pub fn build_challenge(cfg: &PaywallCfg, path: &str, reason: &str) -> PaymentChallenge {
    let payload = serde_json::json!({
        "x402Version": 2,
        "error": reason,
        "accepts": [{
            "scheme": "exact",
            "network": cfg.network,
            "asset": cfg.asset,
            "amount": cfg.price_usd,
            "payTo": cfg.pay_to,
            "resource": path,
            "description": "Automated access requires x402 payment or prepaid operator credits"
        }]
    });
    let body_json = payload.to_string();
    let payment_required_b64 = base64_std_encode(body_json.as_bytes());
    PaymentChallenge {
        payment_required_b64,
        crawler_price: cfg.price_usd.clone(),
        body_json,
    }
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
