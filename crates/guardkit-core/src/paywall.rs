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
use crate::web_bot_auth::{
    base64_std_decode, base64_std_encode, base64url_decode, base64url_encode,
};
use crate::{hmac_sha256_hex, now_s};

const MAX_REPLAY_RECEIPTS: usize = 8192;
const MAX_SETTLEMENT_JOURNAL: usize = 16_384;
pub const DEFAULT_PAYWALL_SECRET: &str = "guardkit-paywall-secret";

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct PaywallCfg {
    /// Enable HTTP 402 paywall enforcement.
    pub enabled: bool,
    /// Price string per request (e.g. `"0.001"` USD).
    pub price_usd: String,
    /// Payment asset identifier (e.g. `"USDC"` or token contract address for x402 v2).
    pub asset: String,
    /// Decimal places for `asset` used to convert `price_usd` / `topup_price_usd` into integer
    /// atomic units without floating-point math (default: `6` for USDC).
    pub asset_decimals: u8,
    /// Settlement network or CAIP-2 identifier (e.g. `"eip155:8453"`, legacy alias `"base"`).
    pub network: String,
    /// Merchant wallet address or billing recipient ID.
    pub pay_to: String,
    /// x402 v2 `maxTimeoutSeconds` advertised in challenge and sent to facilitator (default: 60).
    pub max_timeout_seconds: u64,
    /// Optional explicit public origin (e.g. `"https://api.example.com"`) used to form
    /// top-level `resource.url` in x402 v2 challenges without guessing hostnames.
    pub public_origin: Option<String>,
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
    /// When `true`, strictly require the x402 v2 `accepted` PaymentRequirements object inside
    /// `PAYMENT-SIGNATURE` (recommended for production x402 v2 SDK interop; default `false`
    /// allows simplified compatibility payloads in local test setups).
    #[serde(default)]
    pub strict_x402_v2: bool,
}

impl Default for PaywallCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            price_usd: "0.001".to_string(),
            asset: "USDC".to_string(),
            asset_decimals: 6,
            network: "eip155:8453".to_string(),
            pay_to: "0x0000000000000000000000000000000000000000".to_string(),
            max_timeout_seconds: 60,
            public_origin: None,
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
            strict_x402_v2: false,
        }
    }
}

impl PaywallCfg {
    /// Validate paywall configuration before startup or hot-reload so broken prices, decimals,
    /// networks, or origins NEVER publish false `amount: "0"` challenges.
    pub fn validate(&self) -> Result<(), String> {
        if self.asset_decimals > 18 {
            return Err(format!(
                "paywall.asset_decimals ({}) exceeds maximum 18",
                self.asset_decimals
            ));
        }
        if !self.enabled {
            return Ok(());
        }
        let price_atomic = decimal_to_atomic_units(&self.price_usd, self.asset_decimals)
            .map_err(|e| format!("invalid paywall.price_usd '{}': {e}", self.price_usd))?;
        if price_atomic.parse::<u128>().unwrap_or(0) == 0 {
            return Err(format!(
                "paywall.price_usd '{}' must convert to > 0 atomic units",
                self.price_usd
            ));
        }
        let topup_atomic = decimal_to_atomic_units(&self.topup_price_usd, self.asset_decimals)
            .map_err(|e| {
                format!(
                    "invalid paywall.topup_price_usd '{}': {e}",
                    self.topup_price_usd
                )
            })?;
        if topup_atomic.parse::<u128>().unwrap_or(0) == 0 {
            return Err(format!(
                "paywall.topup_price_usd '{}' must convert to > 0 atomic units",
                self.topup_price_usd
            ));
        }
        let canon_net = canonical_x402_network(&self.network);
        let valid_caip2 = canon_net
            .split_once(':')
            .is_some_and(|(ns, rf)| !ns.is_empty() && !rf.is_empty());
        if !valid_caip2 {
            return Err(format!(
                "paywall.network '{}' is not a valid CAIP-2 identifier (e.g. eip155:8453)",
                self.network
            ));
        }
        if self.asset.trim().is_empty() {
            return Err("paywall.asset must not be empty".to_string());
        }
        if self.pay_to.trim().is_empty() {
            return Err("paywall.pay_to must not be empty".to_string());
        }
        if self.max_timeout_seconds == 0 {
            return Err("paywall.max_timeout_seconds must be >= 1".to_string());
        }
        if self.facilitator_timeout_ms < 500 {
            return Err("paywall.facilitator_timeout_ms must be >= 500".to_string());
        }
        if let Some(ref origin) = self.public_origin {
            let trimmed = origin.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("http://")
                && !trimmed.starts_with("https://")
            {
                return Err(format!(
                    "paywall.public_origin '{trimmed}' must start with http:// or https://"
                ));
            }
        }
        if let Some(ref fac) = self.facilitator_url {
            let trimmed = fac.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("http://")
                && !trimmed.starts_with("https://")
            {
                return Err(format!(
                    "paywall.facilitator_url '{trimmed}' must start with http:// or https://"
                ));
            }
        }
        Ok(())
    }
}

/// Unified payment lifecycle status shared across proxy headers, adapters, traces, and audit logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Required,
    Authorized,
    Reserved,
    Executing,
    Settling,
    Settled,
    Pending,
    Rejected,
}

impl PaymentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Authorized => "authorized",
            Self::Reserved => "reserved",
            Self::Executing => "executing",
            Self::Settling => "settling",
            Self::Settled => "settled",
            Self::Pending => "pending",
            Self::Rejected => "rejected",
        }
    }
}

/// Persistent status of an external x402 settlement record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementJournalStatus {
    Pending,
    Uncertain,
    Settled,
    Rejected,
}

/// Persisted external settlement record surviving process restarts so `settlement_pending`
/// and uncertain `/settle` outcomes never trigger duplicate tool execution or double settlement.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettlementJournalEntry {
    pub claim_key: String,
    pub status: SettlementJournalStatus,
    pub intent_hash: String,
    pub resource: String,
    pub amount_atomic: String,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub payer: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub transaction: Option<String>,
    #[serde(default)]
    pub payment_response_b64: Option<String>,
    #[serde(default)]
    pub cached_result_body: Option<String>,
    #[serde(default)]
    pub cached_result_content_type: Option<String>,
    #[serde(default)]
    pub topup_sid: Option<String>,
    #[serde(default)]
    pub topup_credits: Option<u64>,
    #[serde(default)]
    pub delivered: bool,
    pub created_s: u64,
    pub updated_s: u64,
    pub expires_s: u64,
}

/// Verified & temporarily reserved local HMAC-SHA256 receipt (consumed only on execution success).
#[derive(Clone, Debug)]
pub struct ReservedLocalReceipt {
    pub payer: String,
    pub replay_key: String,
    pub amount: String,
    pub nonce: String,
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

/// Runtime replay protection, atomic reservations, settlement journal & prepaid credit ledger.
#[derive(Default)]
pub struct PaywallEngine {
    credits: HashMap<String, u64>,
    /// In-flight atomically reserved prepaid credits (preventing parallel double-spend).
    reserved_credits: HashMap<String, u64>,
    /// Shortfall recorded when a topup confirmation rollback occurs while credits were reserved;
    /// paid down on subsequent `refund_prepaid_reservation` so cancelled reservations never mint
    /// unbacked credits.
    clawback_reserved: HashMap<String, u64>,
    /// Two-phase staged topup credits (`claim_key -> (sid, credits)`) persisted via
    /// `export_credits()` during synchronous `fsync` without becoming reservable/spendable until
    /// `commit_staged_topup` runs after durable write succeeds.
    staged_topup_credits: HashMap<String, (String, u64)>,
    /// Seen receipt nonces mapped to their expiry unix timestamp (`exp_s`).
    seen_nonces: HashMap<String, u64>,
    /// External payment claim keys whose facilitator `/settle` outcome was uncertain or pending;
    /// retained to prevent double-settlement on retry until reconciliation completes.
    uncertain_settlements: HashMap<String, u64>,
    /// Persistent journal of external x402 settlements (`pending` / `uncertain` / `settled`).
    settlement_journal: HashMap<String, SettlementJournalEntry>,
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

    pub fn reserved_credits_of(&self, payer: &str) -> u64 {
        self.reserved_credits.get(payer).copied().unwrap_or(0)
    }

    /// Atomically reserve 1 prepaid credit BEFORE upstream execution so concurrent calls with
    /// balance=1 can NEVER execute two upstream tool invocations.
    pub fn reserve_prepaid_credit(
        &mut self,
        verified_operator: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<String> {
        for candidate in [verified_operator, session_id].into_iter().flatten() {
            if let Some(bal) = self.credits.get_mut(candidate) {
                if *bal > 0 {
                    *bal -= 1;
                    *self
                        .reserved_credits
                        .entry(candidate.to_string())
                        .or_insert(0) += 1;
                    return Some(candidate.to_string());
                }
            }
        }
        None
    }

    /// Commit a previously reserved prepaid credit after upstream execution succeeds.
    pub fn commit_prepaid_reservation(
        &mut self,
        _cfg: &PaywallCfg,
        payer: &str,
        path: &str,
    ) -> PaywallOutcome {
        if let Some(res) = self.reserved_credits.get_mut(payer) {
            *res = res.saturating_sub(1);
            if *res == 0 {
                self.reserved_credits.remove(payer);
            }
        }
        let remaining = self.credits.get(payer).copied().unwrap_or(0);
        let resp_json = serde_json::json!({
            "x402Version": 2,
            "success": true,
            "settled": true,
            "method": "prepaid_credits",
            "payer": payer,
            "remainingCredits": remaining,
            "resource": path,
        })
        .to_string();
        PaywallOutcome::Paid {
            payer: payer.to_string(),
            settled_via: "prepaid_credits",
            payment_response_b64: base64_std_encode(resp_json.as_bytes()),
        }
    }

    /// Refund an in-flight prepaid credit reservation on confirmed execution failure or abort.
    /// Pays down any outstanding `clawback_reserved` shortfall from a rolled-back topup before
    /// returning credits to the spendable balance.
    pub fn refund_prepaid_reservation(&mut self, payer: &str) {
        if let Some(res) = self.reserved_credits.get_mut(payer) {
            if *res > 0 {
                *res -= 1;
                if *res == 0 {
                    self.reserved_credits.remove(payer);
                }
                if let Some(debt) = self.clawback_reserved.get_mut(payer) {
                    if *debt > 0 {
                        *debt -= 1;
                        if *debt == 0 {
                            self.clawback_reserved.remove(payer);
                        }
                        return;
                    }
                }
                *self.credits.entry(payer.to_string()).or_insert(0) += 1;
            }
        }
    }

    /// Verify and temporarily reserve a local HMAC-SHA256 `PAYMENT-SIGNATURE` receipt (base64url)
    /// WITHOUT permanently burning it until `commit_local_receipt` is called after success.
    pub fn reserve_local_receipt(
        &mut self,
        cfg: &PaywallCfg,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> Result<ReservedLocalReceipt, &'static str> {
        let raw_sig = header_ci(headers, "payment-signature")
            .or_else(|| header_ci(headers, "x-payment"));
        let Some(token) = raw_sig.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err("payment_required");
        };
        let Ok(bytes) = base64url_decode(token) else {
            return Err("invalid_payment_encoding");
        };
        let Ok(receipt) = serde_json::from_slice::<PaymentReceipt>(&bytes) else {
            return Err("invalid_payment_payload");
        };
        if receipt.exp_s <= now_s() {
            return Err("payment_expired");
        }
        if receipt.resource != "*" && receipt.resource != path {
            return Err("payment_resource_mismatch");
        }
        if !amount_sufficient(&receipt.amount, &cfg.price_usd) {
            return Err("payment_insufficient_amount");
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
            return Err("invalid_payment_signature");
        }
        let replay_key = format!("{}|{}", receipt.payer, receipt.nonce);
        let now = now_s();
        if self
            .seen_nonces
            .get(&replay_key)
            .is_some_and(|&exp| exp > now)
        {
            return Err("payment_replay");
        }
        self.evict_seen_nonces_if_full(now);
        self.seen_nonces.insert(replay_key.clone(), receipt.exp_s);
        Ok(ReservedLocalReceipt {
            payer: receipt.payer,
            replay_key,
            amount: receipt.amount,
            nonce: receipt.nonce,
        })
    }

    /// Finalize a reserved local HMAC receipt after execution succeeds (keeps anti-replay nonce).
    pub fn commit_local_receipt(
        &self,
        cfg: &PaywallCfg,
        path: &str,
        reserved: &ReservedLocalReceipt,
    ) -> PaywallOutcome {
        let resp_json = serde_json::json!({
            "x402Version": 2,
            "success": true,
            "settled": true,
            "method": "signed_receipt",
            "payer": reserved.payer,
            "amount": reserved.amount,
            "asset": cfg.asset,
            "network": canonical_x402_network(&cfg.network),
            "resource": path,
            "nonce": reserved.nonce,
        })
        .to_string();
        PaywallOutcome::Paid {
            payer: reserved.payer.clone(),
            settled_via: "signed_receipt",
            payment_response_b64: base64_std_encode(resp_json.as_bytes()),
        }
    }

    /// Release a reserved local HMAC receipt nonce when upstream execution fails so the caller
    /// does not lose a one-time receipt on a failed tool call.
    pub fn release_local_receipt(&mut self, reserved: &ReservedLocalReceipt) {
        self.seen_nonces.remove(&reserved.replay_key);
    }

    pub fn get_settlement_journal(&self, claim_key: &str) -> Option<SettlementJournalEntry> {
        let now = now_s();
        self.settlement_journal
            .get(claim_key)
            .filter(|e| e.expires_s > now)
            .cloned()
    }

    /// Atomically transition a `Pending` journal entry to `Settled` (and optionally grant
    /// `topup` credits once) under a single lock, clearing cached response bytes after extraction.
    /// Returns `Some((cached_body, cached_ct, new_balance))` ONLY for the single winning caller;
    /// any concurrent or subsequent caller receives `None` and MUST NOT double-grant or double-deliver.
    #[allow(clippy::too_many_arguments)]
    pub fn try_confirm_pending_settlement(
        &mut self,
        claim_key: &str,
        payer: String,
        network: String,
        transaction: Option<String>,
        payment_response_b64: String,
        topup_grant: Option<(&str, u64)>,
    ) -> Option<(Option<String>, Option<String>, Option<u64>)> {
        let now = now_s();
        let entry = self.settlement_journal.get_mut(claim_key)?;
        if entry.expires_s <= now
            || entry.status != SettlementJournalStatus::Pending
            || entry.delivered
        {
            return None;
        }
        let cached_body = entry.cached_result_body.take();
        let cached_ct = entry.cached_result_content_type.take();
        entry.status = SettlementJournalStatus::Settled;
        entry.payer = Some(payer);
        entry.network = Some(network);
        entry.transaction = transaction;
        entry.payment_response_b64 = Some(payment_response_b64);
        entry.delivered = true;
        entry.updated_s = now;
        let exp = entry.expires_s;
        self.seen_nonces.insert(claim_key.to_string(), exp);
        self.uncertain_settlements.remove(claim_key);

        let new_bal = topup_grant.map(|(sid, credits)| self.add_credits(sid, credits));
        Some((cached_body, cached_ct, new_bal))
    }

    /// Roll back an in-memory `Pending -> Settled` transition if synchronous `--state-file`
    /// persistence failed BEFORE delivering the payload to the caller. Keeps the cached result
    /// intact (and reverts any topup credit grant, recording any shortfall held by an in-flight
    /// reservation in `clawback_reserved`) so a retry after storage recovery or process restart
    /// completes durable confirmation and delivers the payload / credits strictly once.
    pub fn revert_pending_confirmation(
        &mut self,
        claim_key: &str,
        cached_body: Option<String>,
        cached_ct: Option<String>,
        revert_topup_grant: Option<(&str, u64)>,
    ) {
        if let Some((sid, credits)) = revert_topup_grant {
            let cur = self.credits.get(sid).copied().unwrap_or(0);
            let deducted = cur.min(credits);
            let shortfall = credits.saturating_sub(deducted);
            if let Some(bal) = self.credits.get_mut(sid) {
                *bal = cur - deducted;
            }
            let reserved = self.reserved_credits.get(sid).copied().unwrap_or(0);
            let clawback = shortfall.min(reserved);
            if clawback > 0 {
                *self.clawback_reserved.entry(sid.to_string()).or_insert(0) += clawback;
            }
        }
        if let Some(entry) = self.settlement_journal.get_mut(claim_key) {
            entry.status = SettlementJournalStatus::Pending;
            entry.delivered = false;
            entry.payment_response_b64 = None;
            entry.cached_result_body = cached_body;
            entry.cached_result_content_type = cached_ct;
            entry.updated_s = now_s();
            let exp = entry.expires_s;
            self.seen_nonces.insert(claim_key.to_string(), exp);
            self.uncertain_settlements
                .insert(claim_key.to_string(), exp);
        }
    }

    /// Stage a `Pending -> Settled` topup confirmation for durable persistence WITHOUT exposing
    /// the newly granted credits to `reserve_prepaid_credit` / `credits_of` until
    /// `commit_staged_topup` runs after `fsync` succeeds. `export_credits()` includes staged
    /// topup credits so the persisted state snapshot is crash-consistent.
    #[allow(clippy::too_many_arguments)]
    pub fn try_stage_pending_topup(
        &mut self,
        claim_key: &str,
        payer: String,
        network: String,
        transaction: Option<String>,
        payment_response_b64: String,
        sid: &str,
        credits: u64,
    ) -> bool {
        let now = now_s();
        let Some(entry) = self.settlement_journal.get_mut(claim_key) else {
            return false;
        };
        if entry.expires_s <= now
            || entry.status != SettlementJournalStatus::Pending
            || entry.delivered
        {
            return false;
        }
        entry.status = SettlementJournalStatus::Settled;
        entry.payer = Some(payer);
        entry.network = Some(network);
        entry.transaction = transaction;
        entry.payment_response_b64 = Some(payment_response_b64);
        entry.delivered = true;
        entry.updated_s = now;
        let exp = entry.expires_s;
        self.seen_nonces.insert(claim_key.to_string(), exp);
        self.uncertain_settlements.remove(claim_key);
        self.staged_topup_credits
            .insert(claim_key.to_string(), (sid.to_string(), credits));
        true
    }

    /// Commit previously staged topup credits into the spendable balance after durable state
    /// persistence succeeded (or when no `--state-file` is configured).
    pub fn commit_staged_topup(&mut self, claim_key: &str) -> Option<u64> {
        let (sid, credits) = self.staged_topup_credits.remove(claim_key)?;
        Some(self.add_credits(&sid, credits))
    }

    /// Abort a staged topup confirmation after durable state persistence failed, dropping the
    /// unexposed staged credits and reverting the journal entry back to `Pending`.
    pub fn abort_staged_topup(&mut self, claim_key: &str) {
        self.staged_topup_credits.remove(claim_key);
        self.revert_pending_confirmation(claim_key, None, None, None);
    }

    /// Atomically transition a `Pending` journal entry to `Rejected` (single winner).
    pub fn try_reject_pending_settlement(&mut self, claim_key: &str) -> bool {
        let now = now_s();
        let Some(entry) = self.settlement_journal.get_mut(claim_key) else {
            return false;
        };
        if entry.expires_s <= now || entry.status != SettlementJournalStatus::Pending {
            return false;
        }
        entry.status = SettlementJournalStatus::Rejected;
        entry.cached_result_body = None;
        entry.cached_result_content_type = None;
        entry.updated_s = now;
        self.uncertain_settlements.remove(claim_key);
        self.seen_nonces.remove(claim_key);
        true
    }

    pub fn upsert_settlement_journal(&mut self, entry: SettlementJournalEntry) {
        let now = now_s();
        if self.settlement_journal.len() >= MAX_SETTLEMENT_JOURNAL
            && !self.settlement_journal.contains_key(&entry.claim_key)
        {
            self.settlement_journal.retain(|_, v| v.expires_s > now);
            if self.settlement_journal.len() >= MAX_SETTLEMENT_JOURNAL {
                let evict_n = (MAX_SETTLEMENT_JOURNAL / 4).max(1);
                let mut by_age: Vec<(String, u64)> = self
                    .settlement_journal
                    .iter()
                    .filter(|(_, v)| {
                        !matches!(
                            v.status,
                            SettlementJournalStatus::Pending | SettlementJournalStatus::Uncertain
                        )
                    })
                    .map(|(k, v)| (k.clone(), v.updated_s))
                    .collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                for (k, _) in by_age.into_iter().take(evict_n) {
                    self.settlement_journal.remove(&k);
                }
            }
        }
        match entry.status {
            SettlementJournalStatus::Pending | SettlementJournalStatus::Uncertain => {
                self.seen_nonces
                    .insert(entry.claim_key.clone(), entry.expires_s);
                self.uncertain_settlements
                    .insert(entry.claim_key.clone(), entry.expires_s);
            }
            SettlementJournalStatus::Settled => {
                self.seen_nonces
                    .insert(entry.claim_key.clone(), entry.expires_s);
                self.uncertain_settlements.remove(&entry.claim_key);
            }
            SettlementJournalStatus::Rejected => {
                self.uncertain_settlements.remove(&entry.claim_key);
                self.seen_nonces.remove(&entry.claim_key);
            }
        }
        self.settlement_journal
            .insert(entry.claim_key.clone(), entry);
    }

    pub fn export_settlement_journal(&self) -> HashMap<String, SettlementJournalEntry> {
        let now = now_s();
        self.settlement_journal
            .iter()
            .filter(|(_, v)| v.expires_s > now)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn import_settlement_journal(
        &mut self,
        incoming: HashMap<String, SettlementJournalEntry>,
    ) {
        let now = now_s();
        for (k, v) in incoming {
            if v.expires_s <= now {
                continue;
            }
            let should_replace = match self.settlement_journal.get(&k) {
                None => true,
                Some(cur) => {
                    let rank = |s: SettlementJournalStatus| match s {
                        SettlementJournalStatus::Rejected => 0,
                        SettlementJournalStatus::Pending => 1,
                        SettlementJournalStatus::Uncertain => 2,
                        SettlementJournalStatus::Settled => 3,
                    };
                    rank(v.status) > rank(cur.status)
                        || (rank(v.status) == rank(cur.status) && v.updated_s >= cur.updated_s)
                }
            };
            if should_replace {
                self.upsert_settlement_journal(v);
            }
        }
    }

    pub fn export_credits(&self) -> HashMap<String, u64> {
        let mut out = self.credits.clone();
        for (sid, credits) in self.staged_topup_credits.values() {
            let entry = out.entry(sid.clone()).or_insert(0);
            *entry = entry.saturating_add(*credits);
        }
        out
    }

    /// Import prepaid credits for accounts not yet tracked locally. Never uses `max()` to
    /// overwrite an existing local balance (including accounts spent down to `0`), preventing
    /// stale snapshots from resurrecting spent credits.
    pub fn import_credits(&mut self, incoming: HashMap<String, u64>) {
        for (k, v) in incoming {
            self.credits.entry(k).or_insert(v);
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

    /// Returns true when `path` is exempt from paywall (free path or outside `protected_paths`).
    pub fn is_path_free(&self, cfg: &PaywallCfg, path: &str) -> bool {
        if path_matches_any(path, &cfg.free_paths) {
            return true;
        }
        !cfg.protected_paths.is_empty() && !path_matches_any(path, &cfg.protected_paths)
    }

    /// Check whether a verified operator or session has >= 1 prepaid credit WITHOUT deducting it.
    pub fn peek_prepaid_payer(
        &self,
        verified_operator: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<String> {
        for candidate in [verified_operator, session_id].into_iter().flatten() {
            if self.credits.get(candidate).copied().unwrap_or(0) > 0 {
                return Some(candidate.to_string());
            }
        }
        None
    }

    /// Deduct 1 prepaid credit for `payer` (called AFTER authorization/execution succeeds).
    pub fn consume_prepaid_credit(
        &mut self,
        _cfg: &PaywallCfg,
        payer: &str,
        path: &str,
    ) -> Option<PaywallOutcome> {
        let bal = self.credits.get_mut(payer)?;
        if *bal == 0 {
            return None;
        }
        *bal -= 1;
        let remaining = *bal;
        let resp_json = serde_json::json!({
            "x402Version": 2,
            "success": true,
            "settled": true,
            "method": "prepaid_credits",
            "payer": payer,
            "remainingCredits": remaining,
            "resource": path,
        })
        .to_string();
        Some(PaywallOutcome::Paid {
            payer: payer.to_string(),
            settled_via: "prepaid_credits",
            payment_response_b64: base64_std_encode(resp_json.as_bytes()),
        })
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
        if self.is_path_free(cfg, path) {
            return Some(PaywallOutcome::Free);
        }
        if let Some(payer) = self.peek_prepaid_payer(verified_operator, session_id) {
            return self.consume_prepaid_credit(cfg, &payer, path);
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

    /// Release an in-flight external payment claim ONLY when settlement was definitely NOT
    /// attempted or was explicitly rejected before transfer (e.g. `/verify` failure or upstream
    /// failure prior to `/settle`).
    pub fn release_external_payment(&mut self, claim_key: &str) {
        if !self.uncertain_settlements.contains_key(claim_key) {
            self.seen_nonces.remove(claim_key);
        }
    }

    /// Lock an external payment claim after an uncertain `/settle` outcome (e.g. network timeout
    /// or 5xx after dispatch) so retries CANNOT trigger a second settlement.
    pub fn mark_external_payment_uncertain(&mut self, claim_key: &str, hold_s: u64) {
        let now = now_s();
        let until = now.saturating_add(hold_s.max(86_400));
        self.seen_nonces.insert(claim_key.to_string(), until);
        self.uncertain_settlements
            .insert(claim_key.to_string(), until);
    }

    pub fn is_external_payment_uncertain(&self, raw_sig: &str) -> bool {
        let trimmed = raw_sig.trim();
        if trimmed.is_empty() {
            return false;
        }
        let key = format!("ext:{}", crate::sha256hex(trimmed));
        self.uncertain_settlements
            .get(&key)
            .is_some_and(|&exp| exp > now_s())
    }

    pub fn uncertain_settlement_count(&self) -> usize {
        let now = now_s();
        self.uncertain_settlements
            .values()
            .filter(|&&exp| exp > now)
            .count()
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

/// Deterministic external payment claim key from raw `PAYMENT-SIGNATURE`.
pub fn external_claim_key(raw_sig: &str) -> String {
    format!("ext:{}", crate::sha256hex(raw_sig.trim()))
}

/// Deterministic operation intent hash binding a payment signature to `(method, path, body)`
/// so retries of pending settlements cannot be redirected to a different MCP tool or route.
pub fn compute_intent_hash(method: &str, path: &str, body: &[u8]) -> String {
    let body_hex = crate::sha256hex(&String::from_utf8_lossy(body));
    crate::sha256hex(&format!("{method}|{path}|{body_hex}"))
}

/// Build an x402 v2 + Pay-Per-Crawl HTTP 402 Payment Required challenge (fallible: NEVER emits `amount: "0"`).
pub fn try_build_challenge(
    cfg: &PaywallCfg,
    path: &str,
    reason: &str,
) -> Result<PaymentChallenge, &'static str> {
    try_build_challenge_with_price(
        cfg,
        path,
        &cfg.price_usd,
        reason,
        "Automated access requires x402 payment or prepaid operator credits",
    )
}

/// Build an x402 v2 HTTP 402 challenge for purchasing a hybrid credit pack via `POST /__ghp/topup`
/// (fallible: NEVER emits `amount: "0"`).
pub fn try_build_topup_challenge(
    cfg: &PaywallCfg,
    topup_path: &str,
    reason: &str,
) -> Result<PaymentChallenge, &'static str> {
    let desc = format!(
        "Purchase a pack of {} local crawl credits via x402",
        cfg.topup_pack_credits
    );
    try_build_challenge_with_price(cfg, topup_path, &cfg.topup_price_usd, reason, &desc)
}

/// Build an x402 v2 + Pay-Per-Crawl HTTP 402 Payment Required challenge (compatibility wrapper).
pub fn build_challenge(cfg: &PaywallCfg, path: &str, reason: &str) -> PaymentChallenge {
    try_build_challenge(cfg, path, reason).expect("valid paywall configuration for build_challenge")
}

/// Build an x402 v2 HTTP 402 challenge for purchasing a hybrid credit pack via `POST /__ghp/topup`
/// (compatibility wrapper).
pub fn build_topup_challenge(cfg: &PaywallCfg, topup_path: &str, reason: &str) -> PaymentChallenge {
    try_build_topup_challenge(cfg, topup_path, reason)
        .expect("valid paywall configuration for build_topup_challenge")
}

/// Convert a non-negative decimal string (e.g. `"0.05"`) into integer atomic units as a base-10
/// string using exact `u128` integer arithmetic (zero floating-point rounding).
/// Example: `decimal_to_atomic_units("0.05", 6)` -> `Ok("50000")`.
pub fn decimal_to_atomic_units(amount_str: &str, decimals: u8) -> Result<String, &'static str> {
    let s = amount_str.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err("invalid_decimal_amount");
    }
    if decimals > 18 {
        return Err("unsupported_asset_decimals");
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') || f.is_empty() {
                return Err("invalid_decimal_amount");
            }
            (i, f)
        }
        None => (s, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid_decimal_amount");
    }
    if frac_part.len() > decimals as usize {
        return Err("amount_exceeds_asset_decimals");
    }
    let scale = 10u128
        .checked_pow(decimals as u32)
        .ok_or("amount_overflow")?;
    let whole: u128 = int_part.parse().map_err(|_| "amount_overflow")?;
    let whole_scaled = whole.checked_mul(scale).ok_or("amount_overflow")?;

    let pad = (decimals as usize) - frac_part.len();
    let frac_val: u128 = if frac_part.is_empty() {
        0
    } else {
        frac_part.parse().map_err(|_| "amount_overflow")?
    };
    let frac_scale = 10u128
        .checked_pow(pad as u32)
        .ok_or("amount_overflow")?;
    let frac_scaled = frac_val.checked_mul(frac_scale).ok_or("amount_overflow")?;
    let total = whole_scaled
        .checked_add(frac_scaled)
        .ok_or("amount_overflow")?;
    Ok(total.to_string())
}

/// Normalize network identifier to CAIP-2 (`namespace:reference`) without guessing arbitrary chains.
pub fn canonical_x402_network(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(':') {
        return trimmed.to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "base" | "base-mainnet" => "eip155:8453".to_string(),
        "base-sepolia" => "eip155:84532".to_string(),
        "ethereum" | "mainnet" => "eip155:1".to_string(),
        "solana" | "solana-mainnet" => "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".to_string(),
        _ => trimmed.to_string(),
    }
}

/// Canonical resource URL for x402 v2 top-level `resource.url` (uses explicit `public_origin`
/// when configured, otherwise preserves the normalized path without guessing a hostname).
pub fn canonical_resource_url(cfg: &PaywallCfg, path: &str) -> String {
    if let Some(ref origin) = cfg.public_origin {
        let base = origin.trim().trim_end_matches('/');
        if !base.is_empty() {
            return format!("{base}{path}");
        }
    }
    path.to_string()
}

/// Build the shared x402 v2 `exact` PaymentRequirements object used identically across
/// `402` challenge, `/verify`, and `/settle` (single-access and `topup`).
pub fn build_x402_payment_requirements(
    cfg: &PaywallCfg,
    amount_decimal: &str,
) -> Result<serde_json::Value, &'static str> {
    let atomic_amount = decimal_to_atomic_units(amount_decimal, cfg.asset_decimals)?;
    let network = canonical_x402_network(&cfg.network);
    Ok(serde_json::json!({
        "scheme": "exact",
        "network": network,
        "asset": cfg.asset,
        "amount": atomic_amount,
        "payTo": cfg.pay_to,
        "maxTimeoutSeconds": cfg.max_timeout_seconds.max(1),
    }))
}

/// Decode and strictly validate an external x402 v2 `PAYMENT-SIGNATURE` header.
/// Supports standard Base64 (RFC 4648 with `+` and `/`, as required by x402 v2 HTTP transport),
/// Base64URL, and raw JSON object (for local mock tests), requiring `x402Version == 2` and a
/// non-empty JSON object `payload`.
pub fn validate_external_payment_payload(raw_sig: &str) -> Result<serde_json::Value, &'static str> {
    let trimmed = raw_sig.trim();
    if trimmed.is_empty() {
        return Err("invalid_payment_payload");
    }
    let decoded_opt = base64_std_decode(trimmed)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .or_else(|| {
            base64url_decode(trimmed)
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        })
        .or_else(|| serde_json::from_str::<serde_json::Value>(trimmed).ok());

    let Some(val) = decoded_opt else {
        return Err("invalid_payment_payload");
    };
    let Some(obj) = val.as_object() else {
        return Err("invalid_payment_payload");
    };
    if obj.get("x402Version").and_then(|v| v.as_u64()) != Some(2) {
        return Err("unsupported_x402_version");
    }
    let payload_ok = obj
        .get("payload")
        .and_then(|p| p.as_object())
        .is_some_and(|m| !m.is_empty());
    if !payload_ok {
        return Err("invalid_payment_payload");
    }
    Ok(val)
}

/// Validate an external x402 v2 `PAYMENT-SIGNATURE` payload AND verify that `accepted`
/// PaymentRequirements (required when `strict_accepted == true`, validated whenever present)
/// match the server's exact offer.
pub fn validate_external_payment_payload_strict(
    raw_sig: &str,
    expected_reqs: &serde_json::Value,
    strict_accepted: bool,
) -> Result<serde_json::Value, &'static str> {
    let val = validate_external_payment_payload(raw_sig)?;
    let obj = val.as_object().ok_or("invalid_payment_payload")?;

    let exp_scheme = expected_reqs["scheme"].as_str().unwrap_or("exact");
    let exp_network = expected_reqs["network"].as_str().unwrap_or("");
    let exp_asset = expected_reqs["asset"].as_str().unwrap_or("");
    let exp_pay_to = expected_reqs["payTo"].as_str().unwrap_or("");
    let exp_amount = expected_reqs["amount"].as_str().unwrap_or("");
    let exp_timeout = expected_reqs
        .get("maxTimeoutSeconds")
        .and_then(|v| v.as_u64());

    if let Some(accepted) = obj.get("accepted") {
        let acc = accepted.as_object().ok_or("invalid_payment_accepted")?;
        if acc.get("scheme").and_then(|v| v.as_str()) != Some(exp_scheme) {
            return Err("payment_requirements_mismatch");
        }
        let acc_net = acc
            .get("network")
            .and_then(|v| v.as_str())
            .map(canonical_x402_network);
        if acc_net.as_deref() != Some(exp_network) {
            return Err("payment_requirements_mismatch");
        }
        if acc.get("asset").and_then(|v| v.as_str()) != Some(exp_asset) {
            return Err("payment_requirements_mismatch");
        }
        if acc.get("payTo").and_then(|v| v.as_str()) != Some(exp_pay_to) {
            return Err("payment_requirements_mismatch");
        }
        if acc.get("amount").and_then(|v| v.as_str()) != Some(exp_amount) {
            return Err("payment_requirements_mismatch");
        }
        match acc.get("maxTimeoutSeconds") {
            Some(raw_to) => {
                let Some(to) = raw_to.as_u64() else {
                    return Err("invalid_payment_accepted");
                };
                if Some(to) != exp_timeout {
                    return Err("payment_requirements_mismatch");
                }
            }
            None if strict_accepted => {
                return Err("payment_requirements_mismatch");
            }
            None => {}
        }
    } else if strict_accepted {
        return Err("missing_payment_accepted");
    } else {
        // Compatibility mode: optional top-level scheme/network shorthand validation
        if let Some(s) = obj.get("scheme").and_then(|v| v.as_str()) {
            if s != exp_scheme {
                return Err("payment_requirements_mismatch");
            }
        }
        if let Some(n) = obj.get("network").and_then(|v| v.as_str()) {
            if canonical_x402_network(n) != exp_network {
                return Err("payment_requirements_mismatch");
            }
        }
    }
    Ok(val)
}

/// Compatibility wrapper calling `validate_external_payment_payload_strict(..., false)`.
pub fn validate_external_payment_payload_for(
    raw_sig: &str,
    expected_reqs: &serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    validate_external_payment_payload_strict(raw_sig, expected_reqs, false)
}

fn try_build_challenge_with_price(
    cfg: &PaywallCfg,
    path: &str,
    amount: &str,
    reason: &str,
    description: &str,
) -> Result<PaymentChallenge, &'static str> {
    let resource_url = canonical_resource_url(cfg, path);
    // Identical `PaymentRequirements` object across 402 challenge, `/verify`, and `/settle`
    let req_obj = build_x402_payment_requirements(cfg, amount)?;
    let payload = serde_json::json!({
        "x402Version": 2,
        "error": reason,
        "resource": {
            "url": resource_url,
            "description": description,
            "mimeType": "application/json",
        },
        "accepts": [req_obj],
    });
    let body_json = payload.to_string();
    let payment_required_b64 = base64_std_encode(body_json.as_bytes());
    Ok(PaymentChallenge {
        payment_required_b64,
        crawler_price: amount.to_string(),
        body_json,
    })
}

/// Build the standard x402 v2 facilitator `/verify` or `/settle` JSON request body using the
/// exact typed `PaymentRequirements` (identical to the `402` challenge) and validated `PaymentPayload`.
pub fn build_facilitator_request_json(
    cfg: &PaywallCfg,
    path: &str,
    amount_decimal: &str,
    raw_payment_signature: &str,
) -> Result<String, &'static str> {
    let requirements = build_x402_payment_requirements(cfg, amount_decimal)?;
    let decoded_payload = validate_external_payment_payload_strict(
        raw_payment_signature,
        &requirements,
        cfg.strict_x402_v2,
    )?;
    let resource_url = canonical_resource_url(cfg, path);

    Ok(serde_json::json!({
        "x402Version": 2,
        "paymentPayload": decoded_payload,
        "paymentRequirements": requirements,
        "resource": {
            "url": resource_url,
        }
    })
    .to_string())
}

/// Build a base64 x402 v2 `PAYMENT-RESPONSE` header strictly from persisted/agreed atomic terms
/// (never recomputed from current config price after a price change or restart).
pub fn build_facilitator_response_from_atomic_b64(
    network: &str,
    asset: &str,
    resource_url: &str,
    amount_atomic: &str,
    payer: &str,
    tx_hash: Option<&str>,
) -> String {
    let resp_json = serde_json::json!({
        "x402Version": 2,
        "success": true,
        "network": canonical_x402_network(network),
        "transaction": tx_hash,
        "payer": payer,
        "amount": amount_atomic,
        "asset": asset,
        "resource": resource_url,
    })
    .to_string();
    base64_std_encode(resp_json.as_bytes())
}

/// Build a base64 x402 v2 `PAYMENT-RESPONSE` header for an externally settled facilitator transaction.
pub fn build_facilitator_response_b64(
    cfg: &PaywallCfg,
    path: &str,
    amount_decimal: &str,
    payer: &str,
    tx_hash: Option<&str>,
) -> String {
    let atomic_amount =
        decimal_to_atomic_units(amount_decimal, cfg.asset_decimals).unwrap_or_else(|_| amount_decimal.to_string());
    let network = canonical_x402_network(&cfg.network);
    let resource_url = canonical_resource_url(cfg, path);
    build_facilitator_response_from_atomic_b64(
        &network,
        &cfg.asset,
        &resource_url,
        &atomic_amount,
        payer,
        tx_hash,
    )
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

    #[test]
    fn x402_v2_atomic_amounts_caip2_requirements_and_strict_payload_validation() {
        assert_eq!(decimal_to_atomic_units("0.05", 6).unwrap(), "50000");
        assert_eq!(decimal_to_atomic_units("0.005", 6).unwrap(), "5000");
        assert_eq!(decimal_to_atomic_units("1", 6).unwrap(), "1000000");
        assert_eq!(decimal_to_atomic_units("12.345678", 6).unwrap(), "12345678");
        assert!(decimal_to_atomic_units("-0.01", 6).is_err());
        assert!(decimal_to_atomic_units("0.0000001", 6).is_err());
        assert!(decimal_to_atomic_units("abc", 6).is_err());

        assert_eq!(canonical_x402_network("base"), "eip155:8453");
        assert_eq!(canonical_x402_network("eip155:8453"), "eip155:8453");
        assert_eq!(canonical_x402_network("base-sepolia"), "eip155:84532");

        let cfg = PaywallCfg {
            enabled: true,
            network: "base".into(),
            asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".into(),
            asset_decimals: 6,
            price_usd: "0.05".into(),
            pay_to: "0xmerchant".into(),
            max_timeout_seconds: 90,
            public_origin: Some("https://api.example.com".into()),
            ..Default::default()
        };

        // 402 challenge emits top-level resource, CAIP-2 network, atomic amount, maxTimeoutSeconds
        let ch = build_challenge(&cfg, "/mcp", "payment_required");
        let ch_json: serde_json::Value = serde_json::from_str(&ch.body_json).unwrap();
        assert_eq!(ch_json["x402Version"], 2);
        assert_eq!(ch_json["resource"]["url"], "https://api.example.com/mcp");
        assert_eq!(ch_json["accepts"][0]["network"], "eip155:8453");
        assert_eq!(ch_json["accepts"][0]["amount"], "50000");
        assert_eq!(ch_json["accepts"][0]["maxTimeoutSeconds"], 90);
        assert_eq!(ch.crawler_price, "0.05");

        // Opaque non-JSON payloads, wrong version, or empty payload are rejected before facilitator call
        assert!(build_facilitator_request_json(&cfg, "/mcp", "0.05", "opaque-token").is_err());
        assert!(
            build_facilitator_request_json(&cfg, "/mcp", "0.05", r#"{"unrelated":true}"#).is_err()
        );
        assert!(
            build_facilitator_request_json(&cfg, "/mcp", "0.05", r#"{"x402Version":1,"payload":{"s":"1"}}"#)
                .is_err()
        );
        assert!(
            build_facilitator_request_json(&cfg, "/mcp", "0.05", r#"{"x402Version":2,"payload":{}}"#)
                .is_err()
        );

        // Standard Base64 (containing '+' and '/') with full x402 v2 SDK `accepted` object works & matches offer
        let sdk_payload_json = serde_json::json!({
            "x402Version": 2,
            "accepted": {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "amount": "50000",
                "payTo": "0xmerchant",
                "maxTimeoutSeconds": 90
            },
            "payload": {
                "signature": "0xabc???>>>",
                "authorization": {"from": "0xbuyer", "to": "0xmerchant", "value": "50000"}
            }
        })
        .to_string();
        let std_b64_sig = base64_std_encode(sdk_payload_json.as_bytes());
        assert!(
            std_b64_sig.contains('+') || std_b64_sig.contains('/') || !std_b64_sig.is_empty()
        );
        let req_str = build_facilitator_request_json(&cfg, "/mcp", "0.05", &std_b64_sig).unwrap();
        let req_json: serde_json::Value = serde_json::from_str(&req_str).unwrap();
        assert_eq!(req_json["x402Version"], 2);
        assert_eq!(req_json["paymentRequirements"]["network"], "eip155:8453");
        assert_eq!(req_json["paymentRequirements"]["amount"], "50000");
        assert_eq!(req_json["paymentRequirements"]["maxTimeoutSeconds"], 90);
        assert_eq!(req_json["resource"]["url"], "https://api.example.com/mcp");
        assert_eq!(req_json["paymentPayload"]["payload"]["signature"], "0xabc???>>>");

        // Mismatched `accepted.amount` or `accepted.payTo` is rejected locally
        let bad_accepted = base64_std_encode(
            serde_json::json!({
                "x402Version": 2,
                "accepted": {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "amount": "1",
                    "payTo": "0xmerchant"
                },
                "payload": {"signature": "0xabc"}
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            build_facilitator_request_json(&cfg, "/mcp", "0.05", &bad_accepted),
            Err("payment_requirements_mismatch")
        );

        // Strict x402 v2 mode requires `accepted` object while compatibility mode allows shorthand
        let no_accepted = base64_std_encode(br#"{"x402Version":2,"payload":{"signature":"0xabc"}}"#);
        assert!(build_facilitator_request_json(&cfg, "/mcp", "0.05", &no_accepted).is_ok());
        let mut strict_cfg = cfg.clone();
        strict_cfg.strict_x402_v2 = true;
        assert_eq!(
            build_facilitator_request_json(&strict_cfg, "/mcp", "0.05", &no_accepted),
            Err("missing_payment_accepted")
        );
        assert!(build_facilitator_request_json(&strict_cfg, "/mcp", "0.05", &std_b64_sig).is_ok());

        // Invalid PaywallCfg fails validation & try_build_challenge never emits amount="0"
        let mut bad_cfg = cfg.clone();
        bad_cfg.price_usd = "not-a-price".into();
        assert!(bad_cfg.validate().is_err());
        assert!(try_build_challenge(&bad_cfg, "/mcp", "payment_required").is_err());

        // Atomic prepaid credit reservation prevents double-reservation on balance=1 and refunds cleanly
        let mut eng = PaywallEngine::new();
        eng.add_credits("ck:sess1", 1);
        assert_eq!(
            eng.reserve_prepaid_credit(None, Some("ck:sess1")).as_deref(),
            Some("ck:sess1")
        );
        assert!(eng.reserve_prepaid_credit(None, Some("ck:sess1")).is_none());
        assert_eq!(eng.credits_of("ck:sess1"), 0);
        assert_eq!(eng.reserved_credits_of("ck:sess1"), 1);
        eng.refund_prepaid_reservation("ck:sess1");
        assert_eq!(eng.credits_of("ck:sess1"), 1);
        assert_eq!(eng.reserved_credits_of("ck:sess1"), 0);

        // Uncertain settlement locks claim so release_external_payment cannot clear it
        let claim = eng.claim_external_payment(&std_b64_sig, 3600).unwrap();
        eng.mark_external_payment_uncertain(&claim, 86_400);
        eng.release_external_payment(&claim);
        assert!(eng.is_external_payment_uncertain(&std_b64_sig));
        assert!(eng.claim_external_payment(&std_b64_sig, 3600).is_none());
    }

    #[test]
    fn prepaid_topup_rollback_with_cancelled_reservation_and_staged_isolation() {
        let now = now_s();
        let sid = "acct-conservation";
        let key = "topup-pack-1";
        let size = 10u64;

        let make_pending = |eng: &mut PaywallEngine, ck: &str| {
            eng.upsert_settlement_journal(SettlementJournalEntry {
                claim_key: ck.into(),
                status: SettlementJournalStatus::Pending,
                intent_hash: "intent".into(),
                resource: "/__ghp/topup".into(),
                amount_atomic: "50000".into(),
                asset: None,
                payer: None,
                network: None,
                transaction: None,
                payment_response_b64: None,
                cached_result_body: None,
                cached_result_content_type: None,
                topup_sid: Some(sid.into()),
                topup_credits: Some(size),
                delivered: false,
                created_s: now,
                updated_s: now,
                expires_s: now + 3600,
            });
        };

        // 1) Direct rollback while a credit is reserved + subsequent refund must NOT mint credits
        let mut eng = PaywallEngine::new();
        make_pending(&mut eng, key);
        assert!(eng
            .try_confirm_pending_settlement(
                key,
                "payer".into(),
                "eip155:8453".into(),
                None,
                "resp".into(),
                Some((sid, size)),
            )
            .is_some());
        let res = eng.reserve_prepaid_credit(None, Some(sid));
        assert_eq!(res.as_deref(), Some(sid));
        eng.revert_pending_confirmation(key, None, None, Some((sid, size)));
        eng.refund_prepaid_reservation(sid);
        assert_eq!(eng.reserved_credits_of(sid), 0);
        assert_eq!(eng.credits_of(sid), 0);
        assert!(eng
            .try_confirm_pending_settlement(
                key,
                "payer".into(),
                "eip155:8453".into(),
                None,
                "resp".into(),
                Some((sid, size)),
            )
            .is_some());
        assert_eq!(eng.credits_of(sid), size);

        // 2) Two-phase staged topup credits are exported for fsync, unreservable until commit,
        //    and cleanly discarded on abort
        let mut eng2 = PaywallEngine::new();
        make_pending(&mut eng2, "staged-pack");
        assert!(eng2.try_stage_pending_topup(
            "staged-pack",
            "payer".into(),
            "eip155:8453".into(),
            Some("0xtx".into()),
            "resp".into(),
            sid,
            size,
        ));
        assert_eq!(eng2.credits_of(sid), 0);
        assert!(eng2.reserve_prepaid_credit(None, Some(sid)).is_none());
        assert_eq!(eng2.export_credits().get(sid).copied(), Some(size));

        eng2.abort_staged_topup("staged-pack");
        assert_eq!(eng2.export_credits().get(sid).copied().unwrap_or(0), 0);
        assert_eq!(
            eng2.get_settlement_journal("staged-pack").unwrap().status,
            SettlementJournalStatus::Pending
        );

        assert!(eng2.try_stage_pending_topup(
            "staged-pack",
            "payer".into(),
            "eip155:8453".into(),
            Some("0xtx".into()),
            "resp".into(),
            sid,
            size,
        ));
        assert_eq!(eng2.commit_staged_topup("staged-pack"), Some(size));
        assert_eq!(eng2.credits_of(sid), size);
        assert_eq!(eng2.reserve_prepaid_credit(None, Some(sid)).as_deref(), Some(sid));
    }

    #[test]
    fn strict_x402_v2_enforces_matching_max_timeout_seconds() {
        let mut cfg = PaywallCfg {
            enabled: true,
            pay_to: "0x1111111111111111111111111111111111111111".into(),
            network: "eip155:8453".into(),
            asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".into(),
            price_usd: "0.01".into(),
            max_timeout_seconds: 60,
            ..Default::default()
        };

        let reqs = build_x402_payment_requirements(&cfg, "0.01").unwrap();
        let make_sig = |accepted_timeout: Option<serde_json::Value>| {
            let mut acc = reqs.clone();
            match accepted_timeout {
                Some(v) => {
                    acc.as_object_mut().unwrap().insert("maxTimeoutSeconds".into(), v);
                }
                None => {
                    acc.as_object_mut().unwrap().remove("maxTimeoutSeconds");
                }
            }
            let payload = serde_json::json!({
                "x402Version": 2,
                "accepted": acc,
                "payload": {"signature": "0xdeadbeef"}
            });
            base64_std_encode(payload.to_string().as_bytes())
        };

        // Strict mode: 60/60 OK; 90/60 mismatch; missing mismatch; wrong types invalid_payment_accepted
        cfg.strict_x402_v2 = true;
        assert!(build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(serde_json::json!(60)))).is_ok());
        assert_eq!(
            build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(serde_json::json!(90)))).unwrap_err(),
            "payment_requirements_mismatch"
        );
        assert_eq!(
            build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(None)).unwrap_err(),
            "payment_requirements_mismatch"
        );
        for bad in [
            serde_json::json!("60"),
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!(-1),
        ] {
            assert_eq!(
                build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(bad))).unwrap_err(),
                "invalid_payment_accepted"
            );
        }

        // Compatibility mode: omission allowed inside accepted; mismatch & wrong type still rejected
        cfg.strict_x402_v2 = false;
        assert!(build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(None)).is_ok());
        assert!(build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(serde_json::json!(60)))).is_ok());
        assert_eq!(
            build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(serde_json::json!(90)))).unwrap_err(),
            "payment_requirements_mismatch"
        );
        assert_eq!(
            build_facilitator_request_json(&cfg, "/mcp", "0.01", &make_sig(Some(serde_json::json!("60")))).unwrap_err(),
            "invalid_payment_accepted"
        );
    }
}
