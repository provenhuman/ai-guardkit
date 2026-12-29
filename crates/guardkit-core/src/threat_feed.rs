//! Ed25519-signed hot-reloadable Threat Feed (`JA4`, `JA4H`, UA substrings, CIDR blocks).
//!
//! Allows operators and threat-intelligence pipelines to update bot/browser fingerprint
//! databases and IP/CIDR blocklists at runtime (`POST /feed` or `threat_feed.path`) without
//! recompiling GuardKit, with strict Ed25519 signature verification and expiry enforcement.

use std::net::IpAddr;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::allowlist::ip_matches_rule;
use crate::now_s;

const FEED_DOMAIN_PREFIX: &str = "guardkit/threat-feed/v1\n";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct ThreatFeedCfg {
    /// Trusted Ed25519 publisher public keys (64 lowercase hex chars).
    /// When non-empty, only feeds signed by one of these keys are accepted.
    pub trusted_keys: Vec<String>,
    /// Optional local file path loaded at startup (and on `/reload`) containing a `SignedThreatFeed` JSON.
    pub path: Option<String>,
    /// Allow unsigned feeds in local dev/testing (default: false — signatures required).
    pub allow_unsigned: bool,
}

/// Signed threat intelligence payload.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ThreatFeed {
    pub version: u32,
    pub feed_id: String,
    pub issued_s: u64,
    pub expires_s: u64,
    /// Exact JA4 strings or prefixes ending with `_` classified as known bots/scrapers.
    pub blocked_ja4: Vec<String>,
    /// Exact JA4 strings or prefixes ending with `_` classified as known legitimate browsers.
    pub browser_ja4: Vec<String>,
    /// Exact JA4H strings or prefixes ending with `_` classified as automated/malicious HTTP clients.
    pub blocked_ja4h: Vec<String>,
    /// Lowercase UA substrings flagged as `threat_feed_hit`.
    pub blocked_ua_substrings: Vec<String>,
    /// Exact IPv4/IPv6 addresses or CIDR blocks flagged as `threat_feed_hit`.
    pub blocked_cidrs: Vec<String>,
}

/// Envelope pairing a [`ThreatFeed`] with its publisher public key and Ed25519 signature.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedThreatFeed {
    pub feed: ThreatFeed,
    pub publisher_pk: String,
    pub signature: String,
}

/// Match result when inspecting a request against the active threat feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreatFeedMatch {
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct ThreatFeedStore {
    active: Option<ThreatFeed>,
}

impl ThreatFeedStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate expiration, publisher trust, Ed25519 signature, and anti-rollback version
    /// without mutating the active feed.
    pub fn validate_signed(
        &self,
        signed: &SignedThreatFeed,
        cfg: &ThreatFeedCfg,
    ) -> Result<usize, &'static str> {
        let now = now_s();
        if signed.feed.expires_s > 0 && now >= signed.feed.expires_s {
            return Err("feed_expired");
        }
        if !cfg.allow_unsigned {
            if cfg.trusted_keys.is_empty() {
                return Err("no_trusted_feed_keys");
            }
            if !cfg
                .trusted_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&signed.publisher_pk))
            {
                return Err("untrusted_feed_publisher");
            }
            verify_feed_signature(&signed.feed, &signed.publisher_pk, &signed.signature)?;
        }
        // Prevent rollback to an older feed version with the same feed_id
        if let Some(ref cur) = self.active {
            if !signed.feed.feed_id.is_empty()
                && cur.feed_id == signed.feed.feed_id
                && signed.feed.version < cur.version
            {
                return Err("feed_version_rollback");
            }
        }
        Ok(signed.feed.blocked_ja4.len()
            + signed.feed.browser_ja4.len()
            + signed.feed.blocked_ja4h.len()
            + signed.feed.blocked_ua_substrings.len()
            + signed.feed.blocked_cidrs.len())
    }

    /// Verify Ed25519 signature, publisher trust, and expiration, then atomically replace active feed.
    pub fn load_signed(
        &mut self,
        signed: SignedThreatFeed,
        cfg: &ThreatFeedCfg,
    ) -> Result<usize, &'static str> {
        let count = self.validate_signed(&signed, cfg)?;
        self.active = Some(signed.feed);
        Ok(count)
    }

    pub fn active_summary(&self) -> serde_json::Value {
        match &self.active {
            Some(f) => serde_json::json!({
                "loaded": true,
                "feed_id": f.feed_id,
                "version": f.version,
                "issued_s": f.issued_s,
                "expires_s": f.expires_s,
                "blocked_ja4": f.blocked_ja4.len(),
                "browser_ja4": f.browser_ja4.len(),
                "blocked_ja4h": f.blocked_ja4h.len(),
                "blocked_ua_substrings": f.blocked_ua_substrings.len(),
                "blocked_cidrs": f.blocked_cidrs.len(),
            }),
            None => serde_json::json!({ "loaded": false }),
        }
    }

    /// Returns `Some(true)` if JA4 is allowlisted as a known browser, `Some(false)` if denylisted.
    pub fn classify_ja4(&self, ja4: &str) -> Option<bool> {
        let f = self.active.as_ref()?;
        if f.expires_s > 0 && now_s() >= f.expires_s {
            return None;
        }
        if matches_fp_list(ja4, &f.blocked_ja4) {
            return Some(false);
        }
        if matches_fp_list(ja4, &f.browser_ja4) {
            return Some(true);
        }
        None
    }

    /// Check IP/CIDR, JA4, JA4H, and UA against the active threat feed.
    pub fn check_request(
        &self,
        ip: &str,
        ua_lower: &str,
        ja4: Option<&str>,
        ja4h: Option<&str>,
    ) -> Option<ThreatFeedMatch> {
        let f = self.active.as_ref()?;
        if f.expires_s > 0 && now_s() >= f.expires_s {
            return None;
        }
        if let Some(j) = ja4 {
            if matches_fp_list(j, &f.blocked_ja4) {
                return Some(ThreatFeedMatch {
                    reason: "feed_blocked_ja4",
                });
            }
        }
        if let Some(jh) = ja4h {
            if matches_fp_list(jh, &f.blocked_ja4h) {
                return Some(ThreatFeedMatch {
                    reason: "feed_blocked_ja4h",
                });
            }
        }
        if !ua_lower.is_empty()
            && f.blocked_ua_substrings
                .iter()
                .any(|p| !p.is_empty() && ua_lower.contains(&p.to_ascii_lowercase()))
        {
            return Some(ThreatFeedMatch {
                reason: "feed_blocked_ua",
            });
        }
        if !f.blocked_cidrs.is_empty() {
            if let Ok(parsed_ip) = ip.parse::<IpAddr>() {
                if f.blocked_cidrs
                    .iter()
                    .any(|pat| ip_matches_rule(parsed_ip, pat.trim()))
                {
                    return Some(ThreatFeedMatch {
                        reason: "feed_blocked_cidr",
                    });
                }
            }
        }
        None
    }
}

fn matches_fp_list(fp: &str, list: &[String]) -> bool {
    list.iter().any(|entry| {
        let e = entry.trim();
        if e.is_empty() {
            return false;
        }
        if e.ends_with('_') {
            fp.starts_with(e)
        } else {
            fp == e
        }
    })
}

fn canonical_feed_bytes(feed: &ThreatFeed) -> Vec<u8> {
    let val = serde_json::to_value(feed).unwrap_or(serde_json::Value::Null);
    let canon = canonical_json(&val);
    let mut out = Vec::with_capacity(FEED_DOMAIN_PREFIX.len() + canon.len());
    out.extend_from_slice(FEED_DOMAIN_PREFIX.as_bytes());
    out.extend_from_slice(canon.as_bytes());
    out
}

fn canonical_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".into()),
    }
}

/// Sign a [`ThreatFeed`] with an Ed25519 secret key (64 hex chars).
pub fn sign_feed(feed: ThreatFeed, secret_hex: &str) -> Result<SignedThreatFeed, &'static str> {
    let sk_bytes = hex_decode_32(secret_hex).ok_or("invalid_secret_key")?;
    let sk = SigningKey::from_bytes(&sk_bytes);
    let pk_hex = hex_encode(&sk.verifying_key().to_bytes());
    let msg = canonical_feed_bytes(&feed);
    let sig = sk.sign(&msg);
    Ok(SignedThreatFeed {
        feed,
        publisher_pk: pk_hex,
        signature: hex_encode(&sig.to_bytes()),
    })
}

pub fn verify_feed_signature(
    feed: &ThreatFeed,
    publisher_pk_hex: &str,
    sig_hex: &str,
) -> Result<(), &'static str> {
    let pk_bytes = hex_decode_32(publisher_pk_hex).ok_or("invalid_publisher_pk")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid_publisher_pk")?;
    let sig_bytes = hex_decode_64(sig_hex).ok_or("invalid_signature_encoding")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = canonical_feed_bytes(feed);
    vk.verify(&msg, &sig).map_err(|_| "invalid_feed_signature")
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode_vec(s)?;
    bytes.try_into().ok()
}

fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    let bytes = hex_decode_vec(s)?;
    bytes.try_into().ok()
}

fn hex_decode_vec(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if !t.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    for i in (0..t.len()).step_by(2) {
        out.push(u8::from_str_radix(&t[i..i + 2], 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mandate::generate_keypair;

    #[test]
    fn signed_threat_feed_verifies_blocks_and_prevents_tamper_and_rollback() {
        let (pk, sk) = generate_keypair();
        let cfg = ThreatFeedCfg {
            trusted_keys: vec![pk.clone()],
            path: None,
            allow_unsigned: false,
        };
        let now = now_s();
        let feed_v2 = ThreatFeed {
            version: 2,
            feed_id: "core-intel".into(),
            issued_s: now,
            expires_s: now + 3600,
            blocked_ja4: vec!["t13i040500_".into()],
            browser_ja4: vec!["t13d1516h2_8daaf6152771_b186095e22b6".into()],
            blocked_ja4h: vec!["po11nn020000_".into()],
            blocked_ua_substrings: vec!["evil-crawler/1.0".into()],
            blocked_cidrs: vec!["198.51.100.0/24".into()],
        };
        let signed = sign_feed(feed_v2.clone(), &sk).unwrap();
        let mut store = ThreatFeedStore::new();
        assert_eq!(store.load_signed(signed.clone(), &cfg), Ok(5));

        // Matches JA4, JA4H, UA, CIDR
        assert_eq!(
            store
                .check_request("1.2.3.4", "mozilla", Some("t13i040500_aaa_bbb"), None)
                .unwrap()
                .reason,
            "feed_blocked_ja4"
        );
        assert_eq!(
            store
                .check_request("1.2.3.4", "mozilla", None, Some("po11nn020000_aaa_000_000"))
                .unwrap()
                .reason,
            "feed_blocked_ja4h"
        );
        assert_eq!(
            store
                .check_request("1.2.3.4", "evil-crawler/1.0", None, None)
                .unwrap()
                .reason,
            "feed_blocked_ua"
        );
        assert_eq!(
            store
                .check_request("198.51.100.42", "mozilla", None, None)
                .unwrap()
                .reason,
            "feed_blocked_cidr"
        );
        assert_eq!(
            store.classify_ja4("t13d1516h2_8daaf6152771_b186095e22b6"),
            Some(true)
        );

        // Tampered payload fails signature check
        let mut tampered = signed;
        tampered.feed.blocked_cidrs.push("0.0.0.0/0".into());
        assert_eq!(store.load_signed(tampered, &cfg), Err("invalid_feed_signature"));

        // Rollback to v1 fails
        let mut feed_v1 = feed_v2;
        feed_v1.version = 1;
        let signed_v1 = sign_feed(feed_v1, &sk).unwrap();
        assert_eq!(store.load_signed(signed_v1, &cfg), Err("feed_version_rollback"));
    }
}
