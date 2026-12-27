//! Reversible per-session watermarking & canary leak attribution (no I/O).
//!
//! Encodes a compact, MAC-signed session attribution token into a 4-symbol zero-width
//! Unicode alphabet framed by `\u{FEFF}` sentinels so it survives naive HTML-to-text
//! extraction and can later be decoded from leaked LLM outputs or scraped corpora.

use serde::{Deserialize, Serialize};

use crate::obs::constant_time_eq;
use crate::{hmac_sha256_hex, sha256hex};

const SENTINEL: char = '\u{FEFF}';
const ZW_ALPHABET: [char; 4] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}'];

/// Attribution record stored server-side for canary IDs (fallback when zero-width chars are stripped).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionRecord {
    pub canary_id: String,
    pub sid: String,
    pub ja4: Option<String>,
    pub path: String,
    pub issued_s: u64,
}

/// Decoded zero-width watermark recovered from a leaked text snippet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecodedWatermark {
    pub sid_tag: String,
    pub ts_s: u64,
    pub ja4_hint: Option<String>,
    pub mac: String,
    pub verified: bool,
    pub raw_payload: String,
}

/// Build a compact signed payload string: `w2|<sid_tag>|<ts_base36>|<ja4_hint>|<hmac16>`.
/// Uses RFC 2104 HMAC-SHA256 truncated to 64 bits (16 hex chars) verified in constant time.
pub fn build_payload(sid: &str, ts_s: u64, ja4: Option<&str>, secret: &str) -> String {
    let sid_tag = sanitize_field(sid, 16);
    let ts_b36 = to_base36(ts_s);
    let ja4_hint = ja4
        .map(|j| sanitize_field(j, 10))
        .unwrap_or_else(|| "-".to_string());
    let body = format!("w2|{sid_tag}|{ts_b36}|{ja4_hint}");
    let mac = compute_mac_v2(&body, secret);
    format!("{body}|{mac}")
}

/// Encode an arbitrary ASCII/UTF-8 payload into a sentinel-framed zero-width Unicode string.
pub fn encode_zero_width(payload: &str) -> String {
    let bytes = payload.as_bytes();
    let mut out = String::with_capacity(bytes.len() * 4 * 3 + 6);
    out.push(SENTINEL);
    for &b in bytes {
        out.push(ZW_ALPHABET[((b >> 6) & 0x03) as usize]);
        out.push(ZW_ALPHABET[((b >> 4) & 0x03) as usize]);
        out.push(ZW_ALPHABET[((b >> 2) & 0x03) as usize]);
        out.push(ZW_ALPHABET[(b & 0x03) as usize]);
    }
    out.push(SENTINEL);
    out
}

/// Build and encode a signed per-session zero-width watermark in one call.
pub fn make_session_watermark(sid: &str, ts_s: u64, ja4: Option<&str>, secret: &str) -> String {
    let payload = build_payload(sid, ts_s, ja4, secret);
    encode_zero_width(&payload)
}

/// Build a visible metadata canary identifier (`gk-ref-<12 hex>`).
pub fn make_canary_id(sid: &str, ts_s: u64, path: &str, secret: &str) -> String {
    let digest = sha256hex(&format!("{secret}|{sid}|{ts_s}|{path}"));
    format!("gk-ref-{}", &digest[..12])
}

/// Scan any leaked text (LLM response, scraped markdown, raw HTML) and extract all
/// zero-width watermarks. If `secret` is `Some`, checks the MAC signature.
pub fn extract_watermarks(text: &str, secret: Option<&str>) -> Vec<DecodedWatermark> {
    let mut results = Vec::new();
    let mut in_frame = false;
    let mut symbols: Vec<u8> = Vec::new();

    for ch in text.chars() {
        if ch == SENTINEL {
            if in_frame && !symbols.is_empty() {
                if let Some(decoded) = decode_symbols(&symbols, secret) {
                    results.push(decoded);
                }
                symbols.clear();
                in_frame = false;
            } else {
                symbols.clear();
                in_frame = true;
            }
            continue;
        }
        if in_frame {
            if let Some(bits) = zw_to_bits(ch) {
                symbols.push(bits);
            } else {
                // Non-zero-width character broke the frame; abort this candidate.
                symbols.clear();
                in_frame = false;
            }
        }
    }

    results
}

/// Extract visible canary IDs (`gk-ref-<12 hex>`) from any text snippet.
pub fn extract_canary_ids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let marker = "gk-ref-";
    let mut rest = text;
    while let Some(idx) = rest.find(marker) {
        let after = &rest[idx + marker.len()..];
        if after.len() >= 12 && after.as_bytes()[..12].iter().all(|b| b.is_ascii_hexdigit()) {
            let id = format!("{marker}{}", after[..12].to_ascii_lowercase());
            if !out.contains(&id) {
                out.push(id);
            }
            rest = &after[12..];
        } else {
            rest = &rest[idx + marker.len()..];
        }
    }
    out
}

fn decode_symbols(symbols: &[u8], secret: Option<&str>) -> Option<DecodedWatermark> {
    if symbols.is_empty() || symbols.len() % 4 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(symbols.len() / 4);
    for chunk in symbols.as_chunks::<4>().0 {
        let b = (chunk[0] << 6) | (chunk[1] << 4) | (chunk[2] << 2) | chunk[3];
        bytes.push(b);
    }
    let raw = String::from_utf8(bytes).ok()?;
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() != 5 || (parts[0] != "w2" && parts[0] != "w1") {
        return None;
    }
    let version = parts[0];
    let sid_tag = parts[1].to_string();
    let ts_s = u64::from_str_radix(parts[2], 36).ok()?;
    let ja4_hint = if parts[3] == "-" || parts[3].is_empty() {
        None
    } else {
        Some(parts[3].to_string())
    };
    let mac = parts[4].to_string();
    let body = format!("{version}|{}|{}|{}", parts[1], parts[2], parts[3]);
    let verified = secret
        .map(|sec| {
            let expected = if version == "w2" {
                compute_mac_v2(&body, sec)
            } else {
                compute_mac_v1(&body, sec)
            };
            constant_time_eq(expected.as_bytes(), mac.as_bytes())
        })
        .unwrap_or(false);

    Some(DecodedWatermark {
        sid_tag,
        ts_s,
        ja4_hint,
        mac,
        verified,
        raw_payload: raw,
    })
}

fn zw_to_bits(ch: char) -> Option<u8> {
    match ch {
        '\u{200B}' => Some(0),
        '\u{200C}' => Some(1),
        '\u{200D}' => Some(2),
        '\u{2060}' => Some(3),
        _ => None,
    }
}

/// RFC 2104 HMAC-SHA256 truncated to 64 bits (16 lowercase hex chars) for `w2` watermarks.
fn compute_mac_v2(body: &str, secret: &str) -> String {
    hmac_sha256_hex(secret.as_bytes(), body.as_bytes())[..16].to_string()
}

/// Legacy `w1` MAC verifier kept for decoding historical watermarks only.
fn compute_mac_v1(body: &str, secret: &str) -> String {
    sha256hex(&format!("{secret}|{body}"))[..8].to_string()
}

fn sanitize_field(s: &str, max_len: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_'))
        .take(max_len)
        .collect()
}

fn to_base36(mut n: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_string();
    }
    let mut chars = Vec::new();
    while n > 0 {
        chars.push(DIGITS[(n % 36) as usize] as char);
        n /= 36;
    }
    chars.into_iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_signed_watermark_in_prose() {
        let secret = "test-secret-key";
        let wm = make_session_watermark("ck:deadbeef01", 1_766_670_000, Some("t13d1516h2_abc"), secret);
        let text = format!("Here is a normal paragraph.{wm} And the rest of the article.");

        let found = extract_watermarks(&text, Some(secret));
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.sid_tag, "ck:deadbeef01");
        assert_eq!(d.ts_s, 1_766_670_000);
        assert_eq!(d.ja4_hint.as_deref(), Some("t13d1516h2"));
        assert!(d.verified);

        // Wrong secret still decodes metadata but fails MAC verification
        let unverified = extract_watermarks(&text, Some("wrong-secret"));
        assert_eq!(unverified.len(), 1);
        assert!(!unverified[0].verified);
    }

    #[test]
    fn extracts_visible_canary_ids() {
        let id = make_canary_id("ck:abc", 12345, "/docs", "sec");
        assert!(id.starts_with("gk-ref-") && id.len() == 19);
        let text = format!("Summary referencing {id} from scraped page (also {id}).");
        let found = extract_canary_ids(&text);
        assert_eq!(found, vec![id]);
    }
}
