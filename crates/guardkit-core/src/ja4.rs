//! Pure-Rust FoxIO JA4 TLS ClientHello parser & browser classifier (no I/O).
//!
//! Reference format: `JA4 = {a}_{b}_{c}`
//! - `a` (10 chars): `t` + tls_ver(2) + sni(`d`|`i`) + cipher_cnt(2) + ext_cnt(2) + alpn(2)
//! - `b` (12 hex):   sha256(sorted non-GREASE ciphers, comma-separated 4-hex)[..12]
//! - `c` (12 hex):   sha256(sorted non-GREASE non-SNI/ALPN exts + "_" + original-order sig_algs)[..12]

use std::net::IpAddr;

use serde::Deserialize;

use crate::sha256hex;

const EXT_SNI: u16 = 0x0000;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Configuration for JA4 TLS fingerprint classification.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TlsCfg {
    /// Exact JA4 strings (or prefixes ending with `_`) treated as legitimate browsers.
    pub known_browser_ja4: Vec<String>,
    /// Exact JA4 strings (or prefixes ending with `_`) treated as known bots/scrapers.
    pub known_bot_ja4: Vec<String>,
    /// Fall back to structural ClientHello browser heuristics when JA4 is not in allow/denylist.
    pub use_browser_heuristic: bool,
}

impl Default for TlsCfg {
    fn default() -> Self {
        Self {
            known_browser_ja4: Vec::new(),
            known_bot_ja4: Vec::new(),
            use_browser_heuristic: true,
        }
    }
}

/// Parsed fields from a TLS `ClientHello` handshake message + computed JA4 fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Computed JA4 fingerprint (`a_b_c`, 36 chars).
    pub ja4: String,
    /// Raw JA4_a section (10 chars).
    pub ja4_a: String,
    /// Effective negotiated TLS version (highest from supported_versions, else legacy client_version).
    pub tls_version: u16,
    /// Server Name Indication host_name, if present.
    pub sni: Option<String>,
    /// First ALPN protocol value, if present.
    pub alpn: Option<String>,
    /// Number of non-GREASE cipher suites.
    pub cipher_count: usize,
    /// Number of non-GREASE extensions (including SNI and ALPN).
    pub extension_count: usize,
    /// Whether any GREASE value (RFC 8701) appeared in ciphers, versions, or extensions.
    pub has_grease: bool,
    /// Whether the signature_algorithms extension was present and non-empty.
    pub has_sig_algs: bool,
    /// Whether TLS Encrypted Client Hello (ECH, extension `0xfe0d`) was offered.
    pub has_ech: bool,
}

/// Result of classifying a `ClientHelloInfo` against `TlsCfg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClassification {
    pub is_browser: bool,
    pub reason: &'static str,
}

/// RFC 8701 GREASE values (`0x0a0a`, `0x1a1a`, ..., `0xfafa`).
#[inline]
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Return the total TLS record length (`5 + record_payload_len`) if `buf` starts with a
/// TLS Handshake record (`0x16`), or `None` if `buf` has fewer than 5 bytes or is not a
/// TLS Handshake record.
pub fn tls_handshake_record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    // Record major version must be 0x03 (SSL 3.0 / TLS 1.0..1.3)
    if buf[1] != 0x03 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    Some(5 + payload_len)
}

/// Maximum number of consecutive TLS Handshake records reassembled for a fragmented ClientHello.
const MAX_CLIENT_HELLO_RECORDS: usize = 16;
/// Maximum reassembled ClientHello handshake buffer size (16 KiB).
const MAX_REASSEMBLED_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Reassemble one or more consecutive TLS Handshake records (`0x16`) into the raw handshake
/// message bytes, defending against multi-record ClientHello fragmentation evasion.
fn collect_handshake_bytes(buf: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut pos = 0usize;
    let mut hs = Vec::new();
    let mut records = 0usize;
    let mut saw_record = false;

    while pos < buf.len() && records < MAX_CLIENT_HELLO_RECORDS {
        let Some(rec_total) = tls_handshake_record_len(&buf[pos..]) else {
            break;
        };
        saw_record = true;
        records += 1;
        let rec_end = pos.saturating_add(rec_total);
        if rec_end > buf.len() {
            // Incomplete trailing record; append what we have so callers can check if more bytes are needed.
            let take = (buf.len() - (pos + 5)).min(MAX_REASSEMBLED_HANDSHAKE_BYTES.saturating_sub(hs.len()));
            hs.extend_from_slice(&buf[pos + 5..pos + 5 + take]);
            return Some((hs, true));
        }
        let payload = &buf[pos + 5..rec_end];
        let take = payload
            .len()
            .min(MAX_REASSEMBLED_HANDSHAKE_BYTES.saturating_sub(hs.len()));
        hs.extend_from_slice(&payload[..take]);
        pos = rec_end;

        if hs.len() >= 4 {
            if hs[0] != 0x01 {
                return None;
            }
            let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            if hs.len() >= 4 + hs_len {
                return Some((hs, false));
            }
        }
        if hs.len() >= MAX_REASSEMBLED_HANDSHAKE_BYTES {
            break;
        }
    }

    if !saw_record {
        return None;
    }
    let incomplete = if hs.len() < 4 {
        true
    } else if hs[0] != 0x01 {
        return None;
    } else {
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        hs.len() < 4 + hs_len
    };
    Some((hs, incomplete))
}

/// Returns `true` when `buf` starts with a valid TLS Handshake `ClientHello` record (`0x16`)
/// whose handshake payload spans additional TLS records not yet buffered.
pub fn client_hello_needs_more_records(buf: &[u8]) -> bool {
    matches!(collect_handshake_bytes(buf), Some((_, true)))
}

/// Parse one or more raw TLS Plaintext Handshake records containing a `ClientHello`
/// (including multi-record fragmented ClientHellos) and compute its JA4 fingerprint.
pub fn parse_client_hello(buf: &[u8]) -> Option<ClientHelloInfo> {
    let (hs, _incomplete) = collect_handshake_bytes(buf)?;

    // Handshake header: msg_type(1) = 0x01 (ClientHello), length(3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = hs.get(4..4 + hs_len)?;

    let mut cur = Cursor::new(body);

    // legacy client_version (2) + random (32)
    let legacy_version = cur.read_u16()?;
    cur.skip(32)?;

    // session_id
    let sid_len = cur.read_u8()? as usize;
    cur.skip(sid_len)?;

    // cipher_suites
    let ciphers_len = cur.read_u16()? as usize;
    if ciphers_len % 2 != 0 {
        return None;
    }
    let ciphers_bytes = cur.read_slice(ciphers_len)?;
    let mut ciphers = Vec::with_capacity(ciphers_len / 2);
    let mut has_grease = false;
    for chunk in ciphers_bytes.as_chunks::<2>().0 {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease(cs) {
            has_grease = true;
        } else {
            ciphers.push(cs);
        }
    }

    // compression_methods
    let comp_len = cur.read_u8()? as usize;
    cur.skip(comp_len)?;

    // extensions (optional in legacy ClientHello)
    let mut ext_types_all: Vec<u16> = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn_raw: Option<Vec<u8>> = None;
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut max_supported_version: Option<u16> = None;
    let mut has_ech = false;

    if cur.remaining() >= 2 {
        let exts_len = cur.read_u16()? as usize;
        let exts_bytes = cur.read_slice(exts_len)?;
        let mut ecur = Cursor::new(exts_bytes);
        while ecur.remaining() >= 4 {
            let ext_type = ecur.read_u16()?;
            let ext_len = ecur.read_u16()? as usize;
            let ext_data = ecur.read_slice(ext_len)?;

            if is_grease(ext_type) {
                has_grease = true;
                continue;
            }
            ext_types_all.push(ext_type);

            match ext_type {
                EXT_SNI => {
                    if sni.is_none() {
                        sni = parse_sni(ext_data);
                    }
                }
                EXT_ALPN => {
                    if alpn_raw.is_none() {
                        alpn_raw = parse_first_alpn(ext_data);
                    }
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    parse_sig_algs(ext_data, &mut sig_algs, &mut has_grease);
                }
                EXT_SUPPORTED_VERSIONS => {
                    if let Some(v) = parse_supported_versions(ext_data, &mut has_grease) {
                        max_supported_version = Some(v);
                    }
                }
                EXT_ENCRYPTED_CLIENT_HELLO => {
                    has_ech = true;
                }
                _ => {}
            }
        }
    }

    let tls_version = max_supported_version.unwrap_or(legacy_version);
    let ver_str = format_tls_version(tls_version);

    let sni_char = match sni.as_deref() {
        Some(host) if !host.is_empty() && host.parse::<IpAddr>().is_err() => 'd',
        _ => 'i',
    };

    let cipher_count = ciphers.len();
    let extension_count = ext_types_all.len();
    let alpn_code = format_alpn(alpn_raw.as_deref());
    let alpn = alpn_raw.and_then(|b| String::from_utf8(b).ok());

    let ja4_a = format!(
        "t{ver_str}{sni_char}{:02}{:02}{alpn_code}",
        cipher_count.min(99),
        extension_count.min(99)
    );

    // JA4_b: sorted non-GREASE ciphers
    ciphers.sort_unstable();
    let ja4_b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let joined = join_u16_hex(&ciphers);
        sha256hex(&joined)[..12].to_string()
    };

    // JA4_c: sorted non-GREASE extensions excluding SNI (0x0000) & ALPN (0x0010),
    // followed by "_" + unsorted non-GREASE signature algorithms
    let mut exts_for_hash: Vec<u16> = ext_types_all
        .into_iter()
        .filter(|&e| e != EXT_SNI && e != EXT_ALPN)
        .collect();
    exts_for_hash.sort_unstable();

    let has_sig_algs = !sig_algs.is_empty();
    let ja4_c = if exts_for_hash.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let exts_str = join_u16_hex(&exts_for_hash);
        let c_input = if sig_algs.is_empty() {
            exts_str
        } else {
            format!("{exts_str}_{}", join_u16_hex(&sig_algs))
        };
        sha256hex(&c_input)[..12].to_string()
    };

    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");

    Some(ClientHelloInfo {
        ja4,
        ja4_a,
        tls_version,
        sni,
        alpn,
        cipher_count,
        extension_count,
        has_grease,
        has_sig_algs,
        has_ech,
    })
}

/// Classify a parsed `ClientHelloInfo` as browser-like or non-browser.
pub fn classify_tls(info: &ClientHelloInfo, cfg: &TlsCfg) -> TlsClassification {
    if matches_list(&info.ja4, &cfg.known_browser_ja4) {
        return TlsClassification {
            is_browser: true,
            reason: "allowlist",
        };
    }
    if matches_list(&info.ja4, &cfg.known_bot_ja4) {
        return TlsClassification {
            is_browser: false,
            reason: "denylist",
        };
    }
    if !cfg.use_browser_heuristic {
        return TlsClassification {
            is_browser: true,
            reason: "heuristic_disabled",
        };
    }

    // Structural heuristic for modern desktop/mobile browsers (Chrome/Edge/Safari/Firefox):
    // - TLS 1.3 (0x0304)
    // - Offers HTTP/2 or HTTP/3 first in ALPN ("h2" / "h3"); browsers never prefer HTTP/1.1 first
    // - Cipher suite count in 13..=22 (Chrome ~15, Firefox ~17, Safari ~16-20;
    //   excludes minimal rustls=9-10 and bloated OpenSSL/curl/python=28-65+)
    // - Rich extension set (>= 12 non-GREASE extensions; excludes rustls=9-10 & Go=8-10)
    // - signature_algorithms extension present
    let modern_tls = info.tls_version >= 0x0304;
    let browser_alpn = matches!(info.alpn.as_deref(), Some("h2") | Some("h3"));
    let browser_cipher_range = (13..=22).contains(&info.cipher_count);
    let browser_ext_count = info.extension_count >= 12;

    if modern_tls && browser_alpn && browser_cipher_range && browser_ext_count && info.has_sig_algs {
        TlsClassification {
            is_browser: true,
            reason: "browser_heuristic",
        }
    } else {
        TlsClassification {
            is_browser: false,
            reason: "non_browser_tls",
        }
    }
}

fn matches_list(ja4: &str, list: &[String]) -> bool {
    list.iter().any(|entry| {
        let e = entry.trim();
        if e.is_empty() {
            return false;
        }
        if e.ends_with('_') {
            ja4.starts_with(e)
        } else {
            ja4 == e
        }
    })
}

fn format_tls_version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}

fn format_alpn(alpn: Option<&[u8]>) -> String {
    let bytes = match alpn {
        Some(b) if !b.is_empty() => b,
        _ => return "00".to_string(),
    };
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        format!("{:x}{:x}", first >> 4, last & 0x0f)
    }
}

fn join_u16_hex(vals: &[u16]) -> String {
    let mut out = String::with_capacity(vals.len() * 5);
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{v:04x}");
    }
    out
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut cur = Cursor::new(data);
    let list_len = cur.read_u16()? as usize;
    let list = cur.read_slice(list_len)?;
    let mut lcur = Cursor::new(list);
    while lcur.remaining() >= 3 {
        let name_type = lcur.read_u8()?;
        let name_len = lcur.read_u16()? as usize;
        let name_bytes = lcur.read_slice(name_len)?;
        if name_type == 0 {
            return std::str::from_utf8(name_bytes).ok().map(|s| s.to_string());
        }
    }
    None
}

fn parse_first_alpn(data: &[u8]) -> Option<Vec<u8>> {
    let mut cur = Cursor::new(data);
    let list_len = cur.read_u16()? as usize;
    let list = cur.read_slice(list_len)?;
    let mut lcur = Cursor::new(list);
    let proto_len = lcur.read_u8()? as usize;
    if proto_len == 0 {
        return None;
    }
    let proto = lcur.read_slice(proto_len)?;
    Some(proto.to_vec())
}

fn parse_sig_algs(data: &[u8], out: &mut Vec<u16>, has_grease: &mut bool) {
    let mut cur = Cursor::new(data);
    let Some(list_len) = cur.read_u16().map(|n| n as usize) else {
        return;
    };
    if list_len % 2 != 0 {
        return;
    }
    let Some(list) = cur.read_slice(list_len) else {
        return;
    };
    for chunk in list.as_chunks::<2>().0 {
        let alg = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease(alg) {
            *has_grease = true;
        } else {
            out.push(alg);
        }
    }
}

fn parse_supported_versions(data: &[u8], has_grease: &mut bool) -> Option<u16> {
    let mut cur = Cursor::new(data);
    let list_len = cur.read_u8()? as usize;
    if list_len % 2 != 0 {
        return None;
    }
    let list = cur.read_slice(list_len)?;
    let mut best: Option<u16> = None;
    for chunk in list.as_chunks::<2>().0 {
        let v = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease(v) {
            *has_grease = true;
        } else if best.is_none_or(|b| v > b) {
            best = Some(v);
        }
    }
    best
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        if self.remaining() < n {
            return None;
        }
        self.pos += n;
        Some(())
    }
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn read_u16(&mut self) -> Option<u16> {
        let s = self.read_slice(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn read_slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(
        ciphers: &[u16],
        sni: Option<&str>,
        alpn: Option<&[&str]>,
        sig_algs: &[u16],
        supported_versions: &[u16],
        extra_exts: &[u16],
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        let push_ext = |dst: &mut Vec<u8>, ty: u16, payload: &[u8]| {
            dst.extend_from_slice(&ty.to_be_bytes());
            dst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            dst.extend_from_slice(payload);
        };

        if let Some(host) = sni {
            let mut p = Vec::new();
            let entry_len = 1 + 2 + host.len();
            p.extend_from_slice(&(entry_len as u16).to_be_bytes());
            p.push(0); // host_name
            p.extend_from_slice(&(host.len() as u16).to_be_bytes());
            p.extend_from_slice(host.as_bytes());
            push_ext(&mut exts, EXT_SNI, &p);
        }

        if let Some(protos) = alpn {
            let mut list = Vec::new();
            for pr in protos {
                list.push(pr.len() as u8);
                list.extend_from_slice(pr.as_bytes());
            }
            let mut p = Vec::new();
            p.extend_from_slice(&(list.len() as u16).to_be_bytes());
            p.extend_from_slice(&list);
            push_ext(&mut exts, EXT_ALPN, &p);
        }

        if !sig_algs.is_empty() {
            let mut p = Vec::new();
            p.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
            for a in sig_algs {
                p.extend_from_slice(&a.to_be_bytes());
            }
            push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &p);
        }

        if !supported_versions.is_empty() {
            let mut p = Vec::new();
            p.push((supported_versions.len() * 2) as u8);
            for v in supported_versions {
                p.extend_from_slice(&v.to_be_bytes());
            }
            push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &p);
        }

        for &et in extra_exts {
            push_ext(&mut exts, et, &[]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len = 0
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1); // compression_methods_len = 1
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        // Handshake header
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hl = body.len();
        hs.push(((hl >> 16) & 0xff) as u8);
        hs.push(((hl >> 8) & 0xff) as u8);
        hs.push((hl & 0xff) as u8);
        hs.extend_from_slice(&body);

        // TLS record header
        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn grease_detection() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0x9a9a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x0a1a));
        assert!(!is_grease(0x1301));
    }

    #[test]
    fn parses_chrome_like_client_hello_and_classifies_as_browser() {
        // 15 non-GREASE ciphers + 1 GREASE
        let ciphers = [
            0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        // 16 non-GREASE extensions (SNI + ALPN + sig_algs + supported_versions + 12 extra) + 1 GREASE
        let extra = [
            0x4a4a, 0x0005, 0x000a, 0x000b, 0x0012, 0x0017, 0x001b, 0x0023, 0x002d, 0x0033, 0x4469,
            0xfe0d, 0xff01,
        ];
        let sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        let versions = [0x6a6a, 0x0304, 0x0303];

        let raw = build_client_hello(
            &ciphers,
            Some("example.com"),
            Some(&["h2", "http/1.1"]),
            &sigs,
            &versions,
            &extra,
        );

        let info = parse_client_hello(&raw).expect("valid ClientHello");
        assert_eq!(info.ja4_a, "t13d1516h2");
        assert_eq!(info.ja4.len(), 10 + 1 + 12 + 1 + 12);
        assert!(info.has_grease);
        assert_eq!(info.sni.as_deref(), Some("example.com"));
        assert_eq!(info.alpn.as_deref(), Some("h2"));

        let cls = classify_tls(&info, &TlsCfg::default());
        assert!(cls.is_browser);
        assert_eq!(cls.reason, "browser_heuristic");
    }

    #[test]
    fn ja4_is_invariant_to_extension_randomization() {
        let ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f];
        let sigs = [0x0403, 0x0804];
        let vers = [0x0304, 0x0303];

        let raw1 = build_client_hello(
            &ciphers,
            Some("site.test"),
            Some(&["http/1.1"]),
            &sigs,
            &vers,
            &[0x000a, 0x0023, 0x0033, 0x0017],
        );
        let raw2 = build_client_hello(
            &ciphers,
            Some("site.test"),
            Some(&["http/1.1"]),
            &sigs,
            &vers,
            &[0x0033, 0x0017, 0x000a, 0x0023], // shuffled order (like modern Chrome)
        );
        let i1 = parse_client_hello(&raw1).unwrap();
        let i2 = parse_client_hello(&raw2).unwrap();
        assert_eq!(i1.ja4, i2.ja4);
        assert_eq!(i1.ja4_a, "t13d0508h1");
    }

    #[test]
    fn non_browser_client_and_allowlist_denylist_work() {
        // Minimal script client: 4 ciphers, 5 extensions, no ALPN, IP SNI
        let raw = build_client_hello(
            &[0x1301, 0x1302, 0x1303, 0xc02f],
            Some("127.0.0.1"),
            None,
            &[0x0403],
            &[0x0304],
            &[0x000a, 0x0033],
        );
        let info = parse_client_hello(&raw).unwrap();
        assert_eq!(info.ja4_a, "t13i040500");

        let default_cls = classify_tls(&info, &TlsCfg::default());
        assert!(!default_cls.is_browser);

        // Explicit allowlist overrides heuristic
        let mut cfg = TlsCfg::default();
        cfg.known_browser_ja4.push(info.ja4.clone());
        let allow_cls = classify_tls(&info, &cfg);
        assert!(allow_cls.is_browser);
        assert_eq!(allow_cls.reason, "allowlist");

        // Prefix denylist works too
        let mut deny_cfg = TlsCfg::default();
        deny_cfg.known_bot_ja4.push("t13i040500_".into());
        let deny_cls = classify_tls(&info, &deny_cfg);
        assert!(!deny_cls.is_browser);
        assert_eq!(deny_cls.reason, "denylist");
    }

    #[test]
    fn rejects_non_tls_plaintext_http() {
        assert!(parse_client_hello(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").is_none());
    }

    #[test]
    fn distinguishes_rustls_and_openssl_from_firefox() {
        // rustls-like: 10 ciphers, 10 extensions, http/1.1 ALPN, no GREASE
        let rustls_raw = build_client_hello(
            &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x00ff,
            ],
            Some("example.com"),
            Some(&["http/1.1"]),
            &[0x0403, 0x0804],
            &[0x0304, 0x0303],
            &[0x000a, 0x000b, 0x0017, 0x0023, 0x002d, 0x0033],
        );
        let rustls_info = parse_client_hello(&rustls_raw).unwrap();
        assert!(!classify_tls(&rustls_info, &TlsCfg::default()).is_browser);

        // Firefox-like: 17 ciphers, 14 extensions, h2 ALPN, TLS 1.3, no GREASE
        let firefox_ciphers = [
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let firefox_extra = [
            0x0005, 0x000a, 0x000b, 0x0017, 0x001c, 0x0022, 0x0023, 0x002d, 0x0033, 0xff01,
        ];
        let firefox_raw = build_client_hello(
            &firefox_ciphers,
            Some("example.com"),
            Some(&["h2", "http/1.1"]),
            &[0x0403, 0x0503, 0x0603, 0x0804],
            &[0x0304, 0x0303],
            &firefox_extra,
        );
        let firefox_info = parse_client_hello(&firefox_raw).unwrap();
        assert!(classify_tls(&firefox_info, &TlsCfg::default()).is_browser);
        assert!(!firefox_info.has_ech);
    }

    #[test]
    fn parses_chrome_client_hello_with_tls_ech_gracefully() {
        // Modern browser ClientHello offering TLS Encrypted Client Hello (extension 0xfe0d)
        let chrome_ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let chrome_extra_with_ech = [
            0x0005, 0x000a, 0x000b, 0x0017, 0x001b, 0x0023, 0x002d, 0x0033, 0xfe0d, 0xff01,
        ];
        let raw = build_client_hello(
            &chrome_ciphers,
            Some("cloudflare-ech.com"),
            Some(&["h2", "http/1.1"]),
            &[0x0403, 0x0804, 0x0401, 0x0503],
            &[0x0304, 0x0303],
            &chrome_extra_with_ech,
        );
        let info = parse_client_hello(&raw).expect("ClientHello with ECH 0xfe0d must parse");
        assert!(info.has_ech, "EXT_ENCRYPTED_CLIENT_HELLO (0xfe0d) must be detected");
        assert!(
            classify_tls(&info, &TlsCfg::default()).is_browser,
            "legitimate Chrome/Firefox ECH ClientHello must not false-positive as non-browser"
        );
    }

    #[test]
    fn reassembles_multi_record_fragmented_client_hello_identically() {
        let chrome_ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let extra = [0x0005, 0x000a, 0x000b, 0x0017, 0x001b, 0x0023, 0x002d, 0x0033, 0xff01];
        let single = build_client_hello(
            &chrome_ciphers,
            Some("fragmented.example"),
            Some(&["h2", "http/1.1"]),
            &[0x0403, 0x0804, 0x0401, 0x0503],
            &[0x0304, 0x0303],
            &extra,
        );
        let expected = parse_client_hello(&single).expect("single-record ClientHello");

        // Split handshake bytes across 3 separate TLS Handshake (0x16) records
        let hs = &single[5..];
        let c1 = &hs[..12];
        let c2 = &hs[12..60];
        let c3 = &hs[60..];
        let mut frag = Vec::new();
        for part in [c1, c2, c3] {
            frag.push(0x16);
            frag.extend_from_slice(&[0x03, 0x01]);
            frag.extend_from_slice(&(part.len() as u16).to_be_bytes());
            frag.extend_from_slice(part);
        }

        // After only the first record, caller knows more records are needed
        assert!(client_hello_needs_more_records(&frag[..5 + c1.len()]));
        assert!(!client_hello_needs_more_records(&frag));

        let parsed = parse_client_hello(&frag).expect("fragmented ClientHello must parse");
        assert_eq!(parsed.ja4, expected.ja4);
        assert_eq!(parsed.sni, expected.sni);
        assert_eq!(parsed.alpn, expected.alpn);
    }
}
