//! Pure-Rust FoxIO **JA4H** HTTP client fingerprint computation (no I/O).
//!
//! Reference format: `JA4H = {a}_{b}_{c}_{d}`
//! - `a` (12 chars):
//!   - 2-char lowercase HTTP method (`ge`, `po`, `he`, `pu`, `de`, `op`, `pa`, ...)
//!   - 2-char HTTP version (`10`, `11`, `20`, `30`)
//!   - 1-char cookie presence (`c` if `Cookie` present, else `n`)
//!   - 1-char referer presence (`r` if `Referer` present, else `n`)
//!   - 2-digit count of non-`Cookie`/non-`Referer` HTTP headers (capped at `99`)
//!   - 4-char primary `Accept-Language` code (lowercase ASCII alphanumeric, right-padded with `0`,
//!     or `"0000"` if absent)
//! - `b` (12 hex): `sha256(comma-joined original-order header names excluding Cookie & Referer)[..12]`
//! - `c` (12 hex): `sha256(comma-joined sorted cookie names)[..12]` (or `"000000000000"` if no cookies)
//! - `d` (12 hex): `sha256(comma-joined sorted cookie name=value pairs)[..12]` (or `"000000000000"` if no cookies)

use crate::sha256hex;

/// Compute FoxIO JA4H fingerprint from an ordered list of `(header_name, header_value)` pairs.
///
/// Preserving raw wire header order is critical for `JA4H_b`, which distinguishes real browsers
/// from HTTP libraries/impersonators even when TLS JA4 is spoofed.
pub fn compute_ja4h<'a, I>(method: &str, proto: &str, headers: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let method_2 = method_code(method);
    let ver_2 = version_code(proto);

    let mut has_cookie = false;
    let mut has_referer = false;
    let mut header_names: Vec<String> = Vec::new();
    let mut accept_lang: Option<String> = None;
    let mut cookie_pairs: Vec<(String, String)> = Vec::new();

    for (raw_name, raw_val) in headers {
        let name = raw_name.trim();
        if name.is_empty() || name.starts_with(':') {
            // Exclude HTTP/2 pseudo-headers from header count & JA4H_b per FoxIO JA4H spec
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "cookie" {
            has_cookie = true;
            parse_cookies(raw_val, &mut cookie_pairs);
            continue;
        }
        if lower == "referer" {
            has_referer = true;
            continue;
        }
        if lower == "accept-language" && accept_lang.is_none() {
            accept_lang = Some(raw_val.to_string());
        }
        header_names.push(lower);
    }

    let cookie_char = if has_cookie { 'c' } else { 'n' };
    let referer_char = if has_referer { 'r' } else { 'n' };
    let hdr_count = header_names.len().min(99);
    let lang_4 = lang_code(accept_lang.as_deref());

    let ja4h_a = format!("{method_2}{ver_2}{cookie_char}{referer_char}{hdr_count:02}{lang_4}");

    let ja4h_b = if header_names.is_empty() {
        "000000000000".to_string()
    } else {
        sha256hex(&header_names.join(","))[..12].to_string()
    };

    let (ja4h_c, ja4h_d) = if cookie_pairs.is_empty() {
        ("000000000000".to_string(), "000000000000".to_string())
    } else {
        let mut names: Vec<&str> = cookie_pairs.iter().map(|(k, _)| k.as_str()).collect();
        names.sort_unstable();
        let c = sha256hex(&names.join(","))[..12].to_string();

        let mut kv_strings: Vec<String> = cookie_pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        kv_strings.sort_unstable();
        let d = sha256hex(&kv_strings.join(","))[..12].to_string();
        (c, d)
    };

    format!("{ja4h_a}_{ja4h_b}_{ja4h_c}_{ja4h_d}")
}

fn method_code(method: &str) -> String {
    let mut out = String::with_capacity(2);
    for ch in method.chars().filter(|c| c.is_ascii_alphanumeric()).take(2) {
        out.push(ch.to_ascii_lowercase());
    }
    while out.len() < 2 {
        out.push('0');
    }
    out
}

fn version_code(proto: &str) -> &'static str {
    let low = proto.trim().to_ascii_lowercase();
    if low == "h3" || low == "http/3" || low == "30" {
        "30"
    } else if low == "h2" || low == "http/2" || low == "20" {
        "20"
    } else if low == "http/1.0" || low == "10" {
        "10"
    } else {
        "11"
    }
}

fn lang_code(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return "0000".to_string();
    };
    let primary = s
        .split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("");
    let mut out = String::with_capacity(4);
    for ch in primary.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            if out.len() == 4 {
                break;
            }
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out
}

fn parse_cookies(raw: &str, out: &mut Vec<(String, String)>) {
    for part in raw.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let kn = k.trim();
            if !kn.is_empty() {
                out.push((kn.to_string(), v.trim().to_string()));
            }
        } else {
            out.push((trimmed.to_string(), String::new()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_foxio_ja4h_and_distinguishes_header_order() {
        let h1 = vec![
            ("host", "provenhuman.fyi"),
            ("user-agent", "Mozilla/5.0"),
            ("accept", "text/html"),
            ("accept-language", "en-US,en;q=0.9"),
            ("cookie", "b=2; a=1"),
            ("referer", "https://example.com/"),
        ];
        let fp1 = compute_ja4h("GET", "h2", h1);
        assert!(fp1.starts_with("ge20cr04enus_"), "got {fp1}");
        let parts1: Vec<&str> = fp1.split('_').collect();
        assert_eq!(parts1.len(), 4);
        assert_eq!(parts1[1].len(), 12);
        assert_eq!(parts1[2].len(), 12);
        assert_eq!(parts1[3].len(), 12);
        assert_ne!(parts1[2], "000000000000");

        // Swapping header order changes JA4H_b while preserving JA4H_a, JA4H_c, JA4H_d
        let h2 = vec![
            ("user-agent", "Mozilla/5.0"),
            ("host", "provenhuman.fyi"),
            ("accept", "text/html"),
            ("accept-language", "en-US,en;q=0.9"),
            ("cookie", "a=1; b=2"),
            ("referer", "https://example.com/"),
        ];
        let fp2 = compute_ja4h("GET", "h2", h2);
        let parts2: Vec<&str> = fp2.split('_').collect();
        assert_eq!(parts1[0], parts2[0]);
        assert_ne!(parts1[1], parts2[1], "header order must alter JA4H_b");
        assert_eq!(parts1[2], parts2[2], "sorted cookie names must match");
        assert_eq!(parts1[3], parts2[3], "sorted cookie kv pairs must match");
    }

    #[test]
    fn ja4h_handles_minimal_script_without_cookies_or_lang() {
        let fp = compute_ja4h(
            "POST",
            "http/1.1",
            vec![("host", "api.example"), ("user-agent", "curl/8.5")],
        );
        assert!(fp.starts_with("po11nn020000_"), "got {fp}");
        assert!(fp.ends_with("_000000000000_000000000000"), "got {fp}");
    }
}
