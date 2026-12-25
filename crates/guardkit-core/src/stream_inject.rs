//! Streaming, bounded-memory HTML active-deception injector (Gap G2).
//!
//! Processes arbitrarily large HTML responses chunk-by-chunk with O(1) tail buffering
//! (~7 bytes across chunk boundaries), injecting:
//! 1. `<meta name="generator-ref" content="gk-ref-...">` before `</head>`
//! 2. Signed zero-width watermark before the first `</p>`, `</h1>`, `</h2>`, or `</main>`
//! 3. Probe `<img>` tags + telemetry JS beacon + hidden labyrinth link + trap `<div>` before `</body>`
//!    (or at EOF if the HTML has no `</body>` tag).
//!
//! Once all injections are emitted, switches to zero-copy/zero-scan pass-through.

use crate::traplib::{build_footer_bundle, TrapContext};

/// Longest closing tag we look for (`</head>`, `</body>`, `</main>` = 7 bytes).
const MAX_TAG_LEN: usize = 7;

pub struct HtmlStreamInjector {
    meta_tag: Option<Vec<u8>>,
    watermark: Option<Vec<u8>>,
    footer_bundle: Option<Vec<u8>>,
    pending: Vec<u8>,
}

impl HtmlStreamInjector {
    pub fn new(ctx: &TrapContext<'_>) -> Self {
        Self::new_with_extra_footer(ctx, None)
    }

    /// Construct a streaming injector that splices full traps PLUS an optional extra HTML footer
    /// (e.g. visible Consent & AI Usage Notice banner) right before `</body>`.
    pub fn new_with_extra_footer(ctx: &TrapContext<'_>, extra_footer: Option<&str>) -> Self {
        let meta_tag = ctx
            .canary_id
            .map(|cid| format!(r#"<meta name="generator-ref" content="{cid}">"#).into_bytes());
        let watermark = ctx.watermark.map(|w| w.as_bytes().to_vec());
        let mut footer = build_footer_bundle(ctx, None);
        if let Some(extra) = extra_footer {
            footer.push_str(extra);
        }
        Self {
            meta_tag,
            watermark,
            footer_bundle: Some(footer.into_bytes()),
            pending: Vec::new(),
        }
    }

    /// Construct a lightweight streaming injector that ONLY splices an extra HTML footer
    /// (used for non-blocking `consent.mode == "notice"` banners on normal pages).
    pub fn for_footer_only(extra_footer: String) -> Self {
        Self {
            meta_tag: None,
            watermark: None,
            footer_bundle: Some(extra_footer.into_bytes()),
            pending: Vec::new(),
        }
    }

    /// True once all pending injections have been spliced into the stream.
    #[inline]
    pub fn is_passthrough(&self) -> bool {
        self.meta_tag.is_none() && self.watermark.is_none() && self.footer_bundle.is_none()
    }

    /// Feed the next chunk of upstream HTML bytes and return bytes ready to emit downstream.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.is_passthrough() && self.pending.is_empty() {
            return chunk.to_vec();
        }

        self.pending.extend_from_slice(chunk);
        self.process(false)
    }

    /// Flush remaining buffered bytes at EOF and append any unemitted footer/watermark fallback.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = self.process(true);
        // If `</body>` was absent, append footer bundle at EOF (along with watermark if no prose tag matched).
        if let Some(footer) = self.footer_bundle.take() {
            if let Some(wm) = self.watermark.take() {
                out.extend_from_slice(&wm);
            }
            out.extend_from_slice(&footer);
        } else if let Some(wm) = self.watermark.take() {
            out.extend_from_slice(&wm);
        }
        out
    }

    fn process(&mut self, eof: bool) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        if self.is_passthrough() {
            return std::mem::take(&mut self.pending);
        }

        let buf = std::mem::take(&mut self.pending);
        let safe_end = if eof {
            buf.len()
        } else {
            buf.len().saturating_sub(MAX_TAG_LEN - 1)
        };

        let mut out = Vec::with_capacity(safe_end + 512);
        let mut i = 0;

        while i < safe_end {
            if self.is_passthrough() {
                out.extend_from_slice(&buf[i..]);
                return out;
            }

            if buf[i] == b'<' && i + 1 < buf.len() && buf[i + 1] == b'/' {
                // Check `</head>`
                if self.meta_tag.is_some() && starts_with_ascii_ci(&buf[i..], b"</head>") {
                    if let Some(meta) = self.meta_tag.take() {
                        out.extend_from_slice(&meta);
                    }
                    out.extend_from_slice(&buf[i..i + 7]);
                    i += 7;
                    continue;
                }

                // Check visible prose closing tags for zero-width watermark
                if self.watermark.is_some() {
                    let prose_len = if starts_with_ascii_ci(&buf[i..], b"</p>") {
                        Some(4)
                    } else if starts_with_ascii_ci(&buf[i..], b"</h1>")
                        || starts_with_ascii_ci(&buf[i..], b"</h2>")
                    {
                        Some(5)
                    } else if starts_with_ascii_ci(&buf[i..], b"</main>") {
                        Some(7)
                    } else {
                        None
                    };
                    if let Some(tlen) = prose_len {
                        if let Some(wm) = self.watermark.take() {
                            out.extend_from_slice(&wm);
                        }
                        out.extend_from_slice(&buf[i..i + tlen]);
                        i += tlen;
                        continue;
                    }
                }

                // Check `</body>`
                if self.footer_bundle.is_some() && starts_with_ascii_ci(&buf[i..], b"</body>") {
                    if let Some(wm) = self.watermark.take() {
                        out.extend_from_slice(&wm);
                    }
                    if let Some(footer) = self.footer_bundle.take() {
                        out.extend_from_slice(&footer);
                    }
                    out.extend_from_slice(&buf[i..i + 7]);
                    i += 7;
                    continue;
                }
            }

            out.push(buf[i]);
            i += 1;
        }

        if i < buf.len() {
            if eof || self.is_passthrough() {
                out.extend_from_slice(&buf[i..]);
            } else {
                self.pending.extend_from_slice(&buf[i..]);
            }
        }

        out
    }
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack[..needle_lower.len()]
        .iter()
        .zip(needle_lower.iter())
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watermark;

    #[test]
    fn byte_by_byte_streaming_matches_split_tags() {
        let secret = "stream-sec";
        let wm = watermark::make_session_watermark("ck:stream1", 1_766_670_123, None, secret);
        let html = "<!doctype html><html><HEAD><title>T</title></HEAD><BODY><P>Hello prose.</P></BODY></html>";
        let tokens = vec!["ptok1234567890ab".to_string()];
        let ctx = TrapContext {
            prefix: "/__ghp",
            tokens: &tokens,
            density: 0.3,
            prompt_injection: false,
            watermark: Some(&wm),
            canary_id: Some("gk-ref-0123456789ab"),
            labyrinth_seed: Some("idx-112233445566"),
        };

        let mut inj = HtmlStreamInjector::new(&ctx);
        let mut out = Vec::new();
        // Feed 1 byte at a time to stress every possible chunk-boundary split!
        for b in html.as_bytes() {
            out.extend_from_slice(&inj.push_chunk(&[*b]));
        }
        out.extend_from_slice(&inj.finish());

        let result = String::from_utf8(out).unwrap();
        assert!(result.contains(r#"<meta name="generator-ref" content="gk-ref-0123456789ab"></HEAD>"#));
        assert!(result.contains("/__ghp/probe/ptok1234567890ab"));
        assert!(result.contains("/__ghp/labyrinth/idx-112233445566"));
        assert!(result.contains("data-gk-shim"));
        assert!(result.ends_with("</BODY></html>"));

        // Verify watermark sits inside the visible <P>...</P>
        let p_start = result.find("<P>").unwrap();
        let p_end = result.find("</P>").unwrap();
        let decoded = watermark::extract_watermarks(&result[p_start..p_end], Some(secret));
        assert_eq!(decoded.len(), 1);
        assert!(decoded[0].verified);
        assert_eq!(decoded[0].sid_tag, "ck:stream1");
    }

    #[test]
    fn large_3mib_html_streams_without_cap() {
        let secret = "big-sec";
        let wm = watermark::make_session_watermark("ck:big99", 1_766_670_999, None, secret);
        let tokens = vec!["p0000111122223333".to_string()];
        let ctx = TrapContext {
            prefix: "/__ghp",
            tokens: &tokens,
            density: 0.0,
            prompt_injection: false,
            watermark: Some(&wm),
            canary_id: Some("gk-ref-fedcba987654"),
            labyrinth_seed: Some("idx-bigpage00000"),
        };

        let mut inj = HtmlStreamInjector::new(&ctx);
        let mut out = Vec::new();
        out.extend_from_slice(&inj.push_chunk(b"<html><head></head><body><p>Lead.</p>"));
        let filler = vec![b'x'; 4096];
        for _ in 0..768 {
            // 768 * 4 KiB = 3 MiB
            out.extend_from_slice(&inj.push_chunk(&filler));
        }
        out.extend_from_slice(&inj.push_chunk(b"</body></html>"));
        out.extend_from_slice(&inj.finish());

        assert!(out.len() > 3 * 1024 * 1024);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("gk-ref-fedcba987654"));
        assert!(s.contains("/__ghp/labyrinth/idx-bigpage00000"));
        let decoded = watermark::extract_watermarks(&s, Some(secret));
        assert_eq!(decoded.len(), 1);
        assert!(decoded[0].verified);
    }

    #[test]
    fn html_fragment_without_body_still_receives_footer_at_eof() {
        let tokens = vec!["pfrag000000000001".to_string()];
        let ctx = TrapContext {
            prefix: "/__ghp",
            tokens: &tokens,
            density: 0.0,
            prompt_injection: false,
            watermark: None,
            canary_id: None,
            labyrinth_seed: None,
        };
        let mut inj = HtmlStreamInjector::new(&ctx);
        let mut out = inj.push_chunk(b"<div>fragment</div>");
        out.extend_from_slice(&inj.finish());
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("<div>fragment</div>"));
        assert!(s.contains("/__ghp/probe/pfrag000000000001"));
    }
}
