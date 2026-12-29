//! Pure-Rust, panic-free HTTP/2 connection preface & initial frame fingerprinting (`h2fp`).
//!
//! Captures Akamai-style HTTP/2 telemetry from a client's opening bytes:
//! `SETTINGS` parameter order/values, stream-0 `WINDOW_UPDATE`, and initial `PRIORITY` frames.
//! Produces a compact `h2_{12hex}` hash suitable for logs, traces, OTLP attributes, and
//! upstream `X-Guard-H2FP` headers without introducing any blocking or handshake deadlocks.

use crate::sha256hex;

/// Standard RFC 9113 client connection preface (24 bytes).
pub const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const MAX_PEEK_BYTES: usize = 4096;
const MAX_INITIAL_FRAMES: usize = 8;
const MAX_SETTINGS_PAIRS: usize = 32;

const FRAME_PRIORITY: u8 = 0x02;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FLAG_ACK: u8 = 0x01;

/// Parsed HTTP/2 initial frame fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2Fingerprint {
    /// Akamai-style canonical string: `<settings>|<window_update>|<priority>`.
    pub raw: String,
    /// Compact deterministic identifier formatted as `h2_{12hex}`.
    pub hash: String,
    /// Ordered `(setting_id, value)` pairs from the initial non-ACK `SETTINGS` frame.
    pub settings: Vec<(u16, u32)>,
    /// Connection-level (stream 0) `WINDOW_UPDATE` increment, if present.
    pub window_update: Option<u32>,
    /// Initial `PRIORITY` frames `(stream_id, exclusive, dep_stream_id, weight_1_to_256)`.
    pub priority_frames: Vec<(u32, bool, u32, u16)>,
}

/// Parse HTTP/2 client connection preface and initial frames from a bounded peek buffer.
///
/// Strictly panic-free and safe on truncated, fragmented, or adversarial byte slices:
/// if fewer than 24 bytes are provided, the preface does not match, or no initial fingerprint
/// frames are fully present in the buffer, returns `None`.
pub fn parse_h2_initial_frames(input: &[u8]) -> Option<H2Fingerprint> {
    if input.len() < H2_CLIENT_PREFACE.len() || !input.starts_with(H2_CLIENT_PREFACE) {
        return None;
    }

    let limit = input.len().min(MAX_PEEK_BYTES);
    let data = &input[..limit];
    let mut offset = H2_CLIENT_PREFACE.len();

    let mut settings: Vec<(u16, u32)> = Vec::new();
    let mut window_update: Option<u32> = None;
    let mut priority_frames: Vec<(u32, bool, u32, u16)> = Vec::new();
    let mut saw_settings = false;

    for _ in 0..MAX_INITIAL_FRAMES {
        let Some(hdr) = data.get(offset..offset.checked_add(9)?) else {
            break;
        };
        let length = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let frame_type = hdr[3];
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;

        let payload_start = offset.checked_add(9)?;
        let Some(payload_end) = payload_start.checked_add(length) else {
            break;
        };
        let Some(payload) = data.get(payload_start..payload_end) else {
            break;
        };
        offset = payload_end;

        match frame_type {
            FRAME_SETTINGS if !saw_settings && stream_id == 0 && (flags & FLAG_ACK) == 0 => {
                if payload.len() % 6 != 0 {
                    continue;
                }
                saw_settings = true;
                for chunk in payload.as_chunks::<6>().0.iter().take(MAX_SETTINGS_PAIRS) {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    settings.push((id, val));
                }
            }
            FRAME_WINDOW_UPDATE if window_update.is_none() && stream_id == 0 && payload.len() == 4 => {
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7fff_ffff;
                window_update = Some(inc);
            }
            FRAME_PRIORITY if payload.len() == 5 => {
                let raw_dep = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let exclusive = (raw_dep & 0x8000_0000) != 0;
                let dep_id = raw_dep & 0x7fff_ffff;
                let weight = (payload[4] as u16) + 1;
                priority_frames.push((stream_id, exclusive, dep_id, weight));
            }
            _ => {}
        }
    }

    if settings.is_empty() && window_update.is_none() && priority_frames.is_empty() {
        return None;
    }

    let settings_part = if settings.is_empty() {
        "0".to_string()
    } else {
        settings
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let wu_part = window_update
        .map(|v| v.to_string())
        .unwrap_or_else(|| "0".to_string());
    let prio_part = if priority_frames.is_empty() {
        "0".to_string()
    } else {
        priority_frames
            .iter()
            .map(|(sid, excl, dep, w)| format!("{sid}:{}:{dep}:{w}", if *excl { 1 } else { 0 }))
            .collect::<Vec<_>>()
            .join(",")
    };

    let raw = format!("{settings_part}|{wu_part}|{prio_part}");
    let digest = sha256hex(&raw);
    let hash = format!("h2_{}", &digest[..12]);

    Some(H2Fingerprint {
        raw,
        hash,
        settings,
        window_update,
        priority_frames,
    })
}

/// Coarse heuristic family label for telemetry and shadow diagnostics (non-blocking).
pub fn classify_h2fp(fp: &H2Fingerprint) -> &'static str {
    let header_table = fp.settings.iter().find(|(k, _)| *k == 1).map(|(_, v)| *v);
    let init_window = fp.settings.iter().find(|(k, _)| *k == 4).map(|(_, v)| *v);
    let max_frame = fp.settings.iter().find(|(k, _)| *k == 5).map(|(_, v)| *v);

    if init_window == Some(4_194_304) || max_frame == Some(1_048_576) {
        "go_like"
    } else if (header_table == Some(65_536) || init_window.unwrap_or(0) >= 131_072)
        && fp.settings.len() >= 3
    {
        "browser_like"
    } else {
        "minimal_or_script"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
        let len = payload.len();
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(ftype);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
    }

    #[test]
    fn parses_browser_like_preface_settings_window_update_and_priority() {
        let mut buf = H2_CLIENT_PREFACE.to_vec();
        let mut settings = Vec::new();
        for (k, v) in [(1u16, 65536u32), (2, 0), (4, 6291456), (6, 262144)] {
            settings.extend_from_slice(&k.to_be_bytes());
            settings.extend_from_slice(&v.to_be_bytes());
        }
        push_frame(&mut buf, FRAME_SETTINGS, 0, 0, &settings);
        push_frame(&mut buf, FRAME_WINDOW_UPDATE, 0, 0, &15_663_105u32.to_be_bytes());
        // stream 3, exclusive=true, dep=0, weight_byte=200 (weight=201)
        let mut prio = Vec::new();
        prio.extend_from_slice(&0x8000_0000u32.to_be_bytes());
        prio.push(200);
        push_frame(&mut buf, FRAME_PRIORITY, 0, 3, &prio);

        let fp = parse_h2_initial_frames(&buf).expect("valid h2fp");
        assert_eq!(fp.raw, "1:65536,2:0,4:6291456,6:262144|15663105|3:1:0:201");
        assert!(fp.hash.starts_with("h2_"));
        assert_eq!(fp.hash.len(), 15);
        assert_eq!(classify_h2fp(&fp), "browser_like");
        assert_eq!(fp.hash, parse_h2_initial_frames(&buf).unwrap().hash);
    }

    #[test]
    fn distinguishes_settings_order_and_go_like_profile() {
        let mut b1 = H2_CLIENT_PREFACE.to_vec();
        let mut s1 = Vec::new();
        for (k, v) in [(1u16, 65536u32), (4, 65536)] {
            s1.extend_from_slice(&k.to_be_bytes());
            s1.extend_from_slice(&v.to_be_bytes());
        }
        push_frame(&mut b1, FRAME_SETTINGS, 0, 0, &s1);

        let mut b2 = H2_CLIENT_PREFACE.to_vec();
        let mut s2 = Vec::new();
        for (k, v) in [(4u16, 4_194_304u32), (5, 1_048_576)] {
            s2.extend_from_slice(&k.to_be_bytes());
            s2.extend_from_slice(&v.to_be_bytes());
        }
        push_frame(&mut b2, FRAME_SETTINGS, 0, 0, &s2);

        let fp1 = parse_h2_initial_frames(&b1).unwrap();
        let fp2 = parse_h2_initial_frames(&b2).unwrap();
        assert_ne!(fp1.hash, fp2.hash);
        assert_eq!(classify_h2fp(&fp1), "minimal_or_script");
        assert_eq!(classify_h2fp(&fp2), "go_like");
    }

    #[test]
    fn handles_truncated_ack_only_and_invalid_inputs_without_panic() {
        assert!(parse_h2_initial_frames(b"").is_none());
        assert!(parse_h2_initial_frames(b"PRI * HTTP/2.0").is_none());
        assert!(parse_h2_initial_frames(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(parse_h2_initial_frames(H2_CLIENT_PREFACE).is_none());

        // ACK-only SETTINGS frame should yield None
        let mut ack = H2_CLIENT_PREFACE.to_vec();
        push_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        assert!(parse_h2_initial_frames(&ack).is_none());

        // Claimed huge frame length truncated
        let mut trunc = H2_CLIENT_PREFACE.to_vec();
        trunc.extend_from_slice(&[0xff, 0xff, 0xff, FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        assert!(parse_h2_initial_frames(&trunc).is_none());
    }
}
