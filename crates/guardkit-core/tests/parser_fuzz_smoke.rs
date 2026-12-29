//! Deterministic stable-Rust fuzz-smoke tests across all 7 security-critical parsers.
//!
//! Feeds 2,500+ PRNG-mutated, truncated, boundary, and adversarial inputs through:
//! `ja4`, `ja4h`, `h2fp`, `stream_inject`, `mcp`, `policy_dsl`, and `obs::normalize_path`.

use std::collections::HashMap;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }

    fn mutate(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(4) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= (self.next_u64() & 0xff) as u8;
                }
                1 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    let byte = (self.next_u64() & 0xff) as u8;
                    buf.insert(idx, byte);
                }
                2 if !buf.is_empty() => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ => {
                    let len = self.next_usize(max_len.min(128));
                    buf.resize(len, 0);
                    self.fill_bytes(&mut buf);
                }
            }
        }
        buf
    }
}

#[test]
fn deterministic_parser_fuzz_smoke_all_seven_parsers() {
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let iterations = 400usize; // 400 * 7 = 2,800 mutated parser inputs

    // Seed corpora
    let ja4_seed: &[u8] = &[
        0x16, 0x03, 0x01, 0x00, 0x35, 0x01, 0x00, 0x00, 0x31, 0x03, 0x03,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        0x00, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00, 0x00, 0x04, 0x00, 0x2b, 0x00, 0x00,
    ];
    let ja4h_seed = b"GET\nh2\nHost: example.com\nAccept-Language: en-US\nCookie: a=1; b=2\nReferer: https://x/\n";
    let mut h2_seed = guardkit_core::h2fp::H2_CLIENT_PREFACE.to_vec();
    h2_seed.extend_from_slice(&[
        0x00, 0x00, 0x0c, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x60, 0x00, 0x00,
        0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xef, 0x00, 0x01,
    ]);
    let html_seed = b"<html><body><p>Hello <b>world</b>! <code>x=1</code></p></body></html>";
    let mcp_seed = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","result":{"tools":[{"name":"echo","description":"ok","inputSchema":{"type":"object"}}],"nextCursor":"abc"}}"#;
    let policy_seed = br#"[{"id":"r1","enabled":true,"when":{"field":"path","op":"prefix","value":"/api"},"then":{"action":"warn"}}]"#;
    let path_seed = b"/api/%252e%252e/admin%00//../secret";

    let tls_cfg = guardkit_core::ja4::TlsCfg::default();
    let mcp_cfg = guardkit_core::mcp::McpCfg {
        enabled: true,
        ..Default::default()
    };
    let tokens = vec!["tok1".to_string()];
    let trap_ctx = guardkit_core::traplib::TrapContext {
        prefix: "/__ghp",
        tokens: &tokens,
        density: 0.3,
        prompt_injection: false,
        watermark: Some("wm"),
        canary_id: Some("cid"),
        labyrinth_seed: Some("seed"),
    };
    let empty_headers: HashMap<String, String> = HashMap::new();

    for i in 0..iterations {
        // 1) JA4
        let d_ja4 = rng.mutate(ja4_seed, 512);
        let _ = guardkit_core::ja4::tls_handshake_record_len(&d_ja4);
        let _ = guardkit_core::ja4::client_hello_needs_more_records(&d_ja4);
        if let Some(info) = guardkit_core::ja4::parse_client_hello(&d_ja4) {
            let _ = guardkit_core::ja4::classify_tls(&info, &tls_cfg);
        }

        // 2) JA4H
        let d_ja4h = rng.mutate(ja4h_seed, 256);
        let s_ja4h = String::from_utf8_lossy(&d_ja4h);
        let mut lines = s_ja4h.split('\n');
        let method = lines.next().unwrap_or("GET");
        let proto = lines.next().unwrap_or("h2");
        let hdrs: Vec<(&str, &str)> = lines.take(32).filter_map(|l| l.split_once(':')).collect();
        assert!(!guardkit_core::ja4h::compute_ja4h(method, proto, hdrs).is_empty());

        // 3) h2fp
        let d_h2 = rng.mutate(&h2_seed, 256);
        if let Some(fp) = guardkit_core::h2fp::parse_h2_initial_frames(&d_h2) {
            let _ = guardkit_core::h2fp::classify_h2fp(&fp);
            assert!(fp.hash.starts_with("h2_"));
        }

        // 4) stream_inject
        let d_html = rng.mutate(html_seed, 256);
        let mut inj = guardkit_core::stream_inject::HtmlStreamInjector::new(&trap_ctx);
        let step = (i % 17) + 1;
        for chunk in d_html.chunks(step) {
            let _ = inj.push_chunk(chunk);
        }
        let _ = inj.finish();

        // 5) mcp
        let d_mcp = rng.mutate(mcp_seed, 512);
        let mut insp = guardkit_core::mcp::McpInspector::new();
        let _ = insp.inspect_request(&mcp_cfg, &d_mcp, "smoke-sid", None);
        let _ = insp.inspect_tools_list_response(&mcp_cfg, &d_mcp);
        let _ = insp.inspect_tools_list_sse(&mcp_cfg, &d_mcp);
        let _ = guardkit_core::mcp::extract_tools_list_next_cursor(&d_mcp, false);
        let _ = guardkit_core::mcp::extract_tools_list_next_cursor(&d_mcp, true);

        // 6) policy_dsl
        let d_pol = rng.mutate(policy_seed, 512);
        if let Ok(rules) =
            serde_json::from_slice::<Vec<guardkit_core::policy_dsl::PolicyRule>>(&d_pol)
        {
            let _ = guardkit_core::policy_dsl::validate_policies(&rules);
            let input = guardkit_core::policy_dsl::PolicyInput {
                path: "/api/test",
                method: "GET",
                ua: "smoke",
                ip: "198.51.100.1",
                ja4: None,
                ja4h: None,
                tls_browser: None,
                headers: &empty_headers,
                score: 20,
                action: "allow",
                signals: &[],
                unknowns: &[],
                session_verified: false,
            };
            let _ = guardkit_core::policy_dsl::evaluate_policies(&rules, &input);
        }

        // 7) normalize_path (idempotency + no NUL invariant)
        let d_path = rng.mutate(path_seed, 256);
        let s_path = String::from_utf8_lossy(&d_path);
        let n1 = guardkit_core::obs::normalize_path(&s_path);
        let n2 = guardkit_core::obs::normalize_path(&n1);
        assert_eq!(n1, n2, "normalize_path must be idempotent for {s_path:?}");
        assert!(!n1.contains('\0'), "normalize_path must strip null bytes");
    }
}
