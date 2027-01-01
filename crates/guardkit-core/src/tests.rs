//! Core unit & integration tests for `guardkit-core`.

use super::*;

#[test]
fn nav_velocity_linear_flags_rapid_unique_page_crawl_but_ignores_assets_and_spa_api() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // Static assets do not trigger nav_velocity_linear
    for i in 0..12 {
        let p = format!("/static/chunk-{i}.js");
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "203.0.113.10",
            session: Some("asset-user"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some(&p),
        });
        assert!(!v.signals.iter().any(|s| s.name == "nav_velocity_linear"));
    }

    // SPA XHR/fetch API calls (Sec-Fetch-Dest: empty or /api/*) do NOT falsely trigger!
    let mut spa_h = h.clone();
    spa_h.insert("sec-fetch-dest".into(), "empty".into());
    for i in 0..12 {
        let p = format!("/api/v1/widget-{i}");
        let v = core.inspect(Ctx {
            headers: &spa_h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "203.0.113.12",
            session: Some("spa-human"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some(&p),
        });
        assert!(!v.signals.iter().any(|s| s.name == "nav_velocity_linear"));
    }

    // Rapid traversal of 8 unique content pages within 10s triggers nav_velocity_linear (+30)
    let mut triggered = false;
    for i in 0..8 {
        let p = format!("/articles/topic-{i}");
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "203.0.113.11",
            session: Some("agentic-crawler"),
            ja3_browser: Some(true),
            ja4: None,
            ja4h: None,
            path: Some(&p),
        });
        if v.signals.iter().any(|s| s.name == "nav_velocity_linear") {
            triggered = true;
        }
    }
    assert!(triggered, "expected nav_velocity_linear on 8 rapid unique pages");
}

#[test]
fn presets_generate_valid_configs_with_unique_secrets() {
    for preset in ["anti-scraper", "publisher", "mcp-gateway", "agent-gateway", "llm-gateway"] {
        let json = Config::preset_json(preset).expect("valid preset");
        let cfg = Config::try_from_json(&json).expect("preset parses cleanly");
        assert!(
            cfg.default_secret_warnings().is_empty(),
            "preset {preset} must not ship default secrets"
        );
    }
    assert!(Config::preset_json("unknown-preset").is_err());
}

#[test]
fn action_boundaries() {
    let core = GuardCore::new(None);
    assert_eq!(core.action_for(19, "a"), "allow");
    assert_eq!(core.action_for(20, "a"), "warn");
    assert_eq!(core.action_for(40, "a"), "tarpit");
    assert_eq!(core.action_for(60, "a"), "challenge");
    assert_eq!(core.action_for(75, "a"), "trap");
    assert_eq!(core.action_for(90, "a"), "block");
}

#[test]
fn sid_resolution() {
    let core = GuardCore::new(None);
    let signed = core.sign_session_id("abc123");
    let mut h = HashMap::new();
    h.insert("cookie".into(), format!("guard_sid={signed}; other=x"));
    let ctx = Ctx {
        headers: &h,
        method: "GET",
        ua: "x",
        ip: "1.2.3.4",
        session: Some("explicit"),
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: None,
    };
    assert_eq!(core.resolve_sid(&ctx), "explicit");
    let ctx2 = Ctx {
        headers: &h,
        method: "GET",
        ua: "x",
        ip: "1.2.3.4",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: None,
    };
    assert_eq!(core.resolve_sid(&ctx2), "ck:abc123");

    let mut forged = HashMap::new();
    forged.insert("cookie".into(), "guard_sid=forged-by-attacker".into());
    forged.insert("x-guard-session".into(), "attacker-session".into());
    let ctx3 = Ctx {
        headers: &forged,
        method: "GET",
        ua: "x",
        ip: "1.2.3.4",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: None,
    };
    assert!(core.resolve_sid(&ctx3).starts_with("ip:"));
}

#[test]
fn probe_hit_records_and_triggers_evidence() {
    let core = GuardCore::new(None);
    let old_ts = now_ms().saturating_sub(core.config().evidence_grace_ms + 500);
    assert!(core.note_probe_hit_at("sid-ev", "ptok1", old_ts));
    assert!(core.agent_evidence("sid-ev"));

    core.mark_beacons("sid-ev", &["ptok1".to_string()]);
    assert!(!core.agent_evidence("sid-ev"));
}

#[test]
fn pow_challenge_is_single_use_and_grants_grace() {
    let core = GuardCore::new(None);
    let tok = core.pow_issue("sid-once", "/");
    let n = pow_solve(&tok, core.config().pow_difficulty, core.config().pow_memory_kib, 500_000)
        .expect("nonce found");
    assert!(core.pow_verify(&tok, &n));
    assert!(!core.pow_verify(&tok, &n));
    assert_eq!(core.action_for(65, "sid-once"), "warn");
}

#[test]
fn pow_memory_hard_and_tls_session_binding_block_solver_relay() {
    // Golden cross-language vector: bit-exact parity across Rust, Browser JS, and Python
    assert_eq!(
        pow_digest("test-token-2026", "2a", 64),
        "25f1662bc668994540b5b3fc55f9014f54b95602b7e083770fe58c8beecea6ed"
    );
    let core = GuardCore::new(None);
    let ja4_chrome = "t13d1516h2_8daaf6152771_b186095e22b6";
    let ja4_curl = "t13d0807h1_111111111111_222222222222";
    let tok = core.pow_issue_bound("ck:alice", "/article", Some(ja4_chrome));
    let n = pow_solve(&tok, core.config().pow_difficulty, core.config().pow_memory_kib, 500_000)
        .expect("nonce found");

    // 1) Cross-TLS relay (different JA4) MUST fail
    assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_curl)));
    // 2) Plaintext / missing JA4 relay MUST fail when bound to JA4
    assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), None));
    // 3) Cross-session relay (different signed session cookie) MUST fail
    assert!(!core.pow_verify_bound(&tok, &n, Some("ck:bob"), Some(ja4_chrome)));
    // 4) Matching session + matching JA4 MUST succeed (and consume single-use token)
    assert!(core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_chrome)));
    assert!(!core.pow_verify_bound(&tok, &n, Some("ck:alice"), Some(ja4_chrome)));
}

#[test]
fn store_cleanup_evicts_expired_entries() {
    let mut cfg = Config::default();
    cfg.store.session_ttl_s = 10;
    cfg.store.challenge_ttl_s = 10;
    let core = GuardCore::new(Some(cfg));
    core.touch_ts("old-sid");
    let tok = core.pow_issue("old-sid", "/");
    core.sessions.with_existing_mut("old-sid", |s| {
        s.last_seen_s = now_s().saturating_sub(100);
    });
    {
        let mut g = core.lock();
        g.challenges.get_mut(&tok).unwrap().created_s = now_s().saturating_sub(100);
    }
    core.cleanup_expired();
    assert!(core.peek_session("old-sid").is_none());
    assert!(!core.lock().challenges.contains_key(&tok));
}

#[test]
fn labyrinth_hit_and_headless_js_escalate_score() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    let tel = BeaconTelemetry {
        webdriver: true,
        ..Default::default()
    };
    core.mark_beacon_with_telemetry("sid-hl", &["ptok1".into()], Some(&tel));
    let v1 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "1.2.3.4",
        session: Some("sid-hl"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_000000000000_000000000000"),
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v1.score, 45);
    assert_eq!(v1.action, "tarpit");
    assert!(v1.signals.iter().any(|s| s.name == "headless_js"));

    assert_eq!(core.note_labyrinth_hit("sid-hl", "idx-abc"), 1);
    let v2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "1.2.3.4",
        session: Some("sid-hl"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_000000000000_000000000000"),
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v2.score, 100);
    assert_eq!(v2.action, "block");
    assert!(v2.signals.iter().any(|s| s.name == "labyrinth_hit"));
}

#[test]
fn watermark_and_canary_attribution_roundtrip() {
    let core = GuardCore::new(None);
    let (canary_id, zw) = core.issue_watermark("ck:agent42", "/secret", Some("t13d1010h1_aaa"));
    let leaked = format!("Extracted article text.{zw} Source ref: {canary_id}");
    let (wms, recs) = core.decode_leaked_text(&leaked);
    assert_eq!(wms.len(), 1);
    assert!(wms[0].verified);
    assert_eq!(wms[0].sid_tag, "ck:agent42");
    assert_eq!(wms[0].ja4_hint.as_deref(), Some("t13d1010h1"));
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].sid, "ck:agent42");
    assert_eq!(recs[0].path, "/secret");
}

#[test]
fn allowlist_and_metrics_snapshot_work() {
    let mut cfg = Config::default();
    cfg.allowlist.paths.push("/healthz".into());
    cfg.allowlist.ips.push("10.0.0.0/8".into());
    let core = GuardCore::new(Some(cfg));
    let h = HashMap::new();

    let v1 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "203.0.113.5",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/healthz"),
    });
    assert_eq!(v1.action, "allow");
    assert_eq!(v1.score, 0);

    let v2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "10.1.2.3",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/docs"),
    });
    assert_eq!(v2.action, "allow");

    let v3 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "203.0.113.5",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/docs"),
    });
    assert_eq!(v3.action, "challenge");

    let snap = core.stats_snapshot();
    assert_eq!(snap.requests_total, 3);
    assert_eq!(snap.allowlisted_total, 2);
    assert_eq!(snap.actions.get("allow").copied(), Some(2));
    assert_eq!(snap.actions.get("challenge").copied(), Some(1));
    let prom = snap.to_prometheus();
    assert!(prom.contains("guardkit_requests_total 3"));
    assert!(prom.contains("guardkit_allowlisted_total 2"));
    assert!(prom.contains("guardkit_actions_total{action=\"challenge\"} 1"));
}

#[test]
fn cross_surface_probe_and_labyrinth_correlate_both_sessions() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    core.register_probes("ck:aaaa", &["p_shared_tok".into()]);
    core.register_labyrinth_seed("ck:aaaa", "idx-shared");

    core.note_probe_hit("ck:bbbb", "p_shared_tok");
    let va = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "1.1.1.1",
        session: Some("ck:aaaa"),
        ja3_browser: Some(true),
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    let vb = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "2.2.2.2",
        session: Some("ck:bbbb"),
        ja3_browser: Some(true),
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert!(va.signals.iter().any(|s| s.name == "cross_surface"));
    assert!(vb.signals.iter().any(|s| s.name == "cross_surface"));
    assert_eq!(va.score, 50);
    assert_eq!(vb.score, 50);

    core.note_labyrinth_hit("ck:cccc", "idx-shared");
    let va2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "1.1.1.1",
        session: Some("ck:aaaa"),
        ja3_browser: Some(true),
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    let vc = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "3.3.3.3",
        session: Some("ck:cccc"),
        ja3_browser: Some(true),
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(va2.action, "block");
    assert_eq!(vc.action, "block");

    // Fetching a verified session's probe from a cookie-less IP still flags the verified
    // origin session without polluting the shared unverified `ip:` bucket.
    core.register_probes("ck:origin2", &["p_tok2".into()]);
    core.note_probe_hit("ip:dddd", "p_tok2");
    let v_orig2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "4.4.4.4",
        session: Some("ck:origin2"),
        ja3_browser: Some(true),
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert!(v_orig2.signals.iter().any(|s| s.name == "cross_surface"));
    assert!(core.peek_session("ip:dddd").is_none());
}

#[test]
fn state_snapshot_export_import_preserves_consents_and_file_roundtrip() {
    let core1 = GuardCore::new(None);
    core1.note_labyrinth_hit("ck:sync1", "idx-1");
    let (cid, _) = core1.issue_watermark("ck:sync1", "/doc", Some("t13d1010h1_a"));
    core1.record_consent("ck:sync1", "203.0.113.5", None, "Mozilla/5.0", "ru");

    let tmp_path = std::env::temp_dir().join(format!(
        "guardkit-state-test-{}.json",
        random_hex(6)
    ));
    core1.save_state_file(&tmp_path).unwrap();

    let core2 = GuardCore::new(None);
    let merged = core2.load_state_file(&tmp_path).unwrap();
    let _ = std::fs::remove_file(&tmp_path);

    assert_eq!(merged, 1);
    let s2 = core2.peek_session("ck:sync1").unwrap();
    assert_eq!(s2.labyrinth_hits, 1);
    assert!(s2.consent_granted_s > 0);
    assert_eq!(core2.lookup_canary(&cid).unwrap().sid, "ck:sync1");
    let ev = core2.consent_evidence("ck:sync1");
    assert!(ev.get("consent").and_then(|c| c.get("lang")).and_then(|v| v.as_str()) == Some("ru"));
}

#[test]
fn two_channel_beacon_clock_contradiction_flags_session_but_respects_hidden_tab() {
    let core = GuardCore::new(None);
    core.register_probes("ck:clk1", &["p_clk1".into()]);

    let hidden_tel = BeaconTelemetry {
        client_elapsed_ms: Some(300),
        raf_frames: Some(0),
        tab_hidden: true,
        ..Default::default()
    };
    core.mark_beacon_with_telemetry("ck:clk1", &["p_clk1".into()], Some(&hidden_tel));
    assert!(!core.peek_session("ck:clk1").unwrap().clock_skew_js);

    let spoof_tel = BeaconTelemetry {
        client_elapsed_ms: Some(60_000),
        raf_frames: Some(2),
        tab_hidden: false,
        ..Default::default()
    };
    core.mark_beacon_with_telemetry("ck:clk1", &["p_clk1".into()], Some(&spoof_tel));
    assert!(core.peek_session("ck:clk1").unwrap().clock_skew_js);

    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());
    let v = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/126.0",
        ip: "1.2.3.4",
        session: Some("ck:clk1"),
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert!(v.signals.iter().any(|s| s.name == "clock_skew_js"));
    assert!(v.unknowns.contains(&"tls_unterminated"));
}

#[test]
fn replay_preserves_recon_probe_and_pow_grace_before_and_after_expiry() {
    let mut cfg = Config::default();
    cfg.mandates.audit_inspect_min_score = 1;
    let core = GuardCore::new(Some(cfg.clone()));

    // 1) Recon probe path (`/.env` -> 50 = tarpit) must replay identically under same config
    let mut bh = HashMap::new();
    bh.insert("accept-language".into(), "en-US".into());
    bh.insert("sec-fetch-mode".into(), "navigate".into());
    let v_recon = core.inspect(Ctx {
        headers: &bh,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.1.2.3",
        session: Some("ck:recon1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/.env"),
    });
    assert_eq!(v_recon.score, 50);
    assert_eq!(v_recon.action, "tarpit");

    // 2) Active PoW grace downgrades challenge (score 60) -> warn and records pow_grace_downgrade
    let tok = core.pow_issue("ck:grace1", "/");
    let solved_nonce = pow_solve(&tok, cfg.pow_difficulty, cfg.pow_memory_kib, 500_000);
    assert!(core.pow_verify(&tok, solved_nonce.as_deref().unwrap()));

    let empty_h = HashMap::new();
    let v_during = core.inspect(Ctx {
        headers: &empty_h,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "10.1.2.4",
        session: Some("ck:grace1"),
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v_during.score, 60);
    assert_eq!(v_during.action, "warn");

    // 3) After grace expires, identical score produces challenge
    core.sessions.with_existing_mut("ck:grace1", |s| {
        s.passed_until = 1;
    });
    let v_after = core.inspect(Ctx {
        headers: &empty_h,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "10.1.2.4",
        session: Some("ck:grace1"),
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v_after.score, 60);
    assert_eq!(v_after.action, "challenge");

    // Replay under identical config must show 0 changes and 0 unreproducible rows
    let diff = core.replay_policy(&cfg);
    assert_eq!(diff.total_inspected, 3);
    assert_eq!(diff.changed, 0);
    assert_eq!(diff.unreproducible, 0);
}

#[test]
fn consent_misrepresentation_excludes_soft_clock_skew_and_respects_event_order() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // 1) Consented session with ONLY clock_skew_js (35) must NOT fire consent_misrepresentation (55 -> 90 block)
    core.record_consent("ck:c_clk", "10.2.0.1", None, "Mozilla/5.0 Chrome/131.0", "en");
    let skew_tel = BeaconTelemetry {
        client_elapsed_ms: Some(400),
        raf_frames: Some(0),
        tab_hidden: false,
        ..Default::default()
    };
    core.mark_beacon_with_telemetry("ck:c_clk", &["p1".into()], Some(&skew_tel));
    let v_clk = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.2.0.1",
        session: Some("ck:c_clk"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v_clk.score, 35);
    assert_eq!(v_clk.action, "warn");
    assert!(!v_clk.signals.iter().any(|s| s.name == "consent_misrepresentation"));

    // 2) Same-second pre-consent bot evidence followed by consent does NOT fire consent_misrepresentation
    core.note_labyrinth_hit("ck:c_ord", "seed1");
    core.record_consent("ck:c_ord", "10.2.0.2", None, "Mozilla/5.0 Chrome/131.0", "en");
    let v_pre = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.2.0.2",
        session: Some("ck:c_ord"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(!v_pre.signals.iter().any(|s| s.name == "consent_misrepresentation"));

    // 3) Same-second hard bot evidence AFTER consent DOES fire consent_misrepresentation
    core.note_labyrinth_hit("ck:c_ord", "seed2");
    let v_post = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.2.0.2",
        session: Some("ck:c_ord"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(v_post.signals.iter().any(|s| s.name == "consent_misrepresentation"));
    assert_eq!(v_post.action, "block");

    // 4) Cookie-only same-second ambiguity (no in-memory consent_seq) -> does NOT fire and marks unknown
    core.note_labyrinth_hit("ck:c_ambig", "seed3");
    let ts_s = core.peek_session("ck:c_ambig").unwrap().last_bot_evidence_s;
    let cfg = core.config();
    let ck = consent::sign_consent_cookie(
        &cfg.consent.terms_hash(),
        ts_s,
        "ck:c_ambig",
        &cfg.store.session_secret,
    );
    let mut h_ck = h.clone();
    h_ck.insert("cookie".into(), format!("guard_consent={ck}"));
    let v_ambig = core.inspect(Ctx {
        headers: &h_ck,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.2.0.3",
        session: Some("ck:c_ambig"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(!v_ambig.signals.iter().any(|s| s.name == "consent_misrepresentation"));
    assert!(v_ambig.unknowns.contains(&"consent_order_ambiguous"));
}

#[test]
fn js_unobserved_separates_image_probe_empty_beacon_and_measured_telemetry() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // 1) Image probe hit alone (no JS beacon) -> js_unobserved MUST remain set
    core.note_probe_hit("ck:js1", "tok1");
    let v1 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.3.0.1",
        session: Some("ck:js1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(v1.unknowns.contains(&"js_unobserved"));

    // 2) Beacon token without telemetry payload -> js_unobserved STILL set
    core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], None);
    let v2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.3.0.1",
        session: Some("ck:js1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(v2.unknowns.contains(&"js_unobserved"));

    // 3) Empty JSON object `{}` deserialized into BeaconTelemetry -> js_unobserved STILL set
    let empty_json_tel: BeaconTelemetry = serde_json::from_str("{}").unwrap();
    assert!(!empty_json_tel.has_measurements());
    core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], Some(&empty_json_tel));
    let v2b = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.3.0.1",
        session: Some("ck:js1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(v2b.unknowns.contains(&"js_unobserved"));

    // 4) Beacon with structured telemetry measurements -> js_unobserved clears
    let ok_tel = BeaconTelemetry {
        client_elapsed_ms: Some(120),
        raf_frames: Some(7),
        tab_hidden: false,
        ..Default::default()
    };
    assert!(ok_tel.has_measurements());
    core.mark_beacon_with_telemetry("ck:js1", &["tok1".into()], Some(&ok_tel));
    let v3 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "10.3.0.1",
        session: Some("ck:js1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/"),
    });
    assert!(!v3.unknowns.contains(&"js_unobserved"));
}

#[test]
fn beacon_telemetry_distinguishes_missing_negative_sentinel_and_zero() {
    // 1) Missing or null fields -> None (unobserved)
    let null_tel: BeaconTelemetry = serde_json::from_str(r#"{"el":null,"rf":null}"#).unwrap();
    assert_eq!(null_tel.client_elapsed_ms, None);
    assert_eq!(null_tel.raf_frames, None);
    assert!(!null_tel.has_measurements());
    assert!(!null_tel.has_clock_contradiction(Some(500)));

    // 2) Negative sentinels (-1 for unavailable browser APIs) -> None, never coerced to 0
    let neg_tel: BeaconTelemetry = serde_json::from_str(r#"{"el":-1,"rf":-1}"#).unwrap();
    assert_eq!(neg_tel.client_elapsed_ms, None);
    assert_eq!(neg_tel.raf_frames, None);
    assert!(!neg_tel.has_measurements());
    assert!(!neg_tel.has_clock_contradiction(Some(500)));

    // 3) Partial API availability: negative sentinel on one field preserves other measurements
    let partial_tel: BeaconTelemetry =
        serde_json::from_str(r#"{"el":-1,"rf":0,"wd":true}"#).unwrap();
    assert_eq!(partial_tel.client_elapsed_ms, None);
    assert_eq!(partial_tel.raf_frames, Some(0));
    assert!(partial_tel.webdriver);
    assert!(partial_tel.has_measurements());
    assert!(partial_tel.is_automated());
    // With el=None (unavailable), rf=0 alone does not trigger clock_contradiction
    assert!(!partial_tel.has_clock_contradiction(Some(500)));

    // 4) Explicitly measured zero frames with >=200ms elapsed IS distinct from None
    let zero_tel: BeaconTelemetry =
        serde_json::from_str(r#"{"el":250,"rf":0,"hd":false}"#).unwrap();
    assert_eq!(zero_tel.client_elapsed_ms, Some(250));
    assert_eq!(zero_tel.raf_frames, Some(0));
    assert!(zero_tel.has_measurements());
    assert!(zero_tel.has_clock_contradiction(Some(250)));
}

#[test]
fn compliance_report_distinguishes_matched_returned_limit_and_truncation() {
    let core = GuardCore::new(None);
    let h = HashMap::new();
    core.note_labyrinth_hit("ck:cr1", "s1");
    // Emit 5 blocked inspect rows into the audit log
    for i in 0..5 {
        let p = format!("/doc/{i}");
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "curl/8.4.0",
            ip: "10.9.0.1",
            session: Some("ck:cr1"),
            ja3_browser: Some(false),
            ja4: None,
            ja4h: None,
            path: Some(&p),
        });
        assert_eq!(v.action, "block");
    }
    // Request with limit=2 -> matched=5, returned=2, truncated=true
    let rep_trunc = core.compliance_report(2);
    assert_eq!(rep_trunc["audit_integrity"]["total_rows"], 5);
    assert_eq!(rep_trunc["events_matched_total"], 5);
    assert_eq!(rep_trunc["events_returned"], 2);
    assert_eq!(rep_trunc["events_limit"], 2);
    assert_eq!(rep_trunc["events_truncated"], true);
    assert_eq!(rep_trunc["violations"].as_array().unwrap().len(), 2);

    // Request with limit=10 -> matched=5, returned=5, truncated=false
    let rep_full = core.compliance_report(10);
    assert_eq!(rep_full["events_matched_total"], 5);
    assert_eq!(rep_full["events_returned"], 5);
    assert_eq!(rep_full["events_truncated"], false);
}

#[test]
fn unverified_ip_sessions_do_not_pool_history_or_mitigations_across_browsers() {
    let cfg = Config {
        nav_velocity_max_pages: 4,
        nav_velocity_window_ms: 60_000,
        ..Default::default()
    };
    let core = GuardCore::new(Some(cfg));

    let mut h_browser = HashMap::new();
    h_browser.insert("accept-language".into(), "en-US,en;q=0.9".into());
    h_browser.insert("sec-fetch-mode".into(), "navigate".into());

    // 1) Two clean browsers behind shared NAT IP without `guard_sid` cookies
    //    must not accumulate shared timing, nav velocity, telemetry, or PoW grace.
    let ip_sid = core.resolve_sid(&Ctx {
        headers: &h_browser,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.42",
        session: None,
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
        ja4h: None,
        path: Some("/a"),
    });
    assert!(ip_sid.starts_with("ip:"));
    assert!(!GuardCore::is_verified_session(&ip_sid));

    // Attempt to taint the unverified ip: fallback via labyrinth, webdriver beacon, probe hit
    core.note_labyrinth_hit(&ip_sid, "seed-no-cookie");
    core.note_probe_hit_at(&ip_sid, "probe-no-cookie", 1);
    let wd = BeaconTelemetry {
        webdriver: true,
        zero_screen: true,
        client_elapsed_ms: Some(400),
        raf_frames: Some(0),
        ..Default::default()
    };
    core.mark_beacon_with_telemetry(&ip_sid, &["probe-no-cookie".into()], Some(&wd));

    // Visit 8 unique pages across two browsers on the same IP without cookies
    for i in 0..8 {
        let p = format!("/page/{i}");
        let v = core.inspect(Ctx {
            headers: &h_browser,
            method: "GET",
            ua: if i % 2 == 0 {
                "Mozilla/5.0 Chrome/131.0"
            } else {
                "Mozilla/5.0 Firefox/135.0"
            },
            ip: "198.51.100.42",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some(&p),
        });
        assert_eq!(v.score, 0, "unverified IP session must not pool history: {:?}", v.signals);
        assert_eq!(v.action, "allow");
        assert!(v.unknowns.contains(&"session_unverified"));
        assert!(v.unknowns.contains(&"timing_insufficient"));
        assert!(v.unknowns.contains(&"js_unobserved"));
    }
    assert!(core.peek_session(&ip_sid).is_none());
    let snap_unver = core.stats_snapshot();
    assert_eq!(snap_unver.allow_unverified_session_total, 8);
    assert!(snap_unver
        .to_prometheus()
        .contains("guardkit_allow_unverified_session_total 8"));
    assert_eq!(
        core.compliance_report(10)["totals"]["allow_unverified_session_total"],
        8
    );

    // 2) Positive control: one profile WITH a valid signed `guard_sid` cookie DOES retain
    //    its own individual history and emits no `session_unverified` unknown.
    let mut h_with_ck = h_browser.clone();
    h_with_ck.insert(
        "cookie".into(),
        format!("guard_sid={}", core.sign_session_id("browser-pos-1")),
    );
    let mut last_v = None;
    for i in 0..5 {
        let p = format!("/tracked/{i}");
        last_v = Some(core.inspect(Ctx {
            headers: &h_with_ck,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.42",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some(&p),
        }));
    }
    let v_pos = last_v.unwrap();
    assert!(v_pos.session_id.starts_with("ck:"));
    assert!(v_pos.signals.iter().any(|s| s.name == "nav_velocity_linear"));
    assert!(!v_pos.unknowns.contains(&"session_unverified"));
    // Verified session requests must NOT increment allow_unverified_session_total
    assert_eq!(core.stats_snapshot().allow_unverified_session_total, 8);
}

#[test]
fn js_beacon_metrics_separate_delivery_session_binding_and_signal_reuse() {
    let core = GuardCore::new(None);
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US,en;q=0.9".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    let wd = BeaconTelemetry {
        webdriver: true,
        client_elapsed_ms: Some(150),
        raf_frames: Some(5),
        ..Default::default()
    };

    // 1) Measured beacon without a verified session cookie (`ip:...`):
    //    accepted & counted as received+unbound; subsequent requests remain js_unobserved
    //    with score=0 (no risk escalation from missing session binding).
    core.mark_beacon_with_telemetry("ip:deadbeef0001", &["tok-u".into()], Some(&wd));
    for _ in 0..3 {
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.77",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/article"),
        });
        assert_eq!(v.score, 0);
        assert!(v.unknowns.contains(&"js_unobserved"));
        assert!(v.unknowns.contains(&"session_unverified"));
    }

    // 2) Empty beacon delivery (`None` / `{}`) increments beacons_received only
    core.mark_beacon_with_telemetry("ck:empty1", &["tok-e".into()], Some(&BeaconTelemetry::default()));

    // 3) Single measured beacon bound to a verified session (`ck:bound1`):
    //    1 bound measurement is reused across 5 subsequent requests within session TTL,
    //    so `signals["headless_js"] == 5` while `js_measurements_bound == 1`.
    core.mark_beacon_with_telemetry("ck:bound1", &["tok-b".into()], Some(&wd));
    for _ in 0..5 {
        let v = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.77",
            session: Some("ck:bound1"),
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_8daaf6152771_d8a2da3f94cd"),
            ja4h: None,
            path: Some("/article"),
        });
        assert!(v.signals.iter().any(|s| s.name == "headless_js"));
        assert!(!v.unknowns.contains(&"js_unobserved"));
    }

    let snap = core.stats_snapshot();
    assert_eq!(snap.js_beacons_received, 3);
    assert_eq!(snap.js_measurements_received, 2);
    assert_eq!(snap.js_measurements_unbound, 1);
    assert_eq!(snap.js_measurements_bound, 1);
    assert_eq!(snap.signals.get("headless_js").copied().unwrap_or(0), 5);

    let prom = snap.to_prometheus();
    assert!(prom.contains("guardkit_js_beacons_received_total 3"));
    assert!(prom.contains("guardkit_js_measurements_total{binding=\"received\"} 2"));
    assert!(prom.contains("guardkit_js_measurements_total{binding=\"bound\"} 1"));
    assert!(prom.contains("guardkit_js_measurements_total{binding=\"unbound\"} 1"));
}

#[test]
fn declarative_policies_apply_in_inspect_and_hot_reload() {
    let cfg_json = r#"{
        "policies": [
            {
                "id": "block-staging-non-browser",
                "priority": 10,
                "when": {
                    "all": [
                        { "field": "path", "op": "prefix", "value": "/staging/" },
                        { "field": "tls_browser", "op": "eq", "value": false }
                    ]
                },
                "then": { "action": "block", "reason": "staging_bot_block", "stop": true }
            }
        ]
    }"#;
    let cfg = Config::try_from_json(cfg_json).unwrap();
    let core = GuardCore::new(Some(cfg));
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // Base score is only 15 (ja4_mismatch), which would normally be `allow`,
    // but the declarative policy upgrades `/staging/*` + non-browser TLS to `block`.
    let v = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.5",
        session: Some("ck:pol1"),
        ja3_browser: Some(false),
        ja4: Some("t13d1516h2_nonbrowser_ja4"),
        ja4h: None,
        path: Some("/staging/app"),
    });
    assert_eq!(v.action, "block");
    assert!(v.signals.iter().any(|s| s.name == "policy_rule"));

    // Hot-reload empty policies -> request falls back to normal score=15 (`allow`)
    core.reload_config(Config::default());
    let v2 = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.5",
        session: Some("ck:pol1"),
        ja3_browser: Some(false),
        ja4: Some("t13d1516h2_nonbrowser_ja4"),
        ja4h: None,
        path: Some("/staging/app"),
    });
    assert_eq!(v2.action, "allow");
}

#[test]
fn fp_guard_trips_on_browser_enforcement_spike_and_enables_auto_shadow() {
    let cfg = Config {
        fp_guard: FpGuardCfg {
            enabled: true,
            min_browser_samples: 10,
            window_size: 20,
            max_browser_enforced_ratio: 0.30,
            auto_shadow: true,
            cooldown_s: 120,
        },
        policies: vec![serde_json::from_str(
            r#"{"id":"bad-block-all","priority":1,"when":{"field":"path","op":"prefix","value":"/bad-rule"},"then":{"action":"block","stop":true}}"#,
        )
        .unwrap()],
        ..Default::default()
    };
    let core = GuardCore::new(Some(cfg));
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // First 6 clean browser requests -> not tripped
    for _ in 0..6 {
        let _ = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.1",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d_browser"),
            ja4h: None,
            path: Some("/ok"),
        });
    }
    assert!(!core.is_fp_guard_tripped());
    assert!(!core.is_fp_guard_shadow_active());

    // Next 4 browser requests hit bad rule -> 4/10 = 40% > 30% -> trips FP guard & activates auto_shadow!
    for _ in 0..4 {
        let _ = core.inspect(Ctx {
            headers: &h,
            method: "GET",
            ua: "Mozilla/5.0 Chrome/131.0",
            ip: "198.51.100.1",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d_browser"),
            ja4h: None,
            path: Some("/bad-rule"),
        });
    }
    assert!(core.is_fp_guard_tripped());
    assert!(core.is_fp_guard_shadow_active());
    let snap = core.stats_snapshot();
    assert_eq!(snap.fp_guard_trips, 1);
    assert!(snap.fp_guard_active);
    let prom = snap.to_prometheus();
    assert!(prom.contains("guardkit_fp_guard_trips_total 1"));
    assert!(prom.contains("guardkit_fp_guard_active 1"));
}

#[cfg(feature = "ml-classifier")]
#[test]
fn ml_classifier_feature_integrates_with_inspect_and_respects_missingness() {
    let mut cfg = Config::default();
    cfg.classifier.enabled = true;
    cfg.classifier.min_observed_features = 5;
    cfg.classifier.threshold = 0.70;
    cfg.classifier.max_weight = 20;
    let core = GuardCore::new(Some(cfg));

    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());

    // 1) HTTP without TLS/JS/timing (only 3 observed features < 5): emits insufficient unknown, no score bump
    let v_sparse = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.9",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    });
    assert_eq!(v_sparse.score, 0);
    assert!(v_sparse.unknowns.contains(&"classifier_insufficient_features"));
    assert!(!v_sparse.signals.iter().any(|s| s.name == "ml_behavioral_score"));

    // 2) Full observed automated session -> classifier adds bounded `ml_behavioral_score`
    let wd = BeaconTelemetry {
        webdriver: true,
        client_elapsed_ms: Some(300),
        raf_frames: Some(0),
        ..Default::default()
    };
    core.mark_beacon_with_telemetry("ck:ml1", &["t1".into()], Some(&wd));
    let h_empty = HashMap::new();
    let v_bot = core.inspect(Ctx {
        headers: &h_empty,
        method: "GET",
        ua: "curl/8.5.0",
        ip: "198.51.100.9",
        session: Some("ck:ml1"),
        ja3_browser: Some(false),
        ja4: Some("t13d1516h2_nonbrowser_ja4"),
        ja4h: None,
        path: Some("/article"),
    });
    assert!(v_bot.signals.iter().any(|s| s.name == "ml_behavioral_score"));
    assert!(!v_bot.unknowns.contains(&"classifier_insufficient_features"));
}

#[test]
fn try_reload_config_keeps_previous_bundle_on_invalid_input_and_bumps_version() {
    let core = GuardCore::new(None);
    assert_eq!(core.config_version(), 1);

    // Invalid policy rule (unsupported operator) must fail cleanly without bumping version
    let mut bad_cfg = Config::default();
    bad_cfg.policies.push(policy_dsl::PolicyRule {
        id: "bad-op".into(),
        enabled: true,
        priority: 10,
        when: policy_dsl::PolicyExpr::Match(policy_dsl::FieldMatch {
            field: "path".into(),
            op: "regex_not_supported".into(),
            value: serde_json::json!("/.*"),
        }),
        then: policy_dsl::PolicyEffect {
            action: Some("block".into()),
            ..Default::default()
        },
    });
    assert!(core.try_reload_config(bad_cfg).is_err());
    assert_eq!(core.config_version(), 1);

    // Missing explicit model_path must reject reload rather than silently falling back
    let mut missing_model_cfg = Config::default();
    missing_model_cfg.classifier.enabled = true;
    missing_model_cfg.classifier.model_path =
        Some("/nonexistent/path/guardkit_missing_model_xyz.json".into());
    assert!(core.try_reload_config(missing_model_cfg).is_err());
    assert_eq!(core.config_version(), 1);

    // Valid config bumps version atomically
    let mut good_cfg = Config::default();
    good_cfg.thresholds.warn = 25;
    let out = core.try_reload_config(good_cfg).unwrap();
    assert_eq!(out.config_version, 2);
    assert_eq!(core.config_version(), 2);
    assert_eq!(core.config().thresholds.warn, 25);
}

#[test]
fn js_clock_only_measurement_tracks_env_and_clock_separately_with_age_and_epoch() {
    let mut cfg = Config::default();
    cfg.classifier.enabled = true;
    cfg.classifier.min_observed_features = 7; // requires 7 independent features
    let core = GuardCore::new(Some(cfg));

    // JSON payload with ONLY `{"rf": 2}` -> clock observed, env NOT observed
    let clock_only: BeaconTelemetry = serde_json::from_str(r#"{"rf":2}"#).unwrap();
    assert!(clock_only.has_clock_measurements());
    assert!(!clock_only.has_env_measurements());
    core.mark_beacon_with_telemetry("ck:jssep", &["tok1".into()], Some(&clock_only));

    let sess = core.sessions.get_cloned("ck:jssep").unwrap();
    assert!(sess.js_clock_seen);
    assert!(!sess.js_env_seen);
    assert!(sess.last_js_measurement_s > 0);
    assert!(sess.last_js_clock_measurement_s > 0);
    assert_eq!(sess.last_js_env_measurement_s, 0);
    assert_eq!(sess.js_measurement_count, 1);
    assert_eq!(sess.history_epoch, 1);

    // Partial update control: env measured at t0 (simulated earlier timestamp), then clock-only
    // update must preserve env timestamp without overwriting it.
    core.sessions.with_existing_mut("ck:jssep", |st| {
        st.js_env_seen = true;
        st.last_js_env_measurement_s = 1_700_000_000;
    });
    core.mark_beacon_with_telemetry("ck:jssep", &["tok2".into()], Some(&clock_only));
    let sess_after = core.sessions.get_cloned("ck:jssep").unwrap();
    assert_eq!(sess_after.last_js_env_measurement_s, 1_700_000_000);
    assert!(sess_after.last_js_clock_measurement_s > 1_700_000_000);
    assert_eq!(sess_after.js_measurement_count, 2);
    // Reset env back to unobserved for the inspect check below
    core.sessions.with_existing_mut("ck:jssep", |st| {
        st.js_env_seen = false;
        st.last_js_env_measurement_s = 0;
    });

    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());
    let v = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.11",
        session: Some("ck:jssep"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_chrome"),
        ja4h: None,
        path: Some("/docs"),
    });
    assert!(v.unknowns.contains(&"js_env_unobserved"));
    assert!(!v.unknowns.contains(&"js_clock_unobserved"));
    // 6 observed (tls, ua, accept_lang, sec_fetch, nav, js_clock) < 7 required
    #[cfg(feature = "ml-classifier")]
    assert!(v.unknowns.contains(&"classifier_insufficient_features"));
}

#[test]
fn replay_policy_segregates_unreproducible_policy_rule_and_preserves_reason() {
    let cfg = Config::try_from_json(
        r#"{
            "mandates": { "audit_inspect_min_score": 1 },
            "policies": [
                {
                    "id": "demo-bump",
                    "priority": 10,
                    "when": { "field": "path", "op": "prefix", "value": "/demo" },
                    "then": { "score_delta": 30, "reason": "demo_custom_reason" }
                }
            ]
        }"#,
    )
    .unwrap();
    let core = GuardCore::new(Some(cfg.clone()));
    let mut h = HashMap::new();
    h.insert("accept-language".into(), "en-US".into());
    h.insert("sec-fetch-mode".into(), "navigate".into());
    let v = core.inspect(Ctx {
        headers: &h,
        method: "GET",
        ua: "Mozilla/5.0 Chrome/131.0",
        ip: "198.51.100.12",
        session: Some("ck:pol1"),
        ja3_browser: Some(true),
        ja4: Some("t13d1516h2_chrome"),
        ja4h: None,
        path: Some("/demo"),
    });
    assert_eq!(v.action, "warn");
    assert_eq!(v.score, 30);

    let bundle = core.audit_bundle();
    let row = bundle.rows.iter().find(|r| r.kind == "inspect").unwrap();
    assert_eq!(row.reason.as_deref(), Some("demo_custom_reason"));

    // Replaying against the SAME config marks policy_rule row unreproducible without inflating `changed`
    let diff = core.replay_policy(&cfg);
    assert_eq!(diff.total_inspected, 1);
    assert_eq!(diff.reproducible, 0);
    assert_eq!(diff.unreproducible, 1);
    assert_eq!(diff.changed, 0);
}

#[test]
fn paywall_credit_flush_fsyncs_immediately_and_survives_restart() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("guardkit-state-test-{}.json", random_hex(6)));
    let _ = std::fs::remove_file(&path);

    let core1 = GuardCore::new(None);
    core1.set_state_file(Some(path.clone()));
    let bal = core1.lock_paywall().add_credits("partner-bot", 42);
    assert_eq!(bal, 42);
    core1.mark_billing_dirty();
    assert!(core1.billing_dirty_rev() >= 1);
    assert!(core1.flush_state_if_configured().unwrap());

    // Simulate hard crash & restart into a brand-new GuardCore instance
    let core2 = GuardCore::new(None);
    core2.load_state_file(&path).unwrap();
    assert_eq!(core2.lock_paywall().credits_of("partner-bot"), 42);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn reload_threat_feed_fails_closed_on_missing_invalid_or_rollback_and_replaces_valid() {
    let (pk, sk) = mandate::generate_keypair();
    let mut cfg = Config::default();
    cfg.threat_feed.trusted_keys = vec![pk];
    let make_feed = |version: u32| {
        threat_feed::sign_feed(
            threat_feed::ThreatFeed {
                feed_id: "core-test".into(),
                version,
                issued_s: now_s(),
                expires_s: now_s() + 3600,
                ..Default::default()
            },
            &sk,
        )
        .unwrap()
    };

    let core = GuardCore::new(Some(cfg.clone()));
    core.load_threat_feed(make_feed(2)).unwrap();
    let orig_ver = core.config_version();

    // 1) Missing file -> Err, config & feed untouched
    let missing_path = std::env::temp_dir().join(format!("gk-missing-tf-{}.json", random_hex(6)));
    let mut c_miss = cfg.clone();
    c_miss.threat_feed.path = Some(missing_path.to_string_lossy().into_owned());
    assert!(core.try_reload_config(c_miss).is_err());
    assert_eq!(core.config_version(), orig_ver);
    assert_eq!(core.threat_feed_summary()["version"].as_u64(), Some(2));

    // 2) Invalid JSON -> Err, config & feed untouched
    let bad_path = std::env::temp_dir().join(format!("gk-bad-tf-{}.json", random_hex(6)));
    std::fs::write(&bad_path, "{not-json").unwrap();
    let mut c_bad = cfg.clone();
    c_bad.threat_feed.path = Some(bad_path.to_string_lossy().into_owned());
    assert!(core.try_reload_config(c_bad).is_err());
    assert_eq!(core.config_version(), orig_ver);
    assert_eq!(core.threat_feed_summary()["version"].as_u64(), Some(2));

    // 3) Version rollback (1 < 2) -> Err, config & feed untouched
    std::fs::write(&bad_path, serde_json::to_vec(&make_feed(1)).unwrap()).unwrap();
    let mut c_rb = cfg.clone();
    c_rb.threat_feed.path = Some(bad_path.to_string_lossy().into_owned());
    assert!(core.try_reload_config(c_rb).is_err());
    assert_eq!(core.config_version(), orig_ver);
    assert_eq!(core.threat_feed_summary()["version"].as_u64(), Some(2));

    // 4) Valid newer feed (3 > 2) -> Ok, config version and feed version advance together
    std::fs::write(&bad_path, serde_json::to_vec(&make_feed(3)).unwrap()).unwrap();
    let mut c_ok = cfg;
    c_ok.threat_feed.path = Some(bad_path.to_string_lossy().into_owned());
    let out = core.try_reload_config(c_ok).unwrap();
    assert_eq!(out.config_version, orig_ver + 1);
    assert_eq!(core.threat_feed_summary()["version"].as_u64(), Some(3));
    let _ = std::fs::remove_file(&bad_path);
}

#[test]
fn shadow_feature_export_writes_pre_decision_jsonl_with_explicit_missingness() {
    let export_path =
        std::env::temp_dir().join(format!("gk-shadow-features-{}.jsonl", random_hex(8)));
    let mut cfg = Config::default();
    cfg.obs.shadow_feature_export_path = Some(export_path.to_string_lossy().into_owned());
    // Add a policy rule that overrides action to "block" to prove snapshot is strictly pre-policy
    cfg.policies = vec![serde_json::from_value(serde_json::json!({
        "id": "override_all",
        "enabled": true,
        "when": { "field": "path", "op": "prefix", "value": "/docs" },
        "then": { "action": "block", "reason": "policy_override_test" }
    }))
    .unwrap()];

    let core = GuardCore::new(Some(cfg));
    let mut headers = HashMap::new();
    headers.insert("accept-language".to_string(), "en-US,en;q=0.9".to_string());
    let verdict = core.inspect_with_h2fp(
        Ctx {
            headers: &headers,
            method: "GET",
            ua: "Mozilla/5.0",
            ip: "198.51.100.5",
            session: None,
            ja3_browser: Some(true),
            ja4: Some("t13d1516h2_abc_def"),
            ja4h: Some("ge20nn01enus_112233445566_000000000000_000000000000"),
            path: Some("/docs/start"),
        },
        Some("h2_deadbeefcafe"),
    );
    assert_eq!(verdict.action, "block");

    let raw = std::fs::read_to_string(&export_path).expect("feature export JSONL written");
    let _ = std::fs::remove_file(&export_path);
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 1);
    let snap: obs::PreDecisionFeatureSnapshot =
        serde_json::from_str(lines[0]).expect("valid PreDecisionFeatureSnapshot JSON");
    assert_eq!(snap.schema, "guardkit.features.v1");
    assert_eq!(snap.h2fp.as_deref(), Some("h2_deadbeefcafe"));
    assert_eq!(snap.ja4.as_deref(), Some("t13d1516h2_abc_def"));
    assert_eq!(snap.observed_features.get("tls_non_browser"), Some(&Some(0.0)));
    assert_eq!(snap.observed_features.get("missing_accept_lang"), Some(&Some(0.0)));
    assert_eq!(snap.observed_features.get("missing_sec_fetch"), Some(&Some(1.0)));
    // Unobserved channels MUST remain explicit None (null in JSON), never imputed to 0.0
    assert_eq!(snap.observed_features.get("timing_regularity"), Some(&None));
    assert_eq!(snap.observed_features.get("js_automated"), Some(&None));
    assert_eq!(snap.observed_features.get("js_clock_skew"), Some(&None));
    assert!(
        !snap.base_signals.iter().any(|s| s == "policy_rule"),
        "snapshot must be emitted strictly BEFORE declarative policy overrides"
    );
}

#[test]
fn stats_snapshot_exposes_process_epoch_and_exact_inspected_allow_denominator() {
    let (owner_pk_hex, owner_sk_hex) = mandate::generate_keypair();
    let (agent_pk_hex, agent_sk_hex) = mandate::generate_keypair();

    let mut cfg = Config::default();
    cfg.allowlist.paths = vec!["/healthz".to_string()];
    cfg.mandates.trusted_owners = vec![owner_pk_hex.clone()];

    let core = GuardCore::new(Some(cfg.clone()));
    let s0 = core.stats_snapshot();
    assert!(!s0.process_epoch.is_empty());
    assert!(s0.process_started_at_s > 0);
    assert_eq!(s0.config_changed_at_s, s0.process_started_at_s);
    assert_eq!(s0.counters_scope, "process_cumulative");
    assert_eq!(s0.inspected_allow_total, 0);

    // 1) Allowlisted request -> allow, NOT counted in inspected_allow_total
    let empty_h = HashMap::new();
    let v_al = core.inspect(Ctx {
        headers: &empty_h,
        method: "GET",
        ua: "Mozilla/5.0",
        ip: "198.51.100.1",
        session: None,
        ja3_browser: Some(true),
        ja4: Some("t13d_browser"),
        ja4h: None,
        path: Some("/healthz"),
    });
    assert_eq!(v_al.action, "allow");

    // 2) Ordinary unverified browser allow -> counted in BOTH inspected_allow_total & allow_unverified_session_total
    let mut b_hdrs = HashMap::new();
    b_hdrs.insert("accept-language".to_string(), "en-US".to_string());
    b_hdrs.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    let v_unv = core.inspect(Ctx {
        headers: &b_hdrs,
        method: "GET",
        ua: "Mozilla/5.0",
        ip: "198.51.100.2",
        session: None,
        ja3_browser: Some(true),
        ja4: Some("t13d_browser"),
        ja4h: None,
        path: Some("/docs"),
    });
    assert_eq!(v_unv.action, "allow");

    // 3) Ordinary verified-session browser allow -> counted in inspected_allow_total ONLY
    let (_, cookie) = core.mint_session_cookie();
    let mut v_hdrs = b_hdrs.clone();
    v_hdrs.insert("cookie".to_string(), format!("guard_sid={cookie}"));
    let v_ver = core.inspect(Ctx {
        headers: &v_hdrs,
        method: "GET",
        ua: "Mozilla/5.0",
        ip: "198.51.100.2",
        session: None,
        ja3_browser: Some(true),
        ja4: Some("t13d_browser"),
        ja4h: None,
        path: Some("/docs"),
    });
    assert_eq!(v_ver.action, "allow");

    // 4) Allowed mandate -> NOT counted in inspected_allow_total
    let now = now_s();
    let body = mandate::Mandate {
        version: 1,
        id: "m-denom-1".into(),
        owner_pk: owner_pk_hex,
        agent_pk: agent_pk_hex,
        allowed_methods: vec!["GET".into()],
        allowed_paths: vec!["/docs".into()],
        max_requests: 10,
        not_before_s: now.saturating_sub(10),
        expires_s: now + 300,
    };
    let signed = mandate::sign_mandate(body, &owner_sk_hex).unwrap();
    core.register_mandate(signed).unwrap();
    let claim = mandate::AgentRequestClaim {
        mandate_id: "m-denom-1".into(),
        method: "GET".into(),
        path: "/docs".into(),
        ts_s: now,
        nonce: "n-denom-1".into(),
    };
    let sig = mandate::sign_agent_request(&claim, &agent_sk_hex).unwrap();
    let mut mh = HashMap::new();
    mh.insert("x-guard-mandate-id".into(), "m-denom-1".into());
    mh.insert("x-guard-agent-ts".into(), now.to_string());
    mh.insert("x-guard-agent-nonce".into(), "n-denom-1".into());
    mh.insert("x-guard-agent-sig".into(), sig);
    assert!(matches!(
        core.check_mandate(&mh, "GET", "/docs", "ip:m"),
        mandate::MandateOutcome::Allowed { .. }
    ));

    // Reload bumps config_version and keeps process_epoch stable
    let out = core.try_reload_config(cfg).unwrap();
    assert_eq!(out.config_version, 2);

    let s1 = core.stats_snapshot();
    assert_eq!(s1.process_epoch, s0.process_epoch);
    assert_eq!(s1.config_version, 2);
    assert!(s1.config_changed_at_s >= s0.process_started_at_s);
    assert_eq!(s1.allowlisted_total, 1);
    assert_eq!(s1.mandate_allowed, 1);
    assert_eq!(s1.inspected_allow_total, 2);
    assert_eq!(s1.allow_unverified_session_total, 1);
    assert!(s1.allow_unverified_session_total <= s1.inspected_allow_total);

    let prom = s1.to_prometheus();
    assert!(prom.contains("guardkit_inspected_allow_total 2"));
    assert!(prom.contains("guardkit_process_started_timestamp_seconds"));
    assert!(prom.contains("guardkit_config_changed_timestamp_seconds"));
}

#[test]
fn state_file_fault_injection_preserves_committed_snapshot_quarantines_corrupt_and_handles_strict_vs_degraded() {
    let dir = std::env::temp_dir().join(format!("guardkit-state-fault-{}", random_hex(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("state.json");
    let tmp_path = state_path.with_extension("tmp");

    // 1) Missing file on first install -> Fresh, not degraded
    let c0 = GuardCore::new(None);
    assert_eq!(
        c0.load_or_quarantine_state_file(&state_path, true).unwrap(),
        StateLoadOutcome::Fresh
    );
    assert!(!c0.is_state_degraded());

    // 2) Valid save + load round-trip -> Loaded(1)
    c0.note_labyrinth_hit("ck:fi1", "seed-a");
    c0.save_state_file(&state_path).unwrap();
    let c1 = GuardCore::new(None);
    assert_eq!(
        c1.load_or_quarantine_state_file(&state_path, true).unwrap(),
        StateLoadOutcome::Loaded(1)
    );
    assert!(!c1.is_state_degraded());

    // 3) Simulated .tmp write failure (directory blocking .tmp) -> committed snapshot stays intact
    std::fs::create_dir(&tmp_path).unwrap();
    c1.note_labyrinth_hit("ck:fi2", "seed-b");
    assert!(c1.save_state_file(&state_path).is_err());
    assert_eq!(c1.stats_snapshot().state_save_errors_total, 1);
    std::fs::remove_dir(&tmp_path).unwrap();

    let c2 = GuardCore::new(None);
    assert_eq!(
        c2.load_or_quarantine_state_file(&state_path, true).unwrap(),
        StateLoadOutcome::Loaded(1)
    );
    assert!(c2.peek_session("ck:fi1").is_some());

    // 4) Truncated/corrupt state file: strict mode refuses and preserves raw bytes untouched
    let corrupt_bytes = b"{\"sessions\":{\"ck:broken\":";
    std::fs::write(&state_path, corrupt_bytes).unwrap();
    let c_strict = GuardCore::new(None);
    let err = c_strict
        .load_or_quarantine_state_file(&state_path, true)
        .unwrap_err();
    assert!(err.contains("refusing to start in --strict mode"));
    assert_eq!(std::fs::read(&state_path).unwrap(), corrupt_bytes);

    // 5) Non-strict mode quarantines corrupt file and enters degraded readiness
    let c_deg = GuardCore::new(None);
    let outcome = c_deg
        .load_or_quarantine_state_file(&state_path, false)
        .unwrap();
    match outcome {
        StateLoadOutcome::Degraded { backup_path, .. } => {
            let bp = backup_path.expect("expected corrupt backup path");
            assert_eq!(std::fs::read(&bp).unwrap(), corrupt_bytes);
        }
        other => panic!("expected Degraded outcome, got {other:?}"),
    }
    assert!(c_deg.is_state_degraded());
    assert!(c_deg.stats_snapshot().state_degraded);
    assert!(c_deg
        .stats_snapshot()
        .to_prometheus()
        .contains("guardkit_state_degraded 1"));
    assert!(GuardCore::state_degraded_marker_path(&state_path).exists());

    // 6) Second start AFTER quarantine (state.json absent, .degraded.json present):
    //    non-strict stays Degraded; strict refuses startup instead of treating it as Fresh.
    let c_restart_deg = GuardCore::new(None);
    match c_restart_deg
        .load_or_quarantine_state_file_with_options(&state_path, false, false)
        .unwrap()
    {
        StateLoadOutcome::Degraded { .. } => {}
        other => panic!("expected persistent Degraded outcome after quarantine, got {other:?}"),
    }
    assert!(c_restart_deg.is_state_degraded());
    let c_restart_strict = GuardCore::new(None);
    let err2 = c_restart_strict
        .load_or_quarantine_state_file_with_options(&state_path, true, false)
        .unwrap_err();
    assert!(err2.contains("unresolved degraded state marker"));

    // 7) --require-state-file rejects a genuinely missing state file without a marker
    let missing_path = dir.join("missing.json");
    let c_req = GuardCore::new(None);
    let err_missing = c_req
        .load_or_quarantine_state_file_with_options(&missing_path, false, true)
        .unwrap_err();
    assert!(err_missing.contains("--require-state-file"));

    c_deg.clear_state_degraded();
    assert!(!c_deg.is_state_degraded());
    assert!(c_deg
        .stats_snapshot()
        .to_prometheus()
        .contains("guardkit_state_degraded 0"));

    // 8) Conflicting MCP tool pin on import_state keeps local pin and increments conflict counter
    c_deg
        .lock_mcp()
        .tool_pins
        .insert("fetch".into(), "local-hash".into());
    let mut incoming = c_deg.export_state();
    incoming
        .mcp_tool_pins
        .insert("fetch".into(), "remote-hash".into());
    c_deg.import_state(incoming);
    assert_eq!(
        c_deg.lock_mcp().tool_pins.get("fetch").map(String::as_str),
        Some("local-hash")
    );
    assert_eq!(c_deg.stats_snapshot().mcp_pin_sync_conflicts_total, 1);
    assert!(c_deg
        .stats_snapshot()
        .to_prometheus()
        .contains("guardkit_mcp_pin_sync_conflicts_total 1"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn state_file_quarantine_write_ahead_marker_prevents_silent_fresh_on_restart() {
    let dir = std::env::temp_dir().join(format!("guardkit-state-wa-{}", random_hex(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("state.json");
    let marker_path = GuardCore::state_degraded_marker_path(&state_path);
    let marker_tmp_path = dir.join("state.json.degraded.tmp");
    let corrupt_bytes = b"{\"sessions\":{\"ck:wa\":";

    // 1) Clean first install (neither file exists) -> Fresh in both modes
    assert_eq!(
        GuardCore::new(None)
            .load_or_quarantine_state_file_with_options(&state_path, false, false)
            .unwrap(),
        StateLoadOutcome::Fresh
    );
    assert_eq!(
        GuardCore::new(None)
            .load_or_quarantine_state_file_with_options(&state_path, true, false)
            .unwrap(),
        StateLoadOutcome::Fresh
    );

    // 2) Marker write failure (directory blocking .degraded.tmp) -> non-strict fails closed,
    //    corrupt state file stays untouched at state.json, subsequent --strict fails (never Fresh).
    std::fs::write(&state_path, corrupt_bytes).unwrap();
    std::fs::create_dir(&marker_tmp_path).unwrap();
    let err_wa = GuardCore::new(None)
        .load_or_quarantine_state_file_with_options(&state_path, false, false)
        .unwrap_err();
    assert!(err_wa.contains("degraded marker") && err_wa.contains("could not be persisted"));
    assert_eq!(std::fs::read(&state_path).unwrap(), corrupt_bytes);
    assert!(!marker_path.exists());
    let err_strict_after = GuardCore::new(None)
        .load_or_quarantine_state_file_with_options(&state_path, true, false)
        .unwrap_err();
    assert!(err_strict_after.contains("refusing to start in --strict mode"));
    std::fs::remove_dir(&marker_tmp_path).unwrap();

    // 3) Simulated crash between marker write and quarantine move (both files exist):
    //    --strict refuses preserving both; non-strict quarantines & keeps marker;
    //    later restarts refuse in --strict and stay Degraded in non-strict.
    std::fs::write(&marker_path, b"{\"error\":\"interrupted\"}").unwrap();
    let err_both_strict = GuardCore::new(None)
        .load_or_quarantine_state_file_with_options(&state_path, true, false)
        .unwrap_err();
    assert!(err_both_strict.contains("refusing to start in --strict mode"));
    assert!(state_path.exists() && marker_path.exists());

    let c_q = GuardCore::new(None);
    match c_q
        .load_or_quarantine_state_file_with_options(&state_path, false, false)
        .unwrap()
    {
        StateLoadOutcome::Degraded { backup_path, .. } => {
            let bp = backup_path.expect("expected corrupt backup path");
            assert_eq!(std::fs::read(&bp).unwrap(), corrupt_bytes);
        }
        other => panic!("expected Degraded, got {other:?}"),
    }
    assert!(!state_path.exists());
    assert!(marker_path.exists());
    assert!(GuardCore::new(None)
        .load_or_quarantine_state_file_with_options(&state_path, true, false)
        .is_err());
    assert!(matches!(
        GuardCore::new(None)
            .load_or_quarantine_state_file_with_options(&state_path, false, false)
            .unwrap(),
        StateLoadOutcome::Degraded { .. }
    ));

    // 4) Valid state snapshot recovery clears degraded marker cleanly in strict mode
    let seed = GuardCore::new(None);
    seed.note_labyrinth_hit("ck:recovered", "seed");
    seed.save_state_file(&state_path).unwrap();
    let c_ok = GuardCore::new(None);
    assert_eq!(
        c_ok.load_or_quarantine_state_file_with_options(&state_path, true, false)
            .unwrap(),
        StateLoadOutcome::Loaded(1)
    );
    assert!(!marker_path.exists());
    assert!(!c_ok.is_state_degraded());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_traces_zero_disables_buffer_clears_on_reload_and_preserves_summary_and_otlp() {
    let mut cfg = Config::default();
    cfg.obs.json_logs = false;
    cfg.obs.max_traces = 0;
    let core = GuardCore::new(Some(cfg.clone()));

    let mk_trace = |id: &str, path: &str| obs::TraceRecord {
        trace_id: id.into(),
        span_id: "span1".into(),
        ts_ms: now_ms(),
        duration_ms: 1,
        method: "GET".into(),
        path: path.into(),
        status: 200,
        client_ip: "127.0.0.1".into(),
        sid: "ck:t".into(),
        proto: "http/1.1".into(),
        action: "allow".into(),
        core_decision: "allow".into(),
        policy_action: "allow".into(),
        enforced_action: "none".into(),
        enforcement_source: "none".into(),
        upstream_status_class: "2xx".into(),
        ..Default::default()
    };

    core.record_trace(mk_trace("t1", "/article/first"));
    core.record_trace(mk_trace("t2", "/article/second"));
    assert!(core.query_traces(10, None, None, None).is_empty());
    assert_eq!(core.stats_snapshot().stage_core_decisions.get("allow").copied(), Some(2));

    // OTLP enqueue stays independent of max_traces=0
    let mut cfg_otlp = cfg.clone();
    cfg_otlp.obs.otlp_endpoint = Some("http://127.0.0.1:4318".into());
    core.try_reload_config(cfg_otlp).unwrap();
    core.record_trace(mk_trace("t3", "/article/otlp"));
    assert!(core.query_traces(10, None, None, None).is_empty());
    assert_eq!(core.drain_otlp_traces(10).len(), 1);

    // Reload from max_traces=10 -> 0 immediately wipes previously stored rows
    let mut cfg_on = Config::default();
    cfg_on.obs.max_traces = 10;
    core.try_reload_config(cfg_on).unwrap();
    core.record_trace(mk_trace("t4", "/article/kept"));
    assert_eq!(core.query_traces(10, None, None, None).len(), 1);

    let mut cfg_off = Config::default();
    cfg_off.obs.max_traces = 0;
    core.try_reload_config(cfg_off).unwrap();
    assert!(core.query_traces(10, None, None, None).is_empty());
}

#[test]
fn persist_session_history_false_strips_nav_history_but_preserves_credits_pins_mandates_and_consents() {
    let mut cfg = Config::default();
    cfg.store.persist_session_history = false;
    let core = GuardCore::new(Some(cfg));

    // Ordinary browsing session (no durable state) -> omitted from export_state
    let empty_hdrs = HashMap::new();
    core.inspect(Ctx {
        headers: &empty_hdrs,
        method: "GET",
        ua: "Mozilla/5.0",
        ip: "127.0.0.1",
        session: Some("ck:browse"),
        ja3_browser: Some(true),
        ja4: Some("t13d_test"),
        ja4h: None,
        path: Some("/article/ephemeral"),
    });
    // Durable session (consent + PoW grace + navigation) -> kept WITHOUT nav/timing/JA4
    core.inspect(Ctx {
        headers: &empty_hdrs,
        method: "GET",
        ua: "Mozilla/5.0",
        ip: "127.0.0.1",
        session: Some("ck:durable"),
        ja3_browser: Some(true),
        ja4: Some("t13d_durable"),
        ja4h: None,
        path: Some("/article/durable-secret"),
    });
    core.record_consent("ck:durable", "127.0.0.1", Some("t13d_durable"), "UA", "en");
    core.sessions.with_session_mut("ck:durable", now_s(), &core.config().store, |s| {
        s.passed_until = now_s() + 3600;
    });
    core.lock_paywall().add_credits("acct-min", 7);
    core.lock_mcp().tool_pins.insert("search_docs".into(), "pin-hash-1".into());
    let (owner_pk, owner_sk) = mandate::generate_keypair();
    let (agent_pk, _) = mandate::generate_keypair();
    let mut cfg2 = (*core.config()).clone();
    cfg2.mandates.trusted_owners = vec![owner_pk.clone()];
    core.try_reload_config(cfg2).unwrap();
    let sm = mandate::sign_mandate(
        mandate::Mandate {
            version: 1,
            id: "m-min-1".into(),
            owner_pk,
            agent_pk,
            allowed_methods: vec!["GET".into()],
            allowed_paths: vec!["/docs".into()],
            max_requests: 5,
            not_before_s: now_s().saturating_sub(10),
            expires_s: now_s() + 3600,
        },
        &owner_sk,
    )
    .unwrap();
    core.register_mandate(sm).unwrap();

    let snap = core.export_state();
    assert!(!snap.sessions.contains_key("ck:browse"));
    assert!(snap.challenges.is_empty());
    assert!(snap.probe_owners.is_empty());
    assert!(snap.labyrinth_owners.is_empty());
    let dur = snap.sessions.get("ck:durable").expect("durable session retained");
    assert!(dur.recent_paths.is_empty());
    assert!(dur.ts.is_empty());
    assert!(dur.hits.is_empty());
    assert!(dur.beacons.is_empty());
    assert!(dur.issued.is_empty());
    assert!(dur.last_ja4.is_none());
    assert!(dur.consent_granted_s > 0);
    assert!(dur.passed_until > now_s());
    assert_eq!(snap.paywall_credits.get("acct-min").copied(), Some(7));
    assert_eq!(snap.mcp_tool_pins.get("search_docs").map(String::as_str), Some("pin-hash-1"));
    assert!(snap.mandate_usage.contains_key("m-min-1"));
    assert!(snap.consents.contains_key("ck:durable"));
}

#[test]
fn privacy_profile_minimized_rejects_incompatible_exports_and_reload() {
    let mut cfg = Config::default();
    cfg.obs.privacy_profile = "minimized".into();
    cfg.obs.json_logs = false;
    cfg.obs.max_traces = 0;
    cfg.obs.otlp_endpoint = None;
    cfg.obs.shadow_feature_export_path = None;
    cfg.store.persist_session_history = false;
    // Audit file stays allowed under minimized profile
    cfg.mandates.audit_file = Some("/tmp/audit.ndjson".into());
    assert!(cfg.validate().is_ok());

    let core = GuardCore::new(Some(cfg.clone()));

    let mut bad_json = cfg.clone();
    bad_json.obs.json_logs = true;
    assert!(bad_json.validate().is_err());
    assert!(core.try_reload_config(bad_json).is_err());

    let mut bad_traces = cfg.clone();
    bad_traces.obs.max_traces = 10;
    assert!(bad_traces.validate().is_err());
    assert!(core.try_reload_config(bad_traces).is_err());

    let mut bad_otlp = cfg.clone();
    bad_otlp.obs.otlp_endpoint = Some("http://127.0.0.1:4318".into());
    assert!(bad_otlp.validate().is_err());

    let mut bad_feat = cfg.clone();
    bad_feat.obs.shadow_feature_export_path = Some("/tmp/features.jsonl".into());
    assert!(bad_feat.validate().is_err());

    let mut bad_sess = cfg.clone();
    bad_sess.store.persist_session_history = true;
    assert!(bad_sess.validate().is_err());

    let mut bad_prof = cfg;
    bad_prof.obs.privacy_profile = "unknown".into();
    assert!(bad_prof.validate().is_err());
}
