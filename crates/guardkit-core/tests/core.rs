//! Integration tests mirroring the python/node port: action matrix boundaries, signals,
//! probe-evidence, PoW issue/verify.
use guardkit_core::{now_ms, Ctx, GuardCore};
use std::collections::HashMap;

fn hd(k: &str, v: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(k.to_string(), v.to_string());
    m
}

#[test]
fn action_boundaries_full() {
    let core = GuardCore::new(None);
    assert_eq!(core.action_for(19, "a"), "allow");
    assert_eq!(core.action_for(20, "a"), "warn");
    assert_eq!(core.action_for(40, "a"), "tarpit");
    assert_eq!(core.action_for(60, "a"), "challenge");
    assert_eq!(core.action_for(75, "a"), "trap");
    assert_eq!(core.action_for(90, "a"), "block");
}

#[test]
fn signals_sum_and_action() {
    let core = GuardCore::new(None);
    let hm = hd("user-agent", "curl/8.4.0");
    let ctx = Ctx {
        headers: &hm,
        method: "GET",
        ua: "curl/8.4.0",
        ip: "1.2.3.4",
        session: None,
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    };
    let v = core.inspect(ctx);
    // UA suspicious (25) + missing accept-language (15) + no sec-fetch (20) = 60
    assert_eq!(v.score, 60);
    assert_eq!(v.action, "challenge");
    assert_eq!(v.signals.len(), 3);
}

#[test]
fn probe_evidence_respects_grace_and_triggers_after() {
    let core = GuardCore::new(None);
    assert!(core.note_probe_hit("sid1", "ptok"));
    assert!(!core.agent_evidence("sid1")); // still inside 5s grace window

    // Probe hit older than grace window without a beacon => triggers agent_evidence
    let stale_ts = now_ms().saturating_sub(core.config().evidence_grace_ms + 100);
    assert!(core.note_probe_hit_at("sid2", "ptok2", stale_ts));
    assert!(core.agent_evidence("sid2"));

    // Once beacon arrives, evidence clears
    core.mark_beacons("sid2", &["ptok2".to_string()]);
    assert!(!core.agent_evidence("sid2"));
}

#[test]
fn pow_issue_verify() {
    let core = GuardCore::new(None);
    let tok = core.pow_issue("sidpow", "/x");
    // brute-force nonce: find one that yields leading zeros (difficulty 3)
    let mut found = false;
    for i in 0..=500_000u32 {
        if core.pow_verify(&tok, &format!("{i:x}")) {
            found = true;
            break;
        }
    }
    assert!(found);
}

#[test]
fn uniform_jitter_low() {
    // Use explicit session=Some("sidj") so resolve_sid returns "sidj" (not ck: prefix).
    let core = GuardCore::new(None);
    for i in 0..8u64 {
        core.touch_ts_at("sidj", 1000 + i * 500);
    }
    let hm = hd("user-agent", "Mozilla");
    let ctx = Ctx {
        headers: &hm,
        method: "GET",
        ua: "Mozilla",
        ip: "1.2.3.4",
        session: Some("sidj"),
        ja3_browser: None,
        ja4: None,
        ja4h: None,
        path: Some("/"),
    };
    let v = core.inspect(ctx);
    assert!(v.signals.iter().any(|s| s.name == "uniform_jitter"));
}
