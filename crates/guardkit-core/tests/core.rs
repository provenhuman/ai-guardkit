//! Integration tests mirroring the python/node port: action matrix boundaries, signals,
//! probe-evidence, PoW issue/verify.
use guardkit_core::{GuardCore, Ctx};

fn hd(k: &str, v: &str) -> std::collections::HashMap<String,String> { let mut m = std::collections::HashMap::new(); m.insert(k.to_string(), v.to_string()); m }

#[test] fn action_boundaries_full() {
    let core = GuardCore::new(None);
    assert_eq!(core.action_for(19, "a"), "allow");
    assert_eq!(core.action_for(20, "a"), "warn");
    assert_eq!(core.action_for(40, "a"), "tarpit");
    assert_eq!(core.action_for(60, "a"), "challenge");
    assert_eq!(core.action_for(75, "a"), "trap");
    assert_eq!(core.action_for(90, "a"), "block");
}

#[test] fn signals_sum_and_action() {
    let mut core = GuardCore::new(None);
    let hm: std::collections::HashMap<String,String> = hd("user-agent","curl/8.4.0");
    let ctx = Ctx { headers: &hm, method: "GET", ua: "curl/8.4.0", ip: "1.2.3.4", session: None, ja3_browser: None };
    let v = core.inspect(ctx);
    // UA suspicious (25) + missing accept-language (15) + no sec-fetch (20) = 60
    assert!(v.score >= 60);
    assert_eq!(v.signals.len(), 3);
}

#[test] fn probe_evidence() {
    let mut core = GuardCore::new(None);
    core.note_probe_hit("sid1", "ptok"); // hit recorded; grace window elapsed later
    std::thread::sleep(std::time::Duration::from_millis(6)); // > 0 but < grace; agent_evidence false yet? actually grace=5s
    let ev = core.agent_evidence("sid1");
    assert!(!ev); // token recorded recently, not yet stale -> still inside grace
}

#[test] fn pow_issue_verify() {
    let mut core = GuardCore::new(None);
    let tok = core.pow_issue("sidpow", "/x");
    // brute-force nonce: find one that yields leading zeros (difficulty 3)
    let mut found = false;
    for i in 0..=500_000u32 {
        if core.pow_verify(&tok, &format!("{i:x}")) { found = true; break; }
    }
    assert!(found);
}

#[test] fn uniform_jitter_low() {
    // Use explicit session=Some("sidj") so resolve_sid returns "sidj" (not ck: prefix).
    let mut core = GuardCore::new(None);
    for _ in 0..8 { core.touch_ts_at("sidj", 1000); }
    let hm: std::collections::HashMap<String,String> = hd("user-agent","Mozilla");
    let ctx = Ctx { headers: &hm, method: "GET", ua: "Mozilla", ip: "1.2.3.4", session: Some("sidj"), ja3_browser: None };
    let v = core.inspect(ctx);
    assert!(v.signals.iter().any(|s| s.name == "uniform_jitter"));
}