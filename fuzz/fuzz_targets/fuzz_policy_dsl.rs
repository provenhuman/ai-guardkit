#![no_main]

use std::collections::HashMap;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(rules) = serde_json::from_str::<Vec<guardkit_core::policy_dsl::PolicyRule>>(&text) {
        let _ = guardkit_core::policy_dsl::validate_policies(&rules);
        let headers = HashMap::new();
        let input = guardkit_core::policy_dsl::PolicyInput {
            path: "/fuzz",
            method: "GET",
            ua: "fuzz-agent",
            ip: "198.51.100.1",
            ja4: None,
            ja4h: None,
            tls_browser: None,
            headers: &headers,
            score: 10,
            action: "allow",
            signals: &[],
            unknowns: &[],
            session_verified: false,
        };
        let _ = guardkit_core::policy_dsl::evaluate_policies(&rules, &input);
    }
});
