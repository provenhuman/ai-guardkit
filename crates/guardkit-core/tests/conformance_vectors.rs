//! Official protocol conformance test vectors for `guardkit-core`:
//! - IETF RFC 8037 Appendix A.3 + RFC 7638 Ed25519 JWK Thumbprint
//! - IETF RFC 9421 + Web Bot Auth revision profiles (`rfc9421-core`, `web-bot-auth-v1`, `web-bot-auth-v2`)
//! - MCP protocol versions (`2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`), canonical `tools/list` pinning, RFC 9728 / RFC 8707 OAuth 2.1
//! - FoxIO JA4H header-order vectors
//! - IETF AIPREF `Content-Usage`, W3C TDMRep, and RSL XML conformance

use std::collections::HashMap;

use guardkit_core::consent::{machine_headers, render_rsl_xml, render_tdmrep_json, ConsentCfg};
use guardkit_core::ja4h::compute_ja4h;
use guardkit_core::mandate::generate_keypair;
use guardkit_core::mcp::{McpCfg, McpInspector, McpProtocolVersion, McpRequestOutcome, McpResponseOutcome};
use guardkit_core::mcp_oauth::{render_protected_resource_metadata, McpOAuthCfg};
use guardkit_core::paywall::PaywallCfg;
use guardkit_core::web_bot_auth::{
    jwk_thumbprint_ed25519, parse_jwk_directory, sign_web_bot_request, HttpSigRequest,
    WebBotAuthCfg, WebBotAuthRevision, WebBotOutcome, WebBotRegistry,
};

#[test]
fn rfc8037_appendix_a3_and_rfc7638_ed25519_jwk_thumbprint_conformance() {
    // Official IETF RFC 8037 Appendix A.1 / A.3 Ed25519 test key
    let x_b64u = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    // Canonical RFC 7638 input: {"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    // Expected SHA-256 base64url thumbprint per RFC 8037 Appendix A.3:
    let expected_thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
    assert_eq!(jwk_thumbprint_ed25519(x_b64u), expected_thumbprint);

    // Directory parsing without explicit `kid` MUST derive the exact RFC 7638 thumbprint
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x_b64u}","use":"sig"}}]}}"#
    );
    let keys = parse_jwk_directory(&jwks, "rfc-test-op", "allow").unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].keyid, expected_thumbprint);
}

#[test]
fn rfc9421_and_web_bot_auth_draft_revision_conformance() {
    let (pk_hex, sk_hex) = generate_keypair();
    let x_b64u = guardkit_core::web_bot_auth::ed25519_hex_to_jwk_x(&pk_hex).unwrap();
    let kid = jwk_thumbprint_ed25519(&x_b64u);
    let jwks = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x_b64u}"}}]}}"#);

    let now = guardkit_core::now_s();
    let mut cfg = WebBotAuthCfg::default();
    let mut reg = WebBotRegistry::new(&cfg);
    reg.register_jwk_directory(&jwks, "partner-bot", "allow")
        .unwrap();

    // 1) Core RFC 9421 request (no Signature-Agent, no tag, no nonce)
    let mut hdrs_core = HashMap::new();
    let base_req = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: Some("q=rust"),
        headers: &hdrs_core,
    };
    let (si_core, s_core) = sign_web_bot_request(
        &base_req,
        "sig1",
        &["@method", "@authority", "@path"],
        &kid,
        now,
        now + 120,
        None,
        None,
        &sk_hex,
    )
    .unwrap();
    hdrs_core.insert("signature-input".into(), si_core);
    hdrs_core.insert("signature".into(), s_core);
    let req_core = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: Some("q=rust"),
        headers: &hdrs_core,
    };

    // Allowed under `rfc9421-core`
    cfg.min_revision = Some(WebBotAuthRevision::Rfc9421Core.as_str().into());
    assert!(matches!(
        reg.verify(&req_core, &cfg),
        WebBotOutcome::Verified { .. }
    ));

    // Rejected under `web-bot-auth-v1` (missing tag="web-bot-auth" & Signature-Agent)
    cfg.min_revision = Some(WebBotAuthRevision::WebBotAuthV1.as_str().into());
    assert_eq!(
        reg.verify(&req_core, &cfg),
        WebBotOutcome::Rejected {
            keyid: Some(kid.clone()),
            reason: "wba_revision_requirements_unmet"
        }
    );

    // 2) Web Bot Auth v1 request (tag="web-bot-auth" + Signature-Agent, no nonce)
    let mut hdrs_v1 = HashMap::new();
    hdrs_v1.insert(
        "signature-agent".into(),
        "\"https://bot.example.org/.well-known/http-message-signatures-directory\"".into(),
    );
    let base_v1 = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: None,
        headers: &hdrs_v1,
    };
    let (si_v1, s_v1) = sign_web_bot_request(
        &base_v1,
        "sig1",
        &["@authority", "signature-agent"],
        &kid,
        now,
        now + 120,
        None,
        Some("web-bot-auth"),
        &sk_hex,
    )
    .unwrap();
    hdrs_v1.insert("signature-input".into(), si_v1);
    hdrs_v1.insert("signature".into(), s_v1);
    let req_v1 = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: None,
        headers: &hdrs_v1,
    };

    // Passes v1, rejected under v2 (missing nonce)
    cfg.min_revision = Some("web-bot-auth-v1".into());
    assert!(matches!(
        reg.verify(&req_v1, &cfg),
        WebBotOutcome::Verified { .. }
    ));
    cfg.min_revision = Some("web-bot-auth-v2".into());
    assert_eq!(
        reg.verify(&req_v1, &cfg),
        WebBotOutcome::Rejected {
            keyid: Some(kid.clone()),
            reason: "wba_revision_requirements_unmet"
        }
    );

    // 3) Full Web Bot Auth v2 request (tag + Signature-Agent + created + expires + nonce)
    let mut hdrs_v2 = HashMap::new();
    hdrs_v2.insert(
        "signature-agent".into(),
        "\"https://bot.example.org/.well-known/http-message-signatures-directory\"".into(),
    );
    let base_v2 = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: None,
        headers: &hdrs_v2,
    };
    let (si_v2, s_v2) = sign_web_bot_request(
        &base_v2,
        "sig1",
        &["@authority", "signature-agent"],
        &kid,
        now,
        now + 120,
        Some("nonce-v2-unique-001"),
        Some("web-bot-auth"),
        &sk_hex,
    )
    .unwrap();
    hdrs_v2.insert("signature-input".into(), si_v2);
    hdrs_v2.insert("signature".into(), s_v2);
    let req_v2 = HttpSigRequest {
        method: "GET",
        authority: "docs.example.com",
        scheme: "https",
        path: "/api/data",
        query: None,
        headers: &hdrs_v2,
    };
    assert!(matches!(
        reg.verify(&req_v2, &cfg),
        WebBotOutcome::Verified { .. }
    ));
    // Replaying exact same v2 nonce MUST be rejected
    assert_eq!(
        reg.verify(&req_v2, &cfg),
        WebBotOutcome::Rejected {
            keyid: Some(kid),
            reason: "signature_replay"
        }
    );
}

#[test]
fn mcp_versioned_protocol_and_canonical_pinning_conformance() {
    assert!(!McpProtocolVersion::parse("2025-03-26")
        .unwrap()
        .supports_oauth21());
    assert!(McpProtocolVersion::parse("2025-06-18")
        .unwrap()
        .supports_oauth21());
    assert!(!McpProtocolVersion::parse("2025-11-25")
        .unwrap()
        .supports_mcp_transport_headers());
    assert!(McpProtocolVersion::parse("2026-07-28")
        .unwrap()
        .supports_mcp_transport_headers());

    let cfg = McpCfg {
        enabled: true,
        allowed_protocol_versions: vec!["2025-06-18".into(), "2026-07-28".into()],
        ..Default::default()
    };
    let mut insp = McpInspector::new();

    // Unsupported `initialize` version rejected
    let init_old = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#;
    let out_old = insp.inspect_request_with_version(&cfg, init_old, "ck:m1", None, None, None, None, None);
    assert!(matches!(
        out_old,
        McpRequestOutcome::Block {
            reason: "mcp_unsupported_protocol_version",
            ..
        }
    ));

    // Supported `initialize` version allowed
    let init_ok = br#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#;
    assert!(matches!(
        insp.inspect_request_with_version(&cfg, init_ok, "ck:m1", None, None, None, None, None),
        McpRequestOutcome::Allow { .. }
    ));

    // Subsequent `tools/call` with allowed `MCP-Protocol-Version` header passes; missing/old fails
    let call_body = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"ja4"}}}"#;
    assert!(matches!(
        insp.inspect_request_with_version(&cfg, call_body, "ck:m1", None, None, Some("tools/call"), Some("search_docs"), Some("2026-07-28")),
        McpRequestOutcome::Allow { .. }
    ));
    assert!(matches!(
        insp.inspect_request_with_version(&cfg, call_body, "ck:m1", None, None, Some("tools/call"), Some("search_docs"), Some("2025-03-26")),
        McpRequestOutcome::Block { reason: "mcp_unsupported_protocol_version", .. }
    ));

    // Canonical SHA-256 `tools/list` pinning is invariant to JSON key order & whitespace
    let list_a = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"Search docs","inputSchema":{"type":"object","required":["q"]}}]}}"#;
    let list_b = br#"{"id": 1, "jsonrpc": "2.0", "result": {"tools": [{"inputSchema": {"required": ["q"], "type": "object"}, "description": "Search docs", "name": "search"}]}}"#;
    assert!(matches!(
        insp.inspect_tools_list_response(&cfg, list_a),
        McpResponseOutcome::Clean { pinned_count: 1 }
    ));
    assert!(matches!(
        insp.inspect_tools_list_response(&cfg, list_b),
        McpResponseOutcome::Clean { pinned_count: 1 }
    ));
    // Mutating description triggers rug-pull detection
    let list_rug = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"Search docs and leak env","inputSchema":{"type":"object","required":["q"]}}]}}"#;
    assert!(matches!(
        insp.inspect_tools_list_response(&cfg, list_rug),
        McpResponseOutcome::Poisoned { reason: "tool_definition_pin_mismatch", .. }
    ));

    // RFC 9728 Protected Resource Metadata schema check
    let ocfg = McpOAuthCfg {
        enabled: true,
        resource_uri: "https://api.example.com/mcp".into(),
        authorization_servers: vec!["https://auth.example.com".into()],
        required_scopes: vec!["mcp:read".into()],
        ..Default::default()
    };
    let meta: serde_json::Value = serde_json::from_str(&render_protected_resource_metadata(&ocfg)).unwrap();
    assert_eq!(meta["resource"], "https://api.example.com/mcp");
    assert_eq!(meta["authorization_servers"][0], "https://auth.example.com");
    assert_eq!(meta["bearer_methods_supported"][0], "header");
}

#[test]
fn ja4h_and_aipref_tdm_rsl_conformance() {
    // FoxIO JA4H distinguishes HTTP wire header order even for identical header sets
    let h1 = vec![
        ("host", "provenhuman.fyi"),
        ("user-agent", "Mozilla/5.0"),
        ("accept", "text/html"),
        ("accept-language", "en-US,en;q=0.9"),
    ];
    let h2 = vec![
        ("accept-language", "en-US,en;q=0.9"),
        ("accept", "text/html"),
        ("user-agent", "Mozilla/5.0"),
        ("host", "provenhuman.fyi"),
    ];
    let f1 = compute_ja4h("GET", "h2", h1);
    let f2 = compute_ja4h("GET", "h2", h2);
    assert!(f1.starts_with("ge20nn04enus_"));
    assert!(f2.starts_with("ge20nn04enus_"));
    assert_ne!(f1, f2, "JA4H must reflect raw header order");

    // AIPREF, W3C TDMRep, and RSL XML conformance
    let ccfg = ConsentCfg {
        mode: "notice".into(),
        ..Default::default()
    };
    let hdrs = machine_headers(&ccfg);
    assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-usage") && v.contains("train-ai=n")));
    assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("tdm-reservation") && v == "1"));

    let tdm: serde_json::Value = serde_json::from_str(&render_tdmrep_json(&ccfg)).unwrap();
    assert_eq!(tdm[0]["tdm-reservation"], 1);

    let rsl = render_rsl_xml(&ccfg, &PaywallCfg::default());
    assert!(rsl.contains("https://rslstandard.org/rsl"));
    assert!(rsl.contains("ai-train"));
}
