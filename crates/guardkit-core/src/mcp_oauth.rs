//! MCP OAuth 2.1 Resource Server (RFC 9728 Protected Resource Metadata + RFC 8707 Audience
//! Enforcement + Anti-Token-Passthrough).
//!
//! Pure-Rust, zero extra dependencies:
//! - Verifies Bearer JWTs signed with `EdDSA` (Ed25519) or `HS256` (HMAC-SHA256)
//! - Strictly enforces `aud` (RFC 8707 resource indicator), `iss`, `exp`, `nbf`, and scopes
//! - Rejects `alg: "none"`, malformed tokens, and tampered signatures (constant-time MAC check)
//! - Serves `/.well-known/oauth-protected-resource` (RFC 9728) and emits standards-compliant
//!   `WWW-Authenticate: Bearer resource_metadata="..."` challenges on `401` / `403`
//! - Enforces anti-token-passthrough (`forbid_token_passthrough = true` by default) so the
//!   upstream MCP server NEVER receives the caller's raw OAuth `Authorization` token

use std::collections::HashMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::obs::constant_time_eq;
use crate::web_bot_auth::{base64url_decode, base64url_encode};
use crate::{hmac_sha256_hex, now_s};

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct McpOAuthCfg {
    /// Enable OAuth 2.1 Resource Server enforcement on MCP paths.
    pub enabled: bool,
    /// Canonical RFC 8707 / RFC 9728 Resource Identifier (e.g. `https://api.example.com/mcp`).
    pub resource_uri: String,
    /// Trusted OAuth 2.1 Authorization Server issuer URLs (`iss` claim + RFC 9728 metadata).
    pub authorization_servers: Vec<String>,
    /// Optional additional accepted `aud` values beyond `resource_uri`.
    pub allowed_audiences: Vec<String>,
    /// Global OAuth scopes required for all MCP requests.
    pub required_scopes: Vec<String>,
    /// Optional per-tool OAuth scopes required when calling a specific MCP tool via `tools/call`.
    pub tool_scopes: HashMap<String, Vec<String>>,
    /// Scopes advertised in `/.well-known/oauth-protected-resource`.
    pub scopes_supported: Vec<String>,
    /// Trusted Ed25519 (`EdDSA`) public keys mapped by JWT `kid` (`"*"` matches any/absent `kid`).
    /// Accepts either 64-char hex or base64url-encoded 32-byte Ed25519 public keys.
    pub ed25519_keys: HashMap<String, String>,
    /// Optional shared HMAC-SHA256 (`HS256`) verification secret for internal/self-hosted setups.
    pub hs256_secret: Option<String>,
    /// Allowed clock skew in seconds for `exp` / `nbf` validation (default: 60).
    pub clock_skew_s: u64,
    /// Strip the inbound `Authorization` header before forwarding to the upstream MCP server
    /// (MANDATORY per MCP Authorization Spec to prevent confused-deputy token passthrough; default: true).
    pub forbid_token_passthrough: bool,
    /// Optional explicit `resource_metadata` URL for `WWW-Authenticate`; derived from `resource_uri` if omitted.
    pub resource_metadata_url: Option<String>,
}

impl Default for McpOAuthCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            resource_uri: String::new(),
            authorization_servers: Vec::new(),
            allowed_audiences: Vec::new(),
            required_scopes: Vec::new(),
            tool_scopes: HashMap::new(),
            scopes_supported: Vec::new(),
            ed25519_keys: HashMap::new(),
            hs256_secret: None,
            clock_skew_s: 60,
            forbid_token_passthrough: true,
            resource_metadata_url: None,
        }
    }
}

/// Verified OAuth 2.1 caller identity extracted from a validated JWT access token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthPrincipal {
    pub sub: String,
    pub client_id: Option<String>,
    pub issuer: Option<String>,
    pub scopes: Vec<String>,
    pub exp: u64,
}

impl OAuthPrincipal {
    /// Canonical agent label attached to `X-Guard-Agent` and the Ed25519 audit log.
    pub fn agent_label(&self) -> String {
        if !self.sub.is_empty() {
            format!("oauth:{}", self.sub)
        } else if let Some(ref cid) = self.client_id {
            format!("oauth:{cid}")
        } else {
            "oauth:verified".to_string()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpOAuthOutcome {
    Disabled,
    Verified(OAuthPrincipal),
    Unauthorized {
        error: &'static str,
        description: &'static str,
        www_authenticate: String,
    },
    InsufficientScope {
        required: String,
        www_authenticate: String,
    },
}

/// Derive the RFC 9728 Protected Resource Metadata URL (`https://<host>/.well-known/oauth-protected-resource`).
pub fn metadata_url_for(cfg: &McpOAuthCfg) -> String {
    if let Some(ref explicit) = cfg.resource_metadata_url {
        let t = explicit.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let res = cfg.resource_uri.trim();
    if let Some(idx) = res.find("://") {
        let rest = &res[idx + 3..];
        let origin = match rest.find('/') {
            Some(slash) => &res[..idx + 3 + slash],
            None => res,
        };
        return format!("{origin}/.well-known/oauth-protected-resource");
    }
    "/.well-known/oauth-protected-resource".to_string()
}

/// Render RFC 9728 OAuth 2.0 Protected Resource Metadata JSON.
pub fn render_protected_resource_metadata(cfg: &McpOAuthCfg) -> String {
    let mut scopes = cfg.scopes_supported.clone();
    if scopes.is_empty() {
        for s in &cfg.required_scopes {
            if !scopes.contains(s) {
                scopes.push(s.clone());
            }
        }
        for list in cfg.tool_scopes.values() {
            for s in list {
                if !scopes.contains(s) {
                    scopes.push(s.clone());
                }
            }
        }
    }
    serde_json::json!({
        "resource": cfg.resource_uri,
        "authorization_servers": cfg.authorization_servers,
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    })
    .to_string()
}

fn format_www_auth(
    cfg: &McpOAuthCfg,
    error: Option<&str>,
    description: Option<&str>,
    scope: Option<&str>,
) -> String {
    let mut parts = vec![format!(
        "resource_metadata=\"{}\"",
        escape_quoted(&metadata_url_for(cfg))
    )];
    if let Some(e) = error {
        parts.push(format!("error=\"{}\"", escape_quoted(e)));
    }
    if let Some(d) = description {
        parts.push(format!("error_description=\"{}\"", escape_quoted(d)));
    }
    if let Some(s) = scope {
        parts.push(format!("scope=\"{}\"", escape_quoted(s)));
    }
    format!("Bearer {}", parts.join(", "))
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Validate an inbound `Authorization: Bearer <jwt>` header against `McpOAuthCfg`.
pub fn verify_bearer_token(cfg: &McpOAuthCfg, auth_header: Option<&str>) -> McpOAuthOutcome {
    if !cfg.enabled {
        return McpOAuthOutcome::Disabled;
    }
    let Some(raw_auth) = auth_header.map(str::trim).filter(|s| !s.is_empty()) else {
        let scope_hint = if cfg.required_scopes.is_empty() {
            None
        } else {
            Some(cfg.required_scopes.join(" "))
        };
        return McpOAuthOutcome::Unauthorized {
            error: "missing_token",
            description: "Bearer access token required",
            www_authenticate: format_www_auth(cfg, None, None, scope_hint.as_deref()),
        };
    };

    let Some(token) = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return McpOAuthOutcome::Unauthorized {
            error: "invalid_token",
            description: "Authorization header must use Bearer scheme",
            www_authenticate: format_www_auth(
                cfg,
                Some("invalid_token"),
                Some("Authorization header must use Bearer scheme"),
                None,
            ),
        };
    };

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return reject_token(cfg, "malformed_jwt");
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let Ok(hdr_bytes) = base64url_decode(parts[0]) else {
        return reject_token(cfg, "invalid_jwt_header_encoding");
    };
    let Ok(header): Result<Value, _> = serde_json::from_slice(&hdr_bytes) else {
        return reject_token(cfg, "invalid_jwt_header_json");
    };
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let kid = header.get("kid").and_then(Value::as_str);

    // Explicitly reject alg=none and unknown algorithms before touching keys
    match alg {
        "EdDSA" => {
            if verify_eddsa(cfg, kid, signing_input.as_bytes(), parts[2]).is_err() {
                return reject_token(cfg, "invalid_eddsa_signature");
            }
        }
        "HS256" => {
            if verify_hs256(cfg, signing_input.as_bytes(), parts[2]).is_err() {
                return reject_token(cfg, "invalid_hs256_signature");
            }
        }
        _ => return reject_token(cfg, "unsupported_jwt_alg"),
    }

    let Ok(payload_bytes) = base64url_decode(parts[1]) else {
        return reject_token(cfg, "invalid_jwt_payload_encoding");
    };
    let Ok(claims): Result<Value, _> = serde_json::from_slice(&payload_bytes) else {
        return reject_token(cfg, "invalid_jwt_payload_json");
    };

    // 1) Temporal claims: exp is mandatory, nbf is optional
    let now = now_s();
    let Some(exp) = claims.get("exp").and_then(Value::as_u64) else {
        return reject_token(cfg, "missing_exp_claim");
    };
    if now > exp.saturating_add(cfg.clock_skew_s) {
        return reject_token(cfg, "token_expired");
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_u64) {
        if now.saturating_add(cfg.clock_skew_s) < nbf {
            return reject_token(cfg, "token_not_yet_valid");
        }
    }

    // 2) Issuer (`iss`) validation when authorization_servers are configured
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_string);
    if !cfg.authorization_servers.is_empty() {
        let Some(ref iss) = issuer else {
            return reject_token(cfg, "missing_iss_claim");
        };
        if !cfg
            .authorization_servers
            .iter()
            .any(|allowed| normalize_uri(allowed) == normalize_uri(iss))
        {
            return reject_token(cfg, "untrusted_issuer");
        }
    }

    // 3) Audience (`aud`) validation (RFC 8707 Resource Indicator — mandatory!)
    let mut expected_auds: Vec<String> = Vec::new();
    if !cfg.resource_uri.trim().is_empty() {
        expected_auds.push(normalize_uri(&cfg.resource_uri));
    }
    for a in &cfg.allowed_audiences {
        if !a.trim().is_empty() {
            expected_auds.push(normalize_uri(a));
        }
    }
    if expected_auds.is_empty() {
        return reject_token(cfg, "resource_uri_not_configured");
    }
    let token_auds = extract_audiences(&claims);
    if token_auds.is_empty()
        || !token_auds
            .iter()
            .any(|ta| expected_auds.iter().any(|ea| ea == ta))
    {
        return reject_token(cfg, "audience_mismatch");
    }

    // 4) Scopes extraction (`scope` space-delimited string or `scp` JSON array)
    let scopes = extract_scopes(&claims);
    if !cfg.required_scopes.is_empty()
        && !cfg
            .required_scopes
            .iter()
            .all(|req| scopes.iter().any(|have| have == req))
    {
        let required = cfg.required_scopes.join(" ");
        return McpOAuthOutcome::InsufficientScope {
            www_authenticate: format_www_auth(
                cfg,
                Some("insufficient_scope"),
                Some("Missing required MCP OAuth scope"),
                Some(&required),
            ),
            required,
        };
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let client_id = claims
        .get("client_id")
        .or_else(|| claims.get("azp"))
        .and_then(Value::as_str)
        .map(str::to_string);

    McpOAuthOutcome::Verified(OAuthPrincipal {
        sub,
        client_id,
        issuer,
        scopes,
        exp,
    })
}

/// Enforce optional per-tool OAuth scopes (`mcp.oauth.tool_scopes`) on `tools/call`.
pub fn check_tool_scopes(
    cfg: &McpOAuthCfg,
    principal: &OAuthPrincipal,
    tool_name: &str,
) -> Result<(), (String, String)> {
    let Some(req_scopes) = cfg.tool_scopes.get(tool_name) else {
        return Ok(());
    };
    if req_scopes.is_empty()
        || req_scopes
            .iter()
            .all(|req| principal.scopes.iter().any(|have| have == req))
    {
        return Ok(());
    }
    let required = req_scopes.join(" ");
    let www = format_www_auth(
        cfg,
        Some("insufficient_scope"),
        Some("Missing required scope for MCP tool"),
        Some(&required),
    );
    Err((required, www))
}

fn reject_token(cfg: &McpOAuthCfg, desc: &'static str) -> McpOAuthOutcome {
    McpOAuthOutcome::Unauthorized {
        error: "invalid_token",
        description: desc,
        www_authenticate: format_www_auth(cfg, Some("invalid_token"), Some(desc), None),
    }
}

fn normalize_uri(s: &str) -> String {
    s.trim().trim_end_matches('/').to_string()
}

fn extract_audiences(claims: &Value) -> Vec<String> {
    match claims.get("aud") {
        Some(Value::String(s)) if !s.trim().is_empty() => vec![normalize_uri(s)],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(normalize_uri)
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_scopes(claims: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(s) = claims.get("scope").and_then(Value::as_str) {
        for tok in s.split_whitespace() {
            if !tok.is_empty() {
                out.push(tok.to_string());
            }
        }
    }
    if let Some(arr) = claims.get("scp").and_then(Value::as_array) {
        for v in arr {
            if let Some(tok) = v.as_str() {
                if !tok.is_empty() && !out.iter().any(|e| e == tok) {
                    out.push(tok.to_string());
                }
            }
        }
    }
    out
}

fn verify_eddsa(
    cfg: &McpOAuthCfg,
    kid: Option<&str>,
    signing_input: &[u8],
    sig_b64u: &str,
) -> Result<(), &'static str> {
    if cfg.ed25519_keys.is_empty() {
        return Err("no_ed25519_keys");
    }
    let key_str = kid
        .and_then(|k| cfg.ed25519_keys.get(k))
        .or_else(|| cfg.ed25519_keys.get("*"))
        .ok_or("unknown_kid")?;
    let pk_bytes = decode_ed25519_pk(key_str).ok_or("invalid_ed25519_pk")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid_ed25519_pk")?;
    let sig_vec = base64url_decode(sig_b64u).map_err(|_| "invalid_sig_b64")?;
    let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| "invalid_sig_len")?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(signing_input, &sig)
        .map_err(|_| "eddsa_verify_failed")
}

fn verify_hs256(
    cfg: &McpOAuthCfg,
    signing_input: &[u8],
    sig_b64u: &str,
) -> Result<(), &'static str> {
    let secret = cfg
        .hs256_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("no_hs256_secret")?;
    let expected_hex = hmac_sha256_hex(secret.as_bytes(), signing_input);
    let expected_bytes = hex_decode_32(&expected_hex).ok_or("hmac_internal")?;
    let got_bytes = base64url_decode(sig_b64u).map_err(|_| "invalid_sig_b64")?;
    if constant_time_eq(&expected_bytes, &got_bytes) {
        Ok(())
    } else {
        Err("hs256_mismatch")
    }
}

fn decode_ed25519_pk(raw: &str) -> Option<[u8; 32]> {
    let t = raw.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex_decode_32(t);
    }
    base64url_decode(t).ok()?.try_into().ok()
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let t = s.trim();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Mint an `EdDSA` (Ed25519) JWT access token (helper for tests and self-hosted issuers).
pub fn mint_ed25519_jwt<T: Serialize>(
    kid: Option<&str>,
    claims: &T,
    secret_hex: &str,
) -> Result<String, &'static str> {
    let sk_bytes = hex_decode_32(secret_hex).ok_or("invalid_secret_key")?;
    let sk = SigningKey::from_bytes(&sk_bytes);
    let hdr = match kid {
        Some(k) => serde_json::json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": k }),
        None => serde_json::json!({ "alg": "EdDSA", "typ": "at+jwt" }),
    };
    let h_b64 = base64url_encode(&serde_json::to_vec(&hdr).map_err(|_| "json")?);
    let p_b64 = base64url_encode(&serde_json::to_vec(claims).map_err(|_| "json")?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = base64url_encode(&sig.to_bytes());
    Ok(format!("{signing_input}.{s_b64}"))
}

/// Mint an `HS256` JWT access token (helper for tests and self-hosted issuers).
pub fn mint_hs256_jwt<T: Serialize>(claims: &T, secret: &str) -> Result<String, &'static str> {
    let hdr = serde_json::json!({ "alg": "HS256", "typ": "at+jwt" });
    let h_b64 = base64url_encode(&serde_json::to_vec(&hdr).map_err(|_| "json")?);
    let p_b64 = base64url_encode(&serde_json::to_vec(claims).map_err(|_| "json")?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let mac_hex = hmac_sha256_hex(secret.as_bytes(), signing_input.as_bytes());
    let mac_bytes = hex_decode_32(&mac_hex).ok_or("hmac")?;
    let s_b64 = base64url_encode(&mac_bytes);
    Ok(format!("{signing_input}.{s_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mandate::generate_keypair;

    fn sample_cfg(pk_hex: &str) -> McpOAuthCfg {
        let mut keys = HashMap::new();
        keys.insert("k1".into(), pk_hex.to_string());
        let mut tool_scopes = HashMap::new();
        tool_scopes.insert("write_db".into(), vec!["mcp:write".into()]);
        McpOAuthCfg {
            enabled: true,
            resource_uri: "https://api.example.com/mcp".into(),
            authorization_servers: vec!["https://auth.example.com".into()],
            allowed_audiences: Vec::new(),
            required_scopes: vec!["mcp:tools".into()],
            tool_scopes,
            scopes_supported: vec!["mcp:tools".into(), "mcp:write".into()],
            ed25519_keys: keys,
            hs256_secret: Some("internal-hs256-secret".into()),
            clock_skew_s: 60,
            forbid_token_passthrough: true,
            resource_metadata_url: None,
        }
    }

    #[test]
    fn eddsa_and_hs256_verify_audience_issuer_expiry_and_scopes() {
        let (pk, sk) = generate_keypair();
        let cfg = sample_cfg(&pk);
        let now = now_s();

        // 1) Valid EdDSA token passes
        let good_claims = serde_json::json!({
            "iss": "https://auth.example.com",
            "sub": "user-42",
            "client_id": "claude-desktop",
            "aud": "https://api.example.com/mcp/",
            "scope": "mcp:tools mcp:read",
            "exp": now + 600,
        });
        let tok = mint_ed25519_jwt(Some("k1"), &good_claims, &sk).unwrap();
        let out = verify_bearer_token(&cfg, Some(&format!("Bearer {tok}")));
        let McpOAuthOutcome::Verified(princ) = out else {
            panic!("expected verified, got {out:?}");
        };
        assert_eq!(princ.sub, "user-42");
        assert_eq!(princ.agent_label(), "oauth:user-42");
        // Missing tool-specific scope `mcp:write` for `write_db`
        assert!(check_tool_scopes(&cfg, &princ, "write_db").is_err());
        assert!(check_tool_scopes(&cfg, &princ, "read_docs").is_ok());

        // 2) Wrong audience rejected (RFC 8707 confused-deputy protection)
        let bad_aud = serde_json::json!({
            "iss": "https://auth.example.com",
            "sub": "user-42",
            "aud": "https://other-mcp.example.com/mcp",
            "scope": "mcp:tools",
            "exp": now + 600,
        });
        let tok_aud = mint_ed25519_jwt(Some("k1"), &bad_aud, &sk).unwrap();
        assert!(matches!(
            verify_bearer_token(&cfg, Some(&format!("Bearer {tok_aud}"))),
            McpOAuthOutcome::Unauthorized {
                description: "audience_mismatch",
                ..
            }
        ));

        // 3) Wrong issuer rejected
        let bad_iss = serde_json::json!({
            "iss": "https://evil-idp.example.com",
            "sub": "user-42",
            "aud": "https://api.example.com/mcp",
            "scope": "mcp:tools",
            "exp": now + 600,
        });
        let tok_iss = mint_ed25519_jwt(Some("k1"), &bad_iss, &sk).unwrap();
        assert!(matches!(
            verify_bearer_token(&cfg, Some(&format!("Bearer {tok_iss}"))),
            McpOAuthOutcome::Unauthorized {
                description: "untrusted_issuer",
                ..
            }
        ));

        // 4) alg=none rejected
        let none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let p_b64 = base64url_encode(serde_json::to_string(&good_claims).unwrap().as_bytes());
        let none_tok = format!("{none_hdr}.{p_b64}.sig");
        assert!(matches!(
            verify_bearer_token(&cfg, Some(&format!("Bearer {none_tok}"))),
            McpOAuthOutcome::Unauthorized {
                description: "unsupported_jwt_alg",
                ..
            }
        ));

        // 5) Missing required scope -> 403 InsufficientScope with WWW-Authenticate
        let low_scope = serde_json::json!({
            "iss": "https://auth.example.com",
            "sub": "user-42",
            "aud": "https://api.example.com/mcp",
            "scope": "profile",
            "exp": now + 600,
        });
        let tok_sc = mint_hs256_jwt(&low_scope, "internal-hs256-secret").unwrap();
        let out_sc = verify_bearer_token(&cfg, Some(&format!("Bearer {tok_sc}")));
        match out_sc {
            McpOAuthOutcome::InsufficientScope {
                required,
                www_authenticate,
            } => {
                assert_eq!(required, "mcp:tools");
                assert!(www_authenticate.contains("insufficient_scope"));
                assert!(www_authenticate.contains("https://api.example.com/.well-known/oauth-protected-resource"));
            }
            other => panic!("expected InsufficientScope, got {other:?}"),
        }

        // 6) RFC 9728 metadata JSON
        let meta: Value = serde_json::from_str(&render_protected_resource_metadata(&cfg)).unwrap();
        assert_eq!(meta["resource"], "https://api.example.com/mcp");
        assert_eq!(meta["authorization_servers"][0], "https://auth.example.com");
    }
}
