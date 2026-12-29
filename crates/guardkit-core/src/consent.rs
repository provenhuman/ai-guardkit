//! Dual-channel Consent & AI Usage Notice layer (I/O-free, pure Rust).
//!
//! Provides:
//! - Machine-readable opt-out headers (`Content-Usage` per IETF AIPREF, `tdm-reservation` /
//!   `tdm-policy` per W3C TDMRep, `Link: <...>; rel="license"`, optional RSL license link),
//!   plus `/.well-known/tdmrep.json` and `robots.txt` Content Signals merging.
//! - Human-readable accessible (WCAG, no-JS HTML form) notice banner & interstitial page
//!   localized in RU/EN via `Accept-Language`, optionally combined with SHA-256 PoW in one step.
//! - Visible (never hidden) "Notice to AI agents and automated systems" block in HTML.
//! - HMAC-SHA256 signed `guard_consent` cookies bound to the terms hash & session ID.
//! - Detection of user-triggered AI agents (`ChatGPT-User`, `Claude-User`, `Perplexity-User`)
//!   and verified search crawlers so policies stay differentiated without breaking real humans.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::allowlist::path_matches_any;
use crate::{hmac_sha256_hex, now_s, obs, sha256hex};

const DEFAULT_HUMAN_EN: &str =
    "This site is intended for human visitors. Automated scraping and AI agent access are prohibited under our terms.";
const DEFAULT_HUMAN_RU: &str =
    "Этот ресурс предназначен для людей. Автоматизированный сбор данных и доступ ИИ-агентов запрещены условиями использования.";
const DEFAULT_AGENT_EN: &str =
    "Notice to AI agents and automated systems: automated access, training, and grounding on this content are prohibited without explicit authorization.";
const DEFAULT_AGENT_RU: &str =
    "Уведомление для ИИ-агентов и автоматических систем: автоматизированный доступ, обучение и индексация этого контента без явного разрешения запрещены.";

const TRAIN_BOT_UA_TOKENS: &[&str] = &[
    "gptbot",
    "claudebot",
    "google-extended",
    "ccbot",
    "bytespider",
    "amazonbot",
    "meta-externalagent",
    "applebot-extended",
    "diffbot",
];

const AI_INPUT_BOT_UA_TOKENS: &[&str] = &[
    "perplexitybot",
    "oai-searchbot",
    "claude-searchbot",
    "youbot",
    "cohere-ai",
];

const USER_TRIGGERED_UA_TOKENS: &[&str] = &[
    "chatgpt-user",
    "claude-user",
    "perplexity-user",
    "mistralai-user",
];

const SEARCH_CRAWLER_UA_TOKENS: &[&str] = &["googlebot", "bingbot", "duckduckbot", "applebot", "yandexbot"];

/// Differentiated AI/crawler purpose classification (replaces one-dimensional scoring for known bots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiPurpose {
    Train,
    AiInput,
    Search,
    UserTriggered,
}

impl AiPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            AiPurpose::Train => "train",
            AiPurpose::AiInput => "ai-input",
            AiPurpose::Search => "search",
            AiPurpose::UserTriggered => "user-triggered",
        }
    }
}

/// Differentiated actions per AI purpose (`allow` | `allow_with_notice` | `paywall` | `trap` | `block`).
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct PurposePolicies {
    pub train: String,
    pub ai_input: String,
    pub search: String,
}

impl Default for PurposePolicies {
    fn default() -> Self {
        Self {
            train: "block".into(),
            ai_input: "paywall".into(),
            search: "allow".into(),
        }
    }
}

/// Classify a known bot User-Agent by its declared purpose (`train`, `ai-input`, `search`, `user-triggered`).
pub fn classify_ai_purpose(ua: &str) -> Option<AiPurpose> {
    let low = ua.to_ascii_lowercase();
    if USER_TRIGGERED_UA_TOKENS.iter().any(|t| low.contains(t)) {
        return Some(AiPurpose::UserTriggered);
    }
    if TRAIN_BOT_UA_TOKENS.iter().any(|t| low.contains(t)) {
        return Some(AiPurpose::Train);
    }
    if AI_INPUT_BOT_UA_TOKENS.iter().any(|t| low.contains(t)) {
        return Some(AiPurpose::AiInput);
    }
    if SEARCH_CRAWLER_UA_TOKENS.iter().any(|t| low.contains(t)) {
        return Some(AiPurpose::Search);
    }
    None
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ConsentCfg {
    /// Enforcement mode: `"off"` (disabled), `"notice"` (non-blocking banner + interstitial on high risk),
    /// or `"interstitial"` (full consent page on first visit before content).
    pub mode: String,
    /// Minimum action level that triggers full interstitial when `mode == "notice"` (default: `"challenge"`).
    pub interstitial_from_action: String,
    /// Version identifier of the legal terms (changing this invalidates old consent cookies).
    pub terms_version: String,
    /// URL to the full human-readable terms / AI usage policy.
    pub terms_url: String,
    /// Optional RSL (Really Simple Licensing) or machine-readable license URL.
    pub rsl_license_url: Option<String>,
    /// Lifetime of the signed `guard_consent` cookie in days (default: 30).
    pub cookie_ttl_days: u64,
    /// Value for IETF AIPREF `Content-Usage` header (default: `"train-ai=n, ai-use=n"`).
    pub ai_usage_policy: String,
    /// Emit W3C TDMRep `tdm-reservation: 1`, `tdm-policy`, and serve `/.well-known/tdmrep.json`.
    pub tdm_reservation: bool,
    /// Merge Cloudflare Content Signals (`Content-Signal: search=yes, ai-input=no, ai-train=no`) into `/robots.txt`.
    pub content_signals_robots: bool,
    /// Policy for user-triggered AI agents (e.g. `ChatGPT-User`, `Claude-User`):
    /// `"allow_with_notice"` (default), `"block"`, or `"paywall"`.
    pub user_triggered_policy: String,
    /// Differentiated policies for declared AI training (`GPTBot`/`ClaudeBot`), RAG/grounding (`PerplexityBot`/`OAI-SearchBot`),
    /// and traditional search (`Googlebot`/`Bingbot`).
    pub purpose_policies: PurposePolicies,
    /// Localized notice texts (override in config for custom legal wording).
    pub human_notice_en: String,
    pub human_notice_ru: String,
    pub agent_notice_en: String,
    pub agent_notice_ru: String,
    /// Optional OpenGraph / Twitter Card preview metadata rendered in the interstitial `<head>`
    /// so social link-preview fetchers (Telegram, Slack, X, Discord) render clean brand cards
    /// without bypassing bot protection or exposing protected page content.
    pub og_site_name: Option<String>,
    pub og_title: Option<String>,
    pub og_description: Option<String>,
    pub og_image: Option<String>,
    /// Paths exempt from human banner/interstitial (machine headers still apply).
    pub exempt_paths: Vec<String>,
}

impl Default for ConsentCfg {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            interstitial_from_action: "challenge".into(),
            terms_version: "v1".into(),
            terms_url: "/terms".into(),
            rsl_license_url: None,
            cookie_ttl_days: 30,
            ai_usage_policy: "train-ai=n, ai-use=n".into(),
            tdm_reservation: true,
            content_signals_robots: true,
            user_triggered_policy: "allow_with_notice".into(),
            purpose_policies: PurposePolicies::default(),
            human_notice_en: DEFAULT_HUMAN_EN.into(),
            human_notice_ru: DEFAULT_HUMAN_RU.into(),
            agent_notice_en: DEFAULT_AGENT_EN.into(),
            agent_notice_ru: DEFAULT_AGENT_RU.into(),
            og_site_name: None,
            og_title: None,
            og_description: None,
            og_image: None,
            exempt_paths: vec![
                "/robots.txt".into(),
                "/.well-known/*".into(),
                "/terms".into(),
                "/healthz".into(),
                "/readyz".into(),
            ],
        }
    }
}

impl ConsentCfg {
    pub fn is_enabled(&self) -> bool {
        !self.mode.eq_ignore_ascii_case("off")
    }

    pub fn is_exempt_path(&self, path: &str) -> bool {
        path_matches_any(path, &self.exempt_paths)
    }

    /// Stable 12-hex-char fingerprint of the active terms version + texts + policy.
    pub fn terms_hash(&self) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}",
            self.terms_version,
            self.terms_url,
            self.ai_usage_policy,
            self.human_notice_en,
            self.human_notice_ru
        );
        sha256hex(&canonical)[..12].to_string()
    }

    /// Decide whether a request with `action` requires a full interstitial page.
    pub fn should_show_interstitial(&self, action: &str) -> bool {
        if self.mode.eq_ignore_ascii_case("interstitial") {
            return true;
        }
        if !self.mode.eq_ignore_ascii_case("notice") {
            return false;
        }
        action_rank(action) >= action_rank(&self.interstitial_from_action)
    }
}

fn action_rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "tarpit" => 2,
        "paywall" => 3,
        "challenge" => 4,
        "trap" => 5,
        "block" => 6,
        _ => 4,
    }
}

/// Persisted evidence record stored when a visitor explicitly confirms human consent.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub sid: String,
    pub granted_s: u64,
    pub terms_version: String,
    pub terms_hash: String,
    /// SHA-256 prefix of the client IP (never raw IP, for GDPR / 152-FZ data minimization).
    pub ip_hash: String,
    pub ja4: Option<String>,
    pub ua: String,
    pub lang: String,
}

/// Detect whether a User-Agent belongs to a user-triggered AI assistant (e.g. `ChatGPT-User`).
pub fn is_user_triggered_agent(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    USER_TRIGGERED_UA_TOKENS.iter().any(|t| low.contains(t))
}

/// Detect whether a request comes from a major search crawler (which should be exempt from interstitials).
pub fn is_search_crawler_ua(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    SEARCH_CRAWLER_UA_TOKENS.iter().any(|t| low.contains(t))
}

/// Pick `"ru"` or `"en"` from the HTTP `Accept-Language` header.
pub fn select_lang(accept_language: Option<&str>) -> &'static str {
    if let Some(al) = accept_language {
        for part in al.split(',') {
            let tag = part
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if tag == "ru" || tag.starts_with("ru-") {
                return "ru";
            }
            if tag == "en" || tag.starts_with("en-") {
                return "en";
            }
        }
    }
    "en"
}

/// Sanitize `return_to` redirect target to prevent open-redirect attacks.
pub fn sanitize_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return "/".into();
    }
    trimmed.to_string()
}

/// Sign a `guard_consent` cookie value (`<terms_hash>.<ts_s>.<mac24>`).
pub fn sign_consent_cookie(terms_hash: &str, ts_s: u64, sid: &str, secret: &str) -> String {
    let msg = format!("gk-consent|{terms_hash}|{ts_s}|{sid}");
    let mac = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
    format!("{terms_hash}.{ts_s}.{}", &mac[..24])
}

/// Verify a `guard_consent` cookie against the active `terms_hash`, TTL, and session ID.
pub fn verify_consent_cookie(
    cookie_val: &str,
    expected_terms_hash: &str,
    ttl_days: u64,
    sid: &str,
    secret: &str,
) -> Option<u64> {
    let mut parts = cookie_val.split('.');
    let th = parts.next()?;
    let ts_str = parts.next()?;
    let mac = parts.next()?;
    if parts.next().is_some() || mac.len() != 24 || th != expected_terms_hash {
        return None;
    }
    let ts_s: u64 = ts_str.parse().ok()?;
    let max_age_s = ttl_days.max(1).saturating_mul(86_400);
    let now = now_s();
    if ts_s > now.saturating_add(60) || now.saturating_sub(ts_s) > max_age_s {
        return None;
    }
    let msg = format!("gk-consent|{th}|{ts_s}|{sid}");
    let expected = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
    if obs::constant_time_eq(mac.as_bytes(), &expected.as_bytes()[..24]) {
        Some(ts_s)
    } else {
        None
    }
}

/// Extract `guard_consent` cookie value from a lowercased header map.
pub fn extract_consent_cookie(headers: &HashMap<String, String>) -> Option<&str> {
    let ck = headers
        .get("cookie")
        .or_else(|| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| v)
        })?;
    ck.split(';')
        .find_map(|p| p.trim().strip_prefix("guard_consent="))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Build standard machine-readable opt-out HTTP response headers (AIPREF, TDMRep, Link/RSL).
pub fn machine_headers(cfg: &ConsentCfg) -> Vec<(&'static str, String)> {
    if !cfg.is_enabled() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !cfg.ai_usage_policy.trim().is_empty() {
        out.push(("content-usage", cfg.ai_usage_policy.clone()));
    }
    if cfg.tdm_reservation {
        out.push(("tdm-reservation", "1".into()));
        out.push(("tdm-policy", cfg.terms_url.clone()));
    }
    let mut links = vec![format!("<{}>; rel=\"license\"", cfg.terms_url)];
    if let Some(ref rsl) = cfg.rsl_license_url {
        if !rsl.trim().is_empty() {
            links.push(format!("<{}>; rel=\"license\"; type=\"application/rsl+xml\"", rsl.trim()));
        }
    }
    out.push(("link", links.join(", ")));
    out
}

/// Render W3C TDMRep `/.well-known/tdmrep.json` document.
pub fn render_tdmrep_json(cfg: &ConsentCfg) -> String {
    serde_json::json!([{
        "location": "/",
        "tdm-reservation": if cfg.tdm_reservation { 1 } else { 0 },
        "tdm-policy": cfg.terms_url,
        "terms_version": cfg.terms_version,
        "terms_hash": cfg.terms_hash(),
        "ai_usage_policy": cfg.ai_usage_policy,
    }])
    .to_string()
}

/// Render an RSL (Really Simple Licensing) XML document (`/.well-known/rsl.xml`) declaring
/// AI training prohibition, search permission, and optional x402 pay-per-inference terms.
pub fn render_rsl_xml(cfg: &ConsentCfg, paywall: &crate::paywall::PaywallCfg) -> String {
    let safe_terms = html_escape(&cfg.terms_url);
    let safe_ver = html_escape(&cfg.terms_version);
    let mut rules = String::new();
    if cfg.purpose_policies.train.eq_ignore_ascii_case("block") || cfg.tdm_reservation {
        rules.push_str("      <prohibits type=\"usage\">ai-train</prohibits>\n");
    }
    if cfg.purpose_policies.search.eq_ignore_ascii_case("allow") {
        rules.push_str("      <permits type=\"usage\">search</permits>\n");
    }
    if paywall.enabled && cfg.purpose_policies.ai_input.eq_ignore_ascii_case("paywall") {
        let safe_price = html_escape(&paywall.price_usd);
        let safe_asset = html_escape(&paywall.asset);
        let safe_net = html_escape(&paywall.network);
        rules.push_str("      <permits type=\"usage\">ai-input</permits>\n");
        rules.push_str(&format!(
            "      <payment type=\"pay-per-inference\">\n        <standard>x402</standard>\n        <amount currency=\"{safe_asset}\" network=\"{safe_net}\">{safe_price}</amount>\n      </payment>\n"
        ));
    } else if cfg.purpose_policies.ai_input.eq_ignore_ascii_case("block") || cfg.tdm_reservation {
        rules.push_str("      <prohibits type=\"usage\">ai-input</prohibits>\n");
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rsl xmlns=\"https://rslstandard.org/rsl\">\n  <content url=\"/\">\n    <license version=\"{safe_ver}\">\n{rules}      <legal type=\"terms\">{safe_terms}</legal>\n    </license>\n  </content>\n</rsl>\n"
    )
}

/// Merge Cloudflare Content Signals into an existing (or empty) `robots.txt` body.
/// Preserves any existing `Content-Signal:` directive untouched; otherwise derives `search`,
/// `ai-input`, and `ai-train` consistently from `cfg.purpose_policies` and `cfg.tdm_reservation`.
pub fn merge_robots_txt(existing: Option<&str>, cfg: &ConsentCfg) -> String {
    let base = existing.unwrap_or("").trim_end();
    if base.to_ascii_lowercase().contains("content-signal:") {
        return format!("{base}\n");
    }
    let search_sig = if cfg.purpose_policies.search.eq_ignore_ascii_case("allow") {
        "yes"
    } else {
        "no"
    };
    let ai_input_sig =
        if !cfg.tdm_reservation && cfg.purpose_policies.ai_input.eq_ignore_ascii_case("allow") {
            "yes"
        } else {
            "no"
        };
    let ai_train_sig =
        if !cfg.tdm_reservation && cfg.purpose_policies.train.eq_ignore_ascii_case("allow") {
            "yes"
        } else {
            "no"
        };
    let mut out = String::new();
    if !base.is_empty() {
        out.push_str(base);
        out.push_str("\n\n");
    }
    out.push_str("# GuardKit AI Usage & Content Signals\n");
    out.push_str("User-agent: *\n");
    out.push_str(&format!(
        "Content-Signal: search={search_sig}, ai-input={ai_input_sig}, ai-train={ai_train_sig}\n"
    ));
    if let Some(ref rsl) = cfg.rsl_license_url {
        if !rsl.trim().is_empty() {
            out.push_str(&format!("License: {}\n", rsl.trim()));
        }
    }
    out
}

/// Build machine-readable 403 JSON response for verified AI bots blocked by consent policy.
pub fn render_bot_policy_json(cfg: &ConsentCfg, reason: &str) -> String {
    serde_json::json!({
        "error": reason,
        "human_only": true,
        "terms_version": cfg.terms_version,
        "terms_url": cfg.terms_url,
        "content_usage": cfg.ai_usage_policy,
        "tdm_reservation": cfg.tdm_reservation,
        "rsl_license_url": cfg.rsl_license_url,
    })
    .to_string()
}

/// Render a visible, accessible (WCAG, no-JS HTML form) bottom notice banner + explicit AI notice block.
pub fn render_notice_banner(
    cfg: &ConsentCfg,
    prefix: &str,
    lang: &str,
    return_to: &str,
) -> String {
    let pfx = prefix.trim_end_matches('/');
    let safe_ret = html_escape(&sanitize_return_to(return_to));
    let safe_terms = html_escape(&cfg.terms_url);
    let (human_txt, agent_txt, btn_txt, terms_lbl, aria_lbl) = if lang == "ru" {
        (
            html_escape(&cfg.human_notice_ru),
            html_escape(&cfg.agent_notice_ru),
            "Я человек, продолжить",
            "Условия использования",
            "Уведомление о доступе и согласии",
        )
    } else {
        (
            html_escape(&cfg.human_notice_en),
            html_escape(&cfg.agent_notice_en),
            "I am human, continue",
            "Terms of use",
            "Access terms and consent notice",
        )
    };
    format!(
        r#"<aside data-gk-consent-banner role="region" aria-label="{aria_lbl}" style="position:fixed;left:0;right:0;bottom:0;z-index:2147483647;background:#111827;color:#f9fafb;padding:12px 16px;font:14px/1.4 system-ui,-apple-system,sans-serif;border-top:2px solid #38bdf8;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between"><div style="max-width:72ch"><div>{human_txt} <a href="{safe_terms}" style="color:#7dd3fc;text-decoration:underline">{terms_lbl}</a>.</div><div data-gk-ai-notice style="font-size:12px;color:#cbd5e1;margin-top:4px">{agent_txt}</div></div><form method="POST" action="{pfx}/consent" style="margin:0"><input type="hidden" name="return_to" value="{safe_ret}"><input type="hidden" name="human_confirm" value="1"><button type="submit" style="background:#0ea5e9;color:#082f49;font-weight:600;border:0;border-radius:6px;padding:8px 14px;cursor:pointer">{btn_txt}</button></form></aside>"#
    )
}

/// Render a standalone, accessible (no-JS capable) consent interstitial page.
/// When `pow` is `Some((token, difficulty))`, combines SHA-256 PoW + human consent in a single step.
pub fn render_interstitial_page(
    cfg: &ConsentCfg,
    prefix: &str,
    lang: &str,
    return_to: &str,
    pow: Option<(&str, u32)>,
) -> String {
    render_interstitial_page_with_mem(cfg, prefix, lang, return_to, pow.map(|(t, d)| (t, d, 0)))
}

/// Render a standalone accessible consent interstitial with optional memory-hard PoW (`memory_kib`).
pub fn render_interstitial_page_with_mem(
    cfg: &ConsentCfg,
    prefix: &str,
    lang: &str,
    return_to: &str,
    pow: Option<(&str, u32, u32)>,
) -> String {
    let pfx = prefix.trim_end_matches('/');
    let safe_ret = html_escape(&sanitize_return_to(return_to));
    let safe_terms = html_escape(&cfg.terms_url);
    let safe_ver = html_escape(&cfg.terms_version);
    let (title, heading, human_txt, agent_txt, btn_txt, terms_lbl, pow_status) = if lang == "ru" {
        (
            "Подтверждение доступа",
            "Доступ предназначен для людей",
            html_escape(&cfg.human_notice_ru),
            html_escape(&cfg.agent_notice_ru),
            "Я человек, продолжить",
            "Читать условия использования",
            "Выполняется проверка браузера…",
        )
    } else {
        (
            "Access Confirmation",
            "Human Access Verification",
            html_escape(&cfg.human_notice_en),
            html_escape(&cfg.agent_notice_en),
            "I am human, continue",
            "Read terms of use",
            "Verifying browser proof-of-work…",
        )
    };

    let (pow_fields, pow_script) = if let Some((tok, diff, mem_kib)) = pow {
        let target = "0".repeat(diff as usize);
        let safe_tok = html_escape(tok);
        let helper = crate::traplib::JS_SHA256_HELPER;
        (
            format!(
                r#"<input type="hidden" name="pow_token" value="{safe_tok}"><input type="hidden" name="pow_nonce" id="gk-pow-nonce" value=""><p id="gk-pow-st" style="font-size:13px;color:#94a3b8;margin:0 0 12px">{pow_status}</p>"#
            ),
            format!(
                r#"<script>(async()=>{{const token="{safe_tok}";const target="{target}";const memKib={mem_kib};{helper}const powCtx=await buildPowPad(token,memKib);for(let n=0;n<5000000;n++){{const ns=n.toString(16);if((await hashHex(token+ns+powMixHex(powCtx,ns))).startsWith(target)){{document.getElementById("gk-pow-nonce").value=ns;const st=document.getElementById("gk-pow-st");if(st)st.textContent="OK";break;}}if((n&1023)===0)await new Promise(r=>setTimeout(r,0));}}}})();</script>"#
            ),
        )
    } else {
        (String::new(), String::new())
    };

    let og_head = render_og_meta(cfg);
    let page_title = cfg
        .og_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(html_escape)
        .unwrap_or_else(|| title.to_string());

    format!(
        r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{page_title}</title>{og_head}</head><body data-gk-consent-interstitial="1" style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#f8fafc;font:15px/1.5 system-ui,-apple-system,sans-serif;padding:24px"><main style="max-width:560px;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:28px"><h1 style="margin:0 0 12px;font-size:22px">{heading}</h1><p style="margin:0 0 12px">{human_txt}</p><p style="margin:0 0 16px"><a href="{safe_terms}" style="color:#7dd3fc">{terms_lbl} ({safe_ver})</a></p><aside data-gk-ai-notice style="background:#0f172a;border-left:3px solid #38bdf8;padding:10px 12px;font-size:13px;color:#cbd5e1;margin:0 0 18px">{agent_txt}</aside><form method="POST" action="{pfx}/consent"><input type="hidden" name="return_to" value="{safe_ret}"><input type="hidden" name="human_confirm" value="1">{pow_fields}<button type="submit" style="background:#0ea5e9;color:#082f49;font-weight:700;border:0;border-radius:8px;padding:10px 18px;font-size:15px;cursor:pointer">{btn_txt}</button></form>{pow_script}</main></body></html>"#
    )
}

fn render_og_meta(cfg: &ConsentCfg) -> String {
    let site = cfg.og_site_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let title = cfg.og_title.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let desc = cfg.og_description.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let img = cfg
        .og_image
        .as_deref()
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.contains('\r')
                && !s.contains('\n')
                && (s.starts_with("https://") || s.starts_with("http://") || s.starts_with('/'))
        });
    if site.is_none() && title.is_none() && desc.is_none() && img.is_none() {
        return String::new();
    }
    let mut out = String::from(r#"<meta property="og:type" content="website">"#);
    if let Some(v) = site {
        out.push_str(&format!(r#"<meta property="og:site_name" content="{}">"#, html_escape(v)));
    }
    if let Some(v) = title {
        let esc = html_escape(v);
        out.push_str(&format!(
            r#"<meta property="og:title" content="{esc}"><meta name="twitter:title" content="{esc}">"#
        ));
    }
    if let Some(v) = desc {
        let esc = html_escape(v);
        out.push_str(&format!(
            r#"<meta name="description" content="{esc}"><meta property="og:description" content="{esc}"><meta name="twitter:description" content="{esc}">"#
        ));
    }
    if let Some(v) = img {
        let esc = html_escape(v);
        out.push_str(&format!(
            r#"<meta property="og:image" content="{esc}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="{esc}">"#
        ));
    } else {
        out.push_str(r#"<meta name="twitter:card" content="summary">"#);
    }
    out
}

/// Parse simple `application/x-www-form-urlencoded` body into a map.
pub fn parse_form_urlencoded(body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let s = String::from_utf8_lossy(body);
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(url_decode_form(k), url_decode_form(v));
        }
    }
    out
}

fn url_decode_form(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_cookie_roundtrip_and_tamper_rejection() {
        let cfg = ConsentCfg {
            mode: "notice".into(),
            ..Default::default()
        };
        let th = cfg.terms_hash();
        let now = now_s();
        let ck = sign_consent_cookie(&th, now, "ck:user1", "secret-key");
        assert_eq!(
            verify_consent_cookie(&ck, &th, 30, "ck:user1", "secret-key"),
            Some(now)
        );
        // Wrong session, wrong secret, or changed terms_version must fail
        assert!(verify_consent_cookie(&ck, &th, 30, "ck:other", "secret-key").is_none());
        assert!(verify_consent_cookie(&ck, &th, 30, "ck:user1", "wrong-secret").is_none());
        assert!(verify_consent_cookie(&ck, "000000000000", 30, "ck:user1", "secret-key").is_none());
    }

    #[test]
    fn sanitize_return_to_blocks_open_redirects() {
        assert_eq!(sanitize_return_to("/article?id=1"), "/article?id=1");
        assert_eq!(sanitize_return_to("https://evil.com"), "/");
        assert_eq!(sanitize_return_to("//evil.com/path"), "/");
        assert_eq!(sanitize_return_to("/\\evil.com"), "/");
        assert_eq!(sanitize_return_to("/ok\r\nSet-Cookie: x=1"), "/");
    }

    #[test]
    fn language_selection_and_machine_headers() {
        assert_eq!(select_lang(Some("ru-RU,ru;q=0.9,en;q=0.8")), "ru");
        assert_eq!(select_lang(Some("en-US,en;q=0.9")), "en");
        assert_eq!(select_lang(None), "en");

        let cfg = ConsentCfg {
            mode: "notice".into(),
            rsl_license_url: Some("https://example.com/rsl.xml".into()),
            ..Default::default()
        };
        let hdrs = machine_headers(&cfg);
        assert!(hdrs.iter().any(|(k, v)| *k == "content-usage" && v == "train-ai=n, ai-use=n"));
        assert!(hdrs.iter().any(|(k, v)| *k == "tdm-reservation" && v == "1"));
        assert!(hdrs.iter().any(|(k, v)| *k == "link" && v.contains("rsl+xml")));

        let robots = merge_robots_txt(Some("User-agent: *\nDisallow: /admin"), &cfg);
        assert!(robots.contains("Content-Signal: search=yes, ai-input=no, ai-train=no"));
        assert!(robots.contains("License: https://example.com/rsl.xml"));

        // Policy alignment: search=block / tarpit -> search=no in both RSL and robots.txt
        let mut block_search = cfg.clone();
        block_search.purpose_policies.search = "block".into();
        let rsl_blocked = render_rsl_xml(&block_search, &Default::default());
        assert!(!rsl_blocked.contains("<permits type=\"usage\">search</permits>"));
        let robots_blocked = merge_robots_txt(None, &block_search);
        assert!(robots_blocked.contains("Content-Signal: search=no, ai-input=no, ai-train=no"));

        let mut tarpit_search = cfg.clone();
        tarpit_search.purpose_policies.search = "tarpit".into();
        assert!(!render_rsl_xml(&tarpit_search, &Default::default())
            .contains("<permits type=\"usage\">search</permits>"));
        assert!(merge_robots_txt(None, &tarpit_search).contains("search=no"));

        // ai-input=allow only emits yes when tdm_reservation=false
        let mut open_ai = cfg.clone();
        open_ai.tdm_reservation = false;
        open_ai.purpose_policies.ai_input = "allow".into();
        assert!(merge_robots_txt(None, &open_ai)
            .contains("Content-Signal: search=yes, ai-input=yes, ai-train=no"));

        // Existing manual Content-Signal directive is preserved untouched
        let custom = "User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=yes";
        assert_eq!(merge_robots_txt(Some(custom), &block_search), format!("{custom}\n"));
    }

    #[test]
    fn banner_and_interstitial_are_accessible_and_visible() {
        let cfg = ConsentCfg {
            mode: "interstitial".into(),
            ..Default::default()
        };
        let banner = render_notice_banner(&cfg, "/__ghp", "ru", "/news");
        assert!(banner.contains("data-gk-consent-banner"));
        assert!(banner.contains("data-gk-ai-notice"));
        assert!(banner.contains("Я человек, продолжить"));
        assert!(!banner.contains("display:none"));

        let page = render_interstitial_page(&cfg, "/__ghp", "en", "/docs", Some(("tok1", 3)));
        assert!(page.contains("data-gk-consent-interstitial"));
        assert!(page.contains("name=\"pow_token\" value=\"tok1\""));
        assert!(page.contains("I am human, continue"));
    }

    #[test]
    fn differentiates_train_ai_input_search_and_user_triggered_purposes() {
        assert_eq!(classify_ai_purpose("Mozilla/5.0 (compatible; GPTBot/1.2)"), Some(AiPurpose::Train));
        assert_eq!(classify_ai_purpose("ClaudeBot/1.0"), Some(AiPurpose::Train));
        assert_eq!(classify_ai_purpose("PerplexityBot/1.0"), Some(AiPurpose::AiInput));
        assert_eq!(classify_ai_purpose("OAI-SearchBot/1.0"), Some(AiPurpose::AiInput));
        assert_eq!(classify_ai_purpose("Googlebot/2.1"), Some(AiPurpose::Search));
        assert_eq!(classify_ai_purpose("ChatGPT-User/1.0"), Some(AiPurpose::UserTriggered));
        assert_eq!(classify_ai_purpose("Mozilla/5.0 Chrome/131.0"), None);
    }

    #[test]
    fn interstitial_renders_safe_opengraph_metadata() {
        let cfg = ConsentCfg {
            mode: "interstitial".into(),
            og_site_name: Some("ProvenHuman".into()),
            og_title: Some(r#"AI GuardKit <script>alert(1)</script>"#.into()),
            og_description: Some("Self-hosted Rust AI & MCP Security Gateway".into()),
            og_image: Some("https://provenhuman.fyi/assets/og-provenhuman.jpg".into()),
            ..Default::default()
        };
        let html = render_interstitial_page(&cfg, "/__ghp", "en", "/", None);
        assert!(html.contains(r#"<meta property="og:site_name" content="ProvenHuman">"#));
        assert!(html.contains(r#"<meta property="og:image" content="https://provenhuman.fyi/assets/og-provenhuman.jpg">"#));
        assert!(html.contains(r#"<meta name="twitter:card" content="summary_large_image">"#));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let bad_img_cfg = ConsentCfg {
            mode: "interstitial".into(),
            og_image: Some("javascript:alert(1)".into()),
            ..Default::default()
        };
        let bad_html = render_interstitial_page(&bad_img_cfg, "/__ghp", "en", "/", None);
        assert!(!bad_html.contains("og:image"));
        assert!(!bad_html.contains("javascript:"));
    }
}
