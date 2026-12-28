//! Built-in GuardKit endpoints (`/__ghp/{probe,beacon,labyrinth,topup,consent,solve}`)
//! and HTML challenge/interstitial response builders.

use std::collections::HashMap;

use bytes::Bytes;
use guardkit_core::GuardCore;
use hyper::body::Incoming;
use hyper::{header, Request, Response, StatusCode};

use super::{
    collect_limited, empty_response, full_body, plain_response, BodyReadError, ConnTlsMeta,
    Handler, ProxyBody, MAX_BEACON_BODY_BYTES,
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_guard_route(
    h: &Handler,
    prefix: &str,
    headers: &HashMap<String, String>,
    ua: &str,
    ip: &str,
    full_path: &str,
    subpath: &str,
    tls_meta: Option<&ConnTlsMeta>,
    req: Request<Incoming>,
) -> Option<Response<ProxyBody>> {
    let core = &h.core;
    let ctx = guardkit_core::Ctx {
        headers,
        method: "GET",
        ua,
        ip,
        session: None,
        ja3_browser: tls_meta.map(|m| m.is_browser),
        ja4: tls_meta.map(|m| m.ja4.as_str()),
        ja4h: None,
        path: Some(full_path),
    };
    let sid = core.resolve_sid(&ctx);

    if let Some(tok) = subpath.strip_prefix("/probe/") {
        if !tok.is_empty() {
            core.note_probe_hit(&sid, tok);
        }
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/gif")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::from_static(
                    guardkit_core::traplib::TRANSPARENT_GIF,
                )))
                .unwrap(),
        );
    }

    if subpath == "/beacon" || subpath.starts_with("/beacon/") {
        let mut tokens = Vec::new();
        if let Some(tok) = subpath.strip_prefix("/beacon/") {
            if !tok.is_empty() {
                tokens.push(tok.to_string());
            }
        }
        if let Some(t) = headers.get("x-guard-beacon") {
            if !t.is_empty() {
                tokens.push(t.clone());
            }
        }
        let mut telemetry: Option<guardkit_core::BeaconTelemetry> = headers
            .get("x-guard-telemetry")
            .and_then(|raw| serde_json::from_str(raw).ok());
        if telemetry.is_none() {
            match collect_limited(req.into_body(), MAX_BEACON_BODY_BYTES).await {
                Ok(b) if !b.is_empty() => {
                    telemetry = serde_json::from_slice(&b).ok();
                }
                Err(BodyReadError::TooLarge) => {
                    return Some(plain_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Beacon payload too large",
                    ));
                }
                _ => {}
            }
        }
        if !tokens.is_empty() || telemetry.is_some() {
            core.mark_beacon_with_telemetry(&sid, &tokens, telemetry.as_ref());
        }
        return Some(empty_response(StatusCode::NO_CONTENT));
    }

    let cfg = core.config();
    if cfg.labyrinth.enabled && (subpath == "/labyrinth" || subpath.starts_with("/labyrinth/")) {
        let seed = subpath.strip_prefix("/labyrinth/").unwrap_or("root");
        core.note_labyrinth_hit(&sid, seed);
        if cfg.labyrinth.delay_ms > 0 {
            if let Ok(_permit) = h.tarpit_sem.try_acquire() {
                tokio::time::sleep(std::time::Duration::from_millis(cfg.labyrinth.delay_ms)).await;
            }
        }
        let wm_pair = if cfg.traps.watermark {
            Some(core.issue_watermark(&sid, full_path, tls_meta.map(|m| m.ja4.as_str())))
        } else {
            None
        };
        let page = guardkit_core::labyrinth::render_page(
            prefix,
            seed,
            &cfg.labyrinth,
            wm_pair.as_ref().map(|(_, zw)| zw.as_str()),
            wm_pair.as_ref().map(|(cid, _)| cid.as_str()),
        );
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header("x-robots-tag", "noindex, nofollow")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(page))
                .unwrap(),
        );
    }

    if subpath == "/topup" && cfg.paywall.enabled {
        let topup_path = format!("{prefix}/topup");
        let raw_sig = guardkit_core::paywall::extract_payment_signature(headers);
        let Some(sig) = raw_sig else {
            let ch = guardkit_core::paywall::build_topup_challenge(
                &cfg.paywall,
                &topup_path,
                "topup_payment_required",
            );
            return Some(
                Response::builder()
                    .status(StatusCode::PAYMENT_REQUIRED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-required", ch.payment_required_b64)
                    .header("crawler-price", ch.crawler_price)
                    .body(full_body(ch.body_json))
                    .unwrap(),
            );
        };

        let settlement: Result<(String, Option<String>, String), (&'static str, bool)> =
            if cfg.paywall.facilitator_url.is_some() {
                let claim = core.lock_paywall().claim_external_payment(sig, 3600);
                if let Some(claim_key) = claim {
                    match crate::x402::verify_and_settle(
                        &h.buffered_client,
                        &cfg.paywall,
                        &topup_path,
                        &cfg.paywall.topup_price_usd,
                        sig,
                    )
                    .await
                    {
                        Ok(s) => Ok((s.payer, s.transaction, s.payment_response_b64)),
                        Err(err) => {
                            let is_uncertain =
                                err == crate::x402::FacilitatorError::SettleUncertain;
                            if is_uncertain {
                                core.lock_paywall()
                                    .mark_external_payment_uncertain(&claim_key, 86_400);
                            } else {
                                core.lock_paywall().release_external_payment(&claim_key);
                            }
                            Err((err.as_reason(), is_uncertain))
                        }
                    }
                } else {
                    Err(("payment_replay", false))
                }
            } else {
                let mut topup_cfg = cfg.paywall.clone();
                topup_cfg.price_usd = cfg.paywall.topup_price_usd.clone();
                topup_cfg.free_paths.clear();
                topup_cfg.protected_paths.clear();
                match core
                    .lock_paywall()
                    .check_payment(&topup_cfg, &topup_path, headers, None)
                {
                    guardkit_core::paywall::PaywallOutcome::Paid {
                        payer,
                        payment_response_b64,
                        ..
                    } => Ok((payer, None, payment_response_b64)),
                    guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                        Err((reason, false))
                    }
                    guardkit_core::paywall::PaywallOutcome::Free => Err(("unexpected_free", false)),
                }
            };

        match settlement {
            Ok((payer, tx_hash, pay_resp_b64)) => {
                let (effective_sid, set_sid_cookie) = ensure_sid_cookie(core, &sid);
                let added = cfg.paywall.topup_pack_credits.max(1);
                let bal = core.lock_paywall().add_credits(&effective_sid, added);
                core.record_external_paywall_settlement(
                    &topup_path,
                    "POST",
                    &effective_sid,
                    &payer,
                    tx_hash.as_deref(),
                );
                let (persisted, persist_error) = match core.flush_state_if_configured() {
                    Ok(wrote) => (wrote, None),
                    Err(e) => {
                        eprintln!("warning: immediate state flush after topup failed: {e}");
                        (false, Some(e.to_string()))
                    }
                };
                let body = serde_json::json!({
                    "settled": true,
                    "payer": payer,
                    "sid": effective_sid,
                    "credits_added": added,
                    "balance": bal,
                    "transaction": tx_hash,
                    "persisted": persisted,
                    "persist_error": persist_error,
                })
                .to_string();
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-response", pay_resp_b64);
                if let Some(ck) = set_sid_cookie {
                    resp = resp.header(header::SET_COOKIE, ck);
                }
                return Some(resp.body(full_body(body)).unwrap());
            }
            Err((_reason, true)) => {
                return Some(super::paywall_flow::build_uncertain_settlement_response(
                    &topup_path,
                ));
            }
            Err((reason, false)) => {
                let ch = guardkit_core::paywall::build_topup_challenge(
                    &cfg.paywall,
                    &topup_path,
                    reason,
                );
                return Some(
                    Response::builder()
                        .status(StatusCode::PAYMENT_REQUIRED)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("payment-required", ch.payment_required_b64)
                        .header("crawler-price", ch.crawler_price)
                        .body(full_body(ch.body_json))
                        .unwrap(),
                );
            }
        }
    }

    if subpath == "/consent" {
        let form_bytes = match collect_limited(req.into_body(), 4096).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                return Some(plain_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Consent payload too large",
                ))
            }
            Err(BodyReadError::Io) => {
                return Some(plain_response(
                    StatusCode::BAD_REQUEST,
                    "Failed to read consent form",
                ))
            }
        };
        let form = guardkit_core::consent::parse_form_urlencoded(&form_bytes);
        let return_to = guardkit_core::consent::sanitize_return_to(
            form.get("return_to").map(String::as_str).unwrap_or("/"),
        );

        let (effective_sid, set_sid_cookie) = ensure_sid_cookie(core, &sid);

        // Optional combined PoW verification when consent interstitial was paired with a PoW challenge
        if let (Some(tok), Some(nonce)) = (form.get("pow_token"), form.get("pow_nonce")) {
            if !tok.is_empty() && !nonce.is_empty() {
                let _ = core.pow_verify_bound(
                    tok,
                    nonce,
                    Some(&effective_sid),
                    tls_meta.map(|m| m.ja4.as_str()),
                );
            }
        }

        let lang = guardkit_core::consent::select_lang(
            headers.get("accept-language").map(String::as_str),
        );
        let (consent_cookie, _) = core.record_consent(
            &effective_sid,
            ip,
            tls_meta.map(|m| m.ja4.as_str()),
            ua,
            lang,
        );
        let max_age_s = cfg.consent.cookie_ttl_days.max(1).saturating_mul(86_400);
        let mut resp = Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, return_to)
            .header(header::CACHE_CONTROL, "no-store")
            .header(
                header::SET_COOKIE,
                format!(
                    "guard_consent={consent_cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}"
                ),
            );
        if let Some(sid_ck) = set_sid_cookie {
            resp = resp.header(header::SET_COOKIE, sid_ck);
        }
        return Some(resp.body(full_body(Bytes::new())).unwrap());
    }

    if subpath == "/solve" {
        let tok = headers
            .get("x-guard-challenge")
            .or_else(|| headers.get("x-guard-token"))
            .cloned()
            .unwrap_or_default();
        let nonce = headers.get("x-guard-nonce").cloned().unwrap_or_default();
        let ok = core.pow_verify_bound(
            &tok,
            &nonce,
            Some(&sid),
            tls_meta.map(|m| m.ja4.as_str()),
        );
        return Some(if ok {
            plain_response(StatusCode::OK, "ok")
        } else {
            plain_response(StatusCode::FORBIDDEN, "fail")
        });
    }

    None
}

pub(crate) fn ensure_sid_cookie(core: &GuardCore, sid: &str) -> (String, Option<String>) {
    if sid.starts_with("ck:") {
        (sid.to_string(), None)
    } else {
        let (ck_sid, signed_val) = core.mint_session_cookie();
        (
            ck_sid,
            Some(format!(
                "guard_sid={signed_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
            )),
        )
    }
}

pub(crate) fn challenge_response(
    core: &GuardCore,
    prefix: &str,
    sid: &str,
    redirect_path: &str,
    ja4: Option<&str>,
) -> Response<ProxyBody> {
    let (effective_sid, set_cookie) = ensure_sid_cookie(core, sid);
    let tok = core.pow_issue_bound(&effective_sid, redirect_path, ja4);
    let cfg = core.config();
    let html = guardkit_core::traplib::challenge_html_with_mem(
        prefix,
        &tok,
        cfg.pow_difficulty,
        cfg.pow_memory_kib,
        redirect_path,
    );

    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ck) = set_cookie {
        b = b.header(header::SET_COOKIE, ck);
    }
    b.body(full_body(html)).unwrap()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn consent_interstitial_response(
    core: &GuardCore,
    consent_cfg: &guardkit_core::consent::ConsentCfg,
    prefix: &str,
    sid: &str,
    lang: &str,
    redirect_path: &str,
    with_pow: bool,
    ja4: Option<&str>,
) -> Response<ProxyBody> {
    let (effective_sid, set_cookie) = ensure_sid_cookie(core, sid);
    let pow_tok = if with_pow {
        Some(core.pow_issue_bound(&effective_sid, redirect_path, ja4))
    } else {
        None
    };
    let cfg = core.config();
    let html = guardkit_core::consent::render_interstitial_page_with_mem(
        consent_cfg,
        prefix,
        lang,
        redirect_path,
        pow_tok
            .as_deref()
            .map(|t| (t, cfg.pow_difficulty, cfg.pow_memory_kib)),
    );

    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ck) = set_cookie {
        b = b.header(header::SET_COOKIE, ck);
    }
    b.body(full_body(html)).unwrap()
}
