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
            core.record_delay_assigned();
            if let Some(_guard) = super::DelaySlotGuard::try_acquire(&h.tarpit_sem, core) {
                core.record_delay_applied();
                tokio::time::sleep(std::time::Duration::from_millis(cfg.labyrinth.delay_ms)).await;
                core.record_delay_completed();
            } else {
                core.record_delay_skipped_capacity();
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
            return Some(super::paywall_flow::build_topup_402_or_500(
                &cfg.paywall,
                &topup_path,
                "topup_payment_required",
            ));
        };

        let topup_intent = guardkit_core::paywall::compute_intent_hash("POST", &topup_path, b"");
        let added = cfg.paywall.topup_pack_credits.max(1);
        let topup_atomic = guardkit_core::paywall::decimal_to_atomic_units(
            &cfg.paywall.topup_price_usd,
            cfg.paywall.asset_decimals,
        )
        .unwrap_or_else(|_| cfg.paywall.topup_price_usd.clone());

        // Check durable settlement journal BEFORE calling facilitator (reconciles pending topup
        // without double-crediting or double-settling, and survives process restarts!)
        if cfg.paywall.facilitator_url.is_some() {
            let ck = guardkit_core::paywall::external_claim_key(sig);
            let existing_entry = core.lock_paywall().get_settlement_journal(&ck);
            if let Some(entry) = existing_entry {
                if entry.intent_hash != topup_intent {
                    return Some(super::paywall_flow::build_topup_402_or_500(
                        &cfg.paywall,
                        &topup_path,
                        "payment_replay",
                    ));
                }
                match entry.status {
                    guardkit_core::paywall::SettlementJournalStatus::Pending => {
                        match crate::x402::reconcile_pending_settlement(
                            &h.buffered_client,
                            &cfg.paywall,
                            &topup_path,
                            &cfg.paywall.topup_price_usd,
                            &entry,
                        )
                        .await
                        {
                            crate::x402::ReconcileOutcome::Confirmed(s) => {
                                let target_sid = entry
                                    .topup_sid
                                    .clone()
                                    .unwrap_or_else(|| sid.clone());
                                let grant_credits = entry.topup_credits.unwrap_or(added);
                                // Two-phase staged topup confirmation: transition Pending -> Settled
                                // and stage credits for durable fsync WITHOUT making them spendable
                                // or reservable until disk persistence succeeds!
                                let staged = core.lock_paywall().try_stage_pending_topup(
                                    &ck,
                                    s.payer.clone(),
                                    s.network.clone(),
                                    s.transaction.clone(),
                                    s.payment_response_b64.clone(),
                                    &target_sid,
                                    grant_credits,
                                );
                                if !staged {
                                    return Some(super::paywall_flow::build_topup_402_or_500(
                                        &cfg.paywall,
                                        &topup_path,
                                        "payment_replay",
                                    ));
                                }
                                let (persisted, persist_status, persist_error) =
                                    super::paywall_flow::flush_state_with_status(
                                        core,
                                        "pending_topup_confirm",
                                    );
                                if persist_status == "error" {
                                    core.lock_paywall().abort_staged_topup(&ck);
                                    return Some(
                                        super::paywall_flow::build_persist_failure_retry_response(
                                            &topup_path,
                                            s.transaction.as_deref(),
                                            persist_error.as_deref(),
                                        ),
                                    );
                                }
                                let (bal, persisted, persist_status, persist_error) =
                                    if let Some(ref ledger) = h.redis_credits {
                                        match ledger.add_credits(&target_sid, grant_credits).await {
                                            Ok(b) => {
                                                let _ = core.lock_paywall().commit_staged_topup(&ck);
                                                (b, true, "redis_atomic", None)
                                            }
                                            Err(e) => {
                                                core.lock_paywall().abort_staged_topup(&ck);
                                                let _ = super::paywall_flow::flush_state_with_status(
                                                    core,
                                                    "pending_topup_redis_abort",
                                                );
                                                return Some(
                                                    super::paywall_flow::build_persist_failure_retry_response(
                                                        &topup_path,
                                                        s.transaction.as_deref(),
                                                        Some(&e),
                                                    ),
                                                );
                                            }
                                        }
                                    } else {
                                        let b = core
                                            .lock_paywall()
                                            .commit_staged_topup(&ck)
                                            .unwrap_or_else(|| {
                                                core.lock_paywall().credits_of(&target_sid)
                                            });
                                        (b, persisted, persist_status, persist_error)
                                    };
                                core.record_paywall_settlement(
                                    &topup_path,
                                    "POST",
                                    &target_sid,
                                    &s.payer,
                                    "x402_facilitator",
                                    s.transaction.as_deref(),
                                );
                                let body = serde_json::json!({
                                    "settled": true,
                                    "status": "settled",
                                    "payer": s.payer,
                                    "sid": target_sid,
                                    "credits_added": grant_credits,
                                    "balance": bal,
                                    "transaction": s.transaction,
                                    "persisted": persisted,
                                    "persist_status": persist_status,
                                    "persist_error": persist_error,
                                })
                                .to_string();
                                return Some(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .header("payment-response", s.payment_response_b64)
                                        .header("x-guard-persist-status", persist_status)
                                        .header(
                                            "x-guard-payment-status",
                                            guardkit_core::paywall::PaymentStatus::Settled.as_str(),
                                        )
                                        .body(full_body(body))
                                        .unwrap(),
                                );
                            }
                            crate::x402::ReconcileOutcome::StillPending => {
                                return Some(
                                    super::paywall_flow::build_pending_settlement_response(
                                        &topup_path,
                                        entry.transaction.as_deref(),
                                        entry.network.as_deref(),
                                        None,
                                    ),
                                );
                            }
                            crate::x402::ReconcileOutcome::Rejected => {
                                if core.lock_paywall().try_reject_pending_settlement(&ck) {
                                    let _ = super::paywall_flow::flush_state_with_status(
                                        core,
                                        "pending_topup_reject",
                                    );
                                }
                                return Some(super::paywall_flow::build_topup_402_or_500(
                                    &cfg.paywall,
                                    &topup_path,
                                    "facilitator_settlement_failed",
                                ));
                            }
                        }
                    }
                    guardkit_core::paywall::SettlementJournalStatus::Uncertain
                    | guardkit_core::paywall::SettlementJournalStatus::Settled => {
                        return Some(super::paywall_flow::build_topup_402_or_500(
                            &cfg.paywall,
                            &topup_path,
                            "payment_replay",
                        ));
                    }
                    guardkit_core::paywall::SettlementJournalStatus::Rejected => {}
                }
            }
        }

        enum TopupOutcome {
            Settled {
                payer: String,
                tx_hash: Option<String>,
                network: Option<String>,
                pay_resp_b64: String,
                claim_key: Option<String>,
                payment_method: &'static str,
            },
            Pending {
                claim_key: String,
                transaction: Option<String>,
                network: Option<String>,
                payer: Option<String>,
            },
            Uncertain {
                claim_key: String,
            },
            Rejected(&'static str),
        }

        let outcome = if cfg.paywall.facilitator_url.is_some() {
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
                    Ok(s) => TopupOutcome::Settled {
                        payer: s.payer,
                        tx_hash: s.transaction,
                        network: Some(s.network),
                        pay_resp_b64: s.payment_response_b64,
                        claim_key: Some(claim_key),
                        payment_method: "x402_facilitator",
                    },
                    Err(crate::x402::FacilitatorError::SettlePending {
                        transaction,
                        network,
                        payer,
                    }) => TopupOutcome::Pending {
                        claim_key,
                        transaction,
                        network,
                        payer,
                    },
                    Err(crate::x402::FacilitatorError::SettleUncertain) => {
                        TopupOutcome::Uncertain { claim_key }
                    }
                    Err(err) => {
                        core.lock_paywall().release_external_payment(&claim_key);
                        TopupOutcome::Rejected(err.as_reason())
                    }
                }
            } else {
                TopupOutcome::Rejected("payment_replay")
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
                } => TopupOutcome::Settled {
                    payer,
                    tx_hash: None,
                    network: None,
                    pay_resp_b64: payment_response_b64,
                    claim_key: None,
                    payment_method: "signed_receipt",
                },
                guardkit_core::paywall::PaywallOutcome::Required { reason } => {
                    TopupOutcome::Rejected(reason)
                }
                guardkit_core::paywall::PaywallOutcome::Free => {
                    TopupOutcome::Rejected("unexpected_free")
                }
            }
        };

        match outcome {
            TopupOutcome::Settled {
                payer,
                tx_hash,
                network,
                pay_resp_b64,
                claim_key,
                payment_method,
            } => {
                let (effective_sid, set_sid_cookie) = ensure_sid_cookie(core, &sid);
                let mut redis_credit_err: Option<String> = None;
                let bal = if let Some(ref ledger) = h.redis_credits {
                    if let Some(ck) = claim_key {
                        let now = guardkit_core::now_s();
                        core.lock_paywall().upsert_settlement_journal(
                            guardkit_core::paywall::SettlementJournalEntry {
                                claim_key: ck,
                                status: guardkit_core::paywall::SettlementJournalStatus::Settled,
                                intent_hash: topup_intent,
                                resource: guardkit_core::paywall::canonical_resource_url(
                                    &cfg.paywall,
                                    &topup_path,
                                ),
                                amount_atomic: topup_atomic,
                                asset: Some(cfg.paywall.asset.clone()),
                                payer: Some(payer.clone()),
                                network,
                                transaction: tx_hash.clone(),
                                payment_response_b64: Some(pay_resp_b64.clone()),
                                cached_result_body: None,
                                cached_result_content_type: None,
                                topup_sid: Some(effective_sid.clone()),
                                topup_credits: Some(added),
                                delivered: true,
                                created_s: now,
                                updated_s: now,
                                expires_s: now.saturating_add(86_400),
                            },
                        );
                    }
                    match ledger.add_credits(&effective_sid, added).await {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("warning: redis atomic topup add_credits failed: {e}");
                            redis_credit_err = Some(e);
                            0
                        }
                    }
                } else {
                    let mut pw = core.lock_paywall();
                    if let Some(ck) = claim_key {
                        let now = guardkit_core::now_s();
                        pw.upsert_settlement_journal(
                            guardkit_core::paywall::SettlementJournalEntry {
                                claim_key: ck,
                                status: guardkit_core::paywall::SettlementJournalStatus::Settled,
                                intent_hash: topup_intent,
                                resource: guardkit_core::paywall::canonical_resource_url(
                                    &cfg.paywall,
                                    &topup_path,
                                ),
                                amount_atomic: topup_atomic,
                                asset: Some(cfg.paywall.asset.clone()),
                                payer: Some(payer.clone()),
                                network,
                                transaction: tx_hash.clone(),
                                payment_response_b64: Some(pay_resp_b64.clone()),
                                cached_result_body: None,
                                cached_result_content_type: None,
                                topup_sid: Some(effective_sid.clone()),
                                topup_credits: Some(added),
                                delivered: true,
                                created_s: now,
                                updated_s: now,
                                expires_s: now.saturating_add(86_400),
                            },
                        );
                    }
                    pw.add_credits(&effective_sid, added)
                };
                core.record_paywall_settlement(
                    &topup_path,
                    "POST",
                    &effective_sid,
                    &payer,
                    payment_method,
                    tx_hash.as_deref(),
                );
                let (persisted, persist_status, persist_error) = if let Some(err) = redis_credit_err
                {
                    (false, "error", Some(err))
                } else if h.redis_credits.is_some() {
                    let _ = core.flush_state_if_configured();
                    (true, "redis_atomic", None)
                } else {
                    match core.flush_state_if_configured() {
                        Ok(true) => (true, "persisted", None),
                        Ok(false) => (false, "not_configured", None),
                        Err(e) => {
                            eprintln!("warning: immediate state flush after topup failed: {e}");
                            (false, "error", Some(e.to_string()))
                        }
                    }
                };
                let body = serde_json::json!({
                    "settled": true,
                    "status": "settled",
                    "payer": payer,
                    "sid": effective_sid,
                    "credits_added": added,
                    "balance": bal,
                    "transaction": tx_hash,
                    "persisted": persisted,
                    "persist_status": persist_status,
                    "persist_error": persist_error,
                })
                .to_string();
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("payment-response", pay_resp_b64)
                    .header(
                        "x-guard-payment-status",
                        guardkit_core::paywall::PaymentStatus::Settled.as_str(),
                    );
                if let Some(ck) = set_sid_cookie {
                    resp = resp.header(header::SET_COOKIE, ck);
                }
                return Some(resp.body(full_body(body)).unwrap());
            }
            TopupOutcome::Pending {
                claim_key,
                transaction,
                network,
                payer,
            } => {
                let (effective_sid, set_sid_cookie) = ensure_sid_cookie(core, &sid);
                let now = guardkit_core::now_s();
                core.lock_paywall().upsert_settlement_journal(
                    guardkit_core::paywall::SettlementJournalEntry {
                        claim_key,
                        status: guardkit_core::paywall::SettlementJournalStatus::Pending,
                        intent_hash: topup_intent,
                        resource: guardkit_core::paywall::canonical_resource_url(
                            &cfg.paywall,
                            &topup_path,
                        ),
                        amount_atomic: topup_atomic,
                        asset: Some(cfg.paywall.asset.clone()),
                        payer,
                        network: network.clone(),
                        transaction: transaction.clone(),
                        payment_response_b64: None,
                        cached_result_body: None,
                        cached_result_content_type: None,
                        topup_sid: Some(effective_sid),
                        topup_credits: Some(added),
                        delivered: false,
                        created_s: now,
                        updated_s: now,
                        expires_s: now.saturating_add(86_400),
                    },
                );
                let persist_info =
                    super::paywall_flow::flush_state_with_status(core, "topup_pending");
                let mut resp = super::paywall_flow::build_pending_settlement_response(
                    &topup_path,
                    transaction.as_deref(),
                    network.as_deref(),
                    Some(persist_info),
                );
                if let Some(ck) = set_sid_cookie {
                    if let Ok(hv) = hyper::header::HeaderValue::from_str(&ck) {
                        resp.headers_mut().append(header::SET_COOKIE, hv);
                    }
                }
                return Some(resp);
            }
            TopupOutcome::Uncertain { claim_key } => {
                let now = guardkit_core::now_s();
                core.lock_paywall().upsert_settlement_journal(
                    guardkit_core::paywall::SettlementJournalEntry {
                        claim_key,
                        status: guardkit_core::paywall::SettlementJournalStatus::Uncertain,
                        intent_hash: topup_intent,
                        resource: guardkit_core::paywall::canonical_resource_url(
                            &cfg.paywall,
                            &topup_path,
                        ),
                        amount_atomic: topup_atomic,
                        asset: Some(cfg.paywall.asset.clone()),
                        payer: None,
                        network: Some(guardkit_core::paywall::canonical_x402_network(
                            &cfg.paywall.network,
                        )),
                        transaction: None,
                        payment_response_b64: None,
                        cached_result_body: None,
                        cached_result_content_type: None,
                        topup_sid: None,
                        topup_credits: Some(added),
                        delivered: false,
                        created_s: now,
                        updated_s: now,
                        expires_s: now.saturating_add(86_400),
                    },
                );
                let persist_info =
                    super::paywall_flow::flush_state_with_status(core, "topup_uncertain");
                return Some(super::paywall_flow::build_uncertain_settlement_response(
                    &topup_path,
                    Some(persist_info),
                ));
            }
            TopupOutcome::Rejected(reason) => {
                return Some(super::paywall_flow::build_topup_402_or_500(
                    &cfg.paywall,
                    &topup_path,
                    reason,
                ));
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
