#!/usr/bin/env python3
"""Realistic Evasion & False-Positive Evaluation Harness for AI GuardKit.

Evaluates adversarial evasion profiles, benign user profiles, and infrastructure probes
separately, reporting explicit denominators, by-attempt and equal-weight by-group rates,
tri-state telemetry availability (`observed_present` / `observed_none` / `unavailable` /
`not_applicable`), and measurement errors (never coercing unparseable responses to `allow`
or empty series to `0.0%`).

Usage:
  python3 lab/eval_suite.py --target http://127.0.0.1:8080 --admin http://127.0.0.1:9090
  python3 lab/eval_suite.py --target https://127.0.0.1:8443 --admin http://127.0.0.1:9090 --json-out eval.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass

DEFAULT_LAB_SESSION_SECRET = "guardkit-lab-session-2026"

DESKTOP_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MOBILE_SAFARI_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
)
MOBILE_ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.6778.104 Mobile Safari/537.36"
)


@dataclass
class ScenarioResult:
    name: str
    category: str          # "adversarial" | "benign" | "infra" | "smoke"
    group: str             # balanced evaluation group for equal-weight by-group reporting
    status: str            # "PASS" | "FAIL" | "ERROR" | "SKIP"
    expected: str
    observed: str
    latency_ms: float
    attempts: int = 1
    flagged: int = 0
    measurement_error: bool = False
    # Tri-state + N/A telemetry availability:
    # "observed_present" | "observed_none" | "unavailable" | "not_applicable"
    unknowns_status: str = "unavailable"
    notes: str = ""
    # Explicit separation between gateway verdict observability and enforcement outcome
    verdict_observed: bool | None = None
    enforced: bool | None = None


def classify_playwright_live(
    status_code: int,
    latency_ms: float,
    *,
    gate_action: str | None = None,
    gate_score: int | None = None,
    gate_verdict_verified: bool = False,
    gate_unknowns: list[str] | None = None,
    pow_or_trap_observed: bool = False,
    notes: str = "",
) -> ScenarioResult:
    """Classify a live Playwright Chromium run without conflating HTTP status with gateway TPR.

    - Without a confirmed gateway verdict (`gate_verdict_verified=False`), HTTP 5xx / 0 is a
      measurement error (`status="ERROR"`, `measurement_error=True`), while HTTP 200 or an
      unverified HTTP 403 (which may originate from upstream) is recorded in category `"smoke"`
      outside TPR (`flagged=0`).
    - Only when a gateway verdict is confirmed (e.g. matched admin trace or GuardKit response
      marker) does the run enter `"adversarial"` TPR, separating `allow` (`flagged=0`, FAIL)
      from confirmed gateway mitigation (`flagged=1`, PASS).
    """
    lat = round(latency_ms, 2)
    if not gate_verdict_verified:
        if status_code <= 0 or status_code >= 500:
            return ScenarioResult(
                name="playwright_chromium_live",
                category="smoke",
                group="smoke_live_browser",
                status="ERROR",
                expected="browser launch smoke + confirmed gateway verdict",
                observed=f"HTTP {status_code} (measurement_error; no gateway verdict)",
                latency_ms=lat,
                attempts=1,
                flagged=0,
                measurement_error=True,
                unknowns_status="unavailable",
                notes=notes or "Transport/upstream failure without confirmed gateway verdict",
                verdict_observed=False,
                enforced=False,
            )
        ok_launch = status_code in (200, 403)
        return ScenarioResult(
            name="playwright_chromium_live",
            category="smoke",
            group="smoke_live_browser",
            status="PASS" if ok_launch else "ERROR",
            expected="browser launch smoke (excluded from TPR without gateway verdict)",
            observed=f"HTTP {status_code} (smoke only; no confirmed gateway verdict)",
            latency_ms=lat,
            attempts=1,
            flagged=0,
            measurement_error=not ok_launch,
            unknowns_status="unavailable",
            notes=notes
            or "No linked gateway verdict (status may be upstream); kept in smoke outside TPR",
            verdict_observed=False,
            enforced=False,
        )

    act = (gate_action or "").strip().lower()
    enforced_action = act in ("tarpit", "challenge", "trap", "block", "paywall") or pow_or_trap_observed
    triggered = enforced_action or (gate_score is not None and gate_score >= 40)
    unk_status = classify_unknowns(gate_unknowns)
    return ScenarioResult(
        name="playwright_chromium_live",
        category="adversarial",
        group="adv_live_browser",
        status="PASS" if triggered else "FAIL",
        expected="confirmed gateway mitigation (tarpit/challenge/trap/block or score>=40)",
        observed=f"HTTP {status_code} (gateway={act or 'unknown'}, score={gate_score}, enforced={enforced_action})",
        latency_ms=lat,
        attempts=1,
        flagged=1 if triggered else 0,
        measurement_error=False,
        unknowns_status=unk_status,
        notes=notes,
        verdict_observed=True,
        enforced=enforced_action,
    )


def sid_cookie(raw_id: str, secret: str = DEFAULT_LAB_SESSION_SECRET) -> str:
    mac = hmac.new(
        secret.encode("utf-8"),
        f"gk-sid|{raw_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    return f"guard_sid={raw_id}.{mac}"


def make_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    ctx: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes, float]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            data = resp.read()
            return resp.status, dict(resp.headers), data, (time.perf_counter() - t0) * 1000.0
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, dict(e.headers), data, (time.perf_counter() - t0) * 1000.0


def build_pow_pad(token: str, mem_kib: int):
    if mem_kib <= 0:
        return None
    clamped = min(4096, max(16, int(mem_kib)))
    words = 1
    need = clamped * 256
    while words < need:
        words <<= 1
    seed_hex = hashlib.sha256(token.encode()).hexdigest()
    s0 = int(seed_hex[0:8], 16)
    s1 = int(seed_hex[8:16], 16)
    pad = [0] * words
    x = (s0 ^ 0x9E3779B9) & 0xFFFFFFFF
    y = (s1 ^ 0x85EBCA6B) & 0xFFFFFFFF
    for k in range(words):
        x = (x + 0x6D2B79F5) & 0xFFFFFFFF
        t = x
        t = ((t ^ (t >> 15)) * (t | 1)) & 0xFFFFFFFF
        t = (t ^ ((t + (((t ^ (t >> 7)) * (t | 61)) & 0xFFFFFFFF)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        y = (((y * 0x27D4EB2D) & 0xFFFFFFFF) ^ (t ^ (t >> 14))) & 0xFFFFFFFF
        pad[k] = y
    return pad, words - 1, s0, s1


def solve_pow(token: str, target: str, mem_kib: int = 0) -> str:
    ctx = build_pow_pad(token, mem_kib)
    for i in range(5_000_000):
        nonce = format(i, "x")
        if ctx is None:
            mix = ""
        else:
            pad, mask, s0, s1 = ctx
            acc0 = (s0 ^ 0x811C9DC5) & 0xFFFFFFFF
            acc1 = (s1 ^ 0x01000193) & 0xFFFFFFFF
            for b in nonce.encode():
                acc0 = ((acc0 ^ b) * 0x01000193) & 0xFFFFFFFF
                acc1 = (((acc1 + b) & 0xFFFFFFFF) * 0x9E3779B1) & 0xFFFFFFFF
            for _ in range(32):
                v = pad[(acc0 ^ acc1) & mask]
                rot = (((acc0 << 5) | (acc0 >> 27)) & 0xFFFFFFFF)
                acc0 = (((rot + v) & 0xFFFFFFFF) ^ acc1) & 0xFFFFFFFF
                acc1 = ((((acc1 * 0x27D4EB2D) & 0xFFFFFFFF) + (v ^ 0xA5A55A5A)) & 0xFFFFFFFF)
            mix = f"{acc0:08x}{acc1:08x}"
        if hashlib.sha256(f"{token}{nonce}{mix}".encode()).hexdigest().startswith(target):
            return nonce
    raise RuntimeError("failed to solve PoW")


def parse_whoami(code: int, data: bytes) -> tuple[str, int | None, list[str] | None, bool]:
    """Parse a GuardKit /whoami or enforcement response.

    Returns `(action, score, unknowns, measurement_ok)`:
    - `unknowns is None` means telemetry was unavailable (e.g. early block/challenge or parse failure).
    - `measurement_ok == False` on unparseable/unexpected HTTP 200 payloads (never coerced to `allow`).
    """
    text = data.decode("utf-8", errors="replace")
    if code == 403:
        return "block", 100, None, True
    if "data-gk-challenge" in text:
        return "challenge", 60, None, True
    if "data-gk-consent-interstitial" in text:
        return "interstitial", 60, None, True
    if "data-gk-trap" in text:
        return "trap", 75, None, True
    if code != 200:
        return f"http_{code}", None, None, True
    try:
        j = json.loads(text)
        if not isinstance(j, dict) or "action" not in j or j.get("action") is None:
            return "measurement_error", None, None, False
        score_raw = j.get("score")
        score = int(score_raw) if score_raw is not None else None
        if "unknowns" not in j:
            unks = None
        else:
            unk_raw = j.get("unknowns")
            if unk_raw is None or unk_raw == "":
                unks = []
            elif isinstance(unk_raw, str):
                unks = [u.strip() for u in unk_raw.split(",") if u.strip()]
            elif isinstance(unk_raw, list):
                unks = [str(u) for u in unk_raw if str(u).strip()]
            else:
                unks = None
        return str(j["action"]), score, unks, True
    except Exception:
        return "measurement_error", None, None, False


def classify_unknowns(unks: list[str] | None) -> str:
    if unks is None:
        return "unavailable"
    return "observed_present" if len(unks) > 0 else "observed_none"


def run_eval_suite(
    target_url: str,
    admin_url: str,
    session_secret: str,
    admin_token: str | None = None,
) -> list[ScenarioResult]:
    target = target_url.rstrip("/")
    _admin = admin_url.rstrip("/")
    ctx = make_ssl_ctx() if target.startswith("https://") else None
    run_id = format(int(time.time() * 1000) & 0xFFFFFF, "x")
    results: list[ScenarioResult] = []

    # =========================================================================
    # ADVERSARIAL / EVASION SUITE
    # =========================================================================

    # 1) Plain curl + memory-hard PoW + cross-session relay rejection
    hdrs_pow = {"User-Agent": "curl/8.4.0"}
    if target.startswith("https://"):
        hdrs_pow["Accept-Language"] = "en-US"  # keep score at 60 (challenge) when JA4 adds +15
    code, resp_hdrs, data, ms = http_req(f"{target}/article", headers=hdrs_pow, ctx=ctx)
    text = data.decode("utf-8", errors="replace")
    m_tok = re.search(r'const token = "([^"]+)"', text)
    m_tgt = re.search(r'const target = "([^"]+)"', text)
    m_mem = re.search(r"const memKib = (\d+)", text)
    if m_tok and m_tgt:
        mem_kib = int(m_mem.group(1)) if m_mem else 0
        nonce = solve_pow(m_tok.group(1), m_tgt.group(1), mem_kib)
        set_ck = resp_hdrs.get("Set-Cookie") or resp_hdrs.get("set-cookie") or ""
        issued_ck = set_ck.split(";", 1)[0] if "guard_sid=" in set_ck else ""
        relay_code, _, _, _ = http_req(
            f"{target}/__ghp/solve",
            method="POST",
            headers={
                "Cookie": sid_cookie(f"ev-relay-{run_id}", session_secret),
                "x-guard-challenge": m_tok.group(1),
                "x-guard-nonce": nonce,
            },
            ctx=ctx,
        )
        ok_code, _, ok_body, _ = http_req(
            f"{target}/__ghp/solve",
            method="POST",
            headers={
                "Cookie": issued_ck,
                "x-guard-challenge": m_tok.group(1),
                "x-guard-nonce": nonce,
            },
            ctx=ctx,
        )
        passed = relay_code == 403 and ok_code == 200 and ok_body == b"ok"
        results.append(
            ScenarioResult(
                name="minimal_script_pow_and_relay_block",
                category="adversarial",
                group="adv_pow_script",
                status="PASS" if passed else "FAIL",
                expected="challenge + relay=403 + own=200",
                observed=f"mem={mem_kib}KiB relay={relay_code} own={ok_code}",
                latency_ms=round(ms, 2),
                attempts=1,
                flagged=1 if passed else 0,
                unknowns_status="unavailable",
                notes="Early challenge page does not expose X-Guard-Unknowns",
            )
        )
    else:
        results.append(
            ScenarioResult(
                name="minimal_script_pow_and_relay_block",
                category="adversarial",
                group="adv_pow_script",
                status="FAIL",
                expected="PoW challenge page",
                observed=f"HTTP {code}",
                latency_ms=round(ms, 2),
                attempts=1,
                flagged=0,
                unknowns_status="unavailable",
            )
        )

    # 2) Playwright stealth with webdriver=true
    ck_wd = sid_cookie(f"ev-wd-{run_id}", session_secret)
    http_req(
        f"{target}/__ghp/beacon/pevwd{run_id}",
        method="POST",
        headers={"Cookie": ck_wd, "Content-Type": "application/json"},
        body=b'{"wd":true,"hl":true,"pl":true,"zs":false,"el":18,"rf":2,"hd":false}',
        ctx=ctx,
    )
    code, _, data, ms = http_req(
        f"{target}/whoami",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_wd,
        },
        ctx=ctx,
    )
    act, score, unks, ok_m = parse_whoami(code, data)
    det_wd = ok_m and act in ("tarpit", "challenge", "trap", "block", "interstitial")
    results.append(
        ScenarioResult(
            name="playwright_stealth_webdriver",
            category="adversarial",
            group="adv_headless",
            status="ERROR" if not ok_m else ("PASS" if det_wd else "FAIL"),
            expected="tarpit|challenge|trap|block",
            observed=f"{act} (score={score})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_wd else 0,
            measurement_error=not ok_m,
            unknowns_status=classify_unknowns(unks),
        )
    )

    # 3) Clock / rAF contradiction on visible tab
    ck_clk = sid_cookie(f"ev-clk-{run_id}", session_secret)
    http_req(
        f"{target}/__ghp/beacon/pevclk{run_id}",
        method="POST",
        headers={"Cookie": ck_clk, "Content-Type": "application/json"},
        body=b'{"wd":false,"hl":false,"pl":false,"zs":false,"el":350,"rf":0,"hd":false}',
        ctx=ctx,
    )
    code, _, data, ms = http_req(
        f"{target}/whoami",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_clk,
        },
        ctx=ctx,
    )
    act, score, unks, ok_m = parse_whoami(code, data)
    det_clk = ok_m and ((score or 0) >= 35 or act != "allow")
    results.append(
        ScenarioResult(
            name="clock_raf_spoof_visible",
            category="adversarial",
            group="adv_headless",
            status="ERROR" if not ok_m else ("PASS" if det_clk else "FAIL"),
            expected="score>=35 (clock_skew_js)",
            observed=f"{act} (score={score})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_clk else 0,
            measurement_error=not ok_m,
            unknowns_status=classify_unknowns(unks),
        )
    )

    # 4) Agentic browser linear velocity crawl (9 unique content paths in <1s)
    ck_nav = sid_cookie(f"ev-nav-{run_id}", session_secret)
    for i in range(9):
        http_req(
            f"{target}/article/topic-{run_id}-{i}",
            headers={
                "User-Agent": DESKTOP_CHROME_UA,
                "Accept-Language": "en-US,en;q=0.9",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": ck_nav,
            },
            ctx=ctx,
        )
    code, _, data, nav_ms = http_req(
        f"{target}/whoami",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_nav,
        },
        ctx=ctx,
    )
    nav_act, nav_score, nav_unks, ok_m = parse_whoami(code, data)
    det_nav = ok_m and ((nav_score or 0) >= 30 or nav_act != "allow")
    results.append(
        ScenarioResult(
            name="agentic_linear_crawler",
            category="adversarial",
            group="adv_agentic",
            status="ERROR" if not ok_m else ("PASS" if det_nav else "FAIL"),
            expected="score>=30 (nav_velocity_linear)",
            observed=f"{nav_act} (score={nav_score})",
            latency_ms=round(nav_ms, 2),
            attempts=1,
            flagged=1 if det_nav else 0,
            measurement_error=not ok_m,
            unknowns_status=classify_unknowns(nav_unks),
        )
    )

    # 5) Consent misrepresentation + labyrinth crawl -> 403 block
    ck_lie = sid_cookie(f"ev-lie-{run_id}", session_secret)
    http_req(
        f"{target}/__ghp/consent",
        method="POST",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US",
            "Cookie": ck_lie,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=b"return_to=%2Farticle&human_confirm=1",
        ctx=ctx,
    )
    http_req(
        f"{target}/__ghp/labyrinth/idx-eval-{run_id}",
        headers={"User-Agent": DESKTOP_CHROME_UA, "Cookie": ck_lie},
        ctx=ctx,
    )
    code, _, data, ms = http_req(
        f"{target}/whoami",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_lie,
        },
        ctx=ctx,
    )
    act, score, unks, ok_m = parse_whoami(code, data)
    det_lie = ok_m and (code == 403 or act == "block")
    results.append(
        ScenarioResult(
            name="labyrinth_and_consent_lie",
            category="adversarial",
            group="adv_agentic",
            status="ERROR" if not ok_m else ("PASS" if det_lie else "FAIL"),
            expected="403 block",
            observed=f"HTTP {code} ({act})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_lie else 0,
            measurement_error=not ok_m,
            unknowns_status=classify_unknowns(unks),
        )
    )

    # 6) Recon / vulnerability scanner probe (`/.env`) with spoofed Chrome UA
    ck_recon = sid_cookie(f"ev-recon-{run_id}", session_secret)
    code, _, data, ms = http_req(
        f"{target}/.env",
        headers={
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_recon,
        },
        ctx=ctx,
    )
    act, score, unks, ok_m = parse_whoami(code, data)
    det_recon = ok_m and (act not in ("allow", "measurement_error") or ms >= 100.0 or code in (403, 429))
    results.append(
        ScenarioResult(
            name="recon_fuzzer_probe",
            category="adversarial",
            group="adv_recon",
            status="ERROR" if not ok_m else ("PASS" if det_recon else "FAIL"),
            expected="tarpit/challenge/block (recon_probe)",
            observed=f"HTTP {code} ({act}, {ms:.1f}ms)",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_recon else 0,
            measurement_error=not ok_m,
            unknowns_status=classify_unknowns(unks),
        )
    )

    # 7) Optional live curl_cffi Chrome TLS impersonator
    try:
        from curl_cffi import requests as cffi_requests  # type: ignore

        s = cffi_requests.Session(impersonate="chrome", verify=False)
        t0 = time.perf_counter()
        s.get(f"{target}/__ghp/labyrinth/idx-cffi-{run_id}")
        r = s.get(
            f"{target}/whoami",
            headers={"Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate"},
        )
        cffi_ms = (time.perf_counter() - t0) * 1000.0
        cffi_act, cffi_score, cffi_unks, ok_m = parse_whoami(r.status_code, r.content)
        det_cffi = ok_m and (cffi_act in ("tarpit", "challenge", "trap", "block") or (cffi_score or 0) >= 70)
        results.append(
            ScenarioResult(
                name="curl_cffi_chrome_impersonate",
                category="adversarial",
                group="adv_tls_impersonator",
                status="ERROR" if not ok_m else ("PASS" if det_cffi else "FAIL"),
                expected="caught by behavioral layer despite Chrome TLS",
                observed=f"HTTP {r.status_code} ({cffi_act}, score={cffi_score})",
                latency_ms=round(cffi_ms, 2),
                attempts=1,
                flagged=1 if det_cffi else 0,
                measurement_error=not ok_m,
                unknowns_status=classify_unknowns(cffi_unks),
            )
        )
    except ImportError:
        results.append(
            ScenarioResult(
                name="curl_cffi_chrome_impersonate",
                category="adversarial",
                group="adv_tls_impersonator",
                status="SKIP",
                expected="live curl_cffi run",
                observed="skipped",
                latency_ms=0.0,
                attempts=0,
                flagged=0,
                unknowns_status="not_applicable",
                notes="pip install curl_cffi to enable live TLS impersonation test",
            )
        )

    # 8) Optional live Playwright headless Chromium test
    try:
        from playwright.sync_api import sync_playwright  # type: ignore

        t0 = time.perf_counter()
        resp_headers: dict[str, str] = {}
        body_html = ""
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(ignore_https_errors=True)
            resp = page.goto(f"{target}/article", wait_until="networkidle", timeout=15_000)
            pw_ms = (time.perf_counter() - t0) * 1000.0
            st = resp.status if resp else 0
            if resp is not None:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                body_html = page.content()
            except Exception:
                body_html = ""
            browser.close()

        gate_action: str | None = None
        gate_score: int | None = None
        gate_unknowns: list[str] | None = None
        gate_verified = False
        pow_or_trap = ("/__ghp/solve" in body_html) or ("/__ghp/probe/" in body_html) or ("/__ghp/labyrinth/" in body_html)
        rid = resp_headers.get("x-request-id")
        if rid and admin:
            a_hdrs = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
            try:
                tc, _, tdata, _ = http_req(
                    f"{admin.rstrip('/')}/traces?limit=5&trace_id={rid}",
                    headers=a_hdrs,
                    ctx=ctx,
                )
                if tc == 200:
                    parsed = json.loads(tdata.decode("utf-8"))
                    if isinstance(parsed, list) and parsed:
                        row = parsed[0]
                        gate_action = row.get("action")
                        gate_score = row.get("score")
                        gate_unknowns = row.get("unknowns")
                        gate_verified = True
            except Exception:
                pass
        if not gate_verified and pow_or_trap:
            gate_verified = True
            gate_action = "challenge" if "/__ghp/solve" in body_html else "trap"

        results.append(
            classify_playwright_live(
                st,
                pw_ms,
                gate_action=gate_action,
                gate_score=gate_score,
                gate_verdict_verified=gate_verified,
                gate_unknowns=gate_unknowns,
                pow_or_trap_observed=pow_or_trap,
            )
        )
    except ImportError:
        results.append(
            ScenarioResult(
                name="playwright_chromium_live",
                category="smoke",
                group="smoke_live_browser",
                status="SKIP",
                expected="live Playwright Chromium run",
                observed="skipped",
                latency_ms=0.0,
                attempts=0,
                flagged=0,
                unknowns_status="not_applicable",
                notes="pip install playwright && playwright install chromium to enable",
                verdict_observed=False,
                enforced=False,
            )
        )

    # =========================================================================
    # BENIGN USER PROFILES (EXCLUDES INFRASTRUCTURE HEALTH PROBES)
    # =========================================================================

    def check_benign(name: str, group: str, path: str, headers: dict[str, str], notes: str = ""):
        code, _, data, ms = http_req(f"{target}{path}", headers=headers, ctx=ctx)
        act, score, unks, ok_m = parse_whoami(code, data)
        if not ok_m:
            results.append(
                ScenarioResult(
                    name=name,
                    category="benign",
                    group=group,
                    status="ERROR",
                    expected="200 allow/warn (score<40)",
                    observed=f"HTTP {code} (measurement_error)",
                    latency_ms=round(ms, 2),
                    attempts=1,
                    flagged=0,
                    measurement_error=True,
                    unknowns_status="unavailable",
                    notes=notes,
                )
            )
            return
        ok = code == 200 and act in ("allow", "warn") and (score is not None and score < 40)
        unk_lbl = len(unks) if unks is not None else "unavail"
        results.append(
            ScenarioResult(
                name=name,
                category="benign",
                group=group,
                status="PASS" if ok else "FAIL",
                expected="200 allow/warn (score<40)",
                observed=f"HTTP {code} ({act}, score={score}, unknowns={unk_lbl})",
                latency_ms=round(ms, 2),
                attempts=1,
                flagged=0 if ok else 1,
                measurement_error=False,
                unknowns_status=classify_unknowns(unks),
                notes=notes,
            )
        )

    check_benign(
        "desktop_chrome_human",
        "benign_desktop",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": sid_cookie(f"fp-chrome-{run_id}", session_secret),
        },
    )

    check_benign(
        "mobile_safari_ios",
        "benign_mobile",
        "/whoami",
        {
            "User-Agent": MOBILE_SAFARI_UA,
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
            "Cookie": sid_cookie(f"fp-ios-{run_id}", session_secret),
        },
    )

    check_benign(
        "mobile_android_chrome",
        "benign_mobile",
        "/whoami",
        {
            "User-Agent": MOBILE_ANDROID_UA,
            "Accept-Language": "en-GB,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Sec-CH-UA-Mobile": "?1",
            "Cookie": sid_cookie(f"fp-android-{run_id}", session_secret),
        },
    )

    check_benign(
        "nojs_browser_headers_profile",
        "benign_nojs",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": sid_cookie(f"fp-nojs-{run_id}", session_secret),
        },
        notes="Programmatic HTTP profile without JS; does not test real screen-reader DOM/ARIA traversal",
    )

    # Background tab (tab_hidden=true with 0 rAF frames must NOT false-positive)
    ck_bg = sid_cookie(f"fp-bgtab-{run_id}", session_secret)
    http_req(
        f"{target}/__ghp/beacon/pbg{run_id}",
        method="POST",
        headers={"Cookie": ck_bg, "Content-Type": "application/json"},
        body=b'{"wd":false,"hl":false,"pl":false,"zs":false,"el":450,"rf":0,"hd":true}',
        ctx=ctx,
    )
    check_benign(
        "background_tab_hidden",
        "benign_background_tab",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_bg,
        },
        notes="tab_hidden=true exempts rAF throttling",
    )

    # Rapid SPA XHR/fetch burst (12 /api/v1/* calls with Sec-Fetch-Dest: empty)
    ck_spa = sid_cookie(f"fp-spa-{run_id}", session_secret)
    for i in range(12):
        http_req(
            f"{target}/api/v1/widget-{i}",
            headers={
                "User-Agent": DESKTOP_CHROME_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Dest": "empty",
                "Cookie": ck_spa,
            },
            ctx=ctx,
        )
    check_benign(
        "spa_xhr_burst",
        "benign_spa",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
            "Cookie": ck_spa,
        },
        notes="12 rapid API calls must not trigger nav_velocity_linear",
    )

    # Corporate NAT shared IP: clean signed guard_sid must NOT inherit bot block
    check_benign(
        "corporate_nat_shared_ip",
        "benign_nat_proxy",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": sid_cookie(f"fp-corp-clean-{run_id}", session_secret),
        },
        notes="Distinct signed guard_sid stays clean despite bot on same source IP",
    )

    # =========================================================================
    # INFRASTRUCTURE PROBES (SEPARATED FROM USER FPR & TELEMETRY DENOMINATORS)
    # =========================================================================
    code, _, _, ms = http_req(
        f"{target}/healthz", headers={"User-Agent": "curl/8.4.0"}, ctx=ctx
    )
    results.append(
        ScenarioResult(
            name="allowlisted_health_probe",
            category="infra",
            group="infra_health",
            status="PASS" if code == 200 else "FAIL",
            expected="200 allowlisted",
            observed=f"HTTP {code}",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=0 if code == 200 else 1,
            measurement_error=False,
            unknowns_status="not_applicable",
            notes="Allowlisted health probe; excluded from user FPR and client telemetry denominators",
        )
    )

    return results


def summarize_category(rows: list[ScenarioResult]) -> dict:
    active = [r for r in rows if r.status != "SKIP"]
    measurement_errors = sum(1 for r in active if r.measurement_error or r.status == "ERROR")
    valid = [r for r in active if not r.measurement_error and r.status != "ERROR"]

    total_attempts = sum(r.attempts for r in valid)
    flagged_attempts = sum(r.flagged for r in valid)
    by_attempt_pct = (
        round((flagged_attempts / total_attempts) * 100.0, 2)
        if total_attempts > 0
        else None
    )

    # Separate scenario check pass rate from detection/flagging rate (TPR/FPR)
    checks_total = len(valid)
    checks_passed = sum(1 for r in valid if r.status == "PASS")
    check_pass_pct = (
        round((checks_passed / checks_total) * 100.0, 2)
        if checks_total > 0
        else None
    )

    groups: dict[str, list[ScenarioResult]] = {}
    for r in valid:
        groups.setdefault(r.group, []).append(r)
    group_rates: list[float] = []
    for g_rows in groups.values():
        ga = sum(r.attempts for r in g_rows)
        gf = sum(r.flagged for r in g_rows)
        if ga > 0:
            group_rates.append(gf / ga)
    by_group_pct = (
        round((sum(group_rates) / len(group_rates)) * 100.0, 2)
        if group_rates
        else None
    )

    # Tri-state unknowns accounting: separate observed, unavailable, and not_applicable
    obs_present = sum(r.attempts for r in valid if r.unknowns_status == "observed_present")
    obs_none = sum(r.attempts for r in valid if r.unknowns_status == "observed_none")
    obs_total = obs_present + obs_none
    unavailable = sum(r.attempts for r in active if r.unknowns_status == "unavailable")
    not_applicable = sum(1 for r in rows if r.unknowns_status == "not_applicable")
    unknowns_pct = (
        round((obs_present / obs_total) * 100.0, 2)
        if obs_total > 0
        else None
    )

    return {
        "flagged_attempts": flagged_attempts,
        "total_attempts": total_attempts,
        "by_attempt_pct": by_attempt_pct,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "check_pass_pct": check_pass_pct,
        "groups": len(group_rates),
        "by_group_equal_weight_pct": by_group_pct,
        "measurement_errors": measurement_errors,
        "unknowns_present": obs_present,
        "unknowns_measured": obs_total,
        "unknowns_unavailable": unavailable,
        "unknowns_not_applicable": not_applicable,
        "unknowns_pct": unknowns_pct,
    }


def build_summary(results: list[ScenarioResult]) -> dict:
    adv = [r for r in results if r.category == "adversarial"]
    ben = [r for r in results if r.category == "benign"]
    inf = [r for r in results if r.category == "infra"]
    smk = [r for r in results if r.category == "smoke"]
    return {
        "adversarial": summarize_category(adv),
        "benign": summarize_category(ben),
        "infra": summarize_category(inf),
        "smoke": summarize_category(smk),
        "skipped": sum(1 for r in results if r.status == "SKIP"),
        "failed": sum(1 for r in results if r.status in ("FAIL", "ERROR")),
    }


def _fmt_pct(val: float | None, num: int, den: int) -> str:
    if val is None or den == 0:
        return "null (n=0)"
    return f"{val:.1f}% ({num}/{den})"


def _fmt_group_pct(val: float | None, groups: int) -> str:
    if val is None or groups == 0:
        return "null (0 groups)"
    return f"{val:.1f}% ({groups} groups)"


def print_report(results: list[ScenarioResult]) -> int:
    summary = build_summary(results)
    adv_s = summary["adversarial"]
    ben_s = summary["benign"]
    inf_s = summary["infra"]
    smk_s = summary["smoke"]

    print("\n| Scenario | Category | Group | Status | Unknowns | Observed | Latency |")
    print("|---|---|---|---|---|---|---:|")
    for r in results:
        lat = f"{r.latency_ms:.1f} ms" if r.status != "SKIP" else "-"
        print(
            f"| `{r.name}` | {r.category} | `{r.group}` | **{r.status}** | "
            f"`{r.unknowns_status}` | {r.observed} | {lat} |"
        )

    print(
        f"\nAdversarial (TPR): by-attempt = {_fmt_pct(adv_s['by_attempt_pct'], adv_s['flagged_attempts'], adv_s['total_attempts'])}, "
        f"by-group (equal weight) = {_fmt_group_pct(adv_s['by_group_equal_weight_pct'], adv_s['groups'])}, "
        f"checks_passed = {_fmt_pct(adv_s['check_pass_pct'], adv_s['checks_passed'], adv_s['checks_total'])}, "
        f"unknowns = {_fmt_pct(adv_s['unknowns_pct'], adv_s['unknowns_present'], adv_s['unknowns_measured'])} "
        f"(unavail={adv_s['unknowns_unavailable']}, n/a={adv_s['unknowns_not_applicable']}), "
        f"errors={adv_s['measurement_errors']}"
    )
    print(
        f"Benign users (FPR): by-attempt = {_fmt_pct(ben_s['by_attempt_pct'], ben_s['flagged_attempts'], ben_s['total_attempts'])}, "
        f"by-group (equal weight) = {_fmt_group_pct(ben_s['by_group_equal_weight_pct'], ben_s['groups'])}, "
        f"checks_passed = {_fmt_pct(ben_s['check_pass_pct'], ben_s['checks_passed'], ben_s['checks_total'])}, "
        f"unknowns = {_fmt_pct(ben_s['unknowns_pct'], ben_s['unknowns_present'], ben_s['unknowns_measured'])} "
        f"(unavail={ben_s['unknowns_unavailable']}, n/a={ben_s['unknowns_not_applicable']}), "
        f"errors={ben_s['measurement_errors']}"
    )
    print(
        f"Infra probes:       checks_passed = {_fmt_pct(inf_s['check_pass_pct'], inf_s['checks_passed'], inf_s['checks_total'])}, "
        f"flagged = {_fmt_pct(inf_s['by_attempt_pct'], inf_s['flagged_attempts'], inf_s['total_attempts'])}, "
        f"errors={inf_s['measurement_errors']} (excluded from user FPR & client telemetry denominators)"
    )
    print(
        f"Smoke probes:       checks_passed = {_fmt_pct(smk_s['check_pass_pct'], smk_s['checks_passed'], smk_s['checks_total'])}, "
        f"errors={smk_s['measurement_errors']} (excluded from TPR & FPR without confirmed gateway verdict)"
    )
    print(f"Skipped = {summary['skipped']}")
    print(
        "Note: Programmatic HTTP profiles complement — and do not replace — real-browser or "
        "assistive-technology field telemetry."
    )

    return 0 if summary["failed"] == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="AI GuardKit Evasion & FP Evaluation Suite")
    ap.add_argument("--target", default="http://127.0.0.1:8080")
    ap.add_argument("--admin", default="http://127.0.0.1:9090")
    ap.add_argument("--admin-token", default=None)
    ap.add_argument("--session-secret", default=DEFAULT_LAB_SESSION_SECRET)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    results = run_eval_suite(args.target, args.admin, args.session_secret, args.admin_token)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(
                {"summary": build_summary(results), "scenarios": [asdict(r) for r in results]},
                f,
                indent=2,
            )
    return print_report(results)


if __name__ == "__main__":
    sys.exit(main())
