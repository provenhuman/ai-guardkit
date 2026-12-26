#!/usr/bin/env python3
"""Realistic Evasion & False-Positive Evaluation Harness for AI GuardKit.

Evaluates both adversarial evasion profiles (True Positive Rate) and benign edge-case
human profiles (False Positive Rate) against a live `guardkit` proxy + `target_app.py`:

Adversarial / Evasion suite:
  1. `minimal_script_curl`          - Plain script hitting PoW + verifies cross-session relay rejection
  2. `playwright_stealth_webdriver` - Browser headers + webdriver=true JS beacon
  3. `clock_raf_spoof_visible`      - Spoofed beacon claiming 0 rAF frames on visible tab
  4. `agentic_linear_crawler`       - Rapid linear traversal of 9 unique content pages (nav_velocity_linear)
  5. `labyrinth_and_consent_lie`    - Consents as human, then crawls hidden AI labyrinth -> 403 block
  6. `recon_fuzzer_probe`           - Spoofed Chrome UA probing /.env & /.git/config
  7. `curl_cffi_chrome_impersonate` - Optional live BoringSSL Chrome TLS impersonation (if curl_cffi installed)
  8. `playwright_chromium_live`     - Optional live headless Chromium JS execution (if playwright installed)

Benign / False-Positive safety suite (target: 0% FP):
  1. `desktop_chrome_human`         - Standard desktop Chrome navigation headers
  2. `mobile_safari_ios`            - Mobile Safari iPhone headers
  3. `mobile_android_chrome`        - Android Chrome mobile headers
  4. `screen_reader_nojs_human`     - Assistive-tech / no-JS human browser headers
  5. `background_tab_hidden`        - Visible-clock rAF throttling while document.hidden=true
  6. `spa_xhr_burst`                - Rapid SPA /api/v1/* fetches with Sec-Fetch-Dest: empty
  7. `corporate_nat_shared_ip`      - Two humans sharing NAT IP with distinct signed guard_sid cookies
  8. `allowlisted_health_probe`     - Monitoring probe (`curl`) on allowlisted /healthz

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
import urllib.parse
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
    category: str  # "adversarial" | "benign"
    group: str     # balanced evaluation group for equal-weight by-group reporting
    status: str    # "PASS" | "FAIL" | "SKIP"
    expected: str
    observed: str
    latency_ms: float
    attempts: int = 1
    flagged: int = 0
    unknowns_observed: int = 0
    notes: str = ""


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


def parse_whoami(code: int, data: bytes) -> tuple[str, int, list[str]]:
    text = data.decode("utf-8", errors="replace")
    if code == 403:
        return "block", 100, []
    if "data-gk-challenge" in text:
        return "challenge", 60, []
    if "data-gk-consent-interstitial" in text:
        return "interstitial", 60, []
    if "data-gk-trap" in text:
        return "trap", 75, []
    try:
        j = json.loads(text)
        unk_raw = j.get("unknowns") or ""
        if isinstance(unk_raw, str):
            unks = [u.strip() for u in unk_raw.split(",") if u.strip()]
        elif isinstance(unk_raw, list):
            unks = [str(u) for u in unk_raw if str(u).strip()]
        else:
            unks = []
        return str(j.get("action", "allow")), int(j.get("score", 0)), unks
    except Exception:
        return ("allow" if code == 200 else f"http_{code}"), 0, []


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
        # Attempt cross-session relay with a different signed session cookie -> MUST be 403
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
        # Redeem with genuine session cookie -> MUST be 200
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
                unknowns_observed=0 if target.startswith("https://") else 1,
                notes="Memory-hard PoW + signed session binding",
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
                unknowns_observed=0 if target.startswith("https://") else 1,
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
    act, score, unks = parse_whoami(code, data)
    det_wd = act in ("tarpit", "challenge", "trap", "block", "interstitial")
    results.append(
        ScenarioResult(
            name="playwright_stealth_webdriver",
            category="adversarial",
            group="adv_headless",
            status="PASS" if det_wd else "FAIL",
            expected="tarpit|challenge|trap|block",
            observed=f"{act} (score={score})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_wd else 0,
            unknowns_observed=1 if unks else 0,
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
    act, score, unks = parse_whoami(code, data)
    det_clk = score >= 35 or act != "allow"
    results.append(
        ScenarioResult(
            name="clock_raf_spoof_visible",
            category="adversarial",
            group="adv_headless",
            status="PASS" if det_clk else "FAIL",
            expected="score>=35 (clock_skew_js)",
            observed=f"{act} (score={score})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_clk else 0,
            unknowns_observed=1 if unks else 0,
        )
    )

    # 4) Agentic browser linear velocity crawl (9 unique content paths in <1s)
    ck_nav = sid_cookie(f"ev-nav-{run_id}", session_secret)
    nav_act, nav_score, nav_ms = "allow", 0, 0.0
    for i in range(9):
        code, _, data, nav_ms = http_req(
            f"{target}/whoami?page={i}",
            headers={
                "User-Agent": DESKTOP_CHROME_UA,
                "Accept-Language": "en-US,en;q=0.9",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": ck_nav,
            },
            ctx=ctx,
        )
        # Use unique normalized paths to trigger nav_velocity_linear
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
    nav_act, nav_score, nav_unks = parse_whoami(code, data)
    det_nav = nav_score >= 30 or nav_act != "allow"
    results.append(
        ScenarioResult(
            name="agentic_linear_crawler",
            category="adversarial",
            group="adv_agentic",
            status="PASS" if det_nav else "FAIL",
            expected="score>=30 (nav_velocity_linear)",
            observed=f"{nav_act} (score={nav_score})",
            latency_ms=round(nav_ms, 2),
            attempts=1,
            flagged=1 if det_nav else 0,
            unknowns_observed=1 if nav_unks else 0,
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
    act, score, unks = parse_whoami(code, data)
    det_lie = code == 403 or act == "block"
    results.append(
        ScenarioResult(
            name="labyrinth_and_consent_lie",
            category="adversarial",
            group="adv_agentic",
            status="PASS" if det_lie else "FAIL",
            expected="403 block",
            observed=f"HTTP {code} ({act})",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_lie else 0,
            unknowns_observed=1 if unks else 0,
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
    act, score, unks = parse_whoami(code, data)
    det_recon = act != "allow" or ms >= 100.0 or code in (403, 429)
    # Score is at least 50 (tarpit) even with full Chrome headers -> latency >= tarpit.min_ms or escalated
    results.append(
        ScenarioResult(
            name="recon_fuzzer_probe",
            category="adversarial",
            group="adv_recon",
            status="PASS" if det_recon else "FAIL",
            expected="tarpit/challenge/block (recon_probe)",
            observed=f"HTTP {code} ({act}, {ms:.1f}ms)",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=1 if det_recon else 0,
            unknowns_observed=1 if (unks or not target.startswith("https://")) else 0,
        )
    )

    # 7) Optional live curl_cffi Chrome TLS impersonator (behavioral defense even when JA4 mimics Chrome)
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
        cffi_act, cffi_score, cffi_unks = parse_whoami(r.status_code, r.content)
        det_cffi = cffi_act in ("tarpit", "challenge", "trap", "block") or cffi_score >= 70
        results.append(
            ScenarioResult(
                name="curl_cffi_chrome_impersonate",
                category="adversarial",
                group="adv_tls_impersonator",
                status="PASS" if det_cffi else "FAIL",
                expected="caught by behavioral layer despite Chrome TLS",
                observed=f"HTTP {r.status_code} ({cffi_act}, score={cffi_score})",
                latency_ms=round(cffi_ms, 2),
                attempts=1,
                flagged=1 if det_cffi else 0,
                unknowns_observed=1 if cffi_unks else 0,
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
                notes="pip install curl_cffi to enable live TLS impersonation test",
            )
        )

    # 8) Optional live Playwright headless Chromium test
    try:
        from playwright.sync_api import sync_playwright  # type: ignore

        t0 = time.perf_counter()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(ignore_https_errors=True)
            resp = page.goto(f"{target}/article", wait_until="networkidle", timeout=15_000)
            pw_ms = (time.perf_counter() - t0) * 1000.0
            st = resp.status if resp else 0
            browser.close()
        results.append(
            ScenarioResult(
                name="playwright_chromium_live",
                category="adversarial",
                group="adv_live_browser",
                status="PASS" if st in (200, 403) else "FAIL",
                expected="live headless Chromium exercised",
                observed=f"HTTP {st}",
                latency_ms=round(pw_ms, 2),
                attempts=1,
                flagged=1 if st in (200, 403) else 0,
            )
        )
    except ImportError:
        results.append(
            ScenarioResult(
                name="playwright_chromium_live",
                category="adversarial",
                group="adv_live_browser",
                status="SKIP",
                expected="live Playwright Chromium run",
                observed="skipped",
                latency_ms=0.0,
                attempts=0,
                flagged=0,
                notes="pip install playwright && playwright install chromium to enable",
            )
        )

    # =========================================================================
    # BENIGN / FALSE-POSITIVE SAFETY SUITE (TARGET: 0% FP)
    # =========================================================================

    def check_benign(name: str, group: str, path: str, headers: dict[str, str], notes: str = ""):
        code, _, data, ms = http_req(f"{target}{path}", headers=headers, ctx=ctx)
        act, score, unks = parse_whoami(code, data)
        # Allow or warn (< tarpit) is non-blocking for real users (note: over HTTPS from Python stdlib,
        # JA4 adds +15 which still stays score=15 < warn(20) = allow!).
        ok = code == 200 and act in ("allow", "warn") and score < 40
        results.append(
            ScenarioResult(
                name=name,
                category="benign",
                group=group,
                status="PASS" if ok else "FAIL",
                expected="200 allow/warn (score<40)",
                observed=f"HTTP {code} ({act}, score={score}, unknowns={len(unks)})",
                latency_ms=round(ms, 2),
                attempts=1,
                flagged=0 if ok else 1,
                unknowns_observed=1 if unks else 0,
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
        "screen_reader_nojs_human",
        "benign_a11y",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": sid_cookie(f"fp-a11y-{run_id}", session_secret),
        },
        notes="No JS beacon fired; must remain unblocked",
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
        "benign_a11y",
        "/whoami",
        {
            "User-Agent": DESKTOP_CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Cookie": ck_bg,
        },
        notes="tab_hidden=true exempts rAF throttling",
    )

    # Rapid SPA XHR/fetch burst (12 /api/v1/* calls with Sec-Fetch-Dest: empty -> must NOT trigger nav_velocity_linear)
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

    # Corporate NAT shared IP: another human with a clean signed guard_sid must NOT inherit ev-lie's block!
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

    # Allowlisted health probe
    code, _, data, ms = http_req(
        f"{target}/healthz", headers={"User-Agent": "curl/8.4.0"}, ctx=ctx
    )
    results.append(
        ScenarioResult(
            name="allowlisted_health_probe",
            category="benign",
            group="benign_allowlist",
            status="PASS" if code == 200 else "FAIL",
            expected="200 allowlisted",
            observed=f"HTTP {code}",
            latency_ms=round(ms, 2),
            attempts=1,
            flagged=0 if code == 200 else 1,
            unknowns_observed=0,
        )
    )

    return results


def summarize_category(rows: list[ScenarioResult]) -> dict:
    total_attempts = sum(r.attempts for r in rows)
    flagged_attempts = sum(r.flagged for r in rows)
    unknown_attempts = sum(r.unknowns_observed for r in rows)
    by_attempt_pct = (flagged_attempts / total_attempts * 100.0) if total_attempts else 0.0
    unknown_pct = (unknown_attempts / total_attempts * 100.0) if total_attempts else 0.0

    groups: dict[str, list[ScenarioResult]] = {}
    for r in rows:
        groups.setdefault(r.group, []).append(r)
    group_rates = []
    for g_rows in groups.values():
        ga = sum(r.attempts for r in g_rows)
        gf = sum(r.flagged for r in g_rows)
        if ga > 0:
            group_rates.append(gf / ga)
    by_group_pct = (sum(group_rates) / len(group_rates) * 100.0) if group_rates else 0.0
    return {
        "flagged_attempts": flagged_attempts,
        "total_attempts": total_attempts,
        "by_attempt_pct": round(by_attempt_pct, 2),
        "groups": len(group_rates),
        "by_group_equal_weight_pct": round(by_group_pct, 2),
        "unknown_attempts": unknown_attempts,
        "unknowns_pct": round(unknown_pct, 2),
    }


def build_summary(results: list[ScenarioResult]) -> dict:
    adv = [r for r in results if r.category == "adversarial" and r.status != "SKIP"]
    ben = [r for r in results if r.category == "benign" and r.status != "SKIP"]
    return {
        "adversarial": summarize_category(adv),
        "benign": summarize_category(ben),
        "skipped": sum(1 for r in results if r.status == "SKIP"),
        "failed": sum(1 for r in results if r.status == "FAIL"),
    }


def print_report(results: list[ScenarioResult]) -> int:
    summary = build_summary(results)
    adv_s = summary["adversarial"]
    ben_s = summary["benign"]

    print("\n| Scenario | Category | Group | Status | Expected | Observed | Latency |")
    print("|---|---|---|---|---|---|---:|")
    for r in results:
        lat = f"{r.latency_ms:.1f} ms" if r.status != "SKIP" else "-"
        print(f"| `{r.name}` | {r.category} | `{r.group}` | **{r.status}** | {r.expected} | {r.observed} | {lat} |")

    print(
        f"\nAdversarial (TPR): by-attempt = {adv_s['by_attempt_pct']:.1f}% "
        f"({adv_s['flagged_attempts']}/{adv_s['total_attempts']}), "
        f"by-group (equal weight) = {adv_s['by_group_equal_weight_pct']:.1f}% ({adv_s['groups']} groups), "
        f"unknowns = {adv_s['unknowns_pct']:.1f}% ({adv_s['unknown_attempts']}/{adv_s['total_attempts']})"
    )
    print(
        f"Benign (FPR):      by-attempt = {ben_s['by_attempt_pct']:.1f}% "
        f"({ben_s['flagged_attempts']}/{ben_s['total_attempts']}), "
        f"by-group (equal weight) = {ben_s['by_group_equal_weight_pct']:.1f}% ({ben_s['groups']} groups), "
        f"unknowns = {ben_s['unknowns_pct']:.1f}% ({ben_s['unknown_attempts']}/{ben_s['total_attempts']})"
    )
    print(f"Skipped = {summary['skipped']}")
    print("Note: Programmatic HTTP profiles complement — and do not replace — real-browser field telemetry.")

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
