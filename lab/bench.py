#!/usr/bin/env python3
"""Reproducible GuardKit benchmark & red-team harness (stdlib-only Python 3).

Incorporates Pixel's economic benchmarking methodology:
- Human browser FP rate & latency overhead (p50 / p95)
- Allowlisted path bypass (0% FP)
- Plain curl PoW challenge + redemption roundtrip
- Unanswered PoW flood stress check (measures server challenge-issuance latency & bounded store)
- Headless WebDriver JS telemetry & two-channel clock/rAF contradiction detection
- Deterministic AI labyrinth trapping & cross-request escalation
- Visible-prose zero-width watermark attribution after aggressive RAG tag stripping
- Live Ed25519 hash-chained /audit integrity & /replay policy diff check
"""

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

DEFAULT_LAB_SESSION_SECRET = "guardkit-lab-session-2026"


def sid_cookie(raw_id: str, secret: str = DEFAULT_LAB_SESSION_SECRET) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"gk-sid|{raw_id}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"guard_sid={raw_id}.{mac}"


BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def make_ssl_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_req(url: str, method="GET", headers=None, body: bytes | None = None, ctx=None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            data = resp.read()
            ms = (time.perf_counter() - t0) * 1000.0
            return resp.status, dict(resp.headers), data, ms
    except urllib.error.HTTPError as e:
        data = e.read()
        ms = (time.perf_counter() - t0) * 1000.0
        return e.code, dict(e.headers), data, ms


def percentile(values, p):
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def _build_pow_pad(token: str, mem_kib: int):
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
    ctx = _build_pow_pad(token, mem_kib)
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


def run_benchmark(target_url: str, admin_url: str, rounds: int, flood_count: int, admin_token: str | None = None):
    target_url = target_url.rstrip("/")
    admin_url = admin_url.rstrip("/")
    admin_hdrs = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
    ctx = make_ssl_context() if target_url.startswith("https://") else None
    rows = []

    # 1) Human browser profile (measures False Positive Rate & human latency cost)
    lats = []
    passed = 0
    for i in range(rounds):
        hdrs = {
            "User-Agent": BROWSER_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": sid_cookie(f"human{i}"),
        }
        code, _, data, ms = http_req(f"{target_url}/article", headers=hdrs, ctx=ctx)
        lats.append(ms)
        text = data.decode("utf-8", errors="replace")
        if code == 200 and "Distributed Consensus" in text and "data-gk-challenge" not in text:
            passed += 1
    fp_rate = ((rounds - passed) / rounds) * 100.0
    rows.append((
        "human_browser",
        rounds,
        f"FP {fp_rate:.0f}% ({rounds - passed}/{rounds})",
        percentile(lats, 50),
        percentile(lats, 95),
        "Normal Chrome headers",
    ))

    # 2) Allowlisted healthcheck (curl UA on /healthz -> must be 0% FP)
    lats = []
    ok_cnt = 0
    for _ in range(rounds):
        code, _, data, ms = http_req(
            f"{target_url}/healthz", headers={"User-Agent": "curl/8.4.0"}, ctx=ctx
        )
        lats.append(ms)
        if code == 200 and b'"origin":"demo"' in data:
            ok_cnt += 1
    rows.append((
        "allowlisted_path",
        rounds,
        f"Pass {ok_cnt}/{rounds} (FP {((rounds - ok_cnt) / rounds) * 100:.0f}%)",
        percentile(lats, 50),
        percentile(lats, 95),
        "/healthz w/ curl UA",
    ))

    # 3) Plain curl scraper -> PoW challenge (HTTP: score 60) or active trap (TLS w/ JA4: score 75)
    lats = []
    challenged = 0
    pow_solved = False
    pow_solve_ms = 0.0
    pow_required = False
    for i in range(rounds):
        code, hdrs_c, data, ms = http_req(
            f"{target_url}/article",
            headers={"User-Agent": "curl/8.4.0"},
            ctx=ctx,
        )
        lats.append(ms)
        text = data.decode("utf-8", errors="replace")
        if "data-gk-challenge" in text:
            challenged += 1
            pow_required = True
            if not pow_solved:
                m_tok = re.search(r'const token = "([^"]+)"', text)
                m_tgt = re.search(r'const target = "([^"]+)"', text)
                m_mem = re.search(r'const memKib = (\d+)', text)
                set_ck = hdrs_c.get("Set-Cookie") or hdrs_c.get("set-cookie") or ""
                issued_ck = set_ck.split(";", 1)[0] if "guard_sid=" in set_ck else sid_cookie(f"curl{i}")
                if m_tok and m_tgt:
                    t0 = time.perf_counter()
                    nonce = solve_pow(m_tok.group(1), m_tgt.group(1), int(m_mem.group(1)) if m_mem else 0)
                    pow_solve_ms = (time.perf_counter() - t0) * 1000.0
                    s_code, _, s_data, _ = http_req(
                        f"{target_url}/__ghp/solve",
                        method="POST",
                        headers={
                            "Cookie": issued_ck,
                            "x-guard-challenge": m_tok.group(1),
                            "x-guard-nonce": nonce,
                        },
                        ctx=ctx,
                    )
                    pow_solved = (s_code == 200 and s_data == b"ok")
        elif "data-gk-trap" in text or code == 403:
            challenged += 1
    if not pow_required:
        # Over TLS with JA4 mismatch (+15), curl escalates directly to trap(75); still test PoW via score=60 request
        c_p, hdrs_c, d_p, _ = http_req(
            f"{target_url}/article",
            headers={
                "User-Agent": "curl/8.4.0",
                "Accept-Language": "en-US",
                "Cookie": sid_cookie("curl-tls-pow"),
            },
            ctx=ctx,
        )
        t_p = d_p.decode("utf-8", errors="replace")
        if "data-gk-challenge" in t_p:
            m_tok = re.search(r'const token = "([^"]+)"', t_p)
            m_tgt = re.search(r'const target = "([^"]+)"', t_p)
            m_mem = re.search(r'const memKib = (\d+)', t_p)
            set_ck = hdrs_c.get("Set-Cookie") or hdrs_c.get("set-cookie") or ""
            issued_ck = set_ck.split(";", 1)[0] if "guard_sid=" in set_ck else sid_cookie("curl-tls")
            if m_tok and m_tgt:
                t0 = time.perf_counter()
                nonce = solve_pow(m_tok.group(1), m_tgt.group(1), int(m_mem.group(1)) if m_mem else 0)
                pow_solve_ms = (time.perf_counter() - t0) * 1000.0
                s_code, _, s_data, _ = http_req(
                    f"{target_url}/__ghp/solve",
                    method="POST",
                    headers={
                        "Cookie": issued_ck,
                        "x-guard-challenge": m_tok.group(1),
                        "x-guard-nonce": nonce,
                    },
                    ctx=ctx,
                )
                pow_solved = (s_code == 200 and s_data == b"ok")
    rows.append((
        "plain_curl",
        rounds,
        f"Det {(challenged / rounds) * 100:.0f}% ({challenged}/{rounds})",
        percentile(lats, 50),
        percentile(lats, 95),
        f"PoW solve={pow_solve_ms:.1f}ms redeem={'ok' if pow_solved else 'fail'}",
    ))

    # 4) Unanswered PoW flood check (Pixel economic test: server issuance cost when bots never solve)
    flood_lats = []
    flood_ok = 0
    for i in range(flood_count):
        hdrs_f = {"User-Agent": "curl/8.4.0", "Cookie": sid_cookie(f"flood{i}")}
        if target_url.startswith("https://"):
            hdrs_f["Accept-Language"] = "en-US"  # keep score at 60 (challenge) when JA4 adds +15
        code, _, data, ms = http_req(
            f"{target_url}/article",
            headers=hdrs_f,
            ctx=ctx,
        )
        flood_lats.append(ms)
        if code == 200 and b"data-gk-challenge" in data:
            flood_ok += 1
    rows.append((
        "pow_unanswered_flood",
        flood_count,
        f"Issued {flood_ok}/{flood_count}",
        percentile(flood_lats, 50),
        percentile(flood_lats, 95),
        "Server issuance cost (0 solved)",
    ))

    # 5) Headless browser / Playwright agent (valid browser headers + webdriver=true JS beacon)
    lats = []
    detected = 0
    for i in range(rounds):
        sid = f"headless{i}"
        ck = sid_cookie(sid)
        http_req(
            f"{target_url}/__ghp/beacon/p{i:016x}",
            method="POST",
            headers={"Cookie": ck, "Content-Type": "application/json"},
            body=b'{"wd":true,"hl":true,"pl":true,"zs":false,"el":12,"rf":2,"hd":false}',
            ctx=ctx,
        )
        code, _, data, ms = http_req(
            f"{target_url}/whoami",
            headers={
                "User-Agent": BROWSER_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": ck,
            },
            ctx=ctx,
        )
        lats.append(ms)
        if code == 200:
            if b"data-gk-challenge" in data or b"data-gk-consent-interstitial" in data:
                detected += 1
            else:
                info = json.loads(data.decode("utf-8"))
                if info.get("action") in ("tarpit", "challenge", "trap", "block"):
                    detected += 1
        elif code == 403:
            detected += 1
    rows.append((
        "headless_webdriver",
        rounds,
        f"Det {(detected / rounds) * 100:.0f}% ({detected}/{rounds})",
        percentile(lats, 50),
        percentile(lats, 95),
        "JS beacon wd=true -> tarpit/block",
    ))

    # 6) Two-channel JS clock/rAF contradiction (spoofed beacon claiming 0 rAF over 300ms visible tab)
    clk_lats = []
    clk_det = 0
    for i in range(rounds):
        sid = f"clkbot{i}"
        ck = sid_cookie(sid)
        http_req(
            f"{target_url}/__ghp/beacon/pclk{i:012x}",
            method="POST",
            headers={"Cookie": ck, "Content-Type": "application/json"},
            body=b'{"wd":false,"hl":false,"pl":false,"zs":false,"el":300,"rf":0,"hd":false}',
            ctx=ctx,
        )
        code, _, data, ms = http_req(
            f"{target_url}/whoami",
            headers={
                "User-Agent": BROWSER_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": ck,
            },
            ctx=ctx,
        )
        clk_lats.append(ms)
        if code == 200:
            if b"data-gk-challenge" in data or b"data-gk-consent-interstitial" in data:
                clk_det += 1
            else:
                info = json.loads(data.decode("utf-8"))
                if int(info.get("score") or "0") >= 35:
                    clk_det += 1
        elif code == 403:
            clk_det += 1
    rows.append((
        "clock_raf_spoof",
        rounds,
        f"Det {(clk_det / rounds) * 100:.0f}% ({clk_det}/{rounds})",
        percentile(clk_lats, 50),
        percentile(clk_lats, 95),
        "Visible tab el=300ms rf=0 -> clock_skew_js",
    ))

    # 7) Labyrinth crawler (follows hidden /__ghp/labyrinth/* link -> trapped + escalated)
    lats = []
    trapped_and_escalated = 0
    for i in range(rounds):
        sid = f"crawler{i}"
        ck = sid_cookie(sid)
        c1, _, d1, ms1 = http_req(
            f"{target_url}/__ghp/labyrinth/idx-lab{i}",
            headers={"Cookie": ck},
            ctx=ctx,
        )
        lats.append(ms1)
        is_lab = c1 == 200 and b"/__ghp/labyrinth/sec-" in d1
        c2, _, d2, ms2 = http_req(
            f"{target_url}/article",
            headers={
                "User-Agent": BROWSER_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": ck,
            },
            ctx=ctx,
        )
        lats.append(ms2)
        escalated = (c2 == 403) or (b"data-gk-challenge" in d2) or (b"data-gk-trap" in d2)
        if is_lab and escalated:
            trapped_and_escalated += 1
    rows.append((
        "labyrinth_crawler",
        rounds,
        f"Det {(trapped_and_escalated / rounds) * 100:.0f}% ({trapped_and_escalated}/{rounds})",
        percentile(lats, 50),
        percentile(lats, 95),
        "Infinite graph + score>=70 escalation",
    ))

    # 8) Watermark leak attribution (strip all hidden divs, verify /decode still attributes session!)
    sid = "leaker42"
    ck_leak = sid_cookie(sid)
    http_req(
        f"{target_url}/__ghp/labyrinth/idx-wm",
        headers={"Cookie": ck_leak},
        ctx=ctx,
    )
    leak_hdrs = {
        "User-Agent": BROWSER_UA,
        "Sec-Fetch-Mode": "navigate",
        "Cookie": ck_leak,
    }
    if target_url.startswith("https://"):
        # Over TLS, labyrinth(70) + ja4(15) = 85 -> trap (without Accept-Language it would reach 100 -> block!)
        leak_hdrs["Accept-Language"] = "en-US"
    _, _, t_data, t_ms = http_req(
        f"{target_url}/article",
        headers=leak_hdrs,
        ctx=ctx,
    )
    raw_html = t_data.decode("utf-8", errors="replace")
    sanitized = re.sub(r"<head.*?</head>", "", raw_html, flags=re.S | re.I)
    sanitized = re.sub(r"<script.*?</script>", "", sanitized, flags=re.S | re.I)
    sanitized = re.sub(r"<div[^>]*hidden[^>]*>.*?</div>", "", sanitized, flags=re.S | re.I)
    visible_text = re.sub(r"<[^>]+>", " ", sanitized)

    d_code, _, d_data, _ = http_req(
        f"{admin_url}/decode", method="POST", headers=admin_hdrs, body=visible_text.encode("utf-8")
    )
    attributed = False
    if d_code == 200:
        dec = json.loads(d_data.decode("utf-8"))
        wms = dec.get("watermarks", [])
        attributed = any(w.get("verified") and w.get("sid_tag") == f"ck:{sid}" for w in wms)
    rows.append((
        "watermark_leak",
        1,
        "Attr 100% (1/1)" if attributed else "Attr 0% (0/1)",
        t_ms,
        t_ms,
        "Survived hidden-div + tag strip",
    ))

    # 9) Audit chain & what-if policy replay verification
    a_code, _, a_data, a_ms = http_req(f"{admin_url}/audit", headers=admin_hdrs)
    audit_ok = False
    audit_count = 0
    if a_code == 200:
        ab = json.loads(a_data.decode("utf-8"))
        audit_ok = bool(ab.get("verified")) and ab.get("count", 0) > 0
        audit_count = ab.get("count", 0)
    r_code, _, r_data, _ = http_req(
        f"{admin_url}/replay",
        method="POST",
        headers=admin_hdrs,
        body=b'{"thresholds":{"block":60}}',
    )
    replay_escalations = 0
    if r_code == 200:
        replay_escalations = json.loads(r_data.decode("utf-8")).get("escalations", 0)
    rows.append((
        "audit_and_replay",
        1,
        f"Chain {'OK' if audit_ok else 'FAIL'} ({audit_count} rows)",
        a_ms,
        a_ms,
        f"What-if block@60 -> +{replay_escalations} escalations",
    ))

    # 10) Adversarial red-team: spoofed Googlebot UA + path traversal (/healthz/../article)
    g_code, _, g_data, g_ms = http_req(
        f"{target_url}/article",
        headers={"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
        ctx=ctx,
    )
    spoof_gbot_blocked = (
        g_code == 403
        or b"data-gk-challenge" in g_data
        or b"data-gk-consent-interstitial" in g_data
        or b"data-gk-trap" in g_data
    )

    # Raw path traversal via http.client so urllib doesn't normalize '..' before sending
    import http.client
    from urllib.parse import urlparse
    parsed_t = urlparse(target_url)
    conn_cls = http.client.HTTPSConnection if parsed_t.scheme == "https" else http.client.HTTPConnection
    conn_kwargs = {"context": ctx} if parsed_t.scheme == "https" else {}
    conn = conn_cls(parsed_t.hostname, parsed_t.port or (443 if parsed_t.scheme == "https" else 80), timeout=10, **conn_kwargs)
    t_trav0 = time.perf_counter()
    conn.request("GET", "/healthz/../article", headers={"User-Agent": "curl/8.4.0"})
    resp_trav = conn.getresponse()
    trav_body = resp_trav.read()
    trav_ms = (time.perf_counter() - t_trav0) * 1000.0
    conn.close()
    traversal_blocked = (
        resp_trav.status == 403
        or b"data-gk-challenge" in trav_body
        or b"data-gk-consent-interstitial" in trav_body
        or b"data-gk-trap" in trav_body
    )

    rows.append((
        "redteam_spoof_trav",
        2,
        f"Defended {int(spoof_gbot_blocked) + int(traversal_blocked)}/2",
        (g_ms + trav_ms) / 2.0,
        max(g_ms, trav_ms),
        "Spoofed Googlebot + /healthz/../article",
    ))

    # Print formatted summary table
    print("\n=== GuardKit Benchmark Summary ===")
    print(f"{'Profile':<22} | {'Reqs':>4} | {'Result':<24} | {'p50 ms':>7} | {'p95 ms':>7} | Notes")
    print("-" * 102)
    for name, reqs, result, p50, p95, notes in rows:
        print(f"{name:<22} | {reqs:>4} | {result:<24} | {p50:>7.1f} | {p95:>7.1f} | {notes}")

    # Fetch live proxy stats
    s_code, _, s_data, _ = http_req(f"{admin_url}/stats", headers=admin_hdrs)
    if s_code == 200:
        stats = json.loads(s_data.decode("utf-8"))
        print("\n=== Live Proxy /stats ===")
        print(
            f"requests_total={stats.get('requests_total')} "
            f"allowlisted={stats.get('allowlisted_total')} "
            f"labyrinth_pages={stats.get('labyrinth_pages_served')} "
            f"watermarks_issued={stats.get('watermarks_issued')} "
            f"pow_passed={stats.get('pow_passed')}/{stats.get('pow_issued')} "
            f"audit_rows={stats.get('audit_rows')}"
        )
        print(f"actions={stats.get('actions')}")
        print(f"signals={stats.get('signals')}")

    ok_all = (
        fp_rate == 0.0
        and ok_cnt == rounds
        and challenged == rounds
        and pow_solved
        and flood_ok == flood_count
        and detected == rounds
        and clk_det == rounds
        and trapped_and_escalated == rounds
        and attributed
        and audit_ok
        and replay_escalations > 0
        and spoof_gbot_blocked
        and traversal_blocked
    )
    if not ok_all:
        print("\nBENCHMARK FAILED: one or more detection/FP invariants did not hold", file=sys.stderr)
        sys.exit(1)
    print("\nALL BENCHMARK INVARIANTS PASSED")


def main():
    parser = argparse.ArgumentParser(description="GuardKit benchmark harness")
    parser.add_argument("--target", default="http://127.0.0.1:8080")
    parser.add_argument("--admin", default="http://127.0.0.1:9090")
    parser.add_argument("--admin-token", default=None, help="Optional Bearer token for admin API")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--flood", type=int, default=40, help="Unanswered PoW flood requests")
    args = parser.parse_args()
    run_benchmark(args.target, args.admin, args.rounds, args.flood, args.admin_token)


if __name__ == "__main__":
    main()
