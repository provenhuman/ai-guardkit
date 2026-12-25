#!/usr/bin/env python3
"""Reproducible GuardKit benchmark & red-team harness (stdlib-only Python 3).

Runs human + bot/agent profiles against guardkit-proxy and prints a detection/FP/latency
table plus live observability metrics from the admin endpoint.
"""

import argparse
import hashlib
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request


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


def solve_pow(token: str, target: str) -> str:
    for i in range(5_000_000):
        nonce = format(i, "x")
        if hashlib.sha256(f"{token}{nonce}".encode()).hexdigest().startswith(target):
            return nonce
    raise RuntimeError("failed to solve PoW")


def run_benchmark(target_url: str, admin_url: str, rounds: int):
    target_url = target_url.rstrip("/")
    admin_url = admin_url.rstrip("/")
    ctx = make_ssl_context() if target_url.startswith("https://") else None
    rows = []

    # 1) Human browser profile (measures False Positive Rate)
    lats = []
    passed = 0
    for i in range(rounds):
        hdrs = {
            "User-Agent": BROWSER_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Cookie": f"guard_sid=human{i}",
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

    # 3) Plain curl scraper -> PoW challenge + verify PoW redemption works
    lats = []
    challenged = 0
    pow_solved = False
    for i in range(rounds):
        code, hdrs_out, data, ms = http_req(
            f"{target_url}/article",
            headers={"User-Agent": "curl/8.4.0", "Cookie": f"guard_sid=curl{i}"},
            ctx=ctx,
        )
        lats.append(ms)
        text = data.decode("utf-8", errors="replace")
        if "data-gk-challenge" in text:
            challenged += 1
            if not pow_solved:
                m_tok = re.search(r'const token = "([^"]+)"', text)
                m_tgt = re.search(r'const target = "([^"]+)"', text)
                if m_tok and m_tgt:
                    nonce = solve_pow(m_tok.group(1), m_tgt.group(1))
                    s_code, _, s_data, _ = http_req(
                        f"{target_url}/__ghp/solve",
                        method="POST",
                        headers={
                            "Cookie": f"guard_sid=curl{i}",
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
        f"PoW challenge; redeem={'ok' if pow_solved else 'fail'}",
    ))

    # 4) Headless browser / Playwright agent (valid browser headers + webdriver=true JS beacon)
    lats = []
    detected = 0
    for i in range(rounds):
        sid = f"headless{i}"
        http_req(
            f"{target_url}/__ghp/beacon/p{i:016x}",
            method="POST",
            headers={"Cookie": f"guard_sid={sid}", "Content-Type": "application/json"},
            body=b'{"wd":true,"hl":true,"pl":true,"zs":false}',
            ctx=ctx,
        )
        code, _, data, ms = http_req(
            f"{target_url}/whoami",
            headers={
                "User-Agent": BROWSER_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": f"guard_sid={sid}",
            },
            ctx=ctx,
        )
        lats.append(ms)
        if code == 200:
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

    # 5) Labyrinth crawler (follows hidden /__ghp/labyrinth/* link -> trapped + escalated)
    lats = []
    trapped_and_escalated = 0
    for i in range(rounds):
        sid = f"crawler{i}"
        c1, h1, d1, ms1 = http_req(
            f"{target_url}/__ghp/labyrinth/idx-lab{i}",
            headers={"Cookie": f"guard_sid={sid}"},
            ctx=ctx,
        )
        lats.append(ms1)
        is_lab = c1 == 200 and b"/__ghp/labyrinth/sec-" in d1
        # Now try fetching main article with perfect browser headers -> must be escalated!
        c2, _, d2, ms2 = http_req(
            f"{target_url}/article",
            headers={
                "User-Agent": BROWSER_UA,
                "Accept-Language": "en-US",
                "Sec-Fetch-Mode": "navigate",
                "Cookie": f"guard_sid={sid}",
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

    # 6) Watermark leak attribution (strip all hidden divs, verify /decode still attributes session!)
    sid = "leaker42"
    # Trip labyrinth (+70) + missing AL (+15) = 85 -> trap action!
    http_req(
        f"{target_url}/__ghp/labyrinth/idx-wm",
        headers={"Cookie": f"guard_sid={sid}"},
        ctx=ctx,
    )
    t_code, _, t_data, t_ms = http_req(
        f"{target_url}/article",
        headers={
            "User-Agent": BROWSER_UA,
            "Sec-Fetch-Mode": "navigate",
            "Cookie": f"guard_sid={sid}",
        },
        ctx=ctx,
    )
    raw_html = t_data.decode("utf-8", errors="replace")
    # Simulate an aggressive RAG sanitizer stripping <div hidden>, <script>, <head>, and HTML tags
    sanitized = re.sub(r"<head.*?</head>", "", raw_html, flags=re.S | re.I)
    sanitized = re.sub(r"<script.*?</script>", "", sanitized, flags=re.S | re.I)
    sanitized = re.sub(r"<div[^>]*hidden[^>]*>.*?</div>", "", sanitized, flags=re.S | re.I)
    visible_text = re.sub(r"<[^>]+>", " ", sanitized)

    d_code, _, d_data, _ = http_req(
        f"{admin_url}/decode", method="POST", body=visible_text.encode("utf-8")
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

    # Print formatted summary table
    print("\n=== GuardKit Benchmark Summary ===")
    print(f"{'Profile':<20} | {'Reqs':>4} | {'Result':<22} | {'p50 ms':>7} | {'p95 ms':>7} | Notes")
    print("-" * 96)
    for name, reqs, result, p50, p95, notes in rows:
        print(f"{name:<20} | {reqs:>4} | {result:<22} | {p50:>7.1f} | {p95:>7.1f} | {notes}")

    # Fetch live proxy stats
    s_code, _, s_data, _ = http_req(f"{admin_url}/stats")
    if s_code == 200:
        stats = json.loads(s_data.decode("utf-8"))
        print("\n=== Live Proxy /stats ===")
        print(
            f"requests_total={stats.get('requests_total')} "
            f"allowlisted={stats.get('allowlisted_total')} "
            f"labyrinth_pages={stats.get('labyrinth_pages_served')} "
            f"watermarks_issued={stats.get('watermarks_issued')} "
            f"pow_passed={stats.get('pow_passed')}/{stats.get('pow_issued')}"
        )
        print(f"actions={stats.get('actions')}")
        print(f"signals={stats.get('signals')}")

    # Return non-zero if key invariants regressed
    ok_all = (
        fp_rate == 0.0
        and ok_cnt == rounds
        and challenged == rounds
        and pow_solved
        and detected == rounds
        and trapped_and_escalated == rounds
        and attributed
    )
    if not ok_all:
        print("\nBENCHMARK FAILED: one or more detection/FP invariants did not hold", file=sys.stderr)
        sys.exit(1)
    print("\nALL BENCHMARK INVARIANTS PASSED")


def main():
    parser = argparse.ArgumentParser(description="GuardKit benchmark harness")
    parser.add_argument("--target", default="http://127.0.0.1:8080")
    parser.add_argument("--admin", default="http://127.0.0.1:9090")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    run_benchmark(args.target, args.admin, args.rounds)


if __name__ == "__main__":
    main()
