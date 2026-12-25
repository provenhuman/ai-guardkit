# ai-guardkit

[![CI](https://github.com/TerranMan/ai-guardkit/actions/workflows/ci.yml/badge.svg)](https://github.com/TerranMan/ai-guardkit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)

**Self-hosted Rust reverse proxy and middleware for active defense against AI scrapers, headless crawlers, and autonomous browser agents.**

`ai-guardkit` packs TLS **FoxIO JA4** fingerprinting, adaptive multi-signal scoring, SHA-256 Proof-of-Work, **O(1)-memory streaming HTML deception**, a **deterministic AI labyrinth**, **headless browser JS telemetry**, and **signed zero-width leak watermarking** into a single static binary — with zero external database dependencies and no cloud vendor lock-in.

---

## Why ai-guardkit?

Most anti-scraper tools cover only a single layer:

| Capability | Anubis | Iocaine / Nepenthes | Cloudflare AI Labyrinth | **ai-guardkit** |
|---|:---:|:---:|:---:|:---:|
| Self-hosted single binary (no vendor lock-in) | Yes | Yes | No | **Yes** |
| Owns TLS listener + **FoxIO JA4** fingerprinting | No | No | Yes | **Yes** |
| Graduated action matrix (`warn → tarpit → PoW → trap → block`) | PoW / block | Tarpit only | Labyrinth / block | **Yes** |
| Streaming HTML trap injection (no page-size cap) | — | — | Edge | **Yes** |
| Deterministic zero-RAM AI labyrinth | No | Yes | Yes | **Yes** |
| Headless / `webdriver` JS behavioral telemetry | Partial | No | Yes | **Yes** |
| Signed visible-prose watermarking + leak attribution | No | No | No | **Yes** |
| Cross-surface IP-rotation correlation + multi-node `/sync` | No | No | Global | **Yes** |

---

## Architecture

```text
                       ┌───────────────────────────────────────────────────────┐
  Client (HTTP / TLS) ─▶  guardkit-proxy (single static binary)                │
                       │  1. PrefixedStream → FoxIO JA4 ClientHello capture    │
                       │  2. rustls TLS termination (optional HTTP-only build) │
                       │  3. guardkit-core scoring + allowlist + cross-surface │
                       │  4. Action router:                                    │
                       │     • allow / warn  → stream to upstream              │
                       │     • tarpit        → semaphore-bounded jitter delay  │
                       │     • challenge     → self-contained SHA-256 PoW page │
                       │     • trap          → O(1) StreamingTrapBody splice   │
                       │     • block         → 403 Forbidden                   │
                       │  5. Built-in routes: /__ghp/{probe,beacon,solve,      │
                       │     labyrinth/*}                                      │
                       └──────────────┬─────────────────────────┬──────────────┘
                                      │ HTTP/1.1 streaming      │ Internal (--admin-listen)
                                      ▼                         ▼
                               Upstream App              /healthz, /stats, /metrics,
                         (+ X-Guard-JA4/Score/Action)    /decode, /state, /sync
```

### Workspace Crates

| Crate | Purpose |
|---|---|
| [`guardkit-core`](crates/guardkit-core) | Pure-Rust, I/O-free detection engine: FoxIO JA4 parser & classifier, allowlists (IP/CIDR/path/UA), scoring matrix, PoW, `HtmlStreamInjector`, signed zero-width watermark codec, deterministic AI labyrinth, cross-surface state & Prometheus/JSON metrics. |
| [`guardkit-proxy`](crates/guardkit-proxy) | Standalone `guardkit` reverse proxy (`hyper 1.x`, `tokio`, `rustls` + `tokio-rustls`) with streaming HTML injection, admin/observability server, atomic `--state-file` persistence, and `--decode-watermark` CLI. |
| [`guardkit-axum`](crates/guardkit-axum) | Tower/Axum middleware adapter for embedding `guardkit-core` directly inside Rust web services. |

---

## Quick Start

### 1. Build & Test

Requires Rust `1.88+`.

```bash
git clone https://github.com/TerranMan/ai-guardkit.git
cd ai-guardkit
cargo test --workspace
cargo build -p guardkit-proxy --release
```

### 2. Run as a Reverse Proxy

```bash
# HTTP mode with admin metrics and state persistence
./target/release/guardkit \
  --listen 0.0.0.0:8080 \
  --upstream http://127.0.0.1:3000 \
  --admin-listen 127.0.0.1:9090 \
  --state-file guardkit-state.json \
  --config lab/guard.json

# TLS mode (enables Layer-0 FoxIO JA4 fingerprinting before rustls handshake)
./target/release/guardkit \
  --listen 0.0.0.0:8443 \
  --upstream http://127.0.0.1:3000 \
  --tls-cert cert.pem \
  --tls-key key.pem \
  --admin-listen 127.0.0.1:9090 \
  --config lab/guard.json
```

Minimal HTTP-only binary (without `rustls`):

```bash
cargo build -p guardkit-proxy --release --no-default-features
```

### 3. Run the Reproducible Benchmark Lab (Docker Compose)

```bash
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml --profile bench run --rm bench
```

### 4. Embed in an Axum / Tower Application

```rust
use guardkit_axum::{guard_middleware, GuardCore};

let core = GuardCore::new(None); // or Some(Config::from_json(&cfg_str))
let svc = guard_middleware(core).wrap(inner_tower_service);
```

### 5. Attribute a Leaked Snippet (CLI or HTTP)

```bash
# Offline CLI decoding (verifies MAC with watermark_secret from config)
./target/release/guardkit --decode-watermark-file leaked.txt --config lab/guard.json

# Or via the internal admin server (also resolves server-side gk-ref-* canaries)
curl -X POST http://127.0.0.1:9090/decode --data-binary @leaked.txt
```

---

## Detection Signals & Action Matrix

Requests accumulate a bounded risk score (`0..=100`) from independent signals (all weights and thresholds are configurable in JSON — see [`lab/guard.json`](lab/guard.json)):

| Signal | Default Weight | Trigger |
|---|---:|---|
| `ua_suspicious` | 25 | Automated HTTP client or headless UA pattern (`curl/`, `python-requests`, `headless`, `wget/`, etc.) |
| `missing_accept_language` | 15 | Missing `Accept-Language` header |
| `no_sec_fetch` | 20 | `GET` request without any `Sec-Fetch-*` header |
| `ja4_mismatch` | 15 | TLS `ClientHello` fails JA4 browser allowlist / structural check (e.g. `rustls`, Go, OpenSSL) |
| `uniform_jitter` | 20 | Low coefficient of variation (`CV < jitter_ratio`) across recent request inter-arrival deltas |
| `headless_js` | 45 | JS beacon reports `navigator.webdriver`, zero screen dimensions, or headless browser traits |
| `cross_surface` | 50 | Probe, beacon, or labyrinth token issued to one session/IP is fetched from a different session/IP |
| `probe_hit_no_beacon` | 60 | Session fetched an injected `<img>` probe without executing the companion JS beacon |
| `labyrinth_hit` | 70 | Session crawled a hidden `rel="nofollow"` AI labyrinth honeypot link |

### Default Thresholds

| Score | Action | Behavior |
|---:|---|---|
| `0–19` | `allow` | Stream directly to upstream |
| `20–39` | `warn` | Stream to upstream (`X-Guard-Action: warn`) |
| `40–59` | `tarpit` | Semaphore-bounded randomized delay (`min_ms..max_ms`), then stream |
| `60–74` | `challenge` | Serve self-contained SHA-256 PoW page (WebCrypto + pure-JS fallback); solving grants a 30-day session grace downgrade to `warn` |
| `75–89` | `trap` | Stream HTML through `StreamingTrapBody`, splicing `<meta name="generator-ref">`, signed zero-width watermark into visible prose, probe `<img>`, telemetry JS beacon, and hidden AI labyrinth link |
| `90–100` | `block` | Return `403 Forbidden` |

Requests matching `allowlist` (`ips` / IPv4 & IPv6 CIDRs, `paths` / prefix globs like `/healthz` or `/static/*`, or trusted `user_agents`) bypass scoring with `score = 0` and `action = allow`.

---

## CLI Reference & Admin Endpoints

```text
Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH]
                [--tls-cert PEM --tls-key PEM] [--admin-listen ADDR]
                [--state-file PATH] [--trust-proxy]
       guardkit --decode-watermark TEXT [--config PATH]
       guardkit --decode-watermark-file PATH [--config PATH]
```

**Upstream telemetry headers** (stripped on ingress so clients cannot spoof them):
- `X-Guard-Score`, `X-Guard-Action`, `X-Guard-JA4`, `X-Guard-TLS-Browser`, `X-Forwarded-For`

**Internal `--admin-listen` endpoints** (bind to `127.0.0.1` or a private network):
- `GET /healthz` — liveness check (`{"status":"ok"}`)
- `GET /stats` — JSON snapshot of request, action, signal, PoW, labyrinth, watermark, and top-20 JA4 counters
- `GET /metrics` — Prometheus text exposition format (`guardkit_*`)
- `POST /decode` — decode zero-width watermarks and look up `gk-ref-*` attribution records from leaked text
- `GET /state` / `POST /sync` — export and merge `StateSnapshot` JSON across peer `guardkit` instances

---

## Benchmark Results (`lab/bench.py`)

Measured locally against `target_app.py` + `guardkit` (`lab/guard.json`):

| Profile | Reqs | Result | p50 | p95 | Notes |
|---|---:|---|---:|---:|---|
| `human_browser` | 5 | **FP 0% (0/5)** | 15.8 ms | 113.8 ms | Normal Chrome headers |
| `allowlisted_path` | 5 | **Pass 5/5 (FP 0%)** | 14.6 ms | 25.3 ms | `/healthz` with `curl` UA |
| `plain_curl` | 5 | **Det 100% (5/5)** | 1.5 ms | 14.7 ms | PoW challenge + redeem verified |
| `headless_webdriver` | 5 | **Det 100% (5/5)** | 256.5 ms | 320.1 ms | JS beacon `wd=true` → tarpit |
| `labyrinth_crawler` | 5 | **Det 100% (5/5)** | 1.9 ms | 149.0 ms | Infinite synthetic graph + escalation |
| `watermark_leak` | 1 | **Attr 100% (1/1)** | 16.8 ms | 16.8 ms | Survived `<head>`, `<script>`, `<div hidden>` & HTML tag stripping |

---

## Roadmap

- [x] **G1:** Layer-0 TLS termination (`rustls` + pre-handshake `ClientHello` capture) and FoxIO JA4 fingerprinting
- [x] **G2:** O(1)-memory streaming HTML trap injection (`HtmlStreamInjector` + `StreamingTrapBody`)
- [x] **G3:** False-positive downgrade rules (PoW grace, IP/CIDR/path/UA allowlists) and Prometheus/JSON observability
- [x] **G5:** Reversible signed zero-width watermarking, `gk-ref-*` canary attribution, deterministic AI labyrinth, and headless JS telemetry
- [x] **G6:** Cross-surface IP/session correlation, atomic `--state-file` persistence, and multi-node `/state` + `/sync`
- [x] **CI:** GitHub Actions workflow (`cargo test`, `clippy -D warnings`, `--no-default-features`, live `lab/bench.py`)
- [ ] **HTTP/2 ALPN + H2 fingerprinting:** Negotiate HTTP/2 with `hyper` and score SETTINGS/WINDOW_UPDATE frames alongside JA4
- [ ] **G4:** Thin in-app adapters for Python (Django / Flask / FastAPI) and Node.js (Express / Fastify)

---

## Responsible Use & Security

`ai-guardkit` is designed to protect websites, documentation, and APIs **that you own or are authorized to defend**. See [SECURITY.md](SECURITY.md) for responsible-use guidance and vulnerability reporting.

## Contributing

Contributions, bug reports, and new red-team benchmark profiles are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
