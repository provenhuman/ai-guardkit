<p align="center">
  <a href="https://provenhuman.fyi">
    <img src="assets/ai-guardkit-banner.jpg" alt="AI GuardKit by ProvenHuman" width="760">
  </a>
</p>

<h1 align="center">ai-guardkit</h1>

<p align="center">
  <a href="https://github.com/provenhuman/ai-guardkit/actions/workflows/ci.yml"><img src="https://github.com/provenhuman/ai-guardkit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/provenhuman/ai-guardkit/releases"><img src="https://img.shields.io/github/v/release/provenhuman/ai-guardkit?color=38bdf8" alt="Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="Rust"></a>
  <a href="https://provenhuman.fyi/docs"><img src="https://img.shields.io/badge/docs-provenhuman.fyi-22c55e.svg" alt="Docs"></a>
</p>

**Self-hosted Rust AI & MCP Security Gateway, reverse proxy, and companion adapters for protecting websites, Ollama/vLLM endpoints, and MCP servers — with verified agent delegation, opt-out compliance, HTTP 402/x402 monetization, and active anti-scraper defense.**

`ai-guardkit` packs Layer-0 **FoxIO JA4 + JA4H + HTTP/2 ALPN** fingerprinting, **memory-hard TLS/session-bound PoW**, **self-hosted LLM Gateway** (anti-LLMjacking, token quotas, prompt DLP & injection filter), **OWASP MCP Top 10 & OAuth 2.1 Resource Server**, **IETF RFC 9421 Web Bot Auth**, **AIPREF / TDMRep / RSL XML / Dual-Channel Consent**, **HTTP 402 / x402 v2 monetization**, **O(1)-memory streaming HTML deception**, a **deterministic AI labyrinth**, **Ed25519-signed Threat Feeds**, and **signed zero-width leak watermarking** into a single static binary — with zero external database dependencies and no cloud vendor lock-in.

---

## Table of Contents

- [Documentation Map](#documentation-map)
- [Why ai-guardkit?](#why-ai-guardkit)
- [Architecture & Workspace](#architecture)
- [Quick Start](#quick-start)
  - [1. Install or Build](#1-build--test)
  - [2. Run as a Reverse Proxy](#2-run-as-a-reverse-proxy)
  - [3. Reproducible Benchmark & Evaluation Lab](#3-run-the-reproducible-benchmark-lab-docker-compose)
  - [4. Embed in Rust (Axum / Tower)](#4-embed-in-an-axum--tower-application)
  - [5. Watermark Attribution](#5-attribute-a-leaked-snippet-cli-or-http)
  - [6. Language Companions (Java, Node.js, Python)](#6-language-companion-adapters-adapters)
  - [7. Reverse Proxy & K8s Integrations](#7-production-deployment--proxy-integrations-deploy-docsintegrationsmd)
- [Detection Signals & Action Matrix](#detection-signals--action-matrix)
- [CLI Reference & Admin Endpoints](#cli-reference--admin-endpoints)
- [DoS & Connection-Exhaustion Resilience](#dos--connection-exhaustion-resilience)
- [Synthetic Lab Benchmarks](#synthetic-lab-benchmarks-labbenchpy)
- [Roadmap](#roadmap)
- [Responsible Use, Contributing & License](#responsible-use--security)

---

## Documentation Map

Full multi-page documentation (EN & RU) is hosted live at **[provenhuman.fyi/docs](https://provenhuman.fyi/docs)** (running behind AI GuardKit itself):

| Topic | Online Docs | Repository Guide / Templates |
|---|---|---|
| **Install & Production Deploy** (Binary, Docker, `systemd`, `doctor`) | [Install](https://provenhuman.fyi/docs/install) · [Deploy](https://provenhuman.fyi/docs/deploy) | [`deploy/systemd/`](deploy/systemd/guardkit.service) · [`deploy/helm/`](deploy/helm/guardkit/) |
| **Reverse Proxies & Edge** (NGINX, Caddy, Traefik, Envoy, K8s) | [Proxy Integrations](https://provenhuman.fyi/docs/proxies) | [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) · [`deploy/`](deploy/) |
| **Self-Hosted LLM Gateway** (Ollama / vLLM, DLP, token quotas) | [LLM Gateway](https://provenhuman.fyi/docs/llm-gateway) | `guardkit init --preset llm-gateway` |
| **MCP Security Gateway & OAuth 2.1** (RFC 9728 / 8707, rug-pull pins) | [MCP Gateway](https://provenhuman.fyi/docs/mcp-gateway) | `guardkit init --preset mcp-gateway` |
| **Consent, AIPREF, RSL XML, Web Bot Auth & x402** | [Consent & x402](https://provenhuman.fyi/docs/consent-x402) | `guardkit init --preset publisher` |
| **Java / Spring Boot 3 Companion** | [Java Guide](https://provenhuman.fyi/docs/java) | [`adapters/java/README.md`](adapters/java/README.md) |
| **Node.js (Express & Fastify) Companion** | [Node.js Guide](https://provenhuman.fyi/docs/node) | [`adapters/node/README.md`](adapters/node/README.md) |
| **Python (FastAPI / Django / Flask) & Rust (Axum)** | [Python & Rust Guide](https://provenhuman.fyi/docs/python-rust) | [`adapters/python/README.md`](adapters/python/README.md) · [`crates/guardkit-axum`](crates/guardkit-axum) |
| **Observability, OTLP, Redis Sync, Threat Feed & DoS** | [Operations Guide](https://provenhuman.fyi/docs/operations) | [`deploy/grafana/guardkit-dashboard.json`](deploy/grafana/guardkit-dashboard.json) |

---

## Why ai-guardkit?

Most anti-scraper tools cover only a single layer:

| Capability | Anubis | Iocaine / Nepenthes | Cloudflare AI Labyrinth | **ai-guardkit** |
|---|:---:|:---:|:---:|:---:|
| Self-hosted single binary (no vendor lock-in) | Yes | Yes | No | **Yes** |
| Owns TLS listener + **FoxIO JA4** + **HTTP/2 ALPN** | No | No | Yes | **Yes** |
| **IETF RFC 9421 Web Bot Auth** + Ed25519 agent mandates & audit | No | No | Web Bot Auth | **Yes** |
| **HTTP 402 / x402** Pay-Per-Crawl monetization & prepaid credits | No | No | Pay Per Crawl | **Yes** |
| **MCP Security Gateway** (`tools/call` allowlist + Tool Poisoning SHA-256 pinning) | No | No | No | **Yes** |
| Graduated action matrix (`warn → tarpit → PoW / 402 → trap → block`) | PoW / block | Tarpit only | Labyrinth / block | **Yes** |
| Streaming HTML trap injection (no page-size cap) | — | — | Edge | **Yes** |
| Deterministic zero-RAM AI labyrinth | No | Yes | Yes | **Yes** |
| Two-channel JS clock/rAF + headless telemetry | Partial | No | Yes | **Yes** |
| Signed visible-prose watermarking + leak attribution | No | No | No | **Yes** |
| Cross-surface IP-rotation correlation + multi-node `/sync` | No | No | Global | **Yes** |
| Offline what-if policy replay (`/replay`) | No | No | No | **Yes** |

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
                                      │ HTTP/1.1 streaming      │ Internal (--admin-listen + --admin-token)
                                      ▼                         ▼
                               Upstream App              /healthz, /readyz, /stats, /metrics,
                         (+ X-Guard-JA4/Score/Action,    /traces, /reload, /audit, /decode,
                            traceparent, X-Request-Id)   /state, /sync, /mandates, /mcp/pins
```

### Workspace Crates

| Crate | Purpose |
|---|---|
| [`guardkit-core`](crates/guardkit-core) | Pure-Rust, I/O-free detection engine: FoxIO JA4 parser & classifier, allowlists (IP/CIDR/path/UA), scoring matrix, PoW, `HtmlStreamInjector`, signed zero-width watermark codec, deterministic AI labyrinth, cross-surface state & Prometheus/JSON metrics. |
| [`guardkit-proxy`](crates/guardkit-proxy) | Standalone `guardkit` reverse proxy (`hyper 1.x`, `tokio`, `rustls` + `tokio-rustls`) with streaming HTML injection, admin/observability server, atomic `--state-file` persistence, and `--decode-watermark` CLI. |
| [`guardkit-axum`](crates/guardkit-axum) | Tower/Axum middleware adapter for embedding `guardkit-core` directly inside Rust web services. |
| [`adapters/java`](adapters/java/README.md) | Zero-dependency `guardkit-java-core` + `guardkit-spring-boot-starter` (`X-Guard-Origin-Token`, `GuardContext`, SLF4J MDC, `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`, sidecar manifests). |
| [`adapters/node`](adapters/node/README.md) | Zero-dependency Node.js adapters for Express (`expressMiddleware`) and Fastify (`fastifyHook`). |
| [`adapters/python`](adapters/python/README.md) | Zero-dependency Python adapters for WSGI/Flask (`GuardKitWSGI`), Django (`GuardKitDjangoMiddleware`), and ASGI/FastAPI (`GuardKitASGI`). |

---

## Quick Start

### 1. Build & Test

Requires Rust `1.88+`.

```bash
git clone https://github.com/provenhuman/ai-guardkit.git
cd ai-guardkit
cargo test --workspace
cargo build -p guardkit-proxy --release
```

### 2. Run as a Reverse Proxy

```bash
# Generate a production-ready config with fresh random secrets for your scenario
./target/release/guardkit init --preset anti-scraper --output guard.json
# Available presets: anti-scraper | publisher | mcp-gateway | agent-gateway | llm-gateway

# HTTP mode with authenticated admin observability, JSON logs, shadow dry-run, and state persistence
./target/release/guardkit \
  --listen 0.0.0.0:8080 \
  --upstream https://api.example.com \
  --admin-listen 127.0.0.1:9090 \
  --admin-token "$GUARDKIT_ADMIN_TOKEN" \
  --state-file guardkit-state.json \
  --log-json \
  --strict-secrets \
  --config guard.json

# TLS mode (enables Layer-0 FoxIO JA4 fingerprinting + HTTP/2 ALPN before rustls handshake)
./target/release/guardkit \
  --listen 0.0.0.0:8443 \
  --upstream http://127.0.0.1:3000 \
  --tls-cert cert.pem \
  --tls-key key.pem \
  --admin-listen 127.0.0.1:9090 \
  --admin-token "$GUARDKIT_ADMIN_TOKEN" \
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
# Extended adversarial + false-positive evaluation suite (supports optional curl_cffi & playwright plugins)
python3 lab/eval_suite.py --target http://127.0.0.1:8080 --admin http://127.0.0.1:9090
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

### 6. Language Companion Adapters (`adapters/`)

- **Java / Spring Boot 3:** [`adapters/java/README.md`](adapters/java/README.md) — zero-dependency `guardkit-java-core` + auto-configured `guardkit-spring-boot-starter` (`X-Guard-Origin-Token` constant-time verification, sanitized `GuardContext` injection, SLF4J MDC, `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`, plus Docker Compose & Kubernetes sidecar templates under [`adapters/java/examples/spring-boot-sidecar/`](adapters/java/examples/spring-boot-sidecar/))
- **Node.js (Express / Fastify):** [`adapters/node/README.md`](adapters/node/README.md) (`expressMiddleware`, `fastifyHook`, `parseGuardHeaders`, `X-Guard-Origin-Token` isolation)
- **Python (FastAPI / Django / Flask):** [`adapters/python/README.md`](adapters/python/README.md) (`GuardKitASGI`, `GuardKitDjangoMiddleware`, `GuardKitWSGI`)

### 7. Production Deployment & Proxy Integrations (`deploy/`, [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md))

See the full **[Integration Guide (`docs/INTEGRATIONS.md`)](docs/INTEGRATIONS.md)** for topology trade-offs (Pattern A with full Layer-0 `JA4` vs. Pattern B behind an existing TLS terminator), streaming flags, and verification steps. Ready-to-use templates under [`deploy/`](deploy/):
- **NGINX:** [`deploy/nginx/guardkit-front.conf`](deploy/nginx/guardkit-front.conf) (recommended: GuardKit on `:443` with full `JA4`/`JA4H` + `X-Guard-Origin-Token`) and [`deploy/nginx/nginx-front.conf`](deploy/nginx/nginx-front.conf) (NGINX on `:443` + `--trust-proxy`, `trusted_proxy_cidrs`, `proxy_buffering off`)
- **Caddy / Traefik / Envoy / K8s Ingress:** [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile), [`deploy/traefik/guardkit-dynamic.yml`](deploy/traefik/guardkit-dynamic.yml), [`deploy/envoy/envoy-guardkit.yaml`](deploy/envoy/envoy-guardkit.yaml), and [`deploy/k8s/ingress-nginx-guardkit.yaml`](deploy/k8s/ingress-nginx-guardkit.yaml) (all configured for unbuffered streaming HTML & LLM/MCP SSE)
- **Kubernetes Helm Chart:** [`deploy/helm/guardkit/`](deploy/helm/guardkit/) (non-root, read-only rootfs, `/healthz` + `/readyz` probes, Prometheus annotations, Secret-backed `GUARDKIT_ADMIN_TOKEN`)
- **Hardened systemd Unit:** [`deploy/systemd/guardkit.service`](deploy/systemd/guardkit.service)
- **Grafana Dashboard:** [`deploy/grafana/guardkit-dashboard.json`](deploy/grafana/guardkit-dashboard.json)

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
| `nav_velocity_linear` | 30 | Rapid linear traversal of 8+ unique content pages within 10s (ignores static assets; targets agentic browsers / self-hosted agents) |
| `clock_skew_js` | 35 | Two-channel JS beacon timing contradicts server elapsed clock or renders 0 rAF frames on a visible tab |
| `headless_js` | 45 | JS beacon reports `navigator.webdriver`, zero screen dimensions, or headless browser traits |
| `cross_surface` | 50 | Probe, beacon, or labyrinth token issued to one session/IP is fetched from a different session/IP |
| `consent_misrepresentation` | 55 | Session explicitly confirmed "I am human" consent (`POST /__ghp/consent`) and then triggered bot-only evidence |
| `probe_hit_no_beacon` | 60 | Session fetched an injected `<img>` probe without executing the companion JS beacon |
| `threat_feed_hit` | 70 | Request matched an Ed25519-signed threat feed rule (`JA4`, `JA4H`, UA substring, or IP/CIDR) |
| `labyrinth_hit` | 70 | Session crawled a hidden `rel="nofollow"` AI labyrinth honeypot link |

### Default Thresholds

| Score | Action | Behavior |
|---:|---|---|
| `0–19` | `allow` | Stream directly to upstream |
| `20–39` | `warn` | Stream to upstream (`X-Guard-Action: warn`) |
| `40–59` | `tarpit` | Semaphore-bounded randomized delay (`min_ms..max_ms`), then stream |
| `60–74` | `challenge` | Serve self-contained memory-hard SHA-256 PoW page (`pow_memory_kib`, bound to TLS `JA4` + signed `guard_sid` via `pow_bind_tls`, WebCrypto + pure-JS fallback); solving grants a 30-day session grace downgrade to `warn` |
| `75–89` | `trap` | Stream HTML through `StreamingTrapBody`, splicing `<meta name="generator-ref">`, signed zero-width watermark into visible prose, probe `<img>`, telemetry JS beacon, and hidden AI labyrinth link |
| `90–100` | `block` | Return `403 Forbidden` |

Requests matching `allowlist` (`ips` / IPv4 & IPv6 CIDRs, `paths` / prefix globs like `/healthz` or `/static/*`, or trusted `user_agents`) bypass scoring with `score = 0` and `action = allow`.

---

## CLI Reference & Admin Endpoints

```text
Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH]
                [--tls-cert PEM --tls-key PEM] [--upstream-ca PEM]
                [--admin-listen ADDR] [--admin-token TOKEN] [--state-file PATH] [--audit-file PATH]
                [--redis-url URL] [--otlp-endpoint URL]
                [--log-json] [--shadow] [--trust-proxy] [--strict-secrets] [--strict]
       guardkit init --preset <anti-scraper|publisher|mcp-gateway|agent-gateway|llm-gateway> [--output PATH]
       guardkit doctor [--config PATH] [--listen ADDR] [--upstream URL] [--admin-listen ADDR]
                       [--tls-cert PEM --tls-key PEM] [--trust-proxy]
       guardkit --decode-watermark TEXT [--config PATH]
       guardkit --decode-watermark-file PATH [--config PATH]
       guardkit --keygen
       guardkit --verify-audit FILE
```

**Upstream & response telemetry headers** (client-supplied `X-Guard-*` headers are stripped on ingress across both HTTP and MCP routes so clients cannot spoof them; paths are canonically normalized before routing and forwarding):
- `X-Guard-Origin-Token` (when `proxy.origin_token` is set), `X-Guard-Score`, `X-Guard-Action`, `X-Guard-JA4`, `X-Guard-JA4H`, `X-Guard-TLS-Browser`, `X-Guard-Proto`, `X-Guard-Agent`, `X-Guard-Payment`, `X-Guard-Purpose`, `X-Guard-Mcp-Tool`, `X-Guard-OAuth-Sub`, `X-Guard-OAuth-Client`, `X-Guard-OAuth-Scopes`, `X-Guard-OAuth-Issuer`, `X-Guard-Llm-Key`, `X-Guard-Llm-Model`, `X-Guard-Llm-Tokens`, `X-Guard-Shadow`, `X-Guard-Unknowns`, `X-Forwarded-For`
- `traceparent` (W3C Trace Context propagated/minted) and `X-Request-Id` on every request and response

**Internal `--admin-listen` endpoints** (bind to `127.0.0.1` or a private network; protect with `--admin-token` or `GUARDKIT_ADMIN_TOKEN` via `Authorization: Bearer <token>` or `X-Admin-Token: <token>`):
- `GET /healthz` — liveness check (`{"status":"ok"}`, exempt from auth by default for k8s probes)
- `GET /readyz` — readiness check with active session, audit, and request counters (exempt from auth by default; configurable via `obs.auth_health_endpoints`)
- `GET /stats` — JSON snapshot of request, action, signal, `allow_unverified_session_total`, JS beacon/measurement binding (`js_beacons_received`, `js_measurements_received`, `js_measurements_bound`, `js_measurements_unbound`), PoW, mandate, Web Bot Auth, paywall, MCP, labyrinth, watermark, audit, and top-20 JA4 counters. *(Note: a bound JS measurement persists on its verified `guard_sid` session and is reused by subsequent requests within session TTL, so `signals.headless_js` counts per-request decisions rather than distinct beacon deliveries; unbound measurements from cookie-less clients are accepted with `204` without raising risk or pooling across shared IPs.)*
- `GET /metrics` — Prometheus text exposition format (`guardkit_*`)
- `GET /traces` — recent structured request traces with filters (`?limit=50&action=block&min_score=60&trace_id=...`)
- `POST /reload` — hot-reload `Config` JSON live from request body or `--config PATH` without restarting
- `POST /reload-tls` — atomically hot-reload TLS certificate/key PEMs (cert-manager / Let's Encrypt) without dropping active connections
- `GET /feed` / `POST /feed` — inspect or atomically hot-reload an Ed25519-signed Threat Feed (`JA4`, `JA4H`, UA substrings, IP/CIDR blocks) with signature, expiry, and anti-rollback enforcement
- `POST /decode` — decode zero-width watermarks and look up `gk-ref-*` attribution records from leaked text
- `GET /state` / `POST /sync` — export and merge `StateSnapshot` JSON (sessions, paywall credits, MCP tool pins, mandate usage) across peer `guardkit` instances
- `POST /mandates` / `POST /mandates/revoke` — register or revoke Ed25519 owner-signed agent mandates
- `POST /web-bot-auth/keys` — register RFC 9421 operator keys or Ed25519 JWKS directories (`/.well-known/http-message-signatures-directory`)
- `POST /paywall/credits` / `POST /paywall/receipt` — grant prepaid operator crawl credits or mint signed x402 `PAYMENT-SIGNATURE` receipts
- `GET /mcp/pins` / `POST /mcp/pins` — inspect, pre-pin, or reset canonical SHA-256 hashes of MCP `tools/list` definitions
- `GET /audit` — export the Ed25519-signed hash-chained audit log (verifiable offline via `--verify-audit`)
- `GET /compliance/report` — export a verifiable compliance evidence report (active AIPREF/TDM/RSL opt-out policy, privacy-minimized consent totals, and Ed25519-chained violations; supports `?max_violations=200`)
- `GET /consent/evidence?sid=...` — export a verifiable evidence bundle (consent record with hashed IP, audit rows, and watermark attributions)
- `POST /replay` — run a side-effect-free what-if policy replay of recorded audit rows against a candidate `Config` JSON

---

## DoS & Connection-Exhaustion Resilience

`ai-guardkit` is designed to stay memory-bounded, crash-free, and responsive under L7 bot/scraper floods and single-source connection exhaustion, while being transparent about what belongs at the network/infrastructure layer:

### Built into GuardKit (proxy & core layer)
- **Bounded memory (OOM-safe):** hard upper limits with O(N) hysteresis eviction on `store.max_sessions` (`20,000`), `store.max_challenges` (`10,000`), `rate_limit.max_buckets` (`32,768`), trace/audit ring buffers, bounded body reads (`Limited`), and O(1)-memory streaming HTML injection (no full-page buffering).
- **Per-IP & global connection isolation:** `proxy.max_connections_per_ip` (default `64`) prevents one source IP from exhausting the global `proxy.max_connections` (`4,096`) pool; RAII permits release immediately on disconnect.
- **Slow-TLS, Slowloris & idle-socket reaping:** `5s` ClientHello peek timeout (`16 KiB` cap), `10s` TLS handshake timeout, `http1_header_read_timeout_ms` (`10s`), `idle_connection_timeout_s` (`60s` across HTTP/1.1 & HTTP/2), and HTTP/2 keep-alive ping/timeout.
- **HTTP/2 flood & smuggling limits:** `http2_max_concurrent_streams` (`128`), `http2_max_pending_accept_reset_streams` (`20`, mitigating Rapid Reset / MadeYouReset), bounded HPACK header list (`32 KiB`) and send buffer (`256 KiB`), strict ingress `400` framing validation (`CL+TE`, conflicting `CL`, duplicate `Host`, `HTTP/1.0+TE`, `Upgrade: h2c`), and hop-by-hop protection for end-to-end headers.
- **Early shedding before upstream & crypto:** per-IP token-bucket `rate_limit` (`429 + Retry-After`) runs before Ed25519/WBA verification and upstream forwarding; semaphore-bounded tarpit (`tarpit.max_concurrent`).

### Operator recommendations (when volumetric L3/L4 or large botnet floods matter)
No single-host reverse proxy can absorb volumetric network-pipe floods (multi-Gbps SYN/UDP/ICMP) or TLS-handshake floods exceeding host CPU. For high-risk production deployments:
1. **Provider L3/L4 scrubbing (keeps real JA4):** enable BGP / L3-L4 anti-DDoS scrubbing at your hosting provider or upstream transit without breaking TLS termination so GuardKit continues seeing genuine client JA4 fingerprints.
2. **Horizontal scaling:** place multiple `guardkit` nodes behind an L4 TCP load balancer (Anycast / HAProxy TCP) and scope header trust with `proxy.trusted_proxy_cidrs` if terminating behind an L7 proxy.
3. **Host & kernel hardening:** enable `net.ipv4.tcp_syncookies=1`, tune `net.core.somaxconn`, restrict ingress via `UFW`/`nftables` (`80`/`443` only), run `guardkit` as an unprivileged user with `--strict` (verified via `guardkit doctor`), and isolate upstream apps on loopback with `proxy.origin_token`.

---

## Synthetic Lab Benchmarks (`lab/bench.py`)

Measured locally against `target_app.py` + `guardkit` (`lab/guard.json`) using **programmatic synthetic client profiles** (smoke/regression metrics, not an empirical real-user false-positive rate study):

| Synthetic Profile | Reqs | Lab Result | p50 | p95 | Notes |
|---|---:|---|---:|---:|---|
| `human_browser` | 5 | **Pass 5/5 (0/5 flagged)** | 27.1 ms | 104.6 ms | Programmatic Chrome-like headers (synthetic profile, not real-user FPR) |
| `allowlisted_path` | 5 | **Pass 5/5 (0/5 flagged)** | 14.2 ms | 26.1 ms | `/healthz` with `curl` UA |
| `plain_curl` | 5 | **Det 100% (5/5)** | 1.7 ms | 1.8 ms | PoW solve 13.1 ms + redeem verified |
| `pow_unanswered_flood` | 40 | **Issued 40/40** | 11.4 ms | 21.1 ms | Server issuance cost (0 solved) |
| `headless_webdriver` | 5 | **Det 100% (5/5)** | 229.7 ms | 306.0 ms | JS beacon `wd=true` → tarpit |
| `clock_raf_spoof` | 5 | **Det 100% (5/5)** | 17.6 ms | 17.7 ms | Visible tab `el=300ms rf=0` → `clock_skew_js` |
| `labyrinth_crawler` | 5 | **Det 100% (5/5)** | 16.2 ms | 136.6 ms | Infinite synthetic graph + escalation |
| `watermark_leak` | 1 | **Attr 100% (1/1)** | 4.1 ms | 4.1 ms | Survived `<head>`, `<script>`, `<div hidden>` & HTML tag stripping |
| `audit_and_replay` | 1 | **Chain OK (66 rows)** | — | — | Ed25519 hash-chain valid + what-if replay diff |

---

## Roadmap

Upcoming work (consent & AI usage notice layer, HTTPS upstream, MCP `2026-07-28` support, realistic evasion lab, and more) is tracked in [ROADMAP.md](ROADMAP.md). Completed milestones:

- [x] **G1:** Layer-0 TLS termination (`rustls` + pre-handshake `ClientHello` capture) and FoxIO JA4 fingerprinting
- [x] **G2:** O(1)-memory streaming HTML trap injection (`HtmlStreamInjector` + `StreamingTrapBody`)
- [x] **G3:** False-positive downgrade rules (PoW grace, IP/CIDR/path/UA allowlists) and Prometheus/JSON observability
- [x] **G5:** Reversible signed zero-width watermarking, `gk-ref-*` canary attribution, deterministic AI labyrinth, and headless JS telemetry
- [x] **G6:** Cross-surface IP/session correlation, atomic `--state-file` persistence, and multi-node `/state` + `/sync`
- [x] **CI:** GitHub Actions workflow (`cargo test`, `clippy -D warnings`, `--no-default-features`, adapter tests, live `lab/bench.py`)
- [x] **AI Gateway Mandates & Audit:** Ed25519 owner-signed agent mandates with quotas/revocation, tamper-evident hash-chained `/audit`, and side-effect-free `/replay`
- [x] **Two-Channel Clock/rAF Telemetry:** Client↔server elapsed & `requestAnimationFrame` reconciliation (`clock_skew_js`) + honest `Verdict.unknowns`
- [x] **HTTP/2 ALPN:** Full HTTP/2 (`h2`) & HTTP/1.1 negotiation via `rustls` + `hyper` with `X-Guard-Proto` telemetry
- [x] **G4:** Thin in-app companion adapters for Java / Spring Boot 3 (`guardkit-java-core` + `guardkit-spring-boot-starter`), Python (WSGI/Flask, Django, ASGI/FastAPI), and Node.js (Express, Fastify)
- [x] **IETF RFC 9421 Web Bot Auth:** Standard `Signature-Agent` / `Signature-Input` / `Signature` Ed25519 verification + RFC 7517/8037 JWKS directories & RFC 7638 thumbprints
- [x] **HTTP 402 / x402 Paywall:** Pay-Per-Crawl `Crawler-Price` + x402 v2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` + prepaid operator credits
- [x] **MCP Security Gateway (OWASP MCP Top 10):** Streamable HTTP JSON-RPC 2.0 `tools/call` allowlists/quotas + `tools/list` SHA-256 rug-pull pinning & Tool Poisoning / BiDi / Unicode-Tag heuristics
- [x] **Production Observability & Hardening:** Authenticated admin API (`--admin-token` / `GUARDKIT_ADMIN_TOKEN`), W3C `traceparent` + `X-Request-Id`, `GET /readyz`, `GET /traces`, `POST /reload`, `POST /reload-tls`, `--log-json`, `guardkit doctor`, `--strict`, zero-dep OTLP/HTTP export (`--otlp-endpoint`), and zero-dep Redis/Valkey sync (`--redis-url`)
- [x] **Publisher Opt-Out, Consent & Compliance:** AIPREF `Content-Usage`, W3C TDMRep, RSL (`/.well-known/rsl.xml`), robots.txt Content Signals, accessible no-JS Dual-Channel Consent, and verifiable `/compliance/report` + `/consent/evidence`
- [x] **Self-Hosted LLM Gateway & MCP OAuth 2.1:** `llm-gateway` preset for Ollama/vLLM (API keys, model allowlists, token quotas, prompt DLP `block`/`redact`, injection filter, SSE streaming) + MCP OAuth 2.1 Resource Server (RFC 9728/8707 + strict anti-token-passthrough)
- [x] **JA4H, Memory-Hard PoW & Signed Threat Feeds:** FoxIO `JA4H` header-order fingerprinting, TLS/session-bound memory-hard PoW (`pow_memory_kib` + `pow_bind_tls`), Ed25519-signed hot-reloadable Threat Feeds (`POST /feed`), and `lab/eval_suite.py` adversarial/benign evaluation harness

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
