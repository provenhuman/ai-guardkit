<p align="center">
  <a href="https://provenhuman.fyi">
    <img src="assets/ai-guardkit-banner.jpg" alt="AI GuardKit by ProvenHuman" width="760">
  </a>
</p>

<h1 align="center">ai-guardkit</h1>

<p align="center">
  <a href="https://github.com/provenhuman/ai-guardkit/actions/workflows/ci.yml"><img src="https://github.com/provenhuman/ai-guardkit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/provenhuman/ai-guardkit/releases"><img src="https://img.shields.io/github/v/release/provenhuman/ai-guardkit?label=release&color=38bdf8&cacheSeconds=3600" alt="Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="Rust"></a>
  <a href="THREAT_MODEL.md"><img src="https://img.shields.io/badge/unsafe-forbidden-22c55e.svg" alt="Unsafe Forbidden"></a>
  <a href="https://provenhuman.fyi/docs"><img src="https://img.shields.io/badge/docs-provenhuman.fyi-22c55e.svg" alt="Docs"></a>
</p>

**Self-hosted Rust AI & MCP Security Gateway, reverse proxy, and companion adapters for protecting websites, Ollama/vLLM endpoints, and MCP servers — with verified agent delegation, opt-out compliance, HTTP 402/x402 monetization, and active anti-scraper defense.**

> **Status (`v0.x` — Early Stage / Live Dogfooding):** `ai-guardkit` runs live in front of **[provenhuman.fyi](https://provenhuman.fyi)**, enforces `#![forbid(unsafe_code)]` across all Rust crates, delegates TLS 1.3 & HTTP/2 termination to **`rustls` + `hyper 1.x`**, and keeps all optional gateway modules (`llm`, `mcp`, `paywall`, `web_bot_auth`, `classifier`) **disabled by default (`enabled: false`)** until enabled by a preset. It has not yet undergone a formal third-party audit — start new deployments in observe-only `--shadow` mode and read [THREAT_MODEL.md](THREAT_MODEL.md).

`ai-guardkit` packs Layer-0 **FoxIO JA4 + JA4H + HTTP/2 `h2fp` (ALPN/SETTINGS/WINDOW_UPDATE)** fingerprinting, **memory-hard TLS/session-bound PoW**, **self-hosted LLM Gateway** (anti-LLMjacking, token quotas, prompt DLP & injection filter), **OWASP MCP Top 10 & OAuth 2.1 Resource Server**, **IETF RFC 9421 Web Bot Auth**, **AIPREF / TDMRep / RSL XML / Dual-Channel Consent**, **HTTP 402 / x402 v2 monetization** (with optional atomic Redis/Valkey Lua prepaid credit ledger), **O(1)-memory streaming HTML deception**, a **deterministic AI labyrinth**, **Ed25519-signed Threat Feeds**, and **signed zero-width leak watermarking** into a single static binary — with zero external database dependencies and no cloud vendor lock-in.

---

## Table of Contents

- [Documentation Map](#documentation-map)
- [Why ai-guardkit?](#why-ai-guardkit)
- [What GuardKit Catches vs. Honest Boundaries](#what-guardkit-catches-vs-honest-boundaries) ([Threat Model](THREAT_MODEL.md))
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
- [Production Tuning, Policy-as-Data & Local Classifier](#production-tuning-policy-as-data--local-classifier)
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
| **Threat Model, Security Boundaries & Responsible Use** | — | [`THREAT_MODEL.md`](THREAT_MODEL.md) · [`SECURITY.md`](SECURITY.md) |
| **Verified Manifest & Pre-Pay Verifier (`guardkit verify`)** | — | [`docs/VERIFIED_MANIFEST_SPEC.md`](docs/VERIFIED_MANIFEST_SPEC.md) · [`examples/verified-manifest/`](examples/verified-manifest/) |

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
| Offline what-if policy replay (`/replay` & `replay-logs`) | No | No | No | **Yes** |

---

## What GuardKit Catches vs. Honest Boundaries

No perimeter proxy can stop every possible threat without trade-offs. GuardKit is engineered around deterministic, verifiable controls and explicit `X-Guard-Unknowns` instead of black-box marketing claims:

### Reliably caught & enforced
- **Scripted & headless scrapers / recon scanners:** `curl`, Python (`requests`/`httpx`/`aiohttp`), Go/Rust HTTP clients, `Scrapy`, default Playwright/Puppeteer, credential/path probes (`.env`, `.git/config`, `wp-login.php`, etc.) — caught via Layer-0 FoxIO `JA4`, `JA4H`, header coherence, `recon_probe`, memory-hard TLS/session-bound PoW, and Ed25519-signed Threat Feeds.
- **Self-hosted LLM abuse & LLMjacking (Ollama / vLLM):** unauthenticated exposure, unauthorized models, token/RPM exhaustion, secret leaks in prompts (AWS/GitHub/OpenAI/Anthropic/Slack/PEM via `block` or `redact` Prompt DLP), and prompt-injection patterns — enforced deterministically before tokens hit your GPU.
- **MCP security threats (OWASP MCP Top 10):** unauthorized `tools/call`, missing/wrong-audience OAuth 2.1 tokens (RFC 9728 / 8707), token passthrough to upstream MCP servers, silent `tools/list` rug-pull mutations (SHA-256 pinning), Tool Poisoning / BiDi / Unicode-Tag payloads, and unapproved MCP protocol versions.
- **Verified bot delegation, opt-out & monetization:** cryptographic partner verification (IETF RFC 9421 Web Bot Auth + Ed25519 agent mandates), machine-readable AI opt-out (AIPREF, TDMRep, RSL XML, robots.txt Content Signals), no-JS Consent, and HTTP 402 / x402 v2 pay-per-crawl.
- **Content leak attribution & aggressive crawlers:** O(1)-memory streaming signed zero-width watermarks + `gk-ref-*` canaries that survive HTML stripping, plus a deterministic zero-RAM AI labyrinth for non-compliant crawlers.
- **L7 connection exhaustion & HTTP smuggling:** per-IP connection caps, Slow-TLS/Slowloris/idle timeouts, HTTP/2 Rapid Reset limits, HPACK bounds, and strict `400` framing validation.

### Honest boundaries (what GuardKit does NOT promise)
- **Stealth real-browser agents at human cadence (first hit):** an automated agent driving a genuine Chrome/Firefox binary over a residential IP at human speed looks identical to a human on the first request (`session_unverified` in `X-Guard-Unknowns`). GuardKit does not claim "100% undetectable bot stoppage" here — it raises attack cost with memory-hard PoW, linear-navigation checks, watermarks, and opt-in `requireVerifiedSession` / verified-agent policies.
- **Volumetric L3/L4 DDoS (multi-Gbps SYN/UDP/ICMP floods):** a single-host L7 reverse proxy cannot saturate-proof an upstream network pipe. Pair GuardKit with provider BGP/L3-L4 scrubbing (preserving TLS so real `JA4` stays intact) or L4 TCP load balancing.
- **Pattern B behind an external TLS terminator (CDN / NGINX / Ingress on `:443`):** GuardKit cannot inspect the client's raw TLS `ClientHello` (`tls_unterminated` in `X-Guard-Unknowns`). `JA4H`, behavioral signals, PoW, LLM/MCP gateways, Web Bot Auth, and x402 remain fully active.
- **Shared NAT / corporate IP history pooling:** cookie-less traffic (`session_unverified`) is deliberately isolated from cross-request behavioral state so one scraper behind a mobile carrier or office NAT never degrades behavioral scoring for real users sharing that IP. *(Note: network-level capacity controls — `max_connections_per_ip` and per-IP `rate_limit` — remain per-IP by design and stay enforced even in behavioral shadow mode unless `rate_limit.enforce_in_shadow` is explicitly disabled.)*
- **Not a generic SQLi / XSS application WAF:** GuardKit hardens HTTP/2 framing, smuggling, and AI/MCP/LLM surfaces; keep parameterized queries, output escaping, and application authorization in your backend.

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
| [`adapters/java`](adapters/java/README.md) | Zero-dependency `guardkit-java-core` + `guardkit-spring-boot-starter` (Spring Boot 3.5.x) & `guardkit-spring-boot4-starter` (Spring Boot 4.x / Spring Framework 7.x) (`X-Guard-Origin-Token`, `GuardContext`, SLF4J MDC, `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`, sidecar manifests). |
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

- **Java / Spring Boot 3 & 4:** [`adapters/java/README.md`](adapters/java/README.md) — zero-dependency `guardkit-java-core` + auto-configured `guardkit-spring-boot-starter` (Spring Boot 3.5.x) & `guardkit-spring-boot4-starter` (Spring Boot 4.x / Spring Framework 7.x) (`X-Guard-Origin-Token` constant-time verification, sanitized `GuardContext` injection, SLF4J MDC, `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`, plus Docker Compose & Kubernetes sidecar templates under [`adapters/java/examples/spring-boot-sidecar/`](adapters/java/examples/spring-boot-sidecar/))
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

Requests matching `allowlist` (`ips` / IPv4 & IPv6 CIDRs, `paths` / prefix globs like `/healthz` or `/static/*`, or trusted `user_agents`) bypass scoring with `score = 0` and `action = allow`. For search engines (Googlebot, Bingbot, YandexBot), prefer allowlisting their official published IP/CIDR prefixes rather than spoofable `User-Agent` strings.

---

## Production Tuning, Policy-as-Data & Local Classifier

Tuning a security gateway in production should be repeatable, auditable, and safe against accidental lockouts:

### 1. Offline Operator Loop (`replay-logs` & `explain`)
Capture real traffic logs (`--log-json` NDJSON or `GET /traces`), test config or policy edits offline before touching production, and inspect exact per-request verdicts:

```bash
# What-if replay: see exact allow→enforced and enforced→allow diffs before hot-reloading
guardkit replay-logs --logs access.ndjson --config candidate-guard.json
guardkit replay-logs --logs access.ndjson --config candidate-guard.json --json

# Diagnose why a specific request (or flagged requests) received its score/action
guardkit explain --logs access.ndjson --trace-id 4bf92f3577b34da6a3ce929d0e0e4736
guardkit explain --logs access.ndjson --only-flagged --limit 20
```

### 2. Rolling-Window FP Circuit-Breaker (`fp_guard`)
Protect real users if a misconfigured threshold or new browser release causes a spike in enforcement on browser-TLS traffic:

```json
"fp_guard": {
  "enabled": true,
  "min_browser_samples": 50,
  "window_size": 200,
  "max_browser_enforced_ratio": 0.25,
  "auto_shadow": true,
  "cooldown_s": 300
}
```

When tripped, GuardKit exports `guardkit_fp_guard_trips_total` and `guardkit_fp_guard_active 1` on `/metrics` and, with `"auto_shadow": true`, automatically downgrades enforcement to observe-only shadow mode for `cooldown_s` seconds instead of locking out human visitors.

### 3. Declarative Policy-as-Data (`"policies"`)
Define deterministic, depth-bounded (`max depth 8`, zero regex/ReDoS) rules directly in `guard.json` — validated by `guardkit doctor`, hot-reloaded via `POST /reload`, and simulated by `guardkit replay-logs` / `POST /replay`:

```json
"policies": [
  {
    "id": "strict-export-api",
    "priority": 10,
    "when": {
      "all": [
        { "field": "path", "op": "prefix", "value": "/api/export/" },
        { "field": "session_verified", "op": "eq", "value": false }
      ]
    },
    "then": { "action": "challenge", "reason": "require verified session on export API" }
  }
]
```

Supported fields: `path`, `method`, `ua`, `ip`, `ja4`, `ja4h`, `tls_browser`, `score`, `action`, `session_verified`, `signal`, `unknown`, `header:<lowercase-name>`. Supported operators: `eq`, `neq`, `prefix`, `contains`, `glob`, `cidr`, `in`, `gte`, `lte`, `gt`, `lt`, `exists`.

### 4. Versioned Protocol Adapters & Conformance Vectors
Pin accepted protocol revisions explicitly in `guard.json` as specs evolve:
- **MCP:** `mcp.allowed_protocol_versions` (supports `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`; rejects unknown `MCP-Protocol-Version` headers when configured).
- **Web Bot Auth:** `web_bot_auth.min_revision` (`rfc9421-core`, `web-bot-auth-v1`, `web-bot-auth-v2`).
- Verified in CI against official conformance test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`, including RFC 8037 / RFC 7638 JWK thumbprints, RFC 9421 signatures, JA4H, MCP, and AIPREF/TDMRep/RSL).

### 5. Optional Local Behavioral Classifier (`--features ml-classifier`)
For operators who want calibrated numeric scoring on top of deterministic rules, GuardKit includes an opt-in, zero-dependency local classifier (logistic regression or 2-layer MLP JSON weights):

```bash
# Build with optional local classifier enabled (default build stays 100% rule-based)
cargo build -p guardkit-proxy --release --locked --features ml-classifier

# Calibrate weights offline from independently labeled NDJSON traffic logs (zero external Python deps)
# Provide a later independent holdout window containing both benign and bot classes via --eval-logs.
python3 tools/train_classifier.py \
  --logs labeled-train.ndjson \
  --eval-logs labeled-holdout.ndjson \
  --out model.json \
  --summary-out model.summary.json \
  --max-fpr 0.01 \
  --min-observed 3
```

Training and holdout inputs MUST carry independent ground-truth `"label"` values (`"benign" | "bot"` or `0 | 1`) — never GuardKit's own `"action"` or FP Watch outputs.

Because `model.json` stores only model weights (`kind`, `weights`, `bias`), loading `classifier.model_path` alone does **not** reproduce the calibrated operating point. Always pair `classifier.model_path`, `classifier.threshold` (from `recommended_threshold`), and `classifier.min_observed_features` inside the same `guard.json` revision (applied atomically on startup or `POST /reload`). Pass `--summary-out` to write a machine-readable `guardkit.classifier_candidate.v1` JSON containing `model_sha256`, `train`/`holdout` metrics, and a ready-to-paste `classifier_config_snippet`:

```json
"classifier": {
  "enabled": true,
  "model_path": "/etc/guardkit/model.json",
  "threshold": 0.75,
  "min_observed_features": 3
}
```

Design invariants: missing telemetry channels remain explicit `None` with an observation mask (never coerced to `0.0`), inference is skipped with `classifier_insufficient_features` in `X-Guard-Unknowns` when fewer than `min_observed_features` (default `3`) are observed, and score contribution is capped by `max_weight` (default `25`, hard cap `50`) so ML never unilaterally overrides deterministic perimeter rules.

---

## CLI Reference & Admin Endpoints

```text
Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH]
                [--tls-cert PEM --tls-key PEM] [--upstream-ca PEM]
                [--admin-listen ADDR] [--admin-token TOKEN] [--state-file PATH] [--audit-file PATH]
                [--redis-url URL] [--otlp-endpoint URL]
                [--log-json] [--shadow] [--trust-proxy] [--strict] [--allow-insecure-defaults]
       guardkit init --preset <anti-scraper|publisher|mcp-gateway|agent-gateway|llm-gateway> [--output PATH]
       guardkit doctor [--config PATH] [--listen ADDR] [--upstream URL] [--admin-listen ADDR]
                       [--tls-cert PEM --tls-key PEM] [--trust-proxy]
       guardkit replay-logs --logs PATH --config PATH [--json]
       guardkit explain --logs PATH [--trace-id ID] [--only-flagged] [--limit N]
       guardkit verify [--url URL] [--mcp-profile PROFILE] [--mcp-protocol-version VER]
                       [--manifest FILE --jwks FILE] [--observation FILE ...] [--approved FILE] [--json]
       guardkit --decode-watermark TEXT [--config PATH]
       guardkit --decode-watermark-file PATH [--config PATH]
       guardkit --keygen
       guardkit --verify-audit FILE
       guardkit --verify-manifest FILE --jwks FILE [--origin URL]
       guardkit -V, --version
```

**Upstream & response telemetry headers** (client-supplied `X-Guard-*` headers are stripped on ingress across both HTTP and MCP routes so clients cannot spoof them; paths are canonically normalized before routing and forwarding):
- `X-Guard-Origin-Token` (when `proxy.origin_token` is set), `X-Guard-Score`, `X-Guard-Action`, `X-Guard-JA4`, `X-Guard-JA4H`, `X-Guard-TLS-Browser`, `X-Guard-Proto`, `X-Guard-Agent`, `X-Guard-Payment`, `X-Guard-Purpose`, `X-Guard-Mcp-Tool`, `X-Guard-OAuth-Sub`, `X-Guard-OAuth-Client`, `X-Guard-OAuth-Scopes`, `X-Guard-OAuth-Issuer`, `X-Guard-Llm-Key`, `X-Guard-Llm-Model`, `X-Guard-Llm-Tokens`, `X-Guard-Shadow`, `X-Guard-Unknowns`, `X-Forwarded-For`
- `traceparent` (W3C Trace Context propagated/minted) and `X-Request-Id` on every request and response

**Internal `--admin-listen` endpoints** (bind to `127.0.0.1` or a private network; protect with `--admin-token` or `GUARDKIT_ADMIN_TOKEN` via `Authorization: Bearer <token>` or `X-Admin-Token: <token>`):
- `GET /healthz` — liveness check (`{"status":"ok"}`, exempt from auth by default for k8s probes)
- `GET /readyz` — readiness check with active session, audit, and request counters (exempt from auth by default; configurable via `obs.auth_health_endpoints`)
- `GET /stats` — JSON snapshot of request, action, signal, `allow_unverified_session_total`, JS beacon/measurement binding (`js_beacons_received`, `js_measurements_received`, `js_measurements_bound`, `js_measurements_unbound`), PoW, mandate, Web Bot Auth, paywall, MCP, labyrinth, watermark, audit, and top-20 JA4 counters. *(Note: a bound JS measurement persists on its verified `guard_sid` session and is reused by subsequent requests within session TTL, so `signals.headless_js` counts per-request decisions rather than distinct beacon deliveries; unbound measurements from cookie-less clients are accepted with `204` without raising risk or pooling across shared IPs.)*
- `GET /metrics` — Prometheus text exposition format (`guardkit_*`, including `guardkit_fp_guard_trips_total` and `guardkit_fp_guard_active`)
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

Full milestone history and architecture decisions are tracked in [ROADMAP.md](ROADMAP.md). Completed milestones:

- [x] **G1:** Layer-0 TLS termination (`rustls` + pre-handshake `ClientHello` capture) and FoxIO JA4 fingerprinting
- [x] **G2:** O(1)-memory streaming HTML trap injection (`HtmlStreamInjector` + `StreamingTrapBody`)
- [x] **G3:** False-positive downgrade rules (PoW grace, IP/CIDR/path/UA allowlists) and Prometheus/JSON observability
- [x] **G5:** Reversible signed zero-width watermarking, `gk-ref-*` canary attribution, deterministic AI labyrinth, and headless JS telemetry
- [x] **G6:** Cross-surface IP/session correlation, atomic `--state-file` persistence, and multi-node `/state` + `/sync`
- [x] **CI:** GitHub Actions workflow (`cargo test`, `clippy -D warnings`, `--no-default-features`, adapter tests, live `lab/bench.py`)
- [x] **AI Gateway Mandates & Audit:** Ed25519 owner-signed agent mandates with quotas/revocation, tamper-evident hash-chained `/audit`, and side-effect-free `/replay`
- [x] **Two-Channel Clock/rAF Telemetry:** Client↔server elapsed & `requestAnimationFrame` reconciliation (`clock_skew_js`) + honest `Verdict.unknowns`
- [x] **HTTP/2 ALPN:** Full HTTP/2 (`h2`) & HTTP/1.1 negotiation via `rustls` + `hyper` with `X-Guard-Proto` telemetry
- [x] **G4:** Thin in-app companion adapters for Java / Spring Boot 3 & 4 (`guardkit-java-core` + `guardkit-spring-boot-starter` + `guardkit-spring-boot4-starter`), Python (WSGI/Flask, Django, ASGI/FastAPI), and Node.js (Express, Fastify)
- [x] **IETF RFC 9421 Web Bot Auth:** Standard `Signature-Agent` / `Signature-Input` / `Signature` Ed25519 verification + RFC 7517/8037 JWKS directories & RFC 7638 thumbprints
- [x] **HTTP 402 / x402 Paywall:** Pay-Per-Crawl `Crawler-Price` + x402 v2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` + prepaid operator credits
- [x] **MCP Security Gateway (OWASP MCP Top 10):** Streamable HTTP JSON-RPC 2.0 `tools/call` allowlists/quotas + `tools/list` SHA-256 rug-pull pinning & Tool Poisoning / BiDi / Unicode-Tag heuristics
- [x] **Production Observability & Hardening:** Authenticated admin API (`--admin-token` / `GUARDKIT_ADMIN_TOKEN`), W3C `traceparent` + `X-Request-Id`, `GET /readyz`, `GET /traces`, `POST /reload`, `POST /reload-tls`, `--log-json`, `guardkit doctor`, `--strict`, zero-dep OTLP/HTTP export (`--otlp-endpoint`), and zero-dep Redis/Valkey sync (`--redis-url`)
- [x] **Publisher Opt-Out, Consent & Compliance:** AIPREF `Content-Usage`, W3C TDMRep, RSL (`/.well-known/rsl.xml`), robots.txt Content Signals, accessible no-JS Dual-Channel Consent, and verifiable `/compliance/report` + `/consent/evidence`
- [x] **Self-Hosted LLM Gateway & MCP OAuth 2.1:** `llm-gateway` preset for Ollama/vLLM (API keys, model allowlists, token quotas, prompt DLP `block`/`redact`, injection filter, SSE streaming) + MCP OAuth 2.1 Resource Server (RFC 9728/8707 + strict anti-token-passthrough)
- [x] **JA4H, Memory-Hard PoW & Signed Threat Feeds:** FoxIO `JA4H` header-order fingerprinting, TLS/session-bound memory-hard PoW (`pow_memory_kib` + `pow_bind_tls`), Ed25519-signed hot-reloadable Threat Feeds (`POST /feed`), and `lab/eval_suite.py` adversarial/benign evaluation harness
- [x] **Versioned Protocols, Policy-as-Data & Operator Tuning Loop:** explicit MCP (`2025-03-26`..`2026-07-28`) & RFC 9421 WBA revision adapters with official conformance test vectors, declarative `"policies"` rule engine (`policy_dsl.rs`), `guardkit replay-logs` & `guardkit explain`, rolling-window `fp_guard` circuit-breaker (`auto_shadow`), and optional zero-dep `--features ml-classifier` + `tools/train_classifier.py`
- [x] **v0.4.1 Reliability & Hardening:** strict MCP JSON/SSE payment boundary, durable `settlement_pending` journal & staged topup isolation, atomic prepaid credit reservations, linked multi-page v2 MCP catalog pinning with admin lifecycle (`GET /mcp/catalogs`, `POST /mcp/pins`), safe single-writer Redis credit sync, fail-closed `threat_feed.path` reload, OTLP batch accounting & multi-batch shutdown drain, `guardkit-axum` Tower `poll_ready` & `enforce_in_shadow` parity, unified LLM `X-Guard-*` headers, Python/Node shadow parity, Spring MDC save/restore, and hardened Helm/`lab/` configs
- [x] **v0.4.2–v0.5.3 Verified Manifests, Pre-Pay Verifier & Stabilization:** Redis Lua atomic credit ledger (`store.redis_atomic_credits`), HTTP/2 `h2fp` fingerprinting, 7 fuzz targets + deterministic parser smoke suite, pre-decision shadow feature export, Ed25519-signed Publisher Verified Manifests & Verifier Observations (`guardkit verify`), stable MCP profile identities with explicit `--mcp-profile` / `--mcp-protocol-version` selection, unified `Config::validate()`, `-V`/`--version`, `doctor` completeness, and Python/Node/Java adapter `origin_token`/`JA4H`/`H2FP` parity
- [x] **v0.5.4 Security, Spring Boot 4 & Stage-Separated Telemetry:** `curve25519-dalek 4.1.4` (`RUSTSEC-2026-0620`), parallel `guardkit-spring-boot4-starter` (Spring Boot `4.2.1` / Spring Framework `7.1.1`) alongside Spring Boot `3.5.16`, direct validated `guardkit.features.v1` import in `tools/train_classifier.py`, stage-separated trace/aggregate fields (`core_decision`, `policy_action`, `shadow_mode`, `enforced_action`, `enforcement_source`, `upstream_status_class`), `process_epoch`, and exact `inspected_allow_total` / HTML-injection denominators
- [x] **v0.5.5 Startup & Runtime Hardening:** fail-closed non-loopback startup guards for unauthenticated admin and unscoped `--trust-proxy`, panic-supervised background tasks (`redis_sync`, `otlp_exporter`, `state_flusher`), strict `x402 v2` `maxTimeoutSeconds` matching, and exact MCP/LLM `UpstreamOutcome` trace attribution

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
