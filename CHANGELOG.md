# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- **Core detection engine (`guardkit-core`):**
  - Pure-Rust FoxIO **JA4** TLS `ClientHello` parser (GREASE-aware, extension-randomization invariant) and browser/bot classifier with allowlist, denylist, and structural heuristics.
  - Multi-signal scoring matrix (`ua_suspicious`, `missing_accept_language`, `no_sec_fetch`, `ja4_mismatch`, `uniform_jitter`, `probe_hit_no_beacon`, `headless_js`, `labyrinth_hit`, `cross_surface`) mapping to `allow | warn | tarpit | challenge | trap | block`.
  - Single-use SHA-256 Proof-of-Work challenge tokens with TTL expiration, 30-day session grace downgrade, and self-contained HTML/JS challenge page (WebCrypto + pure-JS SHA-256 fallback).
  - Bounded-memory `Store` with configurable TTL eviction and size caps.
  - Pure-Rust `AllowlistCfg` supporting exact IPv4/IPv6, CIDR ranges, path globs, and trusted UA substrings.
  - Signed zero-width Unicode watermarking (`watermark`) woven into visible prose + `gk-ref-*` canary attribution + leak decoding.
  - Deterministic zero-RAM AI labyrinth generator (`labyrinth`) with `X-Robots-Tag: noindex, nofollow`.
  - O(1)-memory streaming HTML trap injector (`HtmlStreamInjector`) with no page-size cap.
  - Cross-surface token correlation across rotating IPs/sessions and portable `StateSnapshot` persistence/merge.
  - Built-in telemetry counters (`StatsSnapshot`) with JSON and Prometheus (`to_prometheus`) exposition.
  - Ed25519 agent mandates (`mandate`) with owner-signed quotas/paths/methods, anti-replay nonces, immediate revocation, tamper-evident Ed25519 hash-chained audit log, and side-effect-free `replay_compare`.
  - IETF RFC 9421 Web Bot Auth (`web_bot_auth`) supporting `Signature-Agent`, `Signature-Input`, `Signature`, Ed25519 JWKS directories (`RFC 7517`/`8037`), RFC 7638 thumbprints, anti-replay, and per-operator policies (`allow | paywall | tarpit | block`).
  - HTTP 402 / x402 v2 & Pay-Per-Crawl monetization (`paywall`) with `PAYMENT-REQUIRED`, `Crawler-Price`, signed `PAYMENT-SIGNATURE` receipts, prepaid operator credits, and `PAYMENT-RESPONSE` settlement headers.
  - OWASP MCP Top 10 security inspector (`mcp`) enforcing `tools/call` allowlists/denylists/quotas, optional verified-agent auth, SHA-256 TOFU pinning of `tools/list` tool schemas (anti-rug-pull), and Tool Poisoning / zero-width / BiDi (`U+202A..U+202E`, `U+2066..U+2069`) / Unicode Tag (`U+E0000..U+E007F`) smuggling detection.
  - Production observability primitives (`obs`): W3C `traceparent` parser/propagator, bounded in-memory `TraceBuffer`, structured NDJSON request log formatter, constant-time token comparison, and canonical URL path normalization (`normalize_path`).
  - Dual-channel Consent & AI Usage Notice layer (`consent`): machine-readable headers (`Content-Usage` per IETF AIPREF, `tdm-reservation` / `tdm-policy` per W3C TDMRep, `Link` / RSL), `/.well-known/tdmrep.json`, `/robots.txt` Content Signals merge, accessible no-JS RU/EN banner & combined PoW interstitial (`POST /__ghp/consent`), `consent_misrepresentation` signal, user-triggered agent & search crawler exemptions, and `GET /consent/evidence?sid=` export (`traps.prompt_injection` defaults to `false`).
  - Session identity & MCP hardening: HMAC-SHA256 signed `guard_sid` cookies, `X-Guard-Session` disabled by default, standard RFC 2104 HMAC-SHA256 in x402 receipts, per-IP/per-agent MCP quotas, MCP `2026-07-28` `Mcp-Method`/`Mcp-Name` header/body consistency checks, and Streamable HTTP SSE (`text/event-stream`) `tools/list` inspection.
  - Production proxy ops: HTTPS upstream connector (`--upstream-ca` + `webpki-roots`), connection/header/upstream timeouts & HTTP/2 stream limits, graceful drain on `SIGTERM`/`Ctrl+C`, observe-only `mode: "shadow"` (`--shadow`), `--strict-secrets`, `guardkit init --preset ...`, per-IP token-bucket rate limiter (`429 + Retry-After`), WebSocket `Upgrade` pass-through, live TLS hot-reload (`POST /reload-tls`), x402 v2 external facilitator client (`/verify` + `/settle`) + hybrid `POST /__ghp/topup` credit packs, SSRF-protected WBA JWKS auto-fetch, differentiated `train`/`ai-input`/`search`/`user-triggered` policies, `nav_velocity_linear` behavioral signal, production `deploy/` manifests (Helm, systemd, Grafana), and SHA-pinned CI/Release with `cargo-deny`, `dependabot.yml`, non-root Docker, `--locked` builds, CycloneDX SBOM, and SLSA build provenance attestations.
  - Two-channel JS beacon clock/rAF reconciliation (`clock_skew_js`, respecting `document.hidden`) and explicit `Verdict.unknowns`.
- **Standalone reverse proxy (`guardkit-proxy` / `guardkit` binary):**
  - Streaming HTTP/1.1 & HTTP/2 (`h2`) reverse proxy on `hyper 1.x` + `hyper-util` with hop-by-hop header sanitization, canonical normalized path forwarding (eliminating allowlist/upstream parser differentials), stream-bounded request body reads (`Limited`), `X-Guard-Proto`, `traceparent` / `X-Request-Id`, and `StreamingTrapBody`.
  - Optional TLS termination (`rustls` + `tokio-rustls`, enabled by default, advertising `["h2", "http/1.1"]` ALPN) with `PrefixedStream` pre-handshake `ClientHello` JA4 capture (`--tls-cert`, `--tls-key`).
  - Internal admin/observability server (`--admin-listen`) with optional constant-time Bearer / `X-Admin-Token` authentication (`--admin-token` / `GUARDKIT_ADMIN_TOKEN`), serving `/healthz`, `/readyz`, `/stats`, `/metrics`, `/traces`, `/reload`, `/decode`, `/state`, `/sync`, `/mandates`, `/mandates/revoke`, `/web-bot-auth/keys`, `/paywall/credits`, `/paywall/receipt`, `/mcp/pins`, `/audit`, and `/replay`.
  - Structured NDJSON request logging (`--log-json`), strict fail-fast `--config` parsing, atomic periodic + graceful `Ctrl+C` state persistence (`--state-file` including sessions, paywall credits, MCP tool pins, and mandate usage), offline watermark decoder (`--decode-watermark`), Ed25519 `--keygen`, and offline `--verify-audit`.
- **Tower/Axum middleware (`guardkit-axum`):**
  - `GuardMiddleware` / `GuardSvc` wrapping Tower services with mandate verification, full guard routes, semaphore-bounded tarpit, PoW, labyrinth, and HTML trap injection.
- **Thin in-app adapters (`adapters/` — G4):**
  - Zero-dependency Python adapters (`GuardKitWSGI` for Flask/WSGI, `GuardKitDjangoMiddleware`, `GuardKitASGI` for FastAPI/Starlette) and Node.js adapters (`expressMiddleware`, `fastifyHook`).
- **Benchmark lab & CI:**
  - Zero-dependency `lab/` suite (`guard.json`, `target_app.py`, `bench.py`, `Dockerfile`, `docker-compose.yml`) measuring Detection Rate, False Positive Rate, unanswered PoW flood issuance cost, clock/rAF spoof detection, audit chain integrity, policy replay, and watermark survival.
  - GitHub Actions CI running workspace tests, `--no-default-features`, `clippy -D warnings`, Python & Node adapter tests, and live `lab/bench.py`, plus tag-triggered multi-platform release workflow (`.github/workflows/release.yml`) publishing Linux/Windows/macOS binaries, `SHA256SUMS.txt`, and GHCR container images.
