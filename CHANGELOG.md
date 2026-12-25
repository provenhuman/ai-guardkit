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
- **Standalone reverse proxy (`guardkit-proxy` / `guardkit` binary):**
  - Streaming HTTP/1.1 reverse proxy on `hyper 1.x` + `hyper-util` with hop-by-hop header sanitization and `StreamingTrapBody`.
  - Optional TLS termination (`rustls` + `tokio-rustls`, enabled by default) with `PrefixedStream` pre-handshake `ClientHello` JA4 capture (`--tls-cert`, `--tls-key`).
  - Internal admin/observability server (`--admin-listen`) serving `/healthz`, `/stats`, `/metrics`, `/decode`, `/state`, and `/sync`.
  - Atomic periodic state persistence (`--state-file`) and offline watermark decoder CLI (`--decode-watermark`, `--decode-watermark-file`).
- **Tower/Axum middleware (`guardkit-axum`):**
  - `GuardMiddleware` / `GuardSvc` wrapping Tower services with full guard routes, semaphore-bounded tarpit, PoW, labyrinth, and HTML trap injection.
- **Benchmark lab & CI:**
  - Zero-dependency `lab/` suite (`guard.json`, `target_app.py`, `bench.py`, `Dockerfile`, `docker-compose.yml`) measuring Detection Rate, False Positive Rate, latency, and watermark survival.
  - GitHub Actions CI running workspace tests, `--no-default-features`, `clippy -D warnings`, and live `lab/bench.py`.
