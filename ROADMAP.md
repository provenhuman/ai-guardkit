# Roadmap

Living TODO for `ai-guardkit`. Shipped work is tracked in [CHANGELOG.md](CHANGELOG.md).

Priorities:
- **P0**: required before the first public release
- **P1**: v0.2
- **P2**: later or exploratory

Sizes are rough estimates for a single developer: **S** ≤ 1 day, **M** ≤ 1 week, **L** > 1 week.

> Standards in this space (MCP, Web Bot Auth, AIPREF, RSL, x402, Content Signals) and evasion tooling change every 1–3 months. Items that depend on drafts are marked _(draft)_. Re-check upstream specs before implementing them.

---

## P0: before public release

### Consent & AI Usage Notice layer (new)
Dual-channel notice that the resource is intended for humans and not for AI agents. Pair it with verifiable consent evidence.
- [x] **M** `consent` config section with these fields:
  - `mode`: `off | notice | interstitial`;
  - `interstitial_from_action`: default `challenge`;
  - `terms_version`, `terms_url`, `cookie_ttl_days`;
  - localized texts for humans and agents (RU/EN via `Accept-Language`);
  - exempt paths;
  - policy for user-triggered agents: `allow_with_notice | block | paywall`, default `allow_with_notice`.
- [x] **S** Machine-readable channel on every response:
  - `Content-Usage` _(draft: IETF AIPREF)_;
  - `tdm-reservation` / `tdm-policy` (W3C TDMRep);
  - `Link: <terms>; rel="license"`;
  - optional RSL license link.
- [x] **S** Serve or merge `robots.txt` with Content Signals (`search`, `ai-input`, `ai-train`) and `/.well-known/tdmrep.json` when upstream does not provide them.
- [x] **M** Human channel:
  - a non-blocking banner (`notice`, injected through `HtmlStreamInjector`), or a full interstitial;
  - a plain HTML form, so it works without JS and passes WCAG keyboard and screen-reader checks;
  - in `interstitial` mode, combine it with the PoW challenge page into one step.
- [x] **S** A visible "Notice to AI agents and automated systems" block in HTML. Never hidden text.
- [x] **M** `POST /__ghp/consent`:
  - set an HMAC-signed `guard_consent` cookie containing the terms hash, timestamp, and sid;
  - append a `consent_granted` row to the Ed25519 hash-chained audit log, with IP hash only (no raw IP), JA4, UA, and terms hash.
- [x] **S** New signal `consent_misrepresentation`: the session consented "as human", then tripped labyrinth, probe-without-beacon, headless telemetry, or cross-surface signals.
- [x] **S** Exemptions:
  - verified search crawlers (reverse DNS / published ranges / Web Bot Auth);
  - verified Web Bot Auth agents, which get a machine `403` JSON policy or a `402` offer instead of the banner;
  - allowlisted paths, `robots.txt`, `/.well-known/*`.
- [x] **S** Admin `GET /consent/evidence?sid=` exports a signed evidence bundle (consent + subsequent signals + watermark attributions).
- [x] **S** Change the default to `traps.prompt_injection = false`. The visible notice replaces hidden injection.
- [x] **S** Docs: legal positioning (browsewrap vs clickwrap), GDPR / 152-FZ data minimization, SEO interstitial caveats. Mark it as "not legal advice".
- [x] **M** e2e tests: notice injection, interstitial + PoW, consent cookie, audit row, misrepresentation escalation, crawler exemptions, machine headers.

### Security hardening
- [x] **M** Session identity hardening. Right now the client controls `guard_sid` and `x-guard-session`. Rotating them resets per-session MCP and mandate quotas and evades scoring history. To fix:
  - issue HMAC-signed session cookies;
  - ignore `x-guard-session` unless it comes from a trusted adapter;
  - add per-IP / per-agent quotas alongside per-session ones.
- [x] **M** MCP spec `2026-07-28` _(verify)_:
  - reject requests whose `Mcp-Method` / `Mcp-Name` headers disagree with the JSON-RPC body (header/body smuggling);
  - support stateless transport without `Mcp-Session-Id`.
- [x] **M** MCP Streamable HTTP: inspect `text/event-stream` (SSE) responses. Today `tools/list` poisoning and pin checks only run on buffered JSON.
- [x] **S** Startup warning or hard failure when the default `traps.watermark_secret` or `paywall.receipt_secret` is used with a non-loopback `--listen`.

### Network & operations
- [x] **M** HTTPS upstream support (`hyper-rustls` connector, SNI, CA bundle, optional mTLS).
- [x] **M** Timeouts and limits:
  - TLS `ClientHello` peek, header read, upstream connect/response, and idle;
  - max concurrent connections;
  - HTTP/2 stream limits (rapid-reset / CONTINUATION flood).
- [x] **S** Graceful drain on `SIGTERM` / `Ctrl+C`: stop accepting, finish in-flight requests with a deadline, then flush state.
- [x] **M** `mode: "shadow"` (observe-only): score, log, and trace without enforcing.
- [x] **S** `guardkit init --preset anti-scraper | publisher | mcp-gateway | agent-gateway` generates a config with fresh secrets.

### Supply chain
- [x] **S** Pin GitHub Actions by commit SHA. Add `cargo audit` and `cargo deny` to CI.
- [x] **S** Generate an SBOM (CycloneDX) and sign release artifacts and container images (cosign / SLSA provenance).

---

## P1: v0.2

### Scale & performance
- [x] **L** Shard the in-memory store (`DashMap` or sharded `Mutex`), and move audit signing off the hot path (batched / async append-only file).
- [x] **M** Per-IP token-bucket rate limiter that runs before expensive crypto (Ed25519, RFC 9421).
- [x] **M** Redis/Valkey state backend as an alternative to `/state` + `/sync`.

### Standards & interoperability
- [x] **M** Versioned protocol adapters (`McpProtocolVersion` `2025-03-26`..`2026-07-28`, `WebBotAuthRevision` `rfc9421-core` / `web-bot-auth-v1` / `web-bot-auth-v2`) plus conformance tests against official test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`: RFC 8037 Appendix A.3 / RFC 7638 thumbprints, RFC 9421, MCP, FoxIO JA4H, AIPREF/TDMRep/RSL).
- [x] **M** Fetch and cache Web Bot Auth JWKS directories from `Signature-Agent` automatically, with SSRF protection. Support Signature Agent Card _(draft)_.
- [x] **M** Real x402 facilitator adapter (`/verify`, `/settle`) for on-chain settlement. Switch self-hosted receipts to standard HMAC-SHA256.
- [x] **M** MCP OAuth 2.1 resource-server mode: RFC 9728 `/.well-known/oauth-protected-resource`, EdDSA/HS256 JWT validation with strict RFC 8707 `aud`/`iss`/`exp`/scope & per-tool scope enforcement, and default-on anti-token-passthrough (`Authorization` stripped before upstream).
- [x] **M** Differentiated AI usage policy: `train`, `ai-input`, `search`, and `user-triggered` instead of a single score axis. Verify vendor bots (GPTBot / OAI-SearchBot / ChatGPT-User, ClaudeBot / Claude-SearchBot / Claude-User, Google-Extended) by published IP ranges, reverse DNS, or Web Bot Auth.
- [x] **S** WebSocket `Upgrade` pass-through.

### Detection quality
- [x] **L** Realistic evaluation lab: [`lab/eval_suite.py`](lab/eval_suite.py) covering adversarial evasion profiles (memory-hard PoW relay block, stealth WebDriver, clock/rAF spoof, agentic linear crawler, consent lie + labyrinth, recon probes, optional live `curl_cffi` & Playwright plugins) and benign FP safety profiles (desktop/mobile Safari & Android, screen-reader/no-JS, background tabs, SPA XHR bursts, corporate NAT shared IP).
- [x] **M** Signed, hot-reloadable threat feed (JA4/JA4H, UA, CIDR, known browser/bot overrides), updated without recompiling (`GET/POST /feed` + `threat_feed.path`).
- [x] **M** FoxIO JA4H HTTP header-order fingerprinting (`X-Guard-JA4H`, OTLP/JSON traces, threat-feed matching). _(HTTP/2 SETTINGS fingerprinting & community JA4 DB updates follow later.)_
- [x] **M** Behavioral signals for agentic browsers and self-hosted agents: navigation linearity, depth/velocity, DOM/a11y-tree access patterns.
- [x] **M** Raise the cost for native PoW solvers: memory-hard token-seeded scratchpad (`pow_memory_kib`, default `64` KiB, configurable up to `4096` KiB, bit-exact across Rust & Browser JS) plus TLS `JA4` and signed `guard_sid` session binding (`pow_bind_tls`).

### Observability & deployment
- [x] **M** OTLP trace/metric export (OpenTelemetry).
- [x] **S** TLS certificate hot reload (cert-manager / ACME).
- [x] **M** Helm chart, systemd unit, Grafana dashboard JSON.
- [x] **S** README focus: structured Table of Contents, Documentation Map, and preset-first quick start.

---

## P2: later / exploratory
- [x] **L** Gateway preset for self-hosted LLM endpoints (OpenAI-compatible `/v1/*`, Ollama, vLLM) and self-hosted MCP servers: constant-time gateway API keys (LLMjacking protection), model allow/deny lists, rolling token/request quotas, prompt DLP (`block` or `redact`), prompt-injection filtering, streaming pass-through, and audit (`guardkit init --preset llm-gateway`).
- [x] **L** Optional local behavioral classifier (`--features ml-classifier`, `crates/guardkit-core/src/classifier.rs`: zero-dep logistic & 2-layer MLP JSON weights with explicit missingness mask and `min_observed_features` guard). Default build remains a minimal single static binary.
- [x] **L** Policy as data (`crates/guardkit-core/src/policy_dsl.rs`: zero-dep, depth-bounded declarative `"policies"` engine in `guard.json` with CIDR/glob/header/signal/unknowns predicates, `POST /reload` hot-reload, and `guardkit doctor` validation).
- [x] **M** Integrations: ready-to-use templates for NGINX (`deploy/nginx/`), Caddy (`deploy/caddy/`), Traefik (`deploy/traefik/`), Envoy (`deploy/envoy/`), and Kubernetes ingress-nginx (`deploy/k8s/`).
- [x] **M** RSL license serving (`GET /.well-known/rsl.xml`) with automatic `ai-train` prohibition and optional `x402` pay-per-inference terms.
- [x] **M** Compliance evidence reports (`GET /compliance/report`) bundling active TDM/AIPREF opt-out policy, privacy-minimized consent totals, and Ed25519 hash-chained violation proofs.

---

## P1.5: Production Tuning & Operator Loop (shipped)
Tools that let an operator safely tune thresholds, diagnose false positives/negatives, guard against bad config rollouts, and calibrate optional classifier weights on real production logs:
- [x] **M** `guardkit replay-logs --logs <ndjson> --config <candidate.json>`: offline what-if replay over full `--log-json` traffic (including `allow`/`score=0` rows, declarative `policies`, `allowlist`, and optional `--features ml-classifier`), printing an action transition matrix and FP/FN delta before rollout.
- [x] **S** `guardkit explain --logs <ndjson> [--trace-id <id>] [--only-flagged]`: human-readable incident breakdown of triggered signals, `unknowns`, policy matches, and actionable tuning hints.
- [x] **M** FP Circuit-Breaker (`fp_guard` config + Prometheus `guardkit_fp_guard_tripped` / `guardkit_fp_guard_active`): rolling-window monitor tracking enforcement spike rate among browser-classified TLS traffic (`tls_browser=true`) with optional `auto_shadow: true` fail-safe downgrade and audit event.
- [x] **M** `tools/train_classifier.py`: zero-dependency Python calibration/training script consuming labeled production `--log-json` logs, enforcing benign-group FPR caps and missingness masks, and exporting validated `model.json` weights for `classifier.model_path`.
