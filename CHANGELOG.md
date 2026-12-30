# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.5] - 2026-12-30

### Security & Startup Hardening
- **Fail-Closed Startup Guards (`guardkit_proxy::doctor`, `main.rs`):**
  - Added `validate_startup_guards`, refusing to start (`exit 2`) on non-loopback `--admin-listen` without `--admin-token` / `GUARDKIT_ADMIN_TOKEN` (enforced even when `--listen` is loopback) and on non-loopback `--listen` with `--trust-proxy` and empty `proxy.trusted_proxy_cidrs`. The lab-only `--allow-insecure-defaults` override downgrades refusals to warnings only when neither `--strict` nor `--strict-secrets` is enabled.
  - Normalized empty/whitespace `--admin-token` values to `None` so blank tokens cannot bypass authentication guards.
  - Upgraded `guardkit doctor`'s `unscoped_trust_proxy` check to `Fail` on non-loopback listeners (remains `Warn` on loopback).

### Fixed
- **Strict `x402 v2` Offer Timeout Matching (`guardkit_core::paywall`):**
  - `validate_external_payment_payload_strict` now verifies `accepted.maxTimeoutSeconds` against `paymentRequirements.maxTimeoutSeconds` (requiring `u64`, rejecting mismatches and strict-mode omissions with `payment_requirements_mismatch` / `invalid_payment_accepted`, while preserving explicit omission allowance in compatibility mode).
- **Accurate Upstream Outcome Attribution (`guardkit_proxy::proxy`):**
  - Introduced structured `UpstreamOutcome` (`NotReached`, `TransportError`, `Responded(u16)`) across `mcp_flow.rs`, `llm_flow.rs`, and `pipeline.rs` so `upstream_status_class`, `enforced_action`, and `enforcement_source` accurately distinguish pre-upstream denials, upstream transport failures, post-upstream MCP `tools/list` rug-pull blocks (`2xx` -> `502`), and shadow-mode observations.

### Reliability
- **Supervised Background Tasks (`guardkit_proxy::supervisor`, `redis_sync.rs`, `otlp.rs`, `main.rs`):**
  - Added `spawn_supervised` panic supervision with explicit error logging and bounded exponential backoff (`1s`..`30s`) for background `redis_sync`, `otlp_exporter`, and periodic `state_file` flusher tasks, with race-free graceful shutdown draining.

## [0.5.4] - 2026-12-30

### Security
- Updated `curve25519-dalek` from `4.1.3` to `4.1.4` in `Cargo.lock` to resolve `RUSTSEC-2026-0620`.

### Added
- **Observability & Stage-Separated Telemetry (`guardkit_core::obs`, `stats`, `guardkit_proxy::pipeline`):**
  - Added `config_version`, `core_decision`, `policy_action`, `shadow_mode`, `enforced_action`, `enforcement_source`, and `upstream_status_class` (`1xx`–`5xx` / `not_reached` / `upstream_error`) to `TraceRecord` and `--log-json` output while preserving the legacy `action` field for compatibility.
  - Added `process_epoch`, `process_started_at_s`, `config_changed_at_s`, `counters_scope` (`"process_cumulative"`), `inspected_allow_total` (exact denominator for `allow_unverified_session_total`, excluding allowlist/mandate/Web Bot Auth), `html_responses_injectable_total`, `js_trap_pages_injected_total`, `stage_*` aggregate maps, `stage_shadow_requests_total`, and `stage_shadow_rate_limited_enforced_total` to `StatsSnapshot` and Prometheus exposition.
  - Recorded traces for MCP `GET` OAuth 2.1 `401`/`403` denials.
- **Spring Boot 4 Companion Starter (`adapters/java/` `0.3.0`):**
  - Added `guardkit-spring-boot4-starter` (Spring Boot `4.2.1` / Spring Framework `7.1.1`) alongside the maintained `guardkit-spring-boot-starter` (`3.5.16`), isolating BOM imports so both share `guardkit-java-core` cleanly with identical package names, annotations, and `guardkit.*` properties.
- **Direct Shadow Feature Export Import (`tools/train_classifier.py`):**
  - Added exact order-independent import for `guardkit.features.v1` (`obs.shadow_feature_export_path`) preserving `null` unobserved slots, with strict validation of schema version, key set, types, finiteness, and `[0.0, 1.0]` bounds. Conflicts with `ml_features` or unknown schemas now fail explicitly (exit `2`) without falling back to heuristics.

### Changed
- Decoupled non-blocking `macos-arm64` release asset upload from core release publishing in `.github/workflows/release.yml`, expanded nightly `guardkit doctor` preset checks (`llm-gateway`) and interop verification in `.github/workflows/security-nightly.yml`, and resolved Rust 1.101 clippy lints (`clippy::large_enum_variant`, `clippy::field_reassign_with_default`).

## [0.5.3] - 2026-12-29

### Fixed & Stabilized
- **Stable MCP Profile Identity & Explicit Verification Selection (`guardkit_core::manifest`, `verifier`, `verify_cli`):**
  - `ManifestEndpointEntry.scope` for MCP endpoints is now always `POST {origin}{scope_key}` regardless of how many sibling profiles share the same route (`1 -> 2 -> 1` and reordering leave every profile's identity invariant; plain default `/mcp` remains `POST {origin}/mcp`).
  - Added `BuyerPolicyCfg.mcp_profile` / `mcp_protocol_version`, `canonical_mcp_target_scope`, and `guardkit verify --mcp-profile PROFILE --mcp-protocol-version VER --scope SCOPE` (sending read-only `MCP-Protocol-Version` on `tools/list` when specified).
  - Verifier refuses to guess when multiple MCP profiles share a plain route (`INCOMPARABLE` / `stop` with explicit selector guidance) and never transfers an approval from one profile (e.g. `public`) to another (e.g. `staff`).
  - Documented the stable identity and disambiguation contract in `docs/VERIFIED_MANIFEST_SPEC.md`.
- **Unified Config Validation, CLI Ergonomics & Diagnostics (`config.rs`, `lib.rs`, `main.rs`, `doctor.rs`, `ops_cli.rs`):**
  - Added `Config::validate()` checking `mode` (`enforce`/`shadow`), `thresholds` (`<= 100`), `fp_guard` bounds, `policies`, `paywall`, and `manifest`; enforced on both startup and `POST /reload`.
  - Added `-V` / `--version` printing `guardkit <version>`.
  - Replaced silent exits on missing flag values across `replay-logs`, `explain`, `doctor`, and `verify` with explicit error messages, and validated `explain --limit` as a positive integer.
  - Extended `guardkit doctor` to validate `config`, `--listen`, `--upstream`, inverted thresholds, and zero-address `paywall.pay_to` placeholders.
  - Extended `guardkit explain` to parse and display `proto` and `h2fp`.
- **Companion Adapter Parity & CI/Docs Consistency:**
  - Python (`adapters/python/guardkit_adapter.py`) and Node.js (`adapters/node/index.js`) adapters now support constant-time `origin_token`/`originToken` verification (fail-closed `403` in middleware when missing/invalid), parse `X-Guard-JA4H`, `X-Guard-H2FP`, `X-Guard-Payment`, and `X-Guard-Payment-Status`, recognize both `verified:` and `web-bot-auth:`, and match proxy recon-scanner UA patterns.
  - Java core adapter (`guardkit-java-core`) now exposes and parses `X-Guard-JA4H` and `X-Guard-H2FP`.
  - Added `python3 tools/verify_manifest_interop.py` to `.github/workflows/ci.yml` and updated `README.md` and `examples/verified-manifest/README.md`.

## [0.5.2] - 2026-12-29

### Fixed & Hardened
- **Pre-Pay Verifier (`guardkit_core::verifier`):**
  - Manifest-only verification without live probe or verified observer evidence now fails closed (`stop` + `NO_HISTORY`) instead of returning `allow`.
  - Enforced strict scope binding across `buyer_approved`, independent directory observations, and publisher manifest endpoint lookup (`INCOMPARABLE` / `MANIFEST_MISMATCH` -> `stop`).
  - Enforced profile-coverage checks: active observed profiles missing from `buyer_approved` (`x402` / `mcp`) never auto-`allow`, and expected profiles marked `unavailable` / `incomplete` trigger `retry` / `go_small` instead of silently passing.
  - Replaced pairwise-against-first observer checking with order-independent cross-source discrepancy detection across **all** verified same-scope sources (including `local_live`), producing deterministic sorted discrepancy lists.
  - Added manifest revision rollback and same-revision digest conflict rejection (`approved.manifest_revision` / `manifest_digest`).
  - Added `BuyerPolicyCfg.max_clock_skew_s` (default `60s`) so future-dated observer timestamps are flagged `OBSERVATION_STALE` (`retry`) rather than treated as fresh.
  - Required explicit `"tools"` arrays on every MCP `tools/list` page (`result: {}` is `incomplete`, never an empty complete catalog; explicit `"tools": []` remains `complete`).
  - Used order-independent `"{scheme}:{network}:{asset}"` offer map keys when an HTTP `402` challenge lists multiple offers in `accepts` (preserving `"main"` for single-offer challenges and rejecting duplicate ambiguous keys).
  - Added `baseline_compared` to `BuyerVerificationReport`; localized `en`/`ru` summaries now report `"unchanged"` / `"без изменений"` **only** when a prior approved baseline was actually compared, and render canonical `SCREAMING_SNAKE_CASE` event codes alongside localized Russian explanations.
- **Read-Only Live Prober (`guardkit_proxy::verify_cli`):**
  - Maps `5xx`/`429`/network errors to `unavailable` (not `not_applicable`), parses HTTP `402` challenges returned on `POST` routes (`GET` `405`), and surfaces probe notes into `report.reasons` on non-`allow` verdicts.
- **Publisher Manifest Lifecycle (`guardkit_core::manifest`, `lib.rs`, `inspect.rs`, `admin.rs`):**
  - Preserves multiple approved MCP catalog scopes on the same route distinctly and deterministically regardless of input order; adds optional `manifest.allowed_mcp_profiles` allowlist for restricting which profiles appear publicly.
  - Preserves monotonic `prev_manifest_digest` history chains cleanly across restarts (never interleaving unpersisted boot revisions with persisted history; chains a new revision only when active configuration changed).
  - Automatically republishes the signed manifest revision on `try_reload_config` when active approved/paywall state changed (still strictly excluding `pending` MCP drafts), and exposes `manifest_stale` on `GET /manifest`.

### Added
- **Spec, Strict JSON Schema & Interop Tooling:** documented exact byte-level `catalog_sha256`, per-tool v2 `null` serialization, multi-offer keying, clock-skew, and rollback rules in `docs/VERIFIED_MANIFEST_SPEC.md`; tightened `specs/verifier-observation-v1.schema.json` with shared `$defs` for `observed_x402` and `observed_mcp`; added standalone Python interop verifier `tools/verify_manifest_interop.py`.

## [0.5.1] - 2026-12-29

### Added
- **Buyer & Directory Pre-Pay Verification Library (`guardkit_core::verifier`):** pure, panic-free, zero-dependency verification engine (`#![forbid(unsafe_code)]`) providing:
  - Read-only parsers for HTTP `402 Payment Required` / x402 v2 challenges (`PAYMENT-REQUIRED` header or JSON body) and paginated MCP `tools/list` responses with explicit `complete` / `incomplete` / `unavailable` status.
  - Canonical, deduplicated diffing (`PAYEE_CHANGED` / `PRICE_CHANGED` never double-count the resulting aggregate `challenge_sha256` change; incomplete scans never emit `TOOL_REMOVED`).
  - Independent verification across any number of distinct directory/observer keys (zero brand coupling, no auto-trust, never averages conflicting sources — discrepancies surface both observer IDs and timestamps and trigger `stop`).
  - Deterministic local buyer policy engine (`allow` / `go_small` / `retry` / `stop`), dynamic `OBSERVATION_STALE` freshness evaluation, and separate localized (`en` / `ru`) human-readable summary rendering strictly from verified facts.
- **Read-Only `guardkit verify` CLI (`guardkit_proxy::verify_cli`):** supports offline, live read-only (`--url`, `--probe-mcp`), and hybrid verification modes, optional signed observation output (`--sign-observation-key`, `--write-observation`), multi-observer verification (`--observation`, `--trusted-observer ID=PUBHEX`), `--json` output, and deterministic exit codes (`0=allow`, `10=go_small`, `11=retry`, `12=stop`). Hard safety invariants: never sends `tools/call`, never calls `/__ghp/topup`, never sends `PAYMENT-SIGNATURE`, and never forwards `Authorization` tokens.

### Fixed & Improved
- Added `#[derive(Default)]` to `guardkit_core::obs::TraceRecord` for easier fixture construction across external consumers.
- Added at most one short (`25ms`) bounded follow-up read in `tls.rs` when an HTTP/2 client splits the 24-byte connection preface from its initial `SETTINGS` frame across separate TLS records, eliminating intermittent empty `h2fp` reads without risking handshake deadlock.

## [0.5.0] - 2026-12-29

### Added
- **Publisher Verified Manifest (`guardkit.publisher-manifest.v1`):** opt-in `manifest` config module (`guardkit_core::manifest`, `#![forbid(unsafe_code)]`, zero new dependencies) publishing Ed25519-signed approved-state manifests with independent `x402` and `mcp` profiles:
  - Canonical SHA-256 digests (`pay_to_sha256`, `challenge_sha256`, `catalog_sha256`, `tools_v2`, `manifest_digest`) invariant to JSON key order, whitespace, and `tools/list` pagination splits.
  - Public read-only well-known endpoints when `manifest.enabled = true`: `/.well-known/guardkit-manifest.json`, `/.well-known/guardkit-manifest/history.json`, and `/.well-known/guardkit-manifest/jwks.json`.
  - Strict origin domain binding, domain-separated Ed25519 signing (`guardkit/publisher-manifest/v1\n`), monotonic revision history (`prev_manifest_digest` chain), key rotation (`active` -> `rotated`), and revocation (`revoked` rejected during verification).
  - Strictly excludes unapproved `pending` or `revoked` MCP catalog drafts; explicit `POST /mcp/pins` (`approve_scope`, `restore_scope`, `revoke_scope`) auto-publishes a fresh signed manifest revision.
  - Admin endpoints: `GET /manifest`, `POST /manifest/publish`, `POST /manifest/keys/rotate`, `POST /manifest/keys/revoke`.
  - Offline CLI verification: `guardkit --verify-manifest FILE --jwks FILE [--origin URL]`.
  - Persistence via `StateSnapshot` (`manifest_history`, `manifest_keys`), startup validation, `default_secret_warnings` fail-closed check for missing persistent `signing_key_hex`, and `guardkit doctor` checks (`manifest_enabled` / `manifest_ephemeral_key` / `manifest_invalid`).
- **Verifier Observation Schema (`guardkit.verifier-observation.v1`):** domain-separated Ed25519-signed observation schema separating `publisher.updated_at` from `observation.checked_at`, tracking per-profile completeness (`complete`/`incomplete`/`unavailable`/`not_applicable`), observer `first_seen_at`, and the canonical event vocabulary (`PAYEE_CHANGED`, `PRICE_CHANGED`, `TOOL_DEFINITION_CHANGED`, `TOOL_ADDED`, `TOOL_REMOVED`, `MANIFEST_MISMATCH`, `OBSERVATION_STALE`, `CATALOG_INCOMPLETE`, `NO_HISTORY`, `INCOMPARABLE`).
- **Open Spec, JSON Schemas & Signed Interop Examples:** added `docs/VERIFIED_MANIFEST_SPEC.md`, Draft 2020-12 JSON Schemas (`specs/publisher-manifest-v1.schema.json`, `specs/verifier-observation-v1.schema.json`), and reproducible signed fixtures under `examples/verified-manifest/` verified in `crates/guardkit-core/tests/conformance_vectors.rs`.

## [0.4.2] - 2026-12-29

### Added
- **Multi-node atomic prepaid credit ledger (`store.redis_atomic_credits`):** opt-in Redis/Valkey Lua (`EVAL`) atomic `reserve_credit`, `commit_reservation`, and `refund_reservation` operations (plus `HINCRBY` `add_credits` and `HGET` `balance_of` / `reserved_of`) preventing parallel double-spend across horizontally scaled GuardKit nodes and guaranteeing refunds never over-refund. Wired into `authorize_paywall` / `finalize_authorized_paywall` (with async RAII `Drop` refund), `POST /__ghp/topup`, `POST /paywall/credits`, and `guardkit doctor` (`[PASS] redis_paywall_atomic` when enabled, keeping `[WARN] redis_paywall_single_writer` for snapshot-only mode). Bounded RESP2 Array parsing added to `redis_sync.rs`.
- **HTTP/2 initial frame fingerprinting (`h2fp`):** pure-Rust, panic-free HTTP/2 client connection preface & initial frame parser (`guardkit_core::h2fp`, `#![forbid(unsafe_code)]`) extracting Akamai-style `SETTINGS` order/values, stream-0 `WINDOW_UPDATE`, and initial `PRIORITY` frames into a deterministic `h2_{12hex}` hash. Captured in `tls.rs` via a single bounded non-looping peek (<= 1024 bytes, 2s timeout, avoiding HTTP/2 handshake deadlocks), stripped on ingress and forwarded as authoritative `X-Guard-H2FP`, recorded in `TraceRecord` / structured JSON logs, and exported as OTLP span attribute `guardkit.h2fp`.
- **Fuzzing harness & deterministic parser smoke suite:** added standalone `fuzz/` crate (`cargo-fuzz` / `libfuzzer-sys`, kept outside the root workspace) with 7 targets (`fuzz_ja4`, `fuzz_ja4h`, `fuzz_h2fp`, `fuzz_stream_inject`, `fuzz_mcp`, `fuzz_policy_dsl`, `fuzz_normalize_path`), plus `crates/guardkit-core/tests/parser_fuzz_smoke.rs` running 2,800 deterministic PRNG-mutated adversarial inputs across all 7 parsers on stable Rust during `cargo test --workspace`.
- **Opt-in pre-decision shadow feature export (`obs.shadow_feature_export_path`):** appends `guardkit.features.v1` JSONL snapshots (`PreDecisionFeatureSnapshot`) strictly before ML classifier scoring and declarative policy overrides, preserving explicit `null` (`None`) missingness for unobserved channels alongside `ja4`, `ja4h`, and `h2fp`.

## [0.4.1] - 2026-12-29

### Security & Reliability
- **Strict MCP `tools/call` payment boundary (JSON & SSE):** deferred x402/prepaid settlement now runs ONLY after HTTP `2xx` and a valid JSON-RPC response matching the request `id` with an object `result` and `isError != true` (rejecting `error`, `result.isError: true`, empty/malformed bodies, mismatched `id`, and truncated SSE streams without settling or burning credits/receipts).
- **Durable x402 settlement journal & `settlement_pending` reconciliation:** `StateSnapshot` now persists `paywall_settlements` (`pending`, `uncertain`, `settled`) with original agreed terms (`amount_atomic`, `asset`, `network`, `resource`, `transaction`); `settlement_pending` responses return `202 Accepted` with `x-guard-persist-status`, survive restarts, reconcile via `GET /status/{tx}` using an atomic single-winner CAS transition (`Pending -> Settled`, preventing duplicate topup grants or duplicate MCP deliveries under concurrent confirmation), preserve original agreed receipt amounts across price changes, clear cached bodies after delivery, and bypass new-call execution quota checks when delivering an already-executed pending result. When `--state-file` is configured and persisting the confirmation fails on disk, GuardKit rolls back the in-memory confirmation, withholds the payload (and reverts any topup credit grant), and returns `503 Service Unavailable` (`x-guard-persist-status: error`, `retryable: true`) for single-delivery recovery in the same process or after restart. Pending topup confirmations now use two-phase staged credit isolation (`try_stage_pending_topup` -> `fsync` -> `commit_staged_topup` / `abort_staged_topup`, keeping staged balances included in `export_credits()` yet unreservable until persisted), and `PaywallEngine` tracks `clawback_reserved` so rolling back a topup while a credit is reserved cannot mint unbacked credits on refund.
- **Atomic prepaid credit reservations:** concurrent `tools/call` requests with `balance = 1` atomically reserve credits before upstream execution (with RAII `Drop` refund safety), guaranteeing at most one upstream execution per credit.
- **MCP execution quota isolation:** `402 Payment Required` challenges and per-tool OAuth 2.1 scope denials no longer consume `max_calls_per_session` / `max_calls_per_ip` execution quotas.
- **Unified payment lifecycle headers & Java adapter sync:** upstream requests now receive honest pre-settlement headers (`X-Guard-Payment: authorized:<payer>` / `reserved:<payer>`, `X-Guard-Payment-Status`, `X-Guard-Payment-Method`), reserving `paid:` / `settled` strictly for confirmed settlements; `GuardContext` in `guardkit-java-core` now parses `PaymentStatus` and enforces `isPaid() == false` for pre-settlement headers.
- **Strict x402 v2 validation & config fail-closed:** `PaywallCfg::validate()` validates prices, `asset_decimals`, CAIP-2 `network`, `pay_to`, `public_origin`, and timeouts on startup and `POST /reload`; `try_build_challenge` never emits `amount: "0"` on config error; external `PAYMENT-SIGNATURE` supports standard Base64 (`+`/`/`) and validates `x402Version == 2`, non-empty `payload` object, and `accepted` offer match (with opt-in `paywall.strict_x402_v2 = true` requiring `accepted`); facilitator calls enforce a single end-to-end timeout covering both headers and body download.
- **Honest persistence reporting & Redis multi-node boundary:** `POST /paywall/credits`, `POST /__ghp/topup`, and durable settlement transitions report `persist_status` / `x-guard-persist-status` (`"persisted"` | `"not_configured"` | `"error"`), `persisted`, and `persist_error`, and `THREAT_MODEL.md` explicitly documents the `1s` poll interval and single-node boundary for prepaid credit sync.
- **Redis credit import safety & startup restore split:** `StateSnapshot` now carries `origin_instance_id`, `import_credits` / `import_state_periodic` only insert missing accounts (never overwriting local balances including `0` via `max()`), preventing single-node periodic `sync_once` from resurrecting spent or aborted staged credits; startup now uses read-only `restore_from_redis`, `main.rs` and `guardkit doctor` emit `redis_paywall_single_writer` warnings when `paywall.enabled` is combined with `store.redis_url`, and background OTLP/Redis shutdown runs after active HTTP request drain finishes.
- **Fail-closed `threat_feed.path` hot-reload:** `ThreatFeedStore::validate_signed` validates expiration, trusted publisher, Ed25519 signature, and anti-rollback version before `try_reload_config` mutates any runtime state; missing, malformed, or rolled-back feed files now fail closed leaving active config and feed versions unchanged.
- **OTLP batch accounting, unified timeout & multi-batch shutdown:** `post_otlp_json_with_timeout` enforces a single deadline across headers and body read, re-queues retryable (`429`/`5xx`/transport/timeout) trace batches (counting queue overflow and permanent `4xx` drops in `traces_dropped_otlp_total`), exports metrics independently with `guardkit_otlp_metrics_export_errors_total`, and drains multiple trace batches via `flush_all_with_deadline` on shutdown.
- **`guardkit-axum` Tower readiness & shadow capacity parity:** `GuardSvc::poll_ready` now delegates to `inner.poll_ready(cx)` and `call` swaps the polled-ready instance using `std::mem::replace`; `GuardSvc` now respects both `rate_limit.enforce_in_shadow` and `fp_guard.auto_shadow` identically to `guardkit-proxy`.
- **Consistent `robots.txt` Content Signals & RSL policy:** `render_rsl_xml` now permits `search` strictly when `purpose_policies.search == "allow"`, and `merge_robots_txt` derives `search`, `ai-input`, and `ai-train` signals consistently from `purpose_policies` and `tdm_reservation` while preserving manually configured `Content-Signal:` directives verbatim.
- **Canonical `X-Guard-*` verdict headers on LLM routes:** `llm_flow.rs` now strips payment/OAuth spoof headers and injects the shared `inject_verdict_headers` set (`X-Guard-Score`, `X-Guard-Action`, `X-Guard-Proto`, `X-Guard-Agent`, `X-Guard-Unknowns`, `X-Guard-JA4`, `X-Guard-TLS-Browser`, `X-Guard-JA4H`, `X-Guard-Shadow`) matching HTTP and MCP routes so Python, Node.js, and Java adapters keep authoritative proxy context on LLM endpoints.
- **Shadow mode parity in Python & Node.js adapters:** `GuardContext` now exposes `shadow` (trusted strictly when `source == "proxy"`), and `GuardKitWSGI`, `GuardKitDjangoMiddleware`, `GuardKitASGI`, `expressMiddleware`, and `fastifyHook` honor `X-Guard-Shadow: true` by default (`honor_shadow` / `honorShadow` opt-out available) without blocking observe-only rollouts.
- **Spring Boot MDC save/restore:** `GuardKitServletFilter` now snapshots and restores previous values of all touched SLF4J MDC keys (including on downstream exceptions) without disturbing unrelated keys.
- **Helm chart & `lab/` hardening (`guardkit doctor` alignment):** bumped Helm chart `version`/`appVersion`/`image.tag` to `0.4.1`, added `existingConfigSecret`, `adminListen`, `defaultMode: 288` (`0440`) on the mounted `config` Secret/ConfigMap volume (paired with `fsGroup: 10001`), scoped `proxy.trusted_proxy_cidrs`, and template fail-closed guards for non-loopback unauthenticated admin or default secrets; restricted `lab/docker-compose.yml` ports to `127.0.0.1`, configured `GUARDKIT_ADMIN_TOKEN`, and restricted `/etc/guardkit/guard.json` in `lab/Dockerfile` to `--chown=guardkit:guardkit --chmod=0640`.
- **Full MCP `tools/list` catalog integrity & access-profile isolation:** linked multi-page `cursor`/`nextCursor` accumulation (rejecting unlinked standalone final pages and cursor loops), non-secret catalog scopes (`route` + OAuth/agent access profile + protocol version), order- and split-independent v2 canonical catalog hashing (`outputSchema` + `annotations`), managed `approved`/`observed`/`pending`/`history` baselines with strictly monotonic unique version IDs persisted in `StateSnapshot`, immediate v2 page-level blocking (`502`) of mutated definitions (`description`, `inputSchema`, `outputSchema`, `annotations`) or newly added tools on any page (including first and intermediate paginated pages), bounded (32-page) server-side `nextCursor` follow-up so the complete changed candidate still stages into `pending` even when clients stop on `502`, explicit re-approval of revoked initial catalogs without global reset, admin `GET /mcp/catalogs` + `POST /mcp/pins` (`approve_scope`, `restore_scope`, `revoke_scope`), and single-snapshot `Config` threading through MCP requests.

## [0.4.0] - 2026-12-27

### Security & Hardening
- **`#![forbid(unsafe_code)]` & Threat Model:** enabled `#![forbid(unsafe_code)]` across `guardkit-core`, `guardkit-proxy`, and `guardkit-axum`, and published `THREAT_MODEL.md` documenting hard security boundaries vs. defense-in-depth heuristics and opt-in module isolation.
- **Fail-closed startup defaults:** default `--listen` changed to `127.0.0.1:8080`; binding any non-loopback address with built-in default secrets now fails closed by default (use `guardkit init --preset ...` or explicit `--allow-insecure-defaults` for local labs).
- **Watermark HMAC-SHA256 (`w2`):** upgraded zero-width watermark authentication from 32-bit `sha256` to 64-bit RFC 2104 HMAC-SHA256 verified in constant time (`constant_time_eq`), retaining legacy `w1` decode compatibility.
- **Multi-record fragmented TLS `ClientHello` JA4 reassembly:** `ja4.rs` and `tls.rs` now reassemble fragmented `ClientHello` handshakes across consecutive TLS Handshake records (`<= 16 KiB`, `<= 16` records) before forwarding raw bytes untouched to `rustls`.
- **Atomic `RuntimeBundle` reload (`POST /reload`):** pairs `Config`, `config_version`, and loaded classifier model in a single immutable snapshot; invalid policies or missing/corrupt `model_path` are rejected with HTTP `400` without mutating active state.
- **Capacity protection in shadow mode:** added `rate_limit.enforce_in_shadow` (default `true`) so per-IP rate limiting stays active even in `--shadow` or `fp_guard.auto_shadow`.
- **Crash-safe prepaid credits persistence:** `save_state_file` now serializes writes under a lock and calls `sync_all()` (`fsync`) before atomic `rename`; `POST /__ghp/topup` and `POST /paywall/credits` synchronously flush `--state-file` before returning `200 OK`, and credit deductions trigger a `<= 1s` background flush.
- **SEO & machine-endpoint hygiene:** `/robots.txt`, `/.well-known/tdmrep.json`, and `/.well-known/rsl.xml` now emit `X-Robots-Tag: noindex, nofollow` (preserving upstream `X-Robots-Tag` on `/robots.txt` when set).

### Fixed & Improved
- **Modularized `guardkit-core`:** split monolithic `lib.rs` (4,200+ lines) into focused `lib.rs` (~630 lines), `gateways.rs`, `inspect.rs`, and `tests.rs` with zero public API changes.
- **Trainer & Replay rigor:** `tools/train_classifier.py` now evaluates exact exported `f32` weights (`>=`) on chronological/external holdouts, refuses export with `no_feasible_threshold` when no threshold satisfies `max_fpr` with `tp > 0`, and aligns `POST` navigation masks with the core; `replay_compare` and `guardkit replay-logs` segregate unreproducible rows (`policy_rule`, `ml_behavioral_score`, `header:*`/`ua`) from reproducible diff totals.
- **Independent JS & ingress telemetry:** split `js_env_seen`/`js_clock_seen` and `last_js_env_measurement_s`/`last_js_clock_measurement_s` in `Session`, wired continuous `timing_regularity` and `nav_velocity_ratio` into `BehavioralFeatures`, and added ingress/completion/eviction/drop counters plus `upstream_ttfb_ms` in `TraceRecord`.

### Added
- **Versioned protocol adapters & conformance test vectors:** `McpProtocolVersion` (`2025-03-26`..`2026-07-28`, `mcp.allowed_protocol_versions`), `WebBotAuthRevision` (`rfc9421-core`, `web-bot-auth-v1`, `web-bot-auth-v2`, `web_bot_auth.min_revision`), and official protocol conformance tests in `crates/guardkit-core/tests/conformance_vectors.rs` (IETF RFC 8037 Appendix A.3 / RFC 7638 Ed25519 JWK thumbprints, RFC 9421, MCP, FoxIO JA4H, AIPREF/TDMRep/RSL).
- **Declarative Policy-as-Data engine (`policy_dsl.rs`):** zero-dependency, depth-bounded `"policies"` rule list in `guard.json` supporting `all`/`any`/`not` predicates over `path`, `method`, `ua`, `ip` (CIDR), `ja4`, `ja4h`, `tls_browser`, `score`, `action`, `session_verified`, `signal`, `unknown`, and `header:<name>`, hot-reloadable via `POST /reload` and validated by `guardkit doctor`.
- **Optional local behavioral classifier (`--features ml-classifier`, `classifier.rs`):** zero-dependency logistic & 2-layer MLP JSON model inference with explicit feature missingness mask, `min_observed_features` guard (emitting `classifier_insufficient_features` in `unknowns` without raising risk), and bounded score contribution. Default builds remain minimal.
- **Observability:** separate `allow_unverified_session_total` and JS beacon delivery vs. session-binding counters (`js_beacons_received`, `js_measurements_received`, `js_measurements_bound`, `js_measurements_unbound`).
- **Production Tuning & Operator Loop:**
  - `guardkit replay-logs --logs <file> --config <candidate.json> [--json]` for offline what-if replay across full `--log-json` / `/traces` logs (including `allow`/`score=0`, `allowlist`, signal weights, thresholds, and declarative `policies`).
  - `guardkit explain --logs <file> [--trace-id <id>] [--only-flagged]` for human-readable signal/`unknowns` diagnosis and tuning hints.
  - Rolling-window FP Circuit-Breaker (`fp_guard` config, Prometheus `guardkit_fp_guard_trips_total` + `guardkit_fp_guard_active`, optional `auto_shadow: true` fail-safe downgrade + Ed25519 audit event).
  - `tools/train_classifier.py` zero-dependency calibration/training script for `classifier.model_path` with FPR cap enforcement and pinned-zero missingness mask weights.

## [0.3.3] - 2026-12-27

### Fixed
- **Shared NAT / CGNAT session isolation:** unverified network-only `ip:...` fallbacks (when no signed `guard_sid` cookie is present) no longer pool per-visitor behavioral history (`uniform_jitter`, `nav_velocity_linear`, JS telemetry, honeypot/labyrinth hits, consent, or PoW grace) across distinct browsers sharing a NAT/CGNAT/Tor exit IP — especially critical in `--shadow` mode. `Verdict.unknowns` now explicitly emits `session_unverified` while network-level rate limits and per-IP connection/MCP caps continue to operate per IP. In `enforce` mode, `trap` responses now mint an isolated signed `guard_sid` cookie via `ensure_sid_cookie`.
- **Evaluation harness (`lab/eval_suite.py`):** separated unverified live browser launch checks into a dedicated `smoke` category outside TPR/FPR, classified `503`/`0` transport failures as `measurement_error` (`ERROR`), and reported `check_pass_pct` independently from `TPR`/`FPR`.

## [0.3.2] - 2026-12-26

### Fixed
- Release workflow (`release.yml`): filter `actions/download-artifact` with `pattern: guardkit-*` so internal Docker build-record artifacts never collide with release assets, and decouple `publish-release` from the hosted `macos-latest` runner queue so Linux/Windows binaries, SBOM, SLSA provenance, and Docker images publish reliably.

### Documentation
- Added structured Table of Contents and Documentation Map to `README.md`.
- Added dedicated companion guides for Node.js (`adapters/node/README.md`) and Python (`adapters/python/README.md`).

## [0.3.1] - 2026-12-26

### Fixed
- **Release Workflow Resilience:** marked the `macos-latest` arm64 runner matrix leg as `continue-on-error` in `.github/workflows/release.yml` so hosted macOS runner capacity outages no longer block publishing Linux, Windows, SBOM, SLSA provenance, and GHCR container releases.

## [0.3.0] - 2026-12-26

### Added
- **64-Way Sharded Store & Off-Hot-Path Async Audit Pipeline:** sharded both `ShardedSessions` and `RateLimiter` across 64 independent lock shards and moved Ed25519 hash-chain signing + append-only NDJSON writing (`--audit-file` / `mandates.audit_file`, mode `0600`) onto a bounded background worker (`sync_channel(4096)`), keeping request hot paths lock-free and crash-safe (`--verify-audit`).
- **Zero-Dep OpenTelemetry OTLP/HTTP Exporter (`otlp.rs`):** native `/v1/traces` and `/v1/metrics` JSON export compatible with OpenTelemetry Collector, Jaeger, Grafana Tempo, Datadog, and Honeycomb (`--otlp-endpoint` / `GUARDKIT_OTLP_ENDPOINT` / `obs.otlp_*`).
- **Zero-Dep Redis / Valkey RESP2 State Backend (`redis_sync.rs`):** async multi-node CRDT state synchronization (`AUTH`/`SELECT`/`GET`/`SET EX` with graceful fallback) via `--redis-url` / `GUARDKIT_REDIS_URL` / `store.redis_*`.
- **FoxIO `JA4H` HTTP Header-Order Fingerprinting (`ja4h.rs`):** computes FoxIO `JA4H` from raw wire header order before normalization, strips client-spoofed `X-Guard-JA4H` on ingress, forwards authoritative `X-Guard-JA4H` to HTTP/MCP/LLM upstreams, and emits `ja4h` in JSON logs, `/traces`, and OTLP spans.
- **Ed25519-Signed Hot-Reloadable Threat Feed (`threat_feed.rs`, `GET/POST /feed`):** runtime updates for `blocked_ja4`, `browser_ja4`, `blocked_ja4h`, `blocked_ua_substrings`, and `blocked_cidrs` with strict Ed25519 signature verification, expiration enforcement, and anti-rollback protection (`threat_feed_hit` signal, supported in `/replay`).
- **Memory-Hard TLS/Session-Bound Proof-of-Work:** added `pow_memory_kib` (default `64` KiB, `128` KiB in `anti-scraper`, configurable up to `4096` KiB; bit-exact across Rust, Browser JS, and Python) and `pow_bind_tls` (default `true`), binding PoW challenges to client TLS `JA4` and signed `guard_sid` cookies to block cross-client/solver-farm relay.
- **MCP OAuth 2.1 Resource Server (`mcp_oauth.rs`):** RFC 9728 `/.well-known/oauth-protected-resource` discovery, strict `EdDSA` (Ed25519) & `HS256` JWT validation enforcing RFC 8707 `aud`, `iss`, `exp`/`nbf`, global and per-tool `scope`/`scp` (with compliant `401`/`403` `WWW-Authenticate` challenges), and default-on anti-token-passthrough (`Authorization` stripped before forwarding upstream; verified `X-Guard-OAuth-*` injected).
- **Self-Hosted LLM Gateway Preset (`llm.rs`, `llm_flow.rs`, `guardkit init --preset llm-gateway`):** protects OpenAI-compatible `/v1/*`, Ollama `/api/*`, and vLLM endpoints with constant-time gateway API keys (stopping LLMjacking), model allow/deny lists, prompt & completion token caps, rolling per-principal token/request quotas (`429 + Retry-After`), prompt DLP (`block` or `redact` for cloud/API/PEM secrets), prompt-injection filtering, unbuffered SSE token streaming, Prometheus `guardkit_llm_*` metrics, and Ed25519 audit logging.
- **RSL License Serving & Compliance Evidence Report:** serves `GET /.well-known/rsl.xml` (`application/rsl+xml`) with AI training prohibition and optional `x402` pay-per-inference terms, plus authenticated `GET /compliance/report` (`schema: "guardkit.compliance.v1"`) with explicit `events_matched_total` / `events_returned` / `events_limit` / `events_truncated` and Ed25519 audit-chain verification.
- **Evasion & False-Positive Evaluation Lab (`lab/eval_suite.py` + `lab/test_eval_suite.py`):** reproducible adversarial and benign evaluation harness separating infrastructure health probes from user profiles, reporting both by-attempt and equal-weight by-group rates, tri-state telemetry availability, and explicit measurement errors, with optional live `curl_cffi` and Playwright plugins.
- **Proxy, Ingress & Platform Integration Guide (`docs/INTEGRATIONS.md` + `deploy/`):** ready-to-use deployment templates for NGINX (`guardkit-front.conf`, `nginx-front.conf`), Caddy (`deploy/caddy/Caddyfile`), Traefik v3 (`deploy/traefik/guardkit-dynamic.yml`), Envoy (`deploy/envoy/envoy-guardkit.yaml`), and Kubernetes `ingress-nginx` (`deploy/k8s/ingress-nginx-guardkit.yaml`).

### Security
- **HTTP/2 Hardening (`CVE-2026-49975` & `CVE-2026-71554` classes):** added strict HTTP/2 `max_header_list_size(32 KiB)` and `max_send_buf_size(256 KiB)` bounds and duplicate `Host` header rejection (`400 smuggling_multiple_host`) in ingress framing validation.

## [0.2.1] - 2026-12-26

### Added
- **Java / Spring Boot 3 Companion (`adapters/java/`):** zero-dependency `guardkit-java-core` and auto-configured `guardkit-spring-boot-starter` (Spring Boot `3.5.16`) providing constant-time `X-Guard-Origin-Token` verification, servlet path-parameter (`;`) and double-encoded traversal hardening on `origin-bypass-paths`, typed `GuardContext` MVC argument resolution, sanitized SLF4J MDC propagation, declarative `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402` annotations, and production Docker Compose & Kubernetes sidecar templates.
- **DoS & Connection-Exhaustion Controls:** added `proxy.max_connections_per_ip` (default `64`) with RAII per-IP connection tracking across HTTP and TLS listeners, `proxy.idle_connection_timeout_s` (default `60s`) with `IdleTimeoutStream` across HTTP/1.1 & HTTP/2, HTTP/2 keep-alive ping/timeout, and `proxy.http2_max_pending_accept_reset_streams` (default `20`) mitigating Rapid Reset / MadeYouReset floods.
- **Nightly Security Regression CI (`.github/workflows/security-nightly.yml`):** daily SHA-pinned workflow executing `cargo-deny --all-features`, the full Rust/Java/Python/Node security test suites, and `guardkit doctor` validation across all deployment presets.

### Security
- **Atomic External x402 Anti-Replay:** `PaywallEngine::claim_external_payment` atomically reserves `PAYMENT-SIGNATURE` hashes before async external facilitator `/verify` + `/settle` and `POST /__ghp/topup` calls, preventing concurrent HTTP/2 stream race conditions and double-crediting.
- **Untrusted Forwarding Header Isolation:** when `trust_proxy_headers=false`, both HTTP and MCP proxy pipelines strip client-supplied `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Real-IP`, `X-Host`, and `Forwarded` headers and inject authoritative `X-Forwarded-For` / `X-Forwarded-Proto` values.
- **MCP Upstream Parity & Cookie Isolation:** aligned `mcp_flow` with HTTP forwarding so `X-Guard-Origin-Token`, `X-Guard-Mcp-Tool`, `X-Guard-Action`, `X-Guard-Score`, `X-Guard-Proto`, `X-Guard-TLS-Browser`, `strip_untrusted_headers`, and upstream `Set-Cookie` isolation for `guard_sid`/`guard_consent` apply uniformly across MCP routes.
- **SSRF IPv6 Transition Range Blocking:** expanded `wba_fetch::is_blocked_ssrf_ip` to block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), IPv4-compatible (`::w.x.y.z`), documentation (`2001:db8::/32`), and discard-only (`100::/64`) addresses, plus a 302-redirect non-following regression test.
- **2-Pass Canonical Path Normalization:** upgraded `obs::normalize_path` to perform two percent-decoding passes (neutralizing `%252e%252e%252f`) and strip NUL bytes (`\0`/`%00`/`%2500`).
- **Restrictive Preset File Permissions:** `guardkit init --output` now creates preset configuration files with mode `0600` on Unix so generated secrets pass `guardkit doctor` out of the box.

### Fixed
- **Audit Replay & Telemetry Accuracy:** included `recon_probe` and `pow_grace_downgrade` in policy replay comparisons, disambiguated same-second consent/bot ordering via monotonic per-session event sequences, separated `js_beacon_seen` from `js_telemetry_seen`, mapped negative `BeaconTelemetry` sentinels (`-1`) to unobserved `None` without dropping sibling fields, and added explicit TLS ECH (`0xfe0d`) detection in `ja4.rs` without false-flagging modern browsers.

## [0.2.0] - 2026-12-26

### Security
- **Hop-by-Hop Header Abuse Protection (`CVE-2026-26365` class):** `strip_hop_by_hop` now protects critical end-to-end headers (`Cookie`, `Authorization`, `Content-Length`, `Host`, `X-Forwarded-*`, `X-Real-IP`, `Origin`, `Referer`, `User-Agent`, `Content-Type`, `Accept-Language`, `Sec-Fetch-*`) from client-supplied `Connection:` header stripping.
- **Strict Ingress Framing Anti-Smuggling (`CVE-2026-2835` / `CVE-2026-2833` / `h2c`):** rejects ambiguous or malicious framing with `400 Bad Request` (`x-guard-reason`) before pipeline evaluation (`CL + TE`, conflicting or non-numeric `Content-Length`, `HTTP/1.0` / `HTTP/2` `Transfer-Encoding`, multiple or non-`chunked` `TE`, and `Upgrade: h2c`).
- **Upstream Framework & Cookie Isolation (`CVE-2025-29927` class):** strips configurable untrusted internal framework headers (`x-middleware-subrequest`, `x-original-url`, `x-rewrite-url`) before forwarding, supports optional `proxy.origin_token` (`X-Guard-Origin-Token`), and strips upstream `Set-Cookie` attempts to overwrite GuardKit's signed `guard_sid` / `guard_consent` cookies.
- **Scoped Reverse-Proxy Trust:** added `proxy.trusted_proxy_cidrs` so `--trust-proxy` only honors `X-Forwarded-For` / `X-Real-IP` from explicitly authorized proxy peer CIDRs.
- **MCP `tools/call` Argument Scanner (`CVE-2025-6514`, `CVE-2025-53109`, `CVE-2026-83816`):** recursively inspects MCP tool arguments for path traversal (`../`, `%2e%2e`, null bytes) and shell command-injection / `--exec` flag smuggling (`mcp.scan_tool_arguments`, enabled by default).
- **Recon & Fuzzer Detection:** added `recon_probe` signal (`/.env`, `/.git/`, `/wp-login.php`, `/wp-includes/`, `/xmlrpc.php`, `/phpinfo.php`, `/.aws/`, `/actuator/env`, etc.) and expanded `UA_PATTERNS` for common automated recon/fuzzing tools.

### Added
- **`guardkit doctor` & `--strict` (`GUARDKIT_STRICT=1`):** built-in preflight security auditor verifying customized crypto secrets, loopback-isolated authenticated admin listeners, `trusted_proxy_cidrs`, TLS/JA4 posture, MCP least-agency allowlists, non-root execution, and restrictive `0600`/`0640` permissions on config and TLS key files on Unix.
- **Interstitial OpenGraph Metadata:** optional `consent.og_site_name`, `og_title`, `og_description`, and `og_image` (HTML-escaped and URL-scheme validated) so link previews render cleanly without bypassing Consent/PoW enforcement.
- **Brand Assets:** license-clean SVG marks (`assets/ai-guardkit-mark.svg`, `assets/provenhuman-mark.svg`) and README banner (`assets/ai-guardkit-banner.jpg`).

### Changed
- Upgraded `webpki-roots` to `1.0` (eliminating duplicate `0.26` dependency in `Cargo.lock`) and updated `lab/Dockerfile` Rust builder image to `1.100-slim-bookworm`.
- Grouped Dependabot updates in `.github/dependabot.yml` to reduce PR churn.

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
