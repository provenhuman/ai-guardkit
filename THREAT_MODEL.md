# Threat Model & Security Architecture

> **Project maturity (`v0.x`):** `ai-guardkit` is early-stage security software currently undergoing live dogfooding on `https://provenhuman.fyi`. It has **not** yet undergone a formal third-party penetration test or cryptographic audit. Always start new deployments in observe-only `--shadow` mode, run `guardkit doctor`, and validate rule changes offline with `guardkit replay-logs` before enforcing.

---

## 1. Adversary Model

### In Scope (What GuardKit Is Designed to Defend Against)
1. **Mass HTTP & headless scrapers / automated recon scanners:** `curl`, Python (`requests`/`httpx`/`aiohttp`), Go/Rust HTTP clients, `Scrapy`, default Playwright/Puppeteer, and automated path fuzzers (`/.env`, `/.git/`, `/wp-login.php`, etc.).
2. **Self-hosted LLM abuse & LLMjacking:** unauthorized access to Ollama (`/api/*`) or vLLM (`/v1/*`), unauthorized model selection, token/RPM exhaustion, accidental credential leakage in prompts (Prompt DLP), and common prompt-injection payloads.
3. **MCP protocol & agent abuse (OWASP MCP Top 10):** unauthorized `tools/call` invocation, missing or wrong-audience OAuth 2.1 tokens (RFC 9728 / 8707), client token passthrough to upstream MCP servers, silent `tools/list` definition mutations ("rug-pull"), and BiDi / Unicode-Tag tool poisoning.
4. **L7 connection exhaustion & HTTP parser differentials:** Slow-TLS, Slowloris, idle-socket exhaustion, single-IP connection flooding, HTTP/2 Rapid Reset / HPACK floods, hop-by-hop header stripping, and `CL`/`TE`/duplicate-`Host`/`h2c` request smuggling.
5. **Non-compliant crawlers & content attribution:** operators ignoring AIPREF / TDMRep / RSL opt-out policies or republishing scraped text verbatim.

### Out of Scope (Honest Non-Guarantees)
- **Targeted human-paced stealth browsers (first hit):** an adversary driving a genuine Chrome/Firefox browser from residential IPs at human speed is indistinguishable from a real user on hit #1 (`session_unverified` in `X-Guard-Unknowns`).
- **Volumetric L3/L4 DDoS (multi-Gbps SYN/UDP/ICMP):** belongs to upstream provider BGP/L3-L4 scrubbing or L4 TCP load balancing, not a single-host L7 reverse proxy.
- **Host / container compromise & malicious upstreams:** GuardKit cannot defend against a compromised host kernel or root user.
- **Generic application-layer SQLi / XSS / business-logic bugs:** GuardKit is not a replacement for parameterized queries, output encoding, or backend authorization.

---

## 2. Hard Security Boundaries vs. Defense-in-Depth Heuristics

GuardKit separates **deterministic/cryptographic boundaries** from **cost-raising heuristics** so operators know what can be relied upon as a security control:

| Layer | Type | Implementation & Limits |
|---|---|---|
| **TLS 1.3 & HTTP/2 framing** | Hard boundary | Standard **`rustls`** + **`hyper 1.x`** + **`h2`** (NOT custom TLS/HTTP2 stacks). All 3 workspace crates enforce `#![forbid(unsafe_code)]`. |
| **Pre-handshake JA4 peek** | Bounded read-only parser | Strictly read-only, panic-free (`#![forbid(unsafe_code)]`), capped at `16 KiB` / `16` TLS handshake records / `5s` timeout; reassembles fragmented `ClientHello` records and replays exact raw wire bytes untouched to `rustls`. |
| **Crypto verification** | Hard boundary | Ed25519 (RFC 9421 WBA, mandates, threat feeds, audit chain, MCP OAuth `EdDSA`), RFC 2104 HMAC-SHA256 (`guard_sid`, `guard_consent`, `w2` watermarks, x402 local receipts), constant-time equality (`constant_time_eq`). |
| **Startup & ingress defaults** | Hard boundary | Default bind is `127.0.0.1:8080`. Binding a non-loopback address with built-in default secrets **fails closed** (refuses to start unless secrets are overridden or `--allow-insecure-defaults` is explicitly set). |
| **Capacity protection in shadow** | Hard boundary | Per-IP connection caps (`max_connections_per_ip`) and token-bucket `rate_limit` (`enforce_in_shadow: true` by default) remain active even during `--shadow` or `fp_guard.auto_shadow`. |
| **FoxIO `JA4` / `JA4H` / `h2fp`** | Defense-in-depth | Catches standard scripts/libraries reliably (and `h2fp` raises the bar against TLS-only impersonation via HTTP/2 `SETTINGS`/`WINDOW_UPDATE`/`PRIORITY`), though full browser automation can still match them. Combined with behavioral signals rather than trusted alone. |
| **Memory-hard PoW & Labyrinth** | Cost-raising | Raises per-client CPU/RAM cost (`pow_memory_kib`, TLS/session binding). Protected against verification CPU-DoS by per-IP rate limiting and O(1) rejection of unknown/expired `challenge_id` tokens before any hashing runs. |
| **Prompt DLP & Injection filter** | Defense-in-depth | Pattern/heuristic layer that reduces accidental key leaks and common injections; never treat regex/heuristic filtering as an impenetrable sandbox around an untrusted LLM. |
| **Zero-width `w2` watermarks** | Attribution heuristic | Signed with 64-bit HMAC-SHA256 (`constant_time_eq`) and injected **only on `trap` verdicts (score `75–89`)**, never on normal `allow`/`warn` human traffic (preserving copy-paste and screen-readers for legitimate users). Trivially stripped by a targeted adversary who normalizes Unicode; intended for attributing bulk scraper output. |
| **MCP `tools/list` SHA-256 pinning** | Change-detection | Detects unannounced tool-definition mutations (rug-pull). Legitimate upstream tool upgrades require updating pins via `POST /mcp/pins` as part of release deployment. |

---

## 3. Attack Surface & Opt-In Modularity

Although `guardkit` ships as a single static binary, **all optional gateway subsystems default to `enabled: false`**:
- `llm.enabled = false`
- `mcp.enabled = false`, `mcp.oauth.enabled = false`
- `paywall.enabled = false`
- `web_bot_auth.enabled = false`
- `classifier.enabled = false` (and excluded at compile time unless built with `--features ml-classifier`)
- `manifest.enabled = false` (signed approved-state manifests for MCP & x402; see [`docs/VERIFIED_MANIFEST_SPEC.md`](docs/VERIFIED_MANIFEST_SPEC.md))

Operators should generate a focused config via `guardkit init --preset <anti-scraper|publisher|llm-gateway|mcp-gateway|agent-gateway>` so only the parsers needed for that deployment are active.

---

## 4. State Durability, NAT Boundaries & Operational Caveats

- **Shared NAT / CGNAT isolation & cross-instance history:** cookie-less requests (`session_unverified`) never share behavioral history across visitors on the same IP. Network-level capacity limits (`max_connections_per_ip`, per-IP `rate_limit`) are intentionally per-IP. Note that `Session.history_epoch` initializes to `1` in local memory and merges by `max()` on state import; a cold-started instance without `--state-file` / `--redis-url` import starts with empty behavioral history even when an existing HMAC-signed `guard_sid` cookie remains valid.
- **Prepaid x402 credits durability & write-error semantics:** when `--state-file` is configured, credit grants (`POST /__ghp/topup` and `POST /paywall/credits`) synchronously `fsync` + atomic-rename the state file before returning `200 OK` and report `"persisted": bool`, `"persist_status": "persisted" | "not_configured" | "error"`, and `"persist_error"` honestly while incrementing `guardkit_state_save_errors_total` (without advancing `guardkit_state_last_saved_timestamp_seconds`) on write failures. Note that an HTTP `200` with `"persist_status": "error"` means the in-memory credit grant already succeeded (and any external x402 payment is replay-locked in the durable settlement journal); callers MUST NOT blindly repeat payment or admin credit grants without reconciling the balance. Credit consumption sets a dirty flag checked every `1s` by the background persistence task (vs `30s` for routine session metadata); `1s` is the poll interval, not an upper bound on `fsync` completion time.
- **Redis prepaid credit boundary (snapshot sync vs. atomic Lua ledger):** in snapshot-sync mode (`store.redis_atomic_credits = false`, default), `StateSnapshot` tags exported snapshots with an ephemeral `origin_instance_id`, `import_credits` / `import_state_periodic` only insert accounts not already present locally, startup uses read-only `restore_from_redis`, and `guardkit doctor` warns (`redis_paywall_single_writer`) whenever `paywall.enabled` and `store.redis_url` are both set. For horizontally scaled multi-node deployments, set `store.redis_atomic_credits = true` to switch prepaid credit `add` / `reserve` / `commit` / `refund` operations to atomic Redis/Valkey Lua (`EVAL`) scripts (`{redis_key}:credits` and `{redis_key}:credits:reserved`), or use external on-chain x402 facilitator settlement (`/verify` + `/settle`).
- **Pre-decision shadow feature export (`obs.shadow_feature_export_path`):** disabled by default. When enabled, writes `guardkit.features.v1` JSONL rows (mode `0600` on Unix) strictly before ML classifier scoring and declarative policy rules so offline calibration captures raw observed features and explicit `null` missingness.
- **Fail-closed threat feed reload:** when `threat_feed.path` is configured, `try_reload_config` (`POST /reload`) reads, parses, and validates the signed feed (signature, publisher trust, expiration, and anti-rollback version) before mutating any runtime state; missing, corrupt, or rolled-back feeds fail with HTTP `400` and leave the active config and feed versions untouched.
- **OTLP best-effort export & metrics accounting:** OTLP/HTTP trace export applies a single end-to-end timeout covering response headers and body read, re-queues retryable (`429`/`5xx`/transport/timeout) batches up to `MAX_PENDING_OTLP_TRACES` (counting overflow and permanent `4xx` rejections in `guardkit_telemetry_losses_total{kind="otlp_traces_dropped"}`), tracks metrics export failures independently in `guardkit_otlp_metrics_export_errors_total`, and drains multiple pending trace batches within a bounded 3s deadline during shutdown **after** active HTTP requests finish draining.
- **Payment lifecycle headers (`X-Guard-Payment*`) & facilitator status reconciliation:** GuardKit separates pre-settlement authorization (`X-Guard-Payment: authorized:<payer>` or `reserved:<payer>`, `X-Guard-Payment-Status: authorized|reserved`) from confirmed settlement (`X-Guard-Payment: paid:<payer>`, `X-Guard-Payment-Status: settled`). On MCP `POST` routes with `tools/call`, payment is authorized/reserved before execution and settled strictly after upstream returns HTTP `2xx` with a valid JSON-RPC result matching the request `id` and `isError != true` (for SSE `tools/call` under paywall, GuardKit buffers the stream until the final RPC result so `PAYMENT-RESPONSE` and settlement strictly match the outcome). Standard non-MCP HTTP routes and `guardkit-axum` settle prior to forwarding upstream. When a facilitator returns `settlement_pending`, GuardKit persists the original agreed terms (`amount_atomic`, `asset`, `network`, `transaction`) and cached result in `paywall_settlements` (reporting `x-guard-persist-status` + `persist_status` honestly), reconciles via `GET /status/{tx}` using a single-winner atomic transition (`Pending -> Settled`), clears cached bodies after single delivery, and never blindly re-executes upstream or re-dispatches `/settle` if the facilitator does not expose `/status/{tx}` (`404`/`405` stays `202 Pending` until operator reconciliation). If `--state-file` is configured and persisting the `Pending -> Settled` confirmation fails on disk, GuardKit rolls back the in-memory confirmation, withholds the payload (and reverts any topup credit grant), and returns `503 Service Unavailable` (`x-guard-persist-status: error`, `retryable: true`) so retrying after storage recovery or process restart delivers the result / grants credits strictly once. Pending topup confirmations use two-phase staged credits (`try_stage_pending_topup` -> `fsync` -> `commit_staged_topup` / `abort_staged_topup`) so unpersisted topup credits are never spendable or reservable during disk writes, while `clawback_reserved` ensures any direct rollback racing an in-flight credit reservation cannot mint unbacked credits upon refund. Enable `paywall.strict_x402_v2 = true` in production to require the x402 v2 `accepted` object inside `PAYMENT-SIGNATURE`.
- **MCP `tools/list` paginated drift blocking & candidate assembly:** when an approved v2 catalog baseline exists, GuardKit compares every page directly against `approved.tools_v2` (catching edits to `description`, `inputSchema`, `outputSchema`, `annotations`, and newly added tool names immediately on page 1 or any intermediate page) and blocks delivery with `502 Bad Gateway` before approval. When benign drift is detected on a paginated response, the proxy follows remaining `nextCursor` pages server-side (bounded to `32` pages using the same upstream context) while keeping `502` fail-closed to the client so the complete candidate stages into `pending` for explicit admin approval via `POST /mcp/pins`.
- **Admin API isolation:** bind `--admin-listen` to `127.0.0.1` or a private VPC interface and require `GUARDKIT_ADMIN_TOKEN` (verified by `guardkit doctor` and enforced by `--strict`).
- **Operational Readiness & Deployment Profiles:**

| Profile | Verified Guarantees | Known Non-Guarantees & Boundaries |
|---|---|---|
| **Single-node (`--state-file`)** | Atomic `.tmp -> sync_all -> rename` saves (`state_save_lock`); corrupt/unreadable startup files are preserved intact (`--strict` refuses startup, non-strict quarantines to `<file>.corrupt.<ts>`, sets `/readyz` to `503 degraded`, and suppresses automatic overwrites until recovered via `POST /sync` or clean restart); delay slots capped to `<= max_connections / 2` with RAII leak-free tracking (`delay_assigned_total`, `delay_applied_total`, `delay_skipped_capacity_total`, `active_delay_slots`); panic-supervised background workers (`redis_sync`, `otlp_exporter`, `state_flusher`). | Not multi-node HA; no POSIX parent-directory `fsync` guarantee for sudden host power loss beyond clean process restart durability. |
| **Two-node with Redis/Valkey (`--redis-url`)** | Monotone CRDT snapshot merge (sessions, consents, MCP pins, `mandate.used.max` / `revoked \|=`); read-only startup restore; `store.redis_atomic_credits = true` switches prepaid credits to atomic Lua `EVAL` and **fails closed** on Redis outage without falling back to local cache. | Periodic snapshot sync is eventually consistent; rate-limit buckets remain per-node; traffic failover is delegated to an external load balancer / orchestrator. |
| **Optional `x402` paywall (`paywall.enabled = false` default)** | Disabled mode completely isolates HTML, API, and MCP traffic from facilitator outages; durable pending-settlement reconciliation (`Pending -> Settled`) executes upstream at most once and rolls back on storage write errors. | Experimental protocol profile without a built-in wallet; verify against your target facilitator before production rollout. |
| **External security audit** | Continuous workspace unit/E2E/fuzz smoke tests and `cargo-deny` supply-chain checks run in CI. | Internal/automated tests are **not** a substitute for an independent third-party penetration test or cryptographic audit. |

- **Reporting vulnerabilities:** see [SECURITY.md](SECURITY.md).
