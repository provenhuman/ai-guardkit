# Roadmap

Forward-looking roadmap for `ai-guardkit`. Completed milestones (`v0.1.0` through `v0.4.2`) are documented in [CHANGELOG.md](CHANGELOG.md).

> Standards in this space (MCP, IETF RFC 9421 Web Bot Auth, AIPREF, RSL, x402) evolve quickly. Draft-backed protocol adapters are version-pinned in `guard.json` and covered by conformance test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`).

---

## Completed: `v0.4.2` — Backlog Hardening, Fuzzing & Protocol Fingerprinting

- [x] **Multi-node atomic prepaid credit ledger:** opt-in `store.redis_atomic_credits` using Redis/Valkey Lua atomic `reserve`/`commit`/`refund`/`add` operations for distributed `paywall_credits` across horizontally scaled nodes.
- [x] **Continuous fuzzing (`cargo-fuzz`):** standalone `fuzz/` harness with 7 targets (`ja4`, `ja4h`, `h2fp`, `stream_inject`, `mcp`, `policy_dsl`, `normalize_path`) plus deterministic stable-Rust smoke fuzzing in `crates/guardkit-core/tests/parser_fuzz_smoke.rs`.
- [x] **HTTP/2 `SETTINGS` & `WINDOW_UPDATE` fingerprinting:** Akamai-style `h2fp` (`h2_{12hex}`) complementing `JA4` / `JA4H` across upstream headers (`X-Guard-H2FP`), traces, JSON logs, and OTLP spans.
- [x] **Opt-in pre-decision shadow feature export:** `obs.shadow_feature_export_path` writing `guardkit.features.v1` JSONL snapshots before ML classifier & policy overrides with explicit missingness.

---

## Next: `v0.5.0` — Publisher Verified Manifest (MCP & x402)

- [ ] **Independent opt-in MCP & x402 manifest profiles:** open specification defining canonical SHA-256 digests of the HTTP 402 challenge, `payTo` address, and complete `tools/list` catalog (v2 schema).
- [ ] **Ed25519-signed approved-state manifest:** verifiable manifest endpoint with monotonic version history, domain binding, key rotation, and revocation semantics.
- [ ] **Public interoperability examples:** reproducible test vectors and minimal reference examples matching external directory & wallet expectations.

---

## Planned: `v0.5.1` — Buyer & Directory Pre-Pay Verification

- [ ] **Independent pre-pay verifier (library + CLI):** fetch and inspect endpoint 402 challenges, `payTo` details, and full `tools/list` catalogs *before* committing funds.
- [ ] **Freshness & history reconciliation:** compare live observations against the publisher's signed manifest and version history, surfacing incomplete scans or silent drift honestly.
- [ ] **Local buyer policy engine:** configurable pre-pay decisions (`allow` / `go_small` / `retry` / `stop`) with zero reliance on unverified badges.

---

## Later: `v0.6+` — Field Validation, Third-Party Audit & Spec Finalization

- [ ] **Empirical FP/FN field study:** collect anonymized, independently labeled real-traffic benchmarks across diverse desktop/mobile browsers, corporate VPNs, and carrier NATs (with strict temporal splits and per-segment upper bounds) to replace purely synthetic lab numbers.
- [ ] **Third-party security review:** publish a public adversarial audit checklist and solicit external code review on TLS peek, HTTP/2 framing, MCP OAuth 2.1, and x402 settlement flows.
- [ ] **Community-maintained signed Threat Feed format:** publish a reproducible pipeline and schema for verifiable, Ed25519-signed browser/bot `JA4`/`JA4H` allow/deny feeds.
- [ ] **Spec finalization updates:** track final RFC / W3C / MCP / x402 releases and deprecate superseded draft revisions cleanly.
