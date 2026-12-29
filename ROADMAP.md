# Roadmap

Forward-looking roadmap for `ai-guardkit`. Completed milestones (`v0.1.0` through `v0.4.1`) are documented in [CHANGELOG.md](CHANGELOG.md).

> Standards in this space (MCP, IETF RFC 9421 Web Bot Auth, AIPREF, RSL, x402) evolve quickly. Draft-backed protocol adapters are version-pinned in `guard.json` and covered by conformance test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`).

---

## Next: `v0.4.2` — Backlog Hardening, Fuzzing & Protocol Fingerprinting

- [ ] **Multi-node atomic prepaid credit ledger:** Redis/Valkey Lua atomic `reserve`/`commit`/`refund`/`add` operations for distributed `paywall_credits` across horizontally scaled nodes (single-node `--state-file` already fsyncs synchronously on credit grants and uses staged topup isolation).
- [ ] **Continuous fuzzing (`cargo-fuzz`):** fuzz targets and deterministic regression corpus for untrusted ingress parsers (`ja4.rs` multi-record `ClientHello`, `ja4h.rs`, `stream_inject.rs`, `mcp.rs` JSON-RPC/SSE, `policy_dsl.rs`, `obs::normalize_path`).
- [ ] **HTTP/2 `SETTINGS` & `WINDOW_UPDATE` fingerprinting:** complement `JA4` / `JA4H` with HTTP/2 frame-level fingerprints (Akamai-style `h2fp`) to raise the bar against `curl_cffi` / `uTLS` TLS-only impersonation.
- [ ] **Opt-in pre-decision shadow feature export:** local versioned JSONL snapshot export (captured before policy/ML rules run) for operators performing offline calibration studies without affecting live enforcement.

---

## Planned: `v0.5.0` — Publisher Verified Manifest (MCP & x402)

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
