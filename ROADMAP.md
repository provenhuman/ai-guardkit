# Roadmap

Forward-looking roadmap for `ai-guardkit`. Completed milestones (`v0.1.0` through `v0.3.3` and unreleased `v0.4.0` work) are documented in [CHANGELOG.md](CHANGELOG.md).

> Standards in this space (MCP, IETF RFC 9421 Web Bot Auth, AIPREF, RSL, x402) evolve quickly. Draft-backed protocol adapters are version-pinned in `guard.json` and covered by conformance test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`).

---

## Next: `v0.4.x` — Field Validation, Fuzzing & Hardening

- [ ] **Empirical FP/FN field study:** collect anonymized, independently labeled real-traffic benchmarks across diverse desktop/mobile browsers, corporate VPNs, and carrier NATs (with strict temporal splits and per-segment upper bounds) to replace purely synthetic lab numbers.
- [ ] **Continuous fuzzing (`cargo-fuzz`):** add fuzz targets for untrusted ingress parsers (`ja4.rs` multi-record `ClientHello`, `ja4h.rs`, `stream_inject.rs`, `mcp.rs` JSON-RPC/SSE, `policy_dsl.rs`, `obs::normalize_path`).
- [ ] **Third-party security review:** publish a public adversarial audit checklist and solicit external code review on TLS peek, HTTP/2 framing, MCP OAuth 2.1, and x402 settlement flows.
- [ ] **Multi-node atomic credit ledger:** Redis Lua/atomic `DECRBY` backend for distributed `paywall_credits` across horizontally scaled nodes (single-node `--state-file` already fsyncs synchronously on credit grants).

---

## Later: `v0.5+` — Protocol Evolution & Telemetry

- [ ] **HTTP/2 `SETTINGS` & `WINDOW_UPDATE` fingerprinting:** complement `JA4` / `JA4H` with HTTP/2 frame-level fingerprints (Akamai-style) to raise the bar against `curl_cffi` / `uTLS` TLS-only impersonation.
- [ ] **Opt-in pre-decision shadow feature export:** local versioned JSON snapshot export (before policy/ML application) for operators running offline calibration studies without touching live enforcement.
- [ ] **Community-maintained signed Threat Feed format:** publish a reproducible pipeline and schema for verifiable, Ed25519-signed browser/bot `JA4`/`JA4H` allow/deny feeds.
- [ ] **Spec finalization updates:** track final RFC / W3C / MCP / x402 releases and deprecate superseded draft revisions cleanly.
