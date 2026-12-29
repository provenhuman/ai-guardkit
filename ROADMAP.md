# Roadmap

Forward-looking roadmap for `ai-guardkit`. Completed milestones (`v0.1.0` through `v0.5.1`) are documented in [CHANGELOG.md](CHANGELOG.md).

> Standards in this space (MCP, IETF RFC 9421 Web Bot Auth, AIPREF, RSL, x402) evolve quickly. Draft-backed protocol adapters are version-pinned in `guard.json` and covered by conformance test vectors (`crates/guardkit-core/tests/conformance_vectors.rs`).

---

## Completed: `v0.5.1` — Buyer & Directory Pre-Pay Verification

- [x] **Independent pre-pay verifier (library + CLI):** `guardkit_core::verifier` and read-only `guardkit verify` CLI inspecting 402 challenges, `payTo` details, and paginated `tools/list` catalogs *before* committing funds (never sends `tools/call`, `/__ghp/topup`, `PAYMENT-SIGNATURE`, or foreign tokens).
- [x] **Freshness & history reconciliation:** dynamic `OBSERVATION_STALE` checks, manifest & observer-history reconciliation, multi-observer discrepancy detection without averaging trust, and explicit incomplete-scan caveats.
- [x] **Local buyer policy engine:** deterministic `allow` / `go_small` / `retry` / `stop` decisions with separate `en`/`ru` human-readable summaries built strictly from verified facts.

---

## Completed: `v0.5.0` — Publisher Verified Manifest (MCP & x402)

- [x] **Independent opt-in MCP & x402 manifest profiles:** open specification (`docs/VERIFIED_MANIFEST_SPEC.md`), JSON Schemas (`specs/`), and canonical SHA-256 digests of the HTTP 402 challenge, `payTo` address, and complete `tools/list` catalog (v2 schema).
- [x] **Ed25519-signed approved-state manifest:** verifiable well-known endpoints (`/.well-known/guardkit-manifest.json`, `/history.json`, `/jwks.json`) with monotonic version history, domain binding, key rotation, revocation semantics, and `guardkit --verify-manifest`.
- [x] **Verifier observation schema & interop examples:** `guardkit.verifier-observation.v1` schema and reproducible signed fixtures in `examples/verified-manifest/` verified in CI.

---

## Later: `v0.6+` — Field Validation, Third-Party Audit & Spec Finalization

- [ ] **Empirical FP/FN field study:** collect anonymized, independently labeled real-traffic benchmarks across diverse desktop/mobile browsers, corporate VPNs, and carrier NATs (with strict temporal splits and per-segment upper bounds) to replace purely synthetic lab numbers.
- [ ] **Third-party security review:** publish a public adversarial audit checklist and solicit external code review on TLS peek, HTTP/2 framing, MCP OAuth 2.1, and x402 settlement flows.
- [ ] **Community-maintained signed Threat Feed format:** publish a reproducible pipeline and schema for verifiable, Ed25519-signed browser/bot `JA4`/`JA4H` allow/deny feeds.
- [ ] **Spec finalization updates:** track final RFC / W3C / MCP / x402 releases and deprecate superseded draft revisions cleanly.
