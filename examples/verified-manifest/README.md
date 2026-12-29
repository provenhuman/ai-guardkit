# Verified Manifest & Verifier Observation Examples

Reproducible, deterministically signed fixtures matching:
- Specification: [`docs/VERIFIED_MANIFEST_SPEC.md`](../../docs/VERIFIED_MANIFEST_SPEC.md)
- Schemas: [`specs/publisher-manifest-v1.schema.json`](../../specs/publisher-manifest-v1.schema.json) and [`specs/verifier-observation-v1.schema.json`](../../specs/verifier-observation-v1.schema.json)

Every file in this directory is verified against its Ed25519 signature, canonical SHA-256 digests, and domain binding on every `cargo test --workspace` run (`crates/guardkit-core/tests/conformance_vectors.rs`).

> **WARNING:** Keys used in these examples are public deterministic test vectors (`0x11..11`, `0x22..22`, `0x33..33`). **Never** use them in production. Generate real keys with `guardkit --keygen`.

## Files

- `jwks.json` — Domain-bound publisher key directory (`https://api.example.com`) with active key `pub-key-1`.
- `x402-only-manifest.json` — Standalone `x402` v2 payment-offer manifest (`0.05 USDC` -> `50000` atomic units on `eip155:8453`).
- `mcp-only-manifest.json` — Standalone `mcp` approved-catalog manifest (`tools_v2` schema v2).
- `combined-mcp-x402-manifest.json` — Combined `mcp` + `x402` manifest on `POST https://api.example.com/mcp`.
- `verifier-observation-payee-changed.json` — Example signed `guardkit.verifier-observation.v1` report from observer `dir-a` showing a single `PAYEE_CHANGED` event (without counting the resulting aggregate `challenge_sha256` change as a second independent cause).

## Offline Verification

```bash
guardkit --verify-manifest examples/verified-manifest/combined-mcp-x402-manifest.json \
  --jwks examples/verified-manifest/jwks.json \
  --origin https://api.example.com

# Pre-pay verifier CLI (read-only) with independent observer report
guardkit verify \
  --manifest examples/verified-manifest/combined-mcp-x402-manifest.json \
  --jwks examples/verified-manifest/jwks.json \
  --origin https://api.example.com \
  --observation examples/verified-manifest/verifier-observation-payee-changed.json \
  --trusted-observer dir-a=17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce

# Independent zero-Rust Python canonical digest verification
python3 tools/verify_manifest_interop.py
```
