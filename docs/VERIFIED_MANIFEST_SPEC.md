# Verified Manifest & Verifier Observation Specification (v1)

Open, vendor-neutral specification for publishing cryptographically signed approved-state manifests for **x402 v2** and **MCP** endpoints (`guardkit.publisher-manifest.v1`) and independent read-only directory/buyer observations (`guardkit.verifier-observation.v1`).

> **Scope & Honest Security Boundary:** A valid publisher manifest proves **key continuity** and **which state the publisher explicitly approved** at `updated_at`. It does **not** prove seller benevolence, legal compliance, or runtime non-malice. Buyer agents and directories remain responsible for independent read-only checks and local spending policies (`allow` / `go_small` / `retry` / `stop`).

---

## 1. Independent Opt-In Profiles

Both profiles are independent and opt-in:

- **`x402` profile only:** endpoints exposing HTTP 402 / x402 v2 payment offers without MCP.
- **`mcp` profile only:** MCP servers exposing `tools/list` catalogs without HTTP 402 monetization.
- **Combined (`mcp` + `x402`):** monetized MCP servers publishing both approved tool definitions and payment terms under one signed endpoint entry.

---

## 2. Canonicalization & Hashing Rules

All digests use lowercase SHA-256 with the `sha256:` prefix (`sha256:<64hex>`).

- **Canonical JSON (`canonical_json_string`):** compact UTF-8 JSON with object keys sorted lexicographically at every nesting depth and zero extraneous whitespace.
- **`pay_to_sha256`:** SHA-256 of canonical JSON map `{ "<offer_name>": { "asset": "...", "network": "<CAIP-2>", "pay_to": "..." } }`.
- **`challenge_sha256`:** SHA-256 of canonical JSON map `{ "<offer_name>": <CanonicalX402Offer> }`.
  - **Offer map keying:** when an HTTP `402` challenge contains a single offer in `accepts`, `<offer_name>` is `"main"`. When `accepts` contains multiple offers, `<offer_name>` is the order-independent protocol key `"{scheme}:{network}:{asset}"` (independent of `amount`, `payTo`, and array ordering). Duplicate `"{scheme}:{network}:{asset}"` keys within a single `accepts` array are rejected as ambiguous (`INCOMPARABLE`).
  - Note: when `pay_to` or `amount` changes, `challenge_sha256` naturally changes too. Downstream diffing MUST treat a `challenge_sha256` change caused by `PAYEE_CHANGED` or `PRICE_CHANGED` as a consequence rather than a second independent event.
- **Per-tool v2 hash (`tools_v2[tool_name]`):** lowercase `sha256:<64hex>` over:
  ```text
  canonical_json({
    "annotations": <value | null>,
    "description": <value | null>,
    "inputSchema": <value | null>,
    "name": <value | null>,
    "outputSchema": <value | null>,
    "schemaVersion": 2
  })
  ```
  Absent fields MUST be serialized explicitly as `null`.
- **`catalog_sha256`:** lowercase `sha256:<64hex>` over:
  ```text
  canonical_json({
    "schemaVersion": 2,
    "tools": [[tool_name, tool_hash_hex_without_sha256_prefix], ...]
  })
  ```
  where `tools` entries are sorted lexicographically by `tool_name` and the `"sha256:"` prefix is stripped from each `tools_v2[tool_name]` value before hashing (invariant to JSON key order, whitespace, and `tools/list` pagination splits).
- **`manifest_digest`:** SHA-256 of canonical JSON representation of the unsigned `manifest` object.
- **Clock skew & revision rollback:** verifiers MUST reject observer timestamps ahead of local clock beyond `max_clock_skew_s` (default `60s`) as `OBSERVATION_STALE` (never auto-`allow`), and MUST reject any manifest whose `revision` is lower than a locally approved `manifest_revision` (or whose `manifest_digest` disagrees for the same approved revision) as `MANIFEST_MISMATCH` (`stop`).

---

## 3. Publisher Manifest Envelope & Domain Binding

Published read-only well-known endpoints (enabled via `manifest.enabled = true`):

| Endpoint | Content |
|---|---|
| `GET /.well-known/guardkit-manifest.json` | Latest `SignedPublisherManifest` (strictly approved & non-revoked state; never includes `pending` drafts). |
| `GET /.well-known/guardkit-manifest/history.json` | Ordered list of signed revisions (`guardkit.publisher-manifest-history.v1`). |
| `GET /.well-known/guardkit-manifest/jwks.json` | Domain-bound Ed25519 key directory (`guardkit.publisher-manifest-jwks.v1`). |

### Signing Domain Separation
Signatures use Ed25519 (`alg: "EdDSA"`) encoded as 128 lowercase hex characters over:

```text
"guardkit/publisher-manifest/v1\n" + canonical_json_string(manifest)
```

### Origin Domain Binding & Stable MCP Profile Identity
`manifest.origin` MUST be normalized to lowercase `scheme://host[:port]` with no path, query, fragment, or userinfo. Verifiers MUST reject manifests whose `manifest.origin` does not match the origin fetched.

For MCP endpoints, `endpoint.scope` is ALWAYS `POST {origin}{scope_key}` regardless of how many sibling profiles share the same route (e.g., approving or revoking `staff` never alters `POST {origin}/mcp|p=public|v=2025-06-18`, while default plain `/mcp` stays `POST {origin}/mcp`). Adding or removing profiles (`1 -> 2 -> 1`) or reordering catalog records leaves each profile's `scope` invariant.

Verifiers MUST NOT guess when multiple MCP profiles share a plain route (`INCOMPARABLE` -> `stop`) and MUST NOT transfer a buyer approval from one profile (e.g. `public`) to another (e.g. `staff`). Legacy single-profile plain-route scopes resolve cleanly only when exactly one endpoint exists for that route and its `mcp.scope_key` matches any locally approved baseline.

### Monotonic Revision History
- `manifest.revision` starts at `1` and strictly increases on every published update.
- Every revision `> 1` MUST set `manifest.prev_manifest_digest` to the exact `manifest_digest` of the preceding revision.

### Key Rotation & Revocation
Every key in `jwks.json` carries a `status`:
- **`active`:** currently signs newly published revisions.
- **`rotated`:** retired from active signing, still accepted when verifying historical revisions published prior to revocation.
- **`revoked`:** MUST be rejected by verifiers (carries `revoked_at`, `revoked_at_s`, and optional `revocation_reason`).

Default `kid` is the RFC 7638 JWK Thumbprint (`base64url(sha256({"crv":"Ed25519","kty":"OKP","x":"..."}))`).

---

## 4. Verifier Observation Schema (`guardkit.verifier-observation.v1`)

Independent directories and local buyer verifiers sign **their own** read-only observations using a separate domain prefix:

```text
"guardkit/verifier-observation/v1\n" + canonical_json_string(observation)
```

Key design invariants:
- **`publisher.updated_at` vs. `observation.checked_at`:** distinct timestamps — never conflated.
- **`first_seen_at`:** when *that specific observer* first saw a change (not a claim about when the server operator changed it).
- **Per-profile completeness:** `complete` | `incomplete` | `unavailable` | `not_applicable`. Human-readable summaries may state "unchanged" **only** for profiles marked `complete`.
- **No brand coupling or auto-trust:** observations from multiple independent observers are verified independently; discrepancies are surfaced alongside sources and timestamps rather than averaged into a single badge.
- **Canonical event vocabulary:**
  - `PAYEE_CHANGED`
  - `PRICE_CHANGED`
  - `TOOL_DEFINITION_CHANGED`
  - `TOOL_ADDED`
  - `TOOL_REMOVED`
  - `MANIFEST_MISMATCH`
  - `OBSERVATION_STALE` *(computed at verification time by the buyer)*
  - `CATALOG_INCOMPLETE`
  - `NO_HISTORY`
  - `INCOMPARABLE`

---

## 5. Offline Verification & Interoperability

Verify any manifest JSON offline with the `guardkit` CLI:

```bash
guardkit --verify-manifest examples/verified-manifest/combined-mcp-x402-manifest.json \
  --jwks examples/verified-manifest/jwks.json \
  --origin https://api.example.com
```

### Buyer & Directory Pre-Pay Verification (`guardkit verify`, `v0.5.1+`)

`guardkit verify` performs strictly read-only pre-pay checks (never sends `tools/call`, `/__ghp/topup`, `PAYMENT-SIGNATURE`, or `Authorization`), evaluates independent directory observations without averaging trust, and exits with a deterministic decision code (`0=allow`, `10=go_small`, `11=retry`, `12=stop`):

```bash
guardkit verify \
  --manifest examples/verified-manifest/combined-mcp-x402-manifest.json \
  --jwks examples/verified-manifest/jwks.json \
  --origin https://api.example.com \
  --observation examples/verified-manifest/verifier-observation-payee-changed.json \
  --trusted-observer dir-a=<observer_ed25519_pubkey_hex> \
  --lang en
```

Live read-only probing (optionally selecting a specific scoped MCP access profile and protocol version):

```bash
guardkit verify --url https://api.example.com/mcp --probe-mcp \
  --mcp-profile public --mcp-protocol-version 2025-06-18 \
  --approved buyer-approved.json --json
```

See JSON Schemas in [`specs/`](../specs/) and reproducible signed fixtures in [`examples/verified-manifest/`](../examples/verified-manifest/).
