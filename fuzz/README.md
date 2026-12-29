# AI GuardKit Fuzz Targets

Standalone `cargo-fuzz` harness (kept outside the root Cargo workspace so stable builds stay fast and dependency-free).

## Targets

- `fuzz_ja4` — Multi-record TLS ClientHello parsing (`tls_handshake_record_len`, `client_hello_needs_more_records`, `parse_client_hello`, `classify_tls`).
- `fuzz_ja4h` — FoxIO JA4H HTTP header fingerprint computation across arbitrary header names, values, methods, and protocols.
- `fuzz_h2fp` — HTTP/2 client connection preface & initial frame parser (`SETTINGS`, `WINDOW_UPDATE`, `PRIORITY`).
- `fuzz_stream_inject` — Streaming O(1)-memory HTML deception injector across arbitrary byte chunk boundaries.
- `fuzz_mcp` — MCP JSON-RPC 2.0 request/response inspection, cursor extraction, and SSE framing.
- `fuzz_policy_dsl` — Declarative Policy-as-Data JSON deserialization, validation, and evaluation.
- `fuzz_normalize_path` — Path normalization idempotency and null-byte stripping invariant.

## Running with `cargo-fuzz` (nightly)

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_ja4 -- -max_total_time=60
cargo +nightly fuzz run fuzz_ja4h -- -max_total_time=60
cargo +nightly fuzz run fuzz_h2fp -- -max_total_time=60
cargo +nightly fuzz run fuzz_stream_inject -- -max_total_time=60
cargo +nightly fuzz run fuzz_mcp -- -max_total_time=60
cargo +nightly fuzz run fuzz_policy_dsl -- -max_total_time=60
cargo +nightly fuzz run fuzz_normalize_path -- -max_total_time=60
```

## Stable CI smoke test

Every `cargo test --workspace` run executes deterministic adversarial smoke fuzzing across all 7 parsers in `crates/guardkit-core/tests/parser_fuzz_smoke.rs`.
