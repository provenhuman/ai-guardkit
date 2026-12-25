# Contributing to ai-guardkit

Thank you for your interest in contributing to `ai-guardkit`!

## Development Prerequisites

- Rust toolchain `1.88+` (`rustup`, `cargo`, `clippy`)
- Python `3.10+` (optional, for running the local benchmark harness in `lab/`)
- Docker / Docker Compose (optional, for containerized lab runs)

## Local Verification Checklist

Before opening a pull request, please make sure all checks pass:

```bash
# 1. Unit, integration, HTTP proxy, and TLS/JA4 e2e tests
cargo test --workspace

# 2. HTTP-only build without TLS feature
cargo check -p guardkit-proxy --no-default-features

# 3. Clippy with warnings denied
cargo clippy --workspace --all-targets -- -D warnings
```

To run the live benchmark suite locally:

```bash
cargo build -p guardkit-proxy --bin guardkit
python3 lab/target_app.py --host 127.0.0.1 --port 18300 &
./target/debug/guardkit \
  --listen 127.0.0.1:18080 \
  --upstream http://127.0.0.1:18300 \
  --admin-listen 127.0.0.1:18090 \
  --config lab/guard.json &
python3 lab/bench.py --target http://127.0.0.1:18080 --admin http://127.0.0.1:18090 --rounds 5
```

## Guidelines

- Keep `guardkit-core` **I/O-free** and lightweight (minimal dependencies).
- Avoid panics on untrusted network input (especially in TLS `ClientHello` parsing, HTTP headers, and HTML stream splicing).
- Add unit or e2e tests for every new signal, bypass fix, or proxy behavior change.
- Use clear, conventional commit messages (e.g., `feat(ja4): ...`, `fix(proxy): ...`, `docs: ...`).

## License

By contributing, you agree that your contributions will be dual-licensed under `MIT OR Apache-2.0`.
