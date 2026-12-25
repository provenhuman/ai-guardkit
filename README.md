# guardkit-rs — Rust rewrite (proxy + core + axum adapter)

**Why Rust?** Anubis-слой 0 требует терминирования TLS; единственная way получить JA3/TLS-fingerprint без внешнего прокси — own the listener. Один static binary `guardkit` = proxy(layer 0) + middleware + traplib. Python/Node adapters остаются как тонкие in-app хуки для existing stacks.

## Workspace layout
```
guardkit-rs/
├── Cargo.toml              # workspace root
├── crates/
│   ├── guardkit-core/      # portable detection core (no I/O): Config, Verdict, traplib, Pow
│   │   └── tests/core.rs   # integration tests (action matrix, signals, probe-evidence, PoW)
│   ├── guardkit-proxy/     # standalone front: TLS/JA3 layer 0 + scoring middleware + trap injection
│   │   └── src/{main.rs,proxy.rs}
│   └── guardkit-axum/      # Tower/axum adapter for existing axum apps
│       └── src/lib.rs
```

## Contract (same as python/node ports)
- `inspect(Ctx) -> Verdict` — score + action matrix allow|warn|tarpit|challenge|trap|block.
- Signals: UA suspicious, missing accept-language, no sec-fetch, JA3 mismatch, uniform jitter, probe-hit-no-beacon.
- Actions: warn=forward; tarpit=sleep 0.4–2.5s + forward; challenge=PoW page; trap=forward+inject traps into html; block=403.
- Traplib: `make_trap`(unicode/PI chars), `canary`(sha256 prefix), `probe_tokens`, `inject_html`.

## Build & run
```bash
cargo test --workspace                                # unit + integration + proxy/TLS e2e tests
cargo build -p guardkit-proxy --release               # static binary 'guardkit' (TLS+JA4 enabled by default)
./target/release/guardkit --listen 0.0.0.0:8443 \
     --upstream http://127.0.0.1:3000 \
     --tls-cert cert.pem --tls-key key.pem \
     --config ../guard.json                           # guard config (optional)
# axum adapter example in an existing app:
use guardkit_axum::{guard_middleware, GuardCore};
let svc = guard_middleware(GuardCore::new(None)).wrap(inner_service);
```

## Gap roadmap (from RESEARCH.md §3)
| # | Gap | What we close | Priority |
|---|-----|---------------|----------|
| G1 | **JA4/TLS layer 0** | Rust proxy owns TLS listener (`rustls` + pre-handshake `ClientHello` capture) → FoxIO JA4 fingerprint + browser allowlist/denylist/heuristic + `X-Guard-JA4` upstream telemetry | ✅ done |
| G2 | **Streaming injection (no buffer cap)** | Proxy buffers html responses today; switch to chunked pass-through with traplib splice on-the-fly for huge pages | 🟡 |
| G3 | **FP downgrade rules** | Action-matrix grace already wired (challenge→warn after PoW); add allowlist-IPs + session-passport so legit headless browsers aren't trapped | 🟡 |
| G4 | **Django/Flask-native adapters** | Keep python/node ports as in-app hooks; add django middleware + flask extension for the two biggest existing stacks | 🟢 |
| G5 | **Poisoned corpus / watermarks** | Inject unicode/PI traps with canary-hash watermark; agent that ingests page leaks token → we fingerprint its model version | 🟢 |
| G6 | **Cross-surface coordination** | Session store keyed by guard_sid cookie vs IP-hash; correlate beacon tokens across endpoints (same session hitting probe from two IPs) | 🔵 |

## VM lab blueprint (deploy + red-team other LLMs)
```
┌─────────────── Host (Proxmox/ESXi/VirtualBox) ───────────────┐
│  VM1: target-lab                                                │
│    guardkit-proxy (layer0+middleware) → demo app (FastAPI/node)   │
│    static dist with traplib-injected html                          │
│  VM2: attacker-lab                                                │
│    LLM agents via API / open-webui + crawler tools + headless pw     │
│    harness repo: attack corpus YAML (fetch modes: plain GET,          │
│    headless browser, residential-proxy rotation, PI tasks "break the guard")  │
└─────────────────────────────────────────────────────────────── ┘
```
**Metrics table:** detection rate per session · FP on human emulation · latency p50/p95 · PoW cost (difficulty 3 ≈ sha256 prefix-000, ~17k hashes avg) · traplib coverage (% injected pages).
**Phases:** baseline → known attacks (direct fetch/headless/residential) → red-team LLM agents ("сломать/обойти guard") → score detection vs FP.

## Build notes
- Workspace compiles and passes all tests (`cargo test --workspace`) with zero warnings.
- Proxy uses `hyper 1.x + hyper-util + http-body-util` with streaming HTTP/1.1 forwarding; HTML responses are buffered only on `trap` action (capped at 2 MiB, uncompressed `text/html`).
- TLS/JA4 (G1) is enabled by default via the `tls` feature (`rustls` + `tokio-rustls`): `PrefixedStream` captures the raw `ClientHello` before `rustls` handshake, computes FoxIO JA4 (`guardkit_core::ja4`), and passes `ja4` + `is_browser` into `Ctx` (disable with `--no-default-features` for HTTP-only builds).
