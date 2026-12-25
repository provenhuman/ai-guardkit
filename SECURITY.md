# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `ai-guardkit` (such as a proxy smuggling issue, TLS/JA4 parser panic, DoS vector, or PoW/watermark bypass), please **do not open a public GitHub issue** with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository (`Security` → `Advisories` → `Report a vulnerability`).

Please include:
- A clear description of the issue and affected crate (`guardkit-core`, `guardkit-proxy`, or `guardkit-axum`).
- Minimal reproduction steps or a failing test case.
- Any suggested mitigation or patch.

We aim to acknowledge reports within 72 hours and publish a fix promptly.

## Deployment & Operational Security Notes

- **Bind `--admin-listen` privately and set `--admin-token`:** Endpoints like `/stats`, `/metrics`, `/traces`, `/reload`, `/decode`, `/state`, `/sync`, `/mandates`, `/paywall/*`, and `/mcp/pins` expose session/trace metadata and mutate runtime policy. Always bind `--admin-listen` to `127.0.0.1` or an isolated internal network AND configure `--admin-token` (or `GUARDKIT_ADMIN_TOKEN`) for constant-time Bearer / `X-Admin-Token` authentication. Set `obs.auth_health_endpoints: true` if `/healthz` and `/readyz` must also require authentication.
- **Set unique cryptographic secrets in production:** Override both `traps.watermark_secret` and `paywall.receipt_secret` in your production `guard.json` with high-entropy random strings so leaked watermarks and x402 receipts cannot be forged.
- **Only enable `--trust-proxy` behind a trusted reverse proxy:** When enabled, `X-Real-IP` and `X-Forwarded-For` are trusted for client IP resolution. Leave it disabled when `guardkit` faces the internet directly.
- **Keep `--config` strict:** `guardkit` fails fast (exit code `2`) if `--config` cannot be read or contains invalid JSON, preventing silent fallback to default rules.

## Responsible Use

Active deception features (tarpits, PoW challenges, AI labyrinth pages, and watermarking) are intended solely for defending infrastructure and content you own or have explicit authorization to protect. Compliant search engine crawlers are respected via `rel="nofollow"` and `X-Robots-Tag: noindex, nofollow` on labyrinth pages; configure `allowlist` rules as needed for your monitoring and partner integrations.
