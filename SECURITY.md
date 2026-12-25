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

- **Bind `--admin-listen` privately:** Endpoints like `/stats`, `/metrics`, `/decode`, `/state`, and `/sync` expose session metadata and allow state merging. Always bind `--admin-listen` to `127.0.0.1` or an isolated internal network — never expose it directly to the public internet.
- **Set a unique `traps.watermark_secret`:** Override the default secret in your production `guard.json` with a high-entropy random string so leaked watermarks cannot be forged.
- **Only enable `--trust-proxy` behind a trusted reverse proxy:** When enabled, `X-Real-IP` and `X-Forwarded-For` are trusted for client IP resolution. Leave it disabled when `guardkit` faces the internet directly.

## Responsible Use

Active deception features (tarpits, PoW challenges, AI labyrinth pages, and watermarking) are intended solely for defending infrastructure and content you own or have explicit authorization to protect. Compliant search engine crawlers are respected via `rel="nofollow"` and `X-Robots-Tag: noindex, nofollow` on labyrinth pages; configure `allowlist` rules as needed for your monitoring and partner integrations.
