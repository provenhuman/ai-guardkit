# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` (`main`) | Yes |
| `0.1.x` | Security fixes only (upgrade to `0.2.x`) |

## Reporting a Vulnerability

If you discover a security vulnerability in `ai-guardkit` (such as a proxy smuggling issue, TLS/JA4 parser panic, DoS vector, or PoW/watermark bypass), please **do not open a public GitHub issue** with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository (`Security` → `Advisories` → `Report a vulnerability`).

Please include:
- A clear description of the issue and affected crate (`guardkit-core`, `guardkit-proxy`, or `guardkit-axum`).
- Minimal reproduction steps or a failing test case.
- Any suggested mitigation or patch.

We aim to acknowledge reports within 72 hours and publish a fix promptly.

## Continuous Security Verification

`ai-guardkit` maintains a two-tier security assurance model designed to catch ecosystem vulnerability classes without disclosing unpatched attack paths prematurely:

- **Automated daily CI checks (`security-nightly.yml`):** runs `cargo-deny` against fresh RustSec/OSV advisory databases, executes the full Rust/Java/Python/Node security regression suite (HTTP smuggling, hop-by-hop header abuse, SSRF/DNS-rebinding, HTTP/2 Rapid Reset & DoS limits, MCP Tool Poisoning/rug-pull, x402 replay concurrency, and path normalization), and validates `guardkit doctor` across all deployment presets.
- **Coordinated remediation:** newly emerging protocol/ecosystem advisories are triaged privately first; public commits, regression tests, and release notes are published only after mitigations are verified.

## Deployment & Operational Security Notes

- **Bind `--admin-listen` privately and set `--admin-token`:** Endpoints like `/stats`, `/metrics`, `/traces`, `/reload`, `/decode`, `/state`, `/sync`, `/mandates`, `/paywall/*`, and `/mcp/pins` expose session/trace metadata and mutate runtime policy. Always bind `--admin-listen` to `127.0.0.1` or an isolated internal network AND configure `--admin-token` (or `GUARDKIT_ADMIN_TOKEN`) for constant-time Bearer / `X-Admin-Token` authentication. Set `obs.auth_health_endpoints: true` if `/healthz` and `/readyz` must also require authentication.
- **Set unique cryptographic secrets in production:** Override `store.session_secret`, `traps.watermark_secret`, and `paywall.receipt_secret` in your production `guard.json` (or run `guardkit init --preset ...` to generate fresh random secrets automatically). Pass `--strict-secrets` (or `GUARDKIT_STRICT_SECRETS=1`) to refuse binding a non-loopback interface with default secrets.
- **Only enable `--trust-proxy` behind a trusted reverse proxy:** When enabled, `X-Real-IP` and `X-Forwarded-For` are trusted for client IP resolution. Leave it disabled when `guardkit` faces the internet directly.
- **Keep `--config` strict:** `guardkit` fails fast (exit code `2`) if `--config` cannot be read or contains invalid JSON, preventing silent fallback to default rules.

## Consent, AI Usage Notices & Legal Notes *(Not Legal Advice)*

`ai-guardkit` provides a dual-channel **Consent & AI Usage Notice** layer (`consent.mode = "notice" | "interstitial"`):

- **Machine-readable opt-out (EU AI Act Art. 53 / DSM Art. 4):** Emits `Content-Usage` (IETF AIPREF draft), `tdm-reservation` / `tdm-policy` (W3C TDMRep), `/.well-known/tdmrep.json`, `Link: rel="license"` (including optional RSL), and merges Cloudflare Content Signals into `/robots.txt`.
- **Clickwrap vs. Browsewrap:** Passive footer notices (browsewrap) are weak in many jurisdictions; explicit button submission (`POST /__ghp/consent`, clickwrap) sets an HMAC-signed `guard_consent` cookie tied to the terms hash and logs a tamper-evident Ed25519 audit entry. If a session confirms human access and then trips bot-only signals, `consent_misrepresentation` is recorded and exportable via `GET /consent/evidence?sid=...`.
- **Data Minimization (GDPR / 152-FZ):** Consent evidence records only a truncated SHA-256 hash of the client IP (`ip_hash`), never the raw IP address, and uses strictly functional `HttpOnly; SameSite=Lax` cookies.
- **Accessibility & SEO:** Human notices use plain, visible HTML forms (no JS required, keyboard & screen-reader accessible); hidden prompt-injection traps (`traps.prompt_injection`) default to `false`. Major search crawlers and `exempt_paths` (`/robots.txt`, `/.well-known/*`, `/terms`) are exempt from interstitials to avoid SEO cloaking penalties.
- **Disclaimer:** This documentation describes technical capabilities only and is **not legal advice**. Consult qualified legal counsel regarding enforceability and privacy obligations in your jurisdiction.

## Responsible Use

Active deception features (tarpits, PoW challenges, AI labyrinth pages, and watermarking) are intended solely for defending infrastructure and content you own or have explicit authorization to protect. Compliant search engine crawlers are respected via `rel="nofollow"` and `X-Robots-Tag: noindex, nofollow` on labyrinth pages; configure `allowlist` rules as needed for your monitoring and partner integrations.
