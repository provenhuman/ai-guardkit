# AI GuardKit Java / Spring Boot 3 & 4 Companion

A thin, fail-closed Java 17+ companion library (`guardkit-java-core` + `guardkit-spring-boot-starter` for Spring Boot 3 + `guardkit-spring-boot4-starter` for Spring Boot 4) for protecting **Spring Boot 3, Spring Boot 4, Quarkus, Micronaut, Tomcat, Netty, and Java MCP servers** behind the `guardkit` Rust reverse proxy.

## Why Sidecar / Reverse Proxy + Thin JAR (Instead of an In-JVM Engine)?

For JVM workloads, running `guardkit` as an out-of-process Rust perimeter proxy paired with this thin Java companion provides stronger security and lower operational cost than re-implementing bot detection inside a Servlet Filter:

1. **Pre-handshake TLS / FoxIO JA4:** Servlet containers (`Tomcat`, `Jetty`, `Undertow`, `Netty`) terminate TLS before filter execution and do not expose raw `ClientHello` bytes cleanly. `guardkit` terminates TLS directly and forwards authoritative `X-Guard-JA4` and `X-Guard-TLS-Browser`.
2. **DoS & JVM GC isolation:** L7 bot floods, Slowloris, Slow-TLS, HTTP/2 Rapid Reset, PoW challenges, tarpit delays, and HTTP smuggling are absorbed in Rust **before** allocating JVM heap objects or occupying servlet worker threads.
3. **Privilege & secret separation:** If an upstream Java vulnerability occurs (deserialization, template injection, SSRF), the JVM process never holds GuardKit's TLS private key, `watermark_secret`, `cookie_secret`, or `GUARDKIT_ADMIN_TOKEN`.
4. **Zero engine drift:** Cryptographic verification (Ed25519 mandates, RFC 9421 Web Bot Auth, x402 v2 settlement, OWASP MCP scanning) stays in a single audited Rust core.

---

## Modules

| Module | Dependencies | Purpose |
|---|---|---|
| `guardkit-java-core` | **Zero** (pure Java 17) | Constant-time `X-Guard-Origin-Token` verification, sanitized `X-Guard-*` header parser, strict path normalizer, policy engine, `GuardContextHolder`, annotations. |
| `guardkit-spring-boot-starter` | Spring Boot 3.5.x / Jakarta Servlet 6 / SLF4J | Auto-configured `OncePerRequestFilter`, `HandlerInterceptor` for `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`, `GuardContext` MVC argument resolver, automatic SLF4J MDC population & cleanup. |
| `guardkit-spring-boot4-starter` | Spring Boot 4.2.x (Spring Framework 7.x) / Jakarta Servlet 6 / SLF4J | Same auto-configuration, package, YAML properties, and security contract as the Spring Boot 3 starter, built and tested against Spring Boot 4 BOM and modularized starters. |

---

## Quick Start (Spring Boot 3 & 4)

### 1. Build & Install Locally

```bash
mvn -f adapters/java/pom.xml test install
```

Add the starter matching your Spring Boot major version:

```xml
<!-- Spring Boot 3.5.x -->
<dependency>
    <groupId>dev.provenhuman.guardkit</groupId>
    <artifactId>guardkit-spring-boot-starter</artifactId>
    <version>0.3.0</version>
</dependency>

<!-- Spring Boot 4.x (Spring Framework 7.x) -->
<dependency>
    <groupId>dev.provenhuman.guardkit</groupId>
    <artifactId>guardkit-spring-boot4-starter</artifactId>
    <version>0.3.0</version>
</dependency>
```

Migrating from Spring Boot 3 to Spring Boot 4 only requires changing `<artifactId>` from `guardkit-spring-boot-starter` to `guardkit-spring-boot4-starter`; package names, annotations, and `guardkit.*` properties are identical.

### 2. Configure Shared Origin Secret (Fail-Closed)

In GuardKit's `guard.json`:

```json
{
  "proxy": {
    "origin_token": "REPLACE_WITH_64_HEX_SECRET",
    "max_connections_per_ip": 64,
    "idle_connection_timeout_s": 60
  }
}
```

In Spring Boot's `application.yml`:

```yaml
server:
  address: 127.0.0.1
  port: 8080

guardkit:
  enabled: true
  origin-token: ${GUARDKIT_ORIGIN_TOKEN}
  require-origin-token: true
  respect-shadow-mode: true
  populate-mdc: true
  origin-bypass-paths:
    - /actuator/health
    - /actuator/health/liveness
    - /actuator/health/readiness
```

> **Startup fail-fast:** When `guardkit.require-origin-token=true` (the default) and `guardkit.origin-token` is blank, the application refuses to start rather than silently accepting unauthenticated requests.

### 3. Use `GuardContext` and Policy Annotations in Controllers

```java
@RestController
@RequestMapping("/api")
public class ArticleController {

    @RequireHuman(maxScore = 35, requireTlsBrowser = true)
    @GetMapping("/editorial")
    public Map<String, Object> editorial(GuardContext guard) {
        return Map.of("ja4", guard.ja4().orElse("unknown"));
    }

    @RequireVerifiedAgent(allowedIdentities = {"openai", "partner-bot"})
    @GetMapping("/agent-feed")
    public Map<String, Object> agentFeed(GuardContext guard) {
        return Map.of("operator", guard.verifiedAgentIdentity().orElseThrow());
    }

    @RequirePaidX402
    @GetMapping("/premium-rag")
    public Map<String, Object> premiumRag(GuardContext guard) {
        return Map.of("payer", guard.payer().orElseThrow());
    }
}
```

### Understanding `@RequireHuman` and `X-Guard-Unknowns`

`@RequireHuman` is a **risk-threshold policy**, not a cryptographic proof of personhood. A proxy verdict of `allow` with `score = 0` means that no risk signals fired across the channels observed for that request. Inspect `guard.unknowns()` (`X-Guard-Unknowns`) when you need to distinguish observed low-risk sessions from unobserved channels:

- `session_unverified`: no signed `guard_sid` cookie was present (network-only attribution; per-visitor behavioral history is not pooled across shared NAT IPs).
- `js_unobserved`: no client JS telemetry beacon was observed for the session.
- `timing_insufficient`: fewer than 6 request timestamps were observed for jitter analysis.
- `tls_unterminated`: TLS was terminated upstream of GuardKit (no Layer-0 JA4).

Missing observations never automatically raise the risk score. By default `requireVerifiedSession = false` so first-visit or cookie-less browsers are not falsely blocked; set `@RequireHuman(requireVerifiedSession = true)` on endpoints that explicitly require a verified session cookie.

---

## Authoritative Upstream Headers Contract

`guardkit-proxy` strips all client-supplied `X-Guard-*` headers on both HTTP and MCP routes before injecting authoritative values:

| Header | Example | `GuardContext` accessor |
|---|---|---|
| `X-Guard-Origin-Token` | `<shared secret>` | `isOriginVerified()` (constant-time verified) |
| `X-Guard-Action` | `allow`, `allow_with_notice`, `warn`, `tarpit`, `block` | `action()` |
| `X-Guard-Score` | `0`..`100` | `score()` |
| `X-Guard-JA4` | `t13d1516h2_8daaf6152771_b186095e22b6` | `ja4()` |
| `X-Guard-JA4H` | `ge11cn20enus_60ca1bd65281_000000000000_000000000000` | `ja4h()` |
| `X-Guard-H2FP` | `h2_fbd1beaae90a` | `h2fp()` |
| `X-Guard-TLS-Browser` | `true` / `false` | `tlsBrowser()` |
| `X-Guard-Proto` | `h2`, `http/1.1` | `proto()` |
| `X-Guard-Agent` | `verified:<id>` or `web-bot-auth:<operator>` | `agent()`, `isVerifiedAgent()`, `verifiedAgentIdentity()` |
| `X-Guard-Payment` | `paid:<payer>` | `payment()`, `isPaid()`, `payer()` |
| `X-Guard-Purpose` | `train`, `ai-input`, `search`, `user-triggered` | `purpose()` |
| `X-Guard-Mcp-Tool` | `search_docs` | `mcpTool()` |
| `X-Guard-Unknowns` | `js_unobserved,timing_insufficient` | `unknowns()`, `hasUnknown(...)` |
| `X-Guard-Shadow` | `true` | `isShadow()` |
| `traceparent` / `X-Request-Id` | W3C Trace Context / trace ID | `traceparent()`, `requestId()` |

---

## SLF4J MDC Keys

When `guardkit.populate-mdc=true`, `GuardKitServletFilter` populates the following sanitized MDC keys (stripped of CR/LF/control bytes to prevent log injection) and always removes them in a `finally` block:

- `guard.action`, `guard.score`, `guard.source`, `guard.shadow`
- `guard.ja4`, `guard.proto`, `guard.agent`, `guard.payment`, `guard.purpose`, `guard.mcp_tool`, `guard.request_id`

---

## Security Properties & Hardening Checklist

1. **Constant-time origin verification:** `GuardOriginVerifier` uses `MessageDigest.isEqual` over UTF-8 bytes and rejects duplicate `X-Guard-Origin-Token` headers fail-closed.
2. **No header spoofing on failed origin check:** If `originToken` is configured and verification fails, `GuardHeaderParser` never trusts `X-Guard-*` headers (even on bypass paths) and falls back to `Source.LOCAL`.
3. **Spring / Tomcat path-parameter hardening:** `GuardPathNormalizer` decodes double-encoded traversal (`%252e%252e`) and rejects servlet matrix parameters (`;jsessionid=...`, `%3b`) and encoded null bytes (`%00`) on `origin-bypass-paths`.
4. **Shadow-mode safety:** When `X-Guard-Shadow: true` is present and `respect-shadow-mode=true`, neither the filter nor policy annotations block requests, matching GuardKit's observe-only rollout contract.
5. **Network isolation:** Always bind the JVM to `127.0.0.1` (sidecar / single-host) or an unexposed internal Docker/K8s network so direct traffic cannot bypass `guardkit`. See ready-to-use manifests in [`examples/spring-boot-sidecar/`](./examples/spring-boot-sidecar/).
