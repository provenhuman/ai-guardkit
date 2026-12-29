# Integrating AI GuardKit with Reverse Proxies, Ingresses & Applications

This guide explains how to deploy **AI GuardKit** alongside the most common production stacks: **NGINX**, **Caddy**, **Traefik**, **Envoy**, **Kubernetes (`ingress-nginx` / Helm)**, **L4/L7 CDNs**, and application frameworks (**Java / Spring Boot 3**, **Rust / Axum**, **Python**, **Node.js**).

---

## Choosing a Topology: GuardKit in Front vs. Behind an Existing Proxy

| Topology | Traffic Path | TLS `JA4` | `JA4H`, PoW, Consent, x402, MCP, LLM | Best When |
|---|---|---:|---:|---|
| **Pattern A (Recommended)** — GuardKit on `:443` | `Client → GuardKit (:443) → NGINX/Caddy/App (127.0.0.1)` | **Full Layer-0 `JA4`** | **Full** | You control `:443` and want genuine TLS fingerprinting + HTTP/2 shielding of upstream proxies |
| **Pattern B** — GuardKit behind TLS terminator | `Client → NGINX/Caddy/Traefik/Ingress (:443) → GuardKit (--trust-proxy) → App` | `tls_unterminated` | **Full** | Existing ingress already manages TLS/vhosts or you want per-route rollout (`/mcp`, `/v1/*`, `/docs`) |

### Four Golden Rules for Every Integration
1. **Never disable streaming on the outer proxy:** disable response buffering (`proxy_buffering off`, `flush_interval -1`, `timeout: 0s`) so GuardKit's O(1) HTML trap injector, Consent banners, WebSockets, and MCP/LLM SSE streams stay low-latency.
2. **Always scope `--trust-proxy`:** whenever GuardKit sits behind another proxy (Pattern B), pass `--trust-proxy` **and** restrict `proxy.trusted_proxy_cidrs` in `guard.json` to the exact IP/CIDR of your proxy so external clients cannot spoof `X-Forwarded-For`.
3. **Prevent direct-to-origin bypass:** bind the upstream app/proxy to loopback (`127.0.0.1`) or a private network, set `proxy.origin_token` in `guard.json`, and verify the `X-Guard-Origin-Token` header on the upstream.
4. **Isolate the admin API:** bind `--admin-listen` exclusively to `127.0.0.1` or a private management interface and protect it with `GUARDKIT_ADMIN_TOKEN`.

---

## 1. NGINX

Ready-to-use files: [`deploy/nginx/guardkit-front.conf`](../deploy/nginx/guardkit-front.conf) and [`deploy/nginx/nginx-front.conf`](../deploy/nginx/nginx-front.conf).

### Pattern A (Recommended): GuardKit in Front of NGINX
```text
Internet :443 ──► GuardKit (TLS 1.3 + HTTP/2 + JA4/JA4H) ──► NGINX (127.0.0.1:8080) ──► App
```
1. Start GuardKit on `:443` with `proxy.origin_token` set in `guard.json`:
   ```bash
   guardkit \
     --listen 0.0.0.0:443 \
     --upstream http://127.0.0.1:8080 \
     --tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
     --tls-key  /etc/letsencrypt/live/example.com/privkey.pem \
     --config /etc/guardkit/guard.json --strict
   ```
2. Lock NGINX to loopback and enforce `X-Guard-Origin-Token`:
   ```nginx
   server {
       listen 127.0.0.1:8080;
       server_name example.com;

       if ($http_x_guard_origin_token != "REPLACE_WITH_RANDOM_ORIGIN_TOKEN") {
           return 403;
       }

       set_real_ip_from 127.0.0.1;
       real_ip_header X-Forwarded-For;
       real_ip_recursive on;

       location / {
           proxy_pass http://127.0.0.1:3000;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
       }
   }
   ```

### Pattern B: NGINX Terminates TLS in Front of GuardKit
```text
Internet :443 ──► NGINX (TLS/vhosts) ──► GuardKit (127.0.0.1:8080, --trust-proxy) ──► App
```
```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_buffering off; # Required for streaming HTML injection & MCP/LLM SSE
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```
Start GuardKit with `--trust-proxy` and `"proxy": { "trusted_proxy_cidrs": ["127.0.0.1/32"] }`.

---

## 2. Caddy

Ready-to-use file: [`deploy/caddy/Caddyfile`](../deploy/caddy/Caddyfile).

- **Behind Caddy (automatic ACME HTTPS):**
  ```caddyfile
  example.com {
      reverse_proxy 127.0.0.1:8080 {
          flush_interval -1
          header_up X-Real-IP {remote_host}
          header_up X-Forwarded-For {remote_host}
          header_up X-Forwarded-Proto {scheme}
      }
  }
  ```
  Run GuardKit with `--trust-proxy` and `proxy.trusted_proxy_cidrs: ["127.0.0.1/32"]`.
- **GuardKit in front of Caddy (keeps real `JA4`):** let GuardKit listen on `:443` (reloading ACME certificates via `POST /reload-tls`) and bind Caddy to `http://127.0.0.1:8080`, rejecting requests without the matching `X-Guard-Origin-Token` header.

---

## 3. Traefik v3

Ready-to-use file: [`deploy/traefik/guardkit-dynamic.yml`](../deploy/traefik/guardkit-dynamic.yml).

```yaml
http:
  routers:
    app-via-guardkit:
      rule: "Host(`example.com`)"
      entryPoints: [websecure]
      tls:
        certResolver: letsencrypt
      service: guardkit-svc
  services:
    guardkit-svc:
      loadBalancer:
        responseForwarding:
          flushInterval: "-1"
        servers:
          - url: "http://guardkit:8080"
```
Set `proxy.trusted_proxy_cidrs` to the Docker bridge / Kubernetes pod CIDR of your Traefik instance and start GuardKit with `--trust-proxy`.

---

## 4. Envoy Proxy

Ready-to-use file: [`deploy/envoy/envoy-guardkit.yaml`](../deploy/envoy/envoy-guardkit.yaml).

- Configure `use_remote_address: true` on `HttpConnectionManager` so Envoy appends the real peer IP to `X-Forwarded-For`.
- Set `route.timeout: 0s` on routes serving MCP Streamable HTTP SSE, LLM token streams (`/v1/chat/completions`), or WebSockets.
- Scope `proxy.trusted_proxy_cidrs` in `guard.json` to Envoy's loopback or mesh CIDR.

---

## 5. Kubernetes (`ingress-nginx`, Helm Chart, & Pod Sidecar)

Ready-to-use files:
- Helm chart: [`deploy/helm/guardkit/`](../deploy/helm/guardkit/)
- Ingress manifest: [`deploy/k8s/ingress-nginx-guardkit.yaml`](../deploy/k8s/ingress-nginx-guardkit.yaml)
- Spring Boot sidecar example: [`adapters/java/examples/spring-boot-sidecar/k8s-deployment.yaml`](../adapters/java/examples/spring-boot-sidecar/k8s-deployment.yaml)

### Option 1: Cluster-wide GuardKit Service behind `ingress-nginx`
Annotate your `Ingress` with `nginx.ingress.kubernetes.io/proxy-buffering: "off"` and route it to the `guardkit` Helm Service (`--trust-proxy` + `proxy.trusted_proxy_cidrs` set to your ingress controller's pod CIDR).

### Option 2: Per-Pod Sidecar (Zero Network Hops)
Run `guardkit` as a sidecar container in the same Pod listening on `:8080` and forwarding to `http://127.0.0.1:8081` (your app container), with `proxy.origin_token` shared via a Kubernetes `Secret` so no pod in the cluster can bypass GuardKit.

### Option 3: L4 LoadBalancer Service (Preserves Real TLS `JA4`)
Expose the `guardkit` Helm Service via a `type: LoadBalancer` (with `externalTrafficPolicy: Local` so client source IPs are preserved) and terminate TLS directly in GuardKit (cert-manager mounted Secret + `POST /reload-tls`).

---

## 6. CDNs, Cloudflare & L3/L4 Anti-DDoS Scrubbing

- **L3/L4 scrubbing / TCP Load Balancers (recommended for `JA4`):** keeps TLS termination inside GuardKit so real client `JA4` fingerprints remain intact while absorbing volumetric SYN/UDP floods upstream.
- **L7 Proxied CDNs (e.g., Cloudflare Orange Cloud / Fastly / Akamai):**
  - Start GuardKit with `--trust-proxy` and list the CDN's published IP ranges in `proxy.trusted_proxy_cidrs`.
  - Use **Full (Strict)** TLS between the CDN and GuardKit.
  - Because TLS terminates at the CDN edge, `JA4` reflects the CDN edge rather than the end-client; GuardKit automatically protects you with `JA4H`, memory-hard PoW, behavioral signals, Consent, x402, MCP OAuth 2.1, and LLM Gateway controls.

---

## 7. Application Companions & Middleware (`adapters/`)

When your backend application needs to enforce `X-Guard-Origin-Token` and read GuardKit's verified telemetry headers (`X-Guard-Action`, `X-Guard-JA4`, `X-Guard-JA4H`, `X-Guard-Agent`, `X-Guard-OAuth-Sub`, `X-Guard-Llm-Key`):

| Stack | Integration | Location |
|---|---|---|
| **Java / Spring Boot 3 & 4** | Zero-dep `guardkit-java-core` + `guardkit-spring-boot-starter` (SB 3.5.x) & `guardkit-spring-boot4-starter` (SB 4.x) (`X-Guard-Origin-Token` constant-time check, `GuardContext`, SLF4J MDC, `@RequireHuman` / `@RequireVerifiedAgent` / `@RequirePaidX402`) | [`adapters/java/`](../adapters/java/) |
| **Rust / Axum / Tower** | Embedded Tower middleware (`guardkit-axum`) | [`crates/guardkit-axum/`](../crates/guardkit-axum/) |
| **Python (WSGI / Django / ASGI)** | Lightweight companion middleware | [`adapters/python/`](../adapters/python/) |
| **Node.js (Express / Fastify)** | Lightweight companion middleware | [`adapters/node/`](../adapters/node/) |

---

## 8. Post-Integration Verification Checklist

```bash
# 1. Verify config & host posture (catches default secrets, open admin ports, world-readable keys)
guardkit doctor --config /etc/guardkit/guard.json --listen 0.0.0.0:443 --upstream http://127.0.0.1:8080

# 2. Confirm streaming & machine headers arrive intact through your outer proxy
curl -i https://example.com/ | head -n 20

# 3. Confirm direct-to-origin bypass is rejected (when using X-Guard-Origin-Token)
curl -i http://127.0.0.1:8080/   # Expect 403

# 4. Run the reproducible adversarial & false-positive evaluation suite
python3 lab/eval_suite.py --target https://example.com --admin http://127.0.0.1:9090
```
