# AI GuardKit Node.js Companion (`express` & `fastify`)

Zero-dependency Node.js companion adapter ([`index.js`](index.js)) for consuming authoritative `X-Guard-*` headers injected by `guardkit-proxy` inside **Express / Connect** and **Fastify** applications (with an optional standalone local-scoring fallback).

---

## Contents

- [Why Sidecar / Reverse Proxy + Thin Middleware?](#why-sidecar--reverse-proxy--thin-middleware)
- [Installation](#installation)
- [Quick Start: Express](#quick-start-express)
- [Quick Start: Fastify](#quick-start-fastify)
- [Origin Isolation & Anti-Spoofing (`X-Guard-Origin-Token`)](#origin-isolation--anti-spoofing-x-guard-origin-token)
- [API & `GuardContext` Reference](#api--guardcontext-reference)
- [Running Tests](#running-tests)

---

## Why Sidecar / Reverse Proxy + Thin Middleware?

Running `guardkit` in front of Node.js gives you:

1. **Layer-0 TLS FoxIO `JA4` + HTTP/2 ALPN:** Node's `http`/`https` servers do not expose raw TLS `ClientHello` frames to Express/Fastify middleware. `guardkit` terminates TLS, computes `JA4` + `JA4H`, strips client-supplied `X-Guard-*` headers, and forwards authoritative verdicts.
2. **Event-loop protection:** L7 scraper floods, Slowloris, HTTP/2 Rapid Reset, memory-hard PoW challenges, tarpit delays, and streaming HTML deception are handled in Rust before touching Node's single-threaded event loop.
3. **Secret isolation:** TLS keys, `cookie_secret`, `watermark_secret`, and `GUARDKIT_ADMIN_TOKEN` never enter the Node.js process.

---

## Installation

Copy `adapters/node/index.js` into your service (or import it directly from a workspace/submodule — it has **zero external npm dependencies** and requires only Node.js 18+):

```js
const guardkit = require('./adapters/node');
```

---

## Quick Start: Express

```js
const crypto = require('node:crypto');
const express = require('express');
const { expressMiddleware } = require('./adapters/node');

const app = express();
const ORIGIN_TOKEN = process.env.GUARDKIT_ORIGIN_TOKEN || '';

// 1. Optional (recommended): fail-closed constant-time origin verification
function verifyOriginToken(req, res, next) {
  if (!ORIGIN_TOKEN) return next();
  const got = req.headers['x-guard-origin-token'];
  if (typeof got !== 'string') return res.status(403).type('text/plain').send('Forbidden');
  const a = Buffer.from(got, 'utf8');
  const b = Buffer.from(ORIGIN_TOKEN, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).type('text/plain').send('Forbidden');
  }
  return next();
}

app.use(verifyOriginToken);

// 2. Parse authoritative X-Guard-* headers onto req.guardkit
app.use(
  expressMiddleware({
    trustProxy: true,
    blockActions: ['block'], // e.g. ['block', 'trap'] for strict JSON APIs
  })
);

app.get('/api/articles', (req, res) => {
  const g = req.guardkit;
  res.json({
    action: g.action,
    score: g.score,
    ja4: g.ja4,
    tlsBrowser: g.tlsBrowser,
    verifiedAgent: g.isVerifiedAgent ? g.agent : null,
    payment: req.headers['x-guard-payment'] || null,
  });
});

// Bind to loopback so direct internet traffic cannot bypass GuardKit
app.listen(3000, '127.0.0.1');
```

---

## Quick Start: Fastify

```js
const fastify = require('fastify')({ logger: true });
const { fastifyHook } = require('./adapters/node');

fastify.addHook(
  'onRequest',
  fastifyHook({
    trustProxy: true,
    blockActions: ['block'],
  })
);

fastify.get('/api/premium-rag', async (request, reply) => {
  const g = request.guardkit;
  const payment = request.headers['x-guard-payment'] || '';
  if (!payment.startsWith('paid:') && !g.isVerifiedAgent) {
    return reply.code(402).send({ error: 'Payment or verified agent required' });
  }
  return { ok: true, ja4: g.ja4, score: g.score };
});

fastify.listen({ host: '127.0.0.1', port: 3000 });
```

---

## Origin Isolation & Anti-Spoofing (`X-Guard-Origin-Token`)

1. Bind Express / Fastify to `127.0.0.1` (single host / sidecar pod) or an unexposed internal Docker/K8s network.
2. Configure `proxy.origin_token` in GuardKit's `guard.json`:
   ```json
   {
     "proxy": {
       "origin_token": "REPLACE_WITH_64_HEX_SECRET"
     }
   }
   ```
3. Verify `X-Guard-Origin-Token` with `crypto.timingSafeEqual` before trusting `X-Guard-*` headers. `guardkit-proxy` strips any client-supplied `X-Guard-*` headers on ingress before injecting authoritative ones.

---

## API & `GuardContext` Reference

| Export | Description |
|---|---|
| `expressMiddleware({ trustProxy = true, blockActions = ['block'], honorShadow = true })` | Express/Connect middleware attaching `req.guardkit` and returning `403 Forbidden` (`Cache-Control: no-store`) when `ctx.action` is in `blockActions` (bypassed when `honorShadow && ctx.source === 'proxy' && ctx.shadow`). |
| `fastifyHook({ trustProxy = true, blockActions = ['block'], honorShadow = true })` | Fastify `onRequest` hook attaching `request.guardkit` and blocking matching actions with `403 Forbidden` (honors trusted proxy shadow mode by default). |
| `parseGuardHeaders(headers, method, { trustProxy })` | Parses authoritative `X-Guard-*` headers (`source: 'proxy'`) or falls back to `inspectLocal` (`source: 'local'`). |
| `inspectLocal(headers, method)` | Lightweight standalone header scorer mirroring `guardkit-core` defaults when running without `guardkit-proxy`. |

Fields returned on `req.guardkit` / `request.guardkit`:

| Field | Type | Source Header |
|---|---|---|
| `score` | `number` (`0..100`) | `X-Guard-Score` |
| `action` | `string` | `X-Guard-Action` |
| `ja4` | `string \| null` | `X-Guard-JA4` |
| `tlsBrowser` | `boolean \| null` | `X-Guard-TLS-Browser` |
| `agent` | `string \| null` | `X-Guard-Agent` |
| `proto` | `string \| null` | `X-Guard-Proto` |
| `unknowns` | `string[]` | `X-Guard-Unknowns` |
| `shadow` | `boolean` | `X-Guard-Shadow: true` (honored only when `source === 'proxy'`) |
| `isVerifiedAgent` | `boolean` | `agent.startsWith('verified:')` |
| `source` | `'proxy' \| 'local'` | Origin of verdict |

When `trustProxy: false` (or when falling back to `inspectLocal`), `X-Guard-Shadow` is ignored (`shadow: false`). Pass `honorShadow: false` to enforce `blockActions` even during proxy shadow mode.

Additional GuardKit headers available directly on `req.headers`: `x-guard-ja4h`, `x-guard-payment`, `x-guard-purpose`, `x-guard-mcp-tool`, `x-guard-oauth-sub`, `x-guard-oauth-scopes`, `x-guard-llm-key`, `x-guard-shadow`, `traceparent`, `x-request-id`.

---

## Running Tests

```bash
node adapters/node/test.js
```
