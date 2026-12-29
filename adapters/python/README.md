# AI GuardKit Python Companion (FastAPI / Django / Flask)

Zero-dependency Python 3.10+ companion adapter ([`guardkit_adapter.py`](guardkit_adapter.py)) for consuming authoritative `X-Guard-*` headers injected by `guardkit-proxy` across **ASGI (FastAPI / Starlette / Quart)**, **Django**, and **WSGI (Flask / Gunicorn)** applications — with a standalone local-scoring fallback.

---

## Contents

- [Why Sidecar / Reverse Proxy + Thin Middleware?](#why-sidecar--reverse-proxy--thin-middleware)
- [Quick Start: FastAPI / Starlette (ASGI)](#quick-start-fastapi--starlette-asgi)
- [Quick Start: Django](#quick-start-django)
- [Quick Start: Flask / Gunicorn (WSGI)](#quick-start-flask--gunicorn-wsgi)
- [Origin Isolation & Anti-Spoofing (`X-Guard-Origin-Token`)](#origin-isolation--anti-spoofing-x-guard-origin-token)
- [API & `GuardContext` Reference](#api--guardcontext-reference)
- [Running Tests](#running-tests)

---

## Why Sidecar / Reverse Proxy + Thin Middleware?

1. **Layer-0 TLS FoxIO `JA4` + HTTP/2 ALPN:** Uvicorn, Gunicorn, and WSGI/ASGI servers never expose raw TLS `ClientHello` bytes to Python middleware. `guardkit` terminates TLS in Rust and forwards verified `X-Guard-JA4`, `X-Guard-JA4H`, and `X-Guard-TLS-Browser` headers.
2. **GIL & worker-pool protection:** L7 scraper floods, Slowloris, HTTP/2 Rapid Reset, memory-hard PoW challenges, tarpits, and streaming HTML deception are absorbed in Rust before occupying Python workers.
3. **Secret separation:** TLS keys and signing secrets stay strictly inside the `guardkit` process.

---

## Quick Start: FastAPI / Starlette (ASGI)

```python
import hmac
import os
from fastapi import FastAPI, HTTPException, Request
from guardkit_adapter import GuardKitASGI

app = FastAPI()
app.add_middleware(GuardKitASGI, trust_proxy=True, block_actions=("block",))

ORIGIN_TOKEN = os.environ.get("GUARDKIT_ORIGIN_TOKEN", "")

@app.middleware("http")
async def verify_origin_token(request: Request, call_next):
    if ORIGIN_TOKEN:
        got = request.headers.get("x-guard-origin-token", "")
        if not hmac.compare_digest(got, ORIGIN_TOKEN):
            raise HTTPException(status_code=403, detail="Forbidden")
    return await call_next(request)

@app.get("/api/articles")
async def articles(request: Request):
    ctx = request.state.guardkit
    return {
        "action": ctx.action,
        "score": ctx.score,
        "ja4": ctx.ja4,
        "tls_browser": ctx.tls_browser,
        "verified_agent": ctx.agent if ctx.is_verified_agent else None,
    }
```

Run Uvicorn bound to loopback only:

```bash
uvicorn app:app --host 127.0.0.1 --port 8000
```

---

## Quick Start: Django

Add `GuardKitDjangoMiddleware` to `MIDDLEWARE` in `settings.py`:

```python
MIDDLEWARE = [
    "guardkit_adapter.GuardKitDjangoMiddleware",
    # ... rest of your Django middleware
]
```

Access `request.guardkit` inside any view:

```python
from django.http import JsonResponse

def article_view(request):
    ctx = request.guardkit
    return JsonResponse({
        "action": ctx.action,
        "score": ctx.score,
        "ja4": ctx.ja4,
        "verified_agent": ctx.is_verified_agent,
    })
```

---

## Quick Start: Flask / Gunicorn (WSGI)

```python
from flask import Flask, jsonify, request
from guardkit_adapter import GuardKitWSGI

app = Flask(__name__)
app.wsgi_app = GuardKitWSGI(app.wsgi_app, trust_proxy=True, block_actions=("block",))

@app.get("/api/editorial")
def editorial():
    ctx = request.environ["guardkit"]
    return jsonify(action=ctx.action, score=ctx.score, ja4=ctx.ja4)
```

---

## Origin Isolation & Anti-Spoofing (`X-Guard-Origin-Token`)

1. Bind your ASGI/WSGI server to `127.0.0.1` or a private internal network unreachable from the internet.
2. Set `proxy.origin_token` in GuardKit's `guard.json` and check `X-Guard-Origin-Token` using `hmac.compare_digest`.
3. `guardkit-proxy` strips all client-supplied `X-Guard-*` headers on ingress before injecting authoritative ones.

---

## API & `GuardContext` Reference

`GuardContext` (frozen dataclass):

| Attribute | Type | Source Header |
|---|---|---|
| `score` | `int` (`0..100`) | `X-Guard-Score` |
| `action` | `str` | `X-Guard-Action` |
| `ja4` | `str \| None` | `X-Guard-JA4` |
| `tls_browser` | `bool \| None` | `X-Guard-TLS-Browser` |
| `agent` | `str \| None` | `X-Guard-Agent` |
| `proto` | `str \| None` | `X-Guard-Proto` |
| `unknowns` | `tuple[str, ...]` | `X-Guard-Unknowns` |
| `shadow` | `bool` | `X-Guard-Shadow: true` (honored only when `source == "proxy"`) |
| `source` | `"proxy" \| "local"` | Verdict origin |
| `is_verified_agent` | `bool` (property) | `agent.startswith("verified:")` |

### Shadow Mode Behavior

By default, `GuardKitWSGI`, `GuardKitDjangoMiddleware`, and `GuardKitASGI` set `honor_shadow=True`: when `guardkit-proxy` forwards `X-Guard-Shadow: true` alongside `X-Guard-Action: block` (`source == "proxy"`), requests pass through so observe-only rollouts do not unexpectedly return `403`. Pass `honor_shadow=False` to enforce blocks locally regardless of the proxy shadow header. When `trust_proxy=False` (or falling back to `inspect_local`), `X-Guard-Shadow` is ignored (`shadow=False`).

---

## Running Tests

```bash
python3 -m unittest discover -s adapters/python -t adapters/python
```
