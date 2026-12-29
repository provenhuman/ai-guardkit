"""Thin zero-dependency Python adapters for AI GuardKit.

Works in two modes:
1. Behind `guardkit-proxy` (recommended): reads authoritative `X-Guard-*` headers
   set by the Rust TLS/JA4 proxy (`trust_proxy=True`, optionally verified with
   `origin_token` matching `proxy.origin_token` via constant-time compare).
2. Standalone fallback (`trust_proxy=False`): runs lightweight local header scoring
   mirroring `guardkit-core` defaults.

Includes ready-to-use middleware for:
- WSGI / Flask (`GuardKitWSGI`)
- Django (`GuardKitDjangoMiddleware`)
- ASGI / FastAPI / Starlette (`GuardKitASGI`)
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any, Callable, Mapping

UA_PATTERNS = (
    "headless",
    "phantomjs",
    "curl/",
    "python-requests",
    "go-http",
    "libwww",
    "bot",
    "httpie",
    "wget/",
    "sqlmap",
    "nikto",
    "nuclei",
    "ffuf",
    "feroxbuster",
    "gobuster",
    "dirsearch",
    "wpscan",
    "zgrab",
    "httpx",
)


@dataclass(frozen=True)
class GuardContext:
    score: int
    action: str
    ja4: str | None = None
    ja4h: str | None = None
    h2fp: str | None = None
    tls_browser: bool | None = None
    agent: str | None = None
    payment: str | None = None
    payment_status: str | None = None
    proto: str | None = None
    unknowns: tuple[str, ...] = ()
    shadow: bool = False
    origin_verified: bool = False
    source: str = "proxy"

    @property
    def is_verified_agent(self) -> bool:
        if self.source != "proxy" or not self.agent:
            return False
        return (
            self.agent.startswith("verified:") and len(self.agent) > len("verified:")
        ) or (
            self.agent.startswith("web-bot-auth:")
            and len(self.agent) > len("web-bot-auth:")
        )


def _ci_get(headers: Mapping[str, str], key: str) -> str | None:
    target = key.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _verify_origin_token(headers: Mapping[str, str], expected: str) -> bool:
    got = _ci_get(headers, "x-guard-origin-token")
    if got is None or not expected:
        return False
    return hmac.compare_digest(got.encode("utf-8"), expected.encode("utf-8"))


def inspect_local(
    headers: Mapping[str, str], method: str = "GET", *, origin_verified: bool = False
) -> GuardContext:
    """Lightweight standalone header scorer mirroring `guardkit-core` defaults."""
    score = 0
    ua = (_ci_get(headers, "user-agent") or "").lower()
    if any(p in ua for p in UA_PATTERNS):
        score += 25
    if _ci_get(headers, "accept-language") is None:
        score += 15
    has_sec = any(k.lower().startswith("sec-fetch-") for k in headers)
    if not has_sec and method.upper() == "GET":
        score += 20
    score = min(score, 100)
    if score >= 90:
        action = "block"
    elif score >= 75:
        action = "trap"
    elif score >= 60:
        action = "challenge"
    elif score >= 40:
        action = "tarpit"
    elif score >= 20:
        action = "warn"
    else:
        action = "allow"
    return GuardContext(
        score=score,
        action=action,
        unknowns=("tls_unterminated", "js_unobserved", "timing_insufficient"),
        origin_verified=origin_verified,
        source="local",
    )


def parse_guard_headers(
    headers: Mapping[str, str],
    method: str = "GET",
    *,
    trust_proxy: bool = True,
    origin_token: str | None = None,
) -> GuardContext:
    """Extract `GuardContext` from `guardkit-proxy` headers or fall back to local scoring."""
    origin_verified = False
    can_trust = trust_proxy
    if origin_token is not None:
        origin_verified = _verify_origin_token(headers, origin_token)
        if not origin_verified:
            can_trust = False

    if can_trust:
        raw_action = _ci_get(headers, "x-guard-action")
        raw_score = _ci_get(headers, "x-guard-score")
        if raw_action is not None and raw_score is not None:
            try:
                score = max(0, min(100, int(raw_score)))
            except ValueError:
                score = 0
            tls_raw = _ci_get(headers, "x-guard-tls-browser")
            tls_browser = None if tls_raw is None else (tls_raw.lower() == "true")
            unk_raw = _ci_get(headers, "x-guard-unknowns") or ""
            unknowns = tuple(u.strip() for u in unk_raw.split(",") if u.strip())
            shadow = (_ci_get(headers, "x-guard-shadow") or "").strip().lower() == "true"
            return GuardContext(
                score=score,
                action=raw_action.strip().lower(),
                ja4=_ci_get(headers, "x-guard-ja4"),
                ja4h=_ci_get(headers, "x-guard-ja4h"),
                h2fp=_ci_get(headers, "x-guard-h2fp"),
                tls_browser=tls_browser,
                agent=_ci_get(headers, "x-guard-agent"),
                payment=_ci_get(headers, "x-guard-payment"),
                payment_status=_ci_get(headers, "x-guard-payment-status"),
                proto=_ci_get(headers, "x-guard-proto"),
                unknowns=unknowns,
                shadow=shadow,
                origin_verified=origin_verified,
                source="proxy",
            )
    return inspect_local(headers, method, origin_verified=origin_verified)


def _wsgi_headers(environ: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in environ.items():
        if k.startswith("HTTP_") and isinstance(v, str):
            out[k[5:].replace("_", "-").lower()] = v
    return out


class GuardKitWSGI:
    """WSGI middleware (Flask, Gunicorn, etc.). Attaches `environ['guardkit']`."""

    def __init__(
        self,
        app: Callable,
        *,
        trust_proxy: bool = True,
        origin_token: str | None = None,
        block_actions: tuple[str, ...] = ("block",),
        honor_shadow: bool = True,
    ):
        self.app = app
        self.trust_proxy = trust_proxy
        self.origin_token = origin_token
        self.block_actions = block_actions
        self.honor_shadow = honor_shadow

    def __call__(self, environ: dict[str, Any], start_response: Callable):
        headers = _wsgi_headers(environ)
        method = str(environ.get("REQUEST_METHOD", "GET"))
        ctx = parse_guard_headers(
            headers,
            method,
            trust_proxy=self.trust_proxy,
            origin_token=self.origin_token,
        )
        environ["guardkit"] = ctx
        if (self.origin_token is not None and not ctx.origin_verified) or (
            ctx.action in self.block_actions
            and not (self.honor_shadow and ctx.source == "proxy" and ctx.shadow)
        ):
            start_response(
                "403 Forbidden",
                [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
            )
            return [b"Forbidden"]
        return self.app(environ, start_response)


class GuardKitDjangoMiddleware:
    """Django middleware. Attaches `request.guardkit`."""

    def __init__(
        self,
        get_response: Callable,
        *,
        trust_proxy: bool = True,
        origin_token: str | None = None,
        block_actions: tuple[str, ...] = ("block",),
        honor_shadow: bool = True,
    ):
        self.get_response = get_response
        self.trust_proxy = trust_proxy
        self.origin_token = origin_token
        self.block_actions = block_actions
        self.honor_shadow = honor_shadow

    def __call__(self, request: Any):
        headers = getattr(request, "headers", None) or _wsgi_headers(
            getattr(request, "META", {})
        )
        method = getattr(request, "method", "GET")
        ctx = parse_guard_headers(
            headers,
            method,
            trust_proxy=self.trust_proxy,
            origin_token=self.origin_token,
        )
        request.guardkit = ctx
        if (self.origin_token is not None and not ctx.origin_verified) or (
            ctx.action in self.block_actions
            and not (self.honor_shadow and ctx.source == "proxy" and ctx.shadow)
        ):
            try:
                from django.http import HttpResponseForbidden  # type: ignore

                return HttpResponseForbidden("Forbidden")
            except ImportError:
                return (403, "Forbidden")
        return self.get_response(request)


class GuardKitASGI:
    """ASGI middleware (FastAPI, Starlette, Quart). Attaches `scope['state']['guardkit']`."""

    def __init__(
        self,
        app: Callable,
        *,
        trust_proxy: bool = True,
        origin_token: str | None = None,
        block_actions: tuple[str, ...] = ("block",),
        honor_shadow: bool = True,
    ):
        self.app = app
        self.trust_proxy = trust_proxy
        self.origin_token = origin_token
        self.block_actions = block_actions
        self.honor_shadow = honor_shadow

    async def __call__(self, scope: dict[str, Any], receive: Callable, send: Callable):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        method = str(scope.get("method", "GET"))
        ctx = parse_guard_headers(
            headers,
            method,
            trust_proxy=self.trust_proxy,
            origin_token=self.origin_token,
        )
        scope.setdefault("state", {})["guardkit"] = ctx
        if (self.origin_token is not None and not ctx.origin_verified) or (
            ctx.action in self.block_actions
            and not (self.honor_shadow and ctx.source == "proxy" and ctx.shadow)
        ):
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b"Forbidden"})
            return
        return await self.app(scope, receive, send)
