import asyncio
import unittest
from types import SimpleNamespace

from guardkit_adapter import (
    GuardKitASGI,
    GuardKitDjangoMiddleware,
    GuardKitWSGI,
    parse_guard_headers,
)


class TestGuardKitPythonAdapters(unittest.TestCase):
    def test_parses_proxy_headers_including_verified_agent(self):
        ctx = parse_guard_headers(
            {
                "X-Guard-Score": "0",
                "X-Guard-Action": "allow",
                "X-Guard-JA4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "X-Guard-TLS-Browser": "true",
                "X-Guard-Agent": "verified:m-01",
                "X-Guard-Proto": "h2",
            }
        )
        self.assertEqual(ctx.source, "proxy")
        self.assertEqual(ctx.score, 0)
        self.assertEqual(ctx.action, "allow")
        self.assertTrue(ctx.tls_browser)
        self.assertTrue(ctx.is_verified_agent)
        self.assertEqual(ctx.proto, "h2")

    def test_standalone_local_fallback_scores_curl(self):
        ctx = parse_guard_headers({"User-Agent": "curl/8.4.0"}, "GET", trust_proxy=False)
        self.assertEqual(ctx.source, "local")
        self.assertEqual(ctx.score, 60)
        self.assertEqual(ctx.action, "challenge")

    def test_wsgi_attaches_context_and_blocks(self):
        seen = {}

        def app(environ, start_response):
            seen["ctx"] = environ["guardkit"]
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]

        wrapped = GuardKitWSGI(app)
        status_holder = []
        body = wrapped(
            {
                "REQUEST_METHOD": "GET",
                "HTTP_X_GUARD_SCORE": "15",
                "HTTP_X_GUARD_ACTION": "allow",
            },
            lambda s, h: status_holder.append(s),
        )
        self.assertEqual(status_holder[0], "200 OK")
        self.assertEqual(body, [b"ok"])
        self.assertEqual(seen["ctx"].score, 15)

        status_holder.clear()
        body2 = wrapped(
            {
                "REQUEST_METHOD": "GET",
                "HTTP_X_GUARD_SCORE": "95",
                "HTTP_X_GUARD_ACTION": "block",
            },
            lambda s, h: status_holder.append(s),
        )
        self.assertEqual(status_holder[0], "403 Forbidden")
        self.assertEqual(body2, [b"Forbidden"])

    def test_django_middleware(self):
        mw = GuardKitDjangoMiddleware(lambda req: (200, req.guardkit.action))
        req = SimpleNamespace(
            method="GET",
            headers={"X-Guard-Score": "0", "X-Guard-Action": "allow"},
        )
        self.assertEqual(mw(req), (200, "allow"))

        bad_req = SimpleNamespace(
            method="GET",
            headers={"X-Guard-Score": "100", "X-Guard-Action": "block"},
        )
        self.assertEqual(mw(bad_req), (403, "Forbidden"))

    def test_asgi_middleware(self):
        events = []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": scope["state"]["guardkit"].action.encode()})

        wrapped = GuardKitASGI(app)

        async def run():
            scope = {
                "type": "http",
                "method": "GET",
                "headers": [(b"x-guard-score", b"45"), (b"x-guard-action", b"tarpit")],
            }
            await wrapped(scope, None, lambda ev: events.append(ev) or asyncio.sleep(0))

        asyncio.run(run())
        self.assertEqual(events[0]["status"], 200)
        self.assertEqual(events[1]["body"], b"tarpit")

    def test_shadow_mode_parity_and_trust_boundary(self):
        # 1) Spoofed X-Guard-Shadow with trust_proxy=False stays shadow=False (local fallback)
        spoof = parse_guard_headers(
            {"User-Agent": "curl/8.4.0", "X-Guard-Action": "block", "X-Guard-Score": "95", "X-Guard-Shadow": "true"},
            "GET",
            trust_proxy=False,
        )
        self.assertEqual(spoof.source, "local")
        self.assertFalse(spoof.shadow)

        ordinary = {"X-Guard-Score": "10", "X-Guard-Action": "allow"}
        shadow_block = {"X-Guard-Score": "95", "X-Guard-Action": "block", "X-Guard-Shadow": "true"}
        enforce_block = {"X-Guard-Score": "95", "X-Guard-Action": "block", "X-Guard-Shadow": "false"}

        # WSGI
        def wsgi_code(hdrs, honor_shadow=True):
            codes = []
            def app(env, start):
                start("200 OK", [])
                return [b"ok"]
            env = {"REQUEST_METHOD": "GET"}
            for k, v in hdrs.items():
                env["HTTP_" + k.upper().replace("-", "_")] = v
            GuardKitWSGI(app, honor_shadow=honor_shadow)(env, lambda s, h: codes.append(int(s.split()[0])))
            return codes[0]

        self.assertEqual(
            [wsgi_code(ordinary), wsgi_code(shadow_block), wsgi_code(enforce_block), wsgi_code(shadow_block, False)],
            [200, 200, 403, 403],
        )

        # Django
        def dj_code(hdrs, honor_shadow=True):
            mw = GuardKitDjangoMiddleware(lambda req: (200, "ok"), honor_shadow=honor_shadow)
            res = mw(SimpleNamespace(method="GET", headers=hdrs))
            return res[0] if isinstance(res, tuple) else res.status_code

        self.assertEqual(
            [dj_code(ordinary), dj_code(shadow_block), dj_code(enforce_block), dj_code(shadow_block, False)],
            [200, 200, 403, 403],
        )

        # ASGI
        async def asgi_code(hdrs, honor_shadow=True):
            codes = []
            async def send(ev):
                if ev["type"] == "http.response.start":
                    codes.append(ev["status"])
            async def app(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})
            scope = {
                "type": "http",
                "method": "GET",
                "headers": [(k.lower().encode(), v.encode()) for k, v in hdrs.items()],
            }
            await GuardKitASGI(app, honor_shadow=honor_shadow)(scope, None, send)
            return codes[0]

        async def run_asgi():
            return [
                await asgi_code(ordinary),
                await asgi_code(shadow_block),
                await asgi_code(enforce_block),
                await asgi_code(shadow_block, False),
            ]

        self.assertEqual(asyncio.run(run_asgi()), [200, 200, 403, 403])

    def test_origin_token_fail_closed_and_extended_headers(self):
        hdrs = {
            "X-Guard-Origin-Token": "secret-tok",
            "X-Guard-Score": "0",
            "X-Guard-Action": "allow",
            "X-Guard-JA4H": "ge11nn05enus_abc",
            "X-Guard-H2FP": "h2_123456789abc",
            "X-Guard-Agent": "web-bot-auth:crawler-a",
            "X-Guard-Payment": "paid:0xabc",
            "X-Guard-Payment-Status": "settled",
        }
        ctx = parse_guard_headers(hdrs, origin_token="secret-tok")
        self.assertTrue(ctx.origin_verified)
        self.assertEqual(ctx.source, "proxy")
        self.assertTrue(ctx.is_verified_agent)
        self.assertEqual(ctx.ja4h, "ge11nn05enus_abc")
        self.assertEqual(ctx.h2fp, "h2_123456789abc")
        self.assertEqual(ctx.payment_status, "settled")

        bad = parse_guard_headers(
            {**hdrs, "X-Guard-Origin-Token": "forged"},
            origin_token="secret-tok",
        )
        self.assertFalse(bad.origin_verified)
        self.assertEqual(bad.source, "local")
        self.assertFalse(bad.is_verified_agent)

        mw = GuardKitDjangoMiddleware(lambda req: (200, "ok"), origin_token="secret-tok")
        self.assertEqual(mw(SimpleNamespace(method="GET", headers=hdrs)), (200, "ok"))
        self.assertEqual(
            mw(SimpleNamespace(method="GET", headers={"X-Guard-Action": "allow", "X-Guard-Score": "0"})),
            (403, "Forbidden"),
        )


if __name__ == "__main__":
    unittest.main()
