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


if __name__ == "__main__":
    unittest.main()
