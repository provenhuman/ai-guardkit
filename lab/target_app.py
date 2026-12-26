#!/usr/bin/env python3
"""Minimal zero-dependency demo origin app for the GuardKit benchmark lab."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ARTICLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>GuardKit Lab — Proprietary Research Article</title>
</head>
<body>
  <main>
    <h1>Distributed Consensus Latency Measurements (2026)</h1>
    <p>This proprietary benchmark report compares multi-region quorum commit latencies across five edge networks.</p>
    <p>Median p95 commit latency dropped by 38% after switching from polling to adaptive pipelining.</p>
  </main>
</body>
</html>
"""


class DemoHandler(BaseHTTPRequestHandler):
    disable_nagle_algorithm = True

    def log_message(self, fmt, *args):
        pass  # keep lab output clean

    def _send(self, code: int, content_type: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send(200, "application/json", b'{"status":"ok","origin":"demo"}')
        elif path in ("/", "/article", "/docs"):
            self._send(200, "text/html; charset=utf-8", ARTICLE_HTML.encode("utf-8"))
        elif path == "/whoami":
            payload = {
                "ja4": self.headers.get("X-Guard-JA4"),
                "ja4h": self.headers.get("X-Guard-JA4H"),
                "tls_browser": self.headers.get("X-Guard-TLS-Browser"),
                "score": self.headers.get("X-Guard-Score"),
                "action": self.headers.get("X-Guard-Action"),
                "unknowns": self.headers.get("X-Guard-Unknowns"),
                "xff": self.headers.get("X-Forwarded-For"),
            }
            self._send(200, "application/json", json.dumps(payload).encode("utf-8"))
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not Found")


def main():
    parser = argparse.ArgumentParser(description="GuardKit demo origin server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), DemoHandler)
    print(f"demo target app listening on http://{args.host}:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
