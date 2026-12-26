"""Small stdlib HTTP server exposing a negotiated JWKS endpoint."""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Sequence
from urllib.parse import urlparse

from .data import classical_keys, modern_keys
from .negotiation import select_representation

CACHE_CONTROL = "public, max-age=300"


def make_handler(classical: Sequence[dict], modern: Sequence[dict]):
    class JWKSHandler(BaseHTTPRequestHandler):
        server_version = "algovoi-jwks-accept-example/0.1"

        def log_message(self, fmt: str, *args) -> None:  # keep test output quiet
            return

        def send_response(self, code, message=None) -> None:
            self._vary_sent = False
            super().send_response(code, message)

        def _is_jwks_path(self) -> bool:
            return urlparse(getattr(self, "path", "")).path == "/jwks.json"

        def end_headers(self) -> None:
            if self._is_jwks_path() and not getattr(self, "_vary_sent", False):
                self.send_header("Vary", "Accept")
                self._vary_sent = True
            super().end_headers()

        def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra:
                for key, value in extra.items():
                    if key.lower() == "vary":
                        self._vary_sent = True
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, obj: dict, content_type: str = "application/json", extra: dict | None = None) -> None:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self._send(status, body, content_type, extra)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                self._json(200, {"status": "ok"})
                return
            if path != "/jwks.json":
                self._json(404, {"error": "not_found"})
                return
            accept_values = self.headers.get_all("Accept") or []
            accept = ", ".join(accept_values) if accept_values else None
            representation = select_representation(accept, classical, modern)
            extra = {"Cache-Control": CACHE_CONTROL}
            if representation.vary_accept:
                extra["Vary"] = "Accept"
            self._json(200, {"keys": list(representation.keys)}, representation.content_type, extra)

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_POST(self) -> None:  # noqa: N802
            self._json(405, {"error": "method_not_allowed"}, extra={"Allow": "GET, HEAD"})

    return JWKSHandler


def make_server(host: str, port: int, classical: Sequence[dict] | None = None, modern: Sequence[dict] | None = None) -> ThreadingHTTPServer:
    handler = make_handler(classical if classical is not None else classical_keys(),
                           modern if modern is not None else modern_keys())
    return ThreadingHTTPServer((host, port), handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve a negotiated JWKS endpoint.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    server = make_server(args.host, args.port)
    print(f"serving http://{args.host}:{server.server_address[1]}/jwks.json", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
