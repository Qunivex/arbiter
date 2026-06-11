"""A ~200-line HTTP micro-kit on the stdlib http.server.

Just enough web framework for Arbiter's three servers: routing with path
params, JSON bodies, query strings, security headers, static files, and a
threaded server. No ASGI, no dependencies, nothing clever.

    router = Router()

    @router.route("GET", "/v1/approvals/{id}")
    def get_approval(req):
        return 200, {"id": req.params["id"]}

    serve(router, host="127.0.0.1", port=8000)
"""
from __future__ import annotations

import json
import logging
import mimetypes
import re
import threading
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

log = logging.getLogger("arbiter.http")

MAX_BODY = 1 * 1024 * 1024  # 1 MB request cap


class HttpError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass
class Request:
    method: str
    path: str
    params: dict[str, str] = field(default_factory=dict)   # path params
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased keys
    body: bytes = b""
    client_ip: str = ""

    def json(self) -> dict[str, Any]:
        if not self.body:
            return {}
        try:
            data = json.loads(self.body)
        except json.JSONDecodeError as exc:
            raise HttpError(400, f"invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise HttpError(400, "JSON body must be an object")
        return data

    def cookie(self, name: str) -> str | None:
        raw = self.headers.get("cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        jar.load(raw)
        return jar[name].value if name in jar else None

    def bearer(self) -> str | None:
        auth = self.headers.get("authorization", "")
        return auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else None


Handler = Callable[[Request], tuple]  # (status, payload[, extra_headers])


class Router:
    def __init__(self) -> None:
        self._routes: list[tuple[str, re.Pattern[str], Handler]] = []
        self.static_dir: Path | None = None     # SPA fallback for non-API paths

    def route(self, method: str, pattern: str) -> Callable[[Handler], Handler]:
        regex = re.compile(
            "^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")

        def decorator(fn: Handler) -> Handler:
            self._routes.append((method.upper(), regex, fn))
            return fn
        return decorator

    def dispatch(self, req: Request) -> tuple[int, Any, dict[str, str]]:
        for method, regex, fn in self._routes:
            m = regex.match(req.path)
            if m and method == req.method:
                req.params = m.groupdict()
                result = fn(req)
                if len(result) == 2:
                    status, payload = result
                    return status, payload, {}
                status, payload, extra = result
                return status, payload, extra
        # any route matches the path but not the method?
        for _, regex, _fn in self._routes:
            if regex.match(req.path):
                return 405, {"detail": "method not allowed"}, {}
        return 404, {"detail": "not found"}, {}


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def _make_handler(router: Router, server_name: str) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = server_name

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet by default
            log.debug("%s %s", self.address_string(), fmt % args)

        def _handle(self) -> None:
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(413, {"detail": "request too large"}, {})
                return
            req = Request(
                method=self.command,
                path=parsed.path,
                query={k: v[0] for k, v in parse_qs(parsed.query).items()},
                headers={k.lower(): v for k, v in self.headers.items()},
                body=self.rfile.read(length) if length else b"",
                client_ip=self.client_address[0],
            )
            try:
                status, payload, extra = router.dispatch(req)
                if status == 404 and req.method == "GET" and router.static_dir:
                    self._send_static(parsed.path)
                    return
            except HttpError as exc:
                status, payload, extra = exc.status, {"detail": exc.detail}, {}
            except Exception:
                log.exception("unhandled error %s %s", req.method, req.path)
                status, payload, extra = 500, {"detail": "internal error"}, {}
            self._send(status, payload, extra)

        def _send(self, status: int, payload: Any, extra: dict[str, str]) -> None:
            if isinstance(payload, (dict, list)):
                body = json.dumps(payload, default=str).encode()
                ctype = "application/json"
            elif isinstance(payload, bytes):
                body, ctype = payload, extra.pop("Content-Type", "application/octet-stream")
            else:
                body, ctype = str(payload).encode(), "text/plain; charset=utf-8"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in {**SECURITY_HEADERS, **extra}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_static(self, path: str) -> None:
            assert router.static_dir is not None
            rel = path.lstrip("/") or "index.html"
            file = (router.static_dir / rel).resolve()
            if not str(file).startswith(str(router.static_dir.resolve())) or not file.is_file():
                file = router.static_dir / "index.html"   # SPA fallback
            ctype = mimetypes.guess_type(str(file))[0] or "application/octet-stream"
            body = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                if k != "X-Frame-Options" or not str(file).endswith(".html"):
                    self.send_header(k, v)
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _handle

    return _Handler


def serve(router: Router, *, host: str, port: int,
          server_name: str = "arbiter") -> ThreadingHTTPServer:
    """Start a threaded HTTP server in the background; returns the server."""
    httpd = ThreadingHTTPServer((host, port), _make_handler(router, server_name))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True,
                              name=f"{server_name}:{port}")
    thread.start()
    log.info("%s listening on http://%s:%s", server_name, host, port)
    return httpd
