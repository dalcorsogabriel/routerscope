"""Security middleware: Host check (DNS rebinding) and response headers.

Pure ASGI, so it also wraps error responses produced by Starlette itself.
"""

from __future__ import annotations

from typing import Final

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

__all__ = ["CSP", "LOOPBACK_HOSTS", "SecurityMiddleware", "host_allowed"]

LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "localhost", "[::1]"})

CSP: Final = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)

_HEADERS: Final = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def host_allowed(host: str | None, port: int | None) -> bool:
    """True if a ``Host`` header names a loopback host (and ``port``, when one is bound).

    Accepted names: ``127.0.0.1``, ``localhost`` and ``[::1]`` (case-insensitive). A header
    without a port means port 80. With ``port=None`` any port is accepted.
    """
    if not host:
        return False
    value = host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False
        name, rest = value[: end + 1], value[end + 1 :]
        if rest and not rest.startswith(":"):
            return False
        port_text = rest[1:] if rest else ""
    else:
        name, _, port_text = value.partition(":")
        if ":" in port_text:
            return False
    if name not in LOOPBACK_HOSTS:
        return False
    if port is None:
        return not port_text or (port_text.isascii() and port_text.isdigit())
    if not port_text:
        return port == 80
    return port_text.isascii() and port_text.isdigit() and int(port_text) == port


class SecurityMiddleware:
    """Reject foreign ``Host`` headers and add the security headers to every response."""

    def __init__(self, app: ASGIApp, *, port: int | None = None, check_host: bool = True) -> None:
        self.app = app
        self.port = port
        self.check_host = check_host

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":  # the app has no websocket routes
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        static = scope["path"].startswith("/static/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _HEADERS.items():
                    headers[name] = value
                if not static and "cache-control" not in headers:
                    headers["Cache-Control"] = "no-store"
                headers.append("Vary", "HX-Request")
            await send(message)

        if self.check_host and not host_allowed(Headers(scope=scope).get("host"), self.port):
            if scope["path"].startswith("/api/"):
                response: PlainTextResponse | JSONResponse = JSONResponse(
                    {"error": {"status": 400, "message": "Invalid Host header"}}, status_code=400
                )
            else:
                response = PlainTextResponse("Invalid Host header", status_code=400)
            await response(scope, receive, send_with_headers)
            return
        await self.app(scope, receive, send_with_headers)
