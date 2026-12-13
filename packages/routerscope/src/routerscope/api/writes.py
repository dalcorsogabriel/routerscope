"""Guards for the few routes that write (the import endpoints).

The UI listens on loopback, but any web page the user visits can make the browser send a POST
to ``127.0.0.1``. So a write request must prove it comes from the app's own pages: the
per-app CSRF token (not readable by other origins), an ``Origin`` equal to the app's own
origin, and ``Sec-Fetch-Site: same-origin`` when the browser sends it. All of this is checked
before the body is read. Without authentication, writes are off entirely in ``--allow-remote``
mode.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncGenerator
from typing import Final

from fastapi import Request

from routerscope.api.errors import HttpError

__all__ = ["CSRF_HEADER", "limited_stream", "new_csrf_token", "write_guard"]

CSRF_HEADER: Final = "x-csrf-token"


def new_csrf_token() -> str:
    """A fresh random token, valid until the app is restarted."""
    return secrets.token_urlsafe(32)


def _forbidden(message: str) -> HttpError:
    return HttpError(403, message)


def write_guard(request: Request) -> None:
    """FastAPI dependency: refuse a write request that is not from the app's own pages (403)."""
    state = request.app.state
    if not state.imports_enabled:
        raise _forbidden(
            "Importing is disabled: this server is reachable from the network and has no "
            "login. Import with the routerscope command line on the machine that runs it."
        )
    headers = request.headers
    site = headers.get("sec-fetch-site")
    if site is not None and site.lower() != "same-origin":
        raise _forbidden("Refused: the request does not come from this page (Sec-Fetch-Site).")
    origin = headers.get("origin")
    host = headers.get("host")
    if origin is None or host is None or origin.lower() != f"http://{host.lower()}":
        raise _forbidden("Refused: the Origin header is missing or is not this server.")
    token = headers.get(CSRF_HEADER)
    if token is None or not secrets.compare_digest(token.encode(), state.csrf_token.encode()):
        raise _forbidden("Refused: missing or wrong CSRF token. Reload the page and try again.")


async def limited_stream(request: Request, limit: int, message: str) -> AsyncGenerator[bytes, None]:
    """The request body in chunks; raises a 413 as soon as more than ``limit`` bytes arrive."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isascii() and declared.isdigit() and int(declared) > limit:
        raise HttpError(413, message)
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HttpError(413, message)
        yield chunk
