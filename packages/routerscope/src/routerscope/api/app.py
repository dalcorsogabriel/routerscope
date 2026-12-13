"""The FastAPI application factory."""

from __future__ import annotations

import mimetypes
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from starlette.staticfiles import StaticFiles

from routerscope.api.errors import install_error_handlers
from routerscope.api.json_api import router as json_router
from routerscope.api.security import SecurityMiddleware
from routerscope.api.writes import new_csrf_token
from routerscope.sanitize import redact_secrets
from routerscope.storage import Store, create_private_file
from routerscope.ui.imports import router as imports_router
from routerscope.ui.pages import router as pages_router
from routerscope.ui.templates import STATIC_DIR

__all__ = ["create_app"]

# The Windows registry can map .js to text/plain, which `nosniff` would then refuse to run.
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")


def create_app(
    store_path: Path,
    *,
    port: int | None = None,
    check_host: bool = True,
    create: bool = False,
    imports_enabled: bool | None = None,
) -> FastAPI:
    """Build the app for the database at ``store_path``.

    Pages are read-only; the only writes are the import endpoints (``/import/...``), which
    are guarded against cross-site requests (see :mod:`routerscope.api.writes`). The database
    must exist, unless ``create`` is true: then a missing file is created (readable by the
    current user only), so a first run can start from an empty database.

    The store is opened with ``redact_secrets`` (so even a database written by something
    else is never shown unredacted by a later import) and closed when the app shuts down; it
    serializes its own operations, and the sync routes run in FastAPI's thread pool.

    ``port`` is the port the server is bound to: the ``Host`` header must name it, together
    with ``127.0.0.1``, ``localhost`` or ``[::1]`` (DNS-rebinding defence). ``None`` accepts any
    port. ``check_host=False`` turns the check off (``--allow-remote``).

    ``imports_enabled`` turns the import endpoints on or off. The default follows
    ``check_host``: the UI has no login, so a server open to the network never accepts writes.
    """
    path = Path(store_path)
    if not path.exists() and create:
        create_private_file(path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    store = Store.open(path, redactor=redact_secrets)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            store.close()

    # No /docs, /redoc or /openapi.json: their pages load scripts from a CDN.
    app = FastAPI(
        title="routerscope", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.store = store
    app.state.csrf_token = new_csrf_token()
    app.state.imports_enabled = check_host if imports_enabled is None else imports_enabled
    app.add_middleware(SecurityMiddleware, port=port, check_host=check_host)
    install_error_handlers(app)
    app.include_router(json_router)
    app.include_router(pages_router)
    app.include_router(imports_router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app
