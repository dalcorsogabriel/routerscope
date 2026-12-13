"""Local HTTP API: the FastAPI app (JSON under ``/api/`` and the HTML UI), read-only.

``create_app(store_path)`` builds the app; ``routerscope.ui.serve`` runs it on loopback.
See ``docs/ui.md``.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI

__all__ = ["create_app"]


def create_app(
    store_path: Path,
    *,
    port: int | None = None,
    check_host: bool = True,
    create: bool = False,
    imports_enabled: bool | None = None,
) -> FastAPI:
    """Build the app for the database at ``store_path``; see ``api.app.create_app``.

    A thin wrapper so that importing ``routerscope.api.*`` submodules (used by the UI pages)
    does not import the UI back.
    """
    from routerscope.api.app import create_app as _create_app

    return _create_app(
        store_path,
        port=port,
        check_host=check_host,
        create=create,
        imports_enabled=imports_enabled,
    )
