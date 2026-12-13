"""Run the local web UI with uvicorn, loopback only unless explicitly allowed."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import sys
import threading
import webbrowser
from collections.abc import Sequence
from pathlib import Path

import uvicorn

__all__ = ["NonLoopbackError", "build_server", "is_loopback", "main", "serve"]

logger = logging.getLogger(__name__)


class NonLoopbackError(ValueError):
    """The UI was asked to listen on a non-loopback address without ``allow_remote``."""


def is_loopback(host: str) -> bool:
    """True for ``localhost`` and loopback IP literals (``127.0.0.0/8``, ``::1``)."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _browser_url(host: str, port: int) -> str:
    name = host.strip("[]")
    if name in ("0.0.0.0", "::", ""):
        name = "127.0.0.1"
    return f"http://[{name}]:{port}/" if ":" in name else f"http://{name}:{port}/"


def build_server(
    db_path: Path | str,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    allow_remote: bool = False,
    create: bool = False,
) -> uvicorn.Server:
    """A configured, not yet running uvicorn server for the database at ``db_path``.

    Raises :class:`NonLoopbackError` for a non-loopback ``host`` unless ``allow_remote``, and
    ``FileNotFoundError`` when the database does not exist (unless ``create``: then it is
    created empty). Importing from the browser is off when the host is not loopback.
    """
    from routerscope.api import create_app

    remote = not is_loopback(host)
    if remote and not allow_remote:
        raise NonLoopbackError(
            f"refusing to listen on {host!r}: the UI has no login and shows every stored config. "
            "Use 127.0.0.1, or pass --allow-remote if you really mean it."
        )
    if remote:
        logger.warning(
            "listening on %s without authentication: anyone who can reach this port can read "
            "everything in the database",
            host,
        )
    app = create_app(Path(db_path), port=port, check_host=not remote, create=create)
    config = uvicorn.Config(
        app, host=host, port=port, log_level="info", access_log=False, server_header=False
    )
    return uvicorn.Server(config)


def serve(
    db_path: Path | str,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    *,
    allow_remote: bool = False,
    create: bool = False,
) -> None:
    """Serve the UI for ``db_path`` until interrupted (Ctrl+C)."""
    server = build_server(db_path, host, port, allow_remote=allow_remote, create=create)
    url = _browser_url(host, port)
    if open_browser:

        def _open() -> None:
            while not server.started and not server.should_exit:
                threading.Event().wait(0.1)
            if server.started:
                webbrowser.open(url)

        threading.Thread(target=_open, daemon=True).start()
    print(f"routerscope UI on {url} (Ctrl+C to stop)", file=sys.stderr)
    server.run()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m routerscope.ui", description="Serve the routerscope web UI."
    )
    parser.add_argument("--db", required=True, type=Path, help="path of the routerscope database")
    parser.add_argument("--host", default="127.0.0.1", help="address to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="port (default 8765)")
    parser.add_argument(
        "--create", action="store_true", help="create the database when it does not exist"
    )
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a non-loopback --host (no authentication: use only on a trusted network)",
    )
    args = parser.parse_args(argv)
    try:
        serve(
            args.db,
            args.host,
            args.port,
            not args.no_browser,
            allow_remote=args.allow_remote,
            create=args.create,
        )
    except (NonLoopbackError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
