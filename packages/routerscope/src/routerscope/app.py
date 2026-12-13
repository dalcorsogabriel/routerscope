"""Desktop launcher: start the local web UI on the default database and open the browser.

``routerscope-app`` (or ``python -m routerscope.app``) needs no arguments: it creates the
per-user database if missing, picks port 8765 or the next free loopback port, starts the
server and opens the default browser once the server answers. A second launch for the same
database finds the running instance (lock file next to the database, verified by an HTTP
request) and only opens the browser. The process runs in a console window until it is closed.
Decision record: ``docs/decisions/0006-desktop-launcher-and-builds.md``.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from routerscope import __version__

__all__ = [
    "AppError",
    "acquire_lock",
    "find_running",
    "is_routerscope",
    "main",
    "pick_port",
    "show_error",
    "wait_ready",
]

logger = logging.getLogger("routerscope.app")

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
TITLE = "routerscope"
LOG_NAME = "routerscope-app.log"
STARTUP_GRACE = 20.0  # seconds a lock file may belong to an instance that is still starting
_TITLE_RE = re.compile(r"<title>[^<]*routerscope[^<]*</title>", re.IGNORECASE)


class AppError(Exception):
    """A startup problem to show to the user (message box and log), not a traceback."""


# -- ports, readiness and instance detection ----------------------------------------------------


def _can_bind(port: int, host: str = HOST) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def pick_port(preferred: int = DEFAULT_PORT, host: str = HOST, tries: int = 50) -> int:
    """``preferred`` if it is free, else the next free port; ``0`` asks the OS for one."""
    if preferred == 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])
    for port in range(preferred, min(preferred + tries, 65536)):
        if _can_bind(port, host):
            return port
    raise AppError(f"no free port found between {preferred} and {preferred + tries - 1}")


def _get(port: int, timeout: float) -> tuple[int, str] | None:
    conn = http.client.HTTPConnection(HOST, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"Accept": "text/html"})
        response = conn.getresponse()
        return response.status, response.read(65536).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def is_routerscope(port: int, timeout: float = 1.0) -> bool:
    """True when ``127.0.0.1:port`` answers ``GET /`` like the routerscope UI (page title)."""
    reply = _get(port, timeout)
    return reply is not None and reply[0] == 200 and _TITLE_RE.search(reply[1]) is not None


def wait_ready(
    port: int,
    timeout: float = 20.0,
    *,
    interval: float = 0.1,
    stop: threading.Event | None = None,
) -> bool:
    """Poll until the UI answers on ``port``; False on timeout or when ``stop`` is set."""
    deadline = time.monotonic() + timeout
    while True:
        if is_routerscope(port, timeout=min(1.0, interval * 10)):
            return True
        if (stop is not None and stop.is_set()) or time.monotonic() >= deadline:
            return False
        time.sleep(interval)


# -- single instance lock -----------------------------------------------------------------------


def lock_path(db: Path) -> Path:
    return db.with_name(db.name + ".lock")


def _read_lock(path: Path) -> int | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        port = int(data["port"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return port if 0 < port < 65536 else None


def find_running(db: Path, *, grace: float = STARTUP_GRACE) -> int | None:
    """The port of a live instance for ``db``, or ``None`` (a stale lock is removed)."""
    path = lock_path(db)
    port = _read_lock(path)
    if port is None:
        if path.exists():
            with contextlib.suppress(OSError):
                path.unlink()
        return None
    if is_routerscope(port):
        return port
    with contextlib.suppress(OSError):
        age = time.time() - path.stat().st_mtime
        if age < grace and wait_ready(port, timeout=grace - age):
            return port  # another launcher is still starting its server
    with contextlib.suppress(OSError):
        path.unlink()
    return None


def acquire_lock(db: Path, port: int) -> bool:
    """Create the lock file with ``port`` atomically; False if it already exists."""
    path = lock_path(db)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"port": port, "pid": os.getpid()}, fh)
    return True


def release_lock(db: Path) -> None:
    path = lock_path(db)
    try:
        if json.loads(path.read_text(encoding="utf-8")).get("pid") == os.getpid():
            path.unlink()
    except (OSError, ValueError, AttributeError):
        pass


# -- messages to the user -----------------------------------------------------------------------


def _dialog_wanted() -> bool:
    if os.environ.get("ROUTERSCOPE_NO_DIALOG"):
        return False
    return bool(getattr(sys, "frozen", False)) or sys.stderr is None


def show_error(message: str, title: str = TITLE, *, platform: str | None = None) -> bool:
    """Show ``message`` in a native message box without new dependencies.

    Windows: ``MessageBoxW``; macOS: ``osascript``; Linux: ``zenity`` or ``kdialog`` when
    installed. Returns True when a box was shown; the caller always logs the message too.
    """
    platform = sys.platform if platform is None else platform
    try:
        if platform.startswith("win"):
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, title, 0x10)  # type: ignore[attr-defined,unused-ignore]
            return True
        if platform == "darwin":
            script = (
                "on run argv\n"
                "display dialog (item 1 of argv) with title (item 2 of argv) "
                'buttons {"OK"} default button "OK" with icon stop\n'
                "end run"
            )
            subprocess.run(["osascript", "-e", script, message, title], check=True, timeout=300)
            return True
        zenity = shutil.which("zenity")
        if zenity:
            subprocess.run(
                [zenity, "--error", f"--title={title}", f"--text={message}", "--no-markup"],
                check=True,
                timeout=300,
            )
            return True
        kdialog = shutil.which("kdialog")
        if kdialog:
            subprocess.run([kdialog, "--title", title, "--error", message], check=True, timeout=300)
            return True
    except (OSError, subprocess.SubprocessError):
        logger.debug("could not show a message box", exc_info=True)
    return False


# -- console and logging ------------------------------------------------------------------------


def _ensure_console(log_file: Path) -> None:
    """Give a process started without a console (``pythonw``, gui-script) a window to close.

    On Windows a console is allocated; where that is impossible, ``stdout``/``stderr`` go to
    the log file, because uvicorn's logging needs real streams.
    """
    if sys.stdout is not None and sys.stderr is not None:
        return
    if sys.platform.startswith("win"):
        with contextlib.suppress(Exception):
            import ctypes

            if ctypes.windll.kernel32.AllocConsole():  # type: ignore[attr-defined,unused-ignore]
                sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8")  # noqa: SIM115
                return
    log_file.parent.mkdir(parents=True, exist_ok=True)
    stream = open(log_file, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def _set_console_title(title: str) -> None:
    if sys.platform.startswith("win"):
        with contextlib.suppress(Exception):
            import ctypes

            ctypes.windll.kernel32.SetConsoleTitleW(title)  # type: ignore[attr-defined,unused-ignore]
    elif sys.stdout is not None and sys.stdout.isatty():
        sys.stdout.write(f"\x1b]0;{title}\x07")
        sys.stdout.flush()


def _setup_logging(log_file: Path) -> None:
    handlers: list[logging.Handler] = []
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    except OSError:
        pass
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


# -- main ---------------------------------------------------------------------------------------


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # a missing browser must not stop the server
        logger.warning("could not open a browser; open %s yourself", url)


def prepare_db(db: Path) -> None:
    """Create the database file (private to the user) and its folder when missing."""
    from routerscope.storage import create_private_file

    if db.is_dir():
        raise AppError(f"{db} is a directory, not a database file")
    if not db.exists():
        try:
            create_private_file(db)
        except OSError as exc:
            raise AppError(f"cannot create the database at {db}: {exc.strerror or exc}") from exc


def self_check() -> list[str]:
    """Problems that make the app unusable (empty when fine): plugins, package data, uploads."""
    from routerscope.ui.templates import UI_DIR
    from routerscope.vendors import all_plugins

    problems: list[str] = []
    vendors = sorted(p.id for p in all_plugins())
    if len(vendors) < 7:
        problems.append(f"expected 7 vendor plugins, found {len(vendors)}: {vendors}")
    for rel in ("templates/base.html", "static/htmx.min.js", "static/app.css"):
        if not (UI_DIR / rel).is_file():
            problems.append(f"missing package data: ui/{rel}")
    if not (resources.files("routerscope") / "samples" / "ios-pe1-v1.cfg").is_file():
        problems.append("missing package data: samples/")
    try:
        import python_multipart  # noqa: F401  (FastAPI needs it for uploads)
    except ImportError:
        problems.append("missing python-multipart: importing from the browser would fail")
    print(f"routerscope {__version__}; vendors: {', '.join(vendors)}")
    return problems


def _run(args: argparse.Namespace) -> int:
    from routerscope.cli._common import default_db_path
    from routerscope.ui.server import build_server

    db = Path(args.db) if args.db else default_db_path()
    prepare_db(db)
    log_file = db.parent / LOG_NAME
    _setup_logging(log_file)

    for _attempt in range(3):
        running = find_running(db)
        if running is not None:
            url = f"http://{HOST}:{running}/"
            print(f"routerscope is already running at {url}")
            if not args.no_browser:
                _open_browser(url)
            return 0
        port = pick_port(args.port)
        if acquire_lock(db, port):
            break
    else:
        raise AppError("another routerscope instance is starting; try again in a moment")

    try:
        server = build_server(db, HOST, port)
        url = f"http://{HOST}:{port}/"
        _set_console_title(TITLE)
        print(f"routerscope is running at {url} - close this window to stop")
        print(f"database: {db}")
        print(f"log: {log_file}")
        sys.stdout.flush()
        logger.info("routerscope %s serving %s on %s", __version__, db, url)
        stop = threading.Event()

        def _opener() -> None:
            if wait_ready(port, stop=stop) and not args.no_browser:
                _open_browser(url)

        threading.Thread(target=_opener, daemon=True).start()
        try:
            server.run()
        except SystemExit:  # uvicorn exits when it cannot bind
            pass
        finally:
            stop.set()
        if not server.started:
            raise AppError(f"the server could not start on {url} (see {log_file})")
    finally:
        release_lock(db)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="routerscope-app", description="Start the routerscope web UI and open the browser."
    )
    parser.add_argument("--db", type=Path, help="database file (default: the per-user database)")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"first port to try (default {DEFAULT_PORT}); 0 lets the OS choose",
    )
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument(
        "--self-check", action="store_true", help="check plugins and package data, then exit"
    )
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.self_check:
        problems = self_check()
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1 if problems else 0

    log_file = (Path(args.db).parent if args.db else _default_dir()) / LOG_NAME
    _ensure_console(log_file)
    try:
        return _run(args)
    except KeyboardInterrupt:
        return 0
    except AppError as exc:
        return _fail(str(exc))
    except OSError as exc:  # port taken between check and bind, disk problems
        return _fail(f"{exc.strerror or exc}")
    except Exception as exc:
        logger.exception("unexpected error")
        return _fail(f"unexpected error: {exc!r}")


def _default_dir() -> Path:
    from routerscope.cli._common import default_db_path

    return default_db_path().parent


def _fail(message: str) -> int:
    logger.error("%s", message)
    if sys.stderr is not None:
        print(f"error: {message}", file=sys.stderr)
    if _dialog_wanted():
        show_error(f"routerscope could not start.\n\n{message}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
