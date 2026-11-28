"""Shared plumbing of the command line: errors, database location, colors, time parsing."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path

import typer

from routerscope.sanitize import redact_secrets
from routerscope.storage import Store

__all__ = [
    "EXIT_CHANGES",
    "EXIT_ERROR",
    "EXIT_TIMEOUT",
    "CliError",
    "State",
    "bold",
    "color_enabled",
    "default_db_path",
    "echo_json",
    "get_state",
    "open_store",
    "parse_tz",
    "parse_when",
    "safe_text",
    "short_id",
]

EXIT_CHANGES = 1
EXIT_ERROR = 2
EXIT_TIMEOUT = 3

DB_NAME = "routerscope.db"


class CliError(Exception):
    """A problem to report to the user (no traceback) and the exit code to use."""

    def __init__(self, message: str, code: int = EXIT_ERROR, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = code
        self.hint = hint

    def show(self) -> None:
        typer.echo(f"error: {self.message}", err=True)
        if self.hint:
            typer.echo(self.hint, err=True)


@dataclass(slots=True)
class State:
    """Global options, kept on the root context."""

    db: Path | None = None
    debug: bool = False


def get_state(ctx: typer.Context) -> State:
    root = ctx.find_root()
    if not isinstance(root.obj, State):
        root.obj = State()
    return root.obj


# -- database ----------------------------------------------------------------------------------


def default_db_path(
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> Path:
    """The per-user database path for the platform (standard library only)."""
    platform = sys.platform if platform is None else platform
    env = os.environ if env is None else env
    home = Path.home() if home is None else home
    if platform.startswith("win"):
        base = env.get("LOCALAPPDATA")
        root = Path(base) if base else home / "AppData" / "Local"
    elif platform == "darwin":
        root = home / "Library" / "Application Support"
    else:
        xdg = env.get("XDG_DATA_HOME")
        root = (
            Path(xdg)
            if xdg and (xdg.startswith("/") or Path(xdg).is_absolute())
            else home / ".local" / "share"
        )
    return root / "routerscope" / DB_NAME


def _create_private(path: Path) -> None:
    """Create an empty database file readable by the current user only (where supported)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(fd)


@contextmanager
def open_store(ctx: typer.Context, *, create: bool = False) -> Iterator[Store]:
    """Open the database (always with the secret redactor) and close it afterwards."""
    state = get_state(ctx)
    path = state.db if state.db is not None else default_db_path()
    if not path.exists():
        if not create:
            raise CliError(
                f"no database at {path}",
                hint="Import something first: routerscope import --help (or use --db PATH).",
            )
        _create_private(path)
    elif path.is_dir():
        raise CliError(f"{path} is a directory, not a database file")
    store = Store.open(path, redactor=redact_secrets)
    try:
        yield store
    finally:
        store.close()


# -- output ------------------------------------------------------------------------------------


def color_enabled(stream: object | None = None) -> bool:
    """Color only on a TTY, never with ``NO_COLOR``; ``FORCE_COLOR`` forces it on."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    out = sys.stdout if stream is None else stream
    isatty = getattr(out, "isatty", None)
    return bool(isatty and isatty() and os.environ.get("TERM") != "dumb")


def bold(text: str) -> str:
    return f"\x1b[1m{text}\x1b[22m"


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def safe_text(text: str) -> str:
    """Replace control characters (terminal escape injection) by ``?``; same length."""
    return _CONTROL.sub("?", text)


def echo_json(data: object) -> None:
    import json

    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


def short_id(snapshot_id: str) -> str:
    return snapshot_id[:12]


# -- values ------------------------------------------------------------------------------------

_RELATIVE = re.compile(r"(\d{1,6})([mhdw])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}
_OFFSET = re.compile(r"(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?")


def parse_when(value: str, option: str, *, end_of_day: bool = False) -> datetime:
    """Read ``7d``/``12h`` (relative to now) or an ISO date/time (no zone means UTC)."""
    text = value.strip()
    try:
        rel = _RELATIVE.fullmatch(text.lower())
        if rel is not None:
            return datetime.now(UTC) - timedelta(**{_UNITS[rel[2]]: int(rel[1])})
        parsed = datetime.fromisoformat(text)
        result = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
        if end_of_day and re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            result += timedelta(days=1) - timedelta(microseconds=1)
        return result
    except (ValueError, OverflowError):
        raise CliError(
            f"{option}: cannot read {value!r} as a time",
            hint="Use 7d, 12h, 30m, 2w, or an ISO date/time such as 2026-01-31 or "
            "2026-01-31T10:00+02:00 (no zone means UTC).",
        ) from None


def parse_tz(value: str | None) -> tzinfo | None:
    """``UTC``, an offset (``+02:00``, ``-0300``) or an IANA zone name when available."""
    if value is None:
        return None
    text = value.strip()
    if text.upper() in ("UTC", "Z", "GMT"):
        return UTC
    match = _OFFSET.fullmatch(text.upper())
    if match:
        delta = timedelta(hours=int(match[2]), minutes=int(match[3] or 0))
        return timezone(-delta if match[1] == "-" else delta)
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(text)
    except Exception:
        raise CliError(
            f"--tz: unknown time zone {value!r}",
            hint="Use UTC, an offset such as +02:00, or an IANA name such as Europe/Lisbon "
            "(names need the tzdata package on Windows).",
        ) from None
