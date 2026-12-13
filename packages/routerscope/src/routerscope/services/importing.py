"""Turn files, folders, uploads and pasted text into import items and store them.

Shared by the CLI (``routerscope import``) and the web UI (``/import``), so both behave the
same: the same detection (session log, configuration or command output), the same reasons
for skipping something, and the same report. Everything goes through
:func:`routerscope.services.ingest.ingest`, so secrets are redacted before anything is stored.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, tzinfo
from pathlib import Path

import netprompt

from routerscope.capture.importers import ImportError_, ImportItem, PasteImporter
from routerscope.capture.importers._common import (
    config_hostname,
    decode_bytes,
    looks_like_config,
)
from routerscope.capture.importers.session_log import (
    parse_session_log,
    read_log_file,
    session_items,
)
from routerscope.model import Source
from routerscope.model.provenance import SnapshotKind
from routerscope.services.ingest import ingest
from routerscope.services.search import VENDOR_ALIASES
from routerscope.storage import Store
from routerscope.vendors.registry import default_registry

__all__ = [
    "ImportOptionError",
    "ImportOptions",
    "SourceReport",
    "bytes_items",
    "file_items",
    "import_bytes",
    "import_paste",
    "import_path",
    "is_binary",
    "is_binary_bytes",
    "resolve_vendor",
    "run_items",
    "text_items",
    "walk",
]


class ImportOptionError(ValueError):
    """An import option is invalid (for example an unknown vendor)."""


def resolve_vendor(value: str | None, option: str = "--vendor") -> str | None:
    """Accept a vendor id or a short alias (``ios``, ``vrp``...); reject unknown vendors."""
    if value is None:
        return None
    key = value.strip().lower()
    vendor = VENDOR_ALIASES.get(key, key)
    known = sorted(p.id for p in default_registry().all())
    if vendor not in known:
        raise ImportOptionError(f"{option}: unknown vendor {value!r}; known: {', '.join(known)}")
    return vendor


@dataclass(slots=True)
class ImportOptions:
    """What the user forced; ``None`` means "detect"."""

    fmt: str | None = None
    tz: tzinfo | None = None
    vendor: str | None = None
    hostname: str | None = None
    kind: SnapshotKind | None = None
    command: str | None = None


@dataclass(slots=True)
class SourceReport:
    """The outcome for one file, folder entry or paste."""

    source: str
    stored: int = 0
    parsed: int = 0
    errors: list[str] = field(default_factory=list)
    skipped: str | None = None
    snapshot_ids: list[str] = field(default_factory=list)
    """Ids of what was stored (not part of :meth:`to_dict`)."""

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "stored": self.stored,
            "parsed": self.parsed,
            "errors": self.errors,
            "skipped": self.skipped,
        }


def text_items(text: str, opts: ImportOptions, *, when: datetime, uri: str) -> Iterator[ImportItem]:
    """Items for the text of one file: a session log, a configuration or one command's output.

    ``when`` is the capture time of material that carries no time stamps of its own.
    """
    registry = default_registry()
    if opts.kind in (None, "session"):
        parsed = parse_session_log(text, fmt=opts.fmt, tz=opts.tz, fallback=when)
        if parsed.segments or opts.kind == "session":
            source = Source(kind="session_log", uri=uri, importer=parsed.format)
            for item in session_items(parsed, source):
                yield replace(
                    item,
                    hostname=opts.hostname or item.hostname,
                    vendor=opts.vendor or item.vendor,
                )
            return
    content = netprompt.normalize(text)
    kind: SnapshotKind | None = opts.kind
    if kind is None:
        if looks_like_config(content, registry):
            kind = "config"
        elif opts.command:
            kind = "command_output"
    if kind is None or (kind == "command_output" and not opts.command):
        raise ImportError_(
            "neither a terminal log (no prompts) nor a configuration; "
            "use --kind output --command CMD for the output of one command"
        )
    yield ImportItem(
        content=content,
        kind=kind,
        captured_at=when,
        source=Source(kind="file", uri=uri, importer="file"),
        hostname=opts.hostname or (config_hostname(content) if kind == "config" else None),
        vendor=opts.vendor or registry.detect_vendor(content),
        command=opts.command if kind == "command_output" else None,
    )


def file_items(path: Path, opts: ImportOptions) -> Iterator[ImportItem]:
    """Items for a file on disk (its modification time is the fallback capture time)."""
    text, mtime = read_log_file(path, opts.tz)
    yield from text_items(text, opts, when=mtime, uri=str(path))


def bytes_items(
    data: bytes, opts: ImportOptions, *, uri: str, when: datetime | None = None
) -> Iterator[ImportItem]:
    """Items for the bytes of an uploaded file (``when`` defaults to now)."""
    text = decode_bytes(data)
    if not text.strip():
        raise ImportError_(f"{uri} is empty")
    yield from text_items(text, opts, when=when or datetime.now(UTC), uri=uri)


def is_binary_bytes(head: bytes) -> bool:
    """True if the first bytes of a file look binary (NULs), UTF-16 text excepted."""
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 text has NULs by design
        return False
    return b"\x00" in head[:8000]


def is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            head = handle.read(8000)
    except OSError:
        return True
    return is_binary_bytes(head)


def walk(directory: Path) -> Iterator[Path]:
    """Files under ``directory``, sorted, without hidden files and folders."""
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            if not name.startswith("."):
                yield Path(root) / name


def _guard(items: Iterator[ImportItem], errors: list[str]) -> Iterator[ImportItem]:
    """Turn an importer failure into a report entry instead of aborting the whole import."""
    try:
        yield from items
    except (ImportError_, ValueError, OSError) as exc:
        errors.append(str(exc) or type(exc).__name__)


def run_items(store: Store, label: str, items: Iterator[ImportItem]) -> SourceReport:
    """Ingest ``items`` and report on them under ``label``."""
    errors: list[str] = []
    result = ingest(store, _guard(items, errors))
    return SourceReport(
        label,
        result.stored,
        result.parsed,
        [*errors, *result.errors],
        snapshot_ids=result.snapshot_ids,
    )


def _skip_if_nothing_stored(label: str, report: SourceReport) -> SourceReport:
    if report.errors and report.stored == 0:
        return SourceReport(label, skipped="; ".join(report.errors))
    return report


def import_bytes(store: Store, name: str, data: bytes, opts: ImportOptions) -> SourceReport:
    """Import one uploaded file, as a file of a folder is imported (binary files are skipped)."""
    if is_binary_bytes(data):
        return SourceReport(name, skipped="binary file")
    report = run_items(store, name, bytes_items(data, opts, uri=f"upload://{name}"))
    return _skip_if_nothing_stored(name, report)


def import_path(store: Store, raw: str, opts: ImportOptions) -> list[SourceReport]:
    """Import a file or a folder (recursively) from disk."""
    path = Path(raw)
    if path.is_dir():
        reports: list[SourceReport] = []
        for file in walk(path):
            if is_binary(file):
                reports.append(SourceReport(str(file), skipped="binary file"))
                continue
            rep = run_items(store, str(file), file_items(file, opts))
            reports.append(_skip_if_nothing_stored(str(file), rep))
        if not reports:
            return [SourceReport(str(path), errors=["no files found in the folder"])]
        return reports
    if not path.exists():
        return [SourceReport(str(path), errors=["no such file or folder"])]
    return [run_items(store, str(path), file_items(path, opts))]


def import_paste(
    store: Store, text: str, opts: ImportOptions, *, label: str = "<paste>"
) -> SourceReport:
    """Import pasted text (standard input in the CLI, the text box in the UI)."""
    try:
        importer = PasteImporter(
            text,
            hostname=opts.hostname,
            vendor=opts.vendor,
            kind=opts.kind,
            command=opts.command,
            tz=opts.tz,
        )
    except ValueError as exc:  # pragma: no cover - options are validated before
        return SourceReport(label, errors=[str(exc)])
    return run_items(store, label, importer.items())
