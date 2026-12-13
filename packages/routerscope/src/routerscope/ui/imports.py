"""The import page and its three POST endpoints (files and folders, pasted text, samples).

Uploads are read into memory, handed to :func:`routerscope.services.ingest.ingest` (which
redacts secrets before storing) and dropped; nothing is written to disk but the database, and
nothing uploaded is ever executed. See ``docs/ui.md`` for the security model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from routerscope.api.deps import StoreDep
from routerscope.api.errors import HttpError
from routerscope.api.writes import limited_stream, write_guard
from routerscope.services.importing import (
    ImportOptionError,
    ImportOptions,
    SourceReport,
    import_bytes,
    import_paste,
)
from routerscope.services.samples import import_samples
from routerscope.storage import Store
from routerscope.ui.templates import render

__all__ = [
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "MAX_PASTE_BYTES",
    "MAX_REQUEST_BYTES",
    "clean_upload_name",
    "router",
]

MiB: Final = 1024 * 1024
MAX_FILE_BYTES: Final = 50 * MiB
"""Largest single uploaded file."""
MAX_REQUEST_BYTES: Final = 200 * MiB
"""Largest upload request (all files together, with the multipart framing)."""
MAX_FILES: Final = 500
"""Most files in one upload request."""
MAX_PASTE_BYTES: Final = 10 * MiB
"""Longest pasted text."""
_FORM_OVERHEAD: Final = 64 * 1024
_MAX_DEVICES_SHOWN: Final = 50
_MAX_IDS_LOOKED_UP: Final = 5000

router = APIRouter()
guarded = APIRouter(dependencies=[Depends(write_guard)])


def _mib(value: int) -> str:
    return f"{value // MiB} MB"


class _MemoryMultiPartParser(MultiPartParser):
    """Starlette's parser, but a file never rolls over from memory to a temporary file."""

    spool_max_size = MAX_REQUEST_BYTES + 1


def clean_upload_name(raw: str | None) -> str | None:
    """A safe display name for an uploaded file, or ``None`` for a hidden file or folder.

    Folder uploads send ``folder/sub/file.cfg``: slashes are kept, ``..`` and empty parts are
    dropped, control characters removed.
    """
    parts = [p for p in (raw or "").replace("\\", "/").split("/") if p not in ("", ".", "..")]
    if any(p.startswith(".") for p in parts):
        return None
    name = "/".join("".join(c for c in p if c.isprintable()) for p in parts)[:300]
    return name or "upload"


@dataclass(frozen=True, slots=True)
class DeviceLink:
    hostname: str
    snapshot_id: str
    kind: str


@dataclass(frozen=True, slots=True)
class ImportView:
    """Everything the result fragment shows."""

    reports: list[SourceReport]
    stored: int
    parsed: int
    problems: int
    skipped: int
    devices: list[DeviceLink]
    more_devices: int
    sample: bool = False


def devices_found(store: Store, reports: list[SourceReport]) -> tuple[list[DeviceLink], int]:
    found: dict[str, DeviceLink] = {}
    seen: set[str] = set()
    looked_up = 0
    for report in reports:
        for snapshot_id in report.snapshot_ids:
            if snapshot_id in seen or looked_up >= _MAX_IDS_LOOKED_UP:
                continue
            seen.add(snapshot_id)
            looked_up += 1
            snapshot = store.get_snapshot(snapshot_id)
            if snapshot is None or not snapshot.hostname:
                continue
            key = snapshot.hostname.lower()
            current = found.get(key)
            if current is None or (snapshot.kind == "config" and current.kind != "config"):
                found[key] = DeviceLink(snapshot.hostname, snapshot.id, snapshot.kind)
    links = sorted(found.values(), key=lambda d: d.hostname.lower())
    return links[:_MAX_DEVICES_SHOWN], max(0, len(links) - _MAX_DEVICES_SHOWN)


def build_view(store: Store, reports: list[SourceReport], *, sample: bool = False) -> ImportView:
    devices, more = devices_found(store, reports)
    return ImportView(
        reports=reports,
        stored=sum(r.stored for r in reports),
        parsed=sum(r.parsed for r in reports),
        problems=sum(len(r.errors) for r in reports),
        skipped=sum(1 for r in reports if r.skipped),
        devices=devices,
        more_devices=more,
        sample=sample,
    )


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _result(request: Request, view: ImportView) -> Response:
    # htmx swaps the fragment into the page; a plain POST gets the whole page.
    name = "_import_result.html" if _is_htmx(request) else "import.html"
    return render(request, name, {"view": view, **page_context(request)})


def page_context(request: Request) -> dict[str, object]:
    return {
        "enabled": request.app.state.imports_enabled,
        "max_file": _mib(MAX_FILE_BYTES),
        "max_request": _mib(MAX_REQUEST_BYTES),
        "max_files": MAX_FILES,
        "max_paste": _mib(MAX_PASTE_BYTES),
    }


@router.get("/import")
def import_page(request: Request) -> Response:
    """The import page: drop files or a folder, or paste text."""
    return render(request, "import.html", {"view": None, **page_context(request)})


# ------------------------------------------------------------------------------------ files


@guarded.post("/import/files")
async def import_files(request: Request, store: StoreDep) -> Response:
    """Import uploaded files (multipart field ``files``; a folder upload sends relative paths)."""
    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        raise HttpError(415, "Expected a multipart/form-data upload")
    too_big = (
        f"The upload is larger than {_mib(MAX_REQUEST_BYTES)}. "
        "Import it in smaller parts, or use the command line: routerscope import PATH"
    )
    parser = _MemoryMultiPartParser(
        request.headers,
        limited_stream(request, MAX_REQUEST_BYTES, too_big),
        max_files=MAX_FILES,
        max_fields=20,
        max_part_size=1024,
    )
    try:
        form = await parser.parse()
    except MultiPartException as exc:
        if str(exc).startswith("Too many files"):
            raise HttpError(
                413, f"Too many files: at most {MAX_FILES} per upload. Import a folder in parts."
            ) from exc
        raise HttpError(400, "The upload could not be read") from exc
    entries: list[tuple[str, bytes]] = []
    try:
        for key, value in form.multi_items():
            if key != "files" or not isinstance(value, UploadFile):
                continue
            if not value.filename and not value.size:
                continue  # an empty file input
            name = clean_upload_name(value.filename)
            if name is None:
                continue
            if value.size is not None and value.size > MAX_FILE_BYTES:
                raise HttpError(
                    413,
                    f"{name} is larger than {_mib(MAX_FILE_BYTES)}. "
                    "Use the command line for files this big: routerscope import PATH",
                )
            entries.append((name, await value.read()))
    finally:
        await form.close()
    if not entries:
        raise HttpError(400, "No files were uploaded")
    reports = await run_in_threadpool(_import_entries, store, entries)
    view = await run_in_threadpool(build_view, store, reports)
    return _result(request, view)


def _import_entries(store: Store, entries: list[tuple[str, bytes]]) -> list[SourceReport]:
    opts = ImportOptions()
    return [import_bytes(store, name, data, opts) for name, data in entries]


# ------------------------------------------------------------------------------------ paste


@guarded.post("/import/paste")
async def import_pasted(request: Request, store: StoreDep) -> Response:
    """Import pasted terminal output or configuration (``text``, ``hostname``, ``command``)."""
    if (
        not request.headers.get("content-type", "")
        .lower()
        .startswith("application/x-www-form-urlencoded")
    ):
        raise HttpError(415, "Expected an application/x-www-form-urlencoded form")
    too_big = f"The pasted text is longer than {_mib(MAX_PASTE_BYTES)}. Import it as a file."
    body = bytearray()
    async for chunk in limited_stream(request, MAX_PASTE_BYTES * 3 + _FORM_OVERHEAD, too_big):
        body.extend(chunk)  # percent-encoding can triple the size
    fields = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=20)
    text = fields.get("text", [""])[0]
    if len(text.encode("utf-8")) > MAX_PASTE_BYTES:
        raise HttpError(413, too_big)
    hostname = fields.get("hostname", [""])[0].strip() or None
    command = fields.get("command", [""])[0].strip() or None
    if (hostname and len(hostname) > 255) or (command and len(command) > 1000):
        raise HttpError(400, "The hostname or the command is too long")
    try:
        opts = ImportOptions(hostname=hostname, command=command)
        report = await run_in_threadpool(import_paste, store, text, opts)
    except ImportOptionError as exc:  # pragma: no cover - no vendor option on this form
        raise HttpError(400, str(exc)) from exc
    view = await run_in_threadpool(build_view, store, [report])
    return _result(request, view)


# ---------------------------------------------------------------------------------- samples


@guarded.post("/import/samples")
async def import_sample_data(request: Request, store: StoreDep) -> Response:
    """Import the synthetic sample data that ships with routerscope."""
    reports = await run_in_threadpool(import_samples, store)
    view = await run_in_threadpool(build_view, store, reports, sample=True)
    return _result(request, view)


router.include_router(guarded)
