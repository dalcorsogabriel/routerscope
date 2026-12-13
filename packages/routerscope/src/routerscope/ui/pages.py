"""The HTML pages (GET only): search, snapshot view, diffs, device list.

The import endpoints are in ``ui/imports.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Path, Query, Request
from fastapi.responses import Response

from routerscope.api.deps import (
    SNAPSHOT_ID_PATTERN,
    KindParam,
    OffsetParam,
    SnapshotIdParam,
    StoreDep,
)
from routerscope.api.errors import HttpError
from routerscope.model import Snapshot
from routerscope.services.diff import ConfigDiff, SnapshotDiff, diff_device, diff_snapshots
from routerscope.services.search import QueryError, SearchHit, SearchTimeoutError, search
from routerscope.storage import Store
from routerscope.ui.templates import TEMPLATES, config_rows, line_rows, render

__all__ = ["PAGE_LINES", "router", "snapshot_url"]

router = APIRouter()

PAGE_LINES = 1000
"""Lines of a snapshot shown per page."""
MAX_UI_LIMIT = 200
HISTORY_SHOWN = 100
_END_OF_TIME = datetime(9999, 1, 1, tzinfo=UTC)


def snapshot_url(snapshot_id: str, line: int | None = None) -> str:
    """Link to a snapshot page, on the page that contains ``line`` and anchored to it."""
    url = f"/snapshots/{snapshot_id}"
    if line is not None:
        page = (line - 1) // PAGE_LINES + 1
        if page > 1:
            url += f"?page={page}"
        url += f"#L{line}"
    return url


def diff_url(old_id: str, new_id: str) -> str:
    return f"/diff?old={old_id}&new={new_id}"


TEMPLATES.env.globals["snapshot_url"] = snapshot_url
TEMPLATES.env.globals["diff_url"] = diff_url


# ------------------------------------------------------------------------------------ search


@dataclass(slots=True)
class Group:
    """Hits of one snapshot, shown under one heading."""

    snapshot_id: str
    hostname: str | None
    vendor: str | None
    kind: str
    command: str | None
    captured_at: datetime
    hits: list[SearchHit] = field(default_factory=list)


def group_hits(hits: tuple[SearchHit, ...]) -> list[Group]:
    groups: dict[str, Group] = {}
    for hit in hits:
        group = groups.get(hit.snapshot_id)
        if group is None:
            group = groups[hit.snapshot_id] = Group(
                hit.snapshot_id, hit.hostname, hit.vendor, hit.kind, hit.command, hit.captured_at
            )
        group.hits.append(hit)
    return list(groups.values())


@dataclass(frozen=True, slots=True)
class ErrorView:
    """A query error shown under the search box, with a caret at the offending position."""

    message: str
    query: str
    caret: str


def error_view(q: str, exc: QueryError) -> ErrorView:
    shown = "".join(" " if c in "\r\n\t" else c for c in q)
    return ErrorView(exc.message, shown, " " * min(exc.position, len(shown)) + "^")


def _is_htmx(request: Request) -> bool:
    return (
        request.headers.get("hx-request") == "true"
        and "hx-history-restore-request" not in request.headers
    )


@router.get("/")
def index(
    request: Request,
    store: StoreDep,
    q: str = "",
    limit: Annotated[int, Query(ge=1, le=MAX_UI_LIMIT)] = 50,
    offset: OffsetParam = 0,
) -> Response:
    """The search page. With ``HX-Request`` only the results (or the next page) are returned."""
    context: dict[str, object] = {
        "q": q,
        "limit": limit,
        "offset": offset,
        "groups": [],
        "error": None,
        "searched": False,
        "next_url": None,
        "prev_url": None,
        "empty": False,
    }
    status = 200
    if not q.strip() and not _is_htmx(request):
        context["empty"] = store.is_empty()
    if q.strip():
        context["searched"] = True
        try:
            result = search(store, q, limit=limit, offset=offset)
        except QueryError as exc:
            context["error"] = error_view(q, exc)
            status = 408 if isinstance(exc, SearchTimeoutError) else 422
        else:
            context["groups"] = group_hits(result.hits)
            context["count"] = len(result.hits)
            if result.next_offset is not None:
                context["next_url"] = _page_url(q, result.next_offset, limit)
            if offset > 0:
                context["prev_url"] = _page_url(q, max(0, offset - limit), limit)
    if _is_htmx(request):
        # htmx does not swap 4xx responses; the error is part of the fragment.
        name = "_hits.html" if offset > 0 and status == 200 else "_results.html"
        return render(request, name, context)
    return render(request, "index.html", context, status=status)


def _page_url(q: str, offset: int, limit: int) -> str:
    url = f"/?q={quote(q, safe='')}"
    if offset:
        url += f"&offset={offset}"
    if limit != 50:
        url += f"&limit={limit}"
    return url


# -------------------------------------------------------------------------------- snapshots


@dataclass(frozen=True, slots=True)
class Version:
    """One distinct stored version of a device's config or command output."""

    snapshot: Snapshot
    previous_id: str | None
    current: bool


def versions_of(store: Store, snapshot: Snapshot) -> tuple[list[Version], str | None]:
    """Versions of the same device/kind/command (newest first) and the one before ``snapshot``."""
    if not snapshot.hostname:
        return [], None
    command = snapshot.command if snapshot.kind == "command_output" else None
    distinct: list[Snapshot] = []
    for item in store.history(snapshot.hostname, snapshot.kind, command):
        if not distinct or distinct[-1].id != item.id:
            distinct.append(item)
    previous = {
        item.id: distinct[index - 1].id if index else None for index, item in enumerate(distinct)
    }
    shown = [
        Version(item, previous[item.id], item.id == snapshot.id)
        for item in reversed(distinct[-HISTORY_SHOWN:])
    ]
    return shown, previous.get(snapshot.id)


@router.get("/snapshots/{snapshot_id}")
def snapshot_page(
    request: Request,
    store: StoreDep,
    snapshot_id: Annotated[str, Path(pattern=SNAPSHOT_ID_PATTERN)],
    page: Annotated[int, Query(ge=1)] = 1,
) -> Response:
    """The stored text with line numbers; ``#L12`` or ``#L12-L15`` highlights lines."""
    snapshot = store.get_snapshot(snapshot_id)
    if snapshot is None:
        raise HttpError(404, "Snapshot not found")
    first = (page - 1) * PAGE_LINES + 1
    if page > 1 and first > snapshot.line_count:
        raise HttpError(404, "Page out of range")
    texts = store.get_lines(snapshot_id, first, first + PAGE_LINES - 1)
    versions, previous_id = versions_of(store, snapshot)
    last = first + len(texts) - 1
    return render(
        request,
        "snapshot.html",
        {
            "snapshot": snapshot,
            "lines": list(enumerate(texts, start=first)),
            "versions": versions,
            "previous_id": previous_id,
            "page": page,
            "first": first,
            "last": last,
            "has_prev": page > 1,
            "has_next": last < snapshot.line_count,
        },
    )


# ------------------------------------------------------------------------------------ diffs


def _diff_response(request: Request, result: SnapshotDiff) -> Response:
    if isinstance(result.text, ConfigDiff):
        rows, truncated = config_rows(result.text)
    else:
        rows, truncated = line_rows(result.text)
    return render(
        request,
        "diff.html",
        {
            "diff": result,
            "rows": rows,
            "truncated": truncated,
            "is_config": isinstance(result.text, ConfigDiff),
        },
    )


@router.get("/diff")
def diff_page(
    request: Request, store: StoreDep, old: SnapshotIdParam, new: SnapshotIdParam
) -> Response:
    """Diff of two stored snapshots (by id) of the same kind."""
    try:
        result = diff_snapshots(store, old, new)
    except ValueError as exc:
        raise HttpError(400, str(exc)) from exc
    return _diff_response(request, result)


@router.get("/devices/{hostname:path}/diff")
def device_diff_page(
    request: Request,
    store: StoreDep,
    hostname: str,
    kind: KindParam = "config",
    command: str | None = None,
) -> Response:
    """Previous version vs latest of a device's config (or of one command's output)."""
    result = diff_device(store, hostname, kind=kind, command=command)
    if result is None:
        raise HttpError(404, "Fewer than two different versions are stored for this device")
    return _diff_response(request, result)


@router.get("/devices")
def devices_page(request: Request, store: StoreDep) -> Response:
    """Every hostname seen, with links to its latest config and its diff."""
    rows = [
        (device, store.snapshot_at(device.hostname, _END_OF_TIME, "config"))
        for device in store.devices()
    ]
    return render(request, "devices.html", {"rows": rows})
