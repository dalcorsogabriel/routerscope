"""Read-only JSON API under ``/api/``."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, Query
from fastapi.responses import Response

from routerscope.api.deps import (
    SNAPSHOT_ID_PATTERN,
    KindParam,
    LimitParam,
    OffsetParam,
    SnapshotIdParam,
    StoreDep,
)
from routerscope.api.errors import HttpError
from routerscope.api.responses import SafeJSONResponse
from routerscope.model import Snapshot
from routerscope.services.diff import diff_device, diff_snapshots
from routerscope.services.search import SearchHit, search

__all__ = ["MAX_LINES", "router"]

router = APIRouter(prefix="/api")

MAX_LINES = 5000
"""Most lines ``/api/snapshots/{id}/lines`` returns in one call."""


def snapshot_dict(snapshot: Snapshot) -> dict[str, object]:
    return {
        "id": snapshot.id,
        "hostname": snapshot.hostname,
        "vendor": snapshot.vendor,
        "kind": snapshot.kind,
        "command": snapshot.command,
        "captured_at": snapshot.captured_at.isoformat(),
        "source": {
            "kind": snapshot.source.kind,
            "uri": snapshot.source.uri,
            "importer": snapshot.source.importer,
        },
        "size": snapshot.size,
        "line_count": snapshot.line_count,
    }


def hit_dict(hit: SearchHit) -> dict[str, object]:
    return {
        "snapshot_id": hit.snapshot_id,
        "hostname": hit.hostname,
        "vendor": hit.vendor,
        "kind": hit.kind,
        "command": hit.command,
        "captured_at": hit.captured_at.isoformat(),
        "line_no": hit.line_no,
        "text": hit.text,
        "spans": [{"start": s.start, "end": s.end, "kind": s.kind} for s in hit.spans],
    }


@router.get("/search")
def api_search(
    store: StoreDep,
    q: str,
    limit: LimitParam = 50,
    offset: OffsetParam = 0,
) -> Response:
    """Search lines; a bad query is a 422 with ``message`` and ``position``."""
    result = search(store, q, limit=limit, offset=offset)
    return SafeJSONResponse(
        {
            "query": q,
            "hits": [hit_dict(h) for h in result.hits],
            "offset": result.offset,
            "limit": result.limit,
            "has_more": result.has_more,
            "next_offset": result.next_offset,
        }
    )


@router.get("/devices")
def api_devices(store: StoreDep) -> Response:
    return SafeJSONResponse(
        {
            "devices": [
                {
                    "hostname": d.hostname,
                    "vendor": d.vendor,
                    "observations": d.observations,
                    "first_seen": d.first_seen.isoformat(),
                    "last_seen": d.last_seen.isoformat(),
                }
                for d in store.devices()
            ]
        }
    )


@router.get("/snapshots/{snapshot_id}")
def api_snapshot(
    store: StoreDep, snapshot_id: Annotated[str, Path(pattern=SNAPSHOT_ID_PATTERN)]
) -> Response:
    snapshot = store.get_snapshot(snapshot_id)
    if snapshot is None:
        raise HttpError(404, "Snapshot not found")
    return SafeJSONResponse(
        {**snapshot_dict(snapshot), "observations": len(store.observations(snapshot_id))}
    )


@router.get("/snapshots/{snapshot_id}/lines")
def api_lines(
    store: StoreDep,
    snapshot_id: Annotated[str, Path(pattern=SNAPSHOT_ID_PATTERN)],
    from_: Annotated[int, Query(alias="from", ge=1)] = 1,
    to: Annotated[int | None, Query(ge=1)] = None,
) -> Response:
    """Lines ``from``..``to`` (1-based, inclusive; at most 5000 per call)."""
    snapshot = store.get_snapshot(snapshot_id)
    if snapshot is None:
        raise HttpError(404, "Snapshot not found")
    last = from_ + 199 if to is None else to
    if last < from_:
        raise HttpError(422, "'to' must not be lower than 'from'")
    if last - from_ + 1 > MAX_LINES:
        raise HttpError(422, f"at most {MAX_LINES} lines per request")
    texts = store.get_lines(snapshot_id, from_, last)
    return SafeJSONResponse(
        {
            "snapshot_id": snapshot_id,
            "line_count": snapshot.line_count,
            "from": from_,
            "to": from_ + len(texts) - 1 if texts else from_ - 1,
            "lines": [{"n": from_ + i, "text": t} for i, t in enumerate(texts)],
        }
    )


@router.get("/diff")
def api_diff(store: StoreDep, old: SnapshotIdParam, new: SnapshotIdParam) -> Response:
    """Diff of two stored snapshots of the same kind (hierarchical or lines, plus semantic)."""
    try:
        result = diff_snapshots(store, old, new)
    except ValueError as exc:  # different kinds
        raise HttpError(400, str(exc)) from exc
    return SafeJSONResponse(result.to_dict())


@router.get("/diff/device")
def api_diff_device(
    store: StoreDep,
    hostname: str,
    kind: KindParam = "config",
    command: str | None = None,
) -> Response:
    """Previous version vs latest of a device's config (or of one command's output)."""
    result = diff_device(store, hostname, kind=kind, command=command)
    if result is None:
        raise HttpError(404, "Fewer than two different versions are stored for this device")
    return SafeJSONResponse(result.to_dict())
