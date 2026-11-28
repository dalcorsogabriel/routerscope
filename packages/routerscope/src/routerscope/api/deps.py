"""Shared request dependencies and parameter types."""

from __future__ import annotations

from typing import Annotated, Literal, cast

from fastapi import Depends, Query, Request

from routerscope.services.search import MAX_LIMIT, MAX_OFFSET
from routerscope.storage import Store

__all__ = [
    "SNAPSHOT_ID_PATTERN",
    "KindParam",
    "LimitParam",
    "OffsetParam",
    "SnapshotIdParam",
    "StoreDep",
    "get_store",
]

SNAPSHOT_ID_PATTERN = r"^[0-9a-f]{64}$"


def get_store(request: Request) -> Store:
    """The app's single store (it serializes its own operations, see ``Store``)."""
    return cast(Store, request.app.state.store)


StoreDep = Annotated[Store, Depends(get_store)]
SnapshotIdParam = Annotated[str, Query(pattern=SNAPSHOT_ID_PATTERN)]
LimitParam = Annotated[int, Query(ge=1, le=MAX_LIMIT)]
OffsetParam = Annotated[int, Query(ge=0, le=MAX_OFFSET)]
KindParam = Literal["config", "command_output", "session"]
