"""Run a :class:`~routerscope.services.search.query.Query` against a store.

``search`` turns the query into one :meth:`Store.search_lines` call (every condition must hold
on the same line), adds the highlight spans and reports whether more results follow.
``context`` returns the lines around a hit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from netaddr_search import Relation, find_ips, find_macs, normalize_interface, relation
from netaddr_search.ip import Network

from routerscope.model import SnapshotKind
from routerscope.services.search.query import IpFilter, Query, QueryError, parse_query
from routerscope.storage import Hit, InvalidInputError, QuerySyntaxError, Store

__all__ = [
    "MAX_LIMIT",
    "ContextLine",
    "SearchHit",
    "SearchResult",
    "Span",
    "context",
    "search",
]

MAX_LIMIT: Final = 1000
"""Largest page size accepted by :func:`search`."""

_I = re.IGNORECASE
_INTERFACE_TOKEN: Final = re.compile(
    r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z][A-Za-z0-9]*)*-?[ ]?[0-9]+(?:[/.:][0-9]+)*"
)


@dataclass(frozen=True, slots=True)
class Span:
    """A highlighted part of a line: ``text[start:end]``. ``kind`` says why it matched
    (``text``, ``ip``, ``mac``, ``asn``, ``community`` or ``interface``)."""

    start: int
    end: int
    kind: str


@dataclass(frozen=True, slots=True)
class SearchHit:
    """One matching line with the snapshot it came from.

    ``hostname``, ``vendor`` and ``command`` are None when unknown. ``line_no`` is 1-based.
    ``spans`` are sorted and never overlap.
    """

    snapshot_id: str
    hostname: str | None
    vendor: str | None
    kind: SnapshotKind
    command: str | None
    captured_at: datetime
    line_no: int
    text: str
    spans: tuple[Span, ...]


@dataclass(frozen=True, slots=True)
class SearchResult:
    """A page of hits, newest snapshot first, then line number."""

    query: Query
    hits: tuple[SearchHit, ...]
    offset: int
    limit: int
    has_more: bool
    """True when at least one more hit follows this page (use ``next_offset``)."""

    @property
    def next_offset(self) -> int | None:
        """The ``offset`` of the following page, or None on the last page."""
        return self.offset + len(self.hits) if self.has_more else None


@dataclass(frozen=True, slots=True)
class ContextLine:
    """A line near a hit; ``is_hit`` marks the matching line itself."""

    line_no: int
    text: str
    is_hit: bool


def search(
    store: Store,
    query: str | Query,
    *,
    limit: int = 50,
    offset: int = 0,
    now: datetime | None = None,
) -> SearchResult:
    """Search the store. ``query`` is query text (see :func:`parse_query`) or a :class:`Query`.

    ``now`` is the reference for relative times (``since:7d``); the default is the current
    time. Raises :class:`QueryError` for an invalid query and ``ValueError`` when ``limit``
    is not in ``1..MAX_LIMIT`` or ``offset`` is negative.
    """
    if not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_LIMIT}")
    if offset < 0:
        raise ValueError("offset must be >= 0")
    parsed = parse_query(query, now=now) if isinstance(query, str) else query
    parsed.validate()
    try:
        hits = store.search_lines(
            text=parsed.text,
            exclude=parsed.exclude,
            prefixes=[(f.network, f.relation) for f in parsed.ips],
            macs=parsed.macs,
            asns=parsed.asns,
            communities=parsed.communities,
            interfaces=parsed.interfaces,
            hostname=parsed.device,
            vendor=parsed.vendor,
            kind=parsed.kind,
            command=parsed.command,
            since=parsed.since,
            until=parsed.until,
            latest_only=not parsed.history,
            limit=limit + 1,
            offset=offset,
        )
    except (InvalidInputError, QuerySyntaxError) as exc:
        raise QueryError(str(exc), 0) from exc
    return SearchResult(
        query=parsed,
        hits=tuple(_to_hit(h, parsed) for h in hits[:limit]),
        offset=offset,
        limit=limit,
        has_more=len(hits) > limit,
    )


def context(store: Store, hit: SearchHit, *, before: int = 3, after: int = 3) -> list[ContextLine]:
    """The lines around ``hit`` (``before`` above and ``after`` below), hit included."""
    if before < 0 or after < 0:
        raise ValueError("before and after must be >= 0")
    first = max(1, hit.line_no - before)
    texts = store.get_lines(hit.snapshot_id, first, hit.line_no + after)
    return [
        ContextLine(line_no=first + i, text=text, is_hit=first + i == hit.line_no)
        for i, text in enumerate(texts)
    ]


# ------------------------------------------------------------------------------ highlighting


def _to_hit(hit: Hit, query: Query) -> SearchHit:
    return SearchHit(
        snapshot_id=hit.snapshot_id,
        hostname=hit.hostname,
        vendor=hit.vendor,
        kind=hit.kind,
        command=hit.command,
        captured_at=hit.captured_at,
        line_no=hit.line_no,
        text=hit.text,
        spans=highlight(hit.text, query, hit.vendor),
    )


def highlight(text: str, query: Query, vendor: str | None = None) -> tuple[Span, ...]:
    """Sorted, non-overlapping spans of ``text`` that satisfy the positive conditions."""
    found: list[Span] = []
    for term in query.text:
        found += [Span(m.start(), m.end(), "text") for m in re.finditer(re.escape(term), text, _I)]
    if query.ips:
        for ip in find_ips(text):
            if any(_ip_matches(ip.network, f) for f in query.ips):
                found.append(Span(ip.start, ip.end, "ip"))
    if query.macs:
        wanted = set(query.macs)
        found += [Span(m.start, m.end, "mac") for m in find_macs(text) if m.mac in wanted]
    for asn in query.asns:
        pattern = rf"(?<![\w.:/-])(?:AS)?{asn}(?![\w.:/-])"
        found += [Span(m.start(), m.end(), "asn") for m in re.finditer(pattern, text, _I)]
    for community in query.communities:
        pattern = rf"(?<![\w:.-]){re.escape(community)}(?![\w:.]|-\w)"
        found += [Span(m.start(), m.end(), "community") for m in re.finditer(pattern, text, _I)]
    if query.interfaces:
        found += _interface_spans(text, query, vendor)
    return _merge(found)


def _ip_matches(found: Network, wanted: IpFilter) -> bool:
    rel = relation(found, wanted.network)
    if rel is Relation.DISJOINT:
        return False
    if wanted.relation == "inside":
        return rel in (Relation.EQUAL, Relation.INSIDE)
    if wanted.relation == "covering":
        return rel in (Relation.EQUAL, Relation.CONTAINS)
    return True


def _normalized(name: str, vendor: str | None) -> str:
    try:
        return normalize_interface(name, vendor).lower()
    except ValueError:  # vendor id unknown to netaddr-search
        return normalize_interface(name).lower()


def _interface_spans(text: str, query: Query, vendor: str | None) -> list[Span]:
    family = vendor or query.vendor
    wanted = {_normalized(name, family) for name in query.interfaces}
    spans = []
    for m in _INTERFACE_TOKEN.finditer(text):
        if _normalized(m.group(0), family) in wanted:
            spans.append(Span(m.start(), m.end(), "interface"))
    if not spans:  # names the heuristic cannot tokenize (for example SR OS ``1/1/1``)
        for name in query.interfaces:
            spans += [
                Span(m.start(), m.end(), "interface")
                for m in re.finditer(re.escape(name), text, _I)
            ]
    return spans


def _merge(spans: list[Span]) -> tuple[Span, ...]:
    merged: list[Span] = []
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            if span.end > last.end:
                merged[-1] = Span(last.start, span.end, last.kind)
        else:
            merged.append(span)
    return tuple(merged)
