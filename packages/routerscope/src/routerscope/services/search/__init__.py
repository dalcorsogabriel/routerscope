"""Search service: query language, line search over the store, context lines.

``search(store, "ip:192.0.2.0/24 device:PE*")`` returns a :class:`SearchResult`; see
``docs/search.md`` for the query syntax.
"""

from routerscope.services.search.query import (
    KEYS,
    VENDOR_ALIASES,
    IpFilter,
    Query,
    QueryError,
    parse_query,
)
from routerscope.services.search.service import (
    MAX_HIGHLIGHT_LINE,
    MAX_LIMIT,
    MAX_OFFSET,
    ContextLine,
    SearchHit,
    SearchResult,
    SearchTimeoutError,
    Span,
    context,
    highlight,
    search,
)

__all__ = [
    "KEYS",
    "MAX_HIGHLIGHT_LINE",
    "MAX_LIMIT",
    "MAX_OFFSET",
    "VENDOR_ALIASES",
    "ContextLine",
    "IpFilter",
    "Query",
    "QueryError",
    "SearchHit",
    "SearchResult",
    "SearchTimeoutError",
    "Span",
    "context",
    "highlight",
    "parse_query",
    "search",
]
