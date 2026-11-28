"""Names in column-oriented ``show`` output: neighbor host names and user names.

Each table is recognised by its header line; the rows below it (up to the next blank line)
give the name in a fixed column. Alignment is not trusted: rows are cut into tokens, and the
column is "the first token", "the last token" or "the Nth token" depending on the table.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import NamedTuple

from routerscope.sanitize._lines import Line

_NAME = re.compile(r"(?=[^\s]*[A-Za-z])[A-Za-z0-9_][\w.-]*")
_RULE_LINE = re.compile(r"^[\s=+*-]+$")
_SKIP_ROW = re.compile(r"^\s*(?:total\b|-+\s*$|=+\s*$)", re.IGNORECASE)
_NOT_NAMES = frozenset({"idle", "none", "n/a", "unknown", "not", "-", "--"})


class NameSpan(NamedTuple):
    start: int  # absolute offsets of the name
    end: int
    kind: str  # "host" or "user"
    value: str


class _Table(NamedTuple):
    header: re.Pattern[str]
    kind: str
    column: str  # "first", "last", an index, or a header word ("hdr:IDENTITY")
    # rows that do not start at column 0 are continuation lines, except for these tables
    indented_rows: bool = False


def _h(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


TABLES: tuple[_Table, ...] = (
    # CDP: "Device ID  Local Intrfce  Holdtme  Capability  Platform  Port ID"
    _Table(_h(r"^\s*Device ID\s+(?:Local Intf|Local Intrfce|Interface|Port)"), "host", "first"),
    # IS-IS neighbors (IOS, XR, Junos-like): "System Id  Type  Interface ..."
    _Table(_h(r"^\s*System Id\s+(?:Type|Interface)\b"), "host", "first"),
    _Table(_h(r"^\s*Level\s+System ID\s+Dynamic Hostname"), "host", "last"),
    # Junos "show lldp neighbors", Huawei "display lldp neighbor brief", SR OS "show system lldp"
    _Table(
        _h(r"^\s*Local Interface\s+Parent Interface\s+Chassis Id\b.*\bSystem Name\b"),
        "host",
        "last",
    ),
    _Table(_h(r"^\s*Local Intf\s+Neighbor Dev\b"), "host", "1"),
    _Table(_h(r"^\s*Lcl Port\s+Scope\b.*\bRemote Sys Name\b"), "host", "last"),
    # RouterOS "/ip neighbor print"
    _Table(_h(r"^\s*#\s+INTERFACE\s+ADDRESS\s+MAC-ADDRESS\s+IDENTITY\b"), "host", "hdr:IDENTITY"),
    # logged-in users
    _Table(_h(r"^\s*Line\s+User\s+Host\(s\)"), "user", "line-user", indented_rows=True),
    _Table(_h(r"^\s*USER\s+TTY\s+FROM\b"), "user", "first"),
    _Table(_h(r"^\s*User\s+Type\s+From\s+Login time"), "user", "first"),
    _Table(_h(r"^\s*User\s+Auth\s+Priv"), "user", "first"),
)
_LINE_USER = re.compile(r"^[* ]\s*\d+\s+\w+\s+\d+\s+(?P<v>\S+)")


def _column(table: _Table, header: str, line: Line) -> tuple[int, int] | None:
    """Offsets (relative to the line body) of the name in a table row, or None."""
    body = line.body
    tokens = list(re.finditer(r"\S+", body))
    if not tokens:
        return None
    if table.column == "line-user":
        m = _LINE_USER.match(body)
        return (m.start("v"), m.end("v")) if m else None
    if not table.indented_rows and body[0].isspace() and table.column == "first":
        # a CDP name that wrapped onto its own line is followed by an indented row; the name
        # itself starts at column 0, so an indented first token is not a name
        return None
    if table.column == "first":
        tok = tokens[0]
    elif table.column == "last":
        if len(tokens) < 2:
            return None
        tok = tokens[-1]
    elif table.column.startswith("hdr:"):
        words = header.split()
        want = table.column[4:].upper()
        idx = next((i for i, w in enumerate(words) if w.upper() == want), -1)
        if idx < 0 or len(tokens) != len(words):
            return None
        tok = tokens[idx]
    else:
        idx = int(table.column)
        if len(tokens) <= idx:
            return None
        tok = tokens[idx]
    return tok.start(), tok.end()


def iter_table_names(lines: Iterable[Line]) -> list[NameSpan]:
    """Names found in recognised tables, with absolute offsets (FQDN suffix not included)."""
    out: list[NameSpan] = []
    table: _Table | None = None
    header = ""
    for line in lines:
        body = line.body
        if not body.strip():
            table = None
            continue
        hit = None
        if body.lstrip()[:1].isalpha() or body.lstrip()[:1] == "#":
            hit = next((t for t in TABLES if t.header.match(body)), None)
        if hit is not None:
            table, header = hit, body
            continue
        if table is None or _SKIP_ROW.match(body) or _RULE_LINE.match(body):
            continue
        span = _column(table, header, line)
        if span is None:
            continue
        raw = body[span[0] : span[1]]
        m = _NAME.match(raw)
        if m is None or raw.lower() in _NOT_NAMES:
            continue
        name = m.group()
        if table.kind == "host":
            name = name.split(".")[0]  # the domain suffix is handled by the domain pass
        out.append(
            NameSpan(line.start + span[0], line.start + span[0] + len(name), table.kind, name)
        )
    return out
