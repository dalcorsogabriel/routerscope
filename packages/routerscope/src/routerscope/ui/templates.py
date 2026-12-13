"""Jinja2 environment (autoescape on), template filters and diff row builders."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup, escape
from starlette.requests import Request
from starlette.responses import Response
from starlette.templating import Jinja2Templates

from routerscope.services.diff import ConfigDiff, LineDiff
from routerscope.services.diff.config import DiffNode, Lines
from routerscope.services.search import Span

__all__ = [
    "MAX_DIFF_ROWS",
    "STATIC_DIR",
    "TEMPLATES_DIR",
    "DiffRow",
    "config_rows",
    "highlight",
    "line_rows",
    "render",
    "render_error",
]

UI_DIR: Final = Path(__file__).resolve().parent
TEMPLATES_DIR: Final = UI_DIR / "templates"
STATIC_DIR: Final = UI_DIR / "static"

MAX_DIFF_ROWS: Final = 20_000
"""Rows of a text diff shown on a page; the JSON API has the whole diff."""


def highlight(text: str, spans: Sequence[Span] | None) -> Markup:
    """``text`` escaped, with each span (code-point offsets) wrapped in ``<mark>``."""
    if not spans:
        return Markup(escape(text))
    out: list[str] = []
    pos = 0
    for span in spans:
        start, end = max(span.start, pos), min(span.end, len(text))
        if start >= end:
            continue
        out.append(str(escape(text[pos:start])))
        out.append(f'<mark class="m-{escape(span.kind)}">{escape(text[start:end])}</mark>')
        pos = end
    out.append(str(escape(text[pos:])))
    return Markup("".join(out))


def fmt_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def show(value: object) -> str:
    """A field value of a semantic diff as short text."""
    if value is None:
        return "-"
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping | list | tuple):
        return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return str(value)


def _url_quote(value: object) -> str:
    return quote(str(value), safe="")


def _make_templates() -> Jinja2Templates:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["highlight"] = highlight
    env.filters["fmt_time"] = fmt_time
    env.filters["show"] = show
    env.filters["urlq"] = _url_quote
    return Jinja2Templates(env=env)


TEMPLATES: Final = _make_templates()


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, *, status: int = 200
) -> Response:
    """Render a template to an HTML response."""
    values: dict[str, Any] = {
        # every page carries the token that its POST requests must send (see api/writes.py)
        "csrf_token": getattr(request.app.state, "csrf_token", ""),
        "imports_enabled": getattr(request.app.state, "imports_enabled", False),
        **(context or {}),
    }
    return TEMPLATES.TemplateResponse(request, name, values, status_code=status)


def render_error(request: Request, status: int, message: str) -> Response:
    return render(request, "error.html", {"status": status, "message": message}, status=status)


# ------------------------------------------------------------------------------- diff rows


@dataclass(frozen=True, slots=True)
class DiffRow:
    """One displayed line of a text diff. ``mark`` is ``" "``, ``"+"`` or ``"-"``."""

    mark: str
    text: str
    depth: int = 0
    old_no: str = ""
    new_no: str = ""
    gap: bool = False
    """A placeholder for skipped unchanged lines."""

    @property
    def css(self) -> str:
        return {"+": "add", "-": "del"}.get(self.mark, "ctx")


def _number(lines: Lines | None, index: int) -> str:
    return "" if lines is None else str(min(lines[0] + index, lines[1]))


def config_rows(diff: ConfigDiff) -> tuple[list[DiffRow], bool]:
    """Flatten a hierarchical diff into rows (parents as context); ``True`` if truncated."""
    marks = {"context": " ", "added": "+", "removed": "-"}
    rows: list[DiffRow] = []
    stack: list[tuple[DiffNode, int]] = [(n, 0) for n in reversed(diff.nodes)]
    while stack:
        node, depth = stack.pop()
        for index, line in enumerate(node.text.split("\n")):
            if len(rows) >= MAX_DIFF_ROWS:
                return rows, True
            rows.append(
                DiffRow(
                    marks[node.status],
                    line,
                    depth,
                    _number(node.old_lines, index),
                    _number(node.new_lines, index),
                )
            )
        stack.extend((child, depth + 1) for child in reversed(node.children))
    return rows, False


def line_rows(diff: LineDiff, *, context: int = 3) -> tuple[list[DiffRow], bool]:
    """Rows of a plain line diff with ``context`` unchanged lines around each change."""
    keep = [False] * len(diff.rows)
    for index, (mark, _text) in enumerate(diff.rows):
        if mark != " ":
            for near in range(max(0, index - context), min(len(keep), index + context + 1)):
                keep[near] = True
    changes = iter(diff.changes)
    rows: list[DiffRow] = []
    skipping = False
    for index, (mark, text) in enumerate(diff.rows):
        change = next(changes) if mark != " " else None
        if keep[index]:
            if len(rows) >= MAX_DIFF_ROWS:
                return rows, True
            old_no = "" if change is None or change.old_line is None else str(change.old_line)
            new_no = "" if change is None or change.new_line is None else str(change.new_line)
            rows.append(DiffRow(mark, text, 0, old_no, new_no))
            skipping = False
        elif not skipping:
            rows.append(DiffRow(" ", "", gap=True))
            skipping = True
    return rows, False
