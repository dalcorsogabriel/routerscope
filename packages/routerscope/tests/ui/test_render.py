"""Template helpers: highlighting, value formatting, diff rows."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from routerscope.services.diff import diff_config, diff_lines
from routerscope.services.search import Span
from routerscope.ui import templates as t


def test_highlight_escapes_and_wraps() -> None:
    html = t.highlight("a<b>&c", [Span(1, 4, "text")])
    assert str(html) == 'a<mark class="m-text">&lt;b&gt;</mark>&amp;c'


def test_highlight_handles_odd_spans() -> None:
    assert str(t.highlight("<x>", None)) == "&lt;x&gt;"
    assert str(t.highlight("abc", [Span(5, 9, "text")])) == "abc"  # out of range: ignored
    assert str(t.highlight("abc", [Span(0, 99, "ip")])) == '<mark class="m-ip">abc</mark>'
    # a hostile span kind cannot break out of the attribute
    html = str(t.highlight("abc", [Span(0, 1, 'x"><script>')]))
    assert "<script>" not in html


def test_highlight_uses_code_point_offsets() -> None:
    text = "café \U0001f600 ip 192.0.2.1"
    start = text.index("192")
    assert str(t.highlight(text, [Span(start, len(text), "ip")])).endswith(
        '<mark class="m-ip">192.0.2.1</mark>'
    )


def test_show_values() -> None:
    assert t.show(None) == "-"
    assert t.show("x") == "x"
    assert t.show(5) == "5"
    assert t.show(["b", "a"]) == '["b", "a"]'
    assert t.show({"b": 1, "a": 2}) == '{"a": 2, "b": 1}'


def test_fmt_time_is_utc() -> None:
    assert t.fmt_time(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02 03:04:05Z"


def test_line_rows_collapse_unchanged_runs() -> None:
    old = "\n".join(f"line {n}" for n in range(1, 41))
    new = old.replace("line 20", "LINE 20")
    rows, truncated = t.line_rows(diff_lines(old, new))
    assert not truncated
    assert [r.gap for r in rows].count(True) == 2  # before and after the change
    changed = [r for r in rows if r.mark in "+-"]
    assert [(r.mark, r.old_no, r.new_no) for r in changed] == [("-", "20", ""), ("+", "", "20")]


def test_rows_are_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(t, "MAX_DIFF_ROWS", 5)
    old = "\n".join(f"a {n}" for n in range(30))
    new = "\n".join(f"b {n}" for n in range(30))
    rows, truncated = t.line_rows(diff_lines(old, new))
    assert truncated and len(rows) == 5
    cfg_rows, cfg_truncated = t.config_rows(
        diff_config("hostname R1\n" + old + "\n", "hostname R1\n" + new + "\n", "cisco_ios")
    )
    assert cfg_truncated and len(cfg_rows) == 5


def test_config_rows_have_parents_and_numbers() -> None:
    old = "hostname R1\ninterface Gi0/0\n description a\n"
    new = "hostname R1\ninterface Gi0/0\n description b\n"
    rows, truncated = t.config_rows(diff_config(old, new, "cisco_ios"))
    assert not truncated
    assert [(r.mark, r.text, r.depth) for r in rows] == [
        (" ", "interface Gi0/0", 0),
        ("-", "description a", 1),
        ("+", "description b", 1),
    ]
    assert rows[1].old_no == "3" and rows[2].new_no == "3"
