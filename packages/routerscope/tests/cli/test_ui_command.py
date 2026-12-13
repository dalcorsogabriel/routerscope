from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from routerscope.cli import app


def test_ui_starts_from_an_empty_database_on_a_first_run(
    rs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr("routerscope.ui.server.serve", lambda path, **kw: seen.update(kw))
    assert not rs.db.exists()
    result = rs("ui", "--no-browser")
    assert result.exit_code == 0, result.stderr
    assert seen["create"] is True  # serve() creates the file, the browser imports into it


def test_ui_refuses_a_directory_as_database(rs: Any, tmp_path: Path) -> None:
    result = rs.runner.invoke(app, ["--db", str(tmp_path), "ui"])
    assert result.exit_code == 2
    # Typer may reject it itself (a rich, wrapped and colored usage box) before the command runs
    plain = re.sub(r"\x1b\[[0-9;]*m|[\u2500-\u257f]|\s+", "", result.stderr)
    assert "isadirectory" in plain


def test_ui_refuses_non_loopback_hosts(rs: Any) -> None:
    assert rs(
        "import", "-", "--kind", "config", input="hostname R1\ninterface Gi0/1\n"
    ).exit_code in (0, 1)
    result = rs("ui", "--no-browser", "--host", "0.0.0.0")
    assert result.exit_code == 2
    assert "refusing to listen" in result.stderr


def test_ui_passes_options_to_serve(rs: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    rs("import", "-", "--kind", "config", input="hostname R1\ninterface Gi0/1\n")
    seen: dict[str, Any] = {}

    def fake_serve(path: Path, **kw: Any) -> None:
        seen.update(kw, path=Path(path))

    monkeypatch.setattr("routerscope.ui.server.serve", fake_serve)
    result = rs("ui", "--port", "9123", "--no-browser")
    assert result.exit_code == 0, result.stderr
    assert seen == {
        "path": rs.db,
        "host": "127.0.0.1",
        "port": 9123,
        "open_browser": False,
        "allow_remote": False,
        "create": True,
    }


def test_ui_reports_a_busy_port(rs: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    rs("import", "-", "--kind", "config", input="hostname R1\ninterface Gi0/1\n")

    def busy(path: Path, **kw: Any) -> None:
        raise OSError(98, "Address already in use")

    monkeypatch.setattr("routerscope.ui.server.serve", busy)
    result = rs("ui", "--no-browser")
    assert result.exit_code == 2
    assert "cannot listen on 127.0.0.1:8765" in result.stderr
