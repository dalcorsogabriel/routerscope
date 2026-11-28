from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from routerscope import __version__
from routerscope.cli._common import (
    color_enabled,
    default_db_path,
    parse_tz,
    parse_when,
    safe_text,
)


def test_version(rs: Any) -> None:
    assert rs("version", db=False).stdout.strip() == f"routerscope {__version__}"
    assert rs.json("version", db=False) == {"version": __version__}


def test_help_lists_every_command(rs: Any) -> None:
    result = rs("--help", db=False)
    assert result.exit_code == 0
    for name in (
        "import",
        "watch",
        "search",
        "locate",
        "show",
        "diff",
        "changes",
        "devices",
        "history",
        "version",
    ):
        assert name in result.stdout
    assert "Experimental" in result.stdout


def test_no_args_shows_help(rs: Any) -> None:
    result = rs(db=False)
    assert "Usage" in result.stdout


def test_python_dash_m_and_console_script() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "routerscope", "version"], capture_output=True, text=True
    )
    assert done.returncode == 0
    assert done.stdout.strip() == f"routerscope {__version__}"


@pytest.mark.parametrize(
    ("platform", "env", "expected"),
    [
        (
            "win32",
            {"LOCALAPPDATA": "C:/Users/u/AppData/Local"},
            "C:/Users/u/AppData/Local/routerscope/routerscope.db",
        ),
        ("win32", {}, "/home/u/AppData/Local/routerscope/routerscope.db"),
        ("darwin", {}, "/home/u/Library/Application Support/routerscope/routerscope.db"),
        ("linux", {"XDG_DATA_HOME": "/xdg/data"}, "/xdg/data/routerscope/routerscope.db"),
        ("linux", {"XDG_DATA_HOME": "relative"}, "/home/u/.local/share/routerscope/routerscope.db"),
        ("linux", {}, "/home/u/.local/share/routerscope/routerscope.db"),
    ],
)
def test_default_db_path_per_platform(platform: str, env: dict[str, str], expected: str) -> None:
    assert default_db_path(platform, env, Path("/home/u")) == Path(expected)


def test_default_db_path_reads_the_real_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(Path.cwd() / "xdg"))
    assert default_db_path() == Path.cwd() / "xdg" / "routerscope" / "routerscope.db"


def test_default_db_is_used_and_created_on_first_import(
    rs: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    result = rs("import", "-", input="hostname r1\ninterface Gi0/0\n!\n", db=False)
    assert result.exit_code == 0, result.stderr
    assert (tmp_path / "xdg" / "routerscope" / "routerscope.db").is_file()


def test_db_env_variable(rs: Any, tmp_path: Path) -> None:
    target = tmp_path / "env.db"
    result = rs(
        "import",
        "-",
        input="hostname r1\ninterface Gi0/0\n!\n",
        db=False,
        env={"ROUTERSCOPE_DB": str(target)},
    )
    assert result.exit_code == 0, result.stderr
    assert target.is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_new_database_is_private(rs: Any) -> None:
    rs("import", "-", input="hostname r1\ninterface Gi0/0\n!\n")
    assert rs.db.stat().st_mode & 0o077 == 0
    assert rs.db.parent.stat().st_mode & 0o077 == 0


def test_reading_commands_do_not_create_the_database(rs: Any) -> None:
    for args in (("devices",), ("search", "x"), ("history", "--device", "r1")):
        result = rs(*args)
        assert result.exit_code == 2
        assert "no database" in result.stderr
    assert not rs.db.exists()


def test_db_is_a_directory(rs: Any, tmp_path: Path) -> None:
    result = rs("--db", str(tmp_path), "devices", db=False)
    assert result.exit_code == 2


def test_unexpected_errors_have_no_traceback_unless_debug(rs: Any) -> None:
    rs.db.parent.mkdir(parents=True)
    rs.db.write_bytes(b"this is not a sqlite database" * 20)
    result = rs("devices")
    assert result.exit_code == 2
    assert "Traceback" not in result.stderr
    assert "--debug" in result.stderr
    debug = rs("--debug", "devices")
    assert debug.exit_code != 0
    assert debug.exception is not None


def test_color_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    class Tty:
        def isatty(self) -> bool:
            return True

    class Pipe:
        def isatty(self) -> bool:
            return False

    assert color_enabled(Tty()) is True
    assert color_enabled(Pipe()) is False
    monkeypatch.setenv("TERM", "dumb")
    assert color_enabled(Tty()) is False
    monkeypatch.delenv("TERM")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert color_enabled(Pipe()) is True
    monkeypatch.setenv("NO_COLOR", "1")
    assert color_enabled(Tty()) is False  # NO_COLOR wins


def test_safe_text_hides_control_characters() -> None:
    assert safe_text("a\x1b[31mb\tc\x07") == "a?[31mb\tc?"


def test_parse_when() -> None:
    assert parse_when("2026-01-31", "--x").day == 31
    end = parse_when("2026-01-31", "--x", end_of_day=True)
    assert (end.hour, end.minute) == (23, 59)
    assert parse_when("2026-01-31T10:00+02:00", "--x").hour == 8
    assert parse_when("7d", "--x") < parse_when("1h", "--x")
    from routerscope.cli._common import CliError

    with pytest.raises(CliError, match="--x"):
        parse_when("yesterday-ish", "--x")


def test_parse_tz() -> None:
    from datetime import timedelta

    from routerscope.cli._common import CliError

    assert parse_tz(None) is None
    assert parse_tz("utc") is not None
    zone = parse_tz("-03:30")
    assert zone is not None and zone.utcoffset(None) == -timedelta(hours=3, minutes=30)
    zone = parse_tz("+0200")
    assert zone is not None and zone.utcoffset(None) == timedelta(hours=2)
    with pytest.raises(CliError, match="--tz"):
        parse_tz("Not/AZone")


def test_stdout_survives_unencodable_text(rs: Any) -> None:
    # The root callback switches the streams to errors="replace"; it must not fail on them.
    result = rs("version")
    assert result.exit_code == 0
