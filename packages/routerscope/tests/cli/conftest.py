"""Fixtures for the CLI tests: a runner bound to a throwaway database, and git helpers.

Sibling imports do not work in importlib mode, so the small git helper is copied here.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from routerscope.cli import app
from typer.testing import CliRunner, Result

DATA = Path(__file__).resolve().parents[1] / "data" / "importers"
GIT = shutil.which("git")
MTIME_1 = 1_767_700_000  # 2026-01-06 11:46:40 UTC
MTIME_2 = MTIME_1 + 86_400


@dataclass
class Cli:
    runner: CliRunner
    db: Path

    def __call__(
        self,
        *args: str,
        input: str | bytes | None = None,
        db: bool = True,
        env: dict[str, str | None] | None = None,
    ) -> Result:
        argv = ["--db", str(self.db), *args] if db else list(args)
        return self.runner.invoke(app, argv, input=input, env=env)

    def json(self, *args: str, **kw: Any) -> Any:
        result = self(*args, "--json", **kw)
        assert result.exit_code in (0, 1), result.stderr
        return json.loads(result.stdout)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("NO_COLOR", "FORCE_COLOR", "ROUTERSCOPE_DB"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def rs(tmp_path: Path) -> Cli:
    return Cli(CliRunner(), tmp_path / "data" / "rs.db")


@pytest.fixture
def stage(tmp_path: Path) -> Callable[..., Path]:
    """Copy a data file (or write text) into tmp_path with a chosen modification time."""

    def _stage(
        name: str, text: str | None = None, *, mtime: int = MTIME_1, as_name: str = ""
    ) -> Path:
        target = tmp_path / "in" / (as_name or name)
        target.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            target.write_bytes((DATA / name).read_bytes())
        else:
            target.write_bytes(text.encode("utf-8"))
        os.utime(target, (mtime, mtime))
        return target

    return _stage


class Repo:
    """A throwaway git repository with explicit commit dates."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args: str, when: str | None = None) -> str:
        assert GIT is not None
        env = {
            **os.environ,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        if when:
            env["GIT_AUTHOR_DATE"] = when
            env["GIT_COMMITTER_DATE"] = when
        done = subprocess.run(
            [GIT, "-C", str(self.path), *args],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return done.stdout.strip()

    def write(self, rel: str, text: str) -> None:
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))

    def commit(self, when: str) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change", when=when)


@pytest.fixture
def make_repo(tmp_path: Path) -> Callable[[str], Repo]:
    if GIT is None:
        pytest.skip("git is not installed")

    def factory(name: str = "repo") -> Repo:
        return Repo(tmp_path / name)

    return factory


def _config(host: str, revision: int) -> str:
    """A tiny synthetic IOS-style config (documentation addresses only)."""
    return (
        f"hostname {host}\n!\ninterface GigabitEthernet0/0\n"
        f" description rev{revision}\n ip address 192.0.2.{revision + 1} 255.255.255.0\n"
        f"!\nrouter bgp 64496\n neighbor 192.0.2.{revision + 9} remote-as 64497\n!\nend\n"
    )


@pytest.fixture
def cfg() -> Callable[[str, int], str]:
    return _config


@pytest.fixture
def populated(rs: Cli, stage: Callable[..., Path], cfg: Callable[[str, int], str]) -> Cli:
    """R1 (VRP session log, two versions), PE1 (IOS config, two versions), PE2 (one)."""
    log = (DATA / "securecrt.log").read_text(encoding="utf-8")
    later = log.replace("2026-01-05", "2026-01-06").replace("Established       12", "Idle")
    for name, text, mtime in (
        ("securecrt.log", None, MTIME_1),
        ("securecrt2.log", later, MTIME_2),
        ("pe1-v1.cfg", cfg("PE1", 1), MTIME_1),
        ("pe1-v2.cfg", cfg("PE1", 2), MTIME_2),
        ("pe2.cfg", cfg("PE2", 5), MTIME_1),
    ):
        extra = ["--vendor", "ios"] if name.endswith(".cfg") else ["--tz", "UTC"]
        result = rs("import", str(stage(name, text, mtime=mtime)), *extra)
        assert result.exit_code == 0, result.stderr
    return rs
