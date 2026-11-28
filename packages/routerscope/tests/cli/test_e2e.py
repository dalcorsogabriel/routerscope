"""End to end flows, git importers and the always-on redaction."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

# Clearly fake test values (never real credentials).
FAKE_HASH = "0822455D0A16"
FAKE_LINE = f"username admin password 7 {FAKE_HASH}"


def test_session_log_end_to_end(rs: Any, stage: Callable[..., Path]) -> None:
    """import -> search -> show -> import a second version -> diff, on a bundled session log."""
    log = (Path(__file__).resolve().parents[1] / "data" / "importers" / "securecrt.log").read_text(
        encoding="utf-8"
    )
    first = rs("import", str(stage("securecrt.log", mtime=1_767_700_000)), "--tz", "UTC")
    assert first.stdout.strip() == "stored: 4  parsed: 3  errors: 0"

    hits = rs.json("search", "64497", 'cmd:"display bgp"')["hits"]
    assert len(hits) == 1 and hits[0]["hostname"] == "R1" and hits[0]["vendor"] == "huawei_vrp"
    assert hits[0]["captured_at"] == "2026-01-05T10:22:11+00:00"

    shown = rs("show", hits[0]["snapshot_id"][:8])
    assert "Established" in shown.stdout and shown.stdout.count("\n") == 4

    second_text = log.replace("2026-01-05", "2026-01-06").replace("Established       12", "Active")
    rs("import", str(stage("v2.log", second_text, mtime=1_767_786_400)), "--tz", "UTC")
    diff = rs("diff", "--device", "R1", "--command", "display bgp peer", "--text-only")
    assert diff.exit_code == 1
    assert "-" in diff.stdout and "Active" in diff.stdout and "Established" in diff.stdout
    timeline = rs("changes", "--device", "R1", "--command", "display bgp peer")
    assert timeline.stdout.count("\n") == 1
    devices = rs.json("devices")["devices"]
    assert [(d["hostname"], d["vendor"]) for d in devices] == [("R1", "huawei_vrp")]


def test_session_log_timestamps_follow_the_tz_option(rs: Any, stage: Callable[..., Path]) -> None:
    path = stage("securecrt.log")
    rs("import", str(path), "--tz", "+02:00")
    first = rs.json("history", "--device", "R1", "--kind", "session")["versions"][0]
    assert first["captured_at"] == "2026-01-05T08:22:01+00:00"
    utc_db = rs.db.with_name("utc.db")
    rs("--db", str(utc_db), "import", str(path), "--tz", "UTC", db=False)
    other = rs("--db", str(utc_db), "history", "--device", "R1", "--json", db=False)
    assert json.loads(other.stdout)["versions"][0]["captured_at"] == "2026-01-05T10:22:01+00:00"


# -- redaction is always on ------------------------------------------------------------------


def test_secrets_are_redacted_everywhere(rs: Any) -> None:
    text = f"hostname sec1\ninterface Gi0/0\n!\n{FAKE_LINE}\nrouter bgp 64496\n"
    result = rs("import", "-", input=text)
    assert result.exit_code == 0, result.stderr
    outputs = [
        rs("show", "--device", "sec1"),
        rs("show", "--device", "sec1", "--json"),
        rs("search", "username"),
        rs("search", "username", "--json"),
        rs("search", "username", "--context", "2"),
        rs("history", "--device", "sec1", "--json"),
        rs("devices", "--json"),
    ]
    for out in outputs:
        assert FAKE_HASH not in out.stdout + out.stderr
    assert "<redacted>" in outputs[0].stdout
    assert FAKE_HASH.lower() not in rs.db.read_bytes().decode("latin-1").lower()


def test_secrets_in_session_logs_are_redacted(rs: Any, tmp_path: Path) -> None:
    log = tmp_path / "s.log"
    log.write_text(
        f"R9#show running-config\nhostname R9\n{FAKE_LINE}\nend\nR9#\n", encoding="utf-8"
    )
    rs("import", str(log))
    for args in (("search", "username", "--history"), ("show", "--device", "R9")):
        out = rs(*args)
        assert FAKE_HASH not in out.stdout
    stored = b"".join(
        f.read_bytes() for f in rs.db.parent.iterdir() if f.name.startswith(rs.db.name)
    )
    assert FAKE_HASH.encode() not in stored


def test_there_is_no_option_to_disable_redaction(rs: Any) -> None:
    for command in ("import", "search", "show"):
        help_text = rs(command, "--help").stdout.lower()
        assert "redact" not in help_text.replace("redacted", "")
    assert rs("import", "-", "--no-redact", input="x").exit_code == 2


# -- git importers ---------------------------------------------------------------------------


def test_import_oxidized_repo(rs: Any, make_repo: Any, cfg: Any) -> None:
    repo = make_repo("oxi")
    repo.write("edge-1", cfg("edge-1", 1))
    repo.write("core-1", cfg("core-1", 1))
    repo.commit("2026-03-01T08:00:00+00:00")
    repo.write("edge-1", cfg("edge-1", 2))
    repo.commit("2026-03-02T08:00:00+00:00")
    result = rs("import", "--oxidized", str(repo.path))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 3")
    history = rs.json("history", "--device", "edge-1")["versions"]
    assert [v["captured_at"] for v in history] == [
        "2026-03-01T08:00:00+00:00",
        "2026-03-02T08:00:00+00:00",
    ]
    assert history[0]["source"]["kind"] == "oxidized" and history[0]["source"]["git_commit"]
    assert rs("diff", "--device", "edge-1", "--text-only").exit_code == 1


def test_import_oxidized_options(rs: Any, make_repo: Any, cfg: Any, tmp_path: Path) -> None:
    repo = make_repo("oxi")
    repo.write("r1", cfg("r1", 1))
    repo.commit("2026-03-01T08:00:00+00:00")
    repo.write("r1", cfg("r1", 2))
    repo.commit("2026-03-10T08:00:00+00:00")
    models = tmp_path / "router.db"
    models.write_text("r1:ios\n", encoding="utf-8")
    result = rs(
        "import",
        "--oxidized",
        str(repo.path),
        "--model-file",
        str(models),
        "--since",
        "2026-03-05",
        "--until",
        "2026-03-31",
    )
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 1")
    (device,) = rs.json("devices")["devices"]
    assert device["vendor"] == "cisco_ios"
    forced = rs("import", "--oxidized", str(repo.path), "--vendor", "ios")
    assert forced.exit_code == 0


def test_import_oxidized_group_layout(rs: Any, make_repo: Any, cfg: Any) -> None:
    core = make_repo("groups/core")
    core.write("c1", cfg("c1", 1))
    core.commit("2026-03-01T00:00:00+00:00")
    edge = make_repo("groups/edge")
    edge.write("e1", cfg("e1", 1))
    edge.commit("2026-03-01T00:00:00+00:00")
    result = rs("import", "--oxidized", str(core.path.parent), "--layout", "group")
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 2")


def test_import_oxidized_errors(rs: Any, tmp_path: Path) -> None:
    result = rs("import", "--oxidized", str(tmp_path / "missing"))
    assert result.exit_code == 1 and "error:" in result.stderr
    (tmp_path / "plain").mkdir()
    grouped = rs("import", "--oxidized", str(tmp_path / "plain"), "--layout", "group")
    assert grouped.exit_code == 1 and "no group repositories" in grouped.stderr


def test_import_rancid_repo(rs: Any, make_repo: Any, cfg: Any) -> None:
    repo = make_repo("rancid-core")
    repo.write("router.db", "r1;cisco;up\n")
    repo.write("configs/r1", "!RANCID-CONTENT-TYPE: cisco\n!\n" + cfg("r1", 1))
    repo.commit("2026-05-01T12:00:00+00:00")
    repo.write("configs/r1", "!RANCID-CONTENT-TYPE: cisco\n!\n" + cfg("r1", 2))
    repo.commit("2026-05-02T12:00:00+00:00")
    result = rs("import", "--rancid", str(repo.path))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 2")
    (device,) = rs.json("devices")["devices"]
    assert device["hostname"] == "r1" and device["vendor"] == "cisco_ios"
    since = rs("import", "--rancid", str(repo.path), "--since", "2026-05-02")
    assert since.exit_code == 0


def test_import_rancid_errors(rs: Any, tmp_path: Path) -> None:
    (tmp_path / "nothing").mkdir()
    result = rs("import", "--rancid", str(tmp_path / "nothing"))
    assert result.exit_code == 1 and "router.db" in result.stderr
    assert result.stdout.startswith("stored: 0")
    data = rs("import", "--rancid", str(tmp_path / "nothing"), "--json")
    assert json.loads(data.stdout)["errors"] == 1
