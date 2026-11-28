from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

Stage = Callable[..., Path]


def test_import_session_log(rs: Any, stage: Stage) -> None:
    result = rs("import", str(stage("securecrt.log")))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.strip() == "stored: 4  parsed: 3  errors: 0"


def test_import_json_shape(rs: Any, stage: Stage) -> None:
    data = rs.json("import", str(stage("securecrt.log")))
    assert set(data) == {"stored", "parsed", "errors", "skipped", "sources"}
    assert data["stored"] == 4 and data["errors"] == 0
    (source,) = data["sources"]
    assert set(source) == {"source", "stored", "parsed", "errors", "skipped"}


def test_import_never_prints_content(rs: Any, stage: Stage) -> None:
    result = rs("import", str(stage("securecrt.log")))
    assert "Huawei" not in result.stdout + result.stderr


def test_import_config_file_uses_mtime_and_declared_hostname(rs: Any, stage: Stage) -> None:
    rs("import", str(stage("running-config.cfg")))
    (device,) = rs.json("devices")["devices"]
    assert device["hostname"] == "PE1"
    assert device["first_seen"].startswith("2026-01-06T11:46:40")


def test_forced_format_tz_vendor_hostname(rs: Any, stage: Stage) -> None:
    path = stage("plain.log")
    result = rs("import", str(path), "--format", "plain", "--tz", "+02:00", "--vendor", "ios")
    assert result.exit_code == 0, result.stderr
    result = rs("import", str(path), "--hostname", "forced1", "--vendor", "cisco_ios")
    assert result.exit_code == 0
    assert "forced1" in [d["hostname"] for d in rs.json("devices")["devices"]]


def test_unknown_format_vendor_and_tz_are_exit_2(rs: Any, stage: Stage) -> None:
    path = str(stage("securecrt.log"))
    bad_format = rs("import", path, "--format", "nope")
    assert bad_format.exit_code == 2 and "--format" in bad_format.stderr
    bad_vendor = rs("import", path, "--vendor", "nope")
    assert bad_vendor.exit_code == 2 and "unknown vendor" in bad_vendor.stderr
    assert rs("import", path, "--tz", "Not/AZone").exit_code == 2


def test_usage_errors(rs: Any, stage: Stage, tmp_path: Path) -> None:
    path = str(stage("securecrt.log"))
    assert rs("import").exit_code == 2
    assert rs("import", path, "--since", "7d").exit_code == 2
    assert rs("import", path, "--model-file", path).exit_code == 2
    assert rs("import", path, "--command", "x", "--kind", "config").exit_code == 2
    assert rs("import", "--oxidized", str(tmp_path), "--rancid", str(tmp_path)).exit_code == 2
    assert rs("import", path, "--kind", "weird").exit_code == 2


def test_missing_file_is_an_error_exit_1(rs: Any, tmp_path: Path) -> None:
    result = rs("import", str(tmp_path / "nope.log"))
    assert result.exit_code == 1
    assert "no such file" in result.stderr
    assert "stored: 0" in result.stdout


def test_unrecognised_file_is_an_error(rs: Any, stage: Stage) -> None:
    result = rs("import", str(stage("notes.txt", "just some notes\nnothing here\n")))
    assert result.exit_code == 1
    assert "neither a terminal log" in result.stderr


def test_kind_output_with_command(rs: Any, stage: Stage) -> None:
    path = stage("out.txt", "Interface  Status\nGi0/0  up\n")
    result = rs(
        "import",
        str(path),
        "--kind",
        "output",
        "--command",
        "show ip interface brief",
        "--hostname",
        "r9",
    )
    assert result.exit_code == 0, result.stderr
    (version,) = rs.json("history", "--device", "r9")["versions"]
    assert version["kind"] == "command_output"
    assert version["command"] == "show ip interface brief"
    assert version["source"]["kind"] == "file"


def test_forced_session_kind(rs: Any, stage: Stage) -> None:
    assert rs("import", str(stage("securecrt.log")), "--kind", "session").exit_code == 0


def test_directory_is_walked_and_skips_hidden_binary_and_unknown(
    rs: Any, stage: Stage, tmp_path: Path
) -> None:
    stage("securecrt.log", as_name="logs/a/securecrt.log")
    stage("running-config.cfg", as_name="logs/b/running-config.cfg")
    stage("x", "just notes\n", as_name="logs/notes.txt")
    stage("x", "hostname hidden\ninterface Gi0/0\n!\n", as_name="logs/.hidden.cfg")
    stage("x", "hostname inhidden\ninterface Gi0/0\n!\n", as_name="logs/.git/c.cfg")
    (tmp_path / "in" / "logs" / "blob.bin").write_bytes(b"\x00\x01\x02" * 100)
    result = rs("import", str(tmp_path / "in" / "logs"))
    assert result.exit_code == 0, result.stderr
    assert "skipped: 2" in result.stdout
    assert "binary file" in result.stderr
    names = [d["hostname"] for d in rs.json("devices")["devices"]]
    assert names == ["PE1", "R1"]


def test_empty_directory_is_an_error(rs: Any, tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    assert rs("import", str(tmp_path / "empty")).exit_code == 1


def test_utf16_file_in_a_directory_is_not_binary(rs: Any, tmp_path: Path) -> None:
    folder = tmp_path / "u16"
    folder.mkdir()
    text = "hostname u16host\ninterface Gi0/0\n!\nrouter bgp 64496\n"
    (folder / "c.cfg").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    result = rs("import", str(folder))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 1")


def test_stdin_paste_config(rs: Any) -> None:
    result = rs("import", "-", input="hostname paste1\ninterface Gi0/0\n!\nrouter bgp 64496\n")
    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith("stored: 1")
    assert [d["hostname"] for d in rs.json("devices")["devices"]] == ["paste1"]


def test_stdin_session_and_options(rs: Any) -> None:
    text = "R1#show version\nCisco IOS Software, Version 15.2\nR1#\n"
    result = rs("import", "-", input=text)
    assert result.exit_code == 0, result.stderr
    assert "R1" in [d["hostname"] for d in rs.json("devices")["devices"]]
    assert rs("import", "-", "--hostname", "other", "--vendor", "ios", input=text).exit_code == 0


def test_stdin_empty_is_an_error(rs: Any) -> None:
    result = rs("import", "-", input="   \n")
    assert result.exit_code == 1
    assert "empty" in result.stderr


def test_stdin_cp1252_bytes_do_not_crash(rs: Any) -> None:
    data = "hostname r1\n! café\ninterface Gi0/0\n!\n".encode("cp1252")
    assert rs("import", "-", input=data).exit_code == 0


def test_stdin_that_is_neither_prompts_nor_config(rs: Any) -> None:
    result = rs("import", "-", input="some random words\nonly\n")
    assert result.exit_code == 1
    assert "cannot tell" in result.stderr


def test_watch_once(rs: Any, tmp_path: Path) -> None:
    folder = tmp_path / "drop"
    folder.mkdir()
    (folder / "r.cfg").write_text("hostname w1\ninterface Gi0/0\n!\nrouter bgp 64496\n")
    result = rs("watch", str(folder), "--once")
    assert result.exit_code == 0, result.stderr
    assert "stored: 1" in result.stdout
    assert rs("watch", str(folder), "--once", "--json").stdout.strip() == ""  # already imported
    (folder / "s.cfg").write_text("hostname w2\ninterface Gi0/0\n!\nrouter bgp 64496\n")
    out = rs("watch", str(folder), "--once", "--json")
    assert json.loads(out.stdout)["stored"] == 1


def test_watch_stops_cleanly(rs: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.capture.importers import DropFolder

    folder = tmp_path / "drop"
    folder.mkdir()
    calls: list[float] = []
    monkeypatch.setattr(
        DropFolder, "watch", lambda self, cb, interval=2.0, stop_event=None: calls.append(interval)
    )
    result = rs("watch", str(folder), "--interval", "0.5")
    assert result.exit_code == 0
    assert calls == [0.5]
    assert "stopped" in result.stderr


def test_watch_needs_a_folder(rs: Any, tmp_path: Path) -> None:
    assert rs("watch", str(tmp_path / "missing")).exit_code == 2


def test_watch_reports_plugin_errors_but_continues(
    rs: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from routerscope.services import ingest as ingest_module

    folder = tmp_path / "drop"
    folder.mkdir()
    (folder / "r.cfg").write_text("hostname w1\ninterface Gi0/0\n!\nrouter bgp 64496\n")
    real = ingest_module.ingest

    def failing(store: Any, items: Any, **kw: Any) -> Any:
        report = real(store, items, **kw)
        report.errors.append("item 1: plugin x failed: ValueError")
        return report

    monkeypatch.setattr("routerscope.cli._import.ingest", failing)
    result = rs("watch", str(folder), "--once")
    assert result.exit_code == 0
    assert "plugin x failed" in result.stderr


def test_every_golden_config_imports_with_vendor_and_hostname(rs: Any, tmp_path: Path) -> None:
    configs = Path(__file__).resolve().parents[1] / "data" / "configs"
    folder = tmp_path / "golden"
    folder.mkdir()
    for path in configs.glob("*/*.cfg"):
        shutil.copy(path, folder / f"{path.parent.name}-{path.name}")
    result = rs("import", str(folder))
    assert result.exit_code == 0, result.stderr
    assert "skipped" not in result.stderr
    devices = rs.json("devices")["devices"]
    assert all(d["hostname"] and d["vendor"] for d in devices), devices
    assert sum(d["snapshots"] for d in devices) == len(list(configs.glob("*/*.cfg")))
