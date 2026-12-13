"""The desktop launcher: ports, single instance, database creation, readiness, message boxes."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from routerscope import app


class _Handler(BaseHTTPRequestHandler):
    body = b"<html><head><title>Search - routerscope</title></head></html>"
    status = 200

    def do_GET(self) -> None:
        self.send_response(self.status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args: Any) -> None:
        pass


@contextmanager
def fake_server(body: bytes | None = None, status: int = 200) -> Iterator[int]:
    handler = type("H", (_Handler,), {"status": status})
    if body is not None:
        handler.body = body
    server = HTTPServer((app.HOST, 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


def free_port() -> int:
    with closing(socket.socket()) as sock:
        sock.bind((app.HOST, 0))
        return int(sock.getsockname()[1])


# -- ports -------------------------------------------------------------------------------------


def test_pick_port_prefers_the_requested_port() -> None:
    port = free_port()
    assert app.pick_port(port) == port


def test_pick_port_skips_a_busy_port() -> None:
    with closing(socket.socket()) as busy:
        busy.bind((app.HOST, 0))
        taken = int(busy.getsockname()[1])
        picked = app.pick_port(taken)
    assert picked != taken
    assert taken < picked < taken + 50


def test_pick_port_zero_asks_the_os() -> None:
    assert 0 < app.pick_port(0) < 65536


def test_pick_port_gives_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app, "_can_bind", lambda port, host=app.HOST: False)
    with pytest.raises(app.AppError, match="no free port"):
        app.pick_port(9000, tries=3)


# -- identification and readiness --------------------------------------------------------------


def test_is_routerscope_recognises_the_ui_title() -> None:
    with fake_server() as port:
        assert app.is_routerscope(port)


def test_is_routerscope_rejects_other_servers_and_errors() -> None:
    with fake_server(b"<html><title>Other</title></html>") as port:
        assert not app.is_routerscope(port)
    with fake_server(status=500) as port:
        assert not app.is_routerscope(port)
    assert not app.is_routerscope(free_port())


def test_wait_ready_returns_when_the_server_answers() -> None:
    with fake_server() as port:
        assert app.wait_ready(port, timeout=5)


def test_wait_ready_times_out() -> None:
    start = time.monotonic()
    assert not app.wait_ready(free_port(), timeout=0.3, interval=0.05)
    assert time.monotonic() - start < 5


def test_wait_ready_stops_on_event() -> None:
    stop = threading.Event()
    stop.set()
    assert not app.wait_ready(free_port(), timeout=30, stop=stop)


def test_wait_ready_sees_a_server_that_starts_late() -> None:
    port = free_port()
    result: list[bool] = []
    waiter = threading.Thread(target=lambda: result.append(app.wait_ready(port, timeout=10)))
    waiter.start()
    time.sleep(0.3)
    server = HTTPServer((app.HOST, port), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        waiter.join(10)
        assert result == [True]
    finally:
        server.shutdown()
        server.server_close()


# -- lock file / single instance ---------------------------------------------------------------


def test_lock_is_exclusive_and_released(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    assert app.acquire_lock(db, 8765)
    assert not app.acquire_lock(db, 8766)
    assert json.loads(app.lock_path(db).read_text())["port"] == 8765
    app.release_lock(db)
    assert not app.lock_path(db).exists()


def test_release_lock_keeps_a_lock_of_another_process(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    app.lock_path(db).write_text(json.dumps({"port": 1, "pid": os.getpid() + 1}))
    app.release_lock(db)
    assert app.lock_path(db).exists()


def test_find_running_returns_the_port_of_a_live_instance(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    with fake_server() as port:
        assert app.acquire_lock(db, port)
        assert app.find_running(db) == port


def test_find_running_removes_a_stale_lock(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    assert app.acquire_lock(db, free_port())
    assert app.find_running(db, grace=0) is None
    assert not app.lock_path(db).exists()


def test_find_running_ignores_a_port_used_by_something_else(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    with fake_server(b"<title>nginx</title>") as port:
        assert app.acquire_lock(db, port)
        assert app.find_running(db, grace=0) is None


def test_find_running_removes_a_garbage_lock(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    app.lock_path(db).write_text("not json")
    assert app.find_running(db) is None
    assert not app.lock_path(db).exists()


def test_find_running_waits_for_an_instance_that_is_starting(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    port = free_port()
    assert app.acquire_lock(db, port)  # fresh lock, nothing listening yet
    server = HTTPServer((app.HOST, port), _Handler)

    def start_late() -> None:
        time.sleep(0.4)
        server.serve_forever()

    threading.Thread(target=start_late, daemon=True).start()
    try:
        assert app.find_running(db, grace=10) == port
    finally:
        server.shutdown()
        server.server_close()


# -- database ----------------------------------------------------------------------------------


def test_prepare_db_creates_folder_and_file(tmp_path: Path) -> None:
    db = tmp_path / "new" / "folder" / "routerscope.db"
    app.prepare_db(db)
    assert db.is_file()
    assert db.stat().st_size == 0
    app.prepare_db(db)  # idempotent


def test_prepare_db_rejects_a_directory(tmp_path: Path) -> None:
    with pytest.raises(app.AppError, match="directory"):
        app.prepare_db(tmp_path)


def test_empty_created_database_can_be_served(tmp_path: Path) -> None:
    from routerscope.ui.server import build_server

    db = tmp_path / "routerscope.db"
    app.prepare_db(db)
    assert build_server(db, port=free_port()) is not None


# -- main --------------------------------------------------------------------------------------


def test_main_opens_the_running_instance_and_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "x.db"
    opened: list[str] = []
    monkeypatch.setattr(app.webbrowser, "open", lambda url: opened.append(url) or True)
    with fake_server() as port:
        assert app.acquire_lock(db, port)
        assert app.main(["--db", str(db)]) == 0
    assert opened == [f"http://127.0.0.1:{port}/"]
    assert "already running" in capsys.readouterr().out


def test_main_no_browser_does_not_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "x.db"
    opened: list[str] = []
    monkeypatch.setattr(app.webbrowser, "open", lambda url: opened.append(url) or True)
    with fake_server() as port:
        assert app.acquire_lock(db, port)
        assert app.main(["--db", str(db), "--no-browser"]) == 0
    assert opened == []


def test_main_serves_and_opens_the_browser(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "x.db"
    port = free_port()
    opened: list[str] = []
    done = threading.Event()

    def fake_open(url: str) -> bool:
        opened.append(url)
        done.set()
        return True

    monkeypatch.setattr(app.webbrowser, "open", fake_open)
    monkeypatch.setenv("ROUTERSCOPE_NO_DIALOG", "1")
    from routerscope.ui import server as ui_server

    real_build = ui_server.build_server
    built: list[Any] = []

    def build(*a: Any, **kw: Any) -> Any:
        srv = real_build(*a, **kw)
        srv.install_signal_handlers = lambda: None  # not in the main thread
        built.append(srv)
        return srv

    monkeypatch.setattr(ui_server, "build_server", build)
    result: list[int] = []
    thread = threading.Thread(
        target=lambda: result.append(app.main(["--db", str(db), "--port", str(port)]))
    )
    thread.start()
    try:
        assert done.wait(30), "the browser was not opened"
        assert opened == [f"http://127.0.0.1:{port}/"]
        assert app.lock_path(db).exists()
        assert app.is_routerscope(port)
    finally:
        for srv in built:
            srv.should_exit = True
        thread.join(30)
    assert result == [0]
    assert not app.lock_path(db).exists()
    assert db.is_file()


def test_main_reports_startup_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    shown: list[str] = []
    monkeypatch.setattr(app, "show_error", lambda message, *a, **k: shown.append(message) or True)
    monkeypatch.setattr(app, "_dialog_wanted", lambda: True)
    assert app.main(["--db", str(tmp_path), "--no-browser"]) == 2
    assert "directory" in capsys.readouterr().err
    assert len(shown) == 1
    assert "could not start" in shown[0]


def test_main_rejects_a_bad_port() -> None:
    with pytest.raises(SystemExit):
        app.main(["--port", "70000"])


def test_self_check_finds_all_plugins_and_assets(capsys: pytest.CaptureFixture[str]) -> None:
    assert app.main(["--self-check"]) == 0
    out = capsys.readouterr().out
    for vendor in ("cisco_ios", "huawei_vrp", "mikrotik_ros7", "nokia_sros", "ipinfusion_ocnos"):
        assert vendor in out


# -- message boxes -----------------------------------------------------------------------------


def test_show_error_windows_uses_messageboxw(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    import types

    calls: list[tuple[Any, ...]] = []
    user32 = types.SimpleNamespace(MessageBoxW=lambda *a: calls.append(a) or 1)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(user32=user32), raising=False)
    assert app.show_error("boom", "t", platform="win32")
    assert calls == [(None, "boom", "t", 0x10)]


def test_show_error_macos_uses_osascript(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(app.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    assert app.show_error("boom", "t", platform="darwin")
    assert calls[0][0] == "osascript"
    assert calls[0][-2:] == ["boom", "t"]


def test_show_error_linux_prefers_zenity_then_kdialog(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(app.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(
        app.shutil, "which", lambda name: f"/bin/{name}" if name == "zenity" else None
    )
    assert app.show_error("boom", platform="linux")
    assert calls[0][0] == "/bin/zenity"
    monkeypatch.setattr(
        app.shutil, "which", lambda name: f"/bin/{name}" if name == "kdialog" else None
    )
    assert app.show_error("boom", platform="linux")
    assert calls[1][0] == "/bin/kdialog"


def test_show_error_linux_without_a_tool_only_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app.shutil, "which", lambda name: None)
    assert not app.show_error("boom", platform="linux")


def test_show_error_survives_a_failing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(cmd: list[str], **kw: Any) -> None:
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(app.subprocess, "run", boom)
    assert not app.show_error("boom", platform="darwin")


def test_dialog_wanted_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ROUTERSCOPE_NO_DIALOG", raising=False)
    monkeypatch.setattr(app.sys, "frozen", True, raising=False)
    assert app._dialog_wanted()
    monkeypatch.setenv("ROUTERSCOPE_NO_DIALOG", "1")
    assert not app._dialog_wanted()
    monkeypatch.delenv("ROUTERSCOPE_NO_DIALOG")
    monkeypatch.setattr(app.sys, "frozen", False, raising=False)
    assert not app._dialog_wanted()
