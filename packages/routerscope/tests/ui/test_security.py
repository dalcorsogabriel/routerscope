"""Host check, response headers, redaction, static assets, launcher."""

from __future__ import annotations

import hashlib
import re
import socket
import threading
import time
from pathlib import Path

import pytest
import routerscope.ui
from fastapi.testclient import TestClient
from routerscope.api import create_app
from routerscope.api.security import CSP, host_allowed
from routerscope.sanitize import redact_secrets
from routerscope.ui import NonLoopbackError, build_server, serve
from routerscope.ui import server as ui_server

SECRET = "0822455D0A16"
UI_DIR = Path(routerscope.ui.__file__).resolve().parent
HTMX_SHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"


# ------------------------------------------------------------------------------ Host header


@pytest.mark.parametrize(
    ("host", "port", "ok"),
    [
        ("127.0.0.1:8765", 8765, True),
        ("localhost:8765", 8765, True),
        ("LocalHost:8765", 8765, True),
        ("[::1]:8765", 8765, True),
        ("127.0.0.1", 80, True),
        ("127.0.0.1", 8765, False),
        ("127.0.0.1:9999", 8765, False),
        ("127.0.0.1:", 8765, False),
        ("127.0.0.1:80x", 8765, False),
        ("evil.example:8765", 8765, False),
        ("localhost.evil.example:8765", 8765, False),
        ("127.0.0.1.evil.example:8765", 8765, False),
        ("localhost.:8765", 8765, False),
        ("0.0.0.0:8765", 8765, False),
        ("::1:8765", 8765, False),
        ("[::1]x:8765", 8765, False),
        ("[::1:8765", 8765, False),
        ("", 8765, False),
        (None, 8765, False),
        ("evil.example", None, False),
        ("127.0.0.1:1234", None, True),
        ("localhost", None, True),
        ("[::1]", None, True),
        ("127.0.0.1:x", None, False),
    ],
)
def test_host_allowed(host: str | None, port: int | None, ok: bool) -> None:
    assert host_allowed(host, port) is ok


def test_foreign_host_is_rejected(db_path: Path) -> None:
    with TestClient(create_app(db_path, port=8765), base_url="http://evil.example:8765") as c:
        for path in ("/", "/devices", "/static/app.css", "/nope"):
            response = c.get(path)
            assert response.status_code == 400, path
            assert response.text == "Invalid Host header"
            assert response.headers["x-content-type-options"] == "nosniff"
        api = c.get("/api/devices")
        assert api.status_code == 400
        assert api.json()["error"]["message"] == "Invalid Host header"


def test_rebinding_to_another_port_is_rejected(db_path: Path) -> None:
    app = create_app(db_path, port=8765)
    with TestClient(app, base_url="http://127.0.0.1:8765") as ok:
        assert ok.get("/devices").status_code == 200
        assert ok.get("/devices", headers={"Host": "127.0.0.1:9"}).status_code == 400
        assert ok.get("/devices", headers={"Host": "localhost:8765"}).status_code == 200
        assert ok.get("/devices", headers={"Host": "[::1]:8765"}).status_code == 200
        assert ok.get("/devices", headers={"Host": "attacker.test:8765"}).status_code == 400


def test_host_check_can_be_disabled_for_remote(db_path: Path) -> None:
    app = create_app(db_path, port=8765, check_host=False)
    with TestClient(app, base_url="http://192.0.2.10:8765") as c:
        assert c.get("/devices").status_code == 200


def test_websocket_is_refused(client: TestClient) -> None:
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/"):
        pass


# ------------------------------------------------------------------------------------ headers


@pytest.mark.parametrize("path", ["/", "/devices", "/api/devices", "/nope", "/static/app.css"])
def test_security_headers(client: TestClient, path: str) -> None:
    headers = client.get(path).headers
    assert headers["content-security-policy"] == CSP
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY"


def test_csp_is_strict() -> None:
    assert CSP.startswith("default-src 'self'")
    assert "unsafe" not in CSP and "http" not in CSP and "*" not in CSP
    assert "frame-ancestors 'none'" in CSP


def test_no_cors_headers(client: TestClient) -> None:
    response = client.get("/api/devices", headers={"Origin": "http://evil.example"})
    assert not [h for h in response.headers if h.lower().startswith("access-control-")]
    preflight = client.options(
        "/api/devices",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert preflight.status_code == 405
    assert not [h for h in preflight.headers if h.lower().startswith("access-control-")]


def test_dynamic_pages_are_not_cached(client: TestClient) -> None:
    assert client.get("/").headers["cache-control"] == "no-store"
    assert client.get("/api/devices").headers["cache-control"] == "no-store"
    assert "no-store" not in client.get("/static/app.css").headers.get("cache-control", "")


def test_no_docs_or_openapi_endpoints(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_pages_do_not_use_inline_scripts_or_styles(client: TestClient, ids) -> None:
    pages = [
        "/",
        "/?q=remote-as",
        "/devices",
        f"/snapshots/{ids.pe1_v2}",
        f"/diff?old={ids.pe1_v1}&new={ids.pe1_v2}",
        "/nope",
    ]
    for page in pages:
        html = client.get(page).text
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), page
        assert " style=" not in html, page
        assert "<style" not in html, page
        assert not re.search(r"\son[a-z]+=", html), page
        assert "javascript:" not in html


# ------------------------------------------------------------------------------ redaction


def test_store_is_opened_with_the_redactor(client: TestClient) -> None:
    assert client.app.state.store._redactor is redact_secrets  # type: ignore[attr-defined]


def test_secret_never_appears(client: TestClient, ids) -> None:
    pages = [
        f"/snapshots/{ids.pe1_v1}",
        f"/snapshots/{ids.pe1_v2}",
        f"/diff?old={ids.pe1_v1}&new={ids.pe1_v2}",
        "/?q=password+history%3Ayes",
        "/devices",
    ]
    for page in pages:
        assert SECRET not in client.get(page).text, page
    assert "password" in client.get("/?q=password+history%3Ayes").text
    # Searching for the raw secret finds nothing (what the user typed is echoed back, nothing else).
    assert "No lines match" in client.get(f"/?q={SECRET}").text


# ---------------------------------------------------------------------------- static files


def test_htmx_is_vendored_with_a_pinned_hash() -> None:
    data = (UI_DIR / "static" / "htmx.min.js").read_bytes()
    assert hashlib.sha256(data).hexdigest() == HTMX_SHA256
    notes = (UI_DIR / "static" / "VENDORED.md").read_text(encoding="utf-8")
    assert HTMX_SHA256 in notes
    assert "2.0.11" in notes and "Permission to use, copy, modify" in notes


def test_static_files_are_served_with_script_mime(client: TestClient) -> None:
    js = client.get("/static/htmx.min.js")
    assert js.status_code == 200
    assert js.headers["content-type"].startswith("text/javascript")
    assert hashlib.sha256(js.content).hexdigest() == HTMX_SHA256
    assert client.get("/static/app.js").headers["content-type"].startswith("text/javascript")
    assert client.get("/static/app.css").headers["content-type"].startswith("text/css")
    assert client.get("/static/favicon.svg").headers["content-type"].startswith("image/svg+xml")
    assert client.get("/static/missing.js").status_code == 404
    assert client.get("/static/../ui/server.py").status_code in (404, 400)


EXTERNAL = re.compile(r"""(?:https?:)?//[A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}""")


def test_no_external_urls_in_templates_or_static_assets() -> None:
    assets = [UI_DIR / "static" / "app.css", UI_DIR / "static" / "app.js"]
    for path in [*sorted((UI_DIR / "templates").glob("*.html")), *assets]:
        text = path.read_text(encoding="utf-8")
        assert not EXTERNAL.findall(text), path.name
        assert "@import" not in text, path.name


def test_templates_do_not_load_anything_remote() -> None:
    for path in (UI_DIR / "templates").glob("*.html"):
        text = path.read_text(encoding="utf-8")
        for attr in re.findall(r'(?:src|href|action)="([^"{]*)', text):
            assert not attr or attr.startswith(("/", "#", "?")), (path.name, attr)


def test_vendored_htmx_makes_no_hardcoded_requests() -> None:
    text = (UI_DIR / "static" / "htmx.min.js").read_text(encoding="utf-8")
    assert not re.findall(r"https?://", text)


def test_autoescape_is_on() -> None:
    from routerscope.ui.templates import TEMPLATES

    assert TEMPLATES.env.autoescape is True
    assert str(TEMPLATES.env.from_string("{{ x }}").render(x="<b>")) == "&lt;b&gt;"


# ---------------------------------------------------------------------------------- launcher


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "example.test", "::", ""])
def test_non_loopback_bind_is_refused(db_path: Path, host: str) -> None:
    with pytest.raises(NonLoopbackError, match="--allow-remote"):
        build_server(db_path, host, 8765)
    with pytest.raises(NonLoopbackError):
        serve(db_path, host, 8765, open_browser=False)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"])
def test_loopback_hosts_are_accepted(db_path: Path, host: str) -> None:
    assert ui_server.is_loopback(host)
    server = build_server(db_path, host, 8765)
    assert server.config.host == host


def test_allow_remote_warns_and_disables_the_host_check(
    db_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level("WARNING"):
        server = build_server(db_path, "0.0.0.0", 8765, allow_remote=True)
    assert "without authentication" in caplog.text
    assert server.config.host == "0.0.0.0"
    with TestClient(server.config.app, base_url="http://192.0.2.10:8765") as c:  # type: ignore[arg-type]
        assert c.get("/devices").status_code == 200


def test_missing_database_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        create_app(tmp_path / "nope.db")
    assert not (tmp_path / "nope.db").exists()  # a read-only UI never creates a database
    assert ui_server.main(["--db", str(tmp_path / "nope.db"), "--no-browser"]) == 2


def test_main_refuses_remote_host(db_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert ui_server.main(["--db", str(db_path), "--host", "0.0.0.0", "--no-browser"]) == 2
    assert "--allow-remote" in capsys.readouterr().err


def test_browser_url() -> None:
    assert ui_server._browser_url("127.0.0.1", 8765) == "http://127.0.0.1:8765/"
    assert ui_server._browser_url("::1", 1) == "http://[::1]:1/"
    assert ui_server._browser_url("0.0.0.0", 9) == "http://127.0.0.1:9/"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_serve_runs_and_opens_the_browser(
    db_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import urllib.request

    opened: list[str] = []
    monkeypatch.setattr(ui_server.webbrowser, "open", lambda url: opened.append(url))
    port = free_port()
    server = build_server(db_path, "127.0.0.1", port)
    real_build = ui_server.build_server
    monkeypatch.setattr(ui_server, "build_server", lambda *a, **k: server)
    thread = threading.Thread(target=serve, args=(db_path, "127.0.0.1", port, True), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not (server.started and opened) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert opened == [f"http://127.0.0.1:{port}/"]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/devices", timeout=5) as r:
            assert r.status == 200
            assert r.headers["Content-Security-Policy"] == CSP
            assert "server" not in {k.lower() for k in r.headers}
        bad = urllib.request.Request(
            f"http://127.0.0.1:{port}/devices", headers={"Host": "evil.example"}
        )
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(bad, timeout=5)
        assert excinfo.value.code == 400
    finally:
        server.should_exit = True
        thread.join(timeout=15)
    assert not thread.is_alive()
    assert "routerscope UI on" in capsys.readouterr().err
    assert real_build is not None


def test_python_m_entry_point_exists() -> None:
    assert (UI_DIR / "__main__.py").is_file()
