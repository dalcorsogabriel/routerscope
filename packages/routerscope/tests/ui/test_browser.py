"""Browser smoke test: real server on a free port, headless Chromium (skipped if unavailable)."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from routerscope.ui import build_server

sync_api = pytest.importorskip("playwright.sync_api")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def base_url(_db: tuple[Path, Any]) -> Iterator[str]:
    port = _free_port()
    server = build_server(_db[0], "127.0.0.1", port)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started, "server did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=15)


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as playwright:
        try:
            chromium = playwright.chromium.launch()
        except sync_api.Error as exc:  # browsers not installed: `playwright install chromium`
            pytest.skip(f"Chromium is not available for Playwright: {str(exc).splitlines()[0]}")
        yield chromium
        chromium.close()


def test_search_open_result_and_diff(browser: Any, base_url: str) -> None:
    page = browser.new_page()
    problems: list[str] = []
    foreign: list[str] = []
    page.on("pageerror", lambda exc: problems.append(f"pageerror: {exc}"))
    page.on(
        "console",
        lambda msg: (
            problems.append(f"console {msg.type}: {msg.text}")
            if msg.type in ("error", "warning")
            else None
        ),
    )
    page.on(
        "request",
        lambda req: foreign.append(req.url) if not req.url.startswith(base_url) else None,
    )
    try:
        page.goto(base_url + "/")
        assert page.title().startswith("routerscope")

        # "/" focuses the search box
        page.locator("h2, main").first.click()
        page.keyboard.press("/")
        assert page.evaluate("document.activeElement.id") == "q"

        # search as you type: htmx swaps the results and pushes the URL, no page reload
        page.evaluate("window.__marker = 1")
        page.locator("#q").press_sequentially("asn:64497", delay=20)
        page.wait_for_selector("#results mark.m-asn", timeout=10_000)
        assert page.evaluate("window.__marker") == 1
        assert "q=asn%3A64497" in page.url or "q=asn:64497" in page.url
        assert page.locator("#results article.group").count() >= 1
        assert "BULK" in page.locator("#results").inner_text()

        # a bad query shows the message with a caret
        page.locator("#q").fill("foo ip:not-an-ip")
        page.wait_for_selector("#results .error", timeout=10_000)
        assert "^" in page.locator("#results .error").inner_text()

        # open a result: the line is highlighted
        page.locator("#q").fill("customer kind:config device:PE1")
        page.wait_for_selector("#results mark.m-text", timeout=10_000)
        page.locator("#results a.ln").first.click()
        page.wait_for_url("**/snapshots/*#L*")
        page.wait_for_selector("#code tr.hl", timeout=5_000)
        assert "Customer A" in page.locator("#code tr.hl").first.inner_text()
        assert page.locator("aside.history li").count() == 2

        # diff with the previous version
        page.get_by_text("diff with previous").click()
        page.wait_for_url("**/diff?old=*&new=*")
        assert page.locator("table.diff tr.add").count() >= 1
        assert page.locator("table.diff tr.del").count() >= 1
        assert "Customer A (migrated)" in page.locator("table.diff").inner_text()

        # the devices page and a device diff
        page.get_by_role("link", name="Devices").click()
        page.locator('a[href="/devices/PE1/diff"]').click()
        page.wait_for_selector("table.code")
    finally:
        page.close()
    assert not problems, problems
    assert not foreign, f"requests outside the local server: {foreign}"


def test_dark_mode_and_no_script_injection(browser: Any, base_url: str) -> None:
    context = browser.new_context(color_scheme="dark")
    page = context.new_page()
    dialogs: list[str] = []
    page.on("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
    try:
        page.goto(base_url + "/?q=description+device%3AR1")
        page.wait_for_selector("#results article.group")
        assert page.locator("#results img").count() == 0
        assert "<script>alert(1)</script>" in page.locator("#results").inner_text()
        background = page.evaluate("getComputedStyle(document.body).backgroundColor")
        assert background != "rgb(255, 255, 255)"
        assert dialogs == []
    finally:
        context.close()


def test_works_without_javascript(browser: Any, base_url: str) -> None:
    context = browser.new_context(java_script_enabled=False)
    page = context.new_page()
    try:
        page.goto(base_url + "/")
        page.fill("#q", "customer kind:config device:PE1")
        page.press("#q", "Enter")
        page.wait_for_selector("#results mark.m-text")
        page.locator("#results a.ln").first.click()
        page.wait_for_selector("#code")
        page.get_by_text("diff with previous").click()
        page.wait_for_selector("table.diff")
    finally:
        context.close()


# ------------------------------------------------------------------------------- importing


@pytest.fixture
def empty_url(tmp_path: Path) -> Iterator[str]:
    """A server on a database that does not exist yet: the very first run."""
    port = _free_port()
    server = build_server(tmp_path / "first" / "rs.db", "127.0.0.1", port, create=True)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started, "server did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=15)


def _watch(page: Any, base_url: str) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    foreign: list[str] = []
    page.on("pageerror", lambda exc: problems.append(f"pageerror: {exc}"))
    page.on(
        "console",
        lambda msg: (
            problems.append(f"console {msg.type}: {msg.text}")
            if msg.type in ("error", "warning")
            else None
        ),
    )
    page.on(
        "request",
        lambda req: foreign.append(req.url) if not req.url.startswith(base_url) else None,
    )
    return problems, foreign


def test_first_run_sample_data_then_search(browser: Any, empty_url: str) -> None:
    page = browser.new_page()
    problems, foreign = _watch(page, empty_url)
    try:
        page.goto(empty_url + "/")
        assert "Nothing here yet" in page.locator("main").inner_text()
        page.get_by_role("button", name="Try it with sample data").click()
        page.wait_for_selector(".import-result", timeout=15_000)
        assert "Devices found" in page.locator(".import-result").inner_text()
        assert page.locator(".import-result td.text", has_text="ios-pe1-v2.cfg").count() == 1

        page.get_by_role("link", name="Search what you imported").click()
        page.wait_for_selector("#q")
        page.locator("#q").press_sequentially("migrated", delay=20)
        page.wait_for_selector("#results mark", timeout=10_000)
        assert "PE1" in page.locator("#results").inner_text()
        assert "Nothing here yet" not in page.locator("main").inner_text()
    finally:
        page.close()
    assert not problems, problems
    assert not foreign, foreign


def test_import_files_and_paste_through_the_page(
    browser: Any, empty_url: str, tmp_path: Path
) -> None:
    page = browser.new_page()
    problems, foreign = _watch(page, empty_url)
    config = tmp_path / "up1.cfg"
    config.write_text(
        "hostname UPLOADED1\ninterface Loopback0\n ip address 192.0.2.7 255.255.255.255\n!\n"
        "username admin password 7 0822455D0A16\n",
        encoding="utf-8",
    )
    try:
        page.goto(empty_url + "/import")
        # choosing a file submits the form (htmx) with the CSRF header and Origin
        page.set_input_files("#pick-files", str(config))
        page.wait_for_selector("#import-result .import-result", timeout=15_000)
        result = page.locator("#import-result").inner_text()
        assert "up1.cfg" in result and "UPLOADED1" in result

        # a synthetic drop of two files, one with a folder path
        page.evaluate(
            """() => {
              const dt = new DataTransfer();
              const text = "hostname DROPPED1\\ninterface Loopback0\\n!\\nrouter bgp 64496\\n";
              dt.items.add(new File([text], "site/drop1.cfg", {type: "text/plain"}));
              const zone = document.getElementById("dropzone");
              const init = {dataTransfer: dt, bubbles: true, cancelable: true};
              zone.dispatchEvent(new DragEvent("drop", init));
            }"""
        )
        page.wait_for_selector("#import-result td.text:has-text('drop1.cfg')", timeout=15_000)

        # paste
        page.fill("#paste-text", "hostname PASTED1\ninterface Loopback0\n!\nrouter bgp 64496\n")
        page.get_by_role("button", name="Import pasted text").click()
        page.wait_for_selector("#import-result td.text:has-text('<paste>')", timeout=15_000)

        page.goto(empty_url + "/devices")
        text = page.locator("main").inner_text()
        assert "UPLOADED1" in text and "DROPPED1" in text and "PASTED1" in text

        # the secret was redacted before it was stored
        page.goto(empty_url + "/?q=password+device%3AUPLOADED1")
        page.wait_for_selector("#results mark")
        assert "0822455D0A16" not in page.content()
    finally:
        page.close()
    assert not problems, problems
    assert not foreign, foreign


def test_a_foreign_page_cannot_post_an_import(browser: Any, empty_url: str) -> None:
    """A page on another origin submits a form to the app: the browser sends a foreign Origin."""
    port = _free_port()
    # a second server plays the malicious site (a different origin)
    import http.server

    class Evil(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = (
                f'<form id="f" method="post" action="{empty_url}/import/samples">'
                '<input type="hidden" name="x" value="1"></form>'
                '<script>document.getElementById("f").submit()</script>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", port), Evil)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    page = browser.new_page()
    try:
        page.goto(f"http://127.0.0.1:{port}/", wait_until="load")
        page.wait_for_url(empty_url + "/import/samples")
        assert "403" in page.content()
        page.goto(empty_url + "/")
        assert "Nothing here yet" in page.locator("main").inner_text()  # nothing was imported
    finally:
        page.close()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
