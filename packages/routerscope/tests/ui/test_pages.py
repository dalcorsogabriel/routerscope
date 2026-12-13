"""The HTML pages: every route, escaping, htmx fragments, errors."""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

SECRET = "0822455D0A16"
HTMX = {"HX-Request": "true"}


class Tags(HTMLParser):
    """Collects the start tags of a document (to assert nothing injected became markup)."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def tags(html: str) -> list[tuple[str, dict[str, str | None]]]:
    parser = Tags()
    parser.feed(html)
    return parser.tags


def assert_inert(html: str) -> None:
    """No injected <script>/<img> element or event-handler attribute anywhere."""
    found = tags(html)
    assert not [t for t, a in found if t == "script" and "src" not in a], "inline script"
    assert not [t for t, _ in found if t == "img"]
    assert not [(t, k) for t, a in found for k in a if k.startswith("on")]


def test_index_empty(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    html = response.text
    assert 'name="q"' in html
    assert 'hx-get="/"' in html and "delay:250ms" in html and 'hx-push-url="true"' in html
    assert "Query syntax" in html
    assert 'src="/static/htmx.min.js"' in html


def test_search_full_page_without_js(client: TestClient, ids) -> None:
    response = client.get("/", params={"q": "ip:192.0.2.0/24 device:PE1"})
    assert response.status_code == 200
    html = response.text
    assert "<mark" in html
    assert f"/snapshots/{ids.pe1_v2}" in html
    assert "PE1" in html and "2026-11-02" in html
    assert 'value="ip:192.0.2.0/24 device:PE1"' in html
    assert re.search(r'href="/snapshots/[0-9a-f]{64}#L\d+"', html)


def test_search_fragment_has_no_page_chrome(client: TestClient) -> None:
    response = client.get("/", params={"q": "ip:192.0.2.0/24"}, headers=HTMX)
    assert response.status_code == 200
    assert "<html" not in response.text and "<mark" in response.text
    assert "HX-Request" in response.headers["vary"]


def test_history_restore_gets_the_full_page(client: TestClient) -> None:
    headers = {**HTMX, "HX-History-Restore-Request": "true"}
    assert "<html" in client.get("/", params={"q": "remote-as"}, headers=headers).text


def test_search_highlights_spans(client: TestClient) -> None:
    html = client.get("/", params={"q": "asn:64497"}).text
    assert '<mark class="m-asn">64497</mark>' in html


def test_search_no_results(client: TestClient) -> None:
    assert "No lines match" in client.get("/", params={"q": "zzzzzz-nothing"}).text


def test_search_pagination_with_more_button(client: TestClient) -> None:
    first = client.get("/", params={"q": "remote-as device:BULK"}, headers=HTMX).text
    assert first.count("<li>") == 50
    match = re.search(r'<a href="([^"]+)" hx-get="[^"]+" hx-target="closest \.more"', first)
    assert match, "more button"
    url = match.group(1).replace("&amp;", "&")
    assert "offset=50" in url
    page2 = client.get(url, headers=HTMX)
    assert page2.status_code == 200 and "<html" not in page2.text
    assert page2.text.count("<li>") == 50
    page3 = client.get(url.replace("offset=50", "offset=100"), headers=HTMX).text
    assert page3.count("<li>") == 20 and "More results" not in page3
    full = client.get(url).text  # plain link: whole page with a way back
    assert "<html" in full and "Newer results" in full


def test_search_offset_past_the_end(client: TestClient) -> None:
    html = client.get("/", params={"q": "remote-as device:BULK", "offset": 500}).text
    assert "No lines match" in html and "Back to the previous results" in html


def test_query_error_shows_caret_and_message(client: TestClient) -> None:
    response = client.get("/", params={"q": "foo ip:not-an-ip"})
    assert response.status_code == 422
    html = response.text
    assert 'class="error"' in html
    assert "foo ip:not-an-ip\n    ^ " in html
    # htmx does not swap 4xx responses, so the fragment carries the error with 200.
    fragment = client.get("/", params={"q": "foo ip:not-an-ip"}, headers=HTMX)
    assert fragment.status_code == 200 and 'class="error"' in fragment.text


def test_query_error_is_escaped(client: TestClient) -> None:
    html = client.get("/", params={"q": '<script>alert(1)</script> ip:<b>"'}).text
    assert "<script>alert(1)</script>" not in html
    assert_inert(html)


def test_query_is_escaped_in_the_input_and_title(client: TestClient) -> None:
    html = client.get("/", params={"q": '"><script>alert(1)</script>'}).text
    assert "<script>alert(1)</script>" not in html
    assert_inert(html)


def test_limits_are_validated(client: TestClient) -> None:
    for params in ({"q": "x", "limit": 0}, {"q": "x", "limit": 201}, {"q": "x", "offset": -1}):
        response = client.get("/", params=params)
        assert response.status_code == 422, params
        assert "Invalid parameter" in response.text


def test_search_timeout_page(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.services.search import SearchTimeoutError
    from routerscope.ui import pages

    def boom(*args: object, **kwargs: object) -> None:
        raise SearchTimeoutError("search took too long", 0)

    monkeypatch.setattr(pages, "search", boom)
    response = client.get("/", params={"q": "remote-as"})
    assert response.status_code == 408
    assert "search took too long" in response.text


def test_xss_in_search_results(client: TestClient) -> None:
    html = client.get("/", params={"q": "description device:R1"}).text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)" not in html
    assert_inert(html)
    assert "onerror" in html  # present as text...
    assert '"><img' not in html  # ...never as markup


def test_xss_in_command_and_highlight(client: TestClient) -> None:
    html = client.get("/", params={"q": "marker"}).text
    assert "show &lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert_inert(html)
    spans = client.get("/", params={"q": "script device:R1"}).text
    assert '<mark class="m-text">script</mark>' in spans
    assert_inert(spans)


def test_snapshot_page(client: TestClient, ids) -> None:
    response = client.get(f"/snapshots/{ids.pe1_v2}")
    assert response.status_code == 200
    html = response.text
    assert 'id="L6"' in html and 'data-line="6"' in html
    assert "hostname PE1" in html
    assert "History" in html
    # sidebar: two versions, the current one marked, diff links between them
    assert html.count('<li class="current">') == 1
    assert f'href="/diff?old={ids.pe1_v1}&amp;new={ids.pe1_v2}"' in html
    assert "diff with previous" in html
    assert SECRET not in html and "&lt;redacted&gt;" in html


def test_snapshot_first_version_has_no_previous(client: TestClient, ids) -> None:
    html = client.get(f"/snapshots/{ids.pe1_v1}").text
    assert "diff with previous" not in html


def test_snapshot_without_history_and_command_output(client: TestClient, ids) -> None:
    html = client.get(f"/snapshots/{ids.out_v2}").text
    assert "show bgp summary" in html and "diff with previous" in html
    session = client.get(f"/snapshots/{ids.session}").text
    assert "session" in session and "PE1#show clock" in session


def test_snapshot_paging(client: TestClient, ids) -> None:
    from routerscope.ui import pages

    assert pages.snapshot_url(ids.bulk) == f"/snapshots/{ids.bulk}"
    assert pages.snapshot_url(ids.bulk, 5) == f"/snapshots/{ids.bulk}#L5"
    assert pages.snapshot_url(ids.bulk, 1001) == f"/snapshots/{ids.bulk}?page=2#L1001"
    one = client.get(f"/snapshots/{ids.bulk}").text
    assert 'id="L121"' in one and "Next lines" not in one
    assert client.get(f"/snapshots/{ids.bulk}?page=2").status_code == 404


def test_snapshot_paging_over_the_page_size(
    client: TestClient, ids, monkeypatch: pytest.MonkeyPatch
) -> None:
    from routerscope.ui import pages

    monkeypatch.setattr(pages, "PAGE_LINES", 50)
    first = client.get(f"/snapshots/{ids.bulk}").text
    assert 'id="L50"' in first and 'id="L51"' not in first
    assert f"/snapshots/{ids.bulk}?page=2" in first and "Previous lines" not in first
    second = client.get(f"/snapshots/{ids.bulk}?page=2").text
    assert 'id="L51"' in second and "Previous lines" in second and "Next lines" in second
    assert 'id="L121"' in client.get(f"/snapshots/{ids.bulk}?page=3").text


def test_snapshot_errors(client: TestClient) -> None:
    missing = client.get("/snapshots/" + "0" * 64)
    assert missing.status_code == 404 and "Snapshot not found" in missing.text
    assert client.get("/snapshots/nope").status_code == 422
    assert client.get("/snapshots/" + "0" * 64 + "?page=0").status_code == 422


def test_snapshot_content_is_escaped(client: TestClient, ids) -> None:
    html = client.get(f"/snapshots/{ids.xss}").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&#34;&gt;&lt;img src=x onerror=alert(2)&gt;" in html
    assert_inert(html)


def test_diff_page_config(client: TestClient, ids) -> None:
    response = client.get("/diff", params={"old": ids.pe1_v1, "new": ids.pe1_v2})
    assert response.status_code == 200
    html = response.text
    assert "Configuration diff" in html and "What changed" in html
    assert 'class="add"' in html and 'class="del"' in html
    assert "description Customer A (migrated)" in html
    assert "ip vrf CUST-A" in html  # the parent block is shown as context
    assert "1 added, 1 removed" in html
    assert "<del>Customer A</del>" in html  # semantic field change
    assert f"/api/diff?old={ids.pe1_v1}&amp;new={ids.pe1_v2}" in html


def test_diff_page_lines(client: TestClient, ids) -> None:
    html = client.get("/diff", params={"old": ids.out_v1, "new": ids.out_v2}).text
    assert "Line diff" in html and "Established" in html
    assert 'class="del"' in html and 'class="add"' in html


def test_diff_page_errors(client: TestClient, ids) -> None:
    assert client.get("/diff", params={"old": "0" * 64, "new": ids.pe1_v2}).status_code == 404
    mixed = client.get("/diff", params={"old": ids.pe1_v1, "new": ids.out_v1})
    assert mixed.status_code == 400
    assert client.get("/diff", params={"old": "x", "new": "y"}).status_code == 422
    assert client.get("/diff").status_code == 422


def test_diff_same_snapshot_is_empty(client: TestClient, ids) -> None:
    html = client.get("/diff", params={"old": ids.pe1_v1, "new": ids.pe1_v1}).text
    assert "No textual difference" in html


def test_device_diff(client: TestClient, ids) -> None:
    response = client.get("/devices/PE1/diff")
    assert response.status_code == 200
    assert "Customer A (migrated)" in response.text
    cmd = client.get("/devices/PE1/diff", params={"command": "show bgp summary"})
    assert cmd.status_code == 200 and "Line diff" in cmd.text


def test_device_diff_not_enough_versions(client: TestClient) -> None:
    response = client.get("/devices/R1/diff")
    assert response.status_code == 404
    assert "Fewer than two" in response.text
    assert client.get("/devices/bad host!/diff").status_code == 400
    assert client.get("/devices/PE1/diff", params={"kind": "x"}).status_code == 422


def test_device_diff_hostname_with_slash(client: TestClient) -> None:
    response = client.get("/devices/a/b/diff")
    assert response.status_code == 404  # no such device, but the route matched it


def test_devices_page(client: TestClient, ids) -> None:
    html = client.get("/devices").text
    for name in ("PE1", "R1", "BULK"):
        assert f"<td>{name}</td>" in html
    assert f"/snapshots/{ids.pe1_v2}" in html  # latest config
    assert 'href="/devices/PE1/diff"' in html


def test_devices_page_empty(tmp_path) -> None:
    from routerscope.api import create_app
    from routerscope.sanitize import redact_secrets
    from routerscope.storage import Store

    path = tmp_path / "empty.db"
    Store.open(path, redactor=redact_secrets).close()
    with TestClient(create_app(path), base_url="http://127.0.0.1") as empty:
        assert "Nothing imported yet" in empty.get("/devices").text
        assert "No lines match" in empty.get("/", params={"q": "anything"}).text


def test_unknown_page_is_a_404_page(client: TestClient) -> None:
    response = client.get("/nope")
    assert response.status_code == 404
    assert "Not found" in response.text and "Traceback" not in response.text
    api = client.get("/api/nope")
    assert api.status_code == 404 and api.json()["error"]["status"] == 404


def test_only_get_routes(client: TestClient, ids) -> None:
    for path in ("/", "/devices", "/diff", f"/snapshots/{ids.pe1_v1}", "/static/app.css"):
        for method in ("post", "put", "delete", "patch"):
            assert getattr(client, method)(path).status_code in (404, 405), (method, path)
    assert client.get("/").status_code == 200


def _routes(router: object) -> list[object]:
    out: list[object] = []
    inner = getattr(router, "original_router", router)
    for route in getattr(inner, "routes", []):
        if hasattr(route, "methods"):
            out.append(route)
        elif hasattr(route, "routes") or hasattr(route, "original_router"):
            out.extend(_routes(route))
        else:
            out.append(route)
    return out


POST_ROUTES = {"/import/files", "/import/paste", "/import/samples"}
"""The only routes that write: the import endpoints (see test_import_security.py)."""


def test_every_route_is_get_only_except_the_import_endpoints(client: TestClient) -> None:
    routes = _routes(client.app.router)  # type: ignore[attr-defined]
    assert len(routes) >= 9
    writing: set[str] = set()
    for route in routes:
        found = getattr(route, "methods", None)
        if found is None or set(found) <= {"GET", "HEAD"}:
            continue
        assert set(found) == {"POST"}, route
        writing.add(getattr(route, "path", ""))
    assert writing == POST_ROUTES


def test_unexpected_error_is_a_clean_500(db_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.api import create_app
    from routerscope.ui import pages

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("secret internals /home/user/x.py")

    monkeypatch.setattr(pages, "search", boom)
    app = create_app(db_path)
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as c:
        page = c.get("/", params={"q": "remote-as"})
        assert page.status_code == 500
        assert "Internal error" in page.text and "secret internals" not in page.text
        from routerscope.api import json_api

        monkeypatch.setattr(json_api, "search", boom)
        api = c.get("/api/search", params={"q": "remote-as"})
        assert api.status_code == 500
        assert api.json() == {"error": {"status": 500, "message": "Internal error"}}


def test_storage_errors_are_mapped(db_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.api import create_app
    from routerscope.storage import DatabaseBusyError, StorageError, Store

    app = create_app(db_path)
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as c:
        for error, status in ((DatabaseBusyError("busy"), 503), (StorageError("x"), 500)):

            def boom(self: Store, *args: object, error: Exception = error, **kw: object) -> None:
                raise error

            monkeypatch.setattr(Store, "devices", boom)
            response = c.get("/api/devices")
            assert response.status_code == status
            assert "Traceback" not in response.text
