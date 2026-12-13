"""The write path: CSRF token, Origin, Sec-Fetch-Site, size limits and remote mode."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from routerscope.api import create_app
from routerscope.ui import imports

SECRET = "0822455D0A16"
SECRET_2 = "ZZ-top-secret-community-4711"
CONFIG = (
    "hostname SEC1\n"
    "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n"
    f"username admin password 7 {SECRET}\n"
    f"snmp-server community {SECRET_2} RO\n"
    "interface GigabitEthernet0/0\n"
    " ip address 192.0.2.1 255.255.255.0\n"
    "!\n"
)
_END = datetime(9999, 1, 1, tzinfo=UTC)
ENDPOINTS = ("/import/files", "/import/paste", "/import/samples")


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(tmp_path / "rs.db", create=True), base_url="http://127.0.0.1") as c:
        yield c


def good(client: TestClient, **override: str | None) -> dict[str, str]:
    headers = {
        "Origin": "http://127.0.0.1",
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": client.app.state.csrf_token,  # type: ignore[attr-defined]
    }
    for key, value in override.items():
        name = key.replace("_", "-")
        if value is None:
            headers.pop(name, None)
        else:
            headers[name] = value
    return headers


def send(client: TestClient, endpoint: str, headers: dict[str, str]) -> Any:
    if endpoint == "/import/files":
        return client.post(
            endpoint,
            files=[("files", ("sec1.cfg", CONFIG.encode(), "text/plain"))],
            headers=headers,
        )
    if endpoint == "/import/paste":
        return client.post(endpoint, data={"text": CONFIG}, headers=headers)
    return client.post(endpoint, headers=headers)


def nothing_stored(client: TestClient) -> bool:
    return bool(client.app.state.store.is_empty())  # type: ignore[attr-defined]


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_the_good_request_works(client: TestClient, endpoint: str) -> None:
    response = send(client, endpoint, good(client))
    assert response.status_code == 200, response.text
    assert not nothing_stored(client)


REFUSED = [
    pytest.param({"X_CSRF_Token": None}, id="missing-token"),
    pytest.param({"X_CSRF_Token": "wrong"}, id="wrong-token"),
    pytest.param({"X_CSRF_Token": ""}, id="empty-token"),
    pytest.param({"Origin": "http://evil.example"}, id="cross-site-origin"),
    pytest.param({"Origin": "http://127.0.0.1:9"}, id="other-port-origin"),
    pytest.param({"Origin": "https://127.0.0.1"}, id="https-origin"),
    pytest.param({"Origin": "null"}, id="null-origin"),
    pytest.param({"Origin": "http://127.0.0.1.evil.example"}, id="lookalike-origin"),
    pytest.param({"Origin": None}, id="no-origin"),
    pytest.param({"Sec_Fetch_Site": "cross-site"}, id="sec-fetch-cross-site"),
    pytest.param({"Sec_Fetch_Site": "same-site"}, id="sec-fetch-same-site"),
    pytest.param({"Sec_Fetch_Site": "none"}, id="sec-fetch-none"),
]


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("override", REFUSED)
def test_forged_writes_are_refused_and_store_nothing(
    client: TestClient, endpoint: str, override: dict[str, str | None]
) -> None:
    response = send(client, endpoint, good(client, **override))
    assert response.status_code == 403, (override, response.text)
    assert SECRET not in response.text and SECRET_2 not in response.text
    assert nothing_stored(client)


def test_sec_fetch_site_is_optional_but_origin_and_token_never_are(client: TestClient) -> None:
    # curl and other non-browser clients send no Sec-Fetch-Site: they still need Origin + token
    assert send(client, "/import/paste", good(client, Sec_Fetch_Site=None)).status_code == 200


def test_refusal_happens_before_the_body_is_read(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def explode(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("the body must not be read for a forged request")
        yield b""  # pragma: no cover - makes this an async generator

    monkeypatch.setattr(imports, "limited_stream", explode)
    monkeypatch.setattr(imports.MultiPartParser, "parse", explode)
    for endpoint in ENDPOINTS:
        response = send(client, endpoint, good(client, X_CSRF_Token="nope"))
        assert response.status_code == 403
    # an absurd Content-Length on a forged request is a 403, not a 413
    huge = good(client, X_CSRF_Token="nope")
    huge["Content-Length"] = str(10**12)
    response = client.post("/import/paste", content=b"x", headers=huge)
    assert response.status_code == 403


def test_cross_site_form_post_simulation(client: TestClient) -> None:
    """What a malicious page's form can do: a multipart POST with a foreign Origin."""
    headers = {"Origin": "http://evil.example", "Sec-Fetch-Site": "cross-site"}
    response = client.post(
        "/import/files", files=[("files", ("a.cfg", CONFIG.encode()))], headers=headers
    )
    assert response.status_code == 403 and nothing_stored(client)


def test_refusal_is_a_fragment_for_htmx_and_a_page_otherwise(client: TestClient) -> None:
    headers = good(client, X_CSRF_Token="nope")
    htmx = client.post("/import/samples", headers={**headers, "HX-Request": "true"})
    assert htmx.status_code == 403 and "<html" not in htmx.text and "CSRF" in htmx.text
    page = client.post("/import/samples", headers=headers)
    assert page.status_code == 403 and "<html" in page.text


def test_token_is_never_accepted_from_the_query_or_body(client: TestClient) -> None:
    token = client.app.state.csrf_token  # type: ignore[attr-defined]
    headers = good(client, X_CSRF_Token=None)
    assert client.post(f"/import/samples?csrf={token}", headers=headers).status_code == 403
    assert (
        client.post(
            "/import/paste", data={"text": CONFIG, "csrf": token}, headers=headers
        ).status_code
        == 403
    )


def test_write_routes_are_post_only(client: TestClient) -> None:
    for endpoint in ENDPOINTS:
        response = client.get(endpoint)
        assert response.status_code == 405
        assert response.headers["allow"] == "POST"
        assert client.put(endpoint, headers=good(client)).status_code == 405
        assert client.delete(endpoint, headers=good(client)).status_code == 405


def test_host_check_still_applies_to_posts(tmp_path: Path) -> None:
    app = create_app(tmp_path / "rs.db", port=8765, create=True)
    with TestClient(app, base_url="http://evil.example:8765") as c:
        response = send(c, "/import/paste", good(c, Origin="http://evil.example:8765"))
        assert response.status_code == 400 and c.app.state.store.is_empty()  # type: ignore[attr-defined]


def test_no_cors_on_the_write_routes(client: TestClient) -> None:
    preflight = client.options(
        "/import/files",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 405
    assert not [h for h in preflight.headers if h.lower().startswith("access-control-")]
    response = send(client, "/import/paste", good(client))
    assert not [h for h in response.headers if h.lower().startswith("access-control-")]


# -------------------------------------------------------------------------------- remote


@pytest.fixture
def remote(tmp_path: Path) -> Iterator[TestClient]:
    app = create_app(tmp_path / "rs.db", check_host=False, create=True)
    with TestClient(app, base_url="http://192.0.2.10:8765") as c:
        yield c


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_imports_are_disabled_in_remote_mode_even_with_a_valid_token(
    remote: TestClient, endpoint: str
) -> None:
    headers = good(remote, Origin="http://192.0.2.10:8765")
    response = send(remote, endpoint, headers)
    assert response.status_code == 403
    assert "disabled" in response.text
    assert nothing_stored(remote)


def test_remote_pages_say_so_and_offer_no_forms(remote: TestClient) -> None:
    page = remote.get("/import")
    assert page.status_code == 200
    assert "off" in page.text and 'id="files-form"' not in page.text
    home = remote.get("/").text
    assert "Nothing here yet" in home and "/import/samples" not in home


def test_build_server_turns_imports_off_for_a_remote_bind(tmp_path: Path) -> None:
    from routerscope.ui import build_server

    path = tmp_path / "rs.db"
    server = build_server(path, "0.0.0.0", 8765, allow_remote=True, create=True)
    assert server.config.app.state.imports_enabled is False  # type: ignore[union-attr]
    server.config.app.state.store.close()  # type: ignore[union-attr]
    other = tmp_path / "local.db"
    local = build_server(other, "127.0.0.1", 8765, create=True)
    assert local.config.app.state.imports_enabled is True  # type: ignore[union-attr]
    local.config.app.state.store.close()  # type: ignore[union-attr]


# --------------------------------------------------------------------------------- limits


def test_request_larger_than_the_cap_is_a_413(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imports, "MAX_REQUEST_BYTES", 5_000)
    response = client.post(
        "/import/files",
        files=[("files", ("big.cfg", b"hostname X\n" * 1000, "text/plain"))],
        headers=good(client),
    )
    assert response.status_code == 413 and "larger than" in response.text
    assert nothing_stored(client)


def test_streamed_body_without_content_length_is_capped_too(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imports, "MAX_REQUEST_BYTES", 5_000)

    def chunks() -> Iterator[bytes]:
        boundary = b'--B\r\nContent-Disposition: form-data; name="files"; filename="x.cfg"\r\n\r\n'
        yield boundary
        for _ in range(100):
            yield b"hostname X\n" * 50

    headers = good(client)
    headers["Content-Type"] = "multipart/form-data; boundary=B"
    response = client.post("/import/files", content=chunks(), headers=headers)
    assert response.status_code == 413
    assert nothing_stored(client)


def test_one_file_over_the_per_file_cap_is_a_413_naming_it(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(imports, "MAX_FILE_BYTES", 400)
    response = client.post(
        "/import/files",
        files=[
            ("files", ("small.cfg", CONFIG.encode(), "text/plain")),
            ("files", ("folder/huge.cfg", b"hostname X\n" * 100, "text/plain")),
        ],
        headers=good(client),
    )
    assert response.status_code == 413
    assert "folder/huge.cfg" in response.text and "larger than" in response.text
    assert nothing_stored(client)  # nothing is half-imported


def test_too_many_files_is_a_413(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(imports, "MAX_FILES", 3)
    files = [("files", (f"r{n}.cfg", CONFIG.encode(), "text/plain")) for n in range(4)]
    response = client.post("/import/files", files=files, headers=good(client))
    assert response.status_code == 413 and "Too many files" in response.text
    assert nothing_stored(client)
    ok = client.post("/import/files", files=files[:3], headers=good(client))
    assert ok.status_code == 200


def test_paste_over_the_cap_is_a_413(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(imports, "MAX_PASTE_BYTES", 100)
    response = client.post("/import/paste", data={"text": "x" * 1000}, headers=good(client))
    assert response.status_code == 413 and "longer than" in response.text
    assert nothing_stored(client)


def test_default_limits_are_the_documented_ones() -> None:
    mib = 1024 * 1024
    assert 50 * mib == imports.MAX_FILE_BYTES
    assert 200 * mib == imports.MAX_REQUEST_BYTES
    assert imports.MAX_FILES == 500
    assert 10 * mib == imports.MAX_PASTE_BYTES


# -------------------------------------------------------------------------------- secrets


def test_secrets_in_an_upload_never_appear_in_any_response(client: TestClient) -> None:
    responses = [
        send(client, "/import/files", good(client)),
        send(client, "/import/paste", good(client)),
    ]
    store = client.app.state.store  # type: ignore[attr-defined]
    ids = [
        s.id for d in store.devices() for s in [store.snapshot_at(d.hostname, _END, "config")] if s
    ]
    assert ids
    pages = ["/", "/devices", "/import", "/?q=password", "/?q=community", "/?q=secret"]
    pages += [f"/snapshots/{i}" for i in ids] + [f"/api/snapshots/{i}/lines" for i in ids]
    pages += ["/api/search?q=password", "/api/devices"]
    for page in pages:
        responses.append(client.get(page))
    for response in responses:
        for secret in (SECRET, SECRET_2, "hx5rVt7rPNoS4wqbXKX7m0"):
            assert secret not in response.text, response.request.url
    content = "\n".join(store.get_content(i) or "" for i in ids)
    assert SECRET not in content and SECRET_2 not in content
    assert "hostname SEC1" in content


def test_secrets_in_a_file_name_or_error_do_not_leak_into_the_stored_content(
    client: TestClient,
) -> None:
    # content that is rejected or skipped is not echoed back
    response = client.post(
        "/import/files",
        files=[("files", ("notes.txt", f"password 7 {SECRET}\n".encode(), "text/plain"))],
        headers=good(client),
    )
    assert response.status_code == 200 and SECRET not in response.text
    assert nothing_stored(client)
