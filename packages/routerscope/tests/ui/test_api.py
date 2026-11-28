"""The JSON API."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

SECRET = "0822455D0A16"
XSS_SCRIPT = "<script>alert(1)</script>"
XSS_IMG = '"><img src=x onerror=alert(2)>'


def error_of(response_json: dict[str, object]) -> dict[str, object]:
    error = response_json["error"]
    assert isinstance(error, dict)
    return error


def test_search(client: TestClient, ids) -> None:
    response = client.get("/api/search", params={"q": "ip:192.0.2.0/24 device:PE1"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert body["hits"]
    assert body["has_more"] is False
    hit = body["hits"][0]
    assert set(hit) == {
        "snapshot_id",
        "hostname",
        "vendor",
        "kind",
        "command",
        "captured_at",
        "line_no",
        "text",
        "spans",
    }
    assert hit["hostname"] == "PE1"
    assert hit["spans"] and set(hit["spans"][0]) == {"start", "end", "kind"}
    span = hit["spans"][0]
    assert "192.0.2" in hit["text"][span["start"] : span["end"]]


def test_search_pagination(client: TestClient) -> None:
    first = client.get("/api/search", params={"q": "remote-as device:BULK", "limit": 50}).json()
    assert len(first["hits"]) == 50
    assert first["has_more"] is True
    assert first["next_offset"] == 50
    last = client.get("/api/search", params={"q": "remote-as device:BULK", "offset": 100}).json()
    assert len(last["hits"]) == 20
    assert last["has_more"] is False
    assert last["next_offset"] is None


def test_search_query_error_has_position(client: TestClient) -> None:
    response = client.get("/api/search", params={"q": "foo ip:not-an-ip"})
    assert response.status_code == 422
    error = error_of(response.json())
    assert error["status"] == 422
    assert isinstance(error["message"], str)
    assert error["position"] == 4
    assert "Traceback" not in response.text


def test_search_only_filter_is_a_query_error(client: TestClient) -> None:
    response = client.get("/api/search", params={"q": "device:PE1"})
    assert response.status_code == 422
    assert "position" in error_of(response.json())


def test_search_missing_q(client: TestClient) -> None:
    response = client.get("/api/search")
    assert response.status_code == 422
    assert "q" in str(error_of(response.json())["message"])


def test_search_limits_are_validated(client: TestClient) -> None:
    for params in (
        {"q": "remote-as", "limit": 0},
        {"q": "remote-as", "limit": 1001},
        {"q": "remote-as", "limit": "x"},
        {"q": "remote-as", "offset": -1},
        {"q": "remote-as", "offset": 10001},
    ):
        response = client.get("/api/search", params=params)
        assert response.status_code == 422, params
        assert error_of(response.json())["status"] == 422


def test_search_timeout_is_408(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.api import json_api
    from routerscope.services.search import SearchTimeoutError

    def boom(*args: object, **kwargs: object) -> None:
        raise SearchTimeoutError("search took too long", 0)

    monkeypatch.setattr(json_api, "search", boom)
    response = client.get("/api/search", params={"q": "remote-as"})
    assert response.status_code == 408
    assert error_of(response.json())["message"] == "search took too long"


def test_devices(client: TestClient) -> None:
    devices = client.get("/api/devices").json()["devices"]
    by_name = {d["hostname"]: d for d in devices}
    assert {"PE1", "R1", "BULK"} <= set(by_name)
    assert by_name["PE1"]["vendor"] == "cisco_ios"
    assert by_name["PE1"]["observations"] == 5


def test_snapshot(client: TestClient, ids) -> None:
    body = client.get(f"/api/snapshots/{ids.pe1_v1}").json()
    assert body["id"] == ids.pe1_v1
    assert body["hostname"] == "PE1"
    assert body["kind"] == "config"
    assert body["line_count"] > 10
    assert body["observations"] == 1


def test_snapshot_unknown_and_malformed(client: TestClient) -> None:
    assert client.get("/api/snapshots/" + "0" * 64).status_code == 404
    assert client.get("/api/snapshots/" + "0" * 64 + "/lines").status_code == 404
    bad = client.get("/api/snapshots/not-an-id")
    assert bad.status_code == 422
    assert "error" in bad.json()


def test_lines(client: TestClient, ids) -> None:
    body = client.get(f"/api/snapshots/{ids.pe1_v1}/lines", params={"from": 6, "to": 8}).json()
    assert [row["n"] for row in body["lines"]] == [6, 7, 8]
    assert body["lines"][0]["text"] == "hostname PE1"
    assert body["from"] == 6 and body["to"] == 8
    default = client.get(f"/api/snapshots/{ids.pe1_v1}/lines").json()
    assert default["from"] == 1 and len(default["lines"]) <= 200
    past_end = client.get(
        f"/api/snapshots/{ids.pe1_v1}/lines", params={"from": 5000, "to": 5001}
    ).json()
    assert past_end["lines"] == []


def test_lines_validation(client: TestClient, ids) -> None:
    url = f"/api/snapshots/{ids.pe1_v1}/lines"
    assert client.get(url, params={"from": 0}).status_code == 422
    assert client.get(url, params={"from": 5, "to": 4}).status_code == 422
    assert client.get(url, params={"from": 1, "to": 6000}).status_code == 422


def test_diff(client: TestClient, ids) -> None:
    body = client.get("/api/diff", params={"old": ids.pe1_v1, "new": ids.pe1_v2}).json()
    assert body["text_kind"] == "config"
    assert body["old"]["id"] == ids.pe1_v1 and body["new"]["id"] == ids.pe1_v2
    assert body["text"]["stats"] == {"added": 1, "removed": 1}
    assert body["semantic"] is not None
    assert any(
        f["field"] == "description" for c in body["semantic"]["changes"] for f in c["fields"]
    )


def test_diff_command_output_is_line_diff(client: TestClient, ids) -> None:
    body = client.get("/api/diff", params={"old": ids.out_v1, "new": ids.out_v2}).json()
    assert body["text_kind"] == "lines"
    assert body["text"]["added"] == 1 and body["text"]["removed"] == 1


def test_diff_errors(client: TestClient, ids) -> None:
    unknown = client.get("/api/diff", params={"old": "0" * 64, "new": ids.pe1_v2})
    assert unknown.status_code == 404
    mixed = client.get("/api/diff", params={"old": ids.pe1_v1, "new": ids.out_v1})
    assert mixed.status_code == 400
    assert "cannot diff" in str(error_of(mixed.json())["message"])
    assert client.get("/api/diff", params={"old": ids.pe1_v1}).status_code == 422


def test_diff_device(client: TestClient, ids) -> None:
    body = client.get("/api/diff/device", params={"hostname": "PE1"}).json()
    assert body["old"]["id"] == ids.pe1_v1 and body["new"]["id"] == ids.pe1_v2
    cmd = client.get(
        "/api/diff/device", params={"hostname": "PE1", "command": "show bgp summary"}
    ).json()
    assert cmd["text_kind"] == "lines"


def test_diff_device_errors(client: TestClient) -> None:
    assert client.get("/api/diff/device", params={"hostname": "R1"}).status_code == 404
    assert client.get("/api/diff/device", params={"hostname": "nobody"}).status_code == 404
    invalid = client.get("/api/diff/device", params={"hostname": "bad host!"})
    assert invalid.status_code == 400
    assert (
        client.get("/api/diff/device", params={"hostname": "PE1", "kind": "x"}).status_code == 422
    )


def test_json_never_contains_markup_characters(client: TestClient, ids) -> None:
    for url, params in (
        ("/api/search", {"q": "onerror"}),
        ("/api/search", {"q": "script"}),
        (f"/api/snapshots/{ids.xss}/lines", {}),
        ("/api/search", {"q": '"<script>" device:R1'}),
    ):
        response = client.get(url, params=params)
        assert response.status_code == 200
        assert "<" not in response.text and ">" not in response.text, url
    # The data survives the round trip exactly.
    lines = client.get(f"/api/snapshots/{ids.xss}/lines").json()["lines"]
    texts = [row["text"] for row in lines]
    assert f" description {XSS_SCRIPT}" in texts
    assert f" description {XSS_IMG}" in texts


def test_command_with_markup_is_escaped_in_json(client: TestClient) -> None:
    hits = client.get("/api/search", params={"q": "marker"}).json()["hits"]
    assert hits and hits[0]["command"] == f"show {XSS_SCRIPT}"


def test_no_secret_in_any_api_response(client: TestClient, ids) -> None:
    responses = [
        client.get("/api/search", params={"q": "password", "history": "yes"}),
        client.get("/api/search", params={"q": "password history:yes"}),
        client.get("/api/search", params={"q": SECRET}),
        client.get(f"/api/snapshots/{ids.pe1_v1}/lines", params={"from": 1, "to": 5000}),
        client.get("/api/diff", params={"old": ids.pe1_v1, "new": ids.pe1_v2}),
    ]
    for response in responses:
        assert SECRET not in response.text.replace(f'"query":"{SECRET}"', "")
        json.loads(response.text)
    password_hits = responses[1].json()["hits"]
    assert any("<redacted>" in h["text"] for h in password_hits)
    assert responses[2].json()["hits"] == []


def test_api_is_get_only(client: TestClient, ids) -> None:
    for method in ("post", "put", "delete", "patch"):
        response = getattr(client, method)("/api/search", params={"q": "x"})
        assert response.status_code == 405
        assert response.json()["error"]["status"] == 405
