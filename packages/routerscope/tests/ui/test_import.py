"""The import page: files, folders, paste, samples, first run and empty state."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from routerscope.api import create_app
from routerscope.sanitize import redact_secrets
from routerscope.services import importing
from routerscope.services.samples import SAMPLE_FILES
from routerscope.storage import Store
from routerscope.ui import imports

DATA = Path(__file__).resolve().parents[1] / "data"
IOS = (DATA / "configs" / "cisco_ios" / "pe1.cfg").read_bytes()
SESSION = (DATA / "importers" / "securecrt.log").read_bytes()


@pytest.fixture
def writable(tmp_path: Path) -> Iterator[TestClient]:
    """A fresh app on a database that does not exist yet (the first run)."""
    path = tmp_path / "data" / "rs.db"
    with TestClient(create_app(path, create=True), base_url="http://127.0.0.1") as client:
        yield client


def post_headers(client: TestClient, **extra: str) -> dict[str, str]:
    return {
        "Origin": "http://127.0.0.1",
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": client.app.state.csrf_token,  # type: ignore[attr-defined]
        **extra,
    }


def upload(client: TestClient, *files: tuple[str, bytes], htmx: bool = True) -> Any:
    parts = [("files", (name, data, "application/octet-stream")) for name, data in files]
    extra = {"HX-Request": "true"} if htmx else {}
    return client.post("/import/files", files=parts, headers=post_headers(client, **extra))


def stored_count(client: TestClient) -> int:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return 0 if store.is_empty() else len(store.devices()) or 1


# ------------------------------------------------------------------------------ first run


def test_create_makes_the_database_and_without_create_it_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "rs.db"
    with pytest.raises(FileNotFoundError):
        create_app(path)
    assert not path.exists()
    with TestClient(create_app(path, create=True)):
        pass
    assert path.is_file()


def test_empty_database_shows_the_friendly_empty_state(writable: TestClient) -> None:
    html = writable.get("/").text
    assert "Nothing here yet" in html
    assert 'href="/import"' in html and "Import files" in html
    assert "Try it with sample data" in html and 'hx-post="/import/samples"' in html
    assert 'id="q"' in html  # the search box is still there
    assert "Nothing here yet" not in writable.get("/?q=x").text


def test_empty_state_goes_away_once_something_is_stored(writable: TestClient) -> None:
    assert upload(writable, ("r1.cfg", IOS)).status_code == 200
    assert "Nothing here yet" not in writable.get("/").text


def test_nav_has_an_import_link(writable: TestClient) -> None:
    html = writable.get("/devices").text
    assert '<a href="/import">Import</a>' in html


# ------------------------------------------------------------------------------- the page


def test_import_page_has_the_controls_and_documents_the_limits(writable: TestClient) -> None:
    html = writable.get("/import").text
    assert 'id="dropzone"' in html and "multiple" in html
    assert "webkitdirectory" in html
    assert 'name="text"' in html and "Paste terminal output or a config" in html
    assert 'name="hostname"' in html and 'name="command"' in html
    assert f"{imports.MAX_FILES} files" in html and "50 MB" in html and "200 MB" in html
    token = writable.app.state.csrf_token  # type: ignore[attr-defined]
    assert f'<meta name="csrf-token" content="{token}">' in html
    assert f'hx-headers=\'{{"X-CSRF-Token": "{token}"}}\'' in html


def test_import_page_has_no_inline_script_or_style(writable: TestClient) -> None:
    for path in ("/import", "/"):
        html = writable.get(path).text
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), path
        assert " style=" not in html and "<style" not in html
        assert not re.search(r"\son[a-z]+=", html)


def test_token_differs_between_apps(tmp_path: Path) -> None:
    a = create_app(tmp_path / "a.db", create=True)
    b = create_app(tmp_path / "b.db", create=True)
    assert a.state.csrf_token != b.state.csrf_token and len(a.state.csrf_token) >= 40
    a.state.store.close()
    b.state.store.close()


# ---------------------------------------------------------------------------------- files


def test_upload_stores_parses_and_links_the_device(writable: TestClient) -> None:
    response = upload(writable, ("backup/pe1.cfg", IOS), ("session.log", SESSION))
    assert response.status_code == 200
    html = response.text
    assert "<html" not in html  # an htmx fragment
    assert "backup/pe1.cfg" in html and "session.log" in html
    assert "stored" in html and "parsed" in html
    assert 'href="/devices/PE1/diff"' in html and "device%3APE1" in html
    assert "R1" in html
    names = [d.hostname for d in writable.app.state.store.devices()]  # type: ignore[attr-defined]
    assert names == ["PE1", "R1"]
    assert "PE1" in writable.get("/devices").text
    assert "<mark" in writable.get("/?q=hostname+device%3APE1").text


def test_a_plain_post_gets_the_whole_page(writable: TestClient) -> None:
    response = upload(writable, ("pe1.cfg", IOS), htmx=False)
    assert response.status_code == 200
    assert "<html" in response.text and "Imported" in response.text


def test_folder_upload_keeps_paths_drops_dotdot_and_ignores_hidden_files(
    writable: TestClient,
) -> None:
    response = upload(
        writable,
        ("site/core/pe1.cfg", IOS),
        ("../../etc/evil.cfg", IOS.replace(b"hostname PE1", b"hostname EVIL")),
        ("site/.git/config", b"[core]\n"),
        ("site/.hidden.cfg", IOS),
        ("C:\\backups\\win.log", SESSION),
    )
    html = response.text
    assert "site/core/pe1.cfg" in html
    assert "etc/evil.cfg" in html and "../" not in html
    assert ".git" not in html and ".hidden" not in html
    assert "win.log" in html and "C:" not in html


def test_per_file_reasons_match_the_cli(writable: TestClient) -> None:
    response = upload(
        writable,
        ("blob.bin", b"\x00\x01\x02\x03" * 100),
        ("empty.txt", b"   \n"),
        ("notes.txt", b"just some words\nnothing to see here\n"),
        ("pe1.cfg", IOS),
    )
    html = response.text
    assert "skipped" in html and "binary file" in html
    assert "empty.txt is empty" in html or "is empty" in html
    assert "neither a terminal log" in html
    assert "<strong>1</strong> stored" in html
    # the same sentences as the CLI uses, because the logic is shared
    store: Store = writable.app.state.store  # type: ignore[attr-defined]
    cli_like = importing.import_bytes(
        store, "notes.txt", b"just some words\n", importing.ImportOptions()
    )
    assert cli_like.skipped and "neither a terminal log" in cli_like.skipped


def test_utf16_upload_is_decoded(writable: TestClient) -> None:
    upload(writable, ("pe1.cfg", IOS.decode().encode("utf-16")))
    assert [d.hostname for d in writable.app.state.store.devices()] == ["PE1"]  # type: ignore[attr-defined]


def test_non_multipart_and_empty_uploads_are_refused(writable: TestClient) -> None:
    bad = writable.post("/import/files", data={"x": "y"}, headers=post_headers(writable))
    assert bad.status_code == 415
    empty = writable.post(
        "/import/files", files={"other": ("a.txt", b"x")}, headers=post_headers(writable)
    )
    assert empty.status_code == 400 and "No files" in empty.text


def test_uploads_never_spill_to_a_temporary_file(writable: TestClient) -> None:
    parser = imports._MemoryMultiPartParser
    assert parser.spool_max_size > imports.MAX_REQUEST_BYTES  # a part never rolls over to disk


# ---------------------------------------------------------------------------------- paste


def paste(client: TestClient, text: str, **fields: str) -> Any:
    return client.post(
        "/import/paste",
        data={"text": text, **fields},
        headers=post_headers(client, **{"HX-Request": "true"}),
    )


def test_paste_a_config(writable: TestClient) -> None:
    response = paste(writable, IOS.decode())
    assert response.status_code == 200 and "PE1" in response.text
    assert [d.hostname for d in writable.app.state.store.devices()] == ["PE1"]  # type: ignore[attr-defined]


def test_paste_with_hostname_and_command(writable: TestClient) -> None:
    out = "Neighbor  V  AS\n192.0.2.2 4 64497 Established\n"
    response = paste(writable, out, hostname="PE9", command="show ip bgp summary")
    assert response.status_code == 200 and "PE9" in response.text
    hits = writable.get("/?q=Established+device%3APE9").text
    assert "show ip bgp summary" in hits


def test_paste_without_a_command_explains_what_is_missing(writable: TestClient) -> None:
    response = paste(writable, "just a bare output\nof something\n")
    assert response.status_code == 200
    assert "cannot tell what was pasted" in response.text
    assert "<strong>0</strong> stored" in response.text


def test_paste_empty(writable: TestClient) -> None:
    assert "nothing to import" in paste(writable, "").text


# --------------------------------------------------------------------------------- samples


def test_samples_import_every_vendor_and_two_versions(writable: TestClient) -> None:
    response = writable.post(
        "/import/samples", headers=post_headers(writable, **{"HX-Request": "true"})
    )
    assert response.status_code == 200
    assert "sample data" in response.text.lower()
    store: Store = writable.app.state.store  # type: ignore[attr-defined]
    devices = {d.hostname: d for d in store.devices()}
    vendors = {d.vendor for d in devices.values()}
    assert {
        "cisco_ios",
        "cisco_xr",
        "huawei_vrp",
        "ipinfusion_ocnos",
        "juniper_junos",
        "mikrotik_ros7",
        "nokia_sros",
    } <= vendors
    assert devices["PE1"].observations >= 2
    diff = writable.get("/devices/PE1/diff")
    assert diff.status_code == 200 and "Customer A (migrated)" in diff.text
    assert "Nothing here yet" not in writable.get("/").text
    # the sample set is tagged and one search finds it
    conn = sqlite3.connect(str(store_path(writable)))
    try:
        importers = {r[0] for r in conn.execute("SELECT DISTINCT importer FROM sources")}
    finally:
        conn.close()
    assert importers == {"sample"}
    assert "mark" in writable.get("/?q=customer").text


def store_path(client: TestClient) -> Path:
    row = client.app.state.store._conn.execute("PRAGMA database_list").fetchone()  # type: ignore[attr-defined]
    return Path(row[2])


def test_samples_can_be_imported_twice(writable: TestClient) -> None:
    for _ in range(2):
        assert writable.post("/import/samples", headers=post_headers(writable)).status_code == 200


def test_sample_files_are_all_packaged() -> None:
    from importlib import resources

    folder = resources.files("routerscope") / "samples"
    for name, _when in SAMPLE_FILES:
        assert (folder / name).is_file(), name


# ------------------------------------------------------------------------- CLI parity


@pytest.mark.parametrize(
    "path",
    sorted((DATA / "importers").glob("*.log")) + sorted((DATA / "configs").glob("*/*.cfg")),
    ids=lambda p: p.name,
)
def test_upload_and_cli_logic_give_the_same_result(path: Path, tmp_path: Path) -> None:
    opts = importing.ImportOptions()
    with Store.open(tmp_path / "a.db", redactor=redact_secrets) as a:
        (cli_report,) = importing.import_path(a, str(path), opts)
    with Store.open(tmp_path / "b.db", redactor=redact_secrets) as b:
        ui_report = importing.import_bytes(b, path.name, path.read_bytes(), opts)
    assert (cli_report.stored, cli_report.parsed, cli_report.errors) == (
        ui_report.stored,
        ui_report.parsed,
        ui_report.errors,
    )
    assert cli_report.snapshot_ids == ui_report.snapshot_ids or not cli_report.stored
