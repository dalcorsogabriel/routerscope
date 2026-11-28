"""Shared fixtures: a database filled through the real ingestion pipeline with synthetic data."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from routerscope.api import create_app
from routerscope.capture.importers.base import ImportItem
from routerscope.model import Source
from routerscope.sanitize import redact_secrets
from routerscope.services.ingest import ingest
from routerscope.storage import Store

DATA = Path(__file__).resolve().parents[1] / "data" / "configs"
T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
SRC = Source(kind="paste", uri="memory://ui-test", importer="test")

XSS_SCRIPT = "<script>alert(1)</script>"
XSS_IMG = '"><img src=x onerror=alert(2)>'
SECRET = "0822455D0A16"


@dataclass(frozen=True)
class Ids:
    pe1_v1: str
    pe1_v2: str
    out_v1: str
    out_v2: str
    xss: str
    bulk: str
    session: str


def _item(
    content: str,
    *,
    hostname: str,
    at: datetime,
    kind: str = "config",
    vendor: str | None = None,
    command: str | None = None,
) -> ImportItem:
    return ImportItem(
        content=content,
        kind=kind,  # type: ignore[arg-type]
        captured_at=at,
        source=SRC,
        hostname=hostname,
        vendor=vendor,
        command=command,
    )


def build_database(path: Path) -> Ids:
    ios = (DATA / "cisco_ios" / "pe1.cfg").read_text(encoding="utf-8")
    v1 = ios + f"username admin password 7 {SECRET}\n"
    v2 = v1.replace("description Customer A", "description Customer A (migrated)")
    assert v2 != v1
    out1 = "BGP summary\n192.0.2.2 4 64497 Established\n198.51.100.1 4 64498 Idle\n"
    out2 = out1.replace("Idle", "Established")
    xss_cfg = (
        "hostname R1\n"
        "interface GigabitEthernet0/0/1\n"
        f" description {XSS_SCRIPT}\n"
        f" description {XSS_IMG}\n"
        " ip address 192.0.2.17 255.255.255.252\n"
    )
    bulk = "hostname BULK\n" + "".join(
        f"neighbor 198.51.100.{n} remote-as 6449{n % 10}\n" for n in range(1, 121)
    )
    session = "PE1#show clock\n10:00:00 UTC\nPE1#\n"
    items = [
        _item(v1, hostname="PE1", at=T0, vendor="cisco_ios"),
        _item(v2, hostname="PE1", at=T0 + timedelta(days=1), vendor="cisco_ios"),
        _item(out1, hostname="PE1", at=T0, kind="command_output", command="show bgp summary"),
        _item(
            out2,
            hostname="PE1",
            at=T0 + timedelta(days=1),
            kind="command_output",
            command="show bgp summary",
        ),
        _item(xss_cfg, hostname="R1", at=T0, vendor="cisco_ios"),
        _item(
            "x marker line\n",
            hostname="R1",
            at=T0,
            kind="command_output",
            command=f"show {XSS_SCRIPT}",
        ),
        _item(bulk, hostname="BULK", at=T0),
        _item(session, hostname="PE1", at=T0 + timedelta(hours=1), kind="session"),
    ]
    with Store.open(path, redactor=redact_secrets) as store:
        report = ingest(store, items)
        assert not report.errors, report.errors
        ids = report.snapshot_ids
    return Ids(
        pe1_v1=ids[0],
        pe1_v2=ids[1],
        out_v1=ids[2],
        out_v2=ids[3],
        xss=ids[4],
        bulk=ids[6],
        session=ids[7],
    )


@pytest.fixture(scope="session")
def _db(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Ids]:
    path = tmp_path_factory.mktemp("ui") / "routerscope.db"
    return path, build_database(path)


@pytest.fixture
def db_path(_db: tuple[Path, Ids]) -> Path:
    return _db[0]


@pytest.fixture
def ids(_db: tuple[Path, Ids]) -> Ids:
    return _db[1]


@pytest.fixture
def client(db_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(db_path), base_url="http://127.0.0.1") as test_client:
        yield test_client
