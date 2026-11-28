"""ASNs that only a parser can place (table columns) are indexed from the parsed peers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from routerscope.capture.importers.base import ImportItem
from routerscope.model import Source
from routerscope.sanitize import redact_secrets
from routerscope.services.ingest import ingest
from routerscope.storage import Store

DATA = Path(__file__).resolve().parents[1] / "data" / "commands"
T0 = datetime(2026, 1, 1, tzinfo=UTC)
SRC = Source(kind="paste", uri="paste", importer="test")


def _peer_cases() -> list[tuple[Path, int, int]]:
    """(output file, line, remote AS) for every golden output that has BGP peers."""
    cases = []
    for expected in sorted(DATA.glob("*/*.expected.json")):
        data = json.loads(expected.read_text(encoding="utf-8"))
        objects = data.get("objects") or [] if isinstance(data, dict) else []
        for obj in objects:
            if obj.get("kind") == "bgp_peer":
                txt = expected.with_name(expected.name.replace(".expected.json", ".txt"))
                cases.append((txt, obj["ref"]["line_start"], obj["remote_as"]))
    return cases


CASES = _peer_cases()


def test_there_are_peer_outputs_for_several_vendors() -> None:
    assert len({path.parent.name for path, _, _ in CASES}) >= 5


@pytest.mark.parametrize(("path", "line", "asn"), CASES, ids=lambda v: str(v)[-40:])
def test_parsed_peer_asn_is_searchable_at_its_line(path: Path, line: int, asn: int) -> None:
    command = path.with_suffix(".cmd").read_text(encoding="utf-8").strip()
    item = ImportItem(
        content=path.read_text(encoding="utf-8"),
        kind="command_output",
        captured_at=T0,
        source=SRC,
        hostname="R1",
        vendor=path.parent.name,
        command=command,
    )
    with Store.open(":memory:", redactor=redact_secrets) as store:
        report = ingest(store, [item])
        assert report.parsed == 1, report.errors
        hits = store.find_asn(asn)
        assert line in {hit.line_no for hit in hits}


def test_reparsing_does_not_duplicate_rows() -> None:
    path, _, asn = CASES[0]
    command = path.with_suffix(".cmd").read_text(encoding="utf-8").strip()
    item = ImportItem(
        content=path.read_text(encoding="utf-8"),
        kind="command_output",
        captured_at=T0,
        source=SRC,
        hostname="R1",
        vendor=path.parent.name,
        command=command,
    )
    with Store.open(":memory:", redactor=redact_secrets) as store:
        ingest(store, [item])
        before = len(store.find_asn(asn))
        ingest(store, [item])
        assert len(store.find_asn(asn)) == before
