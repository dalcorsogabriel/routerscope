from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from routerscope.model import Source
from routerscope.storage import InvalidInputError, Store

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
SRC = Source(kind="paste", uri="memory://t", importer="test")

CFG_V1 = """\
interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.0
 mac-address 0000.5e00.5301
router bgp 64496
 neighbor 192.0.2.2 remote-as 64497
 neighbor 198.51.100.1 remote-as 64497
"""
CFG_V2 = CFG_V1.replace("198.51.100.1", "198.51.100.9")


@pytest.fixture
def db() -> Store:
    s = Store.open(":memory:", redactor=lambda text, vendor: text)
    s.add_snapshot(
        CFG_V1, source=SRC, kind="config", captured_at=T0, hostname="PE1", vendor="cisco_ios"
    )
    s.add_snapshot(
        CFG_V2,
        source=SRC,
        kind="config",
        captured_at=T0 + timedelta(days=10),
        hostname="PE1",
        vendor="cisco_ios",
    )
    s.add_snapshot(
        "BGP summary\n neighbor 203.0.113.5 Up\n",
        source=SRC,
        kind="command_output",
        captured_at=T0 + timedelta(days=5),
        hostname="R2",
        vendor="huawei_vrp",
        command="display bgp peer",
    )
    return s


def texts(hits: list) -> list[str]:  # type: ignore[type-arg]
    return [h.text.strip() for h in hits]


def test_history_vs_latest(db: Store) -> None:
    both = db.search_lines(text=["198.51.100"])
    assert len(both) == 2
    assert both[0].captured_at > both[1].captured_at  # newest first
    latest = db.search_lines(text=["198.51.100"], latest_only=True)
    assert texts(latest) == ["neighbor 198.51.100.9 remote-as 64497"]


def test_conditions_apply_to_the_same_line(db: Store) -> None:
    hits = db.search_lines(text=["neighbor"], prefixes=[("192.0.2.0/24", "inside")], asns=[64497])
    assert texts(hits) == ["neighbor 192.0.2.2 remote-as 64497"] * 2
    assert db.search_lines(text=["interface"], asns=[64497]) == []


def test_all_typed_drivers(db: Store) -> None:
    assert db.search_lines(macs=["0000.5e00.5301"], latest_only=True)
    assert db.search_lines(interfaces=["Gi0/0/1"], vendor="cisco_ios", latest_only=True)
    assert db.search_lines(interfaces=["Gi0/0/1"], vendor="not_known_vendor") == []
    assert db.search_lines(asns=["AS64496"], latest_only=True)
    assert db.search_lines(prefixes=[("192.0.2.2", "exact")], latest_only=True)
    assert db.search_lines(prefixes=[("192.0.2.1", "covering")], latest_only=True)
    assert db.search_lines(prefixes=[("192.0.2.1", "overlaps")], latest_only=True)
    assert db.search_lines(communities=["64496:100"]) == []


def test_filters(db: Store) -> None:
    assert len(db.search_lines(text=["neighbor"], hostname="pe*", latest_only=True)) == 2
    assert len(db.search_lines(text=["neighbor"], hostname="P?1", latest_only=True)) == 2
    assert len(db.search_lines(text=["neighbor"], hostname="PE_")) == 0
    assert db.search_lines(text=["neighbor"], vendor="huawei_vrp")[0].hostname == "R2"
    assert db.search_lines(text=["neighbor"], vendor="huawei_vrp")[0].vendor == "huawei_vrp"
    assert len(db.search_lines(text=["neighbor"], command="display bgp")) == 1
    assert db.search_lines(text=["neighbor"], command="display%") == []
    assert len(db.search_lines(text=["neighbor"], kind="config", latest_only=True)) == 2


def test_since_until_time_travel(db: Store) -> None:
    cutoff = T0 + timedelta(days=1)
    old = db.search_lines(text=["198.51.100"], until=cutoff, latest_only=True)
    assert texts(old) == ["neighbor 198.51.100.1 remote-as 64497"]
    new = db.search_lines(text=["198.51.100"], since=cutoff)
    assert texts(new) == ["neighbor 198.51.100.9 remote-as 64497"]
    assert db.search_lines(text=["198.51.100"], since=T0 + timedelta(days=20)) == []


def test_exclude_short_terms_and_pagination(db: Store) -> None:
    hits = db.search_lines(text=["neighbor"], exclude=["198.51"], latest_only=True)
    assert texts(hits) == ["neighbor 192.0.2.2 remote-as 64497", "neighbor 203.0.113.5 Up"]
    short = db.search_lines(text=["Up"])
    assert texts(short) == ["neighbor 203.0.113.5 Up"]
    page1 = db.search_lines(text=["neighbor"], latest_only=True, limit=2)
    page2 = db.search_lines(text=["neighbor"], latest_only=True, limit=2, offset=2)
    assert len(page1) == 2 and len(page2) == 1
    assert {(h.snapshot_id, h.line_no) for h in page1}.isdisjoint(
        {(h.snapshot_id, h.line_no) for h in page2}
    )


def test_duplicates_collapsed_when_several_rows_match_a_line(db: Store) -> None:
    hits = db.search_lines(prefixes=[("192.0.2.0/24", "inside")], latest_only=True)
    keys = [(h.snapshot_id, h.line_no) for h in hits]
    assert len(keys) == len(set(keys))


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"text": [" "]},
        {"text": ["abc"], "offset": -1},
        {"macs": ["nope"]},
        {"prefixes": [("nope", "inside")]},
        {"prefixes": [("192.0.2.1", "bogus")]},
        {"interfaces": [" "]},
        {"asns": ["x"]},
        {"asns": [0]},
        {"text": ["abc"], "exclude": [" "]},
        {"text": ["abc"], "hostname": "bad host*"},
        {"text": ["abc"], "kind": "nope"},
        {"text": ["abc"], "vendor": "Bad Vendor"},
        {"text": ["abc"], "limit": 0},
    ],
)
def test_invalid_input(db: Store, kwargs: dict[str, object]) -> None:
    with pytest.raises(InvalidInputError):
        db.search_lines(**kwargs)  # type: ignore[arg-type]
