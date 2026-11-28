# ruff: noqa: E501, RUF001, RUF028
"""Regression tests for the issues found in review of the search service."""

from __future__ import annotations

import sqlite3
import time
from datetime import UTC, datetime, timedelta

import pytest
from routerscope.model import Source
from routerscope.services.search import (
    MAX_HIGHLIGHT_LINE,
    MAX_LIMIT,
    MAX_OFFSET,
    Query,
    QueryError,
    SearchTimeoutError,
    highlight,
    parse_query,
    search,
)
from routerscope.storage import QueryTimeoutError, Store
from routerscope.storage import store as store_mod
from routerscope.storage.store import _contains, _LineConditions

NOW = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
SRC = Source(kind="paste", uri="memory://review", importer="test")


def make() -> Store:
    return Store.open(":memory:", redactor=lambda text, vendor: text)


def add(s: Store, content: str, host: str, vendor: str, minutes: int = 0) -> None:
    s.add_snapshot(
        content,
        source=SRC,
        kind="config",
        captured_at=T0 + timedelta(minutes=minutes),
        hostname=host,
        vendor=vendor,
    )


def run(s: Store, text: str, *, broad: bool, mp: pytest.MonkeyPatch) -> list[tuple]:  # type: ignore[type-arg]
    mp.setattr(store_mod, "_SELECTIVE_MAX", 0 if broad else 10**9)
    result = search(s, text, now=NOW, limit=200)
    return [(h.hostname, h.line_no, tuple((x.start, x.end) for x in h.spans)) for h in result.hits]


# ------------------------------------------------------------------ 1. plans and time limit

COMBOS = [
    "ip:192.0.2.0/24 mac:0000.5e00.5301",
    "ip:192.0.2.0/24 ip:192.0.2.0/30",
    "ip:192.0.2.0/24 community:64500:100",
    "covers:192.0.2.1 mac:0000.5e00.5301",
    "overlaps:192.0.2.0/24 asn:64501",
    "asn:64501 iface:Gi0/0/1",
    "community:64500:100 mac:0000.5e00.5301",
    "mac:0000.5e00.5301 asn:64501 community:64500:100",
    "neighbor ip:192.0.2.0/24 asn:64501",
]

TYPED_TABLES = ("ip_addrs", "macs", "asns", "communities", "interfaces")


@pytest.mark.parametrize("query", COMBOS)
@pytest.mark.parametrize("broad", [False, True])
def test_every_typed_probe_uses_an_index(query: str, broad: bool) -> None:
    with make() as s:
        add(s, "interface Gi0/0/1\n ip address 192.0.2.1 255.255.255.0\n", "R1", "cisco_ios")
        parsed = parse_query(query, now=NOW)
        cond = _LineConditions(
            parsed.text,
            parsed.exclude,
            [(f.network, f.relation) for f in parsed.ips],
            parsed.macs,
            parsed.asns,
            parsed.communities,
            parsed.interfaces,
            parsed.vendor,
        )
        for driver in cond.typed:  # whichever typed condition drives, the others are probes
            cond.typed_driver[broad] = driver
            source, where = cond.driver(broad=broad)
            sql = f"SELECT 1 FROM {source} WHERE {' AND '.join(where)}"
            if broad:
                sql += f" AND {cond.content_column} IN ('x')"
            plan = [str(r[3]) for r in s._conn.execute("EXPLAIN QUERY PLAN " + sql, cond.params)]
            scans = [d for d in plan if d.startswith("SCAN") and any(t in d for t in TYPED_TABLES)]
            assert not scans, plan
            # an address probe must never be answered from the range index (full-prefix scan)
            range_uses = [d for d in plan if "ix_ip_range" in d]
            assert len(range_uses) <= (0 if broad or driver[1] != "ip_addrs" else 1), plan


@pytest.mark.parametrize("broad", [False, True])
def test_combined_conditions_with_empty_or_missing_values(
    broad: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make() as s:
        add(
            s,
            "interface Gi0/0/1\n arp 192.0.2.1 0000.5e00.5301\n",
            "R1",
            "cisco_ios",
        )
        assert run(s, "ip:192.0.2.0/24 mac:0000.5e00.5301", broad=broad, mp=monkeypatch)
        assert run(s, "ip:203.0.113.0/24 mac:0000.5e00.5399", broad=broad, mp=monkeypatch) == []
        assert run(s, "ip:192.0.2.0/24 ip:203.0.113.0/24", broad=broad, mp=monkeypatch) == []
        assert run(s, "ip:192.0.2.0/24 asn:64999", broad=broad, mp=monkeypatch) == []
        assert run(s, "covers:192.0.2.1 community:64500:1", broad=broad, mp=monkeypatch) == []


def test_slow_search_is_stopped_and_the_store_stays_usable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make() as s:
        add(
            s,
            "\n".join(f"ip address 192.0.2.{n % 250} neighbor x" for n in range(3000)),
            "R1",
            "cisco_ios",
        )
        monkeypatch.setattr(store_mod, "_PROGRESS_OPS", 1)
        with pytest.raises(QueryTimeoutError, match="narrow the query"):
            s.search_lines(text=["neighbor"], timeout=0)
        with pytest.raises(SearchTimeoutError) as info:
            search(s, "ne device:R1", timeout=0)
        assert isinstance(info.value, QueryError)
        # the progress handler is gone and no cursor holds the lock
        assert s.search_lines(text=["neighbor"], timeout=None, limit=1)
        assert search(s, "neighbor", timeout=30).hits
        s.add_snapshot("more\n", source=SRC, kind="config", captured_at=NOW, hostname="R2")


# -------------------------------------------------------------------- 2. non-ASCII folding

FOLD_LINES = [
    "descr Straße 10.0.0.1",
    "CAFÉ 10.0.0.2",
    "last ÉCOLE",
    "xİy 10.0.0.3",
    "ﬁbre ﬂow ﬃ",
    "ΣΊΣΥΦΟΣ Привет МИР",
    "plain ascii line",
]
FOLD_TERMS = ["straße", "STRASSE", "café", "CAFE", "école", "ÉCOLE", "xİy", "xiy", "i̇", "ﬁbre",
              "fibre", "ﬂow", "flow", "ﬃ", "ffi", "σίσυφοσ", "привет", "мир", "ΜΙΡ", "ASCII"]  # fmt: skip


def test_rs_contains_agrees_with_the_fts_index() -> None:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE VIRTUAL TABLE f USING fts5(x, tokenize='trigram case_sensitive 0')")
    db.executemany("INSERT INTO f(x) VALUES (?)", [(line,) for line in FOLD_LINES])
    for term in FOLD_TERMS:
        if len(term) < 3:
            continue
        quoted = '"' + term.replace('"', '""') + '"'
        via_index = {r[0] for r in db.execute("SELECT x FROM f WHERE f MATCH ?", (quoted,))}
        via_function = {line for line in FOLD_LINES if _contains(line, term)}
        assert via_index == via_function, term


@pytest.mark.parametrize(
    "query",
    [
        "strasse",
        "straße",
        "STRASSE 10.0.0.1",
        "café",
        "café 10.0.0.2",
        "école",
        "ÉCOLE",
        "10.0.0.3 xİy",
        "10.0.0.3 xiy",
        "ﬁbre",
        "fibre",
        "σίσυφοσ",
        "МИР",
        "мир",
        "ai",
        "10.0.0.2 -café",
        "10.0.0.2 -CAFÉ",
        "10.0.0.2 -cafe",
        "10.0.0.2 -CAF",
        "10.0.0.1 -ß",
        "10.0.0.2 -É",
        "é",
        "É",
        "caf -é",
        "ge",
    ],  # fmt: skip
)
def test_plans_agree_on_non_ascii(query: str, monkeypatch: pytest.MonkeyPatch) -> None:
    with make() as s:
        add(s, "\n".join(FOLD_LINES), "R1", "cisco_ios")
        assert run(s, query, broad=False, mp=monkeypatch) == run(
            s, query, broad=True, mp=monkeypatch
        )


def test_short_terms_and_exclusions_fold_like_long_ones(monkeypatch: pytest.MonkeyPatch) -> None:
    with make() as s:
        add(s, "CAFÉ 10.0.0.2\nCafe 10.0.0.3\n", "R1", "cisco_ios")
        for broad in (False, True):
            assert run(s, "é", broad=broad, mp=monkeypatch)[0][1] == 1  # short term, folded
            assert run(s, "10.0.0.2 -café", broad=broad, mp=monkeypatch) == []
            assert [h[1] for h in run(s, "10.0.0.0/24 -café", broad=broad, mp=monkeypatch)] == [2]


# ------------------------------------------------------------------ 3. negated typed filters


@pytest.mark.parametrize(
    "text",
    [
        "x -vendor:ios",
        "x -device:R1",
        "x -kind:config",
        "x -ip:192.0.2.1",
        "x -since:7d",
        "x -asn:1",
    ],
)
def test_negated_filters_are_rejected(text: str) -> None:
    with pytest.raises(QueryError, match="negated filters are not supported") as info:
        parse_query(text, now=NOW)
    assert info.value.position == 2


def test_negation_of_text_and_quoted_filter_text_still_works() -> None:
    query = parse_query('x -foo:bar -"vendor:ios" -vrf:blue', now=NOW)
    assert query.exclude == ("foo:bar", "vendor:ios", "vrf:blue")


# --------------------------------------------------------------------- 4. highlight cost


def test_huge_lines_are_not_highlighted_and_stay_fast() -> None:
    query = parse_query("iface:Gi0/0/1 asn:64500 ip:192.0.2.0/24 neighbor", now=NOW)
    for line in ("a" * 100_000, "Gi0/0/1 " * 20_000, "1" * 100_000, "-a" * 50_000):
        started = time.perf_counter()
        assert highlight(line, query, "cisco_ios") == ()
        assert time.perf_counter() - started < 0.5
    long_but_ok = ("x" * (MAX_HIGHLIGHT_LINE - 10)) + " Gi0/0/1"
    started = time.perf_counter()
    assert highlight(long_but_ok, query, "cisco_ios")
    assert time.perf_counter() - started < 0.5


def test_a_stored_huge_line_is_searchable() -> None:
    with make() as s:
        add(s, "interface Gi0/0/1\n" + "a" * 100_000 + " neighbor\n", "R1", "cisco_ios")
        started = time.perf_counter()
        hits = search(s, "neighbor").hits
        assert time.perf_counter() - started < 2
        assert hits[0].spans == ()


# -------------------------------------------------------------------- 5. argument checks


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"limit": True}, TypeError),
        ({"limit": 1.5}, TypeError),
        ({"limit": "5"}, TypeError),
        ({"limit": 0}, ValueError),
        ({"limit": MAX_LIMIT + 1}, ValueError),
        ({"limit": 10**30}, ValueError),
        ({"offset": False}, TypeError),
        ({"offset": None}, TypeError),
        ({"offset": -1}, ValueError),
        ({"offset": MAX_OFFSET + 1}, ValueError),
        ({"offset": 10**30}, ValueError),
        ({"now": "2026-01-01"}, TypeError),
    ],
)
def test_bad_arguments_get_clear_errors(kwargs: dict[str, object], error: type[Exception]) -> None:
    with make() as s, pytest.raises(error):
        search(s, "neighbor", **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("query", [None, 5, b"x", ["a"], object()])
def test_query_must_be_text_or_query(query: object) -> None:
    with make() as s, pytest.raises(TypeError, match="query must be"):
        search(s, query)  # type: ignore[arg-type]


def test_deep_offset_message_suggests_narrowing() -> None:
    with make() as s, pytest.raises(ValueError, match="narrow the query"):
        search(s, "x", offset=MAX_OFFSET + 1)


def test_oversized_values_in_a_query_object_are_query_errors() -> None:
    with make() as s:
        add(s, "router bgp 64500\n", "R1", "cisco_ios")
        with pytest.raises(QueryError):
            search(s, Query(asns=(10**30,)))
        with pytest.raises(QueryError):
            search(s, Query(asns=(-1,)))


# ----------------------------------------------------------------- 6. interface highlighting

IFACE_DATA = [
    ("C1", "cisco_ios", "interface GigabitEthernet0/0/1\n interface Gi0/0/1\n interface Te0/0/1 d"),
    ("H1", "huawei_vrp", "interface GE0/0/1\n interface GigabitEthernet0/0/1\n interface 10GE1/0/1"),
    ("J1", "juniper_junos", "interface ge-0/0/1\n set interfaces xe-0/0/1 unit 0\n ae0"),
    ("M1", "mikrotik_ros7", "/interface ethernet set [ find default-name=ether1 ]\n add interface=sfp-sfpplus1"),
    ("N1", "nokia_sros", 'port 1/1/1\n port 1/1/c1/1\n interface "to-PE" port 1/1/1'),
    ("O1", "ipinfusion_ocnos", "interface xe1\n interface Ethernet0/1\n interface lo0"),
]  # fmt: skip


@pytest.mark.parametrize("broad", [False, True])
@pytest.mark.parametrize(
    "name",
    ["Gi0/0/1", "GigabitEthernet0/0/1", "GE0/0/1", "Te0/0/1", "ge-0/0/1", "xe-0/0/1", "ae0",
     "ether1", "sfp-sfpplus1", "1/1/1", "1/1/c1/1", "xe1", "Ethernet0/1", "lo0", "10GE1/0/1"],
)  # fmt: skip
def test_every_interface_hit_is_highlighted(
    name: str, broad: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make() as s:
        for n, (host, vendor, text) in enumerate(IFACE_DATA):
            add(s, text, host, vendor, n)
        monkeypatch.setattr(store_mod, "_SELECTIVE_MAX", 0 if broad else 10**9)
        for extra in ("", " vendor:vrp", " vendor:ios", " vendor:junos"):
            for hit in search(s, f"iface:{name}{extra}", now=NOW, limit=100).hits:
                assert hit.spans, (name, extra, hit.hostname, hit.text)
                for span in hit.spans:
                    assert hit.text[span.start : span.end]


# ----------------------------------------------------------------------------- 7. time range


def test_since_after_until_is_an_error() -> None:
    with pytest.raises(QueryError, match="since is later than until"):
        parse_query("x since:2026-02-01 until:2026-01-01", now=NOW)
    parse_query("x since:2026-01-01 until:2026-01-01", now=NOW)


@pytest.mark.parametrize("term", ["straße", "café", "ÉCOLE", "xİy", "ﬁbre", "σίσυφοσ", "МИР", "É"])
def test_text_hits_on_non_ascii_lines_are_highlighted(term: str) -> None:
    with make() as s:
        add(s, "\n".join(FOLD_LINES), "R1", "cisco_ios")
        hits = search(s, term).hits
        assert hits
        for hit in hits:
            assert hit.spans
            assert all(hit.text[x.start : x.end] for x in hit.spans)
