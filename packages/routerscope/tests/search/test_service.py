from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from routerscope.services.search import (
    MAX_LIMIT,
    Query,
    QueryError,
    SearchHit,
    Span,
    context,
    highlight,
    parse_query,
    search,
)
from routerscope.storage import Store

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)  # same as conftest
NOW = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)


def run(store: Store, text: str, **kw: object) -> list[SearchHit]:
    return list(search(store, text, now=NOW, **kw).hits)  # type: ignore[arg-type]


def lines(hits: list[SearchHit]) -> list[str]:
    return [h.text.strip() for h in hits]


def hosts(hits: list[SearchHit]) -> set[str | None]:
    return {h.hostname for h in hits}


def marked(hit: SearchHit) -> list[str]:
    return [hit.text[s.start : s.end] for s in hit.spans]


def test_free_text_defaults_to_latest(store: Store) -> None:
    hits = run(store, "neighbor 198.51.100.")
    # IP-like prefix is not valid as an address, so it is text; latest PE1 config only
    assert lines(hits) == [
        "neighbor 198.51.100.9 remote-as 64502",
        "neighbor 198.51.100.9 send-community",
    ]
    assert {h.hostname for h in hits} == {"PE1"}
    assert all(h.vendor == "cisco_ios" and h.kind == "config" and h.command is None for h in hits)


def test_history_includes_old_snapshots_newest_first(store: Store) -> None:
    hits = run(store, "neighbor 198.51.100. history:yes")
    assert len(hits) == 4
    assert [h.captured_at for h in hits] == sorted((h.captured_at for h in hits), reverse=True)
    assert [h.line_no for h in hits[:2]] == sorted(h.line_no for h in hits[:2])
    assert search(store, "neighbor 198.51.100. history:yes").query.history is True


def test_ip_filters(store: Store) -> None:
    inside = run(store, "ip:192.0.2.0/24")
    assert {"PE1", "R1"} <= hosts(inside)
    host = run(store, "ip:192.0.2.2")
    assert {h.hostname for h in host} == {"PE1"}
    assert {h.kind for h in host} == {"config", "command_output"}
    assert marked(host[0]) == ["192.0.2.2"]
    assert hosts(run(store, "covers:192.0.2.2")) == {"R1", "PE1"}  # R1 has 192.0.2.0/30
    covering = run(store, "covers:192.0.2.1")
    assert any("255.255.255.252" in h.text for h in covering)
    assert marked(covering[0])[0].startswith("192.0.2.")
    assert run(store, "overlaps:192.0.2.0/24")
    assert run(store, "ip:198.18.0.0/15") == []


def test_ipv6_filter_and_bare_ipv6(store: Store) -> None:
    explicit = run(store, "ip:2001:db8::/32")
    bare = run(store, "2001:db8:2::2")
    assert {h.hostname for h in explicit} == {"PE1", "PE2"}
    assert lines(bare) == ["peer 2001:db8:2::2 as-number 64511"]
    assert marked(bare[0]) == ["2001:db8:2::2"]
    assert run(store, "covers:2001:db8:1::5")[0].hostname == "PE1"


def test_mac_in_any_notation(store: Store) -> None:
    for notation in [
        "0000.5e00.5301",
        "00:00:5e:00:53:01",
        "00-00-5E-00-53-01",
        "mac:0000.5E00.5301",
    ]:
        hits = run(store, notation)
        assert lines(hits) == ["mac-address 0000.5e00.5301"], notation
        assert marked(hits[0]) == ["0000.5e00.5301"]


def test_asn_and_community(store: Store) -> None:
    hits = run(store, "asn:64511")
    assert hosts(hits) == {"PE2"}
    assert marked(hits[0]) == ["64511"]
    assert hosts(run(store, "asn:AS64511")) == {"PE2"}
    cl = run(store, "community:64500:200")
    assert lines(cl) == ["ip community-list standard CL1 permit 64500:200"]
    assert marked(cl[0]) == ["64500:200"]
    assert run(store, "community:64500:100") == []
    assert len(run(store, "community:64500:100 history:yes")) == 1
    well_known = run(store, "community:no-export")
    assert marked(well_known[0]) == ["no-export"]
    assert run(store, "community:64500:1:2") == []


def test_interface_aliases(store: Store) -> None:
    short = run(store, "iface:Gi0/0/1")
    assert hosts(short) == {"PE1", "PE2"}  # Cisco and Huawei both spell it GigabitEthernet
    assert all(any(m.lower().startswith("gigabitethernet") for m in marked(h)) for h in short)
    assert hosts(run(store, "iface:Gi0/0/1 vendor:vrp")) == {"PE2"}
    assert hosts(run(store, "iface:GigabitEthernet0/0/1 vendor:ios")) == {"PE1"}
    junos = run(store, "iface:ge-0/0/1")
    assert hosts(junos) == {"J1"}
    assert marked(junos[0]) == ["ge-0/0/1"]
    ros = run(store, "iface:ether1")
    assert hosts(ros) == {"R1"}


def test_device_vendor_kind_cmd_filters(store: Store) -> None:
    assert hosts(run(store, "neighbor device:PE1")) == {"PE1"}
    assert hosts(run(store, "peer device:pe*")) == {"PE2"}
    assert hosts(run(store, "address device:R?")) == {"R1"}
    assert hosts(run(store, "address vendor:junos")) == {"J1"}
    assert hosts(run(store, "address vendor:routeros")) == {"R1"}
    assert hosts(run(store, "AS kind:output")) == {"PE1"}
    assert hosts(run(store, "clock kind:session")) == {"PE1"}
    assert hosts(run(store, "AS kind:config")) >= {"PE1"}
    out = run(store, 'AS cmd:"show ip bgp"')
    assert {h.command for h in out} == {"show ip bgp summary"}
    assert run(store, 'AS cmd:"show ipv6"') == []
    assert run(store, "AS device:NOPE") == []


def test_since_until_and_time_travel(store: Store) -> None:
    # latest PE1 config is day 30; before that the day-0 config was the latest
    before = run(store, "198.51.100.1 until:2026-01-15")
    assert {h.captured_at for h in before} == {T0}
    after = run(store, "198.51.100.9 since:2026-01-15")
    assert {h.captured_at for h in after} == {T0 + timedelta(days=30)}
    assert run(store, "198.51.100.1 since:2026-01-15") == []
    assert run(store, "198.51.100.1") == []  # superseded by the day-30 config
    window = run(store, "bgp since:2026-01-05 until:2026-01-20 kind:config")
    assert hosts(window) == {"PE2", "R1"}
    day = run(store, "ip:192.0.2.1 until:2026-01-02")  # the whole day 2026-01-02 counts
    assert any(h.command == "show ip bgp summary" for h in day)


def test_relative_since(store: Store) -> None:
    # NOW is 2026-03-01 12:00; the newest snapshot (session) is day 40 = 2026-02-10
    assert run(store, "clock since:10d") == []
    assert lines(run(store, "clock since:30d")) == ["PE1# show clock"]
    hits = list(search(store, "clock since:30d", now=T0 + timedelta(days=45)).hits)
    assert lines(hits) == ["PE1# show clock"]


def test_combinations_apply_to_one_line(store: Store) -> None:
    both = run(store, "neighbor ip:192.0.2.0/24 asn:64501 device:PE1")
    assert lines(both) == ["neighbor 192.0.2.2 remote-as 64501"]
    assert spans_kinds(both[0]) == ["text", "ip", "asn"]
    assert run(store, "neighbor asn:64511 ip:192.0.2.0/24") == []
    assert lines(run(store, "peer 203.0.113.2 -ipv6")) == ["peer 203.0.113.2 as-number 64511"]
    excluded = run(store, "asn:64511 -ipv6 -2001:db8")
    assert lines(excluded) == ["peer 203.0.113.2 as-number 64511"]


def spans_kinds(hit: SearchHit) -> list[str]:
    return [s.kind for s in hit.spans]


def test_short_terms_and_special_characters(store: Store) -> None:
    assert hosts(run(store, "ge")) >= {"J1"}  # 2 characters: LIKE scan
    assert run(store, "ge device:J1")[0].hostname == "J1"
    assert run(store, "ip address -add device:R1") == []
    assert run(store, "100%") == []
    assert run(store, "_") == []
    assert run(store, 'description "uplink to"')[0].hostname == "PE1"
    for text in ["AND OR NOT", 'a"b', "(foo", "foo*", "x:y:z", "^foo", "NEAR(a b)", "\\", "foo\\"]:
        run(store, text)  # never an error: terms are always quoted for FTS


def test_pagination(store: Store) -> None:
    everything = run(store, "neighbor history:yes", limit=MAX_LIMIT)
    assert len(everything) >= 5
    seen: list[SearchHit] = []
    offset = 0
    while True:
        page = search(store, "neighbor history:yes", now=NOW, limit=2, offset=offset)
        assert len(page.hits) <= 2
        assert page.offset == offset
        seen += page.hits
        if page.next_offset is None:
            assert not page.has_more
            break
        assert page.has_more
        offset = page.next_offset
    assert [(h.snapshot_id, h.line_no) for h in seen] == [
        (h.snapshot_id, h.line_no) for h in everything
    ]
    assert len({(h.snapshot_id, h.line_no) for h in seen}) == len(seen)


def test_highlight_text_spans_case_insensitive_and_merged(store: Store) -> None:
    hit = run(store, "NEIGHBOR 192.0.2.2 device:PE1")[0]
    assert marked(hit) == ["neighbor", "192.0.2.2"]
    merged = highlight("abcdef", Query(text=("abc", "cde", "xyz")))
    assert merged == (Span(0, 5, "text"),)
    assert highlight("abc", Query(text=("abc", "ab"))) == (Span(0, 3, "text"),)


def test_highlight_without_match_kinds() -> None:
    q = parse_query("iface:1/1/1 asn:64500 community:64500:100", now=NOW)
    text = "port 1/1/1 AS64500 64500:100 x"
    assert [text[s.start : s.end] for s in highlight(text, q, "nokia_sros")] == [
        "1/1/1",
        "AS64500",
        "64500:100",
    ]
    q2 = parse_query("ip:192.0.2.0/24 covers:2001:db8::1 overlaps:10.0.0.0/8", now=NOW)
    text2 = "192.0.2.5 192.0.2.0/24 198.51.100.1 2001:db8::/32 2001:db8::1 10.1.0.0/16 ::1"
    assert [text2[s.start : s.end] for s in highlight(text2, q2)] == [
        "192.0.2.5",
        "192.0.2.0/24",
        "2001:db8::/32",
        "2001:db8::1",
        "10.1.0.0/16",
    ]
    q3 = parse_query("iface:Gi0/1", now=NOW)
    assert highlight("interface Gi0/1 and Gi0/2", q3, "third_party_vendor") == (
        Span(10, 15, "interface"),
    )


def test_context(store: Store) -> None:
    hit = run(store, "mac:0000.5e00.5301")[0]
    ctx = context(store, hit, before=2, after=1)
    assert [c.line_no for c in ctx] == [
        hit.line_no - 2,
        hit.line_no - 1,
        hit.line_no,
        hit.line_no + 1,
    ]
    assert [c.is_hit for c in ctx] == [False, False, True, False]
    assert ctx[2].text == hit.text
    first = run(store, "hostname PE1")[0]
    assert first.line_no == 1
    assert [c.line_no for c in context(store, first, before=5, after=0)] == [1]
    assert len(context(store, first)) == 4
    with pytest.raises(ValueError, match="before"):
        context(store, first, before=-1)


def test_query_objects_and_errors(store: Store) -> None:
    query = parse_query("neighbor device:PE1", now=NOW)
    assert search(store, query).query is query
    assert search(store, query).hits
    with pytest.raises(QueryError):
        search(store, "device:PE1")
    with pytest.raises(QueryError):
        search(store, Query(device="PE1"))
    with pytest.raises(QueryError, match=r"empty|nothing"):
        search(store, "")
    with pytest.raises(QueryError):
        search(store, Query(text=("abc",), vendor="Not Valid"))
    with pytest.raises(ValueError, match="limit"):
        search(store, "x", limit=0)
    with pytest.raises(ValueError, match="limit"):
        search(store, "x", limit=MAX_LIMIT + 1)
    with pytest.raises(ValueError, match="offset"):
        search(store, "x", offset=-1)


def test_no_results_and_secrets_are_not_searchable() -> None:
    def redact(text: str, vendor: str | None) -> str:
        return text.replace("hunter2", "<redacted>")

    with Store.open(":memory:", redactor=redact) as s:
        from routerscope.model import Source

        s.add_snapshot(
            "enable secret hunter2\nhostname R9\n",
            source=Source(kind="paste", uri="memory://t", importer="test"),
            kind="config",
            captured_at=T0,
            hostname="R9",
        )
        assert search(s, "hunter2").hits == ()
        hit = search(s, "secret").hits[0]
        assert hit.text == "enable secret <redacted>"
        assert hit.vendor is None
