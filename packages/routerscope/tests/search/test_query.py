from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_network

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from routerscope.services.search import IpFilter, Query, QueryError, parse_query

NOW = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)


def q(text: str) -> Query:
    return parse_query(text, now=NOW)


def test_free_text_phrases_and_negation() -> None:
    query = q('route-policy "peer group" -shutdown -"no export"')
    assert query.text == ("route-policy", "peer group")
    assert query.exclude == ("shutdown", "no export")
    assert not query.history


def test_lone_dash_and_hyphenated_words_are_text() -> None:
    assert q("- foo").text == ("-", "foo")
    assert q("a-b").text == ("a-b",)
    assert q("foo -").text == ("foo", "-")


def test_filters_each_key() -> None:
    query = q(
        "ip:192.0.2.0/24 covers:192.0.2.9 overlaps:2001:db8::/32 mac:AABB.cc00.1122 asn:AS64500 "
        "asn:1.10 community:64500:100 community:64500:1:2 community:No-Export iface:Gi0/0/1 "
        'device:PE* vendor:VRP cmd:"show  ip bgp" kind:output history:yes'
    )
    assert query.ips == (
        IpFilter(ip_network("192.0.2.0/24"), "inside"),
        IpFilter(ip_network("192.0.2.9/32"), "covering"),
        IpFilter(ip_network("2001:db8::/32"), "overlaps"),
    )
    assert query.macs == ("aa:bb:cc:00:11:22",)
    assert query.asns == (64500, 65536 + 10)
    assert query.communities == ("64500:100", "64500:1:2", "no-export")
    assert query.interfaces == ("Gi0/0/1",)
    assert query.device == "PE*"
    assert query.vendor == "huawei_vrp"
    assert query.command == "show ip bgp"
    assert query.kind == "command_output"
    assert query.history is True


@pytest.mark.parametrize(
    ("alias", "vendor"),
    [
        ("vrp", "huawei_vrp"),
        ("IOS", "cisco_ios"),
        ("xr", "cisco_xr"),
        ("junos", "juniper_junos"),
        ("sros", "nokia_sros"),
        ("routeros", "mikrotik_ros7"),
        ("ros", "mikrotik_ros7"),
        ("ocnos", "ipinfusion_ocnos"),
        ("cisco_ios", "cisco_ios"),
        ("third_party", "third_party"),
    ],
)
def test_vendor_aliases(alias: str, vendor: str) -> None:
    assert q(f"x vendor:{alias}").vendor == vendor


def test_key_aliases_and_case() -> None:
    query = q("IP:192.0.2.1 Interface:ge-0/0/1 host:r1 command:foo kind:config")
    assert query.interfaces == ("ge-0/0/1",)
    assert query.device == "r1"
    assert query.command == "foo"
    assert query.kind == "config"


def test_unknown_keys_and_urls_stay_text() -> None:
    query = q("vrf:BLUE http://example.test/x description:foo")
    assert query.text == ("vrf:BLUE", "http://example.test/x", "description:foo")


def test_bare_ip_and_mac_are_promoted() -> None:
    query = q("2001:db8::1 192.0.2.0/24 aabb.cc00.1122 00-00-5e-00-53-01 host.example.net")
    assert [str(f.network) for f in query.ips] == ["2001:db8::1/128", "192.0.2.0/24"]
    assert query.macs == ("aa:bb:cc:00:11:22", "00:00:5e:00:53:01")
    assert query.text == ("host.example.net",)


def test_quoted_ip_is_text_and_negated_ip_is_text() -> None:
    query = q('"192.0.2.1" foo -192.0.2.2')
    assert query.text == ("192.0.2.1", "foo")
    assert query.exclude == ("192.0.2.2",)
    assert not query.ips


def test_quoted_filter_value_and_escapes() -> None:
    assert q(r'cmd:"show \"x\" a\\b" foo').command == 'show "x" a\\b'
    assert q(r'"a\nb"').text == (r"a\nb",)


def test_times() -> None:
    assert q("x since:7d").since == NOW - timedelta(days=7)
    assert q("x since:24h").since == NOW - timedelta(hours=24)
    assert q("x since:30M").since == NOW - timedelta(minutes=30)
    assert q("x since:2w").since == NOW - timedelta(weeks=2)
    assert q("x since:2026-01-31").since == datetime(2026, 1, 31, tzinfo=UTC)
    assert q("x since:2026-01-31T10:00").since == datetime(2026, 1, 31, 10, tzinfo=UTC)
    assert q("x since:2026-01-31T10:00:00+02:00").since == datetime(2026, 1, 31, 8, tzinfo=UTC)
    assert q("x since:2026-01-31T10:00:00Z").since == datetime(2026, 1, 31, 10, tzinfo=UTC)
    # a date alone as ``until`` includes that whole day
    assert q("x until:2026-01-31").until == datetime(2026, 1, 31, 23, 59, 59, 999999, tzinfo=UTC)
    assert q("x until:2026-01-31T10:00").until == datetime(2026, 1, 31, 10, tzinfo=UTC)


def test_default_now_is_current_time() -> None:
    since = parse_query("x since:1h").since
    assert since is not None
    assert abs((datetime.now(UTC) - since) - timedelta(hours=1)) < timedelta(seconds=30)
    naive = datetime(2026, 1, 1)
    assert parse_query("x since:1h", now=naive).since == datetime(2025, 12, 31, 23, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ("", 0),
        ("   ", 0),
        ("-foo", 0),
        ("device:PE1", 0),
        ('foo "bar', 4),
        ("foo ip:", 4),
        ("foo ip:nope", 4),
        ("foo ip:192.0.2.1/33", 4),
        ("foo mac:xyz", 4),
        ("foo asn:0", 4),
        ("foo asn:AS", 4),
        ("foo asn:70000.1", 4),
        ("foo asn:99999999999", 4),
        ("foo community:70000:1", 4),
        ("foo community:1:2:3:4", 4),
        ("foo community:5000000000:1:1", 4),
        ("foo vendor:Bad!", 4),
        ("foo kind:nope", 4),
        ("foo device:bad!name", 4),
        ("foo since:soon", 4),
        ("foo since:1500-01-01", 4),
        ("foo since:999999w", 4),
        ("foo until:9999-12-31", 4),
        ("foo history:maybe", 4),
        ("foo device:A device:B", 13),
        ('foo ""', 4),
        ('foo -""', 4),
        ('foo cmd:" "', 4),
        ("foo \x00", 4),
    ],
)
def test_errors_have_positions(text: str, position: int) -> None:
    with pytest.raises(QueryError) as info:
        q(text)
    assert f"position {info.value.position}" in str(info.value)
    assert info.value.message
    if "\x00" not in text and text.strip():
        assert info.value.position == position


def test_limits_and_non_string() -> None:
    with pytest.raises(QueryError, match="too long"):
        q("a" * 5000)
    with pytest.raises(QueryError, match="too many"):
        q(" ".join(f"w{i}" for i in range(50)))
    with pytest.raises(QueryError, match="string"):
        parse_query(b"x")  # type: ignore[arg-type]


def test_format_round_trip_examples() -> None:
    assert q("x history:no").history is False
    for text in [
        "iface:Gi0/1 x history:off",
        'ip:192.0.2.0/24 "a b" -"c d" mac:aabb.cc00.1122 iface:"Gig 0/1" device:PE*',
        "asn:64500 community:64500:100 cmd:show since:3d until:2026-01-01 history:yes kind:session",
        r'"a\"b" "c\\d" covers:2001:db8::1 overlaps:192.0.2.0/24 vendor:vrp',
    ]:
        query = q(text)
        assert q(query.format()) == query


def test_query_validate_and_defaults() -> None:
    with pytest.raises(QueryError):
        Query(device="PE1").validate()
    Query(text=("x",)).validate()
    assert Query().history is False


# ------------------------------------------------------------------------------- hypothesis

_pieces = st.sampled_from(
    [
        "ip:", "covers:", "mac:", "asn:", "community:", "iface:", "device:", "vendor:", "cmd:",
        "kind:", "since:", "until:", "history:", '"', "-", "\\", "192.0.2.1", "2001:db8::1",
        "64500", "7d", "yes", "PE*", " ", "::", "/", "AS", "aabb.cc00.1122", "\x00", "\n",
    ]
)  # fmt: skip


@settings(max_examples=400, deadline=None)
@given(st.one_of(st.text(max_size=80), st.lists(_pieces, max_size=12).map("".join)))
def test_never_raises_anything_but_query_error_and_round_trips(text: str) -> None:
    try:
        query = parse_query(text, now=NOW)
    except QueryError as exc:
        assert exc.position >= 0
        return
    assert query.has_positive
    assert parse_query(query.format(), now=NOW) == query
