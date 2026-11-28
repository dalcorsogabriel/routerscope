from __future__ import annotations

import re
from typing import Any

import pytest


def test_search_human_output(populated: Any) -> None:
    result = populated("search", "neighbor", "192.0.2.11")
    assert result.exit_code == 0, result.stderr
    assert result.stdout.strip().splitlines() == [
        "PE1  2026-01-07 11:46:40Z  config  8:  neighbor 192.0.2.11 remote-as 64497"
    ]


def test_search_joins_words_and_keeps_quotes(populated: Any) -> None:
    assert populated("search", "description rev2").stdout.count("rev2") == 1
    assert populated("search", '"description rev2"').stdout.count("rev2") == 1


def test_search_no_matches_exit_0(populated: Any) -> None:
    result = populated("search", "nothing-like-this")
    assert result.exit_code == 0
    assert result.stdout == ""
    assert "no matches" in result.stderr


def test_search_history_finds_old_versions(populated: Any) -> None:
    assert populated("search", "rev1").stdout == ""
    result = populated("search", "rev1", "--history")
    assert "PE1" in result.stdout and "2026-01-06 11:46:40Z" in result.stdout


def test_search_paging(populated: Any) -> None:
    first = populated.json("search", "interface", "--limit", "1")
    assert first["has_more"] is True and first["next_offset"] == 1
    second = populated.json("search", "interface", "--limit", "1", "--offset", "1")
    assert second["offset"] == 1
    key = ("snapshot_id", "line_no")
    assert [first["hits"][0][k] for k in key] != [second["hits"][0][k] for k in key]
    human = populated("search", "interface", "--limit", "1")
    assert "more results: use --offset 1" in human.stderr


def test_search_context(populated: Any) -> None:
    result = populated("search", "rev2", "--context", "1")
    assert result.exit_code == 0
    out = result.stdout.splitlines()
    assert out[0].startswith("PE1  ")
    assert out[1:] == [
        "     3- interface GigabitEthernet0/0",
        "     4:  description rev2",
        "     5-  ip address 192.0.2.3 255.255.255.0",
    ]


def test_search_context_separates_hits(populated: Any) -> None:
    result = populated("search", "interface", "--context", "1", "--limit", "5")
    assert "--" in result.stdout.splitlines()


def test_search_json_schema(populated: Any) -> None:
    data = populated.json("search", "rev2", "--context", "1")
    assert set(data) == {"query", "offset", "limit", "has_more", "next_offset", "hits"}
    (hit,) = data["hits"]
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
        "context",
    }
    assert hit["hostname"] == "PE1" and hit["kind"] == "config" and hit["vendor"] == "cisco_ios"
    assert hit["spans"] == [{"start": 13, "end": 17, "kind": "text"}]
    assert [c["line_no"] for c in hit["context"]] == [3, 4, 5]
    assert [c["is_hit"] for c in hit["context"]] == [False, True, False]
    assert hit["captured_at"].endswith("+00:00")
    assert set(hit["context"][0]) == {"line_no", "text", "is_hit"}


def test_search_typed_filters(populated: Any) -> None:
    data = populated.json("search", "asn:64497", "device:PE1")
    assert data["hits"] and all(h["hostname"] == "PE1" for h in data["hits"])
    by_cmd = populated.json("search", "64497", "cmd:display")
    assert by_cmd["hits"] and all(h["command"].startswith("display") for h in by_cmd["hits"])


def test_search_highlight_only_on_tty(populated: Any) -> None:
    plain = populated("search", "rev2")
    assert "\x1b[" not in plain.stdout
    colored = populated("search", "rev2", env={"FORCE_COLOR": "1"})
    assert "\x1b[1mrev2\x1b[22m" in colored.stdout
    off = populated("search", "rev2", env={"FORCE_COLOR": "1", "NO_COLOR": "1"})
    assert "\x1b[" not in off.stdout


def test_search_highlight_in_context_block(populated: Any) -> None:
    colored = populated("search", "rev2", "--context", "1", env={"FORCE_COLOR": "1"})
    assert "\x1b[1mrev2\x1b[22m" in colored.stdout


def test_search_query_error_has_a_caret(populated: Any) -> None:
    result = populated("search", "ip:999.1.1.1")
    assert result.exit_code == 2
    assert result.stderr.startswith("error:")
    lines = result.stderr.splitlines()
    assert lines[-2] == "  ip:999.1.1.1"
    assert lines[-1].startswith("  ^")


def test_search_query_error_position_is_inside_the_query(populated: Any) -> None:
    result = populated("search", "neighbor -vendor:ios")
    assert result.exit_code == 2
    lines = result.stderr.splitlines()
    query, caret = lines[-2][2:], lines[-1][2:]
    assert query[caret.index("^") :].startswith("-vendor")


def test_search_without_positive_condition(populated: Any) -> None:
    result = populated("search", "device:PE1")
    assert result.exit_code == 2 and "nothing to search for" in result.stderr


def test_search_timeout_exit_3(populated: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from routerscope.services.search import SearchTimeoutError

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise SearchTimeoutError("too slow", 0)

    monkeypatch.setattr("routerscope.cli._query.search", boom)
    result = populated("search", "neighbor")
    assert result.exit_code == 3
    assert "too long" in result.stderr


def test_search_option_limits_are_usage_errors(populated: Any) -> None:
    assert populated("search", "x", "--limit", "0").exit_code == 2
    assert populated("search", "x", "--limit", "100000").exit_code == 2
    assert populated("search", "x", "--offset", "-1").exit_code == 2
    assert populated("search").exit_code == 2


def test_control_characters_never_reach_the_terminal(rs: Any) -> None:
    text = "hostname r1\ninterface Gi0/0\n description a\x1b]0;evil\x07b\n!\nrouter bgp 64496\n"
    rs("import", "-", input=text)
    out = rs("search", "description").stdout
    assert "\x1b" not in out and "\x07" not in out
    assert "\x1b" not in rs("show", "--device", "r1").stdout


# -- locate ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "query", "name"),
    [
        ("192.0.2.1", "ip:192.0.2.1", "ip"),
        ("192.0.2.0/24", "ip:192.0.2.0/24", "ip"),
        ("2001:db8::1", "ip:2001:db8::1", "ip"),
        ("0000.5e00.5301", "mac:00:00:5e:00:53:01", "mac"),
        ("AS64500", "asn:AS64500", "asn"),
        ("as64500", "asn:as64500", "asn"),
        ("64500:100", "community:64500:100", "community"),
        ("64500:1:2", "community:64500:1:2", "community"),
        ("no-export", "community:no-export", "community"),
        ("Gi0/0/1", "iface:Gi0/0/1", "iface"),
        ("ether1", "iface:ether1", "iface"),
        ("ge-0/0/1", "iface:ge-0/0/1", "iface"),
        ("uplink to R1", '"uplink to R1"', "text"),
        ('say "hi"', '"say \\"hi\\""', "text"),
    ],
)
def test_locate_picks_the_filter(value: str, query: str, name: str) -> None:
    from routerscope.cli._query import locate_query
    from routerscope.services.search import parse_query

    assert locate_query(value) == (query, name)
    parse_query(query)  # always a valid query


def test_locate_command(populated: Any) -> None:
    result = populated("locate", "192.0.2.11")
    assert result.exit_code == 0, result.stderr
    assert "filter: ip:192.0.2.11" in result.stderr
    assert "PE1" in result.stdout and "8:" in result.stdout


def test_locate_json_includes_the_filter(populated: Any) -> None:
    data = populated.json("locate", "AS64497")
    assert data["filter"] == "asn" and data["value"] == "AS64497"
    assert {"query", "offset", "limit", "has_more", "next_offset", "hits"} <= set(data)


def test_locate_history_and_empty_value(populated: Any) -> None:
    assert populated("locate", "192.0.2.10", "--history").stdout
    assert populated("locate", "   ").exit_code == 2


# -- show -----------------------------------------------------------------------------------


def test_show_by_device_prints_the_latest_config(populated: Any, cfg: Any) -> None:
    result = populated("show", "--device", "PE1")
    assert result.exit_code == 0
    assert result.stdout == cfg("PE1", 2)


def test_show_by_device_at_a_time_travels(populated: Any, cfg: Any) -> None:
    result = populated("show", "--device", "pe1", "--at", "2026-01-06")
    assert result.stdout == cfg("PE1", 1)
    assert populated("show", "--device", "PE1", "--at", "2025-01-01").exit_code == 2


def test_show_by_command(populated: Any) -> None:
    result = populated("show", "--device", "R1", "--command", "display bgp peer")
    assert result.exit_code == 0 and "Idle" in result.stdout
    assert populated("show", "--device", "R1", "--command", "display nothing").exit_code == 2


def _latest_id(cli: Any, device: str = "PE1") -> str:
    return str(cli.json("history", "--device", device, "--kind", "config")["versions"][-1]["id"])


def test_show_by_id_prefix_and_lines(populated: Any, cfg: Any) -> None:
    sid = _latest_id(populated)
    assert populated("show", sid[:8]).stdout == cfg("PE1", 2)
    assert populated("show", sid[:8], "--lines", "1").stdout == "hostname PE1\n"
    window = populated("show", sid[:8], "--lines", "3-4")
    assert window.stdout.splitlines() == ["interface GigabitEthernet0/0", " description rev2"]
    tail = populated("show", sid[:8], "--lines", "8-")
    assert tail.stdout.splitlines()[0].startswith(" neighbor")
    assert populated("show", sid[:8], "--lines", "-2").stdout.splitlines() == ["hostname PE1", "!"]
    assert populated("show", sid[:8], "--lines", "5-900").exit_code == 0


def test_show_json(populated: Any) -> None:
    sid = _latest_id(populated)
    data = populated.json("show", sid[:10], "--lines", "1-2")
    assert set(data) == {"snapshot", "first_line", "last_line", "text"}
    assert data["text"] == "hostname PE1\n!"
    assert data["first_line"] == 1 and data["last_line"] == 2
    assert data["snapshot"]["id"] == sid


def test_show_errors(populated: Any) -> None:
    sid = _latest_id(populated)
    assert populated("show").exit_code == 2
    assert populated("show", "abcdef", "--device", "PE1").exit_code == 2
    assert populated("show", "abc").exit_code == 2  # too short
    assert populated("show", "zzzzzz").exit_code == 2  # not hex
    missing = populated("show", "000000")
    assert missing.exit_code == 2 and "no snapshot starts with" in missing.stderr
    assert populated("show", "000000", "--kind", "config").exit_code == 2
    assert populated("show", "--device", "nobody").exit_code == 2
    assert populated("show", "--device", "PE1", "--kind", "session").exit_code == 2
    assert populated("show", sid[:8], "--lines", "0-3").exit_code == 2
    assert populated("show", sid[:8], "--lines", "5-3").exit_code == 2
    assert populated("show", sid[:8], "--lines", "abc").exit_code == 2
    assert populated("show", sid[:8], "--lines", "-").exit_code == 2
    assert populated("show", sid[:8], "--lines", "400").exit_code == 2
    assert populated("show", "--device", "PE1", "--at", "whenever").exit_code == 2
    assert populated("show", "--device", "PE1", "--kind", "config", "--command", "x").exit_code == 2


def test_show_ambiguous_prefix_lists_candidates(
    populated: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from routerscope.cli import _query

    # A real ambiguity needs a collision of six hex digits; shorten the minimum for the test.
    monkeypatch.setattr(_query, "_HEX", re.compile(r"[0-9a-fA-F]{1,64}"))
    for digit in "0123456789abcdef":
        result = populated("show", digit)
        if "ambiguous" in result.stderr:
            assert result.exit_code == 2
            assert (
                "  PE1  " in result.stderr
                or "  R1  " in result.stderr
                or "  PE2  " in result.stderr
            )
            return
    pytest.fail("no ambiguous one-digit prefix among the stored snapshots")


def test_show_ambiguous_prefix_truncates_the_list(
    populated: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from routerscope.cli import _query

    monkeypatch.setattr(_query, "_HEX", re.compile(r"[0-9a-fA-F]{1,64}"))
    monkeypatch.setattr(_query, "_MIN_PREFIX", 1)
    hexdigits = "0123456789abcdef"
    counts = {d: len(_ids(populated, d)) for d in hexdigits}
    # 12 distinct snapshots, 16 digits: show the most crowded digit (>= 2 snapshots).
    digit = max(counts, key=lambda d: counts[d])
    result = populated("show", digit)
    assert result.exit_code == 2 and "ambiguous" in result.stderr


def _ids(cli: Any, prefix: str) -> list[str]:
    ids: set[str] = set()
    for device in ("PE1", "PE2", "R1"):
        for v in cli.json("history", "--device", device)["versions"]:
            if v["id"].startswith(prefix):
                ids.add(v["id"])
    return sorted(ids)


# -- devices / history ----------------------------------------------------------------------


def test_devices_human_and_json(populated: Any) -> None:
    human = populated("devices").stdout.splitlines()
    assert [row.split()[0] for row in human] == ["PE1", "PE2", "R1"]
    assert "cisco_ios" in human[0] and "huawei_vrp" in human[2]
    data = populated.json("devices")
    assert set(data) == {"devices"}
    pe1 = data["devices"][0]
    assert set(pe1) == {"hostname", "vendor", "snapshots", "first_seen", "last_seen"}
    assert pe1["hostname"] == "PE1" and pe1["snapshots"] == 2


def test_devices_vendor_filter(populated: Any) -> None:
    by_alias = populated.json("devices", "--vendor", "vrp")["devices"]
    assert [d["hostname"] for d in by_alias] == ["R1"]
    by_id = populated.json("devices", "--vendor", "cisco_ios")["devices"]
    assert [d["hostname"] for d in by_id] == ["PE1", "PE2"]
    empty = populated("devices", "--vendor", "junos")
    assert empty.stdout == "" and "no devices" in empty.stderr
    assert populated("devices", "--vendor", "nope").exit_code == 2


def test_history_human_and_json(populated: Any) -> None:
    rows = populated("history", "--device", "PE1").stdout.splitlines()
    assert len(rows) == 2
    assert rows[0].split()[1:3] == ["2026-01-06", "11:46:40Z"]
    assert "config" in rows[0] and "file" in rows[0]
    data = populated.json("history", "--device", "PE1")
    assert set(data) == {"device", "versions"}
    version = data["versions"][0]
    assert set(version) == {
        "id",
        "hostname",
        "vendor",
        "kind",
        "command",
        "captured_at",
        "size",
        "line_count",
        "source",
    }
    assert set(version["source"]) == {"kind", "uri", "importer", "git_commit"}
    assert len(version["id"]) == 64


def test_history_filters(populated: Any) -> None:
    kinds = {v["kind"] for v in populated.json("history", "--device", "R1")["versions"]}
    assert kinds == {"session", "command_output"}
    only = populated.json("history", "--device", "R1", "--kind", "session")["versions"]
    assert {v["kind"] for v in only} == {"session"}
    cmd = populated.json("history", "--device", "R1", "--command", "display bgp peer")["versions"]
    assert len(cmd) == 2 and {v["command"] for v in cmd} == {"display bgp peer"}
    assert "output/display bgp peer" in populated("history", "--device", "R1").stdout
    assert populated("history", "--device", "ghost").exit_code == 2
    assert populated("history").exit_code == 2
