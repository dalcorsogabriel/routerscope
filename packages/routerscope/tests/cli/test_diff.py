from __future__ import annotations

from typing import Any


def _ids(cli: Any, device: str, *extra: str) -> list[str]:
    return [v["id"] for v in cli.json("history", "--device", device, *extra)["versions"]]


def test_diff_device_default_is_previous_vs_latest(populated: Any) -> None:
    result = populated("diff", "--device", "PE1")
    assert result.exit_code == 1, result.stderr
    out = result.stdout
    assert "== semantic changes ==" in out and "== text diff ==" in out
    assert "-  description rev1" in out and "+  description rev2" in out
    assert "--- 2026-01-06T11:46:40Z" in out and "+++ 2026-01-07T11:46:40Z" in out


def test_diff_text_only_and_semantic_only(populated: Any) -> None:
    text = populated("diff", "--device", "PE1", "--text-only")
    assert text.exit_code == 1
    assert "== " not in text.stdout and "+  description rev2" in text.stdout
    sem = populated("diff", "--device", "PE1", "--semantic-only")
    assert sem.exit_code == 1
    assert '"rev1" -> "rev2"' in sem.stdout and "--- " not in sem.stdout
    both = populated("diff", "--device", "PE1", "--text-only", "--semantic-only")
    assert both.exit_code == 2


def test_diff_semantic_only_without_parsed_objects_is_an_error(populated: Any) -> None:
    result = populated("diff", "--device", "R1", "--kind", "session", "--semantic-only")
    assert result.exit_code == 2
    assert "no semantic diff" in result.stderr


def test_diff_command_output(populated: Any) -> None:
    result = populated("diff", "--device", "R1", "--command", "display bgp peer")
    assert result.exit_code == 1, result.stderr
    assert "Idle" in result.stdout and "Established" in result.stdout


def test_diff_by_ids_and_same_id(populated: Any) -> None:
    old, new = _ids(populated, "PE1", "--kind", "config")
    result = populated("diff", old[:8], new[:8])
    assert result.exit_code == 1
    assert "+  description rev2" in result.stdout
    same = populated("diff", new[:8], new[:8])
    assert same.exit_code == 0 and "no changes" in same.stderr
    assert same.stdout == ""


def test_diff_different_kinds_is_an_error(populated: Any) -> None:
    (pe1,) = _ids(populated, "PE2")
    r1 = _ids(populated, "R1", "--kind", "session")[0]
    result = populated("diff", pe1[:8], r1[:8])
    assert result.exit_code == 2 and "cannot diff" in result.stderr


def test_diff_one_version_has_nothing_to_compare(populated: Any) -> None:
    result = populated("diff", "--device", "PE2")
    assert result.exit_code == 0
    assert "nothing to compare" in result.stderr
    data = populated.json("diff", "--device", "PE2")
    assert data["changed"] is False and data["old"] is None


def test_diff_time_selection(populated: Any) -> None:
    # --at: the version in effect then vs the one before it.
    at_second = populated("diff", "--device", "PE1", "--at", "2026-01-07")
    assert at_second.exit_code == 1 and "+  description rev2" in at_second.stdout
    at_first = populated("diff", "--device", "PE1", "--at", "2026-01-06")
    assert at_first.exit_code == 0 and "nothing to compare" in at_first.stderr
    since = populated("diff", "--device", "PE1", "--since", "2026-01-06")
    assert since.exit_code == 1
    until = populated("diff", "--device", "PE1", "--until", "2026-01-06")
    assert until.exit_code == 0  # only one version up to then
    assert (
        populated("diff", "--device", "PE1", "--at", "2026-01-07", "--since", "7d").exit_code == 2
    )
    assert populated("diff", "--device", "PE1", "--since", "soonish").exit_code == 2


def test_diff_json_shape(populated: Any) -> None:
    data = populated.json("diff", "--device", "PE1")
    assert set(data) == {"changed", "old", "new", "text_kind", "text", "semantic"}
    assert data["changed"] is True and data["text_kind"] == "config"
    assert set(data["old"]) == {"id", "hostname", "vendor", "kind", "command", "captured_at"}
    assert set(data["text"]) >= {"vendor", "stats", "changes", "tree"}
    assert data["text"]["stats"]["added"] >= 1
    assert set(data["semantic"]) == {"added", "removed", "changed", "changes"}


def test_diff_json_respects_views(populated: Any) -> None:
    sem = populated.json("diff", "--device", "PE1", "--semantic-only")
    assert sem["text"] is None and sem["text_kind"] is None and sem["semantic"] is not None
    text = populated.json("diff", "--device", "PE1", "--text-only")
    assert text["semantic"] is None and text["text"] is not None
    lines = populated.json("diff", "--device", "R1", "--command", "display bgp peer")
    assert lines["text_kind"] == "lines" and lines["text"]["changes"]


def test_diff_json_exit_code_still_signals_changes(populated: Any) -> None:
    assert populated("diff", "--device", "PE1", "--json").exit_code == 1


def test_diff_flags_are_accepted(populated: Any) -> None:
    result = populated("diff", "--device", "PE1", "--include-volatile", "--show-whitespace")
    assert result.exit_code == 1


def test_diff_color_only_when_asked(populated: Any) -> None:
    plain = populated("diff", "--device", "PE1", "--text-only")
    assert "\x1b[" not in plain.stdout
    colored = populated("diff", "--device", "PE1", "--text-only", env={"FORCE_COLOR": "1"})
    assert "\x1b[32m" in colored.stdout and "\x1b[31m" in colored.stdout
    off = populated(
        "diff", "--device", "PE1", "--text-only", env={"FORCE_COLOR": "1", "NO_COLOR": "1"}
    )
    assert "\x1b[" not in off.stdout


def test_diff_whitespace_only_change_is_no_change_by_default(rs: Any, stage: Any, cfg: Any) -> None:
    base = cfg("W1", 1)
    rs("import", str(stage("a.cfg", base, mtime=1_767_700_000)), "--vendor", "ios")
    spaced = base.replace("ip address 192.0.2.2 255", "ip  address 192.0.2.2  255")
    rs("import", str(stage("b.cfg", spaced, mtime=1_767_786_400)), "--vendor", "ios")
    assert rs("diff", "--device", "W1", "--text-only").exit_code == 0
    assert rs("diff", "--device", "W1", "--text-only", "--show-whitespace").exit_code == 1


def test_diff_usage_errors(populated: Any) -> None:
    old, new = _ids(populated, "PE1", "--kind", "config")
    assert populated("diff").exit_code == 2
    assert populated("diff", old[:8]).exit_code == 2
    assert populated("diff", old[:8], new[:8], "--device", "PE1").exit_code == 2
    assert populated("diff", old[:8], new[:8], "--since", "7d").exit_code == 2
    assert populated("diff", "000000", "111111").exit_code == 2
    unknown = populated("diff", "--device", "ghost")
    assert unknown.exit_code == 2 and "no config stored for device ghost" in unknown.stderr
    assert populated("diff", "--device", "PE1", "--kind", "config", "--command", "x").exit_code == 2


# -- changes --------------------------------------------------------------------------------


def test_changes_timeline(populated: Any) -> None:
    result = populated("changes", "--device", "PE1")
    assert result.exit_code == 0
    (row,) = result.stdout.splitlines()
    assert row.startswith("2026-01-07 11:46:40Z  ")
    assert " -> " in row and "+" in row
    assert "objects +" in row


def test_changes_json_shape(populated: Any) -> None:
    data = populated.json("changes", "--device", "PE1")
    assert set(data) == {"device", "changes"}
    (change,) = data["changes"]
    assert set(change) == {"old", "new", "stats", "semantic"}
    assert set(change["stats"]) == {"added", "removed"}
    assert set(change["semantic"]) == {"added", "removed", "changed"}
    assert change["old"]["id"] != change["new"]["id"]
    ids = _ids(populated, "PE1", "--kind", "config")
    assert populated("diff", change["old"]["id"][:8], change["new"]["id"][:8]).exit_code == 1
    assert [change["old"]["id"], change["new"]["id"]] == ids


def test_changes_for_a_command_and_filters(populated: Any) -> None:
    rows = populated("changes", "--device", "R1", "--command", "display bgp peer").stdout
    assert (rows.count("\n") == 1 and "objects" not in rows) or "objects" in rows
    data = populated.json("changes", "--device", "R1", "--command", "display bgp peer")
    assert len(data["changes"]) == 1
    empty = populated("changes", "--device", "PE1", "--since", "2026-01-08")
    assert empty.exit_code == 0 and "no changes" in empty.stderr
    assert populated.json("changes", "--device", "PE1", "--until", "2026-01-06")["changes"] == []
    assert populated("changes", "--device", "PE1", "--include-volatile").exit_code == 0


def test_changes_errors(populated: Any) -> None:
    assert populated("changes", "--device", "ghost").exit_code == 2
    assert populated("changes").exit_code == 2
    assert populated("changes", "--device", "PE1", "--since", "later").exit_code == 2
    assert (
        populated("changes", "--device", "PE1", "--kind", "config", "--command", "x").exit_code == 2
    )
