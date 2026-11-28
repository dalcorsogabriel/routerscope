"""Vendor detection on plain configuration text (no prompts, no banners)."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from routerscope.capture.importers._common import looks_like_config
from routerscope.capture.importers.base import ImportItem
from routerscope.model import Source
from routerscope.sanitize import redact_secrets
from routerscope.services.ingest import ingest
from routerscope.storage import Store
from routerscope.vendors import all_plugins, detect_vendor, get
from routerscope.vendors._detect import MAX_CHARS

DATA = Path(__file__).resolve().parent.parent / "data"
CONFIGS = sorted((DATA / "configs").glob("*/*.cfg"))
COMMANDS = sorted((DATA / "commands").glob("*/*.txt"))
LOGS = sorted((DATA / "importers").glob("*.log"))
FULLCONFIG_LOGS = {
    "fullconfig-ios.log": "cisco_ios",
    "fullconfig-junos.log": "juniper_junos",
    "fullconfig-ros7.log": "mikrotik_ros7",
    "fullconfig-sros.log": "nokia_sros",
    "fullconfig-vrp.log": "huawei_vrp",
}
T0 = __import__("datetime").datetime(2026, 1, 1, tzinfo=__import__("datetime").UTC)


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_golden_config_detects_its_vendor(path: Path) -> None:
    assert detect_vendor(_read(path)) == path.parent.name


@pytest.mark.parametrize("path", COMMANDS, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_command_output_is_never_another_vendor(path: Path) -> None:
    assert detect_vendor(_read(path)) in (None, path.parent.name)


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.name)
def test_importer_logs_do_not_flip_vendor(path: Path) -> None:
    if path.name in FULLCONFIG_LOGS:
        assert detect_vendor(_read(path)) == FULLCONFIG_LOGS[path.name]
    else:
        # Session logs carry prompts; whatever is detected must not be a config-syntax accident.
        assert detect_vendor(_read(path)) is not None


SMALL = [
    ("/interface bridge\nadd name=bridge1 vlan-filtering=yes\n", "mikrotik_ros7"),
    (
        "hostname R9\ninterface Gi0/1\n ip address 192.0.2.9 255.255.255.0\nrouter bgp 64496\n",
        "cisco_ios",
    ),
    (
        "hostname R9\nservice timestamps log datetime\n"
        "ip route 192.0.2.0 255.255.255.0 198.51.100.1\n",
        "cisco_ios",
    ),
    (
        "hostname R9\nip vrf A\ninterface xe1\n ip address 192.0.2.9/24\nrouter bgp 64496\n",
        "ipinfusion_ocnos",
    ),
    (
        "sysname R9\n#\ninterface GigabitEthernet0/0/1\n"
        " ip address 192.0.2.9 255.255.255.0\n#\nreturn\n",
        "huawei_vrp",
    ),
    (
        "!! IOS XR Configuration 7.5.2\nhostname R9\ninterface Bundle-Ether1\n"
        " ipv4 address 192.0.2.9 255.255.255.0\n",
        "cisco_xr",
    ),
    (
        "set system host-name R9\n"
        "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.9/24\n",
        "juniper_junos",
    ),
    (
        "system {\n    host-name R9;\n}\ninterfaces {\n    ge-0/0/0 {\n        unit 0 {\n"
        "            family inet {\n                address 192.0.2.9/24;\n            }\n"
        "        }\n    }\n}\n",
        "juniper_junos",
    ),
    (
        '/configure system name "R9"\n/configure router "Base" autonomous-system 64496\n',
        "nokia_sros",
    ),
    ('configure {\n    system {\n        name "R9"\n    }\n}\n', "nokia_sros"),
]


@pytest.mark.parametrize(("text", "vendor"), SMALL)
def test_small_pasted_configs(text: str, vendor: str) -> None:
    assert detect_vendor(text) == vendor


def test_ocnos_markers_beat_ios_and_plain_ios_stays_ios() -> None:
    ios_like = "hostname R1\nip vrf A\nrouter bgp 64496\n neighbor 192.0.2.1 remote-as 64497\n"
    assert detect_vendor(ios_like) == "cisco_ios"
    assert detect_vendor(ios_like + "vlan database\n vlan 10 bridge 1 state enable\n") == (
        "ipinfusion_ocnos"
    )
    assert detect_vendor(ios_like + "interface xe1\n ip address 192.0.2.5/31\n") == (
        "ipinfusion_ocnos"
    )


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello world\n",
        "# Title\n\nSome *markdown* with `code`.\n\n- item\n- item\n\n#\n",
        "The quick brown fox\nsystem is down\nreturn to sender\n",
        "set -e\nset x = 1\n",
        "hostname\n",
    ],
)
def test_generic_text_detects_nothing(text: str) -> None:
    assert detect_vendor(text) is None


def test_prompt_hit_outranks_config_syntax() -> None:
    plugin = get("cisco_ios")
    assert plugin is not None
    assert plugin.detect("R1#show version\nCisco IOS Software, Version 15.2\n") == 1.0
    assert 0 < plugin.detect("hostname R1\nservice timestamps log datetime\n") < 1.0


def test_crlf_and_bounded_scan() -> None:
    text = (DATA / "configs" / "cisco_ios" / "pe1.cfg").read_text(encoding="utf-8")
    assert detect_vendor(text.replace("\n", "\r\n")) == "cisco_ios"
    padding = "! filler line\n" * (MAX_CHARS // 14 + 10)
    start = time.perf_counter()
    big = padding + text  # markers only after the scan window: not seen
    assert detect_vendor(big) is None
    assert time.perf_counter() - start < 2.0


@given(st.text(max_size=3000))
def test_detect_never_raises_and_is_bounded(text: str) -> None:
    for plugin in all_plugins():
        assert 0.0 <= plugin.detect(text) <= 1.0


@given(
    st.lists(
        st.sampled_from(
            [
                "hostname A",
                "set system host-name A",
                "#",
                "end-set",
                "sysname A",
                "interface xe1",
                "version 1.2",
                "}",
                " ",
            ]
        ),
        max_size=40,
    )
)
def test_detect_never_raises_on_config_like_lines(lines: list[str]) -> None:
    detect_vendor("\n".join(lines))


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_ingest_without_vendor_parses(path: Path) -> None:
    store = Store.open(":memory:", redactor=redact_secrets)
    item = ImportItem(
        content=_read(path),
        kind="config",
        captured_at=T0,
        source=Source(kind="file", uri="memory://x", importer="test"),
    )
    report = ingest(store, [item])
    assert report.errors == []
    assert report.parsed == 1
    snap = store.get_snapshot(report.snapshot_ids[0])
    assert snap is not None
    assert snap.vendor == path.parent.name


def test_looks_like_config_with_pasted_ios() -> None:
    assert looks_like_config(
        "hostname R9\ninterface Gi0/1\n ip address 192.0.2.9 255.255.255.0\nrouter bgp 64496\n"
    )
    assert not looks_like_config("Name  Value\nfoo  bar\n")


def test_marker_regexes_are_compiled_once() -> None:
    from routerscope.vendors import _detect

    for table in (_detect.IOS, _detect.XR, _detect.VRP, _detect.OCNOS, _detect.JUNOS):
        assert all(isinstance(m.pattern, re.Pattern) for m in table)
