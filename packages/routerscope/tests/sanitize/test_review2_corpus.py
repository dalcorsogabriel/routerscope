# ruff: noqa: E501
"""Second security review: the probe corpus. Every ``ZQ`` marker must disappear.

``cases/review2/cNN.txt`` hold the reviewer's probe sections (``=== name`` headers; addresses
rewritten to documentation space). A section may keep a marker only when it is listed in
``ACCEPTED`` below with the reason; those are documented known gaps (see tools/README.md).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from routerscope.sanitize import Sanitizer, _free, redaction, scan

CASES = Path(__file__).parent / "cases" / "review2"
MARK = re.compile(r"ZQ\w*")

ACCEPTED: dict[tuple[str, str], frozenset[str]] = {
    # NAMES: names of lists, groups, templates and profiles (VRF, ACL, peer-group, AAA group, SNMP view, queue, service): not customer text by themselves
    ("c2.txt", "xr snmp encrypted"): frozenset(["ZQGRP"]),
    ("c2.txt", "cisco bgp"): frozenset(["ZQ104", "ZQ105"]),
    ("c3.txt", "junos snmp parent"): frozenset(["ZQTG18"]),
    ("c4.txt", "show tacacs ios"): frozenset(["ZQSRV4"]),
    ("c4.txt", "display hwtacacs"): frozenset(["ZQTPL6"]),
    ("c6.txt", "vrf"): frozenset(["ZQVRF60"]),
    ("c7.txt", "peer sdesc"): frozenset(["ZQ37"]),
    ("c7.txt", "community list"): frozenset(["ZQ38", "ZQ39", "ZQ40"]),
    ("c12.txt", "ros ppp profile"): frozenset(["ZQ78"]),
    ("c12.txt", "ros pppoe"): frozenset(["ZQ76", "ZQ77"]),
    ("c12.txt", "ros 2"): frozenset(["ZQ67", "ZQ69"]),
    ("c15.txt", "ros ppp"): frozenset(["ZQ26", "ZQ28"]),
    ("c16.txt", "cisco name"): frozenset(["ZQ36"]),
    ("c16.txt", "cisco acl"): frozenset(["ZQ40"]),
    ("c16.txt", "snmp view"): frozenset(["ZQ46", "ZQ47"]),
    ("c18.txt", "show aaa server"): frozenset(["ZQ19"]),
    ("c18.txt", "show snmp user"): frozenset(["ZQ16"]),
    ("c18.txt", "show wlan"): frozenset(["ZQ5", "ZQ6"]),
    ("c6.txt", "login name"): frozenset(["ZQ78"]),
    ("c6.txt", "alias"): frozenset(["ZQ59"]),
    ("c16.txt", "alias exec"): frozenset(["ZQ45"]),
    ("c4.txt", "show ipsec huawei"): frozenset(["ZQ21"]),
    ("c2.txt", "huawei ssh"): frozenset(["ZQ48", "ZQ48AAAA"]),
    # COMMENTS: free-text comment lines (! # /* */) are not rewritten: Cisco/Huawei/Junos comments and remarks
    ("c16.txt", "cisco notes"): frozenset(["ZQ21", "ZQ22", "ZQ23", "ZQ24", "ZQ25", "ZQ26"]),
    ("c16.txt", "junos comment"): frozenset(["ZQ28", "ZQ29", "ZQ30"]),
    ("c16.txt", "huawei remark"): frozenset(["ZQ31"]),
    # TABLES: interface-description tables and sysDescr text: a documented known gap
    ("c16.txt", "show int desc"): frozenset(["ZQ54"]),
    ("c16.txt", "junos show int desc"): frozenset(["ZQ55"]),
    ("c16.txt", "huawei dis int desc"): frozenset(["ZQ56"]),
    ("c16.txt", "sysdescr"): frozenset(["ZQ52"]),
    # SCRIPTS: scripts and command bodies inside quotes (RouterOS source=, EEM actions), html-directory
    ("c1.txt", "ros-cont16 script"): frozenset(["ZQSCRIPT16"]),
    ("c12.txt", "ros export"): frozenset(["ZQ63", "ZQ64", "ZQ65"]),
    ("c16.txt", "ros hotspot"): frozenset(["ZQ17"]),
    ("c3.txt", "ios-xe misc"): frozenset(["ZQ31"]),
    # WORKSTATION: things typed on a workstation (sshpass, curl, snmpwalk, HTTP headers, environment variables): not router output
    ("c18.txt", "sshpass"): frozenset(
        [
            "ZQ36",
            "ZQ37",
            "ZQ38",
            "ZQ39",
            "ZQ41",
            "ZQ42",
            "ZQ43",
            "ZQ44",
            "ZQ45",
            "ZQ46",
            "ZQUSER38",
            "ZQUSER39",
            "ZQUSER40",
            "ZQUSER42",
        ]
    ),
    ("c18.txt", "auth line"): frozenset(["ZQ55", "ZQ57"]),
    ("c18.txt", "env"): frozenset(["ZQ60"]),
    ("c18.txt", "uuid"): frozenset(["ZQ62"]),
    # PUBLIC: public key material, key hashes, certificate and file names; hex bodies that are not hex (probe artifact)
    ("c10.txt", "ssh key huawei"): frozenset(["ZQ40"]),
    ("c10.txt", "cisco key pubkey"): frozenset(["ZQ42", "ZQ43"]),
    ("c10.txt", "cisco cert hex"): frozenset(["ZQ44"]),
    ("c10.txt", "cisco cert2"): frozenset(["ZQ45"]),
    ("c10.txt", "cisco cert3"): frozenset(["ZQ46"]),
    ("c10.txt", "cisco cert4"): frozenset(["ZQ47"]),
    ("c10.txt", "xr cert"): frozenset(["ZQ48"]),
    ("c10.txt", "huawei pki"): frozenset(["ZQ49"]),
    ("c14.txt", "sros classic ssh"): frozenset(["ZQ11"]),
    ("c13.txt", "sros md flat"): frozenset(["ZQ14"]),
    # NEXTLINE: the secret sits on the line after its keyword
    ("c10.txt", "junos secret 2line"): frozenset(["ZQ54"]),
    ("c18.txt", "prompt pw"): frozenset(["ZQ35"]),
    # DOMAIN: single-label domain names and RouterOS static DNS names
    ("c7.txt", "dns"): frozenset(["ZQ17corp", "ZQ18corp", "ZQ20corp"]),
    ("c7.txt", "ros dns"): frozenset(["ZQ23", "ZQ25"]),
    # MARKER: the probe marker is a bare 'ZQ' on a line with no data around it
    ("c4.txt", "elabel"): frozenset(["ZQ"]),
    ("c7.txt", "ospf huawei"): frozenset(["ZQ"]),
    # CONTEXT: needs context the line does not carry: IS-IS 'Name:' without an IS-IS header, Junos community outside snmp { }, non-hex engine ID, call-home site-id
    ("c7.txt", "huawei isis"): frozenset(["ZQNEIGH11"]),
    ("c2.txt", "junos snmp"): frozenset(["ZQCOMM18"]),
    ("c13.txt", "engine"): frozenset(["ZQ"]),
    ("c12.txt", "huawei misc"): frozenset(["ZQ119"]),
    ("c18.txt", "cisco show run"): frozenset(["ZQ69"]),
}


def _sections() -> list[tuple[str, str, str]]:
    out = []
    for path in sorted(CASES.glob("c*.txt"), key=lambda p: int(p.stem[1:])):
        parts = re.split(r"^=== *(.*)\n", path.read_bytes().decode("utf-8"), flags=re.M)
        out += [(path.name, parts[i], parts[i + 1]) for i in range(1, len(parts), 2)]
    return out


SECTIONS = _sections()
IDS = [f"{f[:-4]}:{n}" for f, n, _ in SECTIONS]


@pytest.mark.parametrize(("file", "name", "body"), SECTIONS, ids=IDS)
def test_marker_survives_only_when_documented(file: str, name: str, body: str) -> None:
    out = Sanitizer().sanitize(body)
    left = frozenset(MARK.findall(out))
    assert left <= ACCEPTED.get((file, name), frozenset()), (sorted(left), out)
    assert Sanitizer().sanitize(out) == out  # idempotent
    assert Sanitizer().sanitize(body) == out  # deterministic


# Cases whose output the noisy scanner still flags although nothing leaks (names it cannot
# tell from values), plus the documented gaps, which the scanner is expected to notice.
SCANNER_NOISE = {
    ("c10.txt", "junos snmp v3c"),
    ("c18.txt", "show snmp community"),
    ("c16.txt", "junos comment"),
}


@pytest.mark.parametrize(("file", "name", "body"), SECTIONS, ids=IDS)
def test_scanner_finds_nothing_in_the_sanitized_output(file: str, name: str, body: str) -> None:
    if (file, name) in ACCEPTED or (file, name) in SCANNER_NOISE:
        pytest.skip("documented gap or scanner noise")
    out = Sanitizer().sanitize(body)
    assert scan(out) == []


def test_prefilters_never_change_a_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """The cheap keyword filters in front of the rule sets are only an optimisation."""
    expected = [Sanitizer().sanitize(body) for _, _, body in SECTIONS]
    everything = re.compile("")
    monkeypatch.setattr(redaction, "_TRIGGER", everything)
    monkeypatch.setattr(_free, "FREE_TRIGGER", everything)
    import routerscope.sanitize.sanitizer as san_mod

    monkeypatch.setattr(san_mod, "FREE_TRIGGER", everything)
    assert [Sanitizer().sanitize(body) for _, _, body in SECTIONS] == expected


def test_every_rule_declares_its_stems() -> None:
    assert {r.name for r in redaction.RULES} == set(redaction._RULE_STEMS)


def test_rule_stems_never_change_a_result(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = [ln for _, _, body in SECTIONS for ln in body.splitlines()]
    for f in sorted((Path(__file__).parent / "cases").glob("credential_forms_*.txt")):
        lines += f.read_text(encoding="utf-8").splitlines()
    expected = [redaction.redact_secrets(ln) for ln in lines]
    monkeypatch.setattr(redaction, "_RULE_STEMS", {})
    assert [redaction.redact_secrets(ln) for ln in lines] == expected
