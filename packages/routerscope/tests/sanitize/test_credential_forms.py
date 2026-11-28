"""Second security review: credential forms (L1-L8, L12) must never leave the value behind.

Inputs are synthetic; every secret is a ``ZQ...`` marker. Each case is checked three ways: the
sanitizer removes the marker, a second run changes nothing, and the independent scanner
(``_heuristics``, with the sanitizer's own detectors switched off) flags the raw input.
"""

from __future__ import annotations

import re

import pytest
from routerscope.sanitize import Sanitizer, redact_secrets, scan
from routerscope.sanitize._heuristics import all_hits

MARK = re.compile(r"ZQ\w+")

# L1: separators with blanks before the colon, and "key:" forms in show output
L1 = [
    "Password : ZQPW001",
    "Password       :  ZQPW002",
    "Shared secret  : ZQPW003",
    "Shared-key : ZQPW004",
    "PSK : ZQPW005",
    "Token : ZQPW006",
    "Authentication-key : ZQPW007",
    "Authentication key : ZQPW008",
    "Secret key : ZQPW009",
    "passwd : ZQPW010",
    "pre-shared-key = ZQPW011",
    "Password\t:\tZQPW012",
    "Key-Encrypted : ZQPW013",
    "Pre-shared key local: ZQPW014",
    "Authentication key: ZQPW015",
    " Server key: ZQPW016",
    "        key: ZQPW017",
    "Community name: ZQPW018",
    "Community: ZQPW019",
    "Community name    : ZQPW020",
]
# L2-L8: vendor key forms
L2_L8 = [
    "authentication sha ZQ0A1B2C3D4E5F hash privacy aes-128-cfb-key ZQ0A1B2C3D4E5F hash",
    "authentication md5 ZQ0A1B2C3D4E5F hash privacy des-key ZQ0A1B2C3D4E5F hash",
    '    entry 1 key "ZQKEYCHAIN1" hash2 algorithm aes-128-cmac-96',
    "    entry 1 key ZQKEYCHAIN2 hash algorithm hmac-sha-1-96",
    "snmp-server user u grp v3 auth md5 ZQAUTH01 priv 0xZQ0123 localizedkey",
    "snmp-server user u grp v3 auth sha ZQAUTH02 priv ZQMyPriv",
    " security wpa psk set-key ascii 0 ZQWLC001",
    " security wpa psk set-key ascii 8 ZQWLC002",
    "  hello-password text ZQISIS01",
    "  hello-password text encrypted ZQISIS02",
    " lsp-password text ZQISIS03",
    " lsp-password text clear ZQISIS04",
    "ipv6 ospf authentication ipsec spi 256 sha1 ZQSPI001",
    "ospfv3 encryption ipsec spi 257 esp aes-cbc 128 ZQSPI002 sha1 ZQSPI003",
    "ospfv3 encryption ipsec spi 257 esp null sha1 ZQSPI004",
    "ip msdp password peer 192.0.2.1 ZQMSDP01",
    "ip msdp password peer 192.0.2.1 7 ZQMSDP02",
]
# L12: RouterOS /export line continuations
CONT = "\\\n"  # backslash + newline
L12 = [
    f'/user add name=a password="ZQROS001" {CONT}    group=full\n',
    f"/user add name=a {CONT}    password=ZQROS002 group=full\n",
    f"/user add name=a password=ZQRO{CONT}S003 group=full\n",
    f"/user add name=a password=ZQRO{CONT}  SZQ004 group=full\n",
    f"/ppp secret add name=c password={CONT}ZQROS005 service=pppoe\n",
    f'/user add name=a password="ZQRO{CONT}S006" group=full\n',
    f"/interface wireless security-profiles add name=p wpa2-pre-{CONT}shared-key=ZQROS007\n",
    f"/ppp secret add name=c password={CONT}  ZQROS008 {CONT}  service=pppoe\r\n",
]
ALL = [*L1, *L2_L8, *L12]


def _ids(cases: list[str]) -> list[str]:
    return [c.strip().replace("\n", "|")[:60] for c in cases]


@pytest.mark.parametrize("text", ALL, ids=_ids(ALL))
def test_marker_removed_and_stable(text: str) -> None:
    out = Sanitizer().sanitize(text)
    assert MARK.findall(out) == []
    assert Sanitizer().sanitize(out) == out
    assert redact_secrets(out) == out
    assert [f for f in scan(out) if f.kind == "secret"] == []


@pytest.mark.parametrize("text", ALL, ids=_ids(ALL))
def test_scanner_flags_raw_input_without_sanitizer(text: str) -> None:
    hits = [h for h in all_hits(text) if h[0] == "secret"]
    assert hits, "the independent scanner missed it"


def test_separator_is_never_taken_for_the_value() -> None:
    assert redact_secrets("Password : abc123") == "Password : <redacted>"
    assert redact_secrets("Password = abc123") == "Password = <redacted>"
    assert redact_secrets("key : ") == "key : "


def test_placeholder_lands_on_the_value_after_type_words() -> None:
    cases = {
        " hello-password text encrypted ZQ1234": " hello-password text encrypted <redacted>",
        " security wpa psk set-key ascii 8 ZQ1234": " security wpa psk set-key ascii 8 <redacted>",
        "ipv6 ospf authentication ipsec spi 256 sha1 ZQ1234": (
            "ipv6 ospf authentication ipsec spi 256 sha1 <redacted>"
        ),
        "ospfv3 encryption ipsec spi 257 esp aes-cbc 128 ZQ1234 sha1 ZQ5678": (
            "ospfv3 encryption ipsec spi 257 esp aes-cbc 128 <redacted> sha1 <redacted>"
        ),
        "ip msdp password peer 192.0.2.1 7 ZQ1234": "ip msdp password peer 192.0.2.1 7 <redacted>",
    }
    for raw, want in cases.items():
        assert redact_secrets(raw) == want


def test_bgp_community_values_are_not_secrets() -> None:
    assert redact_secrets("  Community: 64500:100 64500:200") == "  Community: 64500:100 64500:200"


def test_continuation_keeps_the_line_structure() -> None:
    text = f"/ppp secret add name=c password={CONT}ZQROS005 service=pppoe\r\n"
    assert (
        redact_secrets(text)
        == f"/ppp secret add name=c password={CONT}<redacted> service=pppoe\r\n"
    )
    text = f'/user add name=a password="ZQRO{CONT}S006" group=full\n'
    assert redact_secrets(text) == f'/user add name=a password={CONT}"<redacted>" group=full\n'
