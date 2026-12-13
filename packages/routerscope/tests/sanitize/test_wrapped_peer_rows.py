"""BGP peer rows whose long IPv6 address wrapped: the AS column is on a bare continuation line."""

from __future__ import annotations

import pytest
from routerscope.sanitize import Sanitizer, scan

P = "2001:db8:1:1111:2222:3333:4444:5555"

VRP = (
    "  Peer                                 V          AS  MsgRcvd  MsgSent  OutQ  Up/Down"
    "       State PrefRcv\n"
    "  2001:db8::2                      4       64499     1234     1300     0 01:23:45"
    " Established      6\n"
    f"  {P}\n"
    "                                       4      {asn}      543      611     0 03:04:05"
    " Established      5\n"
)
IOS = (
    "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
    f"{P}\n"
    "                4        {asn}     100     100        5    0    0 00:10:00        3\n"
)
XR = (
    "Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
    f"{P}\n"
    "                  0 {asn}       0       0        0    0    0 never    Active\n"
)
JUNOS = (
    "Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Act\n"
    f"{P}\n"
    "                      {asn}        10         11       0       0       41:22 Establ\n"
)
OCNOS = (
    "Neighbor        V    AS   MsgRcv   MsgSen  TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
    f"{P}\n"
    "                4 {asn}       55       55       2    0    0 00:20:00        2\n"
)
SHAPES = {"vrp": VRP, "ios": IOS, "xr": XR, "junos": JUNOS, "ocnos": OCNOS}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("asn", ["3356", "13335", "401234"])
def test_public_asn_on_continuation_line_is_remapped(shape: str, asn: str) -> None:
    raw = SHAPES[shape].replace("{asn}", asn.rjust(5))
    assert [f for f in scan(raw) if f.kind == "asn"], "--check must flag the raw text"
    out = Sanitizer().sanitize(raw)
    assert asn not in out
    assert not [f for f in scan(out) if f.kind == "asn"]
    assert Sanitizer().sanitize(out) == out


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("asn", ["64496", "65540", "64512", "65000", "4200000001"])
def test_documentation_and_private_asns_are_untouched(shape: str, asn: str) -> None:
    raw = SHAPES[shape].replace("{asn}", asn.rjust(5)).replace(P, "2001:db8:1::5")
    assert [f for f in scan(raw) if f.kind == "asn"] == []
    assert asn in Sanitizer().sanitize(raw)


def test_same_asn_maps_the_same_on_row_and_continuation() -> None:
    raw = (
        IOS.replace("{asn}", " 3356")
        + "198.51.100.1     4         3356     100     100        5    0    0 00:10:00        3\n"
    )
    out = Sanitizer().sanitize(raw).splitlines()
    assert out[2].split()[1] == out[3].split()[2]


def test_counters_on_continuation_line_are_not_remapped() -> None:
    raw = IOS.replace("{asn}", "64496")
    out = Sanitizer().sanitize(raw)
    assert "100     100        5" in out
    assert not [f for f in scan(raw) if f.kind == "asn"]


def test_continuation_outside_a_peer_table_is_untouched() -> None:
    text = "Statistics\n    4        3356     100     100        5    0    0\n"
    assert Sanitizer().sanitize(text) == text
    assert not [f for f in scan(text) if f.kind == "asn"]
