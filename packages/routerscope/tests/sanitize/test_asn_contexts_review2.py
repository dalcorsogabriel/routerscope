"""Second security review (L14): AS numbers in communities, regexes, paths and tables."""

from __future__ import annotations

import pytest
from routerscope.sanitize import Sanitizer

# documentation-style public AS numbers (real, assigned values are replaced, never kept)
A, B, C = "15169", "3356", "1299"

CASES = [
    f"      Extended community: RT:{A}:1 SoO:{B}:5",
    f"route-target both target:{A}:1\nexport-target {A}:1",
    f"set policy-options community C members target:{A}:1",
    f'set policy-options community C members "^{A}:.*"',
    f"  if community matches-any ({A}:*) then",
    f"  neighbors-any '{A}'\n  passes-through '{B}',",
    f"  neighbor-is '{A} {B}'\n  originates-from '{C}'",
    f'0 ADb  dst-address=192.0.2.0/24 distance=20 bgp.as-path="{A},{B}" .origin=igp',
    f"bgp-as-path={A},{B}",
    f"    As-Path                                  Label\n    {A} {B}                  -",
    f"*> 192.0.2.0/24 0.0.0.0 0 {A} {B} i",
    f"*>  198.51.100.0/24  203.0.113.1  0  0 {A} {B} i",
    f"*> 198.51.100.0/24 203.0.113.1 0 100 0 {A} {B} i",
    f"198.51.100.1 4 {A} 100 100 10 0 0 1d00h 5",
    f"Neighbor V AS MsgRcvd\n198.51.100.1 4 {A} 100 100",
    f'as-path "P" regex "^{A} .*"',
    f"as-path-regexp {C}",
]


@pytest.mark.parametrize("text", CASES, ids=[c.splitlines()[0][:50] for c in CASES])
def test_no_public_asn_survives(text: str) -> None:
    out = Sanitizer().sanitize(text)
    assert not [n for n in (A, B, C) if n in out], out
    assert Sanitizer().sanitize(out) == out


def test_bgp_summary_version_column_is_kept() -> None:
    out = Sanitizer().sanitize(f"198.51.100.1 4 {A} 100 100 10 0 0 1d00h 5")
    fields = out.split()
    assert fields[1] == "4" and fields[2] != A and fields[3:5] == ["100", "100"]
    table = Sanitizer().sanitize(
        f"Neighbor V AS MsgRcvd\n198.51.100.1        4 {A}     100     100"
    )
    assert table.splitlines()[1].split()[1] == "4"


def test_community_case_is_ignored() -> None:
    out = Sanitizer().sanitize(f"set extcommunity RT:{A}:1 SOO:{B}:1 target:{C}:1")
    assert not [n for n in (A, B, C) if n in out]
