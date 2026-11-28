from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from routerscope.model import Source
from routerscope.storage import Store

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
SRC = Source(kind="paste", uri="memory://search-test", importer="test")

PE1_V1 = """\
hostname PE1
interface GigabitEthernet0/0/1
 description uplink to R1
 ip address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:1::1/64
 mac-address 0000.5e00.5301
!
router bgp 64500
 neighbor 192.0.2.2 remote-as 64501
 neighbor 198.51.100.1 remote-as 64502
 neighbor 198.51.100.1 send-community
ip community-list standard CL1 permit 64500:100
ip community-list standard CL2 permit no-export
"""
PE1_V2 = PE1_V1.replace("198.51.100.1", "198.51.100.9").replace("64500:100", "64500:200")

PE2 = """\
sysname PE2
interface GigabitEthernet0/0/1
 description backbone
 ip address 203.0.113.1 255.255.255.0
bgp 64510
 peer 203.0.113.2 as-number 64511
 ipv6-family unicast
  peer 2001:db8:2::2 as-number 64511
"""

R1 = """\
/interface ethernet
set [ find default-name=ether1 ] comment=uplink
/ip address
add address=192.0.2.2/30 interface=ether1
/routing bgp connection
add name=to-PE1 remote.address=192.0.2.1 remote.as=64500 local.as=64501
"""

J1 = """\
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet { address 198.51.100.17/30; }
        }
    }
}
routing-options { autonomous-system 64520; }
"""

BGP_SUMMARY_PE1 = """\
BGP router identifier 192.0.2.1, local AS number 64500
Neighbor        V    AS MsgRcvd MsgSent   Up/Down  State/PfxRcd
192.0.2.2       4 64501     120     118 01:02:03        5
"""
BGP_SUMMARY_PE1_LATER = BGP_SUMMARY_PE1.replace("01:02:03", "05:06:07")


@pytest.fixture(params=["selective", "broad"])
def store(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[Store]:
    """The same dataset searched with each plan (``_PROBE_CAP = 0`` forces the broad one)."""
    if request.param == "broad":
        monkeypatch.setattr("routerscope.storage.store._SELECTIVE_MAX", 0)
    with Store.open(":memory:", redactor=lambda text, vendor: text) as s:

        def add(
            content: str, host: str, vendor: str, kind: str, days: int, cmd: str | None = None
        ) -> None:
            s.add_snapshot(
                content,
                source=SRC,
                kind=kind,  # type: ignore[arg-type]
                captured_at=T0 + timedelta(days=days),
                hostname=host,
                vendor=vendor,
                command=cmd,
            )

        add(PE1_V1, "PE1", "cisco_ios", "config", 0)
        add(PE1_V2, "PE1", "cisco_ios", "config", 30)
        add(PE2, "PE2", "huawei_vrp", "config", 10)
        add(R1, "R1", "mikrotik_ros7", "config", 12)
        add(J1, "J1", "juniper_junos", "config", 14)
        add(BGP_SUMMARY_PE1, "PE1", "cisco_ios", "command_output", 1, "show ip bgp summary")
        add(BGP_SUMMARY_PE1_LATER, "PE1", "cisco_ios", "command_output", 31, "show ip bgp summary")
        add("PE1# show clock\n12:00:00 UTC\nPE1#", "PE1", "cisco_ios", "session", 40)
        yield s
