"""Weighted config-syntax markers used by vendor plugins to recognise plain configuration text.

netprompt only sees prompts and ``show version`` banners, so a configuration file without
prompts needs its own fingerprints. Each vendor lists :class:`Marker` objects; a marker counts
once however often it matches. Positive weights add evidence, negative weights subtract it (an
IOS plugin must lose when it sees OcNOS-only syntax). The total is clamped, must reach
``MIN_EVIDENCE`` to count at all, and is normalised to ``0 < score <= CONFIG_CAP`` so a prompt
or banner hit (1.0) always outranks pure syntax. Scanning is bounded.
"""

from __future__ import annotations

import re
from typing import NamedTuple

MAX_CHARS = 256 * 1024
MAX_LINES = 2000
MIN_EVIDENCE = 3
SATURATION = 10
CONFIG_CAP = 0.95


class Marker(NamedTuple):
    pattern: re.Pattern[str]
    weight: int


def _m(pattern: str, weight: int) -> Marker:
    return Marker(re.compile(pattern, re.MULTILINE), weight)


def window(text: str) -> str:
    """The first ``MAX_LINES`` lines / ``MAX_CHARS`` characters, with CRs removed."""
    head = text[:MAX_CHARS].replace("\r", "")
    lines = head.split("\n", MAX_LINES)
    return "\n".join(lines[:MAX_LINES])


def config_score(text: str, markers: tuple[Marker, ...]) -> float:
    """Confidence 0..``CONFIG_CAP`` that ``text`` is a config in the syntax ``markers`` describe."""
    if not markers or not text:
        return 0.0
    chunk = window(text)
    total = sum(m.weight for m in markers if m.pattern.search(chunk))
    if total < MIN_EVIDENCE:
        return 0.0
    return min(total, SATURATION) / SATURATION * CONFIG_CAP


_IP = r"\d{1,3}(?:\.\d{1,3}){3}"

JUNOS = (
    _m(r"^## Last commit:", 4),
    _m(r"^version \d+\.\d+[A-Z]\d+[^\n]*;\s*$", 3),
    _m(
        r"^(?:system|interfaces|protocols|routing-options|policy-options|routing-instances|"
        r"firewall|security|chassis|forwarding-options|class-of-service) \{\s*$",
        3,
    ),
    _m(r"^\s+host-name \S+;\s*$", 2),
    _m(r"^\s+unit \d+ \{\s*$", 2),
    _m(r"^\s+family inet6? \{\s*$", 2),
    _m(r"^set version \d+\.\d+[A-Z]\d+", 4),
    _m(r"^set system host-name \S+", 4),
    _m(
        r"^set (?:interfaces|protocols|routing-options|policy-options|routing-instances|"
        r"firewall|security|chassis|forwarding-options|class-of-service|system|groups|vlans) \S",
        3,
    ),
    _m(r"^set interfaces \S+ (?:unit \d+ )?(?:family|description|mtu|vlan-id)\b", 2),
    _m(r"^set protocols (?:bgp|ospf|ospf3|isis|mpls|ldp|rsvp|lldp|evpn) ", 2),
)

XR = (
    _m(r"^!! IOS XR Configuration", 6),
    _m(r"^!! Last configuration change", 3),
    _m(r"^end-policy\s*$", 3),
    _m(r"^end-set\s*$", 3),
    _m(r"^route-policy \S+", 2),
    _m(r"^(?:prefix|community|as-path|extcommunity|rd)-set \S+", 3),
    _m(r"^interface (?:Bundle-Ether|TenGigE|HundredGigE|FortyGigE|TwentyFiveGigE|MgmtEth)\S*\d", 3),
    _m(r"^interface \S*\d+/\d+/\d+/\d+", 3),
    _m(rf"^\s+ipv4 address {_IP}[ /]", 3),
    _m(r"^router static\s*$", 3),
    _m(r"^\s+import route-target\s*$", 3),
    _m(r"^l2vpn\s*$", 2),
    _m(r"^\s*commit(?: confirmed)?\s*$", 1),
)

VRP = (
    _m(r"^!Software Version V\d", 4),
    _m(r"^\s*sysname \S+", 4),
    _m(r"^#\s*$", 1),
    _m(r"^return\s*$", 1),
    _m(r"^ip vpn-instance \S+", 3),
    _m(r"^ip route-static ", 3),
    _m(r"^\s*undo \S", 3),
    _m(r"^bgp \d+", 2),
    _m(r"^\s+peer \S+ as-number \d+", 3),
    _m(r"^\s+ip binding vpn-instance \S+", 3),
    _m(r"^interface (?:Vlanif|Eth-Trunk|XGigabitEthernet|GE|10GE|25GE|40GE|100GE|LoopBack)\d", 2),
    _m(r"^user-interface (?:vty|con)", 3),
    _m(r"^acl (?:number )?\d+", 2),
    _m(r"^aaa\s*$", 2),
    _m(r"^\s+port link-type ", 2),
)

NOKIA = (
    _m(r"^# TiMOS-", 4),
    _m(r"^/configure \S", 4),
    _m(r"^configure \{\s*$", 4),
    _m(r"^# Configuration format version ", 3),
    _m(r'^echo "[A-Za-z0-9 /-]+ Configuration"', 3),
)

ROS = (
    _m(r"^# \S+ \S+ by RouterOS ", 4),
    _m(r"^# software id = ", 3),
    _m(r"^/(?:interface|ip|ipv6|routing|system|user|tool|queue|snmp)(?: [a-z][\w-]*)*\s*$", 2),
    _m(r"^(?:add|set) (?:\[ find [^\]]*\] )?[\w-]+=", 2),
)

# OcNOS is IOS-like: only its own syntax counts, and IOS treats the same syntax as evidence
# against itself.
OCNOS = (
    _m(r"\bOcNOS\b", 4),
    _m(rf"^\s+ip address {_IP}/\d+\s*$", 3),
    _m(r"^interface (?:xe|ce|cd|ge)\d+(?:/\d+)*(?:\.\d+)?\s*$", 3),
    _m(r"^vlan database\s*$", 3),
    _m(r"^hardware-profile ", 3),
    _m(r"^bridge \d+ protocol ", 3),
    _m(r"^\s+bridge-group \d+\s*$", 2),
    _m(r"^username \S+ role network-(?:admin|operator)", 2),
)

_IOS_POSITIVE = (
    _m(r"^Current configuration\s*:", 3),
    _m(r"^version \d+\.\d+\s*$", 2),
    _m(r"^service timestamps ", 3),
    _m(r"^hostname \S+", 1),
    _m(rf"^\s*ip address {_IP} {_IP}", 2),
    _m(r"^router bgp \d+", 1),
    _m(r"^\s+neighbor \S+ remote-as \S+", 2),
    _m(rf"^ip route (?:vrf \S+ )?{_IP} ", 2),
    _m(r"^ip prefix-list \S+", 2),
    _m(r"^line vty ", 2),
    _m(r"^ip cef\s*$", 3),
    _m(r"^(?:enable (?:secret|password)|no ip domain[- ]lookup|ip classless)", 2),
    _m(
        r"^interface (?:Gi|Te|Fa|Lo|Vlan|Po|Se|GigabitEthernet|TenGigabitEthernet|FastEthernet"
        r"|Loopback|Port-channel|Serial)\S*\d",
        1,
    ),
    _m(r"^banner (?:motd|login|exec) ", 2),
    _m(r"^end\s*$", 1),
)


def _against(markers: tuple[Marker, ...], factor: int = 2) -> tuple[Marker, ...]:
    return tuple(Marker(m.pattern, -m.weight * factor) for m in markers if m.weight >= 3)


IOS = _IOS_POSITIVE + _against(OCNOS) + _against(XR) + _against(VRP) + _against(JUNOS)
