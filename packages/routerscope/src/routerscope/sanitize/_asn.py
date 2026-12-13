"""Find AS numbers in AS contexts only (conservative: bare numbers are never touched)."""

from __future__ import annotations

import re
from typing import NamedTuple

from routerscope.sanitize._lines import split_lines


class AsnSpan(NamedTuple):
    start: int  # absolute offsets of the number
    end: int
    value: int


def is_public_asn(n: int) -> bool:
    """Public = not private, documentation or reserved (AS_TRANS 23456 and 65535 are kept)."""
    return (1 <= n <= 64495 and n != 23456) or 131072 <= n <= 4199999999


_NUM = r"(?P<asn>\d{1,10})(?![\d.:])"
_WS = r"(?:\s*[=:]\s*|\s+)"
# keyword followed by the AS number (whitespace or "=" in between)
_KW_WS = re.compile(
    r"(?<![\w.])(?:router\s+bgp|(?:[A-Za-z0-9]+-)+as(?:-number)?|as-number|asn|autonomous-system"
    r"|autonomous\s+system(?:\s+number)?|confederation\s+identifier"
    r"|(?:remote|local|peer|origin|neighbor)\s*AS(?:\s+number)?(?:\s+is)?|aggregated\s+by)"
    rf"{_WS}{_NUM}",
    re.IGNORECASE,
)
# "AS 15169", "AS: 15169", "AS number : 15169": the upper-case word only, never prose "as 5"
_AS_UPPER = re.compile(rf"(?<![\w.-])AS(?:\s+number)?(?:\s*[:=]\s*|\s+){_NUM}")
_KW_EQ = re.compile(
    rf"(?<![\w-])(?:[A-Za-z]{{1,12}}?\.)?as(?:\s+number)?\s*[:=]\s*{_NUM}", re.IGNORECASE
)
_KW_ORIGINATES = re.compile(r"originates-from\s+'?(?P<asn>\d{1,10})(?![\d.:])", re.IGNORECASE)
_KW_BGP = re.compile(rf"^\s*bgp\s+{_NUM}", re.IGNORECASE)
_KW_JUNOS_PEER = re.compile(rf"\+\d{{1,5}}\s+AS\s+{_NUM}", re.IGNORECASE)
_KW_ORIGIN = re.compile(rf"(?<![\w-])(?:origin|aggregator)\s*:\s*(?:AS\s*)?{_NUM}", re.IGNORECASE)
# AS15169, as15169, FROM-AS3356-IN, AS15169-PEERS: the number glued to "AS" inside a name
# Not "as4" / "as4byte" (the 4-byte-AS capability name in BGP capability lists).
_AS_GLUED = re.compile(
    r"(?<![A-Za-z0-9])AS(?!4(?![\d.:]))(?P<asn>\d{1,10})(?![\d.:A-Za-z_])", re.IGNORECASE
)
_CONFED = re.compile(r"confederation\s+peers\s+(?P<list>(?:\d{1,10}\s*)+)", re.IGNORECASE)
_LABEL = re.compile(
    r"(?<![\w])(?:(?:bgp-)?as[ _-]?path(?:\s*[:=]\s*|\s+)|path\s*:\s*)(?=[\[\d{(])",
    re.IGNORECASE,
)
_PREPEND = re.compile(
    r"(?:as-path(?:-prepend)?|apply\s+as-path)\s+(?:prepend\s+)?\"?"
    r"(?P<list>(?:\d{1,10}(?:\s+|(?=[\";]|$)))+)",
    re.IGNORECASE,
)
_DIGITS = re.compile(r"(?<![\d.:])\d{1,10}(?![\d.:])")
_REGEX_ASN = re.compile(r"(?<=[_^(|\s\"'\[])(?P<asn>\d{1,10})(?=[_$)|+*?\s\"'\];\\]|$)")
_REGEX_KW = re.compile(r"\b(?:permit|deny)\b", re.IGNORECASE)
_REGEX_KW2 = re.compile(r"\b(?:ios-regex|expression|bgp-as-path)\b", re.IGNORECASE)
_REGEX_JUNOS = re.compile(r"\bas-path\s+\S+\s+(?:regex\s+)?(?=\")", re.IGNORECASE)
_COMM_CTX = re.compile(
    r"communit|route-target|route-distinguisher|vpn-target|vrf-target|\brt\b|\brd\b|\bsoo\b"
    r"|\bmembers\b|target:|origin:|large:|ext:|[a-z]-target\b",
    re.IGNORECASE,
)
_COMM = re.compile(
    r"(?:(?<![\w:.-])|(?<=target:)|(?<=origin:)|(?<=soo:)|(?<=large:)|(?<=ext:)|(?<=rt:))"
    r"(?P<asn>\d{1,10}):\d{1,10}(?::\d{1,10})?(?![\w:.])",
    re.IGNORECASE,
)
# "(15169:*)" in an XR community match, "^15169:.*" in a Junos regex
_COMM_WILD = re.compile(r"(?<![\w.:-])(?P<asn>\d{1,10})(?=:(?:\*|\.|\[|\())")
_RPL_AS = re.compile(
    r"(?:neighbors-any|passes-through|neighbor-is|originates-from|as-path-regexp)\s+'?"
    r"(?P<list>\d{1,10}(?:[ \t]+\d{1,10})*)(?![\d.:])",
    re.IGNORECASE,
)
_ROS_PATH = re.compile(r"(?<![\w-])(?:bgp[-.])?as-path=\"?(?P<list>\d{1,10}(?:[, ]+\d{1,10})*)")
_PATH_ITEM = r"(?:\d{1,10}|\{[\d, ]+\}|\([\d ]+\))"
_SROS_PATH_HEADER = re.compile(r"^\s+As-Path(?:\s+\S+)?\s*$", re.IGNORECASE)
_SROS_PATH_ROW = re.compile(r"^\s+(?P<l>\d{1,10}(?: \d{1,10})*)(?=\s|$)(?!\.)")
# a "show ip bgp" row with no header: status, prefix, next hop, up to 3 numbers, path, origin
_BGP_ROW = re.compile(
    rf"^\s*[sdhirSmbf*>]{{1,6}}\s*(?:(?:\d{{1,3}}\.){{3}}\d{{1,3}}|[0-9a-fA-F:]+)/\d{{1,3}}\s+"
    rf"(?:\S+\s+)(?P<p>(?:{_PATH_ITEM}\s+)*{_PATH_ITEM}?)\s*(?P<o>[ie?])\s*$"
)
_IP = r"(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)(?:%\S+)?"
_PEER_HEADER = re.compile(r"^\s*(?:(?:Neighbor|Peer)\b.*\bAS\b|AS\s+PktRcvd)")
_PEER_ROW = re.compile(rf"^\s*(?:{_IP}\s+)?(?:\d\s+)?(?P<asn>\d{{1,10}})(?=\s+\d+\s+\d+\s)")
# a peer row whose long (IPv6) address wrapped: no address on the line, only "V  AS  Rcvd ..."
_PEER_WRAPPED = re.compile(r"^\s+[\w-]{1,10}\s+(?P<asn>\d{1,10})(?=\s+\d+\s+\d+(?:\s|$))")
# "10.1.1.1  4  15169  100  100 ..." (version column, then the AS), with or without a header
_PEER_ROW_V = re.compile(rf"^\s*{_IP}\s+[46]\s+(?P<asn>\d{{1,10}})(?=\s+\d+\s+\d+(?:\s|$))")
_BGP_HEADER = re.compile(r"^\s*(?:Network|Prefix)\b.*?(?P<p>Path/Ogn|AS[ -]?Path|Path)\s*$")
_PATH_TAIL = re.compile(rf"^(?P<p>(?:{_PATH_ITEM}[ \t]+)*(?:{_PATH_ITEM})?)(?P<o>[ie?])[ \t]*$")
_PATHS_START = re.compile(r"^\s*(?:Paths:\s*\(|Path\s+#\d+:)")
_NUM_LINE = re.compile(r"^\s+(?P<l>\d{1,10}(?:\s+\d{1,10})*)\s*(?:,.*)?$")
_FROM_LINE = re.compile(r"\bfrom\s+\S+\s+\(")


def iter_asn_spans(text: str) -> list[AsnSpan]:
    """Return every AS number found in a recognised AS context, in text order."""
    found: dict[tuple[int, int], int] = {}

    def add(off: int, m: re.Match[str], group: str = "asn") -> None:
        found[(off + m.start(group), off + m.end(group))] = int(m.group(group))

    def add_digits(off: int, body: str, base: int, end: int) -> None:
        for m in _DIGITS.finditer(body, base, end):
            found[(off + m.start(), off + m.end())] = int(m.group())

    lines = list(split_lines(text))
    peer_table = False
    peer_has_v = False
    sros_path = False
    path_col: int | None = None
    in_paths = False
    for i, line in enumerate(lines):
        body, off = line.body, line.start
        if not body.strip():
            peer_table = False
            continue
        for rx in (
            _KW_WS,
            _AS_UPPER,
            _KW_EQ,
            _KW_BGP,
            _KW_ORIGINATES,
            _KW_JUNOS_PEER,
            _KW_ORIGIN,
            _AS_GLUED,
        ):
            for m in rx.finditer(body):
                add(off, m)
        for m in _CONFED.finditer(body):
            add_digits(off, body, m.start("list"), m.end("list"))
        for m in _LABEL.finditer(body):
            add_digits(off, body, m.end(), len(body))
        for m in _PREPEND.finditer(body):
            add_digits(off, body, m.start("list"), m.end("list"))
        low = body.lower()
        km = None
        if "as-path" in low or "as path" in low:
            km = _REGEX_KW.search(body) or _REGEX_JUNOS.search(body)
        km = km or _REGEX_KW2.search(body)
        if km is not None:
            for m in _REGEX_ASN.finditer(body, km.end()):
                add(off, m)
        if _COMM_CTX.search(body):
            for m in _COMM.finditer(body):
                add(off, m)
            for m in _COMM_WILD.finditer(body):
                add(off, m)
        for rx in (_RPL_AS, _ROS_PATH):
            for m in rx.finditer(body):
                add_digits(off, body, m.start("list"), m.end("list"))
        if _SROS_PATH_HEADER.match(body):
            sros_path = True
        elif not body[0].isspace() and not body.strip("-= "):
            sros_path = False
        elif sros_path and (sm := _SROS_PATH_ROW.match(body)):
            add_digits(off, body, sm.start("l"), sm.end("l"))
        if (vm := _PEER_ROW_V.match(body)) is not None:
            add(off, vm)
        elif _PEER_HEADER.match(body):
            peer_table = True
            peer_has_v = re.search(r"\bV\b", body) is not None
        elif peer_table and not peer_has_v and (pm := _PEER_ROW.match(body)):
            add(off, pm)
        elif peer_table and peer_has_v and (wm := _PEER_WRAPPED.match(body)):
            add(off, wm)
        if path_col is None and (rm := _BGP_ROW.match(body)) is not None:
            # no header to tell the metric/local-pref/weight columns apart: skip the first number
            digits = list(_DIGITS.finditer(body, rm.start("p"), rm.end("p")))
            for dm in digits[1:]:
                found[(off + dm.start(), off + dm.end())] = int(dm.group())
        hm = _BGP_HEADER.match(body)
        if hm:
            path_col = hm.start("p")
        elif (
            path_col is not None
            and len(body) > path_col
            and (path_col == 0 or body[path_col - 1].isspace())
        ):
            tm = _PATH_TAIL.match(body[path_col:])
            if tm:
                add_digits(off, body, path_col, path_col + tm.end("p"))
        if not body[0].isspace():
            in_paths = False
        if _PATHS_START.match(body):
            in_paths = True
        elif in_paths and (nm := _NUM_LINE.match(body)):
            nxt = next((n.body for n in lines[i + 1 :] if n.body.strip()), "")
            if _FROM_LINE.search(nxt):
                add_digits(off, body, nm.start("l"), nm.end("l"))
    return [AsnSpan(s, e, v) for (s, e), v in sorted(found.items())]
