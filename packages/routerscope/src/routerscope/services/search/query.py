"""Search query language: free text plus typed ``key:value`` filters.

``parse_query`` turns what a user typed into a typed, immutable :class:`Query`. It raises
:class:`QueryError` (with the character position) for anything it cannot understand and never
any other exception, whatever the input. ``Query.format()`` renders a canonical query string;
``parse_query(q.format()) == q`` for every parsed query (relative times are resolved to
absolute UTC instants when parsing).

Syntax (see ``docs/search.md`` for the full reference):

* words are free-text terms, all of which must occur on the line (case-insensitive substring);
  ``"quoted phrase"`` keeps spaces; ``-word`` and ``-"a phrase"`` exclude lines containing it;
* ``key:value`` with a known key is a filter; **any other** ``key:value`` (``http://x``,
  ``vrf:BLUE``, ``2001:db8::1``) stays free text;
* only words and phrases can be negated; ``-vendor:ios`` is an error;
* a bare IP address/prefix or MAC address is searched as such, not as text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, get_args

from netaddr_search import normalize_mac, parse_network
from netaddr_search.ip import Network

from routerscope.model import SnapshotKind
from routerscope.storage import PrefixRelation

__all__ = [
    "KEYS",
    "VENDOR_ALIASES",
    "IpFilter",
    "Query",
    "QueryError",
    "parse_query",
]

MAX_QUERY_LENGTH: Final = 4096
MAX_ITEMS: Final = 40
"""Most terms and filters in one query (keeps the generated SQL small)."""

VENDOR_ALIASES: Final[dict[str, str]] = {
    "ios": "cisco_ios",
    "iosxe": "cisco_ios",
    "ios-xe": "cisco_ios",
    "cisco": "cisco_ios",
    "xr": "cisco_xr",
    "iosxr": "cisco_xr",
    "ios-xr": "cisco_xr",
    "vrp": "huawei_vrp",
    "huawei": "huawei_vrp",
    "junos": "juniper_junos",
    "juniper": "juniper_junos",
    "sros": "nokia_sros",
    "sr-os": "nokia_sros",
    "nokia": "nokia_sros",
    "routeros": "mikrotik_ros7",
    "ros": "mikrotik_ros7",
    "ros7": "mikrotik_ros7",
    "mikrotik": "mikrotik_ros7",
    "ocnos": "ipinfusion_ocnos",
    "ipinfusion": "ipinfusion_ocnos",
}
"""Short spellings accepted by ``vendor:`` (anything else must be a vendor id)."""

KEYS: Final[dict[str, str]] = {
    "ip": "ip",
    "covers": "covers",
    "overlaps": "overlaps",
    "mac": "mac",
    "asn": "asn",
    "community": "community",
    "iface": "iface",
    "interface": "iface",
    "device": "device",
    "host": "device",
    "vendor": "vendor",
    "cmd": "cmd",
    "command": "cmd",
    "kind": "kind",
    "since": "since",
    "until": "until",
    "history": "history",
}
"""Filter keys (lower case) mapped to their canonical name."""

_KINDS: Final[dict[str, SnapshotKind]] = {
    "config": "config",
    "output": "command_output",
    "command_output": "command_output",
    "session": "session",
}
_WELL_KNOWN: Final = frozenset(
    {
        "no-export-subconfed",
        "no-export",
        "no-advertise",
        "local-as",
        "internet",
        "graceful-shutdown",
        "blackhole",
        "no-peer",
        "accept-own",
    }
)
_BOOLS: Final = {"yes": True, "true": True, "on": True, "1": True}
_BOOLS_OFF: Final = {"no": False, "false": False, "off": False, "0": False}
_HOSTNAME: Final = re.compile(r"[A-Za-z0-9_.:/@*?-]{1,255}")
_VENDOR_ID: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RELATIVE: Final = re.compile(r"([0-9]{1,6})([mhdw])")
_DATE_ONLY: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_COMMUNITY: Final = re.compile(r"([0-9]{1,10}):([0-9]{1,10})(?::([0-9]{1,10}))?")
_ASN: Final = re.compile(r"(?:as)?([0-9]{1,10})(?:\.([0-9]{1,5}))?", re.IGNORECASE)
_UNITS: Final = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_RELATIONS: Final[dict[str, PrefixRelation]] = {
    "ip": "inside",
    "covers": "covering",
    "overlaps": "overlaps",
}
_KEY_FOR_RELATION: Final = {v: k for k, v in _RELATIONS.items()}

assert set(_KINDS.values()) == set(get_args(SnapshotKind))


class QueryError(ValueError):
    """The query text is not valid. ``position`` is the 0-based character offset."""

    def __init__(self, message: str, position: int = 0) -> None:
        super().__init__(f"{message} (at position {position})")
        self.message = message
        self.position = position


@dataclass(frozen=True, slots=True)
class IpFilter:
    """An address/prefix condition: lines naming something ``relation`` to ``network``."""

    network: Network
    relation: PrefixRelation = "inside"


@dataclass(frozen=True, slots=True)
class Query:
    """A parsed search. All conditions must hold on the same line.

    ``text`` terms are case-insensitive substrings, ``exclude`` terms must not occur. The
    typed fields hold normalized values (``macs`` as ``aa:bb:cc:dd:ee:ff``, ``communities``
    lower case, ``asns`` as integers). ``device`` may be a glob, ``vendor`` is a vendor id,
    ``command`` a case-insensitive prefix. ``since``/``until`` are inclusive UTC instants.
    ``history`` False (the default) searches only the latest snapshot of each device, kind
    and command (as of ``until`` when given); True searches every stored snapshot.
    """

    text: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    ips: tuple[IpFilter, ...] = ()
    macs: tuple[str, ...] = ()
    asns: tuple[int, ...] = ()
    communities: tuple[str, ...] = ()
    interfaces: tuple[str, ...] = ()
    device: str | None = None
    vendor: str | None = None
    kind: SnapshotKind | None = None
    command: str | None = None
    since: datetime | None = None
    until: datetime | None = None
    history: bool = False

    @property
    def has_positive(self) -> bool:
        """True when at least one text or typed condition selects lines."""
        return bool(
            self.text or self.ips or self.macs or self.asns or self.communities or self.interfaces
        )

    def validate(self) -> None:
        """Raise :class:`QueryError` unless the query can be run."""
        if not self.has_positive:
            raise QueryError(
                "nothing to search for: add a word, ip:, mac:, asn:, community: or iface:", 0
            )

    def format(self) -> str:
        """Canonical query string that parses back to an equal :class:`Query`."""
        parts = [_quote(t) for t in self.text]
        parts += ["-" + _quote(t) for t in self.exclude]
        parts += [f"{_KEY_FOR_RELATION[f.relation]}:{f.network}" for f in self.ips]
        parts += [f"mac:{m}" for m in self.macs]
        parts += [f"asn:{a}" for a in self.asns]
        parts += [f"community:{c}" for c in self.communities]
        parts += [f"iface:{_maybe_quote(i)}" for i in self.interfaces]
        if self.device is not None:
            parts.append(f"device:{self.device}")
        if self.vendor is not None:
            parts.append(f"vendor:{self.vendor}")
        if self.kind is not None:
            parts.append(f"kind:{self.kind}")
        if self.command is not None:
            parts.append(f"cmd:{_quote(self.command)}")
        if self.since is not None:
            parts.append(f"since:{self.since.isoformat()}")
        if self.until is not None:
            parts.append(f"until:{self.until.isoformat()}")
        if self.history:
            parts.append("history:yes")
        return " ".join(parts)


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _maybe_quote(text: str) -> str:
    if text and not any(c.isspace() or c in '"\\' for c in text):
        return text
    return _quote(text)


# ------------------------------------------------------------------------------- value parsers


def _ip(value: str, at: int) -> Network:
    net = parse_network(value) if len(value) <= 128 else None
    if net is None:
        raise QueryError(f"not an IP address or prefix: {value!r}", at)
    return net


def _mac(value: str, at: int) -> str:
    mac = normalize_mac(value)
    if mac is None:
        raise QueryError(f"not a MAC address: {value!r}", at)
    return mac


def _asn(value: str, at: int) -> int:
    m = _ASN.fullmatch(value)
    if m is None:
        raise QueryError(f"not an AS number: {value!r} (use 64500, AS64500 or asdot 1.10)", at)
    if m[2] is None:
        number = int(m[1])
    else:
        high, low = int(m[1]), int(m[2])
        if high > 65535 or low > 65535:
            raise QueryError(f"asdot AS number out of range: {value!r}", at)
        number = high * 65536 + low
    if not 1 <= number <= 4294967295:
        raise QueryError(f"AS number out of range 1..4294967295: {value!r}", at)
    return number


def _community(value: str, at: int) -> str:
    name = value.lower()
    if name in _WELL_KNOWN:
        return name
    m = _COMMUNITY.fullmatch(value)
    if m is None:
        raise QueryError(
            f"not a BGP community: {value!r} (use 64500:100, 64500:1:2 or a well-known name)", at
        )
    numbers = [int(g) for g in m.groups() if g is not None]
    limit = 65535 if len(numbers) == 2 else 4294967295
    if max(numbers) > limit:
        raise QueryError(f"community value out of range: {value!r}", at)
    return ":".join(str(n) for n in numbers)


def _vendor(value: str, at: int) -> str:
    name = value.lower()
    if name in VENDOR_ALIASES:
        return VENDOR_ALIASES[name]
    if not _VENDOR_ID.fullmatch(name):
        raise QueryError(f"not a vendor id or alias: {value!r}", at)
    return name


def _kind(value: str, at: int) -> SnapshotKind:
    kind = _KINDS.get(value.lower())
    if kind is None:
        raise QueryError(f"unknown kind {value!r}: use config, output or session", at)
    return kind


def _time(value: str, at: int, now: datetime, *, end_of_day: bool) -> datetime:
    rel = _RELATIVE.fullmatch(value.lower())
    try:
        if rel is not None:
            result = now - timedelta(**{_UNITS[rel[2]]: int(rel[1])})
        else:
            parsed = datetime.fromisoformat(value)
            result = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed
            result = result.astimezone(UTC)
            if end_of_day and _DATE_ONLY.fullmatch(value):
                result += timedelta(days=1) - timedelta(microseconds=1)
    except (ValueError, OverflowError):
        raise QueryError(
            f"not a time: {value!r} (use 2026-01-31, 2026-01-31T10:00, 7d, 24h, 30m or 2w)", at
        ) from None
    if not _EPOCH <= result <= datetime(9999, 1, 1, tzinfo=UTC):
        raise QueryError(f"time out of range: {value!r}", at)
    return result


def _bool(value: str, at: int) -> bool:
    key = value.lower()
    if key in _BOOLS:
        return True
    if key in _BOOLS_OFF:
        return False
    raise QueryError(f"expected yes or no, got {value!r}", at)


# ------------------------------------------------------------------------------------ tokenizer


def _read_quoted(text: str, start: int) -> tuple[str, int]:
    """Read ``"..."`` beginning at the quote ``text[start]``; return (content, next index)."""
    out: list[str] = []
    i = start + 1
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in '"\\':
            out.append(text[i + 1])
            i += 2
        elif c == '"':
            return "".join(out), i + 1
        else:
            out.append(c)
            i += 1
    raise QueryError("unterminated quote", start)


def _read_bare(text: str, start: int) -> tuple[str, int]:
    i = start
    while i < len(text) and not text[i].isspace():
        i += 1
    return text[start:i], i


class _Builder:
    def __init__(self, now: datetime) -> None:
        self.now = now
        self.text: list[str] = []
        self.exclude: list[str] = []
        self.ips: list[IpFilter] = []
        self.macs: list[str] = []
        self.asns: list[int] = []
        self.communities: list[str] = []
        self.interfaces: list[str] = []
        self.seen: set[str] = set()
        self.device: str | None = None
        self.vendor: str | None = None
        self.kind: SnapshotKind | None = None
        self.command: str | None = None
        self.since: datetime | None = None
        self.until: datetime | None = None
        self.history = False
        self.until_at = 0
        self.count = 0

    def tick(self, at: int) -> None:
        self.count += 1
        if self.count > MAX_ITEMS:
            raise QueryError(f"too many terms and filters (at most {MAX_ITEMS})", at)

    def once(self, key: str, at: int) -> None:
        if key in self.seen:
            raise QueryError(f"{key}: given twice", at)
        self.seen.add(key)

    def add_filter(self, key: str, value: str, at: int) -> None:
        """``at`` is the start of the token, ``value`` the already-unquoted value."""
        if not value.strip():
            raise QueryError(f"{key}: needs a value", at)
        self.tick(at)
        if key in _RELATIONS:
            self.ips.append(IpFilter(_ip(value.strip(), at), _RELATIONS[key]))
        elif key == "mac":
            self.macs.append(_mac(value, at))
        elif key == "asn":
            self.asns.append(_asn(value.strip(), at))
        elif key == "community":
            self.communities.append(_community(value.strip(), at))
        elif key == "iface":
            self.interfaces.append(" ".join(value.split()))
        elif key == "device":
            host = value.strip()
            if not _HOSTNAME.fullmatch(host):
                raise QueryError(f"invalid device name or pattern: {value!r}", at)
            self.once(key, at)
            self.device = host
        elif key == "vendor":
            self.once(key, at)
            self.vendor = _vendor(value.strip(), at)
        elif key == "kind":
            self.once(key, at)
            self.kind = _kind(value.strip(), at)
        elif key == "cmd":
            self.once(key, at)
            self.command = " ".join(value.split())
        elif key == "since":
            self.once(key, at)
            self.since = _time(value.strip(), at, self.now, end_of_day=False)
        elif key == "until":
            self.once(key, at)
            self.until = _time(value.strip(), at, self.now, end_of_day=True)
            self.until_at = at
        else:  # history
            self.once(key, at)
            self.history = _bool(value.strip(), at)

    def add_text(self, token: str, at: int, *, quoted: bool, negate: bool) -> None:
        term = token.strip()
        if not term:
            raise QueryError("empty phrase", at)
        self.tick(at)
        if negate:
            self.exclude.append(term)
        elif not quoted and self._promote(term):
            return
        else:
            self.text.append(term)

    def _promote(self, term: str) -> bool:
        """A bare IP/prefix or MAC is searched as one, not as text."""
        if len(term) <= 64:
            net = parse_network(term)
            if net is not None:
                self.ips.append(IpFilter(net, "inside"))
                return True
            mac = normalize_mac(term)
            if mac is not None and any(c in term for c in ":.-"):
                self.macs.append(mac)
                return True
        return False


def parse_query(text: str, *, now: datetime | None = None) -> Query:
    """Parse ``text`` into a :class:`Query`; raises only :class:`QueryError`.

    ``now`` (timezone-aware, default the current time) is what relative times such as
    ``since:7d`` count back from.
    """
    if not isinstance(text, str):
        raise QueryError("query must be a string", 0)
    if len(text) > MAX_QUERY_LENGTH:
        raise QueryError(f"query too long (at most {MAX_QUERY_LENGTH} characters)", 0)
    if "\x00" in text:
        raise QueryError("NUL characters are not supported", text.index("\x00"))
    reference = datetime.now(UTC) if now is None else now
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    builder = _Builder(reference)
    i, n = 0, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        start = i
        negate = text[i] == "-" and i + 1 < n and not text[i + 1].isspace()
        if negate:
            i += 1
        if text[i] == '"':
            phrase, i = _read_quoted(text, i)
            builder.add_text(phrase, start, quoted=True, negate=negate)
            continue
        word, i = _read_bare(text, i)
        head, colon, rest = word.partition(":")
        key = KEYS.get(head.lower()) if colon else None
        if negate and key is not None:
            raise QueryError(
                f"negated filters are not supported: -{word} (only words and phrases can be "
                f'excluded; write -"{word}" to exclude it as text)',
                start,
            )
        if key is None:
            builder.add_text(word, start, quoted=False, negate=negate)
        elif rest.startswith('"'):
            value, i = _read_quoted(text, start + len(head) + 1)
            builder.add_filter(key, value, start)
        else:
            builder.add_filter(key, rest, start)
    return _finish(builder)


def _finish(b: _Builder) -> Query:
    query = Query(
        text=tuple(b.text),
        exclude=tuple(b.exclude),
        ips=tuple(b.ips),
        macs=tuple(b.macs),
        asns=tuple(b.asns),
        communities=tuple(b.communities),
        interfaces=tuple(b.interfaces),
        device=b.device,
        vendor=b.vendor,
        kind=b.kind,
        command=b.command,
        since=b.since,
        until=b.until,
        history=b.history,
    )
    if b.since is not None and b.until is not None and b.since > b.until:
        raise QueryError("since is later than until: no snapshot can match", b.until_at)
    query.validate()
    return query
