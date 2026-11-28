"""Secret redaction rules shared by :func:`redact_secrets` and the scanner.

Every rule captures the secret value in the named group ``v`` (and optionally ``v1``, ``v2``...
for further values on the same match, such as a URL user name). Redaction replaces only those
groups with :data:`PLACEHOLDER` (keeping surrounding quotes), so the line shape survives.
``vendor`` is only a hint: all generic rules always apply, so a wrong hint cannot leak a secret.

Fail-closed post-check: when a rule would replace a bare keyword or a short number (``md5``,
``aes``, ``7``...) while another token follows on the line, the replacement is widened to
swallow that next token too, so a placeholder never sits on the wrong token.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from typing import NamedTuple

from routerscope.sanitize._lines import Line, Rule, Stems, apply_edits, rule, split_lines

PLACEHOLDER = "<redacted>"

_EOL = re.compile(r"\r\n|\n|\r")

# value: a quoted string, or a token that stops before a Junos-style ";" terminator
# (a bare ":" or "=", or only closing punctuation, is never a value)
_VP = r'"(?:[^"\\]|\\.)*"|(?![:=](?:\s|$))(?!["\x27,;)\]}]+(?:\s|$))\S+?(?=;(?:\s|$)|\s|$)'
_V = rf"(?P<v>{_VP})"
# type/algorithm/keyword tokens that may sit between a keyword and its value
_TYPES = (
    r"[0-9]{1,3}|cipher|irreversible-cipher|simple|plain-text|plain|clear|encrypted|hash2?"
    r"|md5|sha[\w-]*|aes[\w-]*|3des|des|(?:hmac|cmac)-[\w-]+|message-digest|password|local|remote"
    r"|ascii-text|ascii|hexadecimal|hex|key|type|value|level|text|set-key|pass-phrase"
)
# possessive: never give a type token back to be mistaken for the value
_SKIP = rf"(?:(?:{_TYPES}):?\s+){{0,6}}+"
_DENY = (
    r"(?!(?:is|are|was|set|has|not|can|will|required|configured|none|disabled|enabled|prompt"
    r"|policy|encryption|recovery|address|hostname|min-length|max-length|lifetime|aging|add|print"
    r"|remove|edit|find|export|enable|disable|complexity-check|for|of|with|from|and|or|to"
    r"|history|attempts|retries|key-string|key-chain|keychain|config-key|peer)(?:\s|$|;))(?![{}])(?!\"\")"
)
_COMM_SKIP = r"(?:(?:read|write|complex|cipher|simple|irreversible-cipher)\s+){0,3}+"
_CIPHER_DENY = r"(?!(?:aes|3des|des|rc4|chacha|sm4|hmac|null|ssh|rsa|dh|aead)[\w-]*(?:\s|$))"
_MD5_DENY = (
    r"(?!(?:cipher|simple|plain|key-chain|keychain|key|hex|encrypted|clear|hmac|auth|spi"
    r"|authentication)(?:\s|$|;))(?![{}])"
)
_ALG = r"(?:md5|sha[\w-]*|aes[\w-]*(?:\s+\d+)?|3des|des\d*|hmac[\w-]*)"
_KEYWORDS = (
    r"authentication-key|auth[-_]key|privacy-key|private-key|encryption-key|shared[ -]key"
    r"|shared-key-cipher|pre-?shared[ -]key|master-key|session-key|key-string|psk|key-encrypted"
    r"|secret[ -]key"
    r"|[\w-]*-psk|hash-key|md5-key|hmac-[\w-]*key|sha[\w-]*-key|cmac-[\w-]*key|hexadecimal-key"
    r"|plain-text-password-value|simple-password|ascii-text|hexadecimal|secret-key|api-?key"
    r"|token|bearer|read-community|write-community|community-string|snmpv2c-community"
    r"|enablepw|creds?|credentials|master-password|[\w]+_(?:key|secret|password|token)"
    r"|key-hash|ssh-key|password-key|[\w-]*wep-key|shared-key-simple"
)
_SEP = r"(?:\s*[=:]\s*|\s+)"  # "key X", "key: X", "Key  :  X", "key = X"

RULES: tuple[Rule, ...] = (
    rule("vrp-blob", r"(?P<v>%\^%#.*?%\^%#)"),
    rule("vrp-blob-old", r"(?P<v>%@%@.*?%@%@)"),
    rule(
        "url-credentials",
        r"(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}://(?P<v1>[^\s:/@\"'<>]+):"
        r"(?P<v>\"[^\"\r\n]*\"|'[^'\r\n]*'|(?!\d{1,5}/)[^\s\"']+)@(?=[^\s@\"']+)",
    ),
    rule(
        "url-user",
        r"(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}://(?P<v>[^\s:/@\"'<>]+)@(?=[^\s@\"']+)",
    ),
    # before "password": "ip msdp password peer <addr> [7] <key>"
    rule("msdp-password", rf"(?<![\w-])msdp\s+password\s+peer\s+\S+\s+(?:[0-9]\s+)?{_DENY}{_V}"),
    # OSPFv3 IPsec: "ipsec spi 256 sha1 <key>", "ipsec spi 257 esp aes-cbc 128 <key> sha1 <key>"
    rule(
        "ipsec-spi",
        r"(?<![\w-])ipsec\s+spi\s+\d+\s+(?:esp\s+(?:null|[a-z][\w-]*(?:\s+\d{2,3})?\s+(?:[0-9]\s+)?"
        r"(?P<v1>(?!(?:md5|sha[\w-]*)(?:\s|$))\S+))\s+)?"
        r"(?:(?:md5|sha[\w-]*)\s+(?:[0-9]\s+)?(?P<v>\S+))?",
    ),
    rule(
        "password",
        rf"(?<!\w)[\w-]*?(?:password|passwd|pwd|passphrase|secret)(?![\w-]){_SEP}{_SKIP}{_DENY}{_V}",
    ),
    rule("key-keyword", rf"(?<![\w])(?:{_KEYWORDS})(?![\w-]){_SEP}{_SKIP}{_DENY}{_V}"),
    rule(
        "pass-word",
        rf"(?<![\w-])pass(?![\w-])\s+(?!(?:log|any|all|in|out|quick|inspect|through)(?:\s|$)){_DENY}{_V}",
    ),
    rule("cipher", rf"(?<![\w-])(?:cipher|irreversible-cipher)\s+{_CIPHER_DENY}(?P<v>\S+)"),
    rule(
        "key-typed",
        rf"(?<![\w-])key\s+(?=(?:{_TYPES})\s){_SKIP}{_DENY}{_V}",
    ),
    rule(
        "config-key",
        rf"(?<![\w-])key\s+config-key\s+password-encrypt\s+{_V}",
    ),
    rule(
        "aaa-key",
        r"(?<![\w-])(?:tacacs|radius|hwtacacs|ldap|kerberos)[\w-]*\s[^\r\n]*?"
        rf"(?<![\w-])key\s+(?!chain\b){_SKIP}{_DENY}{_V}",
    ),
    rule("key-line", rf"^\s*key\s+(?!chain\b)(?!\d+\s*;?\s*$){_SKIP}{_DENY}{_V}"),
    rule("auth-key-word", rf"(?<![\w-])authentication\s+key{_SEP}{_SKIP}{_DENY}{_V}"),
    rule(
        "assign",
        r"(?<![\w.-])[\w.-]*?(?:password|passwd|passphrase|secret|token|psk|key(?:-\d+)?)\s*=\s*(?!\"\")"
        r'(?P<v>"(?:[^"\\]|\\.)+"|\S+)',
    ),
    rule(
        "colon",
        r"(?<![\w-])(?:[\w-]*?(?:password|passwd|passphrase|secret)|api[-_]?key|private[-_]?key"
        r"|secret[-_]?key|access[-_]?key|token|psk)[\"']?[ \t]*:[ \t]*"
        r"(?P<v>\"[^\"]+\"|'[^']+'|[^\s,;{}\"']+)",
    ),
    rule("hash", r"(?P<v>\$(?:[0-9][a-z]?|y)\$[^\s\"';]{3,})"),
    # Junos "| display xml" and "| display json"
    rule(
        "xml-secret",
        r"<(?P<tag>(?:[\w-]*password[\w-]*|[\w-]*-key|[\w-]*secret[\w-]*|ascii-text|hexadecimal"
        r"|[\w-]*passphrase[\w-]*|read-community|write-community|key|community))>(?P<v>[^<>]+)</(?P=tag)>",
    ),
    rule("xml-community", r"<community>\s*<name>(?P<v>[^<>]+)</name>"),
    rule(
        "json-secret",
        r"\"(?:[\w-]*password[\w-]*|[\w-]*-key|key|[\w-]*secret[\w-]*|[\w-]*passphrase[\w-]*"
        r"|ascii-text|hexadecimal|token)\"\s*:\s*\"(?P<v>[^\"\r\n]+)\"",
    ),
    rule(
        "json-community",
        r"\"community\"\s*:\s*\[?\s*\{\s*\"name\"\s*:\s*\"(?P<v>[^\"\r\n]+)\"",
    ),
    rule(
        "snmp-community",
        rf"(?<![\w-])snmp[\w-]*\s+community\s+{_COMM_SKIP}(?![{{}}]){_V}",
    ),
    rule(
        "snmp-host",
        r"(?<![\w-])snmp-server\s+host\s+\S+\s+(?:(?:vrf\s+\S+|version\s+\S+|traps?|informs?"
        r"|udp-port\s+\d+|auth|priv|noauth|authpriv|encrypted)\s+){0,8}+"
        r"(?!(?:traps?|informs?|version|vrf|udp-port|auth|priv|noauth|authpriv)(?:\s|$))"
        r"(?P<v>\S+)",
    ),
    rule("securityname", rf"(?<![\w-])securityname\s+(?:(?:cipher|simple|plain)\s+)?{_V}"),
    rule("community-block", rf"^\s*community\s+{_V}", ctx=r"^snmp\b"),
    rule(
        "community-flat",
        r"(?<![\w-])(?:usm-)?community\s+(?P<v>\"[^\"]*\")"
        r"(?=\s+hash2?\b|\s+(?:r|rw|rwa|na)\b|\s+group\b|\s*\{\s*(?:access-permissions|$))",
    ),
    rule(
        "community-flat-bare",
        r"(?<![\w-])community\s+(?P<v>[^\s\"{};]+)(?=\s+(?:r|rw|rwa|na)(?:\s|$))",
    ),
    rule(
        "ros-snmp-name",
        r'(?<![\w.-])name=(?P<v>"[^"]*"|\S+)',
        ctx=r"^/snmp[ /]+community\b",
        ros=True,
    ),
    rule(
        "snmp-user",
        rf"(?<![\w-])(?:auth|priv)\s+{_ALG}\s+(?:(?:encrypted|clear|[0-9])\s+){{0,4}}+"
        rf"(?!(?:priv|auth|access)(?:\s|$)){_V}",
    ),
    # "snmp-server user u g v3 auth md5 K priv 0x... localizedkey", "... priv MyPriv"
    rule(
        "snmp-user-bare",
        r"(?<![\w-])snmp-server\s+user\s[^\r\n]*?(?<![\w-])(?:auth|priv)\s+"
        rf"(?!{_ALG}(?:\s|$))(?!(?:priv|auth|access|v1|v2c|v3|localizedk\w*|localizedv2key"
        rf"|encrypted|clear)(?:\s|$)){_DENY}{_V}",
    ),
    # SR OS classic: "authentication sha <hex> hash privacy des-key <hex> hash"
    rule(
        "sros-snmp-auth",
        r"(?<![\w-])authentication\s+(?:md5|sha[\w-]*)\s+(?:(?:password|hash2?)\s+)?"
        rf"(?!privacy(?:\s|$)){_MD5_DENY}{_V}",
    ),
    rule(
        "sros-snmp-priv",
        rf"(?<![\w-])privacy\s+[a-z][\w-]*-key\s+(?:(?:password|hash2?)\s+)?{_DENY}{_V}",
    ),
    rule("entry-key", rf"(?<![\w-])entry\s+\d+\s+key\s+{_SKIP}{_DENY}{_V}"),
    rule("key-label", rf"(?<![\w-])key(?:\s+(?:local|remote))?[ \t]*:[ \t]*{_DENY}{_V}"),
    rule(
        "community-label",
        r"(?<![\w-])community(?:[ -](?:name|string|index))?(?:[ \t]*\([^)\r\n]*\))?[ \t]*[:=][ \t]*"
        rf"(?!(?:\d+:\d+|[a-z]{{1,8}}:\d|no-|internet|local-as|none|additive)){_DENY}{_V}",
    ),
    rule(
        "md5",
        r"(?<![\w-])md5\s+(?:[0-9]{1,3}\s+|(?![0-9]{1,3}\s))"
        rf"(?:(?:plain|simple|encrypted|clear|7|key)\s+){{0,4}}+{_MD5_DENY}{_V}",
    ),
    rule(
        "auth-header",
        r"authorization\s*:\s*(?:bearer|basic)\s+(?P<v>[A-Za-z0-9+/=._~-]{8,})",
    ),
    rule("isakmp", rf"(?<![\w-])isakmp\s+key\s+{_SKIP}{_DENY}{_V}"),
    rule("auth-text", rf"(?<![\w-])authentication\s+text\s+{_V}"),
    rule(
        "standby-auth",
        rf"(?<![\w-])(?:standby|vrrp)\s+\d+\s+authentication\s+(?!(?:md5|text)\b){_DENY}{_V}",
    ),
    rule(
        "auth-mode-simple",
        r"(?<![\w-])authentication-mode\s+(?:simple|plain|sha[\w-]*|hmac-[\w-]+)\s+"
        rf"(?:(?:key-id\s+\d+\s+)?cipher\s+)?{_DENY}{_V}",
    ),
    # IOS "crypto isakmp"-style: "pre-shared-key address 192.0.2.1 key SECRET"
    rule(
        "psk-address",
        rf"(?<![\w-])pre-shared-key\s+address\s+\S+(?:\s+(?:mask\s+)?\S+)*?\s+key\s+{_SKIP}{_DENY}{_V}",
    ),
    rule("tunnel-key", rf"(?<![\w-])tunnel\s+key\s+{_DENY}{_V}"),
    rule("ssid-key", rf"(?<![\w-])ssid\s+\S+\s+key\s+{_SKIP}{_DENY}{_V}"),
    rule(
        "ssh-public-key",
        r"(?<![\w-])(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-\S+)\s+(?P<v>AAAA[A-Za-z0-9+/=]+)",
    ),
    rule(
        "crypto-key-import",
        r"(?<![\w-])crypto\s+key\s+import\s+\S+\s+\S+\s+(?:pem\s+)?(?:exportable\s+)?"
        r"(?:terminal|\S+:\S*)\s+(?P<v>\S+)",
    ),
    rule(
        "engine-id",
        r"engine[- ]?id(?:\s*[:=]\s*|\s+)(?:local\s+|remote\s+\S+\s+(?:udp-port\s+\d+\s+)?)?"
        r"(?:0x)?(?P<pre>[0-9A-Fa-f]{8})(?P<v>[0-9A-Fa-f]{2,})(?![\w<])",
    ),
)

# Cheap pre-filter: every rule above needs at least one of these stems on the line, so a line
# without any of them is skipped (about 3x faster on real configurations). A test checks that
# the filter never changes a result; add a stem here when a rule needs a new keyword.
_TRIGGER = Stems(
    *("pass", "pwd", "secret", "key", "psk", "token", "bearer", "community", "cred", "enablepw"),
    *("hexadecimal", "ascii-text", "cipher", "$", "%^%#", "%@%@", "://", "snmp", "auth", "priv"),
    *(
        "md5",
        "isakmp",
        "ssid",
        "ssh-",
        "ecdsa",
        "crypto",
        "engine",
        "ipsec",
        "name=",
        "securityname",
    ),
)

# Per-rule pre-filter: a rule can only match a line that holds one of its stems (lower case).
# Every rule must be listed (a test enforces it); a test also checks that the filter never
# changes a result.
_K = ("key", "psk", "token", "bearer", "community", "cred", "enablepw", "hexadecimal", "ascii-text")
_RULE_STEMS: dict[str, tuple[str, ...]] = {
    "vrp-blob": ("%^%#",),
    "vrp-blob-old": ("%@%@",),
    "url-credentials": ("://",),
    "url-user": ("://",),
    "msdp-password": ("msdp",),
    "ipsec-spi": ("ipsec",),
    "password": ("pass", "pwd", "secret"),
    "key-keyword": (*_K, "pass", "secret"),
    "pass-word": ("pass",),
    "cipher": ("cipher",),
    "key-typed": ("key",),
    "config-key": ("key",),
    "aaa-key": ("key",),
    "key-line": ("key",),
    "auth-key-word": ("key",),
    "assign": ("pass", "secret", "token", "psk", "key"),
    "colon": ("pass", "secret", "key", "token", "psk"),
    "hash": ("$",),
    "xml-secret": ("<",),
    "xml-community": ("<community",),
    "json-secret": ('"',),
    "json-community": ("community",),
    "snmp-community": ("community",),
    "snmp-host": ("snmp-server",),
    "securityname": ("securityname",),
    "community-block": ("community",),
    "community-flat": ("community",),
    "community-flat-bare": ("community",),
    "ros-snmp-name": ("name=",),
    "snmp-user": ("auth", "priv"),
    "snmp-user-bare": ("snmp-server",),
    "sros-snmp-auth": ("authentication",),
    "sros-snmp-priv": ("privacy",),
    "entry-key": ("key",),
    "key-label": ("key",),
    "community-label": ("community",),
    "md5": ("md5",),
    "auth-header": ("authorization",),
    "isakmp": ("isakmp",),
    "auth-text": ("authentication",),
    "standby-auth": ("authentication",),
    "auth-mode-simple": ("authentication-mode",),
    "psk-address": ("pre-shared-key",),
    "tunnel-key": ("tunnel",),
    "ssid-key": ("ssid",),
    "ssh-public-key": ("ssh-", "ecdsa-sha2"),
    "crypto-key-import": ("crypto",),
    "engine-id": ("engine",),
}


def _candidates(body: str) -> list[Rule]:
    """The rules whose stems occur on ``body`` (all rules when a rule has no stems listed)."""
    low = body.lower()
    out = []
    for r in RULES:
        stems = _RULE_STEMS.get(r.name)
        if stems is None or any(st in low for st in stems):
            out.append(r)
    return out


_VALUE_GROUPS = {
    r.name: [n for n in r.pattern.groupindex if re.fullmatch(r"v\d*", n)] for r in RULES
}
_WEAK = re.compile(rf"(?:{_TYPES})$", re.IGNORECASE)

_PEM_RE = re.compile(
    r"(?P<head>-----[ \t]*BEGIN[ \t]+(?P<t>[A-Z0-9 ]+?)[ \t]*-----)(?P<body>.*?)"
    r"(?P<tail>-----[ \t]*END[ \t]+(?P=t)[ \t]*-----|\Z)",
    re.DOTALL | re.IGNORECASE,
)
_CERT_RE = re.compile(
    r"(?P<head>^[ \t]*certificate[ \t]+(?:self-signed[ \t]+|ca[ \t]+)?[0-9A-Fa-f]+[ \t]*"
    r"(?:\r\n|\n|\r))(?P<body>(?:[ \t]+[0-9A-Fa-f ]+(?:\r\n|\n|\r))+)(?P<tail>[ \t]*quit\b)",
    re.MULTILINE,
)
_NEXT_TOKEN = re.compile(r"[ \t]+([^\s{};]\S*)")


class SecretSpan(NamedTuple):
    rule: str
    start: int  # absolute offsets of the value
    end: int
    value: str


def is_placeholder(value: str) -> bool:
    """True when ``value`` is the redaction placeholder, optionally quoted."""
    return value.strip("\"'") == PLACEHOLDER


def _quoted(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[0] + PLACEHOLDER + value[0]
    return PLACEHOLDER


def _is_weak(value: str) -> bool:
    return _WEAK.match(value.strip("\"'")) is not None


def _rule_spans(r: Rule, body: str) -> Iterator[tuple[int, int, str]]:
    """Yield ``(start, end, value)`` to redact for rule ``r`` on ``body``, widened if needed."""
    pos = 0
    names = _VALUE_GROUPS[r.name]
    for m in r.pattern.finditer(body):
        spans: list[tuple[int, int, str]] = []
        for name in names:
            if m.start(name) < 0 or is_placeholder(m.group(name)):
                continue
            start, end, value = m.start(name), m.end(name), m.group(name)
            if name == "v":
                # fail closed: never leave the real value after a keyword we redacted
                for _ in range(3):
                    if not _is_weak(value):
                        break
                    nxt = _NEXT_TOKEN.match(body, end)
                    if nxt is None:
                        break
                    if is_placeholder(nxt.group(1)):
                        value = ""  # a keyword followed by an already redacted value: leave it
                        break
                    end, value = nxt.end(), nxt.group(1)
            if value:
                spans.append((start, end, value))
        for start, end, value in sorted(spans):
            if start >= pos:
                yield start, end, value
                pos = end


def _apply_rule(r: Rule, body: str) -> str:
    out: list[str] = []
    pos = 0
    for start, end, value in _rule_spans(r, body):
        out.append(body[pos:start])
        out.append(_quoted(value))
        pos = end
    if not out:
        return body
    out.append(body[pos:])
    return "".join(out)


def _redact_line(line: Line, vendor: str | None) -> str:
    body = line.body
    if _TRIGGER.search(body) is None:
        return body
    for r in _candidates(body):
        if r.applies(line, vendor):
            body = _apply_rule(r, body)
    return body


# A table whose last column holds secrets ("Keyring  Hostname/Address  Preshared Key"): at least
# three columns separated by two or more blanks, so a prose line ending in "password" is no header.
_SECRET_TABLE = re.compile(
    r"^\s*\S+(?:[ \t]{2,}\S.*?)+[ \t]{2,}(?:pre-?shared[ -]key|shared[ -]secret|password"
    r"|secret|key)[ \t]*$",
    re.IGNORECASE,
)


def _table_secret_spans(text: str) -> Iterator[SecretSpan]:
    """Yield the last value of every row under a secret-column table header."""
    in_table = False
    blanks = 0  # one blank line may separate the header from the rows
    for line in split_lines(text):
        body = line.body
        if not body.strip():
            blanks += 1
            in_table = in_table and blanks < 2
        elif _SECRET_TABLE.match(body):
            in_table, blanks = True, 0
        elif in_table and body.strip("-= \t"):
            blanks = 0
            m = re.search(r"\S+(?=\s*$)", body)
            if m is not None and not is_placeholder(m.group()) and body.split()[0] != m.group():
                yield SecretSpan(
                    "secret-table", line.start + m.start(), line.start + m.end(), m.group()
                )


def _block_body(body: str, *, inline_start: bool = True) -> str:
    """Replace the body of a PEM/certificate block by one placeholder line.

    ``inline_start``: the body begins on the marker's own line (PEM); that remainder is dropped.
    """
    eols = list(_EOL.finditer(body))
    if not eols:
        return PLACEHOLDER
    first = eols[0].end() if inline_start else 0
    indent = re.match(r"[ \t]*", body[first:])
    lead = indent.group() if indent else ""
    after = body[eols[-1].end() :]
    trailing = after if not after.strip() else ""
    head = eols[0].group() if inline_start else ""
    return head + lead + PLACEHOLDER + eols[0].group() + trailing


def _pem_sub(m: re.Match[str]) -> str:
    body = m["body"]
    if body.strip() == PLACEHOLDER:
        return m.group(0)
    return m["head"] + _block_body(body) + m["tail"]


def _cert_sub(m: re.Match[str]) -> str:
    return m["head"] + _block_body(m["body"], inline_start=False) + m["tail"]


class _Piece(NamedTuple):
    logical: int  # offset in the joined line
    physical: int  # absolute offset in the text
    length: int


def _groups(text: str) -> Iterator[list[Line]]:
    """Yield logical lines: physical lines joined by a trailing backslash (RouterOS ``/export``)."""
    group: list[Line] = []
    for line in split_lines(text):
        group.append(line)
        if not line.body.endswith("\\"):
            yield group
            group = []
    if group:
        yield group


def _join(group: list[Line]) -> tuple[Line, list[_Piece]]:
    r"""Join a continued line: drop ``\`` + EOL and the leading blanks of the next line."""
    pieces: list[_Piece] = []
    parts: list[str] = []
    pos = 0
    for i, ln in enumerate(group):
        body = ln.body[:-1] if i < len(group) - 1 else ln.body
        lead = len(body) - len(body.lstrip(" \t")) if i else 0
        body = body[lead:]
        pieces.append(_Piece(pos, ln.start + lead, len(body)))
        parts.append(body)
        pos += len(body)
    first = group[0]
    joined = Line(first.number, first.start, "".join(parts), "", first.context, first.ros_path)
    return joined, pieces


def _map_span(pieces: list[_Piece], start: int, end: int) -> list[tuple[int, int]]:
    """Physical ``(start, end)`` ranges covered by the joined range ``start..end``."""
    out = []
    for p in pieces:
        lo, hi = max(start, p.logical), min(end, p.logical + p.length)
        if lo < hi:
            out.append((p.physical + lo - p.logical, p.physical + hi - p.logical))
    return out


def _redact_group(group: list[Line], vendor: str | None) -> str:
    joined, pieces = _join(group)
    spans: list[tuple[int, int]] = []
    for r in _candidates(joined.body):
        if r.applies(joined, vendor):
            spans.extend((s, e) for s, e, _ in _rule_spans(r, joined.body))
    merged: list[list[int]] = []
    for s, e in sorted(spans):
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    edits: list[tuple[int, int, str]] = []
    for s, e in merged:
        # the placeholder goes on the last physical piece: the joined text stays one token
        mapped = _map_span(pieces, s, e)
        for k, (ps, pe) in enumerate(mapped):
            edits.append((ps, pe, _quoted(joined.body[s:e]) if k == len(mapped) - 1 else ""))
    raw = "".join(ln.body + ln.eol for ln in group)
    base = group[0].start
    return apply_edits(raw, [(a - base, b - base, r) for a, b, r in edits])


def _settle_line(line: Line, vendor: str | None) -> str:
    """Redact one line until nothing changes (each rule may expose a value to another)."""
    body = line.body
    for _ in range(8):
        new = _redact_line(line, vendor)
        if new == body:
            break
        body = new
        line = replace(line, body=new)
    return body + line.eol


def _settle_group(group: list[Line], vendor: str | None) -> str:
    raw = "".join(ln.body + ln.eol for ln in group)
    first = group[0]
    for _ in range(8):
        new = _redact_group(group, vendor)
        if new == raw:
            break
        raw = new
        group = [
            replace(ln, context=first.context, ros_path=first.ros_path) for ln in split_lines(raw)
        ]
        if len(group) == 1:
            return _settle_line(group[0], vendor)
    return raw


def _redact_once(text: str, vendor: str | None) -> str:
    text = _PEM_RE.sub(_pem_sub, text)
    text = _CERT_RE.sub(_cert_sub, text)
    table = list(_table_secret_spans(text))
    if table:
        text = apply_edits(text, [(s.start, s.end, PLACEHOLDER) for s in table])
    out: list[str] = []
    for group in _groups(text):
        if len(group) == 1:
            out.append(_settle_line(group[0], vendor))
        else:
            out.append(_settle_group(group, vendor))
    return "".join(out)


def redact_secrets(text: str, vendor: str | None = None) -> str:
    """Replace secret values with ``<redacted>``, keeping the shape of every line.

    Covers passwords, secrets, keys, SNMP communities and users, TACACS/RADIUS keys,
    routing-protocol authentication keys, password hashes (``$1$``, ``$9$``, VRP
    ``%^%#...%^%#``), credentials in URLs (user name and password), SNMP engine IDs (the
    enterprise prefix is kept), RouterOS ``password=``-style assignments, PEM blocks and
    certificates. ``vendor`` is a hint; generic rules always apply. Idempotent; line endings and
    everything else are untouched.
    """
    return _redact_once(text, vendor)


def iter_secret_spans(line: Line, vendor: str | None = None) -> Iterator[SecretSpan]:
    """Yield unredacted secret values on ``line`` (placeholders are skipped)."""
    if _TRIGGER.search(line.body) is None:
        return
    for r in _candidates(line.body):
        if r.applies(line, vendor):
            for start, end, value in _rule_spans(r, line.body):
                yield SecretSpan(r.name, line.start + start, line.start + end, value)


def iter_text_secret_spans(text: str, vendor: str | None = None) -> Iterator[SecretSpan]:
    """Like :func:`iter_secret_spans` over a whole text, joining backslash-continued lines.

    Offsets are absolute; the span of a value split over several physical lines covers the
    part on the line where it starts, and ``value`` holds the joined value.
    """
    yield from _table_secret_spans(text)
    for group in _groups(text):
        if len(group) == 1:
            yield from iter_secret_spans(group[0], vendor)
            continue
        joined, pieces = _join(group)
        for r in _candidates(joined.body):
            if r.applies(joined, vendor):
                for s, e, value in _rule_spans(r, joined.body):
                    ps, pe = _map_span(pieces, s, e)[0]
                    yield SecretSpan(r.name, ps, pe, value)


def iter_block_spans(text: str) -> Iterator[SecretSpan]:
    """Yield unredacted PEM and certificate blocks (the span covers the block body)."""
    for m in _PEM_RE.finditer(text):
        if m["body"].strip() != PLACEHOLDER:
            yield SecretSpan("pem", m.start("body"), m.end("body"), m["body"])
    for m in _CERT_RE.finditer(text):
        yield SecretSpan("certificate", m.start("body"), m.end("body"), m["body"])
