"""Deliberately noisy checks for ``scan``, written independently of the sanitizer's detectors.

These do not import anything from the sanitizer: they are a second opinion, so a pattern the
sanitizer misses is still likely to be caught here. They prefer false positives; a legitimate
value goes into ``.sanitize-allow``. Every function yields ``(kind, offset, text, detail)``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

type Hit = tuple[str, int, str, str]

PLACEHOLDER_RE = re.compile(r"""^["']?<redacted>["']?[;,]?$""")
_TOKEN = re.compile(r"""[^\s=:;,"'{}()\[\]]+""")


def _w(text: str) -> frozenset[str]:
    return frozenset(text.split())


# ------------------------------------------------------------------------------ secret keywords

_KEYWORD = re.compile(
    r"(?<![\w-])(?!(?:public|rsa|ecdsa|dsa|ed25519|ec)-key)(?:[\w-]*-)?(?:password|passwd|passphrase|secret|key|community|token|cipher|psk"
    r"|key-string|key-encrypted)(?![\w-])",
    re.IGNORECASE,
)
_BENIGN = _w(
    "chain list policy policies encryption is are was set has have not no none disabled enabled "
    "required configured prompt file id generate zeroize pubkey mypubkey rsa ec ecdsa dsa "
    "exportable label modulus size name view group rw ro rwa na access server host address "
    "vrf exec login enable level type value key ascii ascii-text hex hexadecimal md5 sha sha1 "
    "sha256 sha384 sha512 aes des 3des encrypted clear hash hash2 simple plain plain-text local "
    "remote cipher password secret message-digest string strings sent received changed min "
    "max length lifetime history attempts retries recovery lock timeout expire expires "
    "authentication authorization accounting aaa radius tacacs tacacs+ ldap ssh http https "
    "telnet console vty line interface source-interface source auth priv privacy read write "
    "version v1 v2c v3 trap traps inform informs community-list community-filter standard "
    "expanded permit deny add remove delete additive both extended export import in out any "
    "all new-format format include exclude regexp match from to for on off yes true false "
    "optional default mode algorithm algorithms suite suites sha-1 sha-256 hmac "
    "hmac-sha1 hmac-sha256 aes128 aes192 aes256 aes-128 aes-256 aes-128-cmac cmac chacha20 "
    "kex mac macs pubkeys authorized-keys public-key public pki pem der pkcs12 trustpoint "
    "cert certificate crl ca digit digits upper lower special character characters "
    "strength complexity continue quit exit more irreversible-cipher config-key "
    "password-encrypt terminal url usb flash key-value text set-key peer spi esp ah ipsec ipv4 "
    "ipv6 sha-512 keyed-md5 null pass-phrase complexity-check index hidden reason keychain end "
    "begin warntime gracetime disable enable security entries entry"
)
_BENIGN_NUM = re.compile(r"\d{1,5}$|(?:\d{1,3}\.){3}\d{1,3}$")
_BENIGN_NAME = re.compile(
    r"(?:aes\d*(?:[-_]\w+)*|3des|des\d*|chacha20(?:-poly1305)?|hmac-\w+(?:-\d+)*|cmac-\w+(?:-\d+)*"
    r"|sha\d*(?:-\d+)*|md5|rsa\d*|ecdsa[\w-]*|ed25519|curve\d*|dh-?group\d+|diffie[\w-]*)$",
    re.IGNORECASE,
)
# words that legitimately follow a redacted value, and key=value names that end the search
_AFTER_VALUE = _w(
    "role privilege access group view profile service priv auth address peer level mib-view "
    "version v3 ro rw rwa na read write hash type algorithm key-chain include-tcp-options"
)
_NOT_SECRET = re.compile(r"[\d.:/]+$|[A-Za-z]+(?:-[A-Za-z]+)*(?:-\d{1,2})?$")
_ASSIGNED = re.compile(r"[ \t]*=")


_TRAILING_WORDS = _w("for of is was are from to")


_BENIGN_SUFFIX = re.compile(r"[\w-]*-(?:psk|protocol|types?|mode|method)$", re.IGNORECASE)


def _benign(word: str) -> bool:
    return (
        word.lower() in _BENIGN
        or not word.strip("-")
        or _BENIGN_SUFFIX.match(word) is not None
        or word.startswith((">", "</"))
        or _BENIGN_NUM.match(word) is not None
        or _BENIGN_NAME.match(word) is not None
        or len(word) < 3
    )


def _is_placeholder_token(word: str) -> bool:
    return PLACEHOLDER_RE.match(word) is not None or "<redacted>" in word


def _judge(rest: str) -> tuple[re.Match[str], str] | None:
    """Pick the token after a keyword that looks like an unredacted value, if any."""
    toks = list(_TOKEN.finditer(rest))[:6]
    for i, tok in enumerate(toks):
        word = tok.group()
        if _is_placeholder_token(word):
            # a placeholder on a type word ("text <redacted> SECRET") leaves the value behind
            nxt = toks[i + 1].group() if i + 1 < len(toks) else ""
            if (
                nxt
                and not _is_placeholder_token(nxt)
                and not _benign(nxt)
                and nxt.lower() not in _AFTER_VALUE
                and _NOT_SECRET.match(nxt) is None
                and not _ASSIGNED.match(rest, toks[i + 1].end())
            ):
                return toks[i + 1], nxt
            return None
        if _ASSIGNED.match(rest, tok.end()) and i > 0:
            return None  # "secret add name=x": the next key=value pair, not a value
        if i == 0 and word.lower() in _TRAILING_WORDS:
            return None  # prose: "Accepted password for alice from ..."
        if word.startswith(">") and (inner := word[1:].split("<", 1)[0]):
            word = inner  # XML: <authentication-key>VALUE</authentication-key>
        if _benign(word):
            continue
        return tok, word
    return None


def logical_lines(text: str) -> Iterator[tuple[str, list[int]]]:
    """Yield ``(body, offsets)``: lines joined over a trailing backslash (RouterOS ``/export``).

    ``offsets[i]`` is the absolute text offset of ``body[i]``, so a finding can be located.
    """
    body: list[str] = []
    offsets: list[int] = []
    pos = 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        cont = stripped.endswith("\\")
        piece = stripped[:-1] if cont else stripped
        if body:  # the next physical line: leading blanks are not part of the joined line
            skip = len(piece) - len(piece.lstrip(" \t"))
            piece, start = piece[skip:], pos + skip
        else:
            start = pos
        body.append(piece)
        offsets.extend(range(start, start + len(piece)))
        pos += len(line)
        if not cont:
            yield "".join(body), offsets
            body, offsets = [], []
    if body:
        yield "".join(body), offsets


def _at(offsets: list[int], i: int) -> int:
    return offsets[i] if i < len(offsets) else (offsets[-1] + 1 if offsets else 0)


def secret_keywords(text: str) -> Iterator[Hit]:
    """A secret-ish keyword followed by a value that is not ``<redacted>``."""
    for body, offsets in logical_lines(text):
        for m in _KEYWORD.finditer(body):
            judged = _judge(body[m.end() :])
            if judged is not None:
                tok, word = judged
                yield (
                    "secret",
                    _at(offsets, m.end() + tok.start()),
                    word,
                    "heuristic: keyword value",
                )
        yield from _snmpv3_keys(body, offsets)
        yield from _ipsec_keys(body, offsets)


# SNMPv3 keys and passwords: "snmp-server user u g v3 auth md5 K priv aes 128 K", "priv MyPriv",
# SR OS "authentication sha <hex> hash privacy des-key <hex> hash"
_SNMP_LINE = re.compile(
    r"snmp|usm|(?<![\w-])(?:authentication|privacy)\b.*\bhash2?\b", re.IGNORECASE
)
_SNMP_KEY = re.compile(r"(?<![\w-])(?:auth|authentication|priv|privacy)(?![\w-])", re.IGNORECASE)
_SNMP_SKIP = _w("auth priv noauth authpriv access group view v1 v2c v3 version localizedkey")


def _snmpv3_keys(body: str, offsets: list[int]) -> Iterator[Hit]:
    if _SNMP_LINE.search(body) is None:
        return
    for m in _SNMP_KEY.finditer(body):
        for tok in list(_TOKEN.finditer(body, m.end()))[:6]:
            word = tok.group()
            if _is_placeholder_token(word):
                break
            if word.lower() in _SNMP_SKIP or _benign(word) or word.lower().endswith("-key"):
                continue
            yield "secret", _at(offsets, tok.start()), word, "heuristic: SNMPv3 key"
            break


# OSPFv3/IPv6 IPsec: "ipsec spi 256 sha1 KEY", "ipsec spi 257 esp aes-cbc 128 KEY sha1 KEY"
_IPSEC_SPI = re.compile(r"(?<![\w-])ipsec\s+spi\s+\d+(?P<rest>[^\r\n]*)", re.IGNORECASE)


def _ipsec_keys(body: str, offsets: list[int]) -> Iterator[Hit]:
    for m in _IPSEC_SPI.finditer(body):
        for tok in _TOKEN.finditer(body, m.start("rest")):
            word = tok.group()
            if not _is_placeholder_token(word) and not _benign(word):
                yield "secret", _at(offsets, tok.start()), word, "heuristic: IPsec key"


# ----------------------------------------------------------------------------------- credentials

_URL_CRED = re.compile(r"://(?P<user>[^\s/@:\"'<>]+)(?::(?P<pw>[^\s/@\"'<>]*))?@")


def url_credentials(text: str) -> Iterator[Hit]:
    for m in _URL_CRED.finditer(text):
        values = [v for v in (m["user"], m["pw"]) if v]
        if all(PLACEHOLDER_RE.match(v) for v in values):
            continue
        yield "credentials", m.start(), m.group(), "heuristic: user:pass@ URL"


# ------------------------------------------------------------------------------------ domains

_TLDS = _w(
    "com net org edu gov mil int info biz io dev app cloud tech online site xyz top club shop "
    "store blog link live news email ai tv me cc ws local lan internal corp home intranet "
    "localdomain arpa ac ad ae af ag al am ao ar at au aw az ba bb bd be bf bg bh bi bj bm bn "
    "bo br bs bt bw by bz ca cd cf cg ch ci ck cl cm cn co cr cu cv cy cz de dj dk do dz ec ee "
    "eg es et eu fi fj fm fo fr ga gd ge gf gg gh gi gl gm gn gp gr gt gu gy hk hn hr ht hu id "
    "ie il im in iq ir is it je jm jo jp ke kg kh ki kr kw ky kz la lb lc li lk lr lt lu lv ly "
    "ma mc md mg mk ml mm mn mo mt mu mv mw mx my mz na nc ne ng ni nl no np nz om pa pe pf pg "
    "ph pk pl pr ps pt py qa ro rs ru rw sa sb sc se sg si sk sl sn so sr st su sv sy tg th tj "
    "tn to tr tt tw tz ua ug uk us uy uz va vc ve vg vi vn vu za zm zw"
)
_NOT_DOMAIN_EXT = _w(
    "bin cfg txt log conf pkg img tar gz zip tgz py sh xml json yml yaml csv html htm pdf bak "
    "old dat db cer crt pem key lic ios swi pie rpm iso exe md ini sql jpg png gif cap pcap"
)
_HOST = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9_-]+\.)+(?P<tld>[A-Za-z]{2,24})(?![\w-])(?!=)")
_RESERVED = re.compile(
    r"(?:(?:^|\.)example\.(?:com|net|org)|\.(?:example|invalid|test|localhost)|^localhost"
    r"|(?:^|\.)(?:cisco|huawei|mikrotik|nokia|ipinfusion|arista)\.com|(?:^|\.)juniper\.net)$",
    re.I,
)


def domain_names(text: str) -> Iterator[Hit]:
    for m in _HOST.finditer(text):
        name = m.group()
        tld = m["tld"].lower()
        if tld not in _TLDS or tld in _NOT_DOMAIN_EXT or _RESERVED.search(name):
            continue
        yield "fqdn", m.start(), name, "heuristic: domain name"


# --------------------------------------------------------------------------------- MAC / EUI-64

_MAC = re.compile(
    r"(?<![\w:.-])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{4}-){2}[0-9A-Fa-f]{4})(?![\w:.-])"
)


def mac_addresses(text: str) -> Iterator[Hit]:
    for m in _MAC.finditer(text):
        digits = re.sub(r"[^0-9a-fA-F]", "", m.group()).lower()
        multicast = int(digits[:2], 16) & 1
        if multicast or digits == "0" * 12 or digits.startswith("00005e0053"):
            continue
        yield "mac", m.start(), m.group(), "heuristic: MAC address"


_V6_TOKEN = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{8,}(?![\w:])")


def eui64_interface_ids(text: str) -> Iterator[Hit]:
    """IPv6 addresses whose interface ID embeds a MAC (``xxxx:xxff:fexx:xxxx``)."""
    for m in _V6_TOKEN.finditer(text):
        if ":" not in m.group():
            continue
        try:
            iid = int(ipaddress.IPv6Address(m.group().rstrip(":"))) & ((1 << 64) - 1)
        except ValueError:
            continue
        if (iid >> 24) & 0xFFFF != 0xFFFE:
            continue
        # the documentation MAC 00:00:5e:00:53:xx gives 0200:5eff:fe00:53xx
        if iid >> 40 == 0x02005E and (iid >> 8) & 0xFFFF == 0x0053:
            continue
        yield "eui64", m.start(), m.group(), "heuristic: EUI-64 interface ID"


# ------------------------------------------------------------------------------------- serials

_SERIAL = re.compile(
    r"(?<![\w-])(?:serial(?:[ -]?(?:number|no\.?))?|esn|s/n|sn|software-id|board id)"
    r"(?![\w-])[ \t]*[:=#]?[ \t]*(?P<v>[A-Za-z0-9][A-Za-z0-9._/-]{2,})",
    re.IGNORECASE,
)
_SERIAL_DONE = re.compile(r"(?:SERIAL|desc-)\d+$")


def serial_numbers(text: str) -> Iterator[Hit]:
    for m in _SERIAL.finditer(text):
        value = m["v"]
        if _SERIAL_DONE.match(value) or PLACEHOLDER_RE.match(value) or not re.search(r"\d", value):
            continue
        yield "serial", m.start("v"), value, "heuristic: serial/ESN"


# ----------------------------------------------------------------------------------- free text

_FREE = re.compile(
    r"(?<![\w.-])(?:description|comment|location|contact|remark)(?![\w-])[ \t]*[:=]?[ \t]*"
    r"(?P<v>[^\r\n]*)",
    re.IGNORECASE,
)
_FREE_OK = re.compile(r"""^["']?desc-\d+["']?[;,]?(?:\s*(?:##.*|/\*.*))?$""")
_BANNER = re.compile(
    r"^[ \t]*banner[ \t]+\w[\w-]*[ \t]+(?P<d>\^C|[^\s\w])(?P<body>.*?)(?:(?P=d)|\Z)",
    re.DOTALL | re.MULTILINE | re.IGNORECASE,
)


def free_text(text: str) -> Iterator[Hit]:
    for m in _FREE.finditer(text):
        value = m["v"].strip()
        if not value or _FREE_OK.match(value) or PLACEHOLDER_RE.match(value):
            continue
        first = value.split(None, 1)[0]
        if "=" in value and _FREE_OK.match(first):
            continue  # RouterOS: comment=desc-1 mac-address=...
        yield "freetext", m.start("v"), value, "heuristic: description/comment/location/contact"
    for b in _BANNER.finditer(text):
        body = b["body"].strip()
        if body and not _FREE_OK.match(body):
            yield "freetext", b.start("body"), body, "heuristic: banner text"


# ------------------------------------------------------------------------- user names, engine IDs

_USER_DONE = re.compile(r"""["']?(?:user\d+|<redacted>)["']?[;,]?$""")
_USER_CONTEXTS = (
    # "... by alice" in configuration preambles and log lines
    re.compile(
        r"(?:last\s+(?:configuration|commit|changed)|nvram\s+config\s+last|configured\s+from)"
        r"[^\r\n]*?\sby\s+(?P<v>[^\s,;()'\"]+)",
        re.IGNORECASE,
    ),
    re.compile(r"(?<![\w-])user\s+'(?P<v>[^'\r\n]+)'", re.IGNORECASE),
    re.compile(r"\[user:\s*(?P<v>[^\]\s]+)", re.IGNORECASE),
    re.compile(
        r"^[ \t]*(?:\w+[ \t]+)?(?:user[ ]?name|login)[ \t]*:[ \t]*(?P<v>[^\s:]+)[ \t]*$",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(r"(?<![\w-])ssh\b[^\r\n|;]*?\s-l\s+(?P<v>\S+)", re.IGNORECASE),
    re.compile(r"(?<![\w-])(?:ssh|scp|sftp)\b[^\r\n|;]*?\s(?P<v>[\w.-]+)@(?=\S)", re.IGNORECASE),
    re.compile(r"(?:accepted|failed)\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<v>\S+)\s+from", re.I),
    re.compile(r"(?<![\w-])snmp-server\s+user\s+(?P<v>\S+)", re.IGNORECASE),
    re.compile(r"(?<![\w-])usm-user\s+v3\s+(?P<v>\S+)", re.IGNORECASE),
    re.compile(r"(?<![\w-])security-name\s+(?P<v>[^\s;{]+)", re.IGNORECASE),
    re.compile(
        r"^[ \t]*(?:username|local-user)[ \t]+(?P<v>[^\s;{]+)", re.IGNORECASE | re.MULTILINE
    ),
    re.compile(r"^[ \t]*user[ \t]+name[ \t]*:[ \t]*(?P<v>\S+)", re.IGNORECASE | re.MULTILINE),
)


def user_names(text: str) -> Iterator[Hit]:
    """User names in preambles, logs, prompts, ssh commands and account/SNMPv3 statements."""
    for rx in _USER_CONTEXTS:
        for m in rx.finditer(text):
            value = m["v"]
            if _USER_DONE.match(value) or PLACEHOLDER_RE.match(value) or "<redacted>" in value:
                continue
            yield "username", m.start("v"), value, "heuristic: user name"


_ENGINE_ID = re.compile(
    r"engine[- ]?id(?:\s*[:=]\s*|\s+)(?:local\s+|remote\s+\S+\s+)?(?:0x)?(?P<v>[0-9A-Fa-f]{16,})",
    re.IGNORECASE,
)
_BARCODE = re.compile(r"(?<![\w-])barcode\s*[:=]\s*(?P<v>[A-Za-z0-9][\w./-]{2,})", re.IGNORECASE)


def device_ids(text: str) -> Iterator[Hit]:
    """SNMP engine IDs (long enough to hold a MAC or serial) and Huawei BarCode values."""
    for m in _ENGINE_ID.finditer(text):
        yield "engineid", m.start("v"), m["v"], "heuristic: SNMP engine ID"
    for m in _BARCODE.finditer(text):
        if not _SERIAL_DONE.match(m["v"]) and not PLACEHOLDER_RE.match(m["v"]):
            yield "serial", m.start("v"), m["v"], "heuristic: BarCode"


_MESSAGE = re.compile(
    r"(?<![\w-])(?:message|announcement|motd[ \t]+text|pre-login-message(?:[ \t]+message)?)"
    r"[ \t]+(?P<v>\"(?:[^\"\\]|\\.)*\"|[^\s;{}\"]+)(?=[ \t]*(?:;|\r?$|[ \t]name\b))",
    re.IGNORECASE | re.DOTALL | re.MULTILINE,
)
_ROS_COMMENT = re.compile(r"(?:^|(?<=\s));;;[ \t]*(?P<v>\S.*?)[ \t]*$", re.MULTILINE)


def message_text(text: str) -> Iterator[Hit]:
    """Junos message/announcement, SR OS motd and RouterOS ``;;;`` comments."""
    for rx in (_MESSAGE, _ROS_COMMENT):
        for m in rx.finditer(text):
            value = m["v"].strip()
            if _FREE_OK.match(value) or PLACEHOLDER_RE.match(value) or value in {'""', "''"}:
                continue
            yield "freetext", m.start("v"), value, "heuristic: message/comment text"


_PEER_HDR = re.compile(r"^\s*(?:Neighbor|Peer)\b.*(?<!\S)AS#?(?=\s|$)")
_NUMERIC = re.compile(r"\d{1,10}$")


def wrapped_peer_asns(text: str) -> Iterator[Hit]:
    """A public-looking number in the AS column of a peer row that wrapped onto its own line.

    In a BGP peer table the long address sits alone on a line and the rest of the row is
    indented below it, with no address and no keyword. Counted by position: the AS is the first
    or second token (a version/speaker column may come first) when two more numbers follow.
    """
    in_table = False
    skip = 0  # columns between the peer address and the AS (version, speaker)
    pos = 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        start, pos = pos, pos + len(line)
        if not body.strip():
            in_table = False
        elif _PEER_HDR.match(body):
            in_table = True
            words = body.split()
            skip = max(next(i for i, w in enumerate(words) if w.upper() in ("AS", "AS#")) - 1, 0)
        elif in_table and body[0] in " \t":
            toks = [(m.start(), m.group()) for m in re.finditer(r"\S+", body)]
            if len(toks) < skip + 3 or any(c in t for _, t in toks[:skip] for c in ".:"):
                continue
            at, tok = toks[skip]
            if _NUMERIC.match(tok) and all(_NUMERIC.match(t) for _, t in toks[skip + 1 : skip + 3]):
                n = int(tok)
                if (1 <= n <= 64495 and n != 23456) or 131072 <= n <= 4199999999:
                    yield "asn", start + at, tok, "heuristic: AS column of a wrapped peer row"


def all_hits(text: str) -> Iterator[Hit]:
    yield from secret_keywords(text)
    yield from user_names(text)
    yield from device_ids(text)
    yield from message_text(text)
    yield from url_credentials(text)
    yield from domain_names(text)
    yield from mac_addresses(text)
    yield from eui64_interface_ids(text)
    yield from serial_numbers(text)
    yield from free_text(text)
    yield from wrapped_peer_asns(text)
