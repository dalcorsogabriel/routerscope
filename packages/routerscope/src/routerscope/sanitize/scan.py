"""Check mode: report values that should not be committed."""

from __future__ import annotations

import glob
import os
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from routerscope.sanitize._addr import iter_addr_spans
from routerscope.sanitize._asn import is_public_asn, iter_asn_spans
from routerscope.sanitize._heuristics import all_hits
from routerscope.sanitize._lines import split_lines
from routerscope.sanitize.encoding import UndecodableError, decode_bytes
from routerscope.sanitize.redaction import iter_block_spans, iter_text_secret_spans
from routerscope.sanitize.sanitizer import EMAIL_RE, SAFE_EMAIL_DOMAIN

ALLOW_FILE = ".sanitize-allow"
_SKIP_DIRS = frozenset({".git"})
# Files with these suffixes cannot be inspected as text: they are findings, never skipped.
_OPAQUE_SUFFIXES = frozenset(
    {".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".zst", ".png", ".jpg", ".jpeg"}
    | {".gif", ".bmp", ".webp", ".ico", ".pdf", ".pyc", ".db", ".sqlite", ".sqlite3", ".bin"}
)


_PROSE_SUFFIXES = frozenset({".md", ".rst"})

SYNTHETIC_MARKER = ".sanitize-synthetic"
"""A file with this name marks its directory tree as hand-written synthetic test data."""

_SYNTHETIC_IGNORED = frozenset({"freetext", "username"})
"""Heuristic kinds that only make sense for captured output (invented text is expected)."""


def is_synthetic(path: Path) -> bool:
    """True when ``path`` lies under a directory holding :data:`SYNTHETIC_MARKER`."""
    return any((parent / SYNTHETIC_MARKER).is_file() for parent in path.resolve().parents)


@dataclass(frozen=True, slots=True)
class Finding:
    """One problem.

    ``kind`` is secret, pem, certificate, credentials, ipv4, ipv6, asn, email, binary, or one of
    the noisy second-opinion kinds (fqdn, mac, eui64, serial, freetext); those have a ``detail``
    starting with ``heuristic:``.
    """

    kind: str
    line: int
    column: int
    text: str
    detail: str = ""

    @property
    def sensitive(self) -> bool:
        """True when ``text`` is a secret and must not be echoed in logs."""
        return self.kind in {"secret", "pem", "certificate", "credentials"}

    @property
    def heuristic(self) -> bool:
        """True for the noisy second-opinion checks (they may flag harmless text)."""
        return self.detail.startswith("heuristic:")


@dataclass(frozen=True, slots=True)
class FileFinding:
    path: Path
    finding: Finding


def load_allowlist(path: str | Path) -> list[str]:
    """Read an allowlist: one literal or regex per line, ``#`` starts a comment."""
    p = Path(path)
    if not p.is_file():
        return []
    entries = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        entry = raw.strip()
        if entry and not entry.startswith("#"):
            entries.append(entry)
    return entries


def _allowed(text: str, allow: Sequence[re.Pattern[str] | str]) -> bool:
    for entry in allow:
        if isinstance(entry, str):
            if entry == text:
                return True
            try:
                if re.fullmatch(entry, text):
                    return True
            except re.error:
                continue
        elif entry.fullmatch(text):
            return True
    return False


def scan(
    text: str,
    *,
    allow: Iterable[re.Pattern[str] | str] = (),
    vendor: str | None = None,
    heuristics: bool = True,
) -> list[Finding]:
    """Report unredacted secrets, PEM blocks, public IPs, public ASNs and e-mail addresses.

    The sanitizer's own detectors run first; then independent, deliberately noisy heuristics
    (secret keyword + value, domain names, MACs, EUI-64 IDs, serials, free text, URL
    credentials) give a second opinion. Allowlist semantics: an ``allow`` entry is global (it
    applies to every finding of every file) and is a regular expression that must fully match
    the finding text (or equal it literally); nothing else about the finding is considered.
    """
    allowed = list(allow)
    starts = [ln.start for ln in split_lines(text)]

    def where(offset: int) -> tuple[int, int]:
        i = max(bisect_right(starts, offset) - 1, 0)
        return i + 1, offset - (starts[i] if starts else 0) + 1

    raw: list[Finding] = []
    for sp in iter_block_spans(text):
        ln, col = where(sp.start)
        raw.append(Finding(sp.rule, ln, col, sp.value, sp.rule))
    for sp in iter_text_secret_spans(text, vendor):
        ln, col = where(sp.start)
        raw.append(Finding("secret", ln, col, sp.value, sp.rule))
    for a in iter_addr_spans(text):
        if a.classify() == "public":
            ln, col = where(a.start)
            kind = "ipv4" if a.v4 is not None else "ipv6"
            raw.append(Finding(kind, ln, col, text[a.start : a.end]))
    for s in iter_asn_spans(text):
        if is_public_asn(s.value):
            ln, col = where(s.start)
            raw.append(Finding("asn", ln, col, text[s.start : s.end]))
    for m in EMAIL_RE.finditer(text):
        if not SAFE_EMAIL_DOMAIN.search(m.group().split("@", 1)[1]):
            ln, col = where(m.start())
            raw.append(Finding("email", ln, col, m.group()))
    for kind, offset, value, detail in all_hits(text) if heuristics else ():
        ln, col = where(offset)
        if kind == "asn" and any(f.kind == "asn" and (f.line, f.column) == (ln, col) for f in raw):
            continue  # the sanitizer's own detector already reported it
        raw.append(Finding(kind, ln, col, value, detail))
    raw.sort(key=lambda f: (f.line, f.column, f.kind))
    return [f for f in raw if not _allowed(f.text, allowed)]


_MSYS_DRIVE = re.compile(r"^/([A-Za-z])(?=/|$)")


def _native(text: str) -> str:
    """On Windows, read an MSYS/Git-Bash path (``/c/work/*``) as ``C:/work/*``."""
    if os.name == "nt":
        return _MSYS_DRIVE.sub(lambda m: f"{m.group(1).upper()}:", text)
    return text


def iter_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    """Yield files under ``paths`` (directories recursively, wildcards expanded).

    Raises :class:`FileNotFoundError` for an empty path, a missing path and a wildcard pattern
    that matches nothing, so a typo can never turn a check into a silent pass.
    """
    for item in paths:
        text = _native(str(item))
        if not text.strip():
            raise FileNotFoundError("no such path: (empty)")
        p = Path(text)
        if any(ch in text for ch in "*?[") and not p.exists():
            matches = sorted(glob.glob(text, recursive=True, include_hidden=True))
            if not matches:
                raise FileNotFoundError(f"pattern matches nothing: {text}")
            yield from iter_files(matches)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not (set(f.parts) & _SKIP_DIRS):
                    yield f
        elif p.is_file():
            yield p
        else:
            raise FileNotFoundError(f"no such path: {text}")


def scan_file(path: Path, *, allow: Iterable[re.Pattern[str] | str] = ()) -> list[Finding]:
    """Scan one file. Fails closed: undecodable or archive/image files are findings."""
    if path.suffix.lower() in _OPAQUE_SUFFIXES:
        return [Finding("binary", 0, 0, path.name, "archive or image suffix: cannot be inspected")]
    data = path.read_bytes()
    try:
        decoded = decode_bytes(data)
    except UndecodableError as exc:
        return [Finding("binary", 0, 0, path.name, str(exc))]
    prose = path.suffix.lower() in _PROSE_SUFFIXES  # documentation: strict checks only
    found = scan(decoded.text, allow=allow, heuristics=not prose)
    if is_synthetic(path):
        # Hand-written test data: descriptions and user names are invented on purpose. Every
        # strict check (secrets, keys, public addresses and ASNs, e-mail) still applies.
        found = [f for f in found if not (f.heuristic and f.kind in _SYNTHETIC_IGNORED)]
    return found


def scan_paths(
    paths: Iterable[str | Path], *, allow: Iterable[re.Pattern[str] | str] = ()
) -> list[FileFinding]:
    """Scan files and directories recursively. No file is ever skipped."""
    allowed = list(allow)
    out: list[FileFinding] = []
    for f in iter_files(paths):
        out.extend(FileFinding(f, x) for x in scan_file(f, allow=allowed))
    return out
