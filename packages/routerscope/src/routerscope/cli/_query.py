"""Reading commands: ``search``, ``locate``, ``show``, ``devices`` and ``history``."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime
from typing import Annotated

import typer
from netaddr_search import normalize_mac, parse_network

from routerscope.cli._common import (
    EXIT_ERROR,
    EXIT_TIMEOUT,
    CliError,
    bold,
    color_enabled,
    echo_json,
    open_store,
    parse_when,
    safe_text,
    short_id,
)
from routerscope.cli._import import KIND_MAP, Kind, resolve_vendor
from routerscope.model import Snapshot
from routerscope.model.provenance import SnapshotKind
from routerscope.services.search import (
    MAX_LIMIT,
    MAX_OFFSET,
    ContextLine,
    QueryError,
    SearchHit,
    SearchTimeoutError,
    Span,
    context,
    parse_query,
    search,
)
from routerscope.storage import Store
from routerscope.storage.errors import InvalidInputError

_HEX = re.compile(r"[0-9a-fA-F]{6,64}")
_MIN_PREFIX = 6


# -- helpers shared with the diff commands ------------------------------------------------------


def when_text(value: datetime) -> str:
    return f"{value.astimezone(UTC):%Y-%m-%d %H:%M:%S}Z"


def what_text(kind: str, command: str | None) -> str:
    """``config``, ``session`` or ``output/<command>``."""
    if kind == "command_output":
        return f"output/{command}" if command else "output"
    return kind


def snapshot_brief(s: Snapshot) -> dict[str, object]:
    return {
        "id": s.id,
        "hostname": s.hostname,
        "vendor": s.vendor,
        "kind": s.kind,
        "command": s.command,
        "captured_at": s.captured_at.isoformat(),
        "size": s.size,
        "line_count": s.line_count,
        "source": {
            "kind": s.source.kind,
            "uri": s.source.uri,
            "importer": s.source.importer,
            "git_commit": s.source.git_commit,
        },
    }


def resolve_snapshot(store: Store, prefix: str) -> Snapshot:
    """Find a snapshot by id prefix (at least 6 hex digits); ambiguity lists the candidates."""
    if not _HEX.fullmatch(prefix):
        raise CliError(
            f"{prefix!r} is not a snapshot id",
            hint=f"Give at least {_MIN_PREFIX} hex digits of an id (see: routerscope history).",
        )
    ids = store.find_snapshot_ids(prefix.lower(), limit=11)
    if not ids:
        raise CliError(f"no snapshot starts with {prefix}")
    if len(ids) > 1:
        lines = []
        for sid in ids[:10]:
            snap = store.get_snapshot(sid)
            if snap is not None:
                lines.append(
                    f"  {short_id(sid)}  {snap.hostname or '-'}  "
                    f"{what_text(snap.kind, snap.command)}  {when_text(snap.captured_at)}"
                )
        more = "\n  ..." if len(ids) > 10 else ""
        raise CliError(f"{prefix} is ambiguous; it matches:", hint="\n".join(lines) + more)
    snap = store.get_snapshot(ids[0])
    if snap is None:  # pragma: no cover - ids come from the same view
        raise CliError(f"no snapshot starts with {prefix}")
    return snap


def pick_kind(
    kind: Kind | None, command: str | None, *, default: SnapshotKind | None
) -> tuple[SnapshotKind | None, str | None]:
    if command is not None:
        if kind not in (None, Kind.output):
            raise CliError("--command only applies to --kind output")
        return "command_output", command
    return (KIND_MAP[kind.value] if kind else default), None


# -- search ---------------------------------------------------------------------------------------


def _highlight(text: str, spans: tuple[Span, ...], color: bool) -> str:
    text = safe_text(text)
    if not color or not spans:
        return text
    out: list[str] = []
    pos = 0
    for span in spans:
        out.append(text[pos : span.start])
        out.append(bold(text[span.start : span.end]))
        pos = span.end
    out.append(text[pos:])
    return "".join(out)


def _hit_dict(hit: SearchHit, ctx_lines: list[ContextLine]) -> dict[str, object]:
    return {
        "snapshot_id": hit.snapshot_id,
        "hostname": hit.hostname,
        "vendor": hit.vendor,
        "kind": hit.kind,
        "command": hit.command,
        "captured_at": hit.captured_at.isoformat(),
        "line_no": hit.line_no,
        "text": hit.text,
        "spans": [{"start": s.start, "end": s.end, "kind": s.kind} for s in hit.spans],
        "context": [{"line_no": c.line_no, "text": c.text, "is_hit": c.is_hit} for c in ctx_lines],
    }


def _query_error(text: str, exc: QueryError) -> CliError:
    caret = " " * exc.position + "^"
    return CliError(exc.message, hint=f"  {text}\n  {caret}")


def run_search(
    ctx: typer.Context,
    text: str,
    *,
    limit: int,
    offset: int,
    context_lines: int,
    history: bool,
    as_json: bool,
    note: str | None = None,
    extra: dict[str, object] | None = None,
) -> None:
    with open_store(ctx) as store:
        try:
            parsed = parse_query(text)
            if history:
                parsed = replace(parsed, history=True)
            result = search(store, parsed, limit=limit, offset=offset)
        except SearchTimeoutError as exc:
            raise CliError(
                "the search took too long and was stopped; narrow it with more words, "
                "device:, kind: or since:",
                EXIT_TIMEOUT,
            ) from exc
        except QueryError as exc:
            raise _query_error(text, exc) from exc
        contexts = [
            context(store, hit, before=context_lines, after=context_lines) if context_lines else []
            for hit in result.hits
        ]
    if as_json:
        echo_json(
            {
                **(extra or {}),
                "query": result.query.format(),
                "offset": result.offset,
                "limit": result.limit,
                "has_more": result.has_more,
                "next_offset": result.next_offset,
                "hits": [_hit_dict(h, c) for h, c in zip(result.hits, contexts, strict=True)],
            }
        )
        return
    color = color_enabled()
    if note:
        typer.echo(note, err=True)
    for index, (hit, lines) in enumerate(zip(result.hits, contexts, strict=True)):
        head = (
            f"{hit.hostname or '-'}  {when_text(hit.captured_at)}  "
            f"{safe_text(what_text(hit.kind, hit.command))}"
        )
        if not lines:
            typer.echo(
                f"{head}  {hit.line_no}: {_highlight(hit.text, hit.spans, color)}",
                color=color or None,
            )
            continue
        if index:
            typer.echo("--")
        typer.echo(head)
        for line in lines:
            if line.is_hit:
                typer.echo(
                    f"{line.line_no:>6}: {_highlight(line.text, hit.spans, color)}",
                    color=color or None,
                )
            else:
                typer.echo(f"{line.line_no:>6}- {safe_text(line.text)}")
    if not result.hits:
        typer.echo("no matches", err=True)
    if result.next_offset is not None:
        typer.echo(f"more results: use --offset {result.next_offset}", err=True)


def search_command(
    ctx: typer.Context,
    query: Annotated[list[str], typer.Argument(help="Words and filters (see docs/search.md).")],
    limit: Annotated[int, typer.Option(min=1, max=MAX_LIMIT, help="Results per page.")] = 20,
    offset: Annotated[int, typer.Option(min=0, max=MAX_OFFSET, help="Skip this many.")] = 0,
    context_lines: Annotated[
        int, typer.Option("--context", "-C", min=0, max=50, help="Lines around each hit.")
    ] = 0,
    history: Annotated[
        bool, typer.Option("--history", help="Search every stored version, not only the latest.")
    ] = False,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Search everything routers showed and everything configured.

    Every word and filter must match the same line. Filters: ip:, covers:, overlaps:, mac:,
    asn:, community:, iface:, device:, vendor:, cmd:, kind:, since:, until:.
    Exit codes: 0 ok (also without matches), 2 bad query, 3 timeout.

    \b
    Examples:
      routerscope search neighbor ip:192.0.2.0/24
      routerscope search "description uplink" device:PE* --context 2
      routerscope search asn:64500 kind:config --history --json
    """
    run_search(
        ctx,
        " ".join(query),
        limit=limit,
        offset=offset,
        context_lines=context_lines,
        history=history,
        as_json=json,
    )


# -- locate ---------------------------------------------------------------------------------------

_ASN = re.compile(r"AS\d+(?:\.\d+)?", re.IGNORECASE)
_COMMUNITY = re.compile(r"\d+:\d+(?::\d+)?")
_WELL_KNOWN = frozenset({"no-export", "no-advertise", "no-export-subconfed", "local-as"})
_IFACE = re.compile(r"[A-Za-z][A-Za-z-]*\d+(?:[/.:]\d+)*")


def locate_query(value: str) -> tuple[str, str]:
    """The search query for ``value`` and the name of the filter chosen."""
    text = value.strip()
    if not text:
        raise CliError("VALUE must not be empty")
    if parse_network(text) is not None:
        return f"ip:{text}", "ip"
    mac = normalize_mac(text)
    if mac is not None:
        return f"mac:{mac}", "mac"
    if _ASN.fullmatch(text):
        return f"asn:{text}", "asn"
    if _COMMUNITY.fullmatch(text) or text.lower() in _WELL_KNOWN:
        return f"community:{text}", "community"
    if _IFACE.fullmatch(text):
        return f"iface:{text}", "iface"
    quoted = '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return quoted, "text"


def locate_command(
    ctx: typer.Context,
    value: Annotated[str, typer.Argument(help="An IP, prefix, MAC, ASN, community, interface...")],
    limit: Annotated[int, typer.Option(min=1, max=MAX_LIMIT, help="Results per page.")] = 20,
    offset: Annotated[int, typer.Option(min=0, max=MAX_OFFSET, help="Skip this many.")] = 0,
    context_lines: Annotated[
        int, typer.Option("--context", "-C", min=0, max=50, help="Lines around each hit.")
    ] = 0,
    history: Annotated[
        bool, typer.Option("--history", help="Search every stored version, not only the latest.")
    ] = False,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Find where a value is used: search with the right filter picked for you.

    The filter used is printed (on stderr; in --json it is "filter"). IP and prefix use ip:,
    a MAC mac:, AS64500 asn:, 64500:100 community:, Gi0/0/1 or ether1 iface:, else text.

    \b
    Examples:
      routerscope locate 192.0.2.1
      routerscope locate AS64500 --history
      routerscope locate aabb.cc00.1122
    """
    query, name = locate_query(value)
    run_search(
        ctx,
        query,
        limit=limit,
        offset=offset,
        context_lines=context_lines,
        history=history,
        as_json=json,
        note=None if json else f"filter: {query}",
        extra={"filter": name, "value": value.strip()},
    )


# -- show -----------------------------------------------------------------------------------------


def _parse_lines(value: str) -> tuple[int, int | None]:
    match = re.fullmatch(r"(\d*)(?:(-)(\d*))?", value.strip())
    if not match or not (match[1] or match[3]):
        raise CliError("--lines: use A-B, A, A- or -B (1-based, inclusive)")
    first = int(match[1]) if match[1] else 1
    last = (int(match[3]) if match[3] else None) if match[2] else first
    if first < 1 or (last is not None and last < first):
        raise CliError("--lines: the range must start at 1 or more and not be reversed")
    return first, last


def _find_device_snapshot(
    store: Store,
    device: str,
    kind: SnapshotKind | None,
    command: str | None,
    at: datetime | None,
) -> Snapshot:
    try:
        if at is not None:
            snap = store.snapshot_at(device, at, kind, command)
            if snap is None:
                raise CliError(f"no {what_text(kind or 'config', command)} of {device} at {at}")
            return snap
        history = store.history(device, kind, command)
    except InvalidInputError as exc:
        raise CliError(str(exc)) from exc
    if not history:
        raise CliError(f"no {what_text(kind or 'config', command)} stored for device {device}")
    return history[-1]


def show_command(
    ctx: typer.Context,
    snapshot_id: Annotated[
        str | None, typer.Argument(metavar="[SNAPSHOT_ID]", help="Id or prefix (6+ hex digits).")
    ] = None,
    lines: Annotated[str | None, typer.Option(help="Only these lines: A-B, A, A-, -B.")] = None,
    device: Annotated[str | None, typer.Option(help="Show this device instead of an id.")] = None,
    kind: Annotated[Kind | None, typer.Option(help="With --device: config (default), ...")] = None,
    command: Annotated[str | None, typer.Option(help="With --device: a command's output.")] = None,
    at: Annotated[
        str | None, typer.Option(help="With --device: the version in effect at this time.")
    ] = None,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Print a stored (redacted) snapshot, by id or by device.

    \b
    Examples:
      routerscope show 3fa9c1
      routerscope show 3fa9c1 --lines 10-40
      routerscope show --device PE1
      routerscope show --device PE1 --command "show ip bgp summary" --at 2026-01-31
    """
    if (snapshot_id is None) == (device is None):
        raise CliError("give either a SNAPSHOT_ID or --device")
    if snapshot_id is not None and (kind or command or at):
        raise CliError("--kind, --command and --at only apply with --device")
    first, last = _parse_lines(lines) if lines else (1, None)
    when = parse_when(at, "--at", end_of_day=True) if at else None
    pick, cmd = pick_kind(kind, command, default="config")
    with open_store(ctx) as store:
        if snapshot_id is not None:
            snap = resolve_snapshot(store, snapshot_id)
        else:
            assert device is not None
            snap = _find_device_snapshot(store, device, pick, cmd, when)
        end = snap.line_count if last is None else min(last, snap.line_count)
        if first > snap.line_count:
            raise CliError(f"--lines: the snapshot has only {snap.line_count} lines")
        body = store.get_lines(snap.id, first, end)
    if json:
        echo_json(
            {
                "snapshot": snapshot_brief(snap),
                "first_line": first,
                "last_line": end,
                "text": "\n".join(body),
            }
        )
        return
    for line in body:
        typer.echo(safe_text(line))


# -- devices / history ----------------------------------------------------------------------------


def devices_command(
    ctx: typer.Context,
    vendor: Annotated[str | None, typer.Option(help="Only this vendor (id or alias).")] = None,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List the devices seen: vendor, number of snapshots, first and last seen.

    \b
    Example:
      routerscope devices --vendor vrp
    """
    wanted = resolve_vendor(vendor)
    with open_store(ctx) as store:
        found = [d for d in store.devices() if wanted is None or d.vendor == wanted]
    if json:
        echo_json(
            {
                "devices": [
                    {
                        "hostname": d.hostname,
                        "vendor": d.vendor,
                        "snapshots": d.observations,
                        "first_seen": d.first_seen.isoformat(),
                        "last_seen": d.last_seen.isoformat(),
                    }
                    for d in found
                ]
            }
        )
        return
    if not found:
        typer.echo("no devices", err=True)
        return
    width = max(len(d.hostname) for d in found)
    for d in found:
        typer.echo(
            f"{safe_text(d.hostname):<{width}}  {d.vendor or '-':<18}  {d.observations:>5}  "
            f"{when_text(d.first_seen)}  {when_text(d.last_seen)}"
        )


def history_command(
    ctx: typer.Context,
    device: Annotated[str, typer.Option(help="The device hostname.")],
    kind: Annotated[Kind | None, typer.Option(help="Only this kind of snapshot.")] = None,
    command: Annotated[str | None, typer.Option(help="Only this command's output.")] = None,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List the stored versions of a device with their ids and times (oldest first).

    \b
    Examples:
      routerscope history --device PE1
      routerscope history --device PE1 --kind config
    """
    pick, cmd = pick_kind(kind, command, default=None)
    with open_store(ctx) as store:
        try:
            versions = store.history(device, pick, cmd)
        except InvalidInputError as exc:
            raise CliError(str(exc)) from exc
    if not versions:
        raise CliError(f"no snapshots stored for device {device}", EXIT_ERROR)
    if json:
        echo_json({"device": device, "versions": [snapshot_brief(s) for s in versions]})
        return
    for s in versions:
        typer.echo(
            f"{short_id(s.id)}  {when_text(s.captured_at)}  "
            f"{safe_text(what_text(s.kind, s.command))}  {s.line_count} lines  "
            f"{s.source.importer}"
        )
