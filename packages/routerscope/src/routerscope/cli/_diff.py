"""``diff`` and ``changes``: what changed between two versions, and when."""

from __future__ import annotations

from typing import Annotated

import typer

from routerscope.cli._common import (
    EXIT_CHANGES,
    CliError,
    bold,
    color_enabled,
    echo_json,
    open_store,
    parse_when,
    safe_text,
    short_id,
)
from routerscope.cli._import import Kind
from routerscope.cli._query import (
    pick_kind,
    resolve_snapshot,
    snapshot_brief,
    what_text,
    when_text,
)
from routerscope.model import Snapshot
from routerscope.services.diff import (
    ConfigDiff,
    ConfigDiffOptions,
    SnapshotDiff,
    changes,
    diff_device,
    diff_snapshots,
)
from routerscope.storage.errors import InvalidInputError, UnknownSnapshotError


def _stats(diff: SnapshotDiff) -> dict[str, int]:
    if isinstance(diff.text, ConfigDiff):
        return dict(diff.text.stats)
    return {
        "added": sum(c.op == "added" for c in diff.text.changes),
        "removed": sum(c.op == "removed" for c in diff.text.changes),
    }


def _semantic_stats(diff: SnapshotDiff) -> dict[str, int] | None:
    if diff.semantic is None:
        return None
    return {
        "added": len(diff.semantic.added),
        "removed": len(diff.semantic.removed),
        "changed": len(diff.semantic.changed),
    }


def _colorize(text: str, color: bool) -> str:
    if not color:
        return text
    out = []
    for line in text.split("\n"):
        if line.startswith("+++ ") or line.startswith("--- "):
            out.append(bold(line))
        elif line.startswith("+"):
            out.append(f"\x1b[32m{line}\x1b[39m")
        elif line.startswith("-"):
            out.append(f"\x1b[31m{line}\x1b[39m")
        else:
            out.append(line)
    return "\n".join(out)


def diff_command(
    ctx: typer.Context,
    old_id: Annotated[
        str | None, typer.Argument(metavar="[OLD_ID]", help="Older snapshot id or prefix.")
    ] = None,
    new_id: Annotated[
        str | None, typer.Argument(metavar="[NEW_ID]", help="Newer snapshot id or prefix.")
    ] = None,
    device: Annotated[str | None, typer.Option(help="Diff the versions of this device.")] = None,
    kind: Annotated[Kind | None, typer.Option(help="config (default), output, session.")] = None,
    command: Annotated[str | None, typer.Option(help="Diff one command's output.")] = None,
    since: Annotated[
        str | None, typer.Option(help="Baseline: the version in effect then (7d, ISO date).")
    ] = None,
    until: Annotated[
        str | None, typer.Option(help="Ignore versions captured after this time.")
    ] = None,
    at: Annotated[
        str | None, typer.Option(help="What changed at this time: version then vs the one before.")
    ] = None,
    semantic_only: Annotated[
        bool, typer.Option("--semantic-only", help="Only the object-level (parsed) changes.")
    ] = False,
    text_only: Annotated[bool, typer.Option("--text-only", help="Only the text diff.")] = False,
    include_volatile: Annotated[
        bool, typer.Option("--include-volatile", help="Also report counters, uptimes, timestamps.")
    ] = False,
    show_whitespace: Annotated[
        bool, typer.Option("--show-whitespace", help="Treat whitespace differences as changes.")
    ] = False,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Show what changed between two versions (previous vs latest by default).

    Exit codes: 0 no changes, 1 changes (like diff), 2 error.

    \b
    Examples:
      routerscope diff --device PE1
      routerscope diff --device PE1 --since 7d --semantic-only
      routerscope diff --device PE1 --command "show ip bgp summary" --at 2026-01-31
      routerscope diff 3fa9c1 b27d40
    """
    if semantic_only and text_only:
        raise CliError("--semantic-only and --text-only exclude each other")
    if (old_id is None) != (new_id is None):
        raise CliError("give both OLD_ID and NEW_ID, or use --device")
    by_ids = old_id is not None
    if by_ids == (device is not None):
        raise CliError("give OLD_ID NEW_ID, or --device (not both)")
    if by_ids and (kind or command or since or until or at):
        raise CliError("--kind, --command, --since, --until and --at need --device")
    if at and (since or until):
        raise CliError("--at cannot be combined with --since or --until")
    lo = parse_when(since, "--since") if since else None
    hi = parse_when(until, "--until", end_of_day=True) if until else None
    when = parse_when(at, "--at", end_of_day=True) if at else None
    pick, cmd = pick_kind(kind, command, default="config")
    options = ConfigDiffOptions(show_whitespace=show_whitespace)

    result: SnapshotDiff | None
    with open_store(ctx) as store:
        try:
            if old_id is not None and new_id is not None:
                result = diff_snapshots(
                    store,
                    resolve_snapshot(store, old_id).id,
                    resolve_snapshot(store, new_id).id,
                    include_volatile=include_volatile,
                    options=options,
                )
            else:
                assert device is not None and pick is not None
                if not store.history(device, pick, cmd):
                    raise CliError(
                        f"no {what_text(pick, cmd)} stored for device {device}",
                        hint=f"See: routerscope history --device {device}",
                    )
                result = diff_device(
                    store,
                    device,
                    kind=pick,
                    command=cmd,
                    since=lo,
                    until=hi,
                    at=when,
                    include_volatile=include_volatile,
                    options=options,
                )
        except (ValueError, UnknownSnapshotError, InvalidInputError) as exc:
            raise CliError(str(exc)) from exc

    if result is None:
        if json:
            echo_json(
                {
                    "changed": False,
                    "old": None,
                    "new": None,
                    "text_kind": None,
                    "text": None,
                    "semantic": None,
                }
            )
        else:
            typer.echo("nothing to compare: fewer than two different versions", err=True)
        return
    if semantic_only and result.semantic is None:
        raise CliError(
            "no parsed objects are stored for both versions, so there is no semantic diff",
            hint="Run without --semantic-only for the text diff.",
        )
    show_text = not semantic_only
    show_semantic = not text_only and result.semantic is not None
    changed = (show_text and not result.text.is_empty) or (
        show_semantic and result.semantic is not None and not result.semantic.is_empty
    )
    if json:
        data = result.to_dict()
        if not show_text:
            data["text"] = None
            data["text_kind"] = None
        if not show_semantic:
            data["semantic"] = None
        echo_json({"changed": changed, **data})
    elif changed:
        color = color_enabled()
        parts: list[str] = []
        if show_semantic and result.semantic is not None and not result.semantic.is_empty:
            head = "== semantic changes ==\n" if show_text else ""
            parts.append(head + safe_text(result.semantic.render_text()))
        if show_text and not result.text.is_empty:
            head = "== text diff ==\n" if show_semantic else ""
            parts.append(head + _colorize(safe_text(result.render_text()), color))
        typer.echo("\n\n".join(parts), color=color or None)
    else:
        typer.echo("no changes", err=True)
    if changed:
        raise typer.Exit(EXIT_CHANGES)


def _version_line(old: Snapshot, new: Snapshot, diff: SnapshotDiff) -> str:
    stats = _stats(diff)
    sem = _semantic_stats(diff)
    extra = ""
    if sem is not None:
        extra = f"  objects +{sem['added']} -{sem['removed']} ~{sem['changed']}"
    return (
        f"{when_text(new.captured_at)}  {short_id(old.id)} -> {short_id(new.id)}  "
        f"+{stats['added']} -{stats['removed']}{extra}"
    )


def changes_command(
    ctx: typer.Context,
    device: Annotated[str, typer.Option(help="The device hostname.")],
    kind: Annotated[Kind | None, typer.Option(help="config (default), output, session.")] = None,
    command: Annotated[str | None, typer.Option(help="One command's output.")] = None,
    since: Annotated[str | None, typer.Option(help="Start of the timeline (7d, ISO date).")] = None,
    until: Annotated[str | None, typer.Option(help="End of the timeline.")] = None,
    include_volatile: Annotated[
        bool, typer.Option("--include-volatile", help="Also report counters, uptimes, timestamps.")
    ] = False,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Timeline of a device: one line per change between consecutive versions.

    Use the ids with `routerscope diff OLD NEW` to see a change in full.

    \b
    Examples:
      routerscope changes --device PE1
      routerscope changes --device PE1 --since 7d --json
    """
    lo = parse_when(since, "--since") if since else None
    hi = parse_when(until, "--until", end_of_day=True) if until else None
    pick, cmd = pick_kind(kind, command, default="config")
    assert pick is not None
    with open_store(ctx) as store:
        try:
            if not store.history(device, pick, cmd):
                raise CliError(f"no {what_text(pick, cmd)} stored for device {device}")
            found = list(
                changes(
                    store,
                    device,
                    kind=pick,
                    command=cmd,
                    since=lo,
                    until=hi,
                    include_volatile=include_volatile,
                )
            )
        except (ValueError, UnknownSnapshotError, InvalidInputError) as exc:
            raise CliError(str(exc)) from exc
    if json:
        echo_json(
            {
                "device": device,
                "changes": [
                    {
                        "old": snapshot_brief(d.old),
                        "new": snapshot_brief(d.new),
                        "stats": _stats(d),
                        "semantic": _semantic_stats(d),
                    }
                    for d in found
                ],
            }
        )
        return
    if not found:
        typer.echo("no changes", err=True)
    for d in found:
        typer.echo(_version_line(d.old, d.new, d))
