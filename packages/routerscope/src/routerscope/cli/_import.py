"""``import`` and ``watch``: bring session logs, configs and git histories into the database."""

from __future__ import annotations

import json as jsonlib
import sys
import threading
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from routerscope.capture.importers import (
    FORMATS,
    DropFolder,
    ImportError_,
    ImportItem,
    OxidizedImporter,
    RancidImporter,
)
from routerscope.capture.importers._common import decode_bytes
from routerscope.cli._common import (
    EXIT_CHANGES,
    CliError,
    echo_json,
    open_store,
    parse_tz,
    parse_when,
)
from routerscope.model.provenance import SnapshotKind
from routerscope.services.importing import (
    ImportOptionError,
    ImportOptions,
    SourceReport,
    import_paste,
    import_path,
    run_items,
)
from routerscope.services.importing import resolve_vendor as resolve_vendor_id
from routerscope.services.ingest import ingest
from routerscope.storage import Store

_FORMAT_NAMES = ("auto", *FORMATS, "windows_terminal", "tabby", "iterm", "termius")


class Kind(StrEnum):
    config = "config"
    output = "output"
    session = "session"


class Layout(StrEnum):
    single = "single"
    group = "group"


KIND_MAP: dict[str, SnapshotKind] = {
    "config": "config",
    "output": "command_output",
    "session": "session",
}


def resolve_vendor(value: str | None, option: str = "--vendor") -> str | None:
    """Accept a vendor id or a short alias (``ios``, ``vrp``...); reject unknown vendors."""
    try:
        return resolve_vendor_id(value, option)
    except ImportOptionError as exc:
        raise CliError(str(exc)) from exc


def import_command(
    ctx: typer.Context,
    paths: Annotated[
        list[str] | None,
        typer.Argument(help="Files or folders to import; '-' reads standard input (paste)."),
    ] = None,
    format: Annotated[
        str, typer.Option("--format", help=f"Log format: {', '.join(_FORMAT_NAMES)}.")
    ] = "auto",
    tz: Annotated[
        str | None,
        typer.Option(help="Zone of log timestamps without one: UTC, +02:00, Europe/Lisbon."),
    ] = None,
    vendor: Annotated[
        str | None, typer.Option(help="Force the vendor (id or alias: ios, xr, vrp, junos...).")
    ] = None,
    hostname: Annotated[str | None, typer.Option(help="Force the device hostname.")] = None,
    kind: Annotated[
        Kind | None, typer.Option(help="Force what the material is (default: detect).")
    ] = None,
    command: Annotated[
        str | None, typer.Option(help="The command whose output this is (with --kind output).")
    ] = None,
    oxidized: Annotated[
        Path | None, typer.Option(metavar="REPO", help="Import an Oxidized git output.")
    ] = None,
    layout: Annotated[
        Layout, typer.Option(help="Oxidized layout: one repository, or a folder of groups.")
    ] = Layout.single,
    model_file: Annotated[
        Path | None, typer.Option(help="Oxidized router.db-style file mapping device to model.")
    ] = None,
    rancid: Annotated[
        Path | None, typer.Option(metavar="PATH", help="Import a RANCID group or base folder.")
    ] = None,
    since: Annotated[
        str | None, typer.Option(help="Git importers: only commits since (7d or ISO date).")
    ] = None,
    until: Annotated[
        str | None, typer.Option(help="Git importers: only commits until (7d or ISO date).")
    ] = None,
    json: Annotated[bool, typer.Option("--json", help="Machine-readable report.")] = False,
) -> None:
    """Import session logs, configs, pasted text or git histories.

    Files and folders are detected automatically (SecureCRT, PuTTY, MobaXterm, script,
    plain terminal exports; or a configuration). Secrets are redacted before storing.
    Exit code: 0 ok, 1 if anything failed, 2 on a usage error.

    \b
    Examples:
      routerscope import session.log
      routerscope import ~/logs --tz +02:00
      cat show-run.txt | routerscope import - --hostname PE1
      routerscope import --oxidized ~/oxidized/configs.git --since 30d
      routerscope import --rancid /var/rancid/core
    """
    fmt = format.strip().lower()
    if fmt not in _FORMAT_NAMES:
        raise CliError(f"--format: unknown format {format!r}; use {', '.join(_FORMAT_NAMES)}")
    git_mode = oxidized is not None or rancid is not None
    if not paths and not git_mode:
        raise CliError("nothing to import: give PATH..., '-', --oxidized or --rancid")
    if oxidized is not None and rancid is not None:
        raise CliError("use either --oxidized or --rancid, not both")
    if (since or until) and not git_mode:
        raise CliError("--since and --until only apply to --oxidized and --rancid")
    if (layout is not Layout.single or model_file) and oxidized is None:
        raise CliError("--layout and --model-file only apply to --oxidized")
    if command and kind not in (None, Kind.output):
        raise CliError("--command only applies to --kind output")
    opts = ImportOptions(
        fmt=None if fmt == "auto" else fmt,
        tz=parse_tz(tz),
        vendor=resolve_vendor(vendor),
        hostname=hostname,
        kind=KIND_MAP[kind.value] if kind else None,
        command=command,
    )
    lo = parse_when(since, "--since") if since else None
    hi = parse_when(until, "--until", end_of_day=True) if until else None

    reports: list[SourceReport] = []
    with open_store(ctx, create=True) as store:
        for raw in paths or []:
            reports.extend(_import_arg(store, raw, opts))
        if oxidized is not None:
            reports.append(_import_oxidized(store, oxidized, layout, model_file, lo, hi, opts))
        if rancid is not None:
            label = f"rancid {rancid}"
            try:
                items = RancidImporter(rancid, since=lo, until=hi).items()
            except ValueError as exc:  # pragma: no cover - constructor does not validate
                reports.append(SourceReport(label, errors=[str(exc)]))
            else:
                reports.append(run_items(store, label, items))
    _report(reports, json)


def _import_arg(store: Store, raw: str, opts: ImportOptions) -> list[SourceReport]:
    if raw == "-":
        text = decode_bytes(sys.stdin.buffer.read())
        return [import_paste(store, text, opts, label="<stdin>")]
    return import_path(store, raw, opts)


def _import_oxidized(
    store: Store,
    repo: Path,
    layout: Layout,
    model_file: Path | None,
    lo: datetime | None,
    hi: datetime | None,
    opts: ImportOptions,
) -> SourceReport:
    label = f"oxidized {repo}"
    try:
        importer = OxidizedImporter(
            repo,
            layout=layout.value,
            model_file=model_file,
            default_model=opts.vendor,
            since=lo,
            until=hi,
        )
    except (ImportError_, ValueError) as exc:
        return SourceReport(label, errors=[str(exc)])
    return run_items(store, label, importer.items())


def _report(reports: list[SourceReport], as_json: bool) -> None:
    stored = sum(r.stored for r in reports)
    parsed = sum(r.parsed for r in reports)
    errors = sum(len(r.errors) for r in reports)
    skipped = sum(1 for r in reports if r.skipped)
    if as_json:
        echo_json(
            {
                "stored": stored,
                "parsed": parsed,
                "errors": errors,
                "skipped": skipped,
                "sources": [r.to_dict() for r in reports],
            }
        )
    else:
        for r in reports:
            for message in r.errors:
                typer.echo(f"error: {r.source}: {message}", err=True)
            if r.skipped:
                typer.echo(f"skipped: {r.source}: {r.skipped}", err=True)
        tail = f"  skipped: {skipped}" if skipped else ""
        typer.echo(f"stored: {stored}  parsed: {parsed}  errors: {errors}{tail}")
    if errors:
        raise typer.Exit(EXIT_CHANGES)


# -- watch -------------------------------------------------------------------------------------


def watch_command(
    ctx: typer.Context,
    folder: Annotated[Path, typer.Argument(help="Folder to watch for new or changed files.")],
    interval: Annotated[float, typer.Option(min=0.1, help="Seconds between scans.")] = 2.0,
    tz: Annotated[str | None, typer.Option(help="Zone of log timestamps without one.")] = None,
    json: Annotated[bool, typer.Option("--json", help="One JSON object per line.")] = False,
    once: Annotated[bool, typer.Option("--once", hidden=True)] = False,
) -> None:
    """Watch a folder and import every log or config saved into it (Ctrl+C to stop).

    Point your terminal's session logging at the folder; each file is imported once and
    again only when its content changes.

    \b
    Example:
      routerscope watch ~/session-logs --interval 5
    """
    if not folder.is_dir():
        raise CliError(f"{folder} is not a folder")
    drop = DropFolder(folder, tz=parse_tz(tz))
    with open_store(ctx, create=True) as store:

        def handle(items: list[ImportItem]) -> None:
            report = ingest(store, items)
            for message in report.errors:
                typer.echo(f"error: {message}", err=True)
            now = datetime.now(UTC)
            if json:
                typer.echo(
                    jsonlib.dumps(
                        {
                            "at": now.isoformat(),
                            "stored": report.stored,
                            "parsed": report.parsed,
                            "errors": len(report.errors),
                        }
                    )
                )
            else:
                typer.echo(
                    f"{now:%H:%M:%SZ}  stored: {report.stored}  parsed: {report.parsed}  "
                    f"errors: {len(report.errors)}"
                )

        if once:
            drop.poll(handle)
            return
        typer.echo(f"watching {folder} (Ctrl+C to stop)", err=True)
        drop.watch(handle, interval=interval, stop_event=threading.Event())
    typer.echo("stopped", err=True)
