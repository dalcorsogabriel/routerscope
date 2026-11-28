"""The Typer application: global options, error handling and command registration."""

from __future__ import annotations

import sqlite3
import sys
from contextlib import suppress
from pathlib import Path
from typing import Annotated, Any

import typer
from typer.core import TyperGroup

from routerscope import __version__
from routerscope.cli._common import EXIT_ERROR, CliError, get_state
from routerscope.cli._diff import changes_command, diff_command
from routerscope.cli._import import import_command, watch_command
from routerscope.cli._query import (
    devices_command,
    history_command,
    locate_command,
    search_command,
    show_command,
)
from routerscope.cli._ui import ui_command
from routerscope.storage import StorageError


class _Group(TyperGroup):
    """Report failures as one clean line (a traceback only with ``--debug``)."""

    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except CliError as exc:
            exc.show()
            raise typer.Exit(exc.exit_code) from None
        except (typer.Exit, typer.Abort):
            raise
        except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
            if get_state(ctx).debug:
                raise
            typer.echo(f"error: {type(exc).__name__}: {exc}", err=True)
            typer.echo("Run again with --debug for the traceback.", err=True)
            raise typer.Exit(EXIT_ERROR) from None


app = typer.Typer(
    cls=_Group,
    name="routerscope",
    help="Instant search and time-travel diff for router configs and CLI sessions. "
    "(Experimental.)\n\nStart with `routerscope import FILE`, then `search`, `diff`, `devices`.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)


@app.callback()
def _root(
    ctx: typer.Context,
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            envvar="ROUTERSCOPE_DB",
            help="Database file (default: per-user data folder).",
            dir_okay=False,
        ),
    ] = None,
    debug: Annotated[bool, typer.Option("--debug", help="Show tracebacks.")] = False,
) -> None:
    state = get_state(ctx)
    state.db = db
    state.debug = debug
    for stream in (sys.stdout, sys.stderr):  # never crash on a console that cannot show a char
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with suppress(ValueError, OSError):  # a closed or detached stream
                reconfigure(errors="replace")


app.command("import")(import_command)
app.command("watch")(watch_command)
app.command("search")(search_command)
app.command("locate")(locate_command)
app.command("show")(show_command)
app.command("diff")(diff_command)
app.command("changes")(changes_command)
app.command("devices")(devices_command)
app.command("history")(history_command)
app.command("ui")(ui_command)


@app.command("version")
def version_command(
    json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Print the version."""
    if json:
        import json as jsonlib

        typer.echo(jsonlib.dumps({"version": __version__}))
    else:
        typer.echo(f"routerscope {__version__}")


def main() -> None:
    """Console-script entry point."""
    app(prog_name="routerscope")
