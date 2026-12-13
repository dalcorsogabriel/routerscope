"""``routerscope ui``: serve the local web UI."""

from __future__ import annotations

from typing import Annotated

import typer

from routerscope.cli._common import CliError, default_db_path, get_state


def ui_command(
    ctx: typer.Context,
    port: Annotated[int, typer.Option(min=1, max=65535, help="TCP port.")] = 8765,
    host: Annotated[str, typer.Option(help="Address to listen on (loopback only).")] = "127.0.0.1",
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Do not open a browser tab.")
    ] = False,
    allow_remote: Annotated[
        bool,
        typer.Option(
            "--allow-remote",
            help="Allow a non-loopback address. The UI has no login: anyone who can reach the "
            "port can read every stored config.",
        ),
    ] = False,
) -> None:
    """Open the local web UI (search, results, history, diff, import) until Ctrl+C.

    It listens on 127.0.0.1 only. The database is created if it does not exist; files and
    pasted text can be imported from the browser (not when --allow-remote is used).

    \b
    Example:
      routerscope ui --port 8765
    """
    from routerscope.ui.server import NonLoopbackError, serve

    state = get_state(ctx)
    path = state.db if state.db is not None else default_db_path()
    if path.is_dir():
        raise CliError(f"{path} is a directory, not a database file")
    try:
        # a first run starts from an empty database: the UI imports from the browser
        serve(
            path,
            host=host,
            port=port,
            open_browser=not no_browser,
            allow_remote=allow_remote,
            create=True,
        )
    except NonLoopbackError as exc:
        raise CliError(str(exc)) from exc
    except OSError as exc:  # port in use, permission denied
        raise CliError(f"cannot listen on {host}:{port}: {exc.strerror or exc}") from exc
