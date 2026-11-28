"""Command line: ``routerscope import | watch | search | locate | show | diff | changes ...``.

Typer app in :mod:`routerscope.cli._app`; every command also takes ``--json``. See
``docs/cli.md``.
"""

from routerscope.cli._app import app, main

__all__ = ["app", "main"]
