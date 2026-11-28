"""Local web UI: Jinja2 templates and vendored HTMX served by ``routerscope.api``.

``serve(db_path)`` runs it on ``127.0.0.1``; see ``docs/ui.md``.
"""

from routerscope.ui.server import NonLoopbackError, build_server, serve

__all__ = ["NonLoopbackError", "build_server", "serve"]
