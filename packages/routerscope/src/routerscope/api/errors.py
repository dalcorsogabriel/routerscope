"""Error handling: JSON under ``/api/``, an HTML page elsewhere; never a traceback."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from routerscope.api.responses import SafeJSONResponse
from routerscope.services.search import QueryError, SearchTimeoutError
from routerscope.storage import (
    DatabaseBusyError,
    InvalidInputError,
    StorageError,
    UnknownSnapshotError,
)
from routerscope.ui.templates import render, render_error

__all__ = ["HttpError", "error_response", "install_error_handlers"]

logger = logging.getLogger(__name__)


class HttpError(Exception):
    """An error with an HTTP status and a message that is safe to show."""

    def __init__(self, status: int, message: str, *, position: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.position = position


def error_response(
    request: Request, status: int, message: str, *, position: int | None = None
) -> Response:
    """The error as JSON for ``/api/`` paths and as an HTML page for the rest."""
    if request.url.path.startswith("/api/"):
        body: dict[str, object] = {"status": status, "message": message}
        if position is not None:
            body["position"] = position
        return SafeJSONResponse({"error": body}, status_code=status)
    if request.url.path.startswith("/import") and request.headers.get("hx-request") == "true":
        # the page swaps this into its result area (see ``htmx:beforeSwap`` in app.js)
        return render(
            request, "_import_error.html", {"status": status, "message": message}, status=status
        )
    return render_error(request, status, message)


def install_error_handlers(app: FastAPI) -> None:
    """Register the handlers; the fallback one hides the details of unexpected errors."""

    async def http_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, HttpError)
        return error_response(request, exc.status, exc.message, position=exc.position)

    async def starlette_http(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)
        message = {404: "Not found", 405: "Method not allowed"}.get(exc.status_code, exc.detail)
        response = error_response(request, exc.status_code, str(message))
        if exc.status_code == 405:
            response.headers["Allow"] = (exc.headers or {}).get("Allow", "GET")
        return response

    async def validation(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, RequestValidationError)
        details = [
            f"{'.'.join(str(part) for part in err['loc'][1:])}: {err['msg']}"
            for err in exc.errors()
        ]
        return error_response(request, 422, "Invalid parameter: " + "; ".join(details))

    async def query_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, QueryError)
        status = 408 if isinstance(exc, SearchTimeoutError) else 422
        return error_response(request, status, exc.message, position=exc.position)

    async def storage_error(request: Request, exc: Exception) -> Response:
        if isinstance(exc, UnknownSnapshotError):
            return error_response(request, 404, "Snapshot not found")
        if isinstance(exc, InvalidInputError):
            return error_response(request, 400, str(exc))
        if isinstance(exc, DatabaseBusyError):
            return error_response(request, 503, "The database is busy; try again")
        logger.error("storage error on %s", request.url.path, exc_info=exc)
        return error_response(request, 500, "Storage error")

    async def unexpected(request: Request, exc: Exception) -> Response:
        logger.error("unhandled error on %s", request.url.path, exc_info=exc)
        return error_response(request, 500, "Internal error")

    app.add_exception_handler(HttpError, http_error)
    app.add_exception_handler(StarletteHTTPException, starlette_http)
    app.add_exception_handler(RequestValidationError, validation)
    app.add_exception_handler(QueryError, query_error)
    app.add_exception_handler(StorageError, storage_error)
    app.add_exception_handler(Exception, unexpected)
