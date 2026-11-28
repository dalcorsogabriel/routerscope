"""JSON responses that stay inert if a client ever renders them as HTML."""

from __future__ import annotations

from typing import Any

from fastapi.encoders import jsonable_encoder
from starlette.responses import JSONResponse

__all__ = ["SafeJSONResponse"]

_ESCAPES = {b"<": b"\\u003c", b">": b"\\u003e", b"&": b"\\u0026"}


class SafeJSONResponse(JSONResponse):
    """``JSONResponse`` that also escapes ``<``, ``>`` and ``&`` as ``\\uXXXX`` sequences.

    The characters only ever occur inside JSON strings, so the document is unchanged for any
    JSON parser; content such as ``<script>`` in a device config never appears literally.
    """

    def render(self, content: Any) -> bytes:
        body = super().render(jsonable_encoder(content))
        for raw, escaped in _ESCAPES.items():
            body = body.replace(raw, escaped)
        return body
