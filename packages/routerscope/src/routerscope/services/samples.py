"""The synthetic sample data behind "Try it with sample data" in the web UI.

The files live in the package (``routerscope/samples/``): one configuration for each of the
seven vendors, two versions of one device (so the diff has something to show) and one session
log. Everything is invented and uses documentation addresses and ASNs only. Samples are tagged
with the source importer ``sample`` so they can be told apart from real imports.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from importlib import resources
from typing import Final

from routerscope.capture.importers import ImportItem
from routerscope.model import Source
from routerscope.services.importing import ImportOptions, SourceReport, bytes_items, run_items
from routerscope.storage import Store

__all__ = ["SAMPLE_FILES", "SAMPLE_IMPORTER", "import_samples", "sample_items"]

SAMPLE_IMPORTER: Final = "sample"

SAMPLE_FILES: Final[tuple[tuple[str, datetime], ...]] = (
    ("ios-pe1-v1.cfg", datetime(2026, 11, 1, 8, 0, tzinfo=UTC)),
    ("ios-pe1-v2.cfg", datetime(2026, 11, 8, 8, 0, tzinfo=UTC)),
    ("xr-xr1.cfg", datetime(2026, 11, 8, 8, 5, tzinfo=UTC)),
    ("vrp-vrp1.cfg", datetime(2026, 11, 8, 8, 10, tzinfo=UTC)),
    ("ocnos-ocn1.cfg", datetime(2026, 11, 8, 8, 15, tzinfo=UTC)),
    ("junos-mx1.cfg", datetime(2026, 11, 8, 8, 20, tzinfo=UTC)),
    ("ros7-rb1.cfg", datetime(2026, 11, 8, 8, 25, tzinfo=UTC)),
    ("sros-sr1.cfg", datetime(2026, 11, 8, 8, 30, tzinfo=UTC)),
    ("session-r1.log", datetime(2026, 11, 8, 9, 0, tzinfo=UTC)),
)
"""Each sample file and the time it counts as captured (a log's own time stamps win)."""


def sample_items(name: str, when: datetime) -> Iterator[ImportItem]:
    """The import items of one sample file, tagged with the ``sample`` importer."""
    data = (resources.files("routerscope") / "samples" / name).read_bytes()
    for item in bytes_items(data, ImportOptions(), uri=f"sample://{name}", when=when):
        yield replace(
            item,
            source=Source(kind=item.source.kind, uri=item.source.uri, importer=SAMPLE_IMPORTER),
        )


def import_samples(store: Store) -> list[SourceReport]:
    """Import every sample file; one report per file."""
    return [run_items(store, name, sample_items(name, when)) for name, when in SAMPLE_FILES]
