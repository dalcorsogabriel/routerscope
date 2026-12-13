"""SQLite storage: versioned snapshots, FTS5 line index, typed side tables, parsed objects."""

from routerscope.storage.errors import (
    DatabaseBusyError,
    FtsUnavailableError,
    InvalidInputError,
    MigrationError,
    QuerySyntaxError,
    QueryTimeoutError,
    SchemaTooNewError,
    StorageError,
    UnknownSnapshotError,
    UnredactedDataError,
)
from routerscope.storage.migrate import Migration, latest_version, load_migrations, migrate
from routerscope.storage.private import create_private_file
from routerscope.storage.store import (
    DeviceSummary,
    Hit,
    PrefixRelation,
    Redactor,
    Store,
    quote_fts_literal,
)

__all__ = [
    "DatabaseBusyError",
    "DeviceSummary",
    "FtsUnavailableError",
    "Hit",
    "InvalidInputError",
    "Migration",
    "MigrationError",
    "PrefixRelation",
    "QuerySyntaxError",
    "QueryTimeoutError",
    "Redactor",
    "SchemaTooNewError",
    "StorageError",
    "Store",
    "UnknownSnapshotError",
    "UnredactedDataError",
    "create_private_file",
    "latest_version",
    "load_migrations",
    "migrate",
    "quote_fts_literal",
]
