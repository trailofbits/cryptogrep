from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager, suppress
from pathlib import Path
from types import TracebackType

from loguru import logger

from .model import FileScan, SourceFile, UsageSite

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    path TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    digests TEXT NOT NULL,
    modules TEXT NOT NULL,
    sites TEXT NOT NULL
)
"""
COLUMNS = "path, fingerprint, digests, modules, sites"


def file_digest(path: Path) -> str | None:
    """Returns the SHA-256 of the file at `path`, or None if it cannot be read."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


# How long, in seconds, a write waits for another process's write to finish.
# Writes are committed one at a time, so they are short.
BUSY_TIMEOUT = 30.0
# The errors that mean a file is not an SQLite database.
NOT_A_CACHE = (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT)
# How long, in seconds, to sleep before retrying a statement that SQLite
# refused without waiting.
RETRY_INTERVAL = 0.01


def _dumps(data: object) -> str:
    return json.dumps(data, separators=(",", ":"))


class CacheError(Exception):
    """The cache file is not a cryptogrep cache."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"'{path}' does not seem to be a cryptogrep cache")


class Cache:
    """
    Caches the usage sites found in each file. An entry is reused only if the
    plugin fingerprint matches and neither the file nor any path it depends
    on (e.g. included headers, or headers that were missing) differs from
    what the plugin read. The fingerprint includes the catalog data the
    plugin read (`Catalog.fingerprint`), but not classification files, which
    only affect matching. Each entry stores each distinct set of
    modules once (in C/C++, every site in a file has the same set, its
    includes), and entries for paths that no longer exist are dropped when
    the cache is closed.

    Several processes can use one cache at once: each write is committed
    immediately. A file that is not a cache, e.g. one that is not an SQLite
    database or a cache in another format, raises `CacheError`. Otherwise
    the cache is only an optimisation: if it fails, when it is opened or
    later, e.g. because another process keeps it locked, a warning is logged
    and the cache is no longer used, so `get` misses and `put` does nothing.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._db: sqlite3.Connection | None = None
        with self._errors():
            # Without an implicit transaction, each statement is committed
            # as soon as it runs.
            db = sqlite3.connect(path, timeout=BUSY_TIMEOUT, isolation_level=None)
            try:
                _retry_busy(lambda: self._prepare(db))
            except BaseException:
                db.close()
                raise
            self._db = db

    def _prepare(self, db: sqlite3.Connection) -> None:
        """
        Sets up the database, raising `CacheError`, before writing anything,
        if it is not empty and not a cache. Other errors, e.g. a busy
        database, are raised as they are.
        """
        try:
            tables = {
                name for (name,) in db.execute("SELECT tbl_name FROM sqlite_master")
            }
        except sqlite3.DatabaseError as e:
            if e.sqlite_errorcode in NOT_A_CACHE:
                raise CacheError(self.path) from e
            raise
        if tables:
            columns = [row[1] for row in db.execute("PRAGMA table_info(scans)")]
            if tables != {"scans"} or ", ".join(columns) != COLUMNS:
                raise CacheError(self.path)
        # Write-ahead logging lets other processes read while one writes.
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute(SCHEMA)

    def __enter__(self) -> Cache:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """
        Drops entries for paths that no longer exist and closes the cache.
        Errors are logged, never raised.
        """
        with self._errors() as db:
            if db is not None:
                paths = [path for (path,) in db.execute("SELECT path FROM scans")]
                missing = [(path,) for path in paths if not Path(path).exists()]
                with db:
                    db.execute("BEGIN")
                    db.executemany("DELETE FROM scans WHERE path = ?", missing)
                db.close()
        self._db = None

    @contextmanager
    def _errors(self) -> Generator[sqlite3.Connection | None]:
        """
        Yields the database connection, or None if the cache is not in use.
        A database error stops using the cache and logs a warning.
        """
        try:
            yield self._db
        except sqlite3.Error as e:
            logger.warning(
                f"cannot use the cache '{self.path}': {e}; continuing without it"
            )
            if self._db is not None:
                with suppress(sqlite3.Error):
                    self._db.close()
            self._db = None

    def get(self, file: SourceFile, fingerprint: str) -> list[UsageSite] | None:
        """
        Returns the cached usage sites for `file`, located in `file`, or None
        if there is no valid entry.
        """
        row = None
        with self._errors() as db:
            if db is not None:
                row = db.execute(
                    "SELECT fingerprint, digests, modules, sites FROM scans "
                    "WHERE path = ?",
                    (str(file.path),),
                ).fetchone()
        if row is None or row[0] != fingerprint:
            return None
        for dependency, digest in json.loads(row[1]).items():
            if file_digest(Path(dependency)) != digest:
                return None
        module_sets = [frozenset(modules) for modules in json.loads(row[2])]
        sites = json.loads(row[3])
        for site in sites:
            site["target"]["modules"] = module_sets[site["target"]["modules"]]
        return [UsageSite.from_dict(site, file) for site in sites]

    def put(self, file: SourceFile, fingerprint: str, result: FileScan) -> None:
        """
        Stores `result` for `file`, keyed on the digests the plugin recorded
        for the contents it read.
        """
        digests = {str(path): digest for path, digest in result.dependencies.items()}
        # Each site refers to its set of modules by its index in `module_sets`.
        module_sets: dict[frozenset[str], int] = {}
        sites = [site.to_dict() for site in result.sites]
        for site, data in zip(result.sites, sites, strict=True):
            modules = site.target.modules
            data["target"]["modules"] = module_sets.setdefault(
                modules, len(module_sets)
            )
        modules = [sorted(modules) for modules in module_sets]
        with self._errors() as db:
            if db is not None:
                db.execute(
                    f"INSERT OR REPLACE INTO scans ({COLUMNS}) VALUES (?, ?, ?, ?, ?)",
                    (
                        str(file.path),
                        fingerprint,
                        _dumps(digests),
                        _dumps(modules),
                        _dumps(sites),
                    ),
                )


def _is_busy(error: sqlite3.Error) -> bool:
    return error.sqlite_errorcode & 0xFF == sqlite3.SQLITE_BUSY


def _retry_busy(operation: Callable[[], None]) -> None:
    """
    Runs `operation`, retrying it while the database is busy, for up to
    `BUSY_TIMEOUT` seconds. SQLite does not always wait for other
    connections, e.g. when it switches a new database to write-ahead logging.
    """
    deadline = time.monotonic() + BUSY_TIMEOUT
    while True:
        try:
            operation()
            return
        except sqlite3.OperationalError as e:
            if not _is_busy(e) or time.monotonic() >= deadline:
                raise
        time.sleep(RETRY_INTERVAL)
