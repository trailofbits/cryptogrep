from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Generator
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


def _dumps(data: object) -> str:
    return json.dumps(data, separators=(",", ":"))


class CacheError(Exception):
    """The cache file cannot be used, e.g. because it is not a cache."""

    def __init__(self, path: Path, reason: object) -> None:
        super().__init__(f"cannot use the cache '{path}': {reason}")


class Cache:
    """
    Caches the usage sites found in each file. An entry is reused only if the
    plugin fingerprint matches and neither the file nor any path it depends
    on (e.g. included headers, or headers that were missing) differs from
    what the plugin read. Catalogs are not part of the key, since matching
    sites against catalogs is cheap. Each entry stores each distinct set of
    modules once (in C/C++, every site in a file has the same set, its
    includes), and entries for paths that no longer exist are dropped when
    the cache is closed.

    Several processes can use one cache at once: each write is committed
    immediately. A file that cannot be opened as a cache, e.g. one that is
    not a cache or a cache in another format, raises `CacheError`. Once the
    cache is open, it is only an optimisation: if it fails, e.g. because
    another process keeps it locked, a warning is logged and the cache is
    no longer used, so `get` misses and `put` does nothing.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._db: sqlite3.Connection | None = None
        try:
            # Without an implicit transaction, each statement is committed
            # as soon as it runs.
            self._db = sqlite3.connect(path, timeout=BUSY_TIMEOUT, isolation_level=None)
            # Write-ahead logging lets other processes read while one writes.
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.execute(SCHEMA)
            self._db.execute(f"SELECT {COLUMNS} FROM scans LIMIT 0")
        except sqlite3.Error as e:
            if self._db is not None:
                self._db.close()
            raise CacheError(path, e) from e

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
            logger.warning(f"{CacheError(self.path, e)}; continuing without it")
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
