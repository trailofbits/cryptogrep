from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType

from .model import FileScan, SourceFile, UsageSite

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    path TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    digests TEXT NOT NULL,
    sites TEXT NOT NULL
)
"""


def file_digest(path: Path) -> str | None:
    """Returns the SHA-256 of the file at `path`, or None if it cannot be read."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


class CacheError(Exception):
    """The cache file cannot be used, e.g. because it is not a cache."""


class Cache:
    """
    Caches the usage sites found in each file. An entry is reused only if the
    plugin fingerprint matches and neither the file nor any path it depends
    on (e.g. included headers, or headers that were missing) differs from
    what the plugin read.
    Catalogs are not part of the key, since matching sites against catalogs
    is cheap. Writes are committed on `close()`. Database errors, e.g. from
    a file that is not a cache or a cache in another format, are raised as
    `CacheError`.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        with self._errors():
            self._db = sqlite3.connect(path)
            self._db.execute(SCHEMA)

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
        with self._errors():
            self._db.commit()
            self._db.close()

    @contextmanager
    def _errors(self) -> Generator[None]:
        try:
            yield
        except sqlite3.Error as e:
            raise CacheError(f"{self.path}: {e}") from e

    def get(self, file: SourceFile, fingerprint: str) -> list[UsageSite] | None:
        """
        Returns the cached usage sites for `file`, located in `file`, or None
        if there is no valid entry.
        """
        with self._errors():
            row = self._db.execute(
                "SELECT fingerprint, digests, sites FROM scans WHERE path = ?",
                (str(file.path),),
            ).fetchone()
        if row is None or row[0] != fingerprint:
            return None
        for dependency, digest in json.loads(row[1]).items():
            if file_digest(Path(dependency)) != digest:
                return None
        return [UsageSite.from_dict(site, file) for site in json.loads(row[2])]

    def put(self, file: SourceFile, fingerprint: str, result: FileScan) -> None:
        """
        Stores `result` for `file`, keyed on the digests the plugin recorded
        for the contents it read.
        """
        digests = {str(path): digest for path, digest in result.dependencies.items()}
        sites = [site.to_dict() for site in result.sites]
        with self._errors():
            self._db.execute(
                "INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?)",
                (str(file.path), fingerprint, json.dumps(digests), json.dumps(sites)),
            )
