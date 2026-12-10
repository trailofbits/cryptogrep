from __future__ import annotations

import hashlib
import json
import sqlite3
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


class Cache:
    """
    Caches the usage sites found in each file. An entry is reused only if the
    plugin fingerprint matches and neither the file nor any path it depends
    on (e.g. included headers, or headers that were missing) has changed.
    Catalogs are not part of the key, since matching sites against catalogs
    is cheap. Writes are committed on `close()`.
    """

    def __init__(self, path: Path) -> None:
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
        self._db.commit()
        self._db.close()

    def get(self, file: SourceFile, fingerprint: str) -> list[UsageSite] | None:
        """
        Returns the cached usage sites for `file`, located in `file`, or None
        if there is no valid entry.
        """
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
        digests = {
            str(path): file_digest(path) for path in {file.path, *result.dependencies}
        }
        sites = [site.to_dict() for site in result.sites]
        self._db.execute(
            "INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?)",
            (str(file.path), fingerprint, json.dumps(digests), json.dumps(sites)),
        )
