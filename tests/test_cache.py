import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

import pytest

from cryptogrep.cache import Cache, CacheError
from cryptogrep.model import (
    FileScan,
    LocalOrigin,
    Location,
    SourceFile,
    Symbol,
    UsageSite,
)


def site(file: SourceFile) -> UsageSite:
    return UsageSite(
        Symbol("New", frozenset({"crypto/sha512"})),
        "sha512.New",
        Location(file, 1, 1, 1, 11),
    )


def write(path: Path, text: str) -> SourceFile:
    path.write_text(text)
    return SourceFile(path, LocalOrigin())


def test_hit_requires_same_fingerprint(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a")
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "v1") is None
        cache.put(source, "v1", FileScan([site(source)]))
        assert cache.get(source, "v1") == [site(source)]
        assert cache.get(source, "v2") is None


def test_changed_file_or_dependency_is_a_miss(tmp_path: Path) -> None:
    source = write(tmp_path / "a.c", '#include "a.h"')
    header = write(tmp_path / "a.h", "").path
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", FileScan([site(source)], frozenset({header})))
        header.write_text("// changed")
        assert cache.get(source, "v1") is None
        cache.put(source, "v1", FileScan([site(source)], frozenset({header})))
        source.path.write_text("// changed")
        assert cache.get(source, "v1") is None


def test_a_missing_dependency_that_appears_is_a_miss(tmp_path: Path) -> None:
    source = write(tmp_path / "a.c", '#include "config.h"')
    header = tmp_path / "config.h"
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", FileScan([site(source)], frozenset({header})))
        assert cache.get(source, "v1") == [site(source)]
        header.write_text("")
        assert cache.get(source, "v1") is None


@dataclass(frozen=True)
class OtherOrigin:
    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"other:{path}#{start_line}"


def test_cached_sites_are_located_in_the_file_being_scanned(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a")
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", FileScan([site(source)]))
        now = SourceFile(source.path, OtherOrigin())
        assert cache.get(now, "v1") == [site(now)]


def test_entries_persist(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a")
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", FileScan([site(source)]))
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "v1") == [site(source)]


def test_a_file_that_is_not_a_cache_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    path.write_text("not a database\n" * 100)
    with pytest.raises(CacheError, match=re.escape(str(path))):
        Cache(path)


def test_a_cache_in_another_format_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE scans (path TEXT PRIMARY KEY, data TEXT)")
    db.close()
    source = write(tmp_path / "a.go", "package a")
    with pytest.raises(CacheError), Cache(path) as cache:
        cache.get(source, "v1")
