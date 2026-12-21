from __future__ import annotations

import hashlib
import io
import multiprocessing
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from multiprocessing.queues import Queue
from multiprocessing.synchronize import Barrier
from pathlib import Path

import pytest

from cryptogrep import cache as cache_module
from cryptogrep.cache import Cache, CacheError
from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import (
    ArrayValue,
    FileScan,
    Literal,
    LocalOrigin,
    Location,
    ObjectValue,
    SiteValue,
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


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def scanned(file: SourceFile, *dependencies: Path) -> FileScan:
    """A scan of `file` that read it and `dependencies` as they are now."""
    paths = [file.path, *dependencies]
    return FileScan([site(file)], {path: digest(path) for path in paths})


def test_hit_requires_same_fingerprint(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a")
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "v1") is None
        cache.put(source, "v1", scanned(source))
        assert cache.get(source, "v1") == [site(source)]
        assert cache.get(source, "v2") is None


def test_changed_file_or_dependency_is_a_miss(tmp_path: Path) -> None:
    source = write(tmp_path / "a.c", '#include "a.h"')
    header = write(tmp_path / "a.h", "").path
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", scanned(source, header))
        header.write_text("// changed")
        assert cache.get(source, "v1") is None
        cache.put(source, "v1", scanned(source, header))
        source.path.write_text("// changed")
        assert cache.get(source, "v1") is None


def test_entries_are_keyed_on_the_digests_the_plugin_read(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package b")
    parsed = hashlib.sha256(b"package a").hexdigest()
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", FileScan([site(source)], {source.path: parsed}))
        assert cache.get(source, "v1") is None
        source.path.write_text("package a")
        assert cache.get(source, "v1") == [site(source)]


def test_a_missing_dependency_that_appears_is_a_miss(tmp_path: Path) -> None:
    source = write(tmp_path / "a.c", '#include "config.h"')
    header = tmp_path / "config.h"
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", scanned(source, header))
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
        cache.put(source, "v1", scanned(source))
        now = SourceFile(source.path, OtherOrigin())
        assert cache.get(now, "v1") == [site(now)]


def test_entries_persist(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a")
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "v1", scanned(source))
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "v1") == [site(source)]


def test_a_file_that_is_not_a_cache_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    path.write_text("not a database\n" * 100)
    with pytest.raises(CacheError, match=re.escape(str(path))):
        Cache(path)


@pytest.mark.parametrize(
    "schema",
    [
        ["CREATE TABLE scans (path TEXT PRIMARY KEY, data TEXT)"],
        ["CREATE TABLE users (name TEXT)"],
        [cache_module.SCHEMA, "CREATE TABLE users (name TEXT)"],
    ],
    ids=["another format", "another database", "an extra table"],
)
def test_a_database_that_is_not_a_cache_is_an_error_and_left_alone(
    tmp_path: Path, schema: list[str]
) -> None:
    path = tmp_path / "cache.db"
    db = sqlite3.connect(path)
    for statement in schema:
        db.execute(statement)
    db.close()
    contents = path.read_bytes()
    with pytest.raises(CacheError) as error:
        Cache(path)
    assert str(error.value) == f"'{path}' does not seem to be a cryptogrep cache"
    assert path.read_bytes() == contents
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA journal_mode").fetchall() == [("delete",)]
    db.close()


def test_an_empty_database_becomes_a_cache(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    sqlite3.connect(path).close()
    source = write(tmp_path / "a.go", "package a")
    with Cache(path) as cache:
        cache.put(source, "v1", scanned(source))
        assert cache.get(source, "v1") == [site(source)]


def test_two_caches_on_one_file_can_be_used_at_once(tmp_path: Path) -> None:
    a = write(tmp_path / "a.go", "package a")
    b = write(tmp_path / "b.go", "package b")
    with Cache(tmp_path / "cache.db") as first, Cache(tmp_path / "cache.db") as second:
        first.put(a, "v1", scanned(a))
        assert second.get(a, "v1") == [site(a)]
        second.put(b, "v1", scanned(b))
        assert first.get(b, "v1") == [site(b)]


def test_a_cache_that_fails_once_open_is_dropped_with_one_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    monkeypatch.setattr(cache_module, "BUSY_TIMEOUT", 0.1)
    path = tmp_path / "cache.db"
    source = write(tmp_path / "a.go", "package a")
    with Cache(path) as writer, Cache(path) as cache:
        writer.put(source, "v1", scanned(source))
        holder = sqlite3.connect(path)
        holder.execute("BEGIN IMMEDIATE")
        # Another scan is writing: reads still work, but this write times out.
        assert cache.get(source, "v1") == [site(source)]
        cache.put(source, "v1", scanned(source))
        assert cache.get(source, "v1") is None
        cache.put(source, "v1", scanned(source))
        holder.rollback()
        holder.close()
    warning = (
        f"cannot use the cache '{path}': database is locked; continuing without it"
    )
    assert log_sink.getvalue().count("cannot use the cache") == 1
    assert warning in log_sink.getvalue()
    assert "WARNING" in log_sink.getvalue()


def test_the_cache_uses_write_ahead_logging(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    Cache(path).close()
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA journal_mode").fetchall() == [("wal",)]
    db.close()


def test_reading_does_not_wait_for_another_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    monkeypatch.setattr(cache_module, "BUSY_TIMEOUT", 0.1)
    path = tmp_path / "cache.db"
    source = write(tmp_path / "a.go", "package a")
    with Cache(path) as cache:
        cache.put(source, "v1", scanned(source))
        holder = sqlite3.connect(path, isolation_level=None)
        holder.execute("BEGIN EXCLUSIVE")
        holder.execute("DELETE FROM scans")
        try:
            assert cache.get(source, "v1") == [site(source)]
        finally:
            holder.rollback()
            holder.close()
    assert "cannot use the cache" not in log_sink.getvalue()


def test_writing_waits_for_another_write(tmp_path: Path, log_sink: io.StringIO) -> None:
    path = tmp_path / "cache.db"
    source = write(tmp_path / "a.go", "package a")
    with Cache(path) as cache:
        holder = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        release = threading.Timer(0.3, holder.rollback)
        release.start()
        try:
            cache.put(source, "v1", scanned(source))
        finally:
            release.join()
            holder.close()
        assert cache.get(source, "v1") == [site(source)]
    assert "cannot use the cache" not in log_sink.getvalue()


def open_new_caches(
    barrier: Barrier,
    results: Queue[str | None],
    paths: list[Path],
    source: Path,
) -> None:
    """Opens each of `paths`, a new cache, at the same moment as the others."""
    file = SourceFile(source, LocalOrigin())
    sink = io.StringIO()
    cache_module.logger.add(sink, level="WARNING")
    for path in paths:
        try:
            barrier.wait()
            with Cache(path) as cache:
                cache.put(file, "v1", scanned(file))
                hit = cache.get(file, "v1") is not None
        except Exception as e:  # Report every failure; a dead worker hangs the rest.
            results.put(f"'{path}': {e!r}")
            continue
        results.put(None if hit and not sink.getvalue() else sink.getvalue())


def test_processes_can_open_a_new_cache_at_once(tmp_path: Path) -> None:
    source = write(tmp_path / "a.go", "package a").path
    paths = [tmp_path / f"cache-{index}.db" for index in range(10)]
    context = multiprocessing.get_context("spawn")
    # A barrier timeout and daemon processes make a crashing worker fail the
    # test instead of leaving the others, and pytest, waiting forever.
    barrier = context.Barrier(6, timeout=30)
    results: Queue[str | None] = context.Queue()
    processes = [
        context.Process(
            target=open_new_caches,
            args=(barrier, results, paths, source),
            daemon=True,
        )
        for _ in range(6)
    ]
    try:
        for process in processes:
            process.start()
        count = len(paths) * len(processes)
        failures = [results.get(timeout=60) for _ in range(count)]
    finally:
        for process in processes:
            process.terminate()
            process.join()
    assert [failure for failure in failures if failure] == []


def test_opening_a_new_cache_waits_for_a_writer(tmp_path: Path) -> None:
    path = tmp_path / "cache.db"
    # SQLite does not wait for a writer when it switches a new database to
    # write-ahead logging.
    holder = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    holder.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, holder.rollback)
    release.start()
    try:
        with Cache(path) as cache:
            assert cache._db is not None
            [(mode,)] = cache._db.execute("PRAGMA journal_mode").fetchall()
            assert mode == "wal"
    finally:
        release.join()
        holder.close()


def test_a_new_cache_that_stays_busy_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    monkeypatch.setattr(cache_module, "BUSY_TIMEOUT", 0.1)
    path = tmp_path / "cache.db"
    source = write(tmp_path / "a.go", "package a")
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with Cache(path) as cache:
            cache.put(source, "v1", scanned(source))
            assert cache.get(source, "v1") is None
    finally:
        holder.rollback()
        holder.close()
    warning = (
        f"cannot use the cache '{path}': database is locked; continuing without it"
    )
    assert log_sink.getvalue().count("cannot use the cache") == 1
    assert warning in log_sink.getvalue()


def test_rows_for_paths_that_no_longer_exist_are_dropped_on_close(
    tmp_path: Path,
) -> None:
    path = tmp_path / "cache.db"
    kept = write(tmp_path / "a.go", "package a")
    deleted = write(tmp_path / "b.go", "package b")
    with Cache(path) as cache:
        cache.put(kept, "v1", scanned(kept))
        cache.put(deleted, "v1", scanned(deleted))
    deleted.path.unlink()
    with Cache(path):
        pass
    db = sqlite3.connect(path)
    assert db.execute("SELECT path FROM scans").fetchall() == [(str(kept.path),)]
    db.close()


def test_closing_a_busy_cache_does_not_raise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    monkeypatch.setattr(cache_module, "BUSY_TIMEOUT", 0.1)
    path = tmp_path / "cache.db"
    source = write(tmp_path / "a.go", "package a")
    cache = Cache(path)
    cache.put(source, "v1", scanned(source))
    source.path.unlink()
    holder = sqlite3.connect(path)
    holder.execute("BEGIN IMMEDIATE")
    try:
        cache.close()
    finally:
        holder.rollback()
        holder.close()
    assert "database is locked; continuing without it" in log_sink.getvalue()


def test_module_sets_are_stored_once_per_file(tmp_path: Path) -> None:
    headers = [f"lib/header_{index}.h" for index in range(50)]
    calls = [f"  lib_function_{index}(a, b);\n" for index in range(200)]
    source = tmp_path / "main.c"
    source.write_text(
        "".join(f"#include <{header}>\n" for header in headers)
        + "void f(void) {\n"
        + "".join(calls)
        + "}\n"
    )
    plugin = load_plugin("cpp")
    file = SourceFile(source, LocalOrigin())
    catalog = Catalog()
    names = [f"lib_function_{index}" for index in range(200)]
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {headers[0]: {"version": "1", "symbols": names}},
        },
        "test",
        check_schema=False,
    )
    result = plugin.scan_file(file, catalog)
    assert len(result.sites) == len(calls)
    path = tmp_path / "cache.db"
    with Cache(path) as cache:
        cache.put(file, plugin.fingerprint, result)
        assert cache.get(file, plugin.fingerprint) == result.sites
    db = sqlite3.connect(path)
    [(size,)] = db.execute(
        "SELECT length(digests) + length(modules) + length(sites) FROM scans"
    ).fetchall()
    db.close()
    # Repeating the 50 module names for each site would take over 1 KB.
    assert size / len(calls) < 200


@pytest.mark.parametrize(
    "where",
    ["missing directory", "file as parent"]
    + (["read-only directory", "device"] if os.name == "posix" else []),
)
def test_a_cache_that_cannot_be_opened_warns_at_once(
    tmp_path: Path, log_sink: io.StringIO, where: str
) -> None:
    # Only a busy database is worth waiting for; with the default timeout, a
    # cache that cannot be opened at all must not delay the scan. (Retrying
    # every error would make the device case wait the full timeout.)
    if where == "missing directory":
        path = tmp_path / "missing" / "cache.db"
    elif where == "file as parent":
        parent = tmp_path / "file"
        parent.touch()
        path = parent / "cache.db"
    elif where == "read-only directory":
        directory = tmp_path / "read-only"
        directory.mkdir()
        directory.chmod(0o555)
        if os.access(directory, os.W_OK):
            pytest.skip("running as root")
        path = directory / "cache.db"
    else:
        path = Path("/dev/null")
    source = write(tmp_path / "a.go", "package a")
    started = time.monotonic()
    with Cache(path) as cache:
        assert cache.get(source, "v1") is None
    assert time.monotonic() - started < 1
    assert log_sink.getvalue().count("cannot use the cache") == 1


def test_cache_round_trips_arguments(tmp_path: Path) -> None:
    file = write(tmp_path / "a.go", "package a")
    sites = [
        site(file),
        UsageSite(
            Symbol("GenerateKey", frozenset({"crypto/rsa"})),
            "rsa.GenerateKey",
            Location(file, 2, 1, 2, 16),
            arguments=(SiteValue(0), Literal(1024)),
        ),
        UsageSite(
            Symbol("PrivateKey.Sign", frozenset({"crypto/rsa"})),
            "k.Sign",
            Location(file, 3, 1, 3, 7),
            arguments=(None, Literal("x")),
            receiver=SiteValue(1),
        ),
    ]
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(file, "v1", FileScan(sites, {file.path: digest(file.path)}))
        assert cache.get(file, "v1") == sites


def test_cache_stores_object_values(tmp_path: Path) -> None:
    file = write(tmp_path / "a.ts", "")
    algorithm = ObjectValue(
        (
            ("name", Literal("HMAC")),
            ("hash", ObjectValue((("name", Literal("SHA-256")),))),
            ("length", None),
        )
    )
    sites = [
        UsageSite(
            Symbol("SubtleCrypto.generateKey", frozenset({"globalThis"})),
            "subtle.generateKey",
            Location(file, 1, 1, 1, 19),
            arguments=(algorithm, None, ArrayValue((Literal("sign"), None))),
        )
    ]
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(file, "v1", FileScan(sites, {file.path: digest(file.path)}))
        assert cache.get(file, "v1") == sites


def test_cache_stores_type_arguments(tmp_path: Path) -> None:
    file = write(tmp_path / "a.swift", "")
    sites = [
        UsageSite(
            Symbol("SHA256", frozenset({"CryptoKit"})),
            "SHA256",
            Location(file, 1, 6, 1, 12),
        ),
        UsageSite(
            Symbol("HMAC.authenticationCode", frozenset({"CryptoKit"})),
            "HMAC<SHA256>.authenticationCode",
            Location(file, 1, 1, 1, 32),
            type_arguments=(SiteValue(0), None),
        ),
    ]
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(file, "v1", FileScan(sites, {file.path: digest(file.path)}))
        assert cache.get(file, "v1") == sites


def test_stale_syntax_is_reparsed(tmp_path: Path) -> None:
    from cryptogrep.scanner import create_scanner

    source = write(
        tmp_path / "a.go", 'package a\nimport "crypto/sha256"\nvar f = sha256.New\n'
    )
    scanner = create_scanner(["go"])
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "obsolete", scanned(source))
        (finding,) = scanner.scan([source.path], cache).findings
        assert cache.get(source, "obsolete") is None
        assert (finding.module, finding.report_operation) == (
            "crypto/sha256",
            "reference",
        )
