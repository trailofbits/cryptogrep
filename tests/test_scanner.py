import io
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import click
import pytest
from filesystem import deny_listing, deny_read, symlink

from cryptogrep import scanner as scanner_module
from cryptogrep.cache import Cache
from cryptogrep.catalog import Catalog
from cryptogrep.classification import Classification, Columns
from cryptogrep.languages import load_plugin
from cryptogrep.model import FileScan, LocalOrigin, SourceFile, Symbol
from cryptogrep.plugin import LanguagePlugin
from cryptogrep.remote import GitOrigin, Host
from cryptogrep.report import algorithm_report
from cryptogrep.scanner import (
    NotFileOrDirectoryError,
    Scanner,
    ScanRoot,
    UnknownFileTypeError,
    create_scanner,
)

GO_SOURCE = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
MD5: dict[str, Any] = {
    "default": {"primitive": "hash", "algorithm": "MD5", "operation": "hash"}
}


def go_catalog(
    libraries: tuple[str, ...] = ("crypto",),
    ignore: re.Pattern[str] | None = None,
    md5: dict[str, Any] = MD5,
) -> Catalog:
    catalog = Catalog(ignore_algorithms=ignore)
    for library in libraries:
        modules = {"crypto/md5": {"version": "1.0", "symbols": ["Sum"]}}
        catalog.add_symbols({"library": library, "version": 3, "modules": modules}, "")
        classification = {
            "library": library,
            "version": 3,
            "modules": {"crypto/md5": md5},
        }
        catalog.add_classification(classification, "")
    return catalog


@pytest.fixture
def scanner() -> Scanner:
    return Scanner([load_plugin("go")], {"go": go_catalog()})


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_walk_finds_files_by_extension(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    write(tmp_path / "extra.GO", GO_SOURCE)
    write(tmp_path / "sub" / "b.go", GO_SOURCE)
    write(tmp_path / "README.md", "")
    assert [(root, path.name) for root, path, _ in scanner.walk([tmp_path])] == [
        (tmp_path.resolve(), "a.go"),
        (tmp_path.resolve(), "b.go"),
    ]


def test_walk_skips_excluded_files_and_duplicates(tmp_path: Path) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    write(tmp_path / "a_test.go", GO_SOURCE)
    scanner = Scanner([load_plugin("go")], {"go": Catalog()}, excludes=["*_test.go"])
    paths = [path.name for _, path, _ in scanner.walk([tmp_path, tmp_path / "a.go"])]
    assert paths == ["a.go"]


def test_walk_never_enters_excluded_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    write(tmp_path / "vendor" / "x" / "v.go", GO_SOURCE)
    write(tmp_path / "pkg" / "testdata" / "t.go", GO_SOURCE)
    write(tmp_path / "pkg" / "p.go", GO_SOURCE)
    listed = []
    scandir = os.scandir

    def recording_scandir(path: str) -> Iterator[os.DirEntry[str]]:
        listed.append(Path(path).relative_to(tmp_path).as_posix())
        return scandir(path)

    scanner = Scanner(
        [load_plugin("go")], {"go": Catalog()}, excludes=["vendor", "pkg/testdata"]
    )
    monkeypatch.setattr(os, "scandir", recording_scandir)
    paths = [path.relative_to(tmp_path) for _, path, _ in scanner.walk([tmp_path])]
    assert paths == [Path("a.go"), Path("pkg/p.go")]
    assert sorted(listed) == [".", "pkg"]


def test_excludes_are_relative_to_the_root(tmp_path: Path) -> None:
    write(tmp_path / "src" / "gen" / "g.go", GO_SOURCE)
    write(tmp_path / "src" / "a.go", GO_SOURCE)
    scanner = Scanner([load_plugin("go")], {"go": Catalog()}, excludes=["/gen"])
    paths = [path.name for _, path, _ in scanner.walk([tmp_path / "src"])]
    assert paths == ["a.go"]


def test_explicit_files_are_not_excluded(tmp_path: Path) -> None:
    path = write(tmp_path / "a_test.go", GO_SOURCE)
    scanner = Scanner([load_plugin("go")], {"go": Catalog()}, excludes=["*_test.go"])
    assert [p for _, p, _ in scanner.walk([path])] == [path]


def test_walk_rejects_explicit_file_with_unknown_extension(
    scanner: Scanner, tmp_path: Path
) -> None:
    path = write(tmp_path / "main.txt", GO_SOURCE)
    with pytest.raises(UnknownFileTypeError) as error:
        list(scanner.walk([path]))
    assert error.value.path == path


def test_walk_scans_explicit_file_with_unknown_extension_as_default_language(
    tmp_path: Path,
) -> None:
    go = load_plugin("go")
    scanner = Scanner([go], {"go": Catalog()}, default_plugin=go)
    path = write(tmp_path / "main.txt", GO_SOURCE)
    assert list(scanner.walk([path])) == [(tmp_path, path, go)]


def test_create_scanner_defaults_to_a_single_requested_language(
    tmp_path: Path,
) -> None:
    path = write(tmp_path / "main.txt", GO_SOURCE)
    assert len(create_scanner(["go"]).scan([path]).findings) == 1
    with pytest.raises(UnknownFileTypeError):
        create_scanner().scan([path])


def test_create_scanner_deduplicates_repeated_languages(tmp_path: Path) -> None:
    path = write(tmp_path / "main.txt", GO_SOURCE)
    assert len(create_scanner(["go", "go"]).scan([path]).findings) == 1


@pytest.mark.parametrize("name", ["missing", os.devnull])
def test_walk_rejects_paths_that_are_not_files_or_directories(
    scanner: Scanner, tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    with pytest.raises(NotFileOrDirectoryError, match="is not a file or directory"):
        list(scanner.walk([path]))


def test_scan_reports_findings(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    [finding] = scanner.scan([tmp_path]).findings
    assert (finding.relative_path, finding.text, finding.symbol) == (
        Path("main.go"),
        "md5.Sum",
        "Sum",
    )
    assert finding.columns == Columns("MD5", "hash", "hash", "")
    assert finding.classification == Classification.from_data(MD5["default"])


def test_scan_reports_one_finding_per_library(tmp_path: Path) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    catalog = go_catalog(("crypto", "other"))
    result = Scanner([load_plugin("go")], {"go": catalog}).scan([tmp_path])
    assert [finding.library for finding in result.findings] == ["crypto", "other"]


def test_scan_locations_use_a_local_origin_under_the_root(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    [finding] = scanner.scan([tmp_path]).findings
    assert isinstance(finding.location.file.origin, LocalOrigin)
    assert finding.location.path == tmp_path / "main.go"


def test_scan_normalises_a_non_normalised_root(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    (tmp_path / "sub").mkdir()
    [finding] = scanner.scan([tmp_path / "sub" / ".."]).findings
    assert finding.location.path == tmp_path / "main.go"


@pytest.mark.skipif(os.name != "nt", reason="Windows drive and path separators")
def test_windows_scan_roots(
    scanner: Scanner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    source = write(tmp_path / "src" / "pkg" / "a.go", GO_SOURCE)
    drive_relative = Path(f"{tmp_path.drive}src")
    rooted = Path("/", *tmp_path.parts[1:], "src")
    mixed = Path(r"src\pkg/..")
    for root in (drive_relative, rooted, mixed):
        scanner.check([root])
        [(directory, path, _)] = scanner.walk([root, source])
        assert (directory, path) == (tmp_path / "src", source)


def test_symlink_outside_root_is_reported_under_link_path(
    scanner: Scanner, tmp_path: Path
) -> None:
    outside = write(tmp_path / "outside" / "o.go", GO_SOURCE)
    root = tmp_path / "root"
    root.mkdir()
    symlink(root / "link.go", outside)
    [finding] = scanner.scan([root]).findings
    assert finding.location.path == root / "link.go"
    assert finding.relative_path == Path("link.go")


def test_walk_scans_each_file_once_under_its_first_path(
    scanner: Scanner, tmp_path: Path
) -> None:
    a = write(tmp_path / "a.go", GO_SOURCE)
    symlink(tmp_path / "b.go", a)
    assert [path for _, path, _ in scanner.walk([tmp_path])] == [a]


def test_walk_normalises_paths_without_resolving_symlinks(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "real" / "a.go", GO_SOURCE)
    link = tmp_path / "link"
    symlink(link, tmp_path / "real")
    [(root, path, _)] = scanner.walk([link / "x" / "..", tmp_path / "real"])
    assert (root, path) == (tmp_path / "link", tmp_path / "link" / "a.go")


def test_scan_continues_after_unreadable_files(
    scanner: Scanner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    log_sink: io.StringIO,
) -> None:
    good = write(tmp_path / "a.go", GO_SOURCE)
    bad = write(tmp_path / "b.go", GO_SOURCE)
    deny_read(monkeypatch, bad)
    result = scanner.scan([tmp_path])
    assert [f.location.path for f in result.findings] == [good]
    assert result.unreadable == [bad]
    assert f"cannot read '{bad}'\n" in log_sink.getvalue()


def test_scan_reads_python_files_with_declared_non_utf8_encoding(
    tmp_path: Path,
) -> None:
    good = write(tmp_path / "a.py", "import hashlib\nhashlib.sha256()\n")
    latin = tmp_path / "z.py"
    latin.write_bytes(
        b'# coding: latin-1\nimport hashlib\nlabel = "caf\xe9"\nhashlib.sha256()\n'
    )
    result = create_scanner(["python"]).scan([tmp_path])
    assert not result.unreadable
    assert [(f.location.path, f.symbol) for f in result.findings] == [
        (good, "sha256"),
        (latin, "sha256"),
    ]


def test_scan_skips_files_nested_too_deeply_to_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    good = write(tmp_path / "a.go", GO_SOURCE)
    deep = write(tmp_path / "b.go", GO_SOURCE)
    plugin = load_plugin("go")
    scan_file = plugin.scan_file

    def recursing_scan_file(file: SourceFile, catalog: Catalog) -> FileScan:
        if file.path == deep:
            raise RecursionError("maximum recursion depth exceeded")
        return scan_file(file, catalog)

    monkeypatch.setattr(plugin, "scan_file", recursing_scan_file)
    result = Scanner([plugin], {"go": go_catalog()}).scan([tmp_path])
    assert [f.location.path for f in result.findings] == [good]
    assert result.unreadable == [deep]
    [line] = [
        line
        for line in log_sink.getvalue().splitlines()
        if line.endswith(f"'{deep}' is nested too deeply to scan; skipping it")
    ]
    assert "WARNING" in line


@pytest.mark.skipif(os.name != "nt", reason="Windows junction checks use lstat")
def test_cannot_check_directory_for_junction(
    scanner: Scanner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    denied = tmp_path / "locked"
    write(denied / "hidden.go", GO_SOURCE)
    write(tmp_path / "pkg" / "good.go", GO_SOURCE)
    lstat = os.lstat

    def checked_lstat(path: Path) -> os.stat_result:
        if Path(path) == denied:
            raise PermissionError(13, "Permission denied", str(path))
        return lstat(path)

    monkeypatch.setattr(os, "lstat", checked_lstat)
    result = scanner.scan([tmp_path])
    assert [f.relative_path for f in result.findings] == [Path("pkg/good.go")]
    assert result.unreadable == [denied]


def test_scan_reports_listing_errors(
    scanner: Scanner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    locked = tmp_path / "locked"
    write(locked / "b.go", GO_SOURCE)
    deny_listing(monkeypatch, locked)
    result = scanner.scan([tmp_path])
    assert [f.relative_path for f in result.findings] == [Path("a.go")]
    assert result.unreadable == [locked]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX directory modes")
def test_scan_reports_unreadable_directories(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    locked = tmp_path / "locked"
    write(locked / "b.go", GO_SOURCE)
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = scanner.scan([tmp_path])
    finally:
        locked.chmod(0o755)
    assert [f.relative_path for f in result.findings] == [Path("a.go")]
    assert result.unreadable == [locked]


def test_walk_logs_a_dangling_symlink(
    scanner: Scanner, tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "sub" / "a.go", GO_SOURCE)
    symlink(tmp_path / "sub" / "broken.go", tmp_path / "missing.go")
    assert [path.name for _, path, _ in scanner.walk([tmp_path])] == ["a.go"]
    assert "not following broken symlink 'sub/broken.go'\n" in log_sink.getvalue()


def test_walk_logs_a_symlinked_directory(
    scanner: Scanner, tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "real" / "a.go", GO_SOURCE)
    symlink(tmp_path / "link", tmp_path / "real")
    paths = [path.name for _, path, _ in scanner.walk([tmp_path])]
    assert paths == ["a.go"]
    assert "not following symlink 'link'\n" in log_sink.getvalue()


def test_walk_logs_exclusions(tmp_path: Path, log_sink: io.StringIO) -> None:
    write(tmp_path / "sub" / "a_test.go", GO_SOURCE)
    scanner = Scanner([load_plugin("go")], {"go": Catalog()}, excludes=["*_test.go"])
    assert list(scanner.walk([tmp_path])) == []
    assert "excluding 'sub/a_test.go'\n" in log_sink.getvalue()


def test_scan_reports_stat_errors(
    scanner: Scanner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    denied = write(tmp_path / "sub" / "b.go", GO_SOURCE)
    stat = Path.stat

    def checked_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path == denied:
            raise PermissionError(13, "Permission denied", str(path))
        return stat(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", checked_stat)
    result = scanner.scan([tmp_path])
    assert [f.relative_path for f in result.findings] == [Path("a.go")]
    assert result.unreadable == [denied]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX directory modes")
def test_scan_continues_past_a_directory_that_cannot_be_entered(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    noexec = tmp_path / "noexec"
    write(noexec / "b.go", GO_SOURCE)
    noexec.chmod(0o644)
    try:
        if os.access(noexec, os.X_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = scanner.scan([tmp_path])
    finally:
        noexec.chmod(0o755)
    assert [f.relative_path for f in result.findings] == [Path("a.go")]
    assert result.unreadable == [noexec / "b.go"]


def test_scan_finds_calls_behind_an_include_cycle_in_any_walk_order(
    tmp_path: Path,
) -> None:
    # The walk visits a.h before file2.c.
    write(tmp_path / "a.h", '#include "b.h"\n#include "c.h"\n')
    write(tmp_path / "b.h", '#include "a.h"\n')
    write(tmp_path / "c.h", "#include <openssl/sha.h>\n")
    write(tmp_path / "file2.c", '#include "b.h"\nvoid g(void) { SHA256(d, 1, o); }\n')
    [finding] = create_scanner(["cpp"]).scan([tmp_path]).findings
    assert (finding.relative_path, finding.text) == (Path("file2.c"), "SHA256")


def test_scan_follows_headers_outside_the_scanned_directory(tmp_path: Path) -> None:
    write(tmp_path / "include" / "app.h", "#include <openssl/sha.h>\n")
    write(
        tmp_path / "src" / "m.c",
        '#include "../include/app.h"\nvoid g(void) { SHA256(d, 1, o); }\n',
    )
    plugin = load_plugin("cpp")
    result = plugin.scan_file(
        SourceFile(tmp_path / "src" / "m.c", LocalOrigin()), Catalog()
    )
    assert (tmp_path / "include" / "app.h").resolve() in result.dependencies
    [finding] = create_scanner(["cpp"]).scan([tmp_path / "src"]).findings
    assert (finding.relative_path, finding.text) == (Path("m.c"), "SHA256")


def test_scan_uses_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    source = write(tmp_path / "src" / "main.go", GO_SOURCE)
    plugin = load_plugin("go")
    catalog = go_catalog()
    with Cache(tmp_path / "cache.db") as cache:
        scanner = Scanner([plugin], {"go": catalog})
        first = scanner.scan([tmp_path / "src"], cache)
        assert len(first.findings) == 1

        def fail(file: SourceFile) -> FileScan:
            raise AssertionError(f"{file.path} was parsed despite a cache hit")

        monkeypatch.setattr(plugin, "scan_file", fail)
        assert scanner.scan([tmp_path / "src"], cache) == first
    assert "INFO" in log_sink.getvalue()
    assert "using cached results for 'main.go'\n" in log_sink.getvalue()
    assert f"parsing '{source}'\n" in log_sink.getvalue()


def test_check_rejects_files_of_unknown_type_before_scanning(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
    notes = write(tmp_path / "notes.txt", GO_SOURCE)
    scanner.check([tmp_path, tmp_path / "a.go"])
    with pytest.raises(UnknownFileTypeError):
        scanner.check([tmp_path, notes])
    with pytest.raises(NotFileOrDirectoryError):
        scanner.check([tmp_path / "missing"])


def test_a_file_changed_after_it_was_parsed_is_not_cached_as_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = write(tmp_path / "main.go", GO_SOURCE)
    plugin = load_plugin("go")
    scan_file = plugin.scan_file

    def save_during_scan(file: SourceFile, catalog: Catalog) -> FileScan:
        result = scan_file(file, catalog)
        # An editor saves the file while the scan is running.
        source.write_text(GO_SOURCE.replace("md5", "sha256"))
        return result

    monkeypatch.setattr(plugin, "scan_file", save_during_scan)
    catalog = go_catalog()
    with Cache(tmp_path / "cache.db") as cache:
        Scanner([plugin], {"go": catalog}).scan([source], cache)
    with Cache(tmp_path / "cache.db") as cache:
        file = SourceFile(source, LocalOrigin())
        fingerprint = f"{plugin.fingerprint}:{catalog.fingerprint}"
        assert cache.get(file, fingerprint) is None


def test_the_catalog_data_is_part_of_the_cache_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = write(tmp_path / "main.go", GO_SOURCE)
    plugin = load_plugin("go")
    scan_file = plugin.scan_file
    parsed: list[str] = []

    def record(file: SourceFile, catalog: Catalog) -> FileScan:
        parsed.append(file.path.name)
        return scan_file(file, catalog)

    monkeypatch.setattr(plugin, "scan_file", record)
    with Cache(tmp_path / "cache.db") as cache:
        Scanner([plugin], {"go": go_catalog()}).scan([source], cache)
        # Classification files and ignored algorithms are not part of it.
        reclassified = go_catalog(
            md5={"symbols": {"Sum": {"primitive": "hash", "algorithm": "SHA-1"}}}
        )
        Scanner([plugin], {"go": reclassified}).scan([source], cache)
        ignoring = go_catalog(ignore=re.compile("MD5"))
        assert Scanner([plugin], {"go": ignoring}).scan([source], cache).findings == []
        assert parsed == ["main.go"]
        renamed = go_catalog(("renamed",))
        result = Scanner([plugin], {"go": renamed}).scan([source], cache)
    assert [finding.library for finding in result.findings] == ["renamed"]
    assert parsed == ["main.go", "main.go"]


def test_editing_a_header_rescans_only_its_includers(
    tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "crypto.h", "#include <openssl/sha.h>\n")
    write(tmp_path / "other.h", "#include <openssl/rand.h>\n")
    write(tmp_path / "a.c", '#include "crypto.h"\nvoid f(void) { SHA256(d, 1, o); }\n')
    write(tmp_path / "b.c", '#include "other.h"\nvoid g(void) { RAND_bytes(b, 1); }\n')
    scanner = create_scanner(["cpp"])
    with Cache(tmp_path / "cache.db") as cache:
        scanner.scan([tmp_path], cache)
    write(tmp_path / "crypto.h", "#include <openssl/md5.h>\n")
    log_sink.truncate(0)
    log_sink.seek(0)
    with Cache(tmp_path / "cache.db") as cache:
        result = create_scanner(["cpp"]).scan([tmp_path], cache)
    parsed = sorted(
        Path(line.split("parsing '")[1].rstrip("'")).name
        for line in log_sink.getvalue().splitlines()
        if "parsing '" in line
    )
    assert parsed == ["a.c", "crypto.h"]
    assert [(f.relative_path.name, f.module) for f in result.findings] == [
        ("b.c", "openssl/rand.h")
    ]


def test_a_reused_scanner_sees_edited_headers(tmp_path: Path) -> None:
    source = write(
        tmp_path / "a.c",
        '#include "crypto.h"\nvoid f(void) { SHA256(d, 1, o); MD5(d, 1, o); }\n',
    )
    header = write(tmp_path / "crypto.h", "#include <openssl/sha.h>\n")
    scanner = create_scanner(["cpp"])
    first = scanner.scan([source])
    assert [finding.module for finding in first.findings] == ["openssl/sha.h"]
    header.write_text("#include <openssl/md5.h>\n")
    second = scanner.scan([source])
    assert [finding.module for finding in second.findings] == ["openssl/md5.h"]


@pytest.mark.parametrize(
    "dependencies", [{}, {Path("/elsewhere.go"): "0" * 64}], ids=["none", "others"]
)
def test_a_scan_without_the_digest_of_the_scanned_file_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dependencies: dict[Path, str]
) -> None:
    source = write(tmp_path / "a.go", GO_SOURCE)
    plugin = load_plugin("go")

    def scan_file(file: SourceFile, catalog: Catalog) -> FileScan:
        return FileScan([], dict(dependencies))

    monkeypatch.setattr(plugin, "scan_file", scan_file)
    scanner = Scanner([plugin], {"go": Catalog()})
    with pytest.raises(ValueError, match="did not record the digest of '.*a.go'"):
        scanner.scan([source])


# Not a real commit.
SHA = "0123456789abcdef0123456789abcdef01234567"


def git_origin(root: Path) -> GitOrigin:
    return GitOrigin("https://github.com/o/r", SHA, root, Host.GITHUB)


def test_scan_gives_files_under_a_root_its_origin(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "pkg" / "main.go", GO_SOURCE)
    origin = git_origin(tmp_path)
    [finding] = scanner.scan([ScanRoot(tmp_path, origin)]).findings
    assert finding.location.file == SourceFile(tmp_path / "pkg" / "main.go", origin)
    assert finding.relative_path == Path("pkg/main.go")
    assert str(finding.location) == (
        f"https://github.com/o/r/blob/{SHA}/pkg/main.go#L3"
    )


def test_scan_mixes_local_and_remote_roots(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "local" / "a.go", GO_SOURCE)
    write(tmp_path / "checkout" / "b.go", GO_SOURCE)
    remote = ScanRoot(tmp_path / "checkout", git_origin(tmp_path / "checkout"))
    findings = scanner.scan([tmp_path / "local", remote]).findings
    assert [str(f.location) for f in findings] == [
        f"https://github.com/o/r/blob/{SHA}/b.go#L3",
        f"{(tmp_path / 'local' / 'a.go').as_uri()}#L3",
    ]


def test_scan_root_paths_are_normalised(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    (tmp_path / "sub").mkdir()
    root = ScanRoot(tmp_path / "sub" / "..", git_origin(tmp_path))
    [finding] = scanner.scan([root]).findings
    assert finding.location.path == tmp_path / "main.go"


def test_walk_and_check_accept_scan_roots(scanner: Scanner, tmp_path: Path) -> None:
    path = write(tmp_path / "main.go", GO_SOURCE)
    root = ScanRoot(tmp_path, git_origin(tmp_path))
    scanner.check([root])
    assert [p for _, p, _ in scanner.walk([root])] == [path]
    with pytest.raises(NotFileOrDirectoryError):
        scanner.check([ScanRoot(tmp_path / "missing", git_origin(tmp_path))])


def test_scan_does_not_cache_files_with_another_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(tmp_path / "local" / "a.go", GO_SOURCE)
    write(tmp_path / "checkout" / "b.go", GO_SOURCE)
    checkout = tmp_path / "checkout"
    remote = ScanRoot(checkout, git_origin(checkout))
    plugin = load_plugin("go")
    with Cache(tmp_path / "cache.db") as cache:
        scanner = Scanner([plugin], {"go": Catalog()})
        scanner.scan([tmp_path / "local", remote], cache)
        scan_file = plugin.scan_file
        parsed: list[Path] = []

        def record(file: SourceFile, catalog: Catalog) -> FileScan:
            parsed.append(file.path)
            return scan_file(file, catalog)

        monkeypatch.setattr(plugin, "scan_file", record)
        scanner.scan([tmp_path / "local", remote], cache)
    assert parsed == [checkout / "b.go"]


def test_a_site_gives_one_finding_per_classification(tmp_path: Path) -> None:
    source = write(tmp_path / "main.go", GO_SOURCE)
    suite = [
        {"primitive": "signature", "algorithm": "RSA"},
        {"primitive": "stream-cipher", "algorithm": "RC4"},
        {"primitive": "hash", "algorithm": "SHA-1"},
    ]
    catalog = go_catalog(md5={"symbols": {"Sum": suite}})
    findings = Scanner([load_plugin("go")], {"go": catalog}).scan([source]).findings
    assert [(f.text, f.columns.algorithm) for f in findings] == [
        ("md5.Sum", "RSA"),
        ("md5.Sum", "RC4"),
        ("md5.Sum", "SHA-1"),
    ]
    report = click.unstyle(algorithm_report(findings))
    for algorithm in ("RSA", "RC4", "SHA-1"):
        assert f"  {algorithm} (Matches by location)" in report
    assert report.count("| main.go#L3 ") == 3


def test_constructions_are_not_type_references(tmp_path: Path) -> None:
    catalog = Catalog()
    modules = {"botan/c.h": {"version": "1.0", "symbols": ["Botan::C"], "types": {}}}
    modules["botan/c.h"]["types"] = {"Botan::C": []}
    catalog.add_symbols({"library": "botan", "version": 3, "modules": modules}, "")
    c = {"symbols": {"Botan::C": {"primitive": "block-cipher", "algorithm": "AES"}}}
    classification = {"library": "botan", "version": 3, "modules": {"botan/c.h": c}}
    catalog.add_classification(classification, "")
    write(
        tmp_path / "a.cpp",
        "#include <botan/c.h>\nvoid f(Botan::C *p) {\n  Botan::C c(1);\n}\n",
    )
    scanner = Scanner([load_plugin("cpp")], {"cpp": catalog})
    findings = scanner.scan([tmp_path]).findings
    assert [(f.location.start_line, f.type_reference) for f in findings] == [
        (2, True),
        (3, False),
    ]


def test_scan_skips_build_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "Lib.symbols.json").write_text("{}")
    (tmp_path / "a.c").write_text("int x;\n")
    plugin = load_plugin("cpp")
    monkeypatch.setattr(plugin, "build_files", ("*.symbols.json",))
    scanner = Scanner([plugin], {"cpp": Catalog()})
    assert [path.name for _, path, _ in scanner.walk([tmp_path])] == ["a.c"]
    assert scanner.scan([tmp_path]).findings == []


def java_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Makes `reader` a language whose plugin reads the Java catalogs."""

    def load(name: str) -> LanguagePlugin:
        plugin = load_plugin("java" if name == "reader" else name)
        plugin.name = name
        return plugin

    monkeypatch.setattr(scanner_module, "load_plugin", load)


def test_plugins_with_the_same_catalogs_share_one_catalog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    java_reader(monkeypatch)
    catalogs = create_scanner(["java", "reader"])._catalogs
    assert catalogs["java"] is catalogs["reader"]


def test_user_catalog_dirs_follow_the_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    java_reader(monkeypatch)
    for directory, symbol in (("java", "Shared"), ("reader", "Own")):
        modules = {"x": {"version": "1", "symbols": [symbol]}}
        data = {"library": f"lib-{directory}", "version": 3, "modules": modules}
        write(tmp_path / directory / "x.json", json.dumps(data))
    catalog = create_scanner(["reader"], [tmp_path])._catalogs["reader"]
    assert catalog.declares(Symbol("Shared", frozenset({"x"})))
    assert not catalog.declares(Symbol("Own", frozenset({"x"})))
