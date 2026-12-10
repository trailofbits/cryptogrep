import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.scanner import Scanner, UnknownFileTypeError, create_scanner

GO_SOURCE = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
GO_CATALOG = {
    "library": "crypto",
    "version": 2,
    "modules": {"crypto/md5": {"symbols": {"Sum": ["algorithm/hash/MD5"]}}},
}


@pytest.fixture
def scanner() -> Scanner:
    catalog = Catalog()
    catalog.add(GO_CATALOG)
    return Scanner([load_plugin("go")], {"go": catalog})


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_walk_finds_files_by_extension(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "a.go", GO_SOURCE)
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
    assert len(create_scanner(["go"]).scan([path])) == 1
    with pytest.raises(UnknownFileTypeError):
        create_scanner().scan([path])


def test_walk_rejects_missing_paths(scanner: Scanner, tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        list(scanner.walk([tmp_path / "missing"]))


def test_scan_reports_findings(scanner: Scanner, tmp_path: Path) -> None:
    write(tmp_path / "main.go", GO_SOURCE)
    [finding] = scanner.scan([tmp_path])
    assert (finding.relative_path, finding.text, finding.api_type) == (
        Path("main.go"),
        "md5.Sum",
        "algorithm/hash/MD5",
    )


def test_symlink_outside_root_is_reported_under_link_path(
    scanner: Scanner, tmp_path: Path
) -> None:
    outside = write(tmp_path / "outside" / "o.go", GO_SOURCE)
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.go").symlink_to(outside)
    [finding] = scanner.scan([root])
    assert finding.location.path == root / "link.go"
    assert finding.relative_path == Path("link.go")


def test_walk_scans_each_file_once_under_its_first_path(
    scanner: Scanner, tmp_path: Path
) -> None:
    a = write(tmp_path / "a.go", GO_SOURCE)
    (tmp_path / "b.go").symlink_to(a)
    assert [path for _, path, _ in scanner.walk([tmp_path])] == [a]


def test_walk_normalises_paths_without_resolving_symlinks(
    scanner: Scanner, tmp_path: Path
) -> None:
    write(tmp_path / "real" / "a.go", GO_SOURCE)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    [(root, path, _)] = scanner.walk([tmp_path / "link" / "x" / ".."])
    assert (root, path) == (tmp_path / "link", tmp_path / "link" / "a.go")
