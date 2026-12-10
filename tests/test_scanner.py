from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.scanner import Scanner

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


def test_walk_finds_files_by_extension(scanner, tmp_path):
    write(tmp_path / "a.go", GO_SOURCE)
    write(tmp_path / "sub" / "b.go", GO_SOURCE)
    write(tmp_path / "README.md", "")
    assert [(root, path.name) for root, path, _ in scanner.walk([tmp_path])] == [
        (tmp_path.resolve(), "a.go"),
        (tmp_path.resolve(), "b.go"),
    ]


def test_walk_skips_ignored_files_and_duplicates(tmp_path):
    write(tmp_path / "a.go", GO_SOURCE)
    write(tmp_path / "a_test.go", GO_SOURCE)
    scanner = Scanner([load_plugin("go")], {"go": Catalog()}, ignore_files="*_test.go")
    paths = [path.name for _, path, _ in scanner.walk([tmp_path, tmp_path / "a.go"])]
    assert paths == ["a.go"]


def test_walk_accepts_explicit_file_with_unknown_extension(scanner, tmp_path):
    path = write(tmp_path / "main.txt", GO_SOURCE)
    assert [p for _, p, _ in scanner.walk([path])] == [path.resolve()]


def test_walk_rejects_missing_paths(scanner, tmp_path):
    with pytest.raises(FileNotFoundError):
        list(scanner.walk([tmp_path / "missing"]))


def test_scan_reports_findings(scanner, tmp_path):
    write(tmp_path / "main.go", GO_SOURCE)
    [finding] = scanner.scan([tmp_path])
    assert (finding.relative_path, finding.text, finding.api_type) == (
        Path("main.go"),
        "md5.Sum",
        "algorithm/hash/MD5",
    )
