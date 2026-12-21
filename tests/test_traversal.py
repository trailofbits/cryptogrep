"""Directory links discovered during a scan or build, and links named as roots."""

import json
import multiprocessing
import os
import stat
import subprocess
import sys
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from filesystem import symlink
from test_javascript_definitions import STREAM_TYPES, package
from test_swift_definitions import AES, SHA256, graph, symbol

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.swift import Plugin as Swift
from cryptogrep.scanner import create_scanner

LINK_KINDS = ["junction", "symlink"] if sys.platform == "win32" else ["symlink"]


def sources(directory: Path, name: str, precise: str) -> None:
    directory.mkdir(parents=True)
    (directory / "use.go").write_text(
        f'package demo\nimport "crypto/md5"\nfunc {name}() {{ md5.Sum(nil) }}\n'
    )
    data = graph(name, [symbol("swift.struct", [name], precise)])
    (directory / "api.symbols.json").write_text(json.dumps(data))


@contextmanager
def directory_link(
    link: Path, target: Path, kind: str = LINK_KINDS[0]
) -> Generator[None, None, None]:
    if sys.platform != "win32" or kind == "symlink":
        symlink(link, target)
        try:
            yield
        finally:
            link.unlink()
        return

    relative = os.path.relpath(target, link.parent)
    subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/J", link.name, relative],
        cwd=link.parent,
        check=True,
        timeout=15,
    )
    try:
        assert os.lstat(link).st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        assert link.samefile(target)
        yield
    finally:
        link.rmdir()


def check_walks(root: Path, library: Path) -> None:
    """Fail on the first attempt to enter the link, even if results deduplicate."""
    listed: set[Path] = set()
    scandir = os.scandir

    def record(path: str) -> Iterator[os.DirEntry[str]]:
        directory = Path(path)
        assert directory != root / "pkg" / "link"
        listed.add(directory)
        return scandir(path)

    scanner = create_scanner(["go"])
    swift = Swift()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "scandir", record)
        scanned = scanner.scan([root])
        assert scanned.unreadable == []
        assert [f.relative_path for f in scanned.findings] == [Path("pkg/use.go")]
        assert root / "pkg" in listed

        built = build_catalog(load_plugin("go"), root, "lib", "1")
        assert built.unreadable == []
        assert set(json.loads(built.catalog)["modules"]) == {"pkg"}

        built = build_catalog(swift, root, "lib", "1")
        assert built.unreadable == []
        assert set(json.loads(built.catalog)["modules"]) == {"Local"}
        assert set(swift.library_types(root)[0]) == {SHA256}

        listed.clear()
        assert "Hash.pipe" not in members(library, root)
        assert root / "pkg" in listed


def members(library: Path, types: Path) -> set[str]:
    built = build_catalog(
        load_plugin("javascript"), library, "lib", "1", type_roots=[types]
    )
    assert built.unreadable == []
    return set(json.loads(built.catalog)["modules"]["node:crypto"]["symbols"])


@pytest.fixture
def library(tmp_path: Path) -> Path:
    return package(
        tmp_path / "lib",
        {"name": "@types/node"},
        {
            "crypto.d.ts": (
                'declare module "node:crypto" {\n'
                '    import * as stream from "node:stream";\n'
                "    class Hash extends stream.Transform {}\n"
                "}\n"
            )
        },
    )


@pytest.mark.parametrize("kind", LINK_KINDS)
def test_discovered_directory_links(tmp_path: Path, library: Path, kind: str) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    sources(root / "pkg", "Local", SHA256)
    sources(outside, "External", AES)
    declaration = outside / "stream.d.ts"
    declaration.write_text(STREAM_TYPES)
    link = root / "pkg" / "link"
    with directory_link(link, outside, kind):
        check_walks(root, library)
    declaration.rename(root / "pkg" / declaration.name)
    assert "Hash.pipe" in members(library, root)


def test_explicit_directory_link_root(tmp_path: Path, library: Path) -> None:
    real = tmp_path / "real"
    sources(real / "pkg", "Local", SHA256)
    (real / "stream.d.ts").write_text(STREAM_TYPES)
    link = tmp_path / "link"
    with directory_link(link, real):
        [finding] = create_scanner(["go"]).scan([link]).findings
        assert finding.location.path == link / "pkg" / "use.go"
        assert set(Swift().library_types(link)[0]) == {SHA256}
        assert "Hash.pipe" in members(library, link)


def test_directory_link_to_ancestor(tmp_path: Path, library: Path) -> None:
    root = tmp_path / "root"
    sources(root / "pkg", "Local", SHA256)
    with directory_link(root / "pkg" / "link", root):
        worker = multiprocessing.get_context("spawn").Process(
            target=check_walks, args=(root, library)
        )
        worker.start()
        try:
            worker.join(timeout=30)
            assert worker.exitcode == 0
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
