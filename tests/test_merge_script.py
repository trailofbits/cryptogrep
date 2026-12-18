import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import ModuleEntry, dump_catalog
from cryptogrep.model import TypeRef

REPOSITORY = Path(__file__).parent.parent
SCRIPT = REPOSITORY / "scripts" / "catalogs" / "merge.py"
CATALOGS = REPOSITORY / "src" / "cryptogrep" / "catalogs" / "go"


def run(*arguments: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, arguments)],
        capture_output=True,
        text=True,
        cwd=REPOSITORY,
    )


def write(path: Path, library: str, modules: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"library": library, "version": 3, "modules": modules}))
    return path


def test_merges_modules_in_the_catalog_format(tmp_path: Path) -> None:
    a = write(
        tmp_path / "a.json",
        "x",
        {
            "x/b": {
                "version": "1.0",
                "commit": "abc",
                "symbols": ["T", "T.F", "T.X", "New"],
                "types": {"T": [{"module": "io", "name": "Reader"}]},
                "returns": {"New": [{"module": "x/b", "name": "T"}, None]},
                "fields": {"T.X": None, "T.F": {"module": "x/b", "name": "T"}},
            }
        },
    )
    b = write(tmp_path / "b.json", "x", {"x/a": {"version": "2.0", "symbols": ["F"]}})
    modules: dict[str, ModuleEntry] = {
        "x/a": {"version": "2.0", "symbols": ["F"]},
        "x/b": {
            "version": "1.0",
            "commit": "abc",
            "symbols": ["New", "T", "T.F", "T.X"],
            "types": {"T": [TypeRef("io", "Reader")]},
            "returns": {"New": [TypeRef("x/b", "T"), None]},
            "fields": {"T.X": None, "T.F": TypeRef("x/b", "T")},
        },
    }
    result = run("x", a, b)
    assert result.returncode == 0, result.stderr
    assert result.stdout == dump_catalog("x", modules)


def test_shipped_catalogs_merge_to_themselves(tmp_path: Path) -> None:
    for name in ("tink.json", "x-crypto.json"):
        catalog = json.loads((CATALOGS / name).read_text())
        modules = sorted(catalog["modules"].items())
        half = len(modules) // 2
        first = write(tmp_path / "first.json", catalog["library"], dict(modules[:half]))
        rest = write(tmp_path / "rest.json", catalog["library"], dict(modules[half:]))
        result = run(catalog["library"], rest, first)
        assert result.returncode == 0, result.stderr
        assert result.stdout == (CATALOGS / name).read_text()


def test_catalogs_of_another_library_are_rejected(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", "x", {"x/a": {"version": "1", "symbols": ["T"]}})
    b = write(tmp_path / "b.json", "y", {"x/b": {"version": "1", "symbols": ["T"]}})
    result = run("x", a, b)
    assert result.returncode != 0
    assert f"ValueError: {b}" in result.stderr
    assert result.stdout == ""


def test_shared_modules_are_rejected(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", "x", {"x/a": {"version": "1", "symbols": ["T"]}})
    b = write(tmp_path / "b.json", "x", {"x/a": {"version": "2", "symbols": ["T"]}})
    result = run("x", a, b)
    assert result.returncode != 0
    assert "ValueError: x/a" in result.stderr
    assert result.stdout == ""


def test_merge_keeps_every_table(tmp_path: Path) -> None:
    key = {"module": "p", "name": "Key"}
    full = {
        "version": "1",
        "symbols": ["Key", "Key.SIZE", "Key.load", "Key.of", "Key.spec"],
        "types": {"Key": []},
        "parameters": {"Key.of": ["a"]},
        "parameter_types": {"Key.of": {"1": key}},
        "argument_returns": {"Key.spec": {"argument": 2, "named_type": True}},
        "values": {"Key.SIZE": 16},
        "varargs": {"Key.of": 1},
    }
    first = write(tmp_path / "first.json", "L", {"p": full})
    second = write(
        tmp_path / "second.json", "L", {"q": {"version": "2", "symbols": ["X"]}}
    )
    result = run("L", first, second)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["modules"]["p"] == full


def test_union_joins_releases_of_one_library(tmp_path: Path) -> None:
    ctx = {"module": "lib/a.h", "name": "ctx"}
    old_ctx = {"module": "lib/old.h", "name": "ctx"}
    newest = write(
        tmp_path / "2.json",
        "L",
        {
            "lib/a.h": {
                "version": "2.0",
                "commit": "bbb",
                "paths": ["lib.h", "lib/a.h"],
                "symbols": ["ctx", "f", "g"],
                "types": {"ctx": []},
                "returns": {"f": [ctx]},
                "values": {"g": 2},
            },
            "lib/new.h": {"version": "2.0", "commit": "bbb", "symbols": ["n"]},
        },
    )
    oldest = write(
        tmp_path / "1.json",
        "L",
        {
            "lib/a.h": {
                "version": "1.0",
                "commit": "aaa",
                "paths": ["lib/a.h", "lib/all.h"],
                "symbols": ["ctx", "f", "g", "gone"],
                "types": {"ctx": []},
                "returns": {"f": [old_ctx], "gone": [ctx]},
                "values": {"g": 1},
            },
            "lib/old.h": {"version": "1.0", "commit": "aaa", "symbols": ["o"]},
        },
    )
    result = run("--union", "L", newest, oldest)
    assert result.returncode == 0, result.stderr
    modules = json.loads(result.stdout)["modules"]
    # A module of several releases has every name, the newest release's
    # facts of each name, all paths and no single commit.
    assert modules["lib/a.h"] == {
        "version": "2.0, 1.0",
        "paths": ["lib.h", "lib/a.h", "lib/all.h"],
        "symbols": ["ctx", "f", "g", "gone"],
        "types": {"ctx": []},
        "returns": {"f": [ctx], "gone": [ctx]},
        "values": {"g": 2},
    }
    # A module of one release keeps its version and commit.
    assert modules["lib/new.h"] == {"version": "2.0", "commit": "bbb", "symbols": ["n"]}
    assert modules["lib/old.h"] == {"version": "1.0", "commit": "aaa", "symbols": ["o"]}


def test_union_rejects_another_library(tmp_path: Path) -> None:
    a = write(tmp_path / "a.json", "x", {"x/a": {"version": "1", "symbols": ["T"]}})
    b = write(tmp_path / "b.json", "y", {"x/a": {"version": "2", "symbols": ["T"]}})
    result = run("--union", "x", a, b)
    assert result.returncode != 0
    assert f"ValueError: {b}" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize(
    "bad", [False, 0, "", [], {}, {"module": "m"}, {"module": "m", "name": ""}]
)
def test_merge_rejects_malformed_field_types(tmp_path: Path, bad: object) -> None:
    entry = {"version": "1", "symbols": ["T.a"], "fields": {"T.a": bad}}
    path = write(tmp_path / "invalid.json", "x", {"m": entry})
    result = run("x", path)
    assert result.returncode != 0
    assert result.stdout == ""
    assert "modules.m.fields.T.a: must be a type or null" in result.stderr
