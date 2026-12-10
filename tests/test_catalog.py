import re
import tomllib
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog, CatalogError, Hit, ModuleEntry, dump_catalog
from cryptogrep.model import Location, Span, Symbol, UsageSite

MODULES: dict[str, ModuleEntry] = {
    "crypto/sha512": {
        "symbols": {
            "New": ["algorithm/hash/SHA2"],
            "Sum512": ["algorithm/hash/SHA2", "generic/Crypto"],
        }
    },
    "example.com/v2/aead": {
        "paths": ["example.com/v2/aead", "example.com/aead"],
        "symbols": {"New": ["library/Example"]},
    },
}
CATALOG = {"library": "crypto", "version": 2, "modules": MODULES}


def site(name: str, *modules: str) -> UsageSite:
    location = Location(Path("/src/main.go"), Span(1, 1, 1, 1))
    return UsageSite(Symbol(name, frozenset(modules)), name, location)


def test_lookup_matches_name_and_module() -> None:
    catalog = Catalog()
    catalog.add(CATALOG)
    assert catalog.lookup(site("New", "crypto/sha512")) == [
        Hit("crypto", "crypto/sha512", "algorithm/hash/SHA2")
    ]
    assert catalog.lookup(site("New", "crypto/md5")) == []
    assert catalog.lookup(site("Missing", "crypto/sha512")) == []


def test_lookup_returns_every_api_type() -> None:
    catalog = Catalog()
    catalog.add(CATALOG)
    assert {
        hit.api_type for hit in catalog.lookup(site("Sum512", "crypto/sha512"))
    } == {
        "algorithm/hash/SHA2",
        "generic/Crypto",
    }


def test_lookup_uses_alternative_paths_without_duplicates() -> None:
    catalog = Catalog()
    catalog.add(CATALOG)
    expected = [Hit("crypto", "example.com/v2/aead", "library/Example")]
    assert catalog.lookup(site("New", "example.com/aead")) == expected
    assert (
        catalog.lookup(site("New", "example.com/aead", "example.com/v2/aead"))
        == expected
    )


def test_ignored_api_types_are_dropped() -> None:
    catalog = Catalog(ignore_api_types=re.compile("generic", re.IGNORECASE))
    catalog.add(CATALOG)
    assert [
        hit.api_type for hit in catalog.lookup(site("Sum512", "crypto/sha512"))
    ] == ["algorithm/hash/SHA2"]


def module(entry: object) -> dict[str, object]:
    return {"library": "x", "version": 2, "modules": {"m": entry}}


SYMBOLS = {"f": ["t"]}


@pytest.mark.parametrize(
    "data, message",
    [
        ({"version": 2, "modules": {}}, "missing 'library'"),
        ({"library": "", "version": 2, "modules": {}}, "'library' must be a"),
        ({"library": 1, "version": 2, "modules": {}}, "'library' must be a"),
        ({"library": "x", "modules": {"m": {}}}, "missing 'version'"),
        ({"library": "x", "version": 1, "modules": {}}, "'version' must be 2"),
        ({"library": "x", "version": 2.0, "modules": {}}, "'version' must be 2"),
        ({"library": "x", "version": "2", "modules": {}}, "'version' must be 2"),
        ({"library": "x", "version": 2}, "missing 'modules'"),
        ({"library": "x", "version": 2, "modules": {}}, "'modules' must be a"),
        ({"library": "x", "version": 2, "modules": []}, "'modules' must be a"),
        (
            {"library": "x", "version": 2, "modules": {}, "libary": "y"},
            "unknown key 'libary'",
        ),
        (module(1), "modules.m must be a table"),
        (module({}), "modules.m.symbols is missing"),
        (module({"symbols": {}}), "modules.m.symbols must be a non-empty table"),
        (module({"symbols": ["f"]}), "modules.m.symbols must be a non-empty table"),
        (module({"symbols": 3}), "modules.m.symbols must be a non-empty table"),
        (
            module({"symbols": {"f": "t"}}),
            "modules.m.symbols.f must be a non-empty list of strings",
        ),
        (
            module({"symbols": {"f": []}}),
            "modules.m.symbols.f must be a non-empty list of strings",
        ),
        (
            module({"symbols": SYMBOLS, "paths": "m"}),
            "modules.m.paths must be a non-empty list of strings",
        ),
        (
            module({"symbols": SYMBOLS, "pahts": ["m"]}),
            "unknown key 'modules.m.pahts'",
        ),
    ],
)
def test_invalid_catalogs_are_rejected(data: dict[str, object], message: str) -> None:
    with pytest.raises(CatalogError, match=re.escape(message)):
        Catalog().add(data)


def test_add_dir_loads_toml_files_and_ignores_missing_dirs(tmp_path: Path) -> None:
    (tmp_path / "crypto.toml").write_text(dump_catalog("crypto", MODULES))
    catalog = Catalog()
    catalog.add_dir(tmp_path)
    catalog.add_dir(tmp_path / "missing")
    assert catalog.libraries == ["crypto"]


def test_dump_catalog_round_trips() -> None:
    text = dump_catalog("crypto", MODULES)
    assert tomllib.loads(text) == CATALOG


@pytest.mark.parametrize(
    "text, message",
    [("library = ", "invalid TOML"), (b"\xff", "not valid UTF-8")],
)
def test_unreadable_catalog_files_are_rejected(
    tmp_path: Path, text: str | bytes, message: str
) -> None:
    path = tmp_path / "bad.toml"
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    with pytest.raises(CatalogError, match=f"{re.escape(str(path))}: {message}"):
        Catalog().add_file(path)
