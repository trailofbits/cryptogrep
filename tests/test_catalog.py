import re
import tomllib
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog, CatalogError, Hit, dump_catalog
from cryptogrep.model import Location, Span, Symbol, UsageSite

MODULES: dict[str, dict] = {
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


def test_lookup_matches_name_and_module():
    catalog = Catalog()
    catalog.add(CATALOG)
    assert catalog.lookup(site("New", "crypto/sha512")) == [
        Hit("crypto", "crypto/sha512", "algorithm/hash/SHA2")
    ]
    assert catalog.lookup(site("New", "crypto/md5")) == []
    assert catalog.lookup(site("Missing", "crypto/sha512")) == []


def test_lookup_returns_every_api_type():
    catalog = Catalog()
    catalog.add(CATALOG)
    assert {
        hit.api_type for hit in catalog.lookup(site("Sum512", "crypto/sha512"))
    } == {
        "algorithm/hash/SHA2",
        "generic/Crypto",
    }


def test_lookup_uses_alternative_paths_without_duplicates():
    catalog = Catalog()
    catalog.add(CATALOG)
    expected = [Hit("crypto", "example.com/v2/aead", "library/Example")]
    assert catalog.lookup(site("New", "example.com/aead")) == expected
    assert (
        catalog.lookup(site("New", "example.com/aead", "example.com/v2/aead"))
        == expected
    )


def test_ignored_api_types_are_dropped():
    catalog = Catalog(ignore_api_types=re.compile("generic", re.IGNORECASE))
    catalog.add(CATALOG)
    assert [
        hit.api_type for hit in catalog.lookup(site("Sum512", "crypto/sha512"))
    ] == ["algorithm/hash/SHA2"]


@pytest.mark.parametrize(
    "data, message",
    [
        ({"version": 2, "modules": {}}, "missing 'library'"),
        ({"library": "x", "version": 1, "modules": {}}, "expected 'version = 2'"),
        ({"library": "x", "version": 2}, "missing 'modules'"),
        ({"library": "x", "version": 2, "modules": {"m": {}}}, "symbols is missing"),
        (
            {"library": "x", "version": 2, "modules": {"m": {"symbols": {"f": "t"}}}},
            "must be a non-empty list of strings",
        ),
    ],
)
def test_invalid_catalogs_are_rejected(data, message):
    with pytest.raises(CatalogError, match=re.escape(message)):
        Catalog().add(data)


def test_add_dir_loads_toml_files_and_ignores_missing_dirs(tmp_path):
    (tmp_path / "crypto.toml").write_text(dump_catalog("crypto", MODULES))
    catalog = Catalog()
    catalog.add_dir(tmp_path)
    catalog.add_dir(tmp_path / "missing")
    assert catalog.libraries == ["crypto"]


def test_dump_catalog_round_trips():
    text = dump_catalog("crypto", MODULES)
    assert tomllib.loads(text) == CATALOG
