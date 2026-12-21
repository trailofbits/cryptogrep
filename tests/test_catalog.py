import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog, CatalogError, Hit, ModuleEntry, dump_catalog
from cryptogrep.classification import Classification, Columns, columns
from cryptogrep.model import Symbol
from cryptogrep.registry import default_registry
from cryptogrep.validate import validate

MODULES: dict[str, ModuleEntry] = {
    "crypto/sha512": {"version": "1.0", "symbols": ["New", "Sum512"]},
    "crypto/hmac": {"version": "1.0", "commit": "abc123", "symbols": ["New"]},
    "example.com/v2/aead": {
        "version": "2.0",
        "paths": ["example.com/v2/aead", "example.com/aead"],
        "symbols": ["New"],
    },
}
CATALOG = {"library": "crypto", "version": 3, "modules": MODULES}
SHA512 = {"primitive": "hash", "algorithm": "SHA-512", "operation": "hash"}
CLASSIFICATION = {
    "library": "crypto",
    "version": 3,
    "modules": {
        "crypto/sha512": {"prefixes": {"S": SHA512}, "symbols": {"New": SHA512}},
        "crypto/hmac": {
            "default": {
                "primitive": "mac",
                "algorithm": "HMAC",
                "hash": {"unknown": "selected-by-argument", "argument": 1},
            }
        },
        "example.com/v2/aead": {"default": {}},
    },
}


def symbol(name: str, *modules: str) -> Symbol:
    return Symbol(name, frozenset(modules))


def catalog(ignore_algorithms: re.Pattern[str] | None = None) -> Catalog:
    result = Catalog(ignore_algorithms=ignore_algorithms)
    result.add_symbols(CATALOG, "'crypto.json'")
    result.add_classification(CLASSIFICATION, "'crypto.classification.json'")
    return result


def hit(module: str, name: str, data: dict[str, Any] | None) -> Hit:
    classification = None if data is None else Classification.from_data(data)
    return Hit("crypto", module, name, classification)


def shown(found: Hit) -> Columns:
    return columns(found.classification, default_registry())


def test_lookup_matches_name_and_module() -> None:
    assert catalog().lookup(symbol("New", "crypto/sha512")) == [
        hit("crypto/sha512", "New", SHA512)
    ]
    assert catalog().lookup(symbol("New", "crypto/md5")) == []
    assert catalog().lookup(symbol("Missing", "crypto/sha512")) == []


def test_lookup_classifies_through_a_prefix() -> None:
    [found] = catalog().lookup(symbol("Sum512", "crypto/sha512"))
    assert found.classification == Classification.from_data(SHA512)


def test_hits_keep_facts_selected_by_arguments() -> None:
    [found] = catalog().lookup(symbol("New", "crypto/hmac"))
    assert found.classification is not None
    assert (
        found.classification.hash
        == Classification.from_data(
            {"hash": {"unknown": "selected-by-argument", "argument": 1}}
        ).hash
    )
    assert shown(found) == Columns("HMAC", "MAC", "", "")


def test_lookup_uses_alternative_paths_without_duplicates() -> None:
    expected = [hit("example.com/v2/aead", "New", {})]
    assert catalog().lookup(symbol("New", "example.com/aead")) == expected
    both = symbol("New", "example.com/aead", "example.com/v2/aead")
    assert catalog().lookup(both) == expected


def test_symbol_identity_uses_the_declaring_modules() -> None:
    loaded = catalog()
    alias = symbol("New", "example.com/aead")
    assert loaded.same_symbol(alias, symbol("New", "example.com/v2/aead"))
    assert not loaded.same_symbol(alias, symbol("New", "crypto/hmac"))
    assert not loaded.same_symbol(
        alias, symbol("New", "example.com/aead", "crypto/hmac")
    )
    assert not loaded.same_symbol(symbol("New", "x"), symbol("New", "y"))


def test_unclassified_symbols() -> None:
    plain = Catalog()
    plain.add_symbols(CATALOG, "'crypto.json'")
    assert plain.lookup(symbol("New", "crypto/sha512")) == [
        hit("crypto/sha512", "New", None)
    ]


def test_a_symbol_of_two_libraries_gives_two_hits() -> None:
    both = catalog()
    modules = {"crypto/hmac": {"version": "1.0", "symbols": ["New"]}}
    both.add_symbols({"library": "other", "version": 3, "modules": modules}, "'o'")
    assert [h.library for h in both.lookup(symbol("New", "crypto/hmac"))] == [
        "crypto",
        "other",
    ]


def test_ignored_algorithms() -> None:
    ignoring = catalog(ignore_algorithms=re.compile("^hash$|SHA", re.IGNORECASE))
    assert ignoring.ignores("SHA-512")
    assert not ignoring.ignores("HMAC")
    assert not catalog().ignores("SHA-512")
    assert not ignoring.ignores(None)
    assert not catalog(ignore_algorithms=re.compile(".*")).ignores(None)


def write(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return path


def test_add_dirs_loads_classifications_after_every_catalog(tmp_path: Path) -> None:
    builtin, extra = tmp_path / "builtin", tmp_path / "extra"
    write(builtin / "crypto.json", CATALOG)
    write(builtin / "crypto.classification.json", CLASSIFICATION)
    modules = {"crypto/sha512": {"version": "1.0", "symbols": ["Sum384"]}}
    write(extra / "more.json", {"library": "crypto", "version": 3, "modules": modules})
    loaded = Catalog()
    loaded.add_dirs([builtin, extra, tmp_path / "missing"])
    [found] = loaded.lookup(symbol("Sum384", "crypto/sha512"))
    assert shown(found) == Columns("SHA-512", "hash", "hash", "")


def test_add_dirs_matches_suffixes_exactly(tmp_path: Path) -> None:
    write(tmp_path / "crypto.json", CATALOG)
    write(tmp_path / "x.classification.JSON", CLASSIFICATION)
    loaded = Catalog()
    loaded.add_dirs([tmp_path])
    [found] = loaded.lookup(symbol("Sum512", "crypto/sha512"))
    assert found.classification is None


def test_add_dirs_checks_schemas_except_in_prevalidated_directories(
    tmp_path: Path,
) -> None:
    # The schemas reject unknown keys, which loading itself ignores.
    shipped, extra = tmp_path / "shipped", tmp_path / "extra"
    write(shipped / "crypto.json", {**CATALOG, "x": 1})
    write(shipped / "crypto.classification.json", {**CLASSIFICATION, "x": 1})
    Catalog().add_dirs([shipped], prevalidated=[shipped])
    with pytest.raises(CatalogError, match="unknown key 'x'"):
        Catalog().add_dirs([shipped])
    write(extra / "more.json", {"library": "more", "version": 3, "modules": {}, "x": 1})
    with pytest.raises(CatalogError, match="more.json"):
        Catalog().add_dirs([shipped, extra], prevalidated=[shipped])


def test_dump_catalog_validates_and_round_trips() -> None:
    text = dump_catalog("crypto", MODULES)
    data = json.loads(text)
    validate("catalog", data, "'x'")
    assert data == {
        "library": "crypto",
        "version": 3,
        "modules": {name: MODULES[name] for name in sorted(MODULES)},
    }
    assert text.startswith('{\n    "library": "crypto",')


def test_dump_catalog_sorts_symbols_and_drops_duplicates() -> None:
    text = dump_catalog("x", {"m": {"version": "1.0", "symbols": ["b", "a", "b"]}})
    assert json.loads(text)["modules"] == {
        "m": {"version": "1.0", "symbols": ["a", "b"]}
    }


def error(add: Callable[[Any, str], None], data: object) -> str:
    with pytest.raises(CatalogError) as e:
        add(data, "'f.json'")
    return str(e.value)


def test_invalid_catalogs_are_rejected() -> None:
    assert error(Catalog().add_symbols, {**CATALOG, "version": 2}) == (
        "'f.json': version: must be 3"
    )
    assert error(Catalog().add_symbols, {"library": "x", "version": 3}) == (
        "'f.json': missing 'modules'"
    )


def classification_error(modules: dict[str, Any], library: str = "crypto") -> str:
    loaded = Catalog()
    loaded.add_symbols(CATALOG, "'crypto.json'")
    data = {"library": library, "version": 3, "modules": modules}
    return error(loaded.add_classification, data)


def test_invalid_classifications_are_rejected() -> None:
    bad = {"crypto/sha512": {"default": {"mode": "xyz"}}}
    assert classification_error(bad).startswith(
        "'f.json': modules.crypto/sha512.default.mode: must be one of: cbc,"
    )
    bad = {"crypto/sha512": {"symbols": {"New": {"algorithm": "XYZ"}}}}
    assert classification_error(bad) == (
        "'f.json': modules.crypto/sha512.symbols.New.algorithm: unknown algorithm 'XYZ'"
    )


def test_classification_of_a_library_without_catalog() -> None:
    assert classification_error({"m": {"default": {}}}, library="other") == (
        "'f.json': no catalog for library 'other'"
    )


def test_classification_of_an_undeclared_module() -> None:
    assert classification_error({"crypto/md5": {"default": {}}}) == (
        "'f.json': modules.crypto/md5: no catalog declares this module for "
        "library 'crypto'"
    )


@pytest.mark.parametrize(
    ("first", "second", "where"),
    [
        ({"default": {}}, {"default": {}}, "default"),
        ({"prefixes": {"S": {}}}, {"prefixes": {"S": {}}}, "prefixes.S"),
        ({"symbols": {"New": {}}}, {"symbols": {"New": {}}}, "symbols.New"),
    ],
)
def test_rules_classified_by_two_files(
    first: dict[str, Any], second: dict[str, Any], where: str
) -> None:
    loaded = Catalog()
    loaded.add_symbols(CATALOG, "'crypto.json'")
    data = {"library": "crypto", "version": 3, "modules": {"crypto/sha512": first}}
    loaded.add_classification(data, "'a.json'")
    data["modules"] = {"crypto/sha512": second}
    assert error(loaded.add_classification, data) == (
        f"'f.json': modules.crypto/sha512.{where}: also classified in 'a.json'"
    )


def test_two_files_can_classify_different_rules_of_a_module() -> None:
    loaded = Catalog()
    loaded.add_symbols(CATALOG, "'crypto.json'")
    for modules in (
        {"crypto/sha512": {"symbols": {"New": SHA512}}},
        {"crypto/sha512": {"default": {}}},
    ):
        data = {"library": "crypto", "version": 3, "modules": modules}
        loaded.add_classification(data, "'x.json'")
    assert shown(loaded.lookup(symbol("New", "crypto/sha512"))[0]).algorithm == (
        "SHA-512"
    )
    assert shown(loaded.lookup(symbol("Sum512", "crypto/sha512"))[0]).type == (
        "library"
    )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"library": ', "invalid JSON: Expecting value (line 1, column 13)"),
        (b"\xff", "not valid UTF-8: "),
    ],
)
def test_unreadable_catalog_files_are_rejected(
    tmp_path: Path, text: str | bytes, message: str
) -> None:
    path = tmp_path / "bad.json"
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    with pytest.raises(CatalogError) as e:
        Catalog().add_symbols_file(path)
    assert str(e.value).startswith(f"'{path}': {message}")


def test_unreadable_catalog_file_is_rejected(tmp_path: Path) -> None:
    path = write(tmp_path / "bad.json", CATALOG)
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        with pytest.raises(CatalogError, match=re.escape(f"'{path}': ")):
            Catalog().add_symbols_file(path)
    finally:
        path.chmod(0o644)


def test_catalog_file_that_is_a_directory_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.mkdir()
    with pytest.raises(CatalogError, match=re.escape(f"'{path}': ")):
        Catalog().add_symbols_file(path)


def test_classification_file_errors_name_the_file(tmp_path: Path) -> None:
    loaded = Catalog()
    loaded.add_symbols(CATALOG, "'crypto.json'")
    path = write(tmp_path / "c.classification.json", {"library": "crypto"})
    with pytest.raises(CatalogError) as e:
        loaded.add_classification_file(path)
    assert str(e.value) == f"'{path}': missing 'version'"


def test_a_symbol_with_several_classifications_has_one_hit_each() -> None:
    result = Catalog()
    result.add_symbols(CATALOG, "'crypto.json'")
    suite = [
        {"primitive": "signature", "algorithm": "RSA"},
        {"primitive": "stream-cipher", "algorithm": "RC4"},
        {"primitive": "hash", "algorithm": "SHA-1"},
    ]
    modules = {"crypto/sha512": {"symbols": {"Sum512": suite}}}
    result.add_classification(
        {"library": "crypto", "version": 3, "modules": modules}, "'c.json'"
    )
    hits = result.lookup(symbol("Sum512", "crypto/sha512"))
    assert [shown(h).algorithm for h in hits] == ["RSA", "RC4", "SHA-1"]
    assert {(h.module, h.symbol) for h in hits} == {("crypto/sha512", "Sum512")}
