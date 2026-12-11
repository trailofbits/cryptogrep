import json
import re
from typing import Any

import pytest

from cryptogrep.catalog import Catalog, CatalogError, ModuleEntry, dump_catalog
from cryptogrep.model import Symbol, TypeRef

TYPE = 'must be a type: {"module": "<module>", "name": "<name>"}'
RESULTS = "must be a list of result types, null where unknown, with at least one type"


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def symbol(name: str, *modules: str) -> Symbol:
    return Symbol(name, frozenset(modules))


def module(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "library": "x",
        "version": 3,
        "modules": {"m": {"version": "1", "symbols": ["f", "T"], **entry}},
    }


@pytest.mark.parametrize(
    "entry, message",
    [
        (
            {"types": []},
            "modules.m.types: must be a non-empty object of types and their base types",
        ),
        (
            {"types": {"T": {}}},
            "modules.m.types.T: must be a list of distinct base types",
        ),
        ({"types": {"T": ["U"]}}, f"modules.m.types.T.0: {TYPE}"),
        ({"types": {"T": [{"module": "m"}]}}, "modules.m.types.T.0: missing 'name'"),
        (
            {"types": {"T": [{"module": "m", "name": "U", "x": 1}]}},
            "modules.m.types.T.0: unknown key 'x'",
        ),
        (
            {"returns": []},
            "modules.m.returns: must be a non-empty object of functions and "
            "their result types",
        ),
        ({"returns": {"f": []}}, f"modules.m.returns.f: {RESULTS}"),
        ({"returns": {"f": [None]}}, f"modules.m.returns.f: {RESULTS}"),
        ({"returns": {"f": [1]}}, f"modules.m.returns.f: {RESULTS}"),
        (
            {"fields": {}},
            "modules.m.fields: must be a non-empty object of fields and their types",
        ),
        ({"fields": {"f": 1}}, f"modules.m.fields.f: {TYPE}"),
        ({"types": {"g": []}}, "modules.m.types.g: not a symbol of this module"),
        (
            {"returns": {"g": [ref("m", "T")]}},
            "modules.m.returns.g: not a symbol of this module",
        ),
    ],
)
def test_invalid_type_information_is_rejected(
    entry: dict[str, Any], message: str
) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"


CATALOG: dict[str, Any] = {
    "library": "crypto",
    "version": 3,
    "modules": {
        "crypto/aes": {
            "version": "go1",
            "symbols": ["NewCipher"],
            "returns": {"NewCipher": [ref("crypto/cipher", "Block"), None]},
        },
        "crypto/cipher": {
            "version": "go1",
            "paths": ["crypto/cipher", "example.com/cipher"],
            "symbols": ["AEAD", "Block", "Block.Encrypt", "StreamReader.S"],
            "types": {"Block": [], "AEAD": [ref("crypto/cipher", "Block")]},
            "fields": {
                "StreamReader.S": ref("crypto/cipher", "Stream"),
                "StreamReader.R": ref("io", "Reader"),
            },
        },
    },
}


def test_type_information() -> None:
    catalog = Catalog()
    catalog.add_symbols(CATALOG, "test")
    block = symbol("Block", "crypto/cipher", "example.com/cipher")
    assert catalog.returns(symbol("NewCipher", "crypto/aes")) == (block, None)
    assert catalog.returns(symbol("NewCipher", "crypto/des")) == ()
    assert catalog.is_type(symbol("AEAD", "example.com/cipher"))
    assert not catalog.is_type(symbol("Block.Encrypt", "crypto/cipher"))
    assert catalog.bases(symbol("AEAD", "crypto/cipher")) == [block]
    assert catalog.field_type(symbol("StreamReader.S", "crypto/cipher")) == symbol(
        "Stream", "crypto/cipher", "example.com/cipher"
    )
    # A module no catalog describes is its own path.
    assert catalog.field_type(symbol("StreamReader.R", "crypto/cipher")) == symbol(
        "Reader", "io"
    )
    assert catalog.declares(symbol("Block.Encrypt", "example.com/cipher"))
    assert not catalog.declares(symbol("StreamReader.R", "crypto/cipher"))


def test_fields_need_not_be_symbols() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"fields": {"T.hidden": ref("m", "T")}}), "test")
    assert catalog.field_type(symbol("T.hidden", "m")) == symbol("T", "m")


def test_type_information_ignores_ignored_algorithms() -> None:
    catalog = Catalog(ignore_algorithms=re.compile("unclassified"))
    catalog.add_symbols(CATALOG, "test")
    assert catalog.lookup(symbol("Block.Encrypt", "crypto/cipher")) == []
    assert catalog.declares(symbol("Block.Encrypt", "crypto/cipher"))
    assert catalog.is_type(symbol("Block", "crypto/cipher"))


def test_the_fingerprint_covers_what_plugins_read() -> None:
    def fingerprint(
        data: dict[str, Any], ignore: str | None = None, classify: bool = False
    ) -> str:
        catalog = Catalog(ignore_algorithms=re.compile(ignore) if ignore else None)
        catalog.add_symbols(data, "test")
        if classify:
            modules = {
                "crypto/aes": {"version": "go1", "default": {"algorithm": "AES"}}
            }
            catalog.add_classification(
                {"library": "crypto", "version": 3, "modules": modules}, "test"
            )
        return catalog.fingerprint

    def changed(**aes: object) -> dict[str, Any]:
        modules = CATALOG["modules"]
        return {
            **CATALOG,
            "modules": {**modules, "crypto/aes": {**modules["crypto/aes"], **aes}},
        }

    base = fingerprint(CATALOG)
    assert (
        base
        == fingerprint(CATALOG, ignore="AES")
        == fingerprint(CATALOG, classify=True)
        # The version a catalog was built from is not read by plugins.
        == fingerprint(changed(version="go2", commit="abc"))
    )
    assert base != fingerprint({**CATALOG, "library": "other"})
    assert base != fingerprint(changed(symbols=["NewCipher", "X"]))
    assert base != fingerprint(changed(returns={"NewCipher": [ref("m", "T")]}))
    assert base != fingerprint(changed(paths=["crypto/aes", "x/aes"]))
    assert Catalog().fingerprint != base


def test_dump_catalog_writes_type_information() -> None:
    modules: dict[str, ModuleEntry] = {
        "crypto/cipher": {
            "version": "go1",
            "symbols": ["NewGCM", "Block", "AEAD", "R.S"],
            "types": {"Block": [], "AEAD": [TypeRef("crypto/cipher", "Block")]},
            "returns": {"NewGCM": [TypeRef("crypto/cipher", "AEAD"), None]},
            "fields": {"R.S": TypeRef("crypto/cipher", "Stream")},
        }
    }
    text = dump_catalog("crypto", modules)
    entry = json.loads(text)["modules"]["crypto/cipher"]
    assert entry == {
        "version": "go1",
        "symbols": ["AEAD", "Block", "NewGCM", "R.S"],
        "types": {"AEAD": [ref("crypto/cipher", "Block")], "Block": []},
        "returns": {"NewGCM": [ref("crypto/cipher", "AEAD"), None]},
        "fields": {"R.S": ref("crypto/cipher", "Stream")},
    }
    assert list(entry) == ["version", "symbols", "types", "returns", "fields"]
    catalog = Catalog()
    catalog.add_symbols(json.loads(text), "test")
    assert catalog.bases(symbol("AEAD", "crypto/cipher")) == [
        symbol("Block", "crypto/cipher")
    ]
