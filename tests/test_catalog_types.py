import json
import re
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog, CatalogError, ModuleEntry, dump_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile, Symbol, TypeRef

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
        ({"fields": {"f": 1}}, "modules.m.fields.f: must be a type or null"),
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
                "crypto/aes": {
                    "version": "go1",
                    "default": {"primitive": "block-cipher", "algorithm": "AES"},
                }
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


PKG = "example.com/pkg"
ARGUMENT_RETURNS: dict[str, Any] = {
    "library": "pkg",
    "version": 3,
    "modules": {
        PKG: {
            "version": "1",
            "symbols": ["New", "ModeX", "ModeY", "X", "X.Method", "D", "D.Other"],
            "types": {"X": [], "D": []},
            "returns": {"New": [ref(PKG, "D"), None]},
            "argument_returns": {
                "New": {
                    "argument": 2,
                    "constants": {"ModeX": [ref(PKG, "X"), None]},
                    "strings": {"x": [ref(PKG, "X"), None]},
                    "integers": {"7": [ref(PKG, "X"), None]},
                }
            },
        }
    },
}


def test_returns_by_argument_value() -> None:
    catalog = Catalog()
    catalog.add_symbols(ARGUMENT_RETURNS, "test")
    new = symbol("New", PKG)
    x, d = symbol("X", PKG), symbol("D", PKG)
    assert catalog.returns(new) == (d, None)
    assert catalog.returns(new, [None, symbol("ModeX", PKG)]) == (x, None)
    assert catalog.returns(new, [None, symbol("ModeY", PKG)]) == (d, None)
    assert catalog.returns(new, [None, symbol("ModeX", "other")]) == (d, None)
    assert catalog.returns(new, ["k", "x"]) == (x, None)
    assert catalog.returns(new, ["k", "X"]) == (x, None)
    assert catalog.returns(new, ["k", 7]) == (x, None)
    assert catalog.returns(new, ["x"]) == (d, None)
    assert catalog.returns(symbol("D.Other", PKG), [None, "x"]) == ()


@pytest.mark.parametrize(
    ("table", "message"),
    [
        (
            {"Nope": {"argument": 1, "strings": {"a": [ref(PKG, "X")]}}},
            f"modules.{PKG}.argument_returns.Nope: not a symbol of this module",
        ),
        (
            {"New": {"argument": 1, "constants": {"Nope": [ref(PKG, "X")]}}},
            f"modules.{PKG}.argument_returns.New.constants.Nope: "
            "not a symbol of this module",
        ),
    ],
)
def test_argument_returns_checks(table: dict[str, Any], message: str) -> None:
    data = json.loads(json.dumps(ARGUMENT_RETURNS))
    data["modules"][PKG]["argument_returns"] = table
    with pytest.raises(CatalogError) as e:
        Catalog().add_symbols(data, "'f.json'")
    assert str(e.value) == f"'f.json': {message}"


ARGUMENT_RETURNS_ERROR = (
    'must be an object of {"argument": <n>, "strings" / "integers" / "constants": '
    '{<value>: [<type>, …]}} or {"argument": <n>, "named_type": true}'
)


@pytest.mark.parametrize(
    "table",
    [
        [],
        {"New": {"argument": 0, "strings": {"a": [ref(PKG, "X")]}}},
        {"New": {"argument": 1}},
        {"New": {"argument": 1, "integers": {"ten": [ref(PKG, "X")]}}},
        {"New": {"argument": 1, "strings": {"a": []}}},
        {"New": {"argument": 1, "named_type": False}},
        {"New": {"argument": 1, "named_type": True, "strings": {"a": [ref(PKG, "X")]}}},
    ],
)
def test_argument_returns_schema(table: object) -> None:
    data = json.loads(json.dumps(ARGUMENT_RETURNS))
    data["modules"][PKG]["argument_returns"] = table
    with pytest.raises(CatalogError) as e:
        Catalog().add_symbols(data, "'f.json'")
    assert str(e.value).startswith(f"'f.json': modules.{PKG}.argument_returns")
    assert str(e.value).endswith(ARGUMENT_RETURNS_ERROR)


def test_argument_returns_need_the_argument() -> None:
    data = json.loads(json.dumps(ARGUMENT_RETURNS))
    data["modules"][PKG]["argument_returns"] = {"New": {"strings": {"a": []}}}
    with pytest.raises(CatalogError) as e:
        Catalog().add_symbols(data, "'f.json'")
    assert str(e.value) == (
        f"'f.json': modules.{PKG}.argument_returns.New: missing 'argument'"
    )


def test_the_fingerprint_covers_argument_returns() -> None:
    def fingerprint(data: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(data, "test")
        return catalog.fingerprint

    changed = json.loads(json.dumps(ARGUMENT_RETURNS))
    changed["modules"][PKG]["argument_returns"]["New"]["argument"] = 3
    assert fingerprint(ARGUMENT_RETURNS) != fingerprint(changed)


def test_dump_catalog_keeps_argument_returns() -> None:
    entry = ARGUMENT_RETURNS["modules"][PKG]
    modules: dict[str, ModuleEntry] = {
        PKG: {
            "version": "1",
            "symbols": entry["symbols"],
            "argument_returns": {
                "New": {
                    "argument": 2,
                    "constants": {"ModeX": [TypeRef(PKG, "X"), None]},
                }
            },
        }
    }
    dumped = json.loads(dump_catalog("pkg", modules))["modules"][PKG]
    assert dumped["argument_returns"] == {
        "New": {
            "argument": 2,
            "constants": {"ModeX": [ref(PKG, "X"), None]},
        }
    }


NAMED_TYPE: dict[str, Any] = {
    "library": "jdk",
    "version": 3,
    "modules": {
        "java.security": {
            "version": "1",
            "symbols": ["KeyFactory", "KeyFactory.getKeySpec", "KeyFactory.ALG"],
            "types": {"KeyFactory": []},
            "argument_returns": {
                "KeyFactory.getKeySpec": {"argument": 2, "named_type": True}
            },
        },
        "java.security.spec": {
            "version": "1",
            "symbols": ["RSAPublicKeySpec"],
            "types": {"RSAPublicKeySpec": []},
        },
    },
}


def test_named_type_result() -> None:
    catalog = Catalog()
    catalog.add_symbols(NAMED_TYPE, "test")
    get_key_spec = symbol("KeyFactory.getKeySpec", "java.security")
    spec = symbol("RSAPublicKeySpec", "java.security.spec")
    assert catalog.returns(get_key_spec, [None, spec]) == (spec,)
    # A symbol that is not a type, or a literal, names no type.
    assert (
        catalog.returns(get_key_spec, [None, symbol("KeyFactory.ALG", "java.security")])
        == ()
    )
    assert catalog.returns(get_key_spec, [None, "RSAPublicKeySpec"]) == ()
    assert catalog.returns(get_key_spec, [spec]) == ()


def test_the_fingerprint_covers_named_type() -> None:
    def fingerprint(data: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(data, "test")
        return catalog.fingerprint

    changed = json.loads(json.dumps(NAMED_TYPE))
    module = changed["modules"]["java.security"]
    module["argument_returns"]["KeyFactory.getKeySpec"]["argument"] = 1
    assert fingerprint(NAMED_TYPE) != fingerprint(changed)


def test_dump_catalog_keeps_named_type() -> None:
    modules: dict[str, ModuleEntry] = {
        "m": {
            "version": "1",
            "symbols": ["get"],
            "argument_returns": {"get": {"argument": 2, "named_type": True}},
        }
    }
    dumped = json.loads(dump_catalog("pkg", modules))["modules"]["m"]
    assert dumped["argument_returns"] == {"get": {"argument": 2, "named_type": True}}


def test_go_calls_take_result_types_by_argument_value(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        "package main\n"
        f'import "{PKG}"\n'
        "func f(k []byte) {\n"
        "  x, _ := pkg.New(k, pkg.ModeX)\n"
        "  x.Method()\n"
        '  y, _ := pkg.New(k, "x")\n'
        "  y.Method()\n"
        "  d, _ := pkg.New(k, pkg.ModeY)\n"
        "  d.Other()\n"
        "}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(ARGUMENT_RETURNS, "test")
    sites = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [s.text for s in sites.sites if "." in s.target.name] == [
        "x.Method",
        "y.Method",
        "d.Other",
    ]


PARAMETERS = "must be a non-empty list of distinct parameter names"


@pytest.mark.parametrize(
    "entry, message",
    [
        (
            {"parameters": {}},
            "modules.m.parameters: must be a non-empty object of functions and "
            "their parameter names",
        ),
        ({"parameters": {"f": []}}, f"modules.m.parameters.f: {PARAMETERS}"),
        ({"parameters": {"f": ["a", "a"]}}, f"modules.m.parameters.f: {PARAMETERS}"),
        ({"parameters": {"f": [""]}}, f"modules.m.parameters.f.0: {PARAMETERS}"),
        ({"parameters": {"f": [1]}}, f"modules.m.parameters.f.0: {PARAMETERS}"),
        (
            {"parameters": {"g": ["a"]}},
            "modules.m.parameters.g: not a symbol of this module",
        ),
    ],
)
def test_invalid_parameters_are_rejected(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"


def test_positional_parameters_may_repeat() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"parameters": {"f": ["_", "_", "using"]}}), "x")
    assert catalog.parameters(symbol("f", "m")) == ("_", "_", "using")


def test_parameters() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"parameters": {"f": ["key", "msg"], "T": ["x"]}}), "x")
    assert catalog.parameters(symbol("f", "m")) == ("key", "msg")
    assert catalog.parameters(symbol("T", "m", "other")) == ("x",)
    assert catalog.parameters(symbol("g", "m")) == ()


def test_the_fingerprint_covers_parameters() -> None:
    def fingerprint(entry: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(module(entry), "x")
        return catalog.fingerprint

    assert fingerprint({"parameters": {"f": ["a"]}}) != fingerprint({})
    assert fingerprint({"parameters": {"f": ["a"]}}) != fingerprint(
        {"parameters": {"f": ["b"]}}
    )


def test_dump_catalog_sorts_parameters() -> None:
    modules: dict[str, ModuleEntry] = {
        "m": {
            "version": "1",
            "symbols": ["f", "T"],
            "parameters": {"f": ["key", "msg"], "T": ["x"]},
        }
    }
    dumped = json.loads(dump_catalog("x", modules))["modules"]["m"]
    assert list(dumped["parameters"].items()) == [("T", ["x"]), ("f", ["key", "msg"])]


PARAMETER_TYPES = "must be an object of positions (1, 2, …) and types"


@pytest.mark.parametrize(
    "entry, message",
    [
        (
            {"parameter_types": {}},
            "modules.m.parameter_types: must be a non-empty object of functions and "
            "the types of their object parameters by position",
        ),
        (
            {"parameter_types": {"f": []}},
            f"modules.m.parameter_types.f: {PARAMETER_TYPES}",
        ),
        (
            {"parameter_types": {"f": {"0": ref("m", "T")}}},
            f"modules.m.parameter_types.f: {PARAMETER_TYPES}",
        ),
        (
            {"parameter_types": {"f": {"x": ref("m", "T")}}},
            f"modules.m.parameter_types.f: {PARAMETER_TYPES}",
        ),
        (
            {"parameter_types": {"f": {"1": "T"}}},
            f"modules.m.parameter_types.f.1: {TYPE}",
        ),
        (
            {"parameter_types": {"g": {"1": ref("m", "T")}}},
            "modules.m.parameter_types.g: not a symbol of this module",
        ),
    ],
)
def test_invalid_parameter_types_are_rejected(
    entry: dict[str, Any], message: str
) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"


def test_parameter_type_query() -> None:
    catalog = Catalog()
    catalog.add_symbols(
        module({"types": {"T": []}, "parameter_types": {"f": {"1": ref("m", "T")}}}),
        "x",
    )
    assert catalog.parameter_type(symbol("f", "m"), 1) == symbol("T", "m")
    assert catalog.parameter_type(symbol("f", "m"), 2) is None
    assert catalog.parameter_type(symbol("g", "m"), 1) is None


def test_the_fingerprint_covers_parameter_types() -> None:
    def fingerprint(entry: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(module(entry), "x")
        return catalog.fingerprint

    assert fingerprint({"parameter_types": {"f": {"1": ref("m", "T")}}}) != fingerprint(
        {}
    )


def test_dump_catalog_writes_parameter_types() -> None:
    modules: dict[str, ModuleEntry] = {
        "m": {
            "version": "1",
            "symbols": ["f", "T"],
            "parameter_types": {
                "f": {2: TypeRef("m", "T"), 1: TypeRef("m", "T")},
                "T": {1: TypeRef("m", "T")},
            },
        }
    }
    dumped = json.loads(dump_catalog("x", modules))["modules"]["m"]
    assert dumped["parameter_types"] == {
        "T": {"1": ref("m", "T")},
        "f": {"1": ref("m", "T"), "2": ref("m", "T")},
    }
    assert list(dumped["parameter_types"]["f"]) == ["1", "2"]
    catalog = Catalog()
    catalog.add_symbols(json.loads(dump_catalog("x", modules)), "x")


VALUES = "must be a non-empty object of constants and their string or integer values"


@pytest.mark.parametrize(
    "entry, message",
    [
        ({"values": {}}, f"modules.m.values: {VALUES}"),
        ({"values": {"f": 1.5}}, f"modules.m.values.f: {VALUES}"),
        ({"values": {"f": ["AES"]}}, f"modules.m.values.f: {VALUES}"),
        ({"values": {"f": True}}, f"modules.m.values.f: {VALUES}"),
        ({"values": {"g": "AES"}}, "modules.m.values.g: not a symbol of this module"),
    ],
)
def test_invalid_values_are_rejected(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"


def test_value_of_constant() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"values": {"f": "AES", "T": 1}}), "x")
    assert catalog.value(symbol("f", "m")) == "AES"
    assert catalog.value(symbol("T", "m")) == 1
    assert catalog.value(symbol("g", "m")) is None
    assert catalog.value(symbol("f", "other")) is None


def test_value_through_paths() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"paths": ["m", "n"], "values": {"f": "AES"}}), "x")
    assert catalog.value(symbol("f", "m")) == "AES"
    assert catalog.value(symbol("f", "n")) == "AES"


def test_the_fingerprint_covers_values() -> None:
    def fingerprint(entry: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(module(entry), "x")
        return catalog.fingerprint

    assert fingerprint({"values": {"f": "AES"}}) != fingerprint({})
    assert fingerprint({"values": {"f": "AES"}}) != fingerprint(
        {"values": {"f": "DES"}}
    )


def test_dump_catalog_writes_values() -> None:
    modules: dict[str, ModuleEntry] = {
        "m": {"version": "1", "symbols": ["f", "T"], "values": {"f": "AES", "T": 1}}
    }
    dumped = json.loads(dump_catalog("x", modules))["modules"]["m"]
    assert dumped["values"] == {"T": 1, "f": "AES"}
    assert list(dumped["values"]) == ["T", "f"]
    Catalog().add_symbols(json.loads(dump_catalog("x", modules)), "x")


VARARGS = (
    "must be a non-empty object of methods and the positions (1, 2, …) of their "
    "variable-length parameters"
)


@pytest.mark.parametrize(
    "entry, message",
    [
        ({"varargs": {}}, f"modules.m.varargs: {VARARGS}"),
        ({"varargs": {"f": 0}}, f"modules.m.varargs.f: {VARARGS}"),
        ({"varargs": {"f": "1"}}, f"modules.m.varargs.f: {VARARGS}"),
        ({"varargs": {"g": 1}}, "modules.m.varargs.g: not a symbol of this module"),
    ],
)
def test_invalid_varargs_are_rejected(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"


def test_varargs_query() -> None:
    catalog = Catalog()
    catalog.add_symbols(module({"paths": ["m", "n"], "varargs": {"f": 2}}), "x")
    assert catalog.varargs(symbol("f", "n")) == 2
    assert catalog.varargs(symbol("T", "m")) is None


def test_the_fingerprint_covers_varargs() -> None:
    def fingerprint(entry: dict[str, Any]) -> str:
        catalog = Catalog()
        catalog.add_symbols(module(entry), "x")
        return catalog.fingerprint

    assert fingerprint({"varargs": {"f": 1}}) != fingerprint({})


def test_dump_catalog_writes_varargs() -> None:
    modules: dict[str, ModuleEntry] = {
        "m": {"version": "1", "symbols": ["f", "T"], "varargs": {"f": 1, "T": 2}}
    }
    dumped = json.loads(dump_catalog("x", modules))["modules"]["m"]
    assert list(dumped["varargs"].items()) == [("T", 2), ("f", 1)]
    Catalog().add_symbols(json.loads(dump_catalog("x", modules)), "x")


def test_field_identity_is_independent_of_type_and_affects_cache() -> None:
    method = Catalog()
    method.add_symbols(module({}), "method")
    field = Catalog()
    field.add_symbols(module({"fields": {"f": None}}), "field")
    member = symbol("f", "m")
    assert method.field_type(member) is field.field_type(member) is None
    assert field.is_field(member)
    assert not method.is_field(member)
    assert field.fingerprint != method.fingerprint
