"""Argument rules in classification files: load-time checks and resolution."""

import time
from typing import Any

import pytest

from cryptogrep.catalog import Catalog, CatalogError
from cryptogrep.classification import Facts
from cryptogrep.model import Symbol

SYMBOLS = [
    "Get",
    "Generate",
    "Encrypt",
    "Pad",
    "PAD_PKCS1",
    "PAD_OAEP",
]
OTHER_MODULE_SYMBOLS = ["Other"]


def unknown(argument: int) -> dict[str, Any]:
    return {"unknown": "selected-by-argument", "argument": argument}


def catalog_with(
    symbols: dict[str, Any], tables: dict[str, Any] | None = None
) -> Catalog:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "m": {"version": "1", "symbols": SYMBOLS},
                "n": {"version": "1", "symbols": OTHER_MODULE_SYMBOLS},
            },
        },
        "'lib.json'",
    )
    data: dict[str, Any] = {
        "library": "lib",
        "version": 3,
        "modules": {"m": {"symbols": symbols}},
    }
    if tables is not None:
        data["tables"] = tables
    catalog.add_classification(data, "'f.json'")
    return catalog


def error(symbols: dict[str, Any], tables: dict[str, Any] | None = None) -> str:
    with pytest.raises(CatalogError) as e:
        catalog_with(symbols, tables)
    return str(e.value)


CIPHER = {
    "primitive": ["aead", "block-cipher"],
    "algorithm": unknown(1),
    "key_bits": unknown(1),
    "mode": unknown(1),
}


def test_valid_rules_load() -> None:
    catalog_with(
        {
            "Get": {**CIPHER, "arguments": {"1": {"table": "ciphers"}}},
            "Generate": {
                "algorithm": "RSA",
                "key_bits": unknown(2),
                "arguments": {"2": {"integer": "key_bits"}},
            },
            "Encrypt": {
                "algorithm": unknown(5),
                "padding": unknown(5),
                "operation": "encrypt",
                "arguments": {
                    "5": {
                        "constants": {
                            "PAD_PKCS1": {
                                "algorithm": "RSAES-PKCS1",
                                "padding": "pkcs1v15",
                            },
                            "Other": {"algorithm": "RSA", "padding": "none"},
                        }
                    }
                },
            },
        },
        tables={
            "ciphers": {
                "case": "insensitive",
                "strings": {
                    "aes-128-gcm": {
                        "primitive": "aead",
                        "algorithm": "AES",
                        "key_bits": 128,
                        "mode": "gcm",
                    },
                    "des-ede3-cbc": {
                        "primitive": "block-cipher",
                        "algorithm": "3DES",
                        "key_bits": 168,
                        "mode": "cbc",
                    },
                },
            }
        },
    )


def test_a_position_that_selects_no_fact() -> None:
    assert error(
        {"Generate": {"algorithm": "RSA", "arguments": {"2": {"integer": "key_bits"}}}}
    ) == (
        "'f.json': modules.m.symbols.Generate.arguments.2: "
        "argument 2 selects no fact of this classification"
    )


def test_a_missing_table() -> None:
    assert error({"Get": {**CIPHER, "arguments": {"1": {"table": "nope"}}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.table: "
        "no table 'nope' in this file"
    )


def test_a_value_giving_a_fact_its_position_does_not_select() -> None:
    rule = {"strings": {"x": {"algorithm": "AES", "padding": "none"}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.strings.x: "
        "'padding' is not selected by argument 1 of modules.m.symbols.Get"
    )


def test_a_value_may_not_set_the_asset_type() -> None:
    rule = {"strings": {"x": {"asset_type": "protocol"}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.strings.x: "
        "'asset_type' is not selected by argument 1 of modules.m.symbols.Get"
    )


def test_narrowing_outside_the_set() -> None:
    rule = {"strings": {"x": {"primitive": "stream-cipher", "algorithm": "RC4"}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.strings.x.primitive: "
        "'stream-cipher' is not one of the values of modules.m.symbols.Get"
    )


def test_a_constant_that_is_not_a_symbol_of_the_library() -> None:
    rule = {"constants": {"NOPE": {"algorithm": "AES"}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.constants.NOPE: "
        "not a symbol of library 'lib'"
    )


def test_integer_for_a_fact_its_position_does_not_select() -> None:
    entry = {"algorithm": unknown(1), "arguments": {"1": {"integer": "key_bits"}}}
    assert error({"Get": entry}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.integer: "
        "'key_bits' is not selected by argument 1 of modules.m.symbols.Get"
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            {"algorithm": "SHA2-256"},
            "algorithm: unknown algorithm 'SHA2-256'",
        ),
        (
            {"algorithm": "AES", "key_bits": 168},
            "key_bits: 168 is not a key length of 'AES'",
        ),
        (
            {"algorithm": "RC4", "primitive": "aead"},
            "primitive: 'aead' is not a primitive of 'RC4'",
        ),
    ],
)
def test_a_merged_value_that_fails_a_check(
    value: dict[str, Any], expected: str
) -> None:
    assert error(
        {"Get": {**CIPHER, "arguments": {"1": {"table": "t"}}}},
        tables={"t": {"strings": {"x": value}}},
    ) == (f"'f.json': tables.t.strings.x.{expected}")


def test_a_replacement_list_is_checked() -> None:
    rule = {"strings": {"x": [{"algorithm": "AES"}, {"algorithm": "Nope"}]}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.strings.x.1.algorithm: "
        "unknown algorithm 'Nope'"
    )


def test_integer_for_a_fact_other_than_key_bits() -> None:
    # The schema rejects it too; the check covers files that skip the schema.
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"version": "1", "symbols": SYMBOLS}},
        },
        "'lib.json'",
    )
    entry = {
        "algorithm": "ECDSA",
        "curve": unknown(1),
        "arguments": {"1": {"integer": {"fact": "curve", "unit": "bits"}}},
    }
    data = {
        "library": "lib",
        "version": 3,
        "modules": {"m": {"symbols": {"Get": entry}}},
    }
    with pytest.raises(CatalogError) as e:
        catalog.add_classification(data, "'f.json'", check_schema=False)
    assert str(e.value) == (
        "'f.json': modules.m.symbols.Get.arguments.1.integer: "
        "'curve' cannot be read from an integer"
    )


def large_table_files() -> tuple[dict[str, Any], dict[str, Any]]:
    """A catalog of 20 functions whose argument 1 uses a 1,000-entry table."""
    names = [f"F{index}" for index in range(20)]
    symbols = {
        "library": "lib",
        "version": 3,
        "modules": {"m": {"version": "1", "symbols": names}},
    }
    strings = {
        f"aes-{index}": {
            "primitive": "aead",
            "algorithm": "AES",
            "key_bits": 128,
            "mode": "gcm",
        }
        for index in range(1000)
    }
    classification = {
        "library": "lib",
        "version": 3,
        "tables": {"ciphers": {"case": "insensitive", "strings": strings}},
        "modules": {
            "m": {
                "symbols": {
                    name: {**CIPHER, "arguments": {"1": {"table": "ciphers"}}}
                    for name in names
                }
            }
        },
    }
    return symbols, classification


@pytest.mark.slow
def test_large_tables_load_quickly_when_prevalidated() -> None:
    symbols, classification = large_table_files()
    start = time.perf_counter()
    catalog = Catalog()
    catalog.add_symbols(symbols, "'lib.json'", check_schema=False)
    catalog.add_classification(classification, "'f.json'", check_schema=False)
    assert time.perf_counter() - start < 0.02


def test_large_tables_are_checked_merged_when_validated() -> None:
    symbols, classification = large_table_files()
    classification["tables"]["ciphers"]["strings"]["aes-999"]["key_bits"] = 7
    catalog = Catalog()
    catalog.add_symbols(symbols, "'lib.json'")
    with pytest.raises(CatalogError) as e:
        catalog.add_classification(classification, "'f.json'")
    assert str(e.value) == (
        "'f.json': tables.ciphers.strings.aes-999.key_bits: "
        "7 is not a key length of 'AES'"
    )


def test_hits_carry_their_argument_rules() -> None:
    catalog = catalog_with(
        {
            "Get": [
                {**CIPHER, "arguments": {"1": {"table": "t"}}},
                {"algorithm": "AES"},
            ]
        },
        tables={"t": {"case": "insensitive", "strings": {"AES-128-GCM": {}}}},
    )
    first, second = catalog.lookup(Symbol("Get", frozenset({"m"})))
    table = first.arguments[1]
    assert table.case_insensitive
    assert table.string("aes-128-gcm") == Facts(())
    assert second.arguments == {}
