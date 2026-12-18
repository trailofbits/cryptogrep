"""Argument rules in classification files: load-time checks and resolution."""

import time
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.arguments import Resolved, resolve
from cryptogrep.catalog import Catalog, CatalogError
from cryptogrep.classification import Classification, Columns, Facts, Unknown
from cryptogrep.model import (
    Argument,
    ArrayValue,
    Evidence,
    Literal,
    LocalOrigin,
    Location,
    ObjectValue,
    SiteValue,
    SourceFile,
    Symbol,
    UsageSite,
)
from cryptogrep.registry import default_registry

SYMBOLS = [
    "Get",
    "Generate",
    "Encrypt",
    "Pad",
    "PAD_PKCS1",
    "PAD_OAEP",
]
OTHER_MODULE_SYMBOLS = ["Other"]


def unknown(argument: int | list[int]) -> dict[str, Any]:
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
    "primitive": ["aead", "block-cipher", "stream-cipher"],
    "algorithm": unknown(1),
    "key_bits": unknown(1),
    "mode": unknown(1),
}


def test_valid_rules_load() -> None:
    catalog_with(
        {
            "Get": {**CIPHER, "arguments": {"1": {"table": "ciphers"}}},
            "Generate": {
                "primitive": ["public-key-encryption", "signature"],
                "algorithm": "RSA",
                "key_bits": unknown(2),
                "arguments": {"2": {"integer": "key_bits"}},
            },
            "Encrypt": {
                "primitive": "public-key-encryption",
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
        {
            "Generate": {
                "primitive": "signature",
                "algorithm": "RSA",
                "arguments": {"2": {"integer": "key_bits"}},
            }
        }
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
    rule = {"strings": {"x": {"primitive": "hash", "algorithm": "SHA-256"}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.strings.x.primitive: "
        "'hash' is not one of the values of modules.m.symbols.Get"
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
    rule = {
        "strings": {
            "x": [{"primitive": "aead", "algorithm": "AES"}, {"algorithm": "Nope"}]
        }
    }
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


MERGE = {"separator": "/", "join": "merge"}


def test_whole_needs_split() -> None:
    rule = {"whole": {"aes": {"algorithm": "AES"}}, "strings": {"x": {}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.whole: "
        "only used together with 'split'"
    )


def test_whole_values_are_checked() -> None:
    rule = {"split": MERGE, "whole": {"x": {"algorithm": "Nope"}}, "strings": {"x": {}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.whole.x.algorithm: "
        "unknown algorithm 'Nope'"
    )
    rule = {"split": MERGE, "whole": {"x": {"padding": "none"}}, "strings": {"x": {}}}
    assert error({"Get": {**CIPHER, "arguments": {"1": rule}}}) == (
        "'f.json': modules.m.symbols.Get.arguments.1.whole.x: "
        "'padding' is not selected by argument 1 of modules.m.symbols.Get"
    )


@pytest.mark.parametrize("kind", ["strings", "whole"])
def test_names_equal_without_case_are_rejected(kind: str) -> None:
    names = {"SHA-1": {"algorithm": "SHA-1"}, "sha-1": {"algorithm": "SHA-1"}}
    rule: dict[str, Any] = {"case": "insensitive", "split": MERGE, "strings": {"x": {}}}
    rule[kind] = names
    entry = {"primitive": "hash", "algorithm": unknown(1), "arguments": {"1": rule}}
    assert error({"Get": entry}) == (
        f"'f.json': modules.m.symbols.Get.arguments.1.{kind}.sha-1: "
        "the same name as 'SHA-1' when case is ignored"
    )
    # Compared with case, they are two names.
    del rule["case"]
    catalog_with({"Get": entry})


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
                {"primitive": "block-cipher", "algorithm": "AES"},
            ]
        },
        tables={"t": {"case": "insensitive", "strings": {"AES-128-GCM": {}}}},
    )
    first, second = catalog.lookup(Symbol("Get", frozenset({"m"})))
    table = first.arguments[1]
    assert table.case_insensitive
    assert table.string("aes-128-gcm") == Facts(())
    assert second.arguments == {}


# Resolution -----------------------------------------------------------------

RECEIVER = {"unknown": "selected-by-receiver"}
RESOLUTION_SYMBOLS: dict[str, Any] = {
    "Get": {**CIPHER, "arguments": {"1": {"table": "ciphers"}}},
    "Generate": {
        "primitive": ["public-key-encryption", "signature"],
        "algorithm": "RSA",
        "operation": "generate-key",
        "key_bits": unknown(2),
        "arguments": {"2": {"integer": "key_bits"}},
    },
    "Wrap": {
        "algorithm": "AES",
        "primitive": "block-cipher",
        "key_bits": unknown(1),
        "arguments": {"1": {"integer": {"fact": "key_bits", "unit": "bytes"}}},
    },
    "SetKeySize": {
        "algorithm": {"unknown": "set-elsewhere"},
        "key_bits": unknown(1),
        "operation": "configure",
        "arguments": {"1": {"integer": "key_bits"}},
    },
    "Encrypt": {
        "primitive": "public-key-encryption",
        "algorithm": unknown(2),
        "padding": unknown(2),
        "operation": "encrypt",
        "arguments": {
            "2": {
                "constants": {
                    "PAD_PKCS1": {"algorithm": "RSAES-PKCS1", "padding": "pkcs1v15"},
                    "PAD_OAEP": {"algorithm": "RSAES-OAEP", "padding": "oaep"},
                }
            }
        },
    },
    "PAD_PKCS1": {},
    "PAD_OAEP": {},
    "Hmac": {
        "primitive": "mac",
        "algorithm": "HMAC",
        "operation": "authenticate",
        "hash": unknown(1),
    },
    "Sha256": {"primitive": "hash", "algorithm": "SHA-256", "operation": "hash"},
    "Sha1": {"primitive": "hash", "algorithm": "SHA-1"},
    "NewCipher": {
        "algorithm": "AES",
        "primitive": "block-cipher",
        "key_bits": {"unknown": "runtime-value"},
    },
    "NewGCM": {
        "primitive": "aead",
        "algorithm": unknown(1),
        "key_bits": unknown(1),
        "mode": "gcm",
    },
    "Seal": {
        "primitive": "aead",
        "operation": "encrypt",
        "algorithm": RECEIVER,
        "key_bits": RECEIVER,
        "mode": RECEIVER,
    },
    "Write": {"primitive": RECEIVER, "algorithm": RECEIVER, "operation": RECEIVER},
    "KeyFor": {
        "asset_type": "related-crypto-material",
        "related_material": "key",
        "operation": "generate-key",
        "algorithm": unknown(1),
        "arguments": {
            "1": {
                "strings": {
                    "aes-gcm": {"algorithm": "AES-GCM"},
                    "hmac": {"algorithm": "HMAC"},
                    "ecdsa": {"algorithm": "ECDSA"},
                    "hkdf": {"algorithm": "HKDF"},
                    "shamir": {"algorithm": "Shamir-SSS"},
                    "aes-or-hmac": {"algorithm": ["AES", "HMAC"]},
                    "aes-or-rsa": {"algorithm": ["AES", "RSA"]},
                }
            }
        },
    },
    "P224": {
        "asset_type": "related-crypto-material",
        "related_material": "domain-parameters",
        "curve": "P-224",
    },
    "GenKey": {
        "primitive": "signature",
        "algorithm": "ECDSA",
        "operation": "generate-key",
        "curve": unknown(1),
    },
    "Groups": {
        "asset_type": "protocol",
        "protocol": "tls",
        "operation": "configure",
        "version": unknown(1),
        "arguments": {
            "1": {
                "split": {"separator": ":", "join": "list"},
                "strings": {
                    "X25519": [{"primitive": "key-agreement", "algorithm": "X25519"}],
                    "P-256": [
                        {
                            "primitive": "key-agreement",
                            "algorithm": "ECDH",
                            "curve": "P-256",
                        }
                    ],
                },
            }
        },
    },
    "Transform": {
        "primitive": "block-cipher",
        "algorithm": unknown(1),
        "mode": unknown(1),
        "arguments": {
            "1": {
                "case": "insensitive",
                "split": {"separator": "/", "join": "merge"},
                "strings": {
                    "AES": {"algorithm": "AES"},
                    "DES": {"algorithm": "DES"},
                    "GCM": {"mode": "gcm"},
                    "CBC": {"mode": "cbc"},
                },
            }
        },
    },
    "Jca": {
        "primitive": ["aead", "block-cipher", "key-wrap", "public-key-encryption"],
        "algorithm": unknown(1),
        "mode": unknown(1),
        "padding": unknown(1),
        "hash": unknown(1),
        "arguments": {
            "1": {
                "case": "insensitive",
                "split": {"separator": "/", "join": "merge", "parts": [1, 3]},
                "whole": {
                    "AES": {
                        "primitive": "block-cipher",
                        "algorithm": "AES",
                        "mode": "ecb",
                        "padding": "pkcs7",
                    },
                    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding": {
                        "primitive": "public-key-encryption",
                        "algorithm": "RSAES-OAEP",
                        "hash": "SHA-256",
                        "padding": "oaep",
                    },
                },
                "strings": {
                    "AES": {
                        "primitive": ["aead", "block-cipher", "key-wrap"],
                        "algorithm": "AES",
                    },
                    "RSA": {
                        "primitive": "public-key-encryption",
                        "algorithm": "RSAES-PKCS1",
                    },
                    "ECB": {"mode": "ecb"},
                    "GCM": {"mode": "gcm"},
                    "KW": {"primitive": "key-wrap", "mode": "kw"},
                    "NoPadding": {"padding": "none"},
                },
            }
        },
    },
    "Template": {
        "primitive": "aead",
        "algorithm": "AES-GCM",
        "key_bits": 256,
    },
    "NewHandle": {
        "asset_type": "related-crypto-material",
        "related_material": "key",
        "algorithm": unknown(1),
        "key_bits": unknown(1),
    },
    "NewAead": {
        "primitive": "aead",
        "algorithm": unknown(1),
        "key_bits": unknown(1),
    },
    # A padding that replaces the use: the hash of argument 3 reaches only
    # the uses that read it (PKCS #1 v1.5 encryption takes none).
    "SetPadding": {
        "primitive": ["public-key-encryption", "signature"],
        "algorithm": unknown(2),
        "operation": "configure",
        "hash": unknown(3),
        "arguments": {
            "2": {
                "constants": {
                    "PAD_PKCS1": [
                        {
                            "primitive": "public-key-encryption",
                            "algorithm": "RSAES-PKCS1",
                            "operation": "configure",
                        },
                        {
                            "primitive": "signature",
                            "algorithm": "RSASSA-PKCS1",
                            "operation": "configure",
                            "hash": unknown(3),
                        },
                    ]
                }
            }
        },
    },
    "ChaCha": {"primitive": "aead", "algorithm": "ChaCha20-Poly1305"},
    "AeadEncrypt": {
        "primitive": "aead",
        "operation": "encrypt",
        "algorithm": RECEIVER,
        "key_bits": RECEIVER,
    },
}
CIPHERS = {
    "ciphers": {
        "case": "insensitive",
        "strings": {
            "des-ede3-cbc": {
                "primitive": "block-cipher",
                "algorithm": "3DES",
                "key_bits": 168,
                "mode": "cbc",
            },
            "aes-128-gcm": {
                "primitive": "aead",
                "algorithm": "AES",
                "key_bits": 128,
                "mode": "gcm",
            },
            "aes": {"primitive": "block-cipher", "algorithm": "AES"},
            "chacha20": {
                "primitive": "stream-cipher",
                "algorithm": "ChaCha20",
                "key_bits": 256,
            },
        },
    }
}


def resolution_catalog() -> Catalog:
    catalog = Catalog()
    names = sorted({*RESOLUTION_SYMBOLS, "Dual"})
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "m": {"version": "1", "symbols": names},
                "other": {"version": "1", "symbols": ["Dual"]},
            },
        },
        "'lib.json'",
    )
    catalog.add_classification(
        {
            "library": "lib",
            "version": 3,
            "tables": CIPHERS,
            "modules": {
                "m": {
                    "symbols": {
                        **RESOLUTION_SYMBOLS,
                        "Dual": {"primitive": "hash", "algorithm": "SHA-1"},
                    }
                },
                "other": {
                    "symbols": {"Dual": {"primitive": "hash", "algorithm": "MD5"}}
                },
            },
        },
        "'f.json'",
    )
    return catalog


FILE = SourceFile(Path("/src/main.go"), LocalOrigin())


def call(
    name: str,
    *arguments: Argument | None,
    receiver: SiteValue | None = None,
    module: str = "m",
) -> UsageSite:
    return UsageSite(
        Symbol(name, frozenset({module, "other"} if name == "Dual" else {module})),
        f"m.{name}",
        Location(FILE, 1, 1, 1, 2),
        arguments=tuple(arguments),
        receiver=receiver,
    )


def resolved(*sites: UsageSite) -> list[list[Resolved]]:
    return resolve(resolution_catalog(), list(sites))


def cells(results: list[Resolved]) -> list[tuple[str, str, str]]:
    return [(r.columns.algorithm, r.columns.operation, r.columns.bits) for r in results]


def last(*sites: UsageSite) -> list[tuple[str, str, str]]:
    return cells(resolved(*sites)[-1])


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("des-ede3-cbc", ("3DES-168-CBC", "", "112")),
        ("DES-EDE3-CBC", ("3DES-168-CBC", "", "112")),
        ("aes-128-gcm", ("AES-128-GCM", "", "128")),
        ("chacha20", ("ChaCha20", "", "256")),
        ("nope", ("", "", "")),
    ],
)
def test_strings(name: str, expected: tuple[str, str, str]) -> None:
    assert last(call("Get", Literal(name))) == [expected]


def test_dropped_and_narrowed_facts() -> None:
    [[found]] = resolved(call("Get", Literal("chacha20")))
    assert found.classification is not None
    assert found.classification.mode is None
    [[found]] = resolved(call("Get", Literal("aes-128-gcm")))
    assert found.classification is not None
    assert found.classification.primitive == "aead"


def test_case_sensitive_strings() -> None:
    assert last(call("Groups", Literal("x25519"))) == [("TLS", "configure", "")]


def test_unknown_argument_stays_selected() -> None:
    [[found]] = resolved(call("Get"))
    assert found.classification is not None
    assert found.classification.algorithm == Unknown("selected-by-argument", 1)
    assert found.evidence == ()


def test_a_literal_that_matches_nothing_is_evidence() -> None:
    [[found]] = resolved(call("Get", Literal("nope")))
    assert found.evidence == (Evidence(1, "nope", None, None),)


def test_integer_key_lengths() -> None:
    assert last(call("Generate", None, Literal(1024))) == [
        ("RSA-1024", "generate-key", "80")
    ]
    assert last(call("Wrap", Literal(32))) == [("AES-256", "", "256")]
    # Not a key length of AES: stays unknown.
    assert last(call("Wrap", Literal(7))) == [("AES", "", "")]


def test_a_key_length_is_kept_where_the_algorithm_is_set_elsewhere() -> None:
    # A setter's algorithm is named by another call, which checks the length.
    [[found]] = resolved(call("SetKeySize", Literal(256)))
    assert found.classification is not None
    assert found.classification.key_bits == 256


def test_constants() -> None:
    assert last(call("PAD_OAEP"), call("Encrypt", None, SiteValue(0))) == [
        ("RSAES-OAEP", "encrypt", "")
    ]


def test_a_constant_name_that_two_modules_declare_selects_nothing() -> None:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "m": {"version": "1", "symbols": ["Encrypt", "PAD_OAEP", "PAD_PKCS1"]},
                "siv": {"version": "1", "symbols": ["PAD_OAEP"]},
            },
        },
        "'lib.json'",
    )
    encrypt = RESOLUTION_SYMBOLS["Encrypt"]
    catalog.add_classification(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"symbols": {"Encrypt": encrypt, "PAD_OAEP": {}}}},
        },
        "'f.json'",
    )
    for module in ("m", "siv"):
        sites = [call("PAD_OAEP", module=module), call("Encrypt", None, SiteValue(0))]
        assert cells(resolve(catalog, sites)[-1]) == [("", "encrypt", "")]


def test_a_hash_function_argument_fills_the_hash() -> None:
    assert last(call("Sha256"), call("Hmac", SiteValue(0))) == [
        ("HMAC-SHA-256", "authenticate", "")
    ]


def test_a_later_argument_fills_only_what_a_replacing_value_reads() -> None:
    sites = [
        call("PAD_PKCS1"),
        call("Sha256"),
        call("SetPadding", None, SiteValue(0), SiteValue(1)),
    ]
    assert last(*sites) == [
        ("RSAES-PKCS1", "configure", ""),
        ("RSASSA-PKCS1-SHA-256", "configure", ""),
    ]


def test_transfer_from_a_site() -> None:
    assert last(call("NewCipher"), call("NewGCM", SiteValue(0))) == [
        ("AES-GCM", "", "")
    ]
    [_, [found]] = resolved(call("NewCipher"), call("NewGCM", SiteValue(0)))
    assert found.classification is not None
    # The mode names the variant of the cipher the source gives.
    assert found.classification.algorithm == "AES-GCM"
    assert found.classification.mode is None
    # An unknown that the source gives is more precise.
    assert found.classification.key_bits == Unknown("runtime-value")
    assert found.evidence == (
        Evidence(1, None, Location(FILE, 1, 1, 1, 2), "m.NewCipher"),
    )


def test_transfer_of_a_curve() -> None:
    assert last(call("P224"), call("GenKey", SiteValue(0))) == [
        ("ECDSA-P-224", "generate-key", "112")
    ]


def test_receivers() -> None:
    sites = [
        call("NewCipher"),
        call("NewGCM", SiteValue(0)),
        call("Seal", receiver=SiteValue(1)),
    ]
    assert last(*sites) == [("AES-GCM", "encrypt", "")]
    found = resolved(*sites)[-1][0]
    assert found.evidence == (
        Evidence(None, None, Location(FILE, 1, 1, 1, 2), "m.NewGCM"),
    )


def test_a_receiver_gives_its_primitive() -> None:
    [[found]] = resolved(call("Hmac"), call("Write", receiver=SiteValue(0)))[-1:]
    assert (found.columns.algorithm, found.columns.type) == ("HMAC", "MAC")
    assert found.columns.operation == "authenticate"


def test_receiver_chains_of_three() -> None:
    sites = [
        call("Template"),
        call("NewHandle", SiteValue(0)),
        call("NewAead", SiteValue(1)),
        call("AeadEncrypt", receiver=SiteValue(2)),
    ]
    assert last(*sites) == [("AES-256-GCM", "encrypt", "256")]


def test_disagreeing_sources_leave_the_fact() -> None:
    assert last(call("Dual"), call("Hmac", SiteValue(0))) == [
        ("HMAC", "authenticate", "")
    ]


def test_split_lists_are_uses_of_each_part() -> None:
    assert last(call("Groups", Literal("X25519:P-256"))) == [
        ("X25519", "", "128"),
        ("ECDH-P-256", "", "128"),
    ]
    # A part that matches nothing: the whole value matches nothing.
    assert last(call("Groups", Literal("X25519:nope"))) == [("TLS", "configure", "")]


def test_split_merge_combines_the_parts() -> None:
    assert last(call("Transform", Literal("aes/gcm"))) == [("AES-GCM", "", "")]
    [[found]] = resolved(call("Transform", Literal("aes/gcm")))
    assert found.classification is not None
    assert found.classification.mode == "gcm"
    # Two parts giving the algorithm different values leave it unknown.
    [[found]] = resolved(call("Transform", Literal("aes/des/cbc")))
    assert found.classification is not None
    assert found.classification.algorithm == Unknown("selected-by-argument", 1)
    assert found.classification.mode == "cbc"


def jca(name: str) -> dict[str, object]:
    """The facts of a JCA name, with those its algorithm fixes (AES-GCM's mode)."""
    [[found]] = resolved(call("Jca", Literal(name)))
    c = found.classification
    assert c is not None
    facts = ("primitive", "algorithm", "mode", "padding", "hash")
    return {fact: c.given_or_fixed(fact, default_registry()) for fact in facts}


def test_whole_entry_wins_over_split() -> None:
    # AES takes no hash.
    assert jca("AES") == {
        "primitive": "block-cipher",
        "algorithm": "AES-ECB",
        "mode": "ecb",
        "padding": "pkcs7",
        "hash": None,
    }
    # The part "AES" of a longer name is looked up alone, without ECB; the
    # mode names the variant, which has one primitive and takes no padding.
    assert jca("AES/GCM/NoPadding") == {
        "primitive": "aead",
        "algorithm": "AES-GCM",
        "mode": "gcm",
        "padding": None,
        "hash": None,
    }


def test_a_part_narrows_the_primitives_of_another() -> None:
    # The cipher can be one of several primitives; its mode says which.
    assert jca("AES/KW/NoPadding")["primitive"] == "key-wrap"
    # Two parts with no primitive in common leave it as the rule has it.
    assert jca("RSA/KW/NoPadding")["primitive"] == frozenset(
        {"aead", "block-cipher", "key-wrap", "public-key-encryption"}
    )


def test_split_parts_limits_how_many_parts_a_name_has() -> None:
    assert jca("RSA")["algorithm"] == "RSAES-PKCS1"
    assert jca("AES/ECB/NoPadding")["mode"] == "ecb"
    # Two parts are not allowed: the name selects nothing.
    assert jca("AES/ECB") == {
        "primitive": frozenset(
            {"aead", "block-cipher", "key-wrap", "public-key-encryption"}
        ),
        "algorithm": Unknown("selected-by-argument", 1),
        "mode": Unknown("selected-by-argument", 1),
        "padding": Unknown("selected-by-argument", 1),
        "hash": Unknown("selected-by-argument", 1),
    }


def test_whole_is_compared_like_strings() -> None:
    assert jca("aes")["mode"] == "ecb"
    assert jca("rsa/ecb/oaepwithsha-256andmgf1padding") == {
        "primitive": "public-key-encryption",
        "algorithm": "RSAES-OAEP",
        "mode": None,
        "padding": "oaep",
        "hash": "SHA-256",
    }


def test_unclassified_and_plain_hits_are_returned_as_they_are() -> None:
    [[found]] = resolved(call("Sha1"))
    assert found.columns == Columns("SHA-1", "hash", "", "")
    assert found.evidence == ()


def test_a_reference_cycle_resolves_without_arguments() -> None:
    sites = [call("NewGCM", SiteValue(1)), call("NewGCM", SiteValue(0))]
    [[found], _] = resolved(*sites)
    assert found.columns == Columns("", "AEAD", "", "")


def test_a_key_length_is_checked_against_the_resolved_algorithm() -> None:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"version": "1", "symbols": ["Keygen"]}},
        },
        "'lib.json'",
    )
    catalog.add_classification(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "m": {
                    "symbols": {
                        "Keygen": {
                            "primitive": "signature",
                            "operation": "generate-key",
                            "algorithm": unknown(1),
                            "key_bits": unknown(2),
                            "arguments": {
                                "1": {"strings": {"RSA": {"algorithm": "RSA"}}},
                                "2": {"integer": "key_bits"},
                            },
                        }
                    }
                }
            },
        },
        "'f.json'",
    )
    site = call("Keygen", Literal("RSA"), Literal(2048))
    [[found]] = resolve(catalog, [site])
    assert found.columns == Columns(
        "RSA-2048", "signature", "generate-key", "112", "2048"
    )


def test_a_rule_whose_values_replace_the_classification_needs_no_selected_fact() -> (
    None
):
    entry = {
        "asset_type": "protocol",
        "protocol": "tls",
        "operation": "configure",
        "arguments": {
            "2": {
                "split": {"separator": ":", "join": "list"},
                "strings": {
                    "X25519": [{"primitive": "key-agreement", "algorithm": "X25519"}],
                    "P-256": [
                        {
                            "primitive": "key-agreement",
                            "algorithm": "ECDH",
                            "curve": "P-256",
                        }
                    ],
                },
            }
        },
    }
    catalog = catalog_with({"Get": entry})
    site = call("Get", None, Literal("X25519:P-256"))
    [found] = resolve(catalog, [site])
    assert cells(found) == [("X25519", "", "128"), ("ECDH-P-256", "", "128")]
    [found] = resolve(catalog, [call("Get", None, Literal("nope"))])
    assert cells(found) == [("TLS", "configure", "")]


def test_a_rule_with_facts_still_needs_a_selected_fact() -> None:
    rule = {"strings": {"x": [{"algorithm": "AES"}], "y": {"algorithm": "AES"}}}
    entry = {"asset_type": "protocol", "protocol": "tls", "arguments": {"1": rule}}
    assert error({"Get": entry}) == (
        "'f.json': modules.m.symbols.Get.arguments.1: "
        "argument 1 selects no fact of this classification"
    )


def test_an_argument_may_only_narrow_a_set_of_algorithms() -> None:
    entry = {
        "primitive": "password-hash",
        "algorithm": ["Argon2d", "Argon2i", "Argon2id"],
        "arguments": {"1": {"integers": {"2": {"algorithm": "Argon2id"}}}},
    }
    catalog = catalog_with({"Get": entry})
    [found] = resolve(catalog, [call("Get", Literal(2))])
    assert cells(found) == [("Argon2id", "", "")]
    [found] = resolve(catalog, [call("Get", Literal(3))])
    assert cells(found) == [("Argon2d or Argon2i or Argon2id", "", "")]


def test_an_argument_whose_values_narrow_nothing_still_selects_no_fact() -> None:
    entry = {
        "primitive": "password-hash",
        "algorithm": ["Argon2d", "Argon2i", "Argon2id"],
        "arguments": {"1": {"integers": {"5": {}}}},
    }
    assert error({"Get": entry}) == (
        "'f.json': modules.m.symbols.Get.arguments.1: "
        "argument 1 selects no fact of this classification"
    )


def test_a_fact_the_algorithm_cannot_have_does_not_apply() -> None:
    # ChaCha20 has no mode: the value need not say so.
    [[found]] = resolved(call("Get", Literal("chacha20")))
    assert found.classification is not None
    assert found.classification.mode is None
    # ChaCha20-Poly1305 has no mode either, from the receiver.
    [_, [seal]] = resolved(call("ChaCha"), call("Seal", receiver=SiteValue(0)))
    assert seal.classification is not None
    assert seal.classification.mode is None


def test_a_fact_the_algorithm_could_have_stays_unknown() -> None:
    # AES has modes and key lengths; "aes" says neither.
    [[found]] = resolved(call("Get", Literal("aes")))
    assert found.classification is not None
    assert found.classification.algorithm == "AES"
    assert found.classification.mode == Unknown("selected-by-argument", 1)
    assert found.classification.key_bits == Unknown("selected-by-argument", 1)
    # An AES block gives no mode to an AEAD method.
    [_, [seal]] = resolved(call("NewCipher"), call("Seal", receiver=SiteValue(0)))
    assert seal.classification is not None
    assert seal.classification.mode == Unknown("selected-by-receiver")


@pytest.mark.parametrize(
    ("name", "material"),
    [
        ("aes-gcm", "secret-key"),
        ("hmac", "secret-key"),
        ("aes-or-hmac", "secret-key"),
        # A key pair, a key of a known asymmetric algorithm among others,
        # HKDF's input keying material (any secret) and a shared secret
        # stay a key, and so does a key whose algorithm is not resolved.
        ("ecdsa", "key"),
        ("aes-or-rsa", "key"),
        ("hkdf", "key"),
        ("shamir", "key"),
        ("nope", "key"),
    ],
)
def test_a_key_of_a_symmetric_algorithm_is_a_secret_key(
    name: str, material: str
) -> None:
    [[found]] = resolved(call("KeyFor", Literal(name)))
    assert found.classification is not None
    assert found.classification.related_material == material


def test_a_key_whose_algorithm_comes_from_another_site_is_a_secret_key() -> None:
    # Tink's keyset.NewHandle(aead.AES256GCMKeyTemplate()).
    [_, [found]] = resolved(call("Template"), call("NewHandle", SiteValue(0)))
    assert found.classification is not None
    assert found.classification.algorithm == "AES-GCM"
    assert found.classification.related_material == "secret-key"


# Object and array values ---------------------------------------------------

OBJECT_SYMBOLS: dict[str, Any] = {
    "Generate": {
        "primitive": ["aead", "block-cipher", "mac"],
        "operation": "generate-key",
        "algorithm": unknown(1),
        "key_bits": unknown(1),
        "mode": unknown(1),
        "hash": unknown(1),
        "arguments": {"1": {"table": "algorithm"}},
    },
    "Verify": {
        "primitive": ["mac", "signature"],
        "operation": "verify",
        "algorithm": unknown(1),
        "hash": unknown(1),
        "curve": unknown(1),
        "arguments": {"1": {"items": {"table": "jws"}}},
    },
    "Options": {
        "primitive": ["mac", "signature"],
        "operation": "verify",
        "algorithm": unknown(1),
        "hash": unknown(1),
        "curve": unknown(1),
        "arguments": {"1": {"properties": {"algorithms": {"items": {"table": "jws"}}}}},
    },
    "Encrypt": {
        "primitive": "public-key-encryption",
        "algorithm": unknown(1),
        "padding": unknown(1),
        "hash": unknown(1),
        "operation": "encrypt",
        "arguments": {
            "1": {
                "properties": {
                    "padding": {
                        "constants": {
                            "PAD_PKCS1": {
                                "algorithm": "RSAES-PKCS1",
                                "padding": "pkcs1v15",
                            },
                        }
                    },
                    "hash": {"strings": {"sha1": {"hash": "SHA-1"}}},
                }
            }
        },
    },
    "Sha256": {"primitive": "hash", "algorithm": "SHA-256", "operation": "hash"},
    "PAD_PKCS1": {},
}
OBJECT_TABLES: dict[str, Any] = {
    "algorithm": {
        "case": "insensitive",
        "strings": {
            "AES-GCM": {"primitive": "aead", "algorithm": "AES", "mode": "gcm"},
            "AES-CBC": {"primitive": "block-cipher", "algorithm": "AES", "mode": "cbc"},
            "HMAC": {"primitive": "mac", "algorithm": "HMAC"},
        },
        "properties": {
            "name": {"table": "algorithm"},
            "length": {"integer": "key_bits"},
            "hash": {"table": "hash"},
            "other": {"table": "algorithm"},
        },
    },
    "hash": {
        "case": "insensitive",
        "strings": {"SHA-256": {"hash": "SHA-256"}, "SHA-1": {"hash": "SHA-1"}},
        "properties": {"name": {"table": "hash"}},
    },
    "jws": {
        "strings": {
            "HS256": {"primitive": "mac", "algorithm": "HMAC", "hash": "SHA-256"},
            "ES256": {
                "primitive": "signature",
                "algorithm": "ECDSA",
                "curve": "P-256",
                "hash": "SHA-256",
            },
        }
    },
}


def object_catalog() -> Catalog:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"version": "1", "symbols": sorted(OBJECT_SYMBOLS)}},
        },
        "'lib.json'",
    )
    catalog.add_classification(
        {
            "library": "lib",
            "version": 3,
            "tables": OBJECT_TABLES,
            "modules": {"m": {"symbols": OBJECT_SYMBOLS}},
        },
        "'f.json'",
    )
    return catalog


def obj(**properties: Argument | None) -> ObjectValue:
    return ObjectValue(tuple(properties.items()))


def resolved_objects(*sites: UsageSite) -> list[list[Resolved]]:
    return resolve(object_catalog(), list(sites))


def object_cells(*sites: UsageSite) -> list[tuple[str, str, str]]:
    return cells(resolved_objects(*sites)[-1])


def test_properties_fill_facts() -> None:
    assert object_cells(
        call("Generate", obj(name=Literal("AES-GCM"), length=Literal(256)))
    ) == [("AES-256-GCM", "generate-key", "256")]
    # Not a key length of AES: the length is left out.
    assert object_cells(
        call("Generate", obj(name=Literal("AES-GCM"), length=Literal(100)))
    ) == [("AES-GCM", "generate-key", "")]


def test_property_order_does_not_matter() -> None:
    assert object_cells(
        call("Generate", obj(length=Literal(128), name=Literal("aes-cbc")))
    ) == [("AES-128-CBC", "generate-key", "128")]


def test_self_referencing_table() -> None:
    flat = obj(name=Literal("HMAC"), hash=Literal("SHA-256"))
    nested = obj(name=Literal("HMAC"), hash=obj(name=Literal("SHA-256")))
    assert object_cells(call("Generate", flat)) == object_cells(
        call("Generate", nested)
    )
    assert object_cells(call("Generate", nested))[0][0] == "HMAC-SHA-256"


def test_conflicting_properties_leave_fact_unknown() -> None:
    [result] = resolved_objects(
        call("Generate", obj(name=Literal("AES-GCM"), other=Literal("HMAC")))
    )[-1:][0]
    assert isinstance(result.classification, Classification)
    assert isinstance(result.classification.algorithm, Unknown)


def test_string_still_works_with_properties() -> None:
    assert object_cells(call("Generate", Literal("AES-GCM"))) == object_cells(
        call("Generate", obj(name=Literal("AES-GCM")))
    )


def test_unlisted_and_missing_properties_select_nothing() -> None:
    assert object_cells(call("Generate", obj(iv=Literal("x"), name=None))) == [
        ("", "generate-key", "")
    ]


def test_items_are_uses() -> None:
    algorithms = ArrayValue((Literal("HS256"), Literal("none"), None, Literal("ES256")))
    assert object_cells(call("Verify", algorithms)) == [
        ("HMAC-SHA-256", "verify", ""),
        ("ECDSA-P-256-SHA-256", "verify", "128"),
    ]
    assert object_cells(call("Verify", ArrayValue((Literal("x"),)))) == [
        ("", "verify", "")
    ]


def test_items_of_a_property() -> None:
    options = obj(algorithms=ArrayValue((Literal("HS256"),)))
    assert object_cells(call("Options", options)) == [("HMAC-SHA-256", "verify", "")]


def test_property_with_constant() -> None:
    assert object_cells(
        call("PAD_PKCS1"), call("Encrypt", obj(padding=SiteValue(0)))
    ) == [("RSAES-PKCS1", "encrypt", "")]


def test_property_with_site_transfer() -> None:
    [found] = resolved_objects(call("Sha256"), call("Encrypt", obj(hash=SiteValue(0))))[
        1
    ]
    assert isinstance(found.classification, Classification)
    assert found.classification.hash == "SHA-256"


def test_evidence_property_path() -> None:
    [found] = resolved_objects(
        call("Generate", obj(name=Literal("HMAC"), hash=obj(name=Literal("SHA-1"))))
    )[0]
    assert found.evidence == (
        Evidence(1, "HMAC", None, None, "name"),
        Evidence(1, "SHA-1", None, None, "hash.name"),
    )
    assert [e.to_dict() for e in found.evidence] == [
        {"position": 1, "property": "name", "value": "HMAC"},
        {"position": 1, "property": "hash.name", "value": "SHA-1"},
    ]


def test_properties_rule_must_select() -> None:
    assert error(
        {
            "Get": {
                "algorithm": unknown(1),
                "arguments": {
                    "1": {"properties": {"mode": {"strings": {"x": {"mode": "gcm"}}}}}
                },
            }
        }
    ) == (
        "'f.json': modules.m.symbols.Get.arguments.1.properties.mode.strings.x: "
        "'mode' is not selected by argument 1 of modules.m.symbols.Get"
    )


def test_property_rule_names_a_missing_table() -> None:
    assert error(
        {
            "Get": {
                "algorithm": unknown(1),
                "arguments": {"1": {"properties": {"name": {"table": "t"}}}},
            }
        }
    ) == (
        "'f.json': modules.m.symbols.Get.arguments.1.properties.name.table: "
        "no table 't' in this file"
    )


def test_self_reference_needs_values() -> None:
    assert (
        error(
            {"Get": {"algorithm": unknown(1), "arguments": {"1": {"table": "t"}}}},
            tables={"t": {"properties": {"name": {"table": "t"}}}},
        )
        == "'f.json': tables.t: gives no values, only rules that refer to this table"
    )


def test_items_with_split_is_an_error() -> None:
    assert (
        error(
            {
                "Get": {
                    "algorithm": unknown(1),
                    "arguments": {
                        "1": {
                            "split": {"separator": ":", "join": "list"},
                            "strings": {"a": [{"algorithm": "AES"}]},
                            "items": {"strings": {"a": {"algorithm": "AES"}}},
                        }
                    },
                }
            }
        )
        == "'f.json': modules.m.symbols.Get.arguments.1.items: "
        "not used together with 'split'"
    )


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (
            {"properties": {}},
            "modules.m.symbols.Get.arguments.1.properties: must be a non-empty "
            "object of property names and argument rules",
        ),
        (
            {"case": "insensitive"},
            'modules.m.symbols.Get.arguments.1: must be {"table": "<name>"} or '
            "an object with 'strings', 'whole', 'integers', 'constants', "
            "'algorithms', 'integer', 'case', 'split', 'properties', "
            "'items' or 'flags'",
        ),
    ],
)
def test_schema_messages_for_properties(rule: dict[str, Any], message: str) -> None:
    assert error({"Get": {"algorithm": unknown(1), "arguments": {"1": rule}}}) == (
        f"'f.json': {message}"
    )


# Facts the chosen algorithm cannot have -------------------------------------

SIGN = {
    "primitive": ["mac", "signature"],
    "operation": "sign",
    "algorithm": unknown(1),
    "hash": unknown(1),
    "key_bits": unknown(2),
    "curve": unknown(2),
    "arguments": {
        "1": {
            "strings": {
                "Ed25519": {"algorithm": "Ed25519", "primitive": "signature"},
                "Ed448": {"algorithm": "Ed448", "primitive": "signature"},
                "ECDSA": {"algorithm": "ECDSA", "primitive": "signature"},
                "ML-DSA-65": {"algorithm": "ML-DSA-65", "primitive": "signature"},
                "SLH-DSA-SHA2-128s": {
                    "algorithm": "SLH-DSA-SHA2-128s",
                    "primitive": "signature",
                },
                "none": {"algorithm": "none"},
            }
        }
    },
}


def signed(name: str, *rest: Argument | None) -> Classification:
    catalog = catalog_with({"Get": SIGN})
    [[found]] = resolve(catalog, [call("Get", Literal(name), *rest)])
    assert found.classification is not None
    return found.classification


@pytest.mark.parametrize("name", ["Ed25519", "Ed448"])
def test_an_algorithm_that_fixes_its_hash_and_curve_drops_them(name: str) -> None:
    # The key, argument 2, is not read: its curve and key length do not
    # apply to an algorithm that fixes its curve, nor a hash to one that
    # fixes its hash.
    c = signed(name, None)
    assert (c.hash, c.curve, c.key_bits) == (None, None, None)
    c = signed(name)
    assert (c.hash, c.curve, c.key_bits) == (None, None, None)


def test_registry_facts_that_do_not_apply_are_dropped() -> None:
    # ML-DSA takes no key length, only a hash (the pre-hash of
    # HashML-DSA); the JWS algorithm none takes no hash.
    c = signed("ML-DSA-65", None)
    assert (c.hash, c.key_bits) == (Unknown("selected-by-argument", 1), None)
    c = signed("SLH-DSA-SHA2-128s", None)
    assert (c.hash, c.key_bits) == (
        Unknown("selected-by-argument", 1),
        Unknown("selected-by-argument", 2),
    )
    c = signed("none", None)
    assert c.hash is None


def test_parameters_the_registry_lists_are_kept() -> None:
    # J-PAKE runs on a curve; CTR_DRBG takes the key length of its cipher.
    rule = {
        "primitive": unknown(1),
        "algorithm": unknown(1),
        "curve": unknown(1),
        "key_bits": unknown(2),
        "arguments": {
            "1": {
                "strings": {
                    "jpake": {
                        "primitive": "key-agreement",
                        "algorithm": "J-PAKE",
                        "curve": "P-256",
                    },
                    "drbg": {"primitive": "rng", "algorithm": "CTR_DRBG"},
                }
            },
            "2": {"integer": "key_bits"},
        },
    }
    catalog = catalog_with({"Get": rule})
    [[jpake]] = resolve(catalog, [call("Get", Literal("jpake"))])
    assert jpake.classification is not None
    assert jpake.classification.curve == "P-256"
    [[drbg]] = resolve(catalog, [call("Get", Literal("drbg"))])
    assert drbg.classification is not None
    assert drbg.classification.key_bits == Unknown("selected-by-argument", 2)


def test_facts_the_algorithm_can_have_stay_selected() -> None:
    c = signed("ECDSA", None)
    assert c.hash == Unknown("selected-by-argument", 1)
    assert c.curve == Unknown("selected-by-argument", 2)
    # ECDSA's curve gives its key length.
    assert c.key_bits is None


def test_a_receiver_fact_the_algorithm_cannot_have_is_dropped() -> None:
    # The receiver gives Ed25519, which fixes its hash.
    receiver = {"unknown": "selected-by-receiver"}
    catalog = catalog_with(
        {
            "Get": {"primitive": "signature", "algorithm": "Ed25519"},
            "Encrypt": {
                "primitive": receiver,
                "algorithm": receiver,
                "operation": "sign",
                "hash": receiver,
            },
        }
    )
    found = resolve(catalog, [call("Get"), call("Encrypt", receiver=SiteValue(0))])
    [[sign]] = found[-1:]
    assert sign.classification is not None
    assert sign.classification.algorithm == "Ed25519"
    assert sign.classification.hash is None


GENERIC_SYMBOLS: dict[str, Any] = {
    "Sha256": {"primitive": "hash", "algorithm": "SHA-256", "operation": "hash"},
    "Hmac": {
        "primitive": "mac",
        "algorithm": "HMAC",
        "operation": "authenticate",
        "hash": {"unknown": "selected-by-type-argument", "argument": 1},
    },
    "Crypt": {
        "primitive": "block-cipher",
        "algorithm": "AES",
        "operation": "encrypt",
        "mode": unknown(1),
        "padding": unknown(1),
        "arguments": {
            "1": {
                "flags": {
                    "constants": {
                        "ECB": {"mode": "ecb"},
                        "PKCS7": {"padding": "pkcs7"},
                    },
                    "integers": {"2": {"mode": "ecb"}},
                }
            }
        },
    },
    "ECB": {},
    "PKCS7": {},
    "Other": {},
}


FILE_LOCATION = Location(FILE, 1, 1, 1, 2)


def generic_catalog() -> Catalog:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"version": "1", "symbols": sorted(GENERIC_SYMBOLS)}},
        },
        "'lib.json'",
    )
    catalog.add_classification(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"symbols": GENERIC_SYMBOLS}},
        },
        "'f.json'",
    )
    return catalog


def generic_resolved(*sites: UsageSite) -> list[list[Resolved]]:
    return resolve(generic_catalog(), list(sites))


def with_type_arguments(site: UsageSite, *types: SiteValue | None) -> UsageSite:
    return UsageSite(
        site.target, site.text, site.location, site.arguments, type_arguments=types
    )


def test_type_argument_fills_hash() -> None:
    hmac = with_type_arguments(call("Hmac"), SiteValue(0))
    [found] = generic_resolved(call("Sha256"), hmac)[1]
    assert (found.columns.algorithm, found.columns.operation) == (
        "HMAC-SHA-256",
        "authenticate",
    )
    assert found.evidence == (
        Evidence(1, None, FILE_LOCATION, "m.Sha256", type_argument=True),
    )
    assert found.evidence[0].to_dict() == {
        "position": 1,
        "type_argument": True,
        "uri": str(FILE_LOCATION),
        "text": "m.Sha256",
    }


def test_unknown_type_argument_stays_unknown() -> None:
    for hmac in (call("Hmac"), with_type_arguments(call("Hmac"), None)):
        [found] = generic_resolved(hmac)[0]
        assert found.columns.algorithm == "HMAC"
        assert found.classification is not None
        assert found.classification.hash == Unknown("selected-by-type-argument", 1)
        assert found.evidence == ()


def test_flags_merge() -> None:
    both = ArrayValue((SiteValue(0), SiteValue(1)))
    [found] = generic_resolved(call("ECB"), call("PKCS7"), call("Crypt", both))[2]
    assert found.classification is not None
    assert found.classification.algorithm == "AES-ECB"
    assert found.classification.padding == "pkcs7"
    assert len(found.evidence) == 2


def test_flags_of_a_single_value() -> None:
    [found] = generic_resolved(call("PKCS7"), call("Crypt", SiteValue(0)))[1]
    assert found.classification is not None
    assert found.classification.padding == "pkcs7"
    assert found.classification.mode == Unknown("selected-by-argument", 1)
    [found] = generic_resolved(call("Crypt", Literal(2)))[0]
    assert found.classification is not None
    assert found.classification.algorithm == "AES-ECB"


def test_flags_that_match_nothing_are_ignored() -> None:
    flags = ArrayValue((SiteValue(0), None, Literal(7), SiteValue(1)))
    [found] = generic_resolved(call("Other"), call("PKCS7"), call("Crypt", flags))[2]
    assert found.classification is not None
    assert found.classification.padding == "pkcs7"
    assert found.classification.mode == Unknown("selected-by-argument", 1)
    assert len(found.evidence) == 1


@pytest.mark.parametrize(
    ("other", "key"),
    [
        ({"items": {"strings": {"a": {"mode": "ecb"}}}}, "items"),
        (
            {
                "split": {"separator": ":", "join": "list"},
                "strings": {"a": [{"algorithm": "AES"}]},
            },
            "split",
        ),
        # Any other value key would be ignored beside 'flags'.
        ({"constants": {"Pad": {"mode": "ecb"}}}, "constants"),
        ({"strings": {"a": {"mode": "ecb"}}}, "strings"),
    ],
)
def test_flags_with_other_value_keys_is_an_error(
    other: dict[str, Any], key: str
) -> None:
    rule = {"flags": {"strings": {"a": {"mode": "ecb"}}}, **other}
    assert error(
        {"Get": {"algorithm": unknown(1), "mode": unknown(1), "arguments": {"1": rule}}}
    ) == (
        "'f.json': modules.m.symbols.Get.arguments.1: "
        f"'flags' cannot be combined with '{key}'"
    )


def test_flags_rule_must_select() -> None:
    assert error(
        {
            "Get": {
                "primitive": "block-cipher",
                "algorithm": "AES",
                "arguments": {"1": {"flags": {"strings": {"x": {"mode": "ecb"}}}}},
            }
        }
    ) == (
        "'f.json': modules.m.symbols.Get.arguments.1: argument 1 selects no fact "
        "of this classification"
    )


KEY_SYMBOLS: dict[str, Any] = {
    "Generate": {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
        "operation": "generate-key",
        "algorithm": unknown(1),
        "curve": unknown(2),
        "key_bits": unknown(2),
        "arguments": {
            "1": {
                "constants": {
                    "RSAKey": {"algorithm": "RSA"},
                    "ECKey": {"algorithm": "EC"},
                }
            },
            "2": {
                "integers": {"256": {"curve": "P-256", "key_bits": 256}},
                "integer": "key_bits",
            },
        },
    },
    "RSAKey": {},
    "ECKey": {},
}


def key_resolved(*sites: UsageSite) -> list[Resolved]:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {"m": {"version": "1", "symbols": sorted(KEY_SYMBOLS)}},
        },
        "'lib.json'",
    )
    catalog.add_classification(
        {"library": "lib", "version": 3, "modules": {"m": {"symbols": KEY_SYMBOLS}}},
        "'f.json'",
    )
    return resolve(catalog, list(sites))[-1]


def key_cells(*sites: UsageSite) -> list[tuple[str, str, str]]:
    return cells(key_resolved(*sites))


def test_facts_the_algorithm_cannot_have_are_dropped() -> None:
    # A size that picks a curve for EC keys is a key length for RSA keys.
    assert key_cells(call("ECKey"), call("Generate", SiteValue(0), Literal(256))) == [
        ("P-256", "generate-key", "128")
    ]
    assert key_cells(call("RSAKey"), call("Generate", SiteValue(0), Literal(256))) == [
        ("RSA-256", "generate-key", "80")
    ]
    [rsa] = key_resolved(call("RSAKey"), call("Generate", SiteValue(0), Literal(256)))
    assert rsa.classification is not None
    assert (rsa.classification.curve, rsa.classification.key_bits) == (None, 256)
    [ec] = key_resolved(call("ECKey"), call("Generate", SiteValue(0), Literal(256)))
    assert ec.classification is not None
    assert (ec.classification.curve, ec.classification.key_bits) == ("P-256", None)
    assert key_cells(call("RSAKey"), call("Generate", SiteValue(0), Literal(2048))) == [
        ("RSA-2048", "generate-key", "112")
    ]


def test_a_fact_selected_by_several_arguments() -> None:
    # Overloads that pass the key length at different positions.
    rule = {
        "primitive": "signature",
        "algorithm": "RSA",
        "key_bits": {"unknown": "selected-by-argument", "argument": [1, 3]},
        "arguments": {"1": {"integer": "key_bits"}, "3": {"integer": "key_bits"}},
    }
    catalog = catalog_with({"Generate": rule})
    for site in (
        call("Generate", Literal(2048)),
        call("Generate", None, None, Literal(2048)),
    ):
        [[found]] = resolve(catalog, [site])
        assert found.classification is not None
        assert found.classification.key_bits == 2048
    [[found]] = resolve(catalog, [call("Generate")])
    assert found.classification is not None
    assert found.classification.key_bits == Unknown("selected-by-argument", (1, 3))
    assert found.classification.key_bits.to_dict() == {
        "unknown": "selected-by-argument",
        "argument": [1, 3],
    }


def test_des_selection_overrides_default() -> None:
    # DES's own key is 56 bits; a value may name a 40-bit DES key.
    rule = {
        "primitive": "block-cipher",
        "algorithm": unknown(1),
        "key_bits": {"unknown": "selected-by-argument", "argument": [1, 2]},
        "arguments": {
            "1": {
                "strings": {
                    "mek": {"algorithm": "DES", "key_bits": 40},
                    "des": {"algorithm": "DES"},
                }
            }
        },
    }
    catalog = catalog_with({"Generate": rule})
    mek, des = (
        resolve(catalog, [call("Generate", Literal(name))])[0]
        for name in ("mek", "des")
    )
    assert cells(mek) == [("DES", "", "40")]
    assert cells(des) == [("DES", "", "")]
    assert [r.classification and r.classification.key_bits for r in des] == [
        Unknown("selected-by-argument", (1, 2))
    ]


def test_argument_lists_are_checked() -> None:
    assert error({"Generate": {"algorithm": unknown([])}}) == (
        "'f.json': modules.m.symbols.Generate.algorithm: must be a registry "
        "algorithm, a list of two or more, or an unknown"
    )


def test_a_key_narrows_a_set_of_algorithms() -> None:
    # A padding that serves ECDSA and RSASSA-PKCS1; the key, which gives the
    # key length and curve, decides between them.
    pad = {"Pad": {"algorithm": ["ECDSA", "RSASSA-PKCS1"], "hash": "SHA-256"}}
    sign = {
        "primitive": "signature",
        "algorithm": {"unknown": "selected-by-argument", "argument": 2},
        "hash": {"unknown": "selected-by-argument", "argument": 2},
        "key_bits": unknown(1),
        "curve": unknown(1),
        "arguments": {"2": {"constants": pad}},
        "operation": "sign",
    }
    keys = {
        "Get": {"algorithm": "EC", "primitive": "signature", "curve": "P-256"},
        "Generate": {"algorithm": "RSA", "primitive": "signature", "key_bits": 2048},
    }
    catalog = catalog_with({"Encrypt": sign, "Pad": {}, **keys})

    def signed(*key: UsageSite) -> Classification:
        given = SiteValue(0) if key else None
        sites = [*key, call("Pad"), call("Encrypt", given, SiteValue(len(key)))]
        found = resolve(catalog, sites)[-1][0].classification
        assert found is not None
        return found

    ec = signed(call("Get"))
    assert (ec.algorithm, ec.curve, ec.hash) == ("ECDSA", "P-256", "SHA-256")
    rsa = signed(call("Generate"))
    assert (rsa.algorithm, rsa.key_bits) == ("RSASSA-PKCS1", 2048)
    either = signed()
    assert either.algorithm == frozenset({"ECDSA", "RSASSA-PKCS1"})


def test_permitted_lengths_do_not_transfer_as_a_key() -> None:
    catalog = catalog_with(
        {
            "Get": {"algorithm": "AES", "primitive": "block-cipher"},
            "Generate": {
                "algorithm": "AES",
                "primitive": "block-cipher",
                "key_bits": unknown(1),
            },
            "Encrypt": {
                "algorithm": "AES",
                "primitive": "block-cipher",
                "mode": unknown(1),
                "arguments": {"1": {"strings": {"cbc": {"mode": "cbc"}}}},
            },
        }
    )
    _, [generated], [cbc] = resolve(
        catalog,
        [call("Get"), call("Generate", SiteValue(0)), call("Encrypt", Literal("cbc"))],
    )
    assert generated.classification is not None
    assert generated.classification.key_bits == Unknown("selected-by-argument", 1)
    assert cbc.classification is not None
    assert cbc.classification.algorithm == "AES-CBC"
    assert cbc.classification.key_bits is None


def test_des_name_without_a_length_uses_the_default() -> None:
    rule = {
        "primitive": "block-cipher",
        "algorithm": unknown(1),
        "key_bits": unknown(1),
        "arguments": {"1": {"strings": {"des": {"algorithm": "DES"}}}},
    }
    catalog = catalog_with({"Generate": rule})
    [[resolved]] = resolve(catalog, [call("Generate", Literal("des"))])
    assert resolved.classification is not None
    assert resolved.classification.key_bits is None
    assert resolved.classification.setting("key_bits", default_registry()) == 56


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ({}, 56),
        ({"key_bits": 40}, 40),
        ({"key_bits": unknown(1)}, Unknown("selected-by-receiver")),
        ({"key_bits": {"unknown": "runtime-value"}}, Unknown("runtime-value")),
    ],
)
def test_des_receiver_uses_default_only_if_omitted(
    source: dict[str, Any], expected: int | Unknown
) -> None:
    catalog = catalog_with(
        {
            "Get": {"primitive": "block-cipher", "algorithm": "DES", **source},
            "Encrypt": {
                "primitive": "block-cipher",
                "operation": "encrypt",
                "algorithm": RECEIVER,
                "key_bits": RECEIVER,
            },
        }
    )
    _, [use] = resolve(catalog, [call("Get"), call("Encrypt", receiver=SiteValue(0))])
    c = use.classification
    assert c is not None
    assert c.setting("key_bits", default_registry()) == expected
    assert c.security_bits(default_registry()) == expected


def signing_rule(table: dict[str, Any]) -> dict[str, Any]:
    return {
        "asset_type": "certificate",
        "primitive": "signature",
        "algorithm": unknown(1),
        "curve": unknown(1),
        "key_bits": unknown(1),
        "hash": unknown(2),
        "operation": "sign",
        "arguments": {"1": table},
    }


SCHEMES = {"algorithms": {"EC": {"algorithm": "ECDSA"}}}


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"algorithms": {}}, "non-empty"),
        ({"algorithms": {"Bad": {"algorithm": "ECDSA"}}}, "unknown algorithm 'Bad'"),
        ({"algorithms": {"EC": {"algorithm": "Bad"}}}, "unknown algorithm 'Bad'"),
        ({"algorithms": {"EC": {"algorithm": "ECDH"}}}, "not a primitive"),
        (
            {"algorithms": {"EC": {"algorithm": "ECDSA", "hash": "SHA-1"}}},
            "'hash' is not selected by argument 1",
        ),
        (
            {"algorithms": {"EC": {"algorithm": "ECDSA", "key_bits": 256}}},
            "takes no key_bits",
        ),
        ({"algorithms": {"EC": {}}}, "missing 'algorithm'"),
        ({"algorithms": {"EC": [{"algorithm": "ECDSA"}]}}, "object"),
        ({"algorithms": {"EC": {"algorithm": unknown(2)}}}, "algorithm"),
        ({**SCHEMES, "constants": {"Pad": {"algorithm": "RSA"}}}, "cannot be combined"),
        ({"flags": SCHEMES}, "only"),
    ],
)
def test_invalid_algorithm_mapping(table: dict[str, Any], message: str) -> None:
    assert message in error({"Get": signing_rule(table)})


def test_mapping_must_select_the_algorithm_at_its_position() -> None:
    for position in (2, [1, 2]):
        rule = signing_rule({"table": "schemes"})
        rule["algorithm"] = unknown(position)
        assert "argument 1" in error({"Get": rule}, {"schemes": SCHEMES})


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ({"algorithm": "EC", "curve": "P-256"}, "ECDSA-P-256-SHA-256"),
        ({"algorithm": "RSA", "key_bits": 2048}, ""),
        ({"algorithm": ["EC", "RSA"]}, ""),
        ([{"algorithm": "EC"}, {"algorithm": "RSA"}], ""),
        ([{"algorithm": "EC"}, {"algorithm": "EC", "curve": "P-256"}], "ECDSA-SHA-256"),
    ],
)
def test_map_only_an_agreed_algorithm(
    source: dict[str, Any] | list[dict[str, Any]], expected: str
) -> None:
    keys = [
        {
            "asset_type": "related-crypto-material",
            "related_material": "private-key",
            **s,
        }
        for s in (source if isinstance(source, list) else [source])
    ]
    catalog = catalog_with(
        {
            "Generate": keys if len(keys) > 1 else keys[0],
            "Pad": {"primitive": "hash", "algorithm": "SHA-256"},
            "Get": signing_rule({"table": "schemes"}),
        },
        {"schemes": SCHEMES},
    )
    sites = [call("Generate"), call("Pad"), call("Get", SiteValue(0), SiteValue(1))]
    (found,) = resolve(catalog, sites)[-1]
    assert found.columns.algorithm == expected
    assert found.classification is not None
    assert found.classification.hash == "SHA-256"
    if not expected:
        assert found.classification.algorithm == Unknown("selected-by-argument", 1)


def test_mapped_scheme_must_allow_stated_parameters() -> None:
    rule = signing_rule({"algorithms": {"RSA": {"algorithm": "RSA"}}})
    rule["curve"] = "P-256"
    assert "'RSA' takes no curve" in error({"Get": rule})


@pytest.mark.parametrize(("key", "scheme"), [("Bogus", "RSA"), ("RSA", "Bogus")])
def test_registry_ids_in_unused_mappings(key: str, scheme: str) -> None:
    table = {"algorithms": {key: {"algorithm": scheme}}}
    assert "unknown algorithm 'Bogus'" in error({"Get": {}}, {"unused": table})


def test_mapping_respects_an_earlier_replacement() -> None:
    catalog = catalog_with(
        {
            "Generate": {"asset_type": "related-crypto-material", "algorithm": "EC"},
            "Get": {
                "primitive": "signature",
                "algorithm": unknown(2),
                "arguments": {
                    "1": {"strings": {"skip": [{"asset_type": "utility"}]}},
                    "2": SCHEMES,
                },
            },
        }
    )
    sites = [call("Generate"), call("Get", Literal("skip"), SiteValue(0))]
    (found,) = resolve(catalog, sites)[-1]
    assert found.classification == Classification(asset_type="utility")


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ({}, 56),
        ({"key_bits": 40}, 40),
        ({"key_bits": 56}, 56),
        ({"key_bits": unknown(1)}, Unknown("selected-by-argument", 1)),
        ({"key_bits": {"unknown": "runtime-value"}}, Unknown("runtime-value")),
    ],
)
def test_des_mapping_preserves_key_size_evidence(
    source: dict[str, Any], expected: int | Unknown
) -> None:
    use = {"primitive": "block-cipher", "algorithm": unknown(1), "key_bits": unknown(1)}
    mapping = {"algorithms": {"DES": {"algorithm": "DES"}}}
    catalog = catalog_with(
        {
            "Generate": {"primitive": "block-cipher", "algorithm": "DES", **source},
            "Get": use,
            "Encrypt": {**use, "arguments": {"1": mapping}},
        }
    )
    sites = [call("Generate"), call("Get", SiteValue(0)), call("Encrypt", SiteValue(0))]
    _, [direct], [mapped] = resolve(catalog, sites)
    assert mapped.classification == direct.classification
    c = mapped.classification
    assert c is not None
    assert c.setting("key_bits", default_registry()) == expected
    assert c.security_bits(default_registry()) == expected


FIXED_MAC_256 = {"primitive": "mac", "algorithm": "HMAC-SHA-256"}
FIXED_MAC_512 = {"primitive": "mac", "algorithm": "HMAC-SHA-512"}
EXPLICIT_MAC_256 = {"primitive": "mac", "algorithm": "HMAC", "hash": "SHA-256"}


@pytest.mark.parametrize(
    ("source", "digest"),
    [
        (FIXED_MAC_256, "SHA-256"),
        (FIXED_MAC_512, "SHA-512"),
        (EXPLICIT_MAC_256, "SHA-256"),
        ([FIXED_MAC_256, EXPLICIT_MAC_256], "SHA-256"),
        ([FIXED_MAC_256, FIXED_MAC_512], None),
        ({"primitive": "hash", "algorithm": "SHA-256"}, None),
    ],
)
def test_receiver_digest_requires_agreed_parameter(
    source: dict[str, str] | list[dict[str, str]], digest: str | None
) -> None:
    catalog = catalog_with(
        {
            "Generate": source,
            "Get": {
                "primitive": "mac",
                "algorithm": "HMAC",
                "hash": RECEIVER,
                "operation": "authenticate",
            },
        }
    )
    sites = [call("Generate"), call("Get", receiver=SiteValue(0))]
    _, [use] = resolve(catalog, sites)
    assert use.classification is not None
    if digest is None:
        assert use.classification.hash == Unknown("selected-by-receiver")
        assert use.columns.algorithm == "HMAC"
        assert use.evidence == ()
    else:
        assert use.classification.hash == digest
        assert use.columns.algorithm == f"HMAC-{digest}"
        assert use.evidence == (Evidence(None, None, sites[0].location, "m.Generate"),)
