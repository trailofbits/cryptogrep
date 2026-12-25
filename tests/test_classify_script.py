import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPOSITORY = Path(__file__).parent.parent
SCRIPT = REPOSITORY / "scripts" / "classify.py"
SNAPSHOTS = Path(__file__).parent / "snapshots"

SYMBOLS = {
    "library": "x",
    "version": 3,
    "modules": {
        "x/cipher": {
            "version": "1.0",
            "symbols": ["Helper", "NewAES", "NewDES", "Open"],
        },
        "x/hash": {"version": "1.0", "symbols": ["SHA256Sum"]},
    },
}
CLASSIFICATION = {
    "library": "x",
    "version": 3,
    "modules": {
        "x/cipher": {
            "version": "1.0",
            "default": {"note": "helpers"},
            "prefixes": {
                "New": {
                    "primitive": "block-cipher",
                    "algorithm": "AES",
                    "key_bits": {"unknown": "runtime-value"},
                }
            },
            "symbols": {
                "Open": {
                    "primitive": "aead",
                    "algorithm": "AES-GCM",
                    "operation": "decrypt",
                    "note": "UNSURE: maybe encrypt",
                }
            },
        }
    },
}


@pytest.fixture
def catalogs(tmp_path: Path) -> Path:
    directory = tmp_path / "catalogs" / "go"
    directory.mkdir(parents=True)
    (directory / "x.json").write_text(json.dumps(SYMBOLS))
    (directory / "x.classification.json").write_text(json.dumps(CLASSIFICATION))
    return tmp_path / "catalogs"


# The type cells of AES and RSA are empty: each has several primitives.
AES_TYPES = ""
RSA_TYPES = ""


def run(*arguments: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(SCRIPT), *map(str, arguments)],
        capture_output=True,
        encoding="utf-8",
        cwd=REPOSITORY,
    )


def test_snapshot(catalogs: Path) -> None:
    result = run("snapshot", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        "x/cipher\tHelper\t\tlibrary\t\t\t\tdefault\n"
        "x/cipher\tNewAES\tAES\tblock cipher\t\t\t"
        "primitive=block-cipher;key_bits=runtime-value\tprefix:New\n"
        "x/cipher\tNewDES\tAES\tblock cipher\t\t\t"
        "primitive=block-cipher;key_bits=runtime-value\tprefix:New\n"
        "x/cipher\tOpen\tAES-GCM\tAEAD\tdecrypt\t\tprimitive=aead\tsymbol\n"
        "x/hash\tSHA256Sum\t\t\t\t\t\t\n"
    )


def test_check_reports_lint_hits_and_unclassified_symbols(catalogs: Path) -> None:
    result = run("check", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 1
    assert result.stdout == (
        "lint: x/cipher.NewDES: names DES, which prefix New does not reflect\n"
        "unclassified: x/hash.SHA256Sum\n"
    )


def test_check_reports_contradictory_facts(catalogs: Path) -> None:
    contradictory = {
        "library": "x",
        "version": 3,
        "modules": {
            "x/cipher": {
                "version": "1.0",
                "symbols": {
                    "Helper": {"operation": "compare"},
                    "NewDES": {
                        "primitive": "signature",
                        "algorithm": ["Ed25519", "ECDSA"],
                        "curve": "P-256",
                    },
                    "Open": {
                        "primitive": "signature",
                        "algorithm": ["ECDSA", "RSA"],
                        "curve": "P-256",
                    },
                },
            },
            "x/hash": {
                "version": "1.0",
                "symbols": {
                    "SHA256Sum": {
                        "asset_type": "related-crypto-material",
                        "related_material": "private-key",
                        "algorithm": ["AES", "BLS"],
                        "curve": "P-256",
                    }
                },
            },
        },
    }
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(contradictory))
    result = run("check", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 1
    assert result.stdout == (
        "lint: x/cipher symbol Helper: operation without an asset type\n"
        "lint: x/cipher symbol NewDES: curve P-256 is not the curve of Ed25519\n"
        "lint: x/hash symbol SHA256Sum: curve P-256 does not apply to AES or BLS\n"
        "unclassified: x/cipher.NewAES\n"
    )


NEUTRAL = ["One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"]


def check_rules_of(catalogs: Path, symbols: dict[str, Any]) -> tuple[int, str]:
    """Runs `check` on a library whose module x/k has the `NEUTRAL` symbols."""
    catalog = {
        "library": "x",
        "version": 3,
        "modules": {"x/k": {"version": "1.0", "symbols": NEUTRAL}},
    }
    (catalogs / "go" / "x.json").write_text(json.dumps(catalog))
    rules = {"version": "1.0", "default": {"note": "helpers"}, "symbols": symbols}
    classification = {"library": "x", "version": 3, "modules": {"x/k": rules}}
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(classification))
    result = run("check", "go", "x", "--catalogs", catalogs)
    return result.returncode, result.stdout


def test_check_reports_facts_that_do_not_fit_the_algorithm(catalogs: Path) -> None:
    private_key = {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
    }
    symbols = {
        "One": {"primitive": "block-cipher"},
        "Two": {"key_bits": 128},
        "Three": {"primitive": "signature", "algorithm": "ECDSA", "curve": "BLS12-381"},
        "Four": {"primitive": "signature", "algorithm": "BLS", "curve": "P-256"},
        "Five": {"primitive": "signature", "algorithm": "EdDSA", "curve": "P-256"},
        "Seven": {**private_key, "algorithm": "SHA-256"},
        "Eight": {**private_key, "algorithm": ["HMAC", "SHA3-256"]},
    }
    assert check_rules_of(catalogs, symbols) == (
        1,
        "lint: x/k symbol Eight: related material names the hash SHA3-256\n"
        "lint: x/k symbol Five: curve P-256 is not a curve of EdDSA\n"
        "lint: x/k symbol Four: curve P-256 does not apply to BLS\n"
        "lint: x/k symbol One: algorithm asset without an algorithm\n"
        "lint: x/k symbol Seven: related material names the hash SHA-256\n"
        "lint: x/k symbol Three: curve BLS12-381 does not apply to ECDSA\n"
        "lint: x/k symbol Two: algorithm asset without an algorithm\n",
    )


def test_check_accepts_facts_that_fit_the_algorithm(catalogs: Path) -> None:
    symbols = {
        "One": {"primitive": "aead", "algorithm": {"unknown": "set-elsewhere"}},
        "Two": {"primitive": "signature", "algorithm": "BLS", "curve": "BLS12-381"},
        # EdDSA on Edwards448 is written as the variant, which fixes it.
        "Three": {
            "primitive": "signature",
            "algorithm": "Ed448",
            "curve": "Edwards448",
        },
        "Four": {
            "primitive": "signature",
            "algorithm": ["ECDSA", "RSA"],
            "key_bits": 2048,
            "curve": "P-256",
        },
        "Five": {
            "asset_type": "related-crypto-material",
            "related_material": "key",
            "algorithm": "HMAC",
        },
        "Six": {
            "primitive": "signature",
            "algorithm": "ECDSA",
            "curve": "brainpoolP256r1",
        },
        "Seven": {"primitive": "mac", "algorithm": "HMAC", "hash": "SHA-256"},
        "Eight": {
            "asset_type": "related-crypto-material",
            "related_material": "digest",
            "algorithm": "SHA-256",
        },
        # A certificate names no algorithm of its own.
        "Nine": {"asset_type": "certificate"},
    }
    assert check_rules_of(catalogs, symbols) == (0, "")


def test_check_reports_an_algorithm_and_curve_that_a_variant_fixes(
    catalogs: Path,
) -> None:
    # Facts known before a scan name the variant; a value that gives the
    # curve alone (NewAES) leaves the rename to the scan.
    classification = {
        "library": "x",
        "version": 3,
        "tables": {
            "kems": {
                "integers": {
                    "16": {"algorithm": "DHKEM", "curve": "P-256"},
                    "32": {"algorithm": "DHKEM-X25519"},
                }
            }
        },
        "modules": {
            "x/cipher": {
                "version": "1.0",
                "symbols": {
                    "Helper": {
                        "primitive": "kem",
                        "algorithm": {"unknown": "selected-by-argument", "argument": 1},
                        "curve": {"unknown": "selected-by-argument", "argument": 1},
                        "arguments": {"1": {"table": "kems"}},
                    },
                    "NewAES": {
                        "primitive": "key-agreement",
                        "algorithm": "ECDH",
                        "curve": {"unknown": "selected-by-argument", "argument": 1},
                        "arguments": {
                            "1": {
                                "integers": {
                                    "1": {"curve": "Curve25519"},
                                    "2": [
                                        {
                                            "primitive": "key-agreement",
                                            "algorithm": "ECDH",
                                            "curve": "Curve448",
                                        }
                                    ],
                                }
                            }
                        },
                    },
                    "NewDES": {
                        "primitive": "signature",
                        "algorithm": "EdDSA",
                        "curve": "Edwards25519",
                    },
                    "Open": {"primitive": "kem", "algorithm": "DHKEM"},
                },
            },
            "x/hash": {
                "version": "1.0",
                "default": {"primitive": "hash", "algorithm": "SHA-256"},
            },
        },
    }
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(classification))
    result = run("check", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 1
    assert result.stdout == (
        "lint: x/cipher symbol NewDES: EdDSA on curve Edwards25519 is Ed25519\n"
        "lint: x/cipher symbol NewAES argument 1 2: ECDH on curve Curve448 is "
        "X448\n"
        "lint: table kems 16: DHKEM on curve P-256 is DHKEM-P-256\n"
    )


def test_check_reports_load_errors_of_a_draft(catalogs: Path, tmp_path: Path) -> None:
    draft = tmp_path / "draft.json"
    draft.write_text(json.dumps({**CLASSIFICATION, "version": 2}))
    result = run("check", "go", "x", "--catalogs", catalogs, "--file", draft)
    assert result.returncode == 1
    assert result.stdout == f"'{draft}': version: must be 3\n"


def test_check_runs_acceptance_queries(catalogs: Path, tmp_path: Path) -> None:
    acceptance = tmp_path / "acceptance" / "go"
    acceptance.mkdir(parents=True)
    queries = [
        {"module": "x/cipher", "symbol": "Open", "algorithm": "AES-GCM"},
        {"module": "x/cipher", "symbol": "NewDES", "algorithm": "DES", "bits": "56"},
    ]
    (acceptance / "x.json").write_text(json.dumps(queries))
    arguments = ["--catalogs", catalogs, "--acceptance", tmp_path / "acceptance"]
    result = run("check", "go", "x", *arguments)
    assert result.returncode == 1
    assert (
        "acceptance: x/cipher.NewDES: algorithm is 'AES', expected 'DES'\n"
        "acceptance: x/cipher.NewDES: bits is '', expected '56'\n"
    ) in result.stdout


def test_check_passes_a_complete_library(catalogs: Path) -> None:
    complete = json.loads(json.dumps(CLASSIFICATION))
    complete["modules"]["x/cipher"]["symbols"]["NewDES"] = {
        "primitive": "block-cipher",
        "algorithm": "DES",
    }
    complete["modules"]["x/hash"] = {
        "version": "1.0",
        "default": {"primitive": "hash", "algorithm": "SHA-256"},
    }
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(complete))
    result = run("check", "go", "x", "--catalogs", catalogs)
    assert (result.returncode, result.stdout) == (0, "")


def test_check_reports_modules_reviewed_against_another_version(
    catalogs: Path,
) -> None:
    complete = json.loads(json.dumps(CLASSIFICATION))
    complete["modules"]["x/cipher"]["version"] = "0.9"
    complete["modules"]["x/cipher"]["symbols"]["NewDES"] = {
        "primitive": "block-cipher",
        "algorithm": "DES",
    }
    complete["modules"]["x/hash"] = {
        "default": {"primitive": "hash", "algorithm": "SHA-256"}
    }
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(complete))
    result = run("check", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 1
    assert result.stdout == (
        "version: x/cipher: reviewed against 0.9, the catalog has 1.0\n"
        "version: x/hash: no version recorded\n"
    )


def test_review(catalogs: Path) -> None:
    result = run("review", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        "# Classification review: x (go)\n"
        "\n"
        "## Needs attention\n"
        "\n"
        "| # | Module | Symbol | Rule | Algorithm | Type | Why |\n"
        "|---|---|---|---|---|---|---|\n"
        "| 1 | `x/cipher` | `NewDES` | prefix `New` | AES | block cipher "
        "| names DES |\n"
        "| 2 | `x/cipher` | `Open` | symbol `Open` | AES-GCM | AEAD "
        "| UNSURE: maybe encrypt |\n"
        "| 3 | `x/hash` | `SHA256Sum` | | | | no rule |\n"
        "\n"
        "## Rules\n"
        "\n"
        "| # | Module | Rule | Algorithm | Type | Operation | Bits | Other facts "
        "| Symbols | Examples | Note |\n"
        "|---|---|---|---|---|---|---|---|---|---|---|\n"
        "| 4 | `x/cipher` | default | | library | | | | 1 | `Helper` "
        "| helpers |\n"
        "| 5 | `x/cipher` | prefix `New` | AES | block cipher | | "
        "| primitive: block-cipher, key_bits: runtime-value | 2 "
        "| `NewAES`, `NewDES` | |\n"
        "| 6 | `x/cipher` | symbol `Open` | AES-GCM | AEAD | decrypt | "
        "| primitive: aead | 1 | | UNSURE: maybe encrypt |\n"
    )


def test_review_shows_facts_selected_by_arguments() -> None:
    result = run("review", "go", "crypto")
    assert result.returncode == 0, result.stderr
    assert (
        "| `crypto/cipher` | prefix `NewGCM` | | AEAD | | "
        "| primitive: aead, algorithm: selected-by-argument (argument 1), mode: gcm |"
    ) in result.stdout


def test_packet(catalogs: Path) -> None:
    result = run("packet", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 0, result.stderr
    packet = result.stdout
    assert packet.startswith("You classify the symbols of the library below")
    assert "## Vocabulary" in packet
    assert "- operation: generate-random, generate-key," in packet
    assert "## Registry" in packet
    assert "- `AES`: aead, block-cipher, key-wrap, mac; basis symmetric" in packet
    assert "- `P-256` (aliases: " in packet
    assert "### `x/cipher` (version 1.0)" in packet
    assert "`version`, the catalog version of the module" in packet
    assert "- `NewDES`: names DES" in packet


def test_packet_numbers_the_parameters_that_the_catalog_names(catalogs: Path) -> None:
    symbols = json.loads(json.dumps(SYMBOLS))
    symbols["modules"]["x/cipher"]["parameters"] = {"NewAES": ["key", "size"]}
    (catalogs / "go" / "x.json").write_text(json.dumps(symbols))
    result = run("packet", "go", "x", "--catalogs", catalogs)
    assert result.returncode == 0, result.stderr
    assert "- `NewAES`: names AES; parameters 1 `key`, 2 `size`" in result.stdout


SNAPSHOTTED = [
    ("cpp", "commoncrypto"),
    ("cpp", "libsodium"),
    ("cpp", "mbedtls"),
    ("cpp", "openssl"),
    ("cpp", "security"),
    ("cpp", "windows-cng"),
    ("cpp", "windows-cryptoapi"),
    ("go", "crypto"),
    ("go", "tink"),
    ("go", "x-crypto"),
    ("java", "bouncycastle"),
    ("java", "jdk"),
    ("javascript", "jose"),
    ("javascript", "jsonwebtoken"),
    ("javascript", "node"),
    ("javascript", "webcrypto"),
    ("python", "bcrypt"),
    ("python", "cryptography"),
    ("python", "hashlib"),
    ("python", "hmac"),
    ("python", "secrets"),
    ("python", "ssl"),
    ("rust", "ring"),
    ("rust", "sha2"),
    ("rust", "sha3"),
    ("swift", "cryptokit"),
    ("swift", "cryptoextras"),
    ("swift", "commoncrypto"),
    ("swift", "security"),
]


@pytest.mark.parametrize(("language", "library"), SNAPSHOTTED)
def test_snapshot_is_up_to_date(language: str, library: str) -> None:
    result = run("snapshot", language, library)
    assert result.returncode == 0, result.stderr
    snapshot = SNAPSHOTS / language / f"{library}.tsv"
    assert result.stdout == snapshot.read_text(encoding="utf-8")


@pytest.mark.parametrize(("language", "library"), SNAPSHOTTED)
def test_passes_check(language: str, library: str) -> None:
    result = run("check", language, library)
    assert (result.returncode, result.stdout) == (0, "")


TYPED = {
    "library": "t",
    "version": 3,
    "modules": {
        "m": {
            "version": "1.0",
            "symbols": [
                "AEAD",
                "Block",
                "Config",
                "Config.MinVersion",
                "Config.Rand",
                "Hash",
                "Hash.Write",
                "HashFunc",
                "NewGCM",
                "Reader",
            ],
            "types": {
                "AEAD": [{"module": "crypto/cipher", "name": "Block"}],
                "Block": [],
                "Config": [],
                "Hash": [],
            },
            "returns": {"NewGCM": [{"module": "crypto/cipher", "name": "AEAD"}, None]},
            "fields": {
                "Config.Rand": {"module": "io", "name": "Reader"},
                "Reader": {"module": "io", "name": "Reader"},
            },
        }
    },
}


def typed_catalogs(tmp_path: Path, classification: dict[str, Any] | None) -> Path:
    directory = tmp_path / "catalogs" / "go"
    directory.mkdir(parents=True)
    (directory / "t.json").write_text(json.dumps(TYPED))
    if classification is not None:
        (directory / "t.classification.json").write_text(json.dumps(classification))
    return tmp_path / "catalogs"


def test_packet_shows_the_kind_of_each_symbol(tmp_path: Path) -> None:
    result = run("packet", "go", "t", "--catalogs", typed_catalogs(tmp_path, None))
    assert result.returncode == 0, result.stderr
    lines = set(result.stdout.splitlines())
    assert {
        "- `Block`: type",
        "- `AEAD`: type, bases crypto/cipher.Block",
        "- `NewGCM`: returns crypto/cipher.AEAD, unknown",
        "- `Config.Rand`: field, type io.Reader",
        "- `Config.MinVersion`: member of `Config`",
        "- `Hash.Write`: member of `Hash`",
        "- `Reader`: value, type io.Reader",
        "- `HashFunc`",
    } <= lines


def test_check_flags_a_prefix_covering_members_and_other_symbols(
    tmp_path: Path,
) -> None:
    classification = {
        "library": "t",
        "version": 3,
        "modules": {
            "m": {
                "version": "1.0",
                "default": {},
                "prefixes": {
                    "Hash": {"algorithm": {"unknown": "selected-by-receiver"}},
                    "Config.": {},
                },
            }
        },
    }
    catalogs = typed_catalogs(tmp_path, classification)
    result = run("check", "go", "t", "--catalogs", catalogs)
    assert result.stdout == (
        "lint: m.Hash: prefix covers members of 'Hash' and other symbols; "
        "use 'Hash.' for its members\n"
    )


def test_snapshot_and_review_list_each_of_several_classifications(
    catalogs: Path,
) -> None:
    several = json.loads(json.dumps(CLASSIFICATION))
    several["modules"]["x/cipher"]["symbols"]["NewDES"] = [
        {"primitive": "block-cipher", "algorithm": "DES"},
        {"primitive": "hash", "algorithm": "SHA-1", "note": "the suite's hash"},
    ]
    (catalogs / "go" / "x.classification.json").write_text(json.dumps(several))
    result = run("snapshot", "go", "x", "--catalogs", catalogs)
    assert (
        "x/cipher\tNewDES\tDES\tblock cipher\t\t56\tprimitive=block-cipher\tsymbol\n"
        "x/cipher\tNewDES\tSHA-1\thash\t\t\tprimitive=hash\tsymbol\n"
    ) in result.stdout
    review = run("review", "go", "x", "--catalogs", catalogs).stdout
    assert "| symbol `NewDES` | DES | block cipher |" in review
    assert "| symbol `NewDES` | SHA-1 | hash |" in review
    check = run("check", "go", "x", "--catalogs", catalogs)
    assert check.stdout == "unclassified: x/hash.SHA256Sum\n"


def test_check_flags_members_left_to_the_default_of_a_classified_constructor(
    tmp_path: Path,
) -> None:
    signer = {"module": "k", "name": "Signer"}
    symbols = {
        "library": "k",
        "version": 3,
        "modules": {
            "k": {
                "version": "1.0",
                "symbols": [
                    "Client",
                    "Client.Close",
                    "NewClient",
                    "NewSigner",
                    "Signer",
                    "Signer.Close",
                    "Signer.Sign",
                ],
                "types": {"Client": [], "Signer": []},
                "returns": {
                    "NewClient": [{"module": "k", "name": "Client"}],
                    "NewSigner": [signer, None],
                },
            }
        },
    }
    remote = {"primitive": "signature", "algorithm": {"unknown": "set-elsewhere"}}
    classification = {
        "library": "k",
        "version": 3,
        "modules": {
            "k": {
                "version": "1.0",
                "default": {},
                "symbols": {
                    "NewSigner": {**remote, "operation": "sign"},
                    "Signer.Sign": {**remote, "operation": "sign"},
                    "Signer.Close": {},
                },
            }
        },
    }
    directory = tmp_path / "catalogs" / "go"
    directory.mkdir(parents=True)
    (directory / "k.json").write_text(json.dumps(symbols))
    (directory / "k.classification.json").write_text(json.dumps(classification))
    result = run("check", "go", "k", "--catalogs", tmp_path / "catalogs")
    assert result.stdout == (
        "lint: k.Signer: default covers it, but NewSigner, which returns "
        "'Signer', is classified\n"
    )


ARGUMENT_SYMBOLS = {
    "library": "x",
    "version": 3,
    "modules": {
        "x/evp": {
            "version": "1.0",
            "symbols": ["Fetch", "Generate", "Encrypt", "PAD_OAEP", "Lookup"],
        }
    },
}
SELECTED = {"unknown": "selected-by-argument", "argument": 1}
ARGUMENT_CLASSIFICATION = {
    "library": "x",
    "version": 3,
    "tables": {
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
        },
        "unused": {"strings": {"x": {}}},
    },
    "modules": {
        "x/evp": {
            "version": "1.0",
            "symbols": {
                "Fetch": {
                    "primitive": ["aead", "block-cipher"],
                    "algorithm": SELECTED,
                    "key_bits": SELECTED,
                    "mode": SELECTED,
                    "arguments": {"1": {"table": "ciphers"}},
                },
                "Generate": {
                    "primitive": ["public-key-encryption", "signature"],
                    "algorithm": "RSA",
                    "operation": "generate-key",
                    "key_bits": {"unknown": "selected-by-argument", "argument": 2},
                    "arguments": {"2": {"integer": "key_bits", "integers": {"0": {}}}},
                },
                "Encrypt": {
                    "primitive": "public-key-encryption",
                    "algorithm": SELECTED,
                    "operation": "encrypt",
                    "arguments": {
                        "1": {"constants": {"PAD_OAEP": {"algorithm": "RSAES-OAEP"}}}
                    },
                },
                "PAD_OAEP": {},
                "Lookup": {
                    "algorithm": SELECTED,
                    "note": "the name is a string literal",
                },
            },
        }
    },
}


@pytest.fixture
def argument_catalogs(tmp_path: Path) -> Path:
    directory = tmp_path / "catalogs" / "cpp"
    directory.mkdir(parents=True)
    (directory / "x.json").write_text(json.dumps(ARGUMENT_SYMBOLS))
    (directory / "x.classification.json").write_text(
        json.dumps(ARGUMENT_CLASSIFICATION)
    )
    return tmp_path / "catalogs"


def test_snapshot_lists_argument_rules_and_table_values(
    argument_catalogs: Path,
) -> None:
    result = run("snapshot", "cpp", "x", "--catalogs", argument_catalogs)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert (
        "x/evp\tEncrypt #1 PAD_OAEP\tRSAES-OAEP\tpublic-key encryption\tencrypt"
        "\t\tprimitive=public-key-encryption\tsymbol"
    ) in lines
    assert (
        "x/evp\tFetch #1 table ciphers\t\t\t\t\t"
        "primitive=aead,block-cipher;"
        "algorithm=selected-by-argument:1;mode=selected-by-argument:1;"
        "key_bits=selected-by-argument:1\tsymbol"
    ) in lines
    assert (
        f"x/evp\tGenerate #2 integer → key_bits\tRSA\t{RSA_TYPES}"
        "\tgenerate-key\t"
        "\tprimitive=public-key-encryption,signature;"
        "key_bits=selected-by-argument:2\tsymbol"
    ) in lines
    # A value that says nothing about the key length leaves it unknown.
    assert (
        f"x/evp\tGenerate #2 0\tRSA\t{RSA_TYPES}"
        "\tgenerate-key\t"
        "\tprimitive=public-key-encryption,signature;"
        "key_bits=selected-by-argument:2\tsymbol"
    ) in lines
    assert (
        "x/evp\ttable ciphers: 'des-ede3-cbc'\t3DES-168-CBC\tblock cipher\t\t112"
        "\tprimitive=block-cipher;mode=cbc;key_bits=168\tsymbol"
    ) in lines


def test_snapshot_lists_whole_names(tmp_path: Path) -> None:
    classification = json.loads(json.dumps(ARGUMENT_CLASSIFICATION))
    classification["tables"]["transforms"] = {
        "case": "insensitive",
        "split": {"separator": "/", "join": "merge"},
        "whole": {"aes": {"algorithm": "AES", "mode": "ecb"}},
        "strings": {"aes": {"algorithm": "AES"}, "gcm": {"mode": "gcm"}},
    }
    classification["modules"]["x/evp"]["symbols"]["Lookup"] = {
        "primitive": "block-cipher",
        "algorithm": SELECTED,
        "mode": SELECTED,
        "arguments": {"1": {"table": "transforms"}},
    }
    directory = tmp_path / "catalogs" / "cpp"
    directory.mkdir(parents=True)
    (directory / "x.json").write_text(json.dumps(ARGUMENT_SYMBOLS))
    (directory / "x.classification.json").write_text(json.dumps(classification))
    result = run("snapshot", "cpp", "x", "--catalogs", tmp_path / "catalogs")
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if "transforms:" in line]
    assert [line.split("\t")[1:3] for line in lines] == [
        ["table transforms: whole 'aes'", "AES-ECB"],
        ["table transforms: 'aes'", "AES"],
        ["table transforms: 'gcm'", ""],
    ]


def test_check_reports_unused_tables_and_rules_to_write(
    argument_catalogs: Path,
) -> None:
    result = run("check", "cpp", "x", "--catalogs", argument_catalogs)
    assert "table 'unused' is used by no rule" in result.stdout.splitlines()
    assert (
        "lint: x/evp.Lookup: argument 1 selects algorithm, and the note "
        "names a literal or constant, but no rule reads it"
    ) in result.stdout.splitlines()


def test_review_lists_argument_rules(argument_catalogs: Path) -> None:
    result = run("review", "cpp", "x", "--catalogs", argument_catalogs)
    assert result.returncode == 0, result.stderr
    assert "## Argument rules" in result.stdout
    assert "| `x/evp` | Fetch #1 table ciphers |" in result.stdout
    row = "| `x/evp` | table ciphers: 'aes-128-gcm' | AES-128-GCM | AEAD | | 128 |"
    assert row in result.stdout


def test_tables_named_by_properties_and_items_are_used(tmp_path: Path) -> None:
    classification = json.loads(json.dumps(ARGUMENT_CLASSIFICATION))
    del classification["tables"]["unused"]
    classification["tables"]["names"] = {
        "strings": {"aes": {"algorithm": "AES"}},
        "properties": {"name": {"table": "names"}, "cipher": {"table": "nested"}},
    }
    classification["tables"]["nested"] = {"strings": {"des": {"algorithm": "DES"}}}
    classification["tables"]["each"] = {"strings": {"rc4": {"algorithm": "RC4"}}}
    classification["modules"]["x/evp"]["symbols"]["Lookup"] = {
        "primitive": "block-cipher",
        "algorithm": SELECTED,
        "arguments": {"1": {"table": "names"}},
    }
    classification["modules"]["x/evp"]["symbols"]["Generate"] = {
        "primitive": "stream-cipher",
        "algorithm": SELECTED,
        "arguments": {"1": {"items": {"table": "each"}}},
    }
    directory = tmp_path / "catalogs" / "cpp"
    directory.mkdir(parents=True)
    (directory / "x.json").write_text(json.dumps(ARGUMENT_SYMBOLS))
    (directory / "x.classification.json").write_text(json.dumps(classification))
    result = run("check", "cpp", "x", "--catalogs", tmp_path / "catalogs")
    assert not [
        line for line in result.stdout.splitlines() if "used by no rule" in line
    ]


def test_check_stops_at_a_primitive_left_to_the_algorithm(catalogs: Path) -> None:
    # Facts known before a scan are written in the classification.
    status, output = check_rules_of(
        catalogs, {"One": {"algorithm": "RSASSA-PKCS1", "operation": "sign"}}
    )
    assert status == 1
    assert output.endswith(
        "modules.x/k.symbols.One: names no primitive, but RSASSA-PKCS1 has only "
        "the primitive signature\n"
    )


def test_snapshot_algorithm_mapping(argument_catalogs: Path) -> None:
    path = argument_catalogs / "cpp/x.classification.json"
    data = json.loads(path.read_text())
    mapping = {
        "algorithms": {
            "EC": {"algorithm": "ECDSA"},
            "Ed25519": {"algorithm": "Ed25519"},
        }
    }
    data["tables"]["unused"] = mapping
    data["modules"]["x/evp"]["symbols"]["Lookup"] = {
        "primitive": "signature",
        "algorithm": SELECTED,
        "operation": "sign",
        "hash": {"unknown": "selected-by-argument", "argument": 2},
        "arguments": {"1": mapping},
    }
    path.write_text(json.dumps(data))
    result = run("snapshot", "cpp", "x", "--catalogs", argument_catalogs)
    assert result.returncode == 0, result.stderr
    assert "Lookup #1 algorithm EC\tECDSA\tsignature\tsign" in result.stdout
    assert (
        "Lookup #1 algorithm Ed25519\tEd25519\tsignature\tsign\t128"
        "\tprimitive=signature\tsymbol" in result.stdout
    )
    review = run("review", "cpp", "x", "--catalogs", argument_catalogs)
    assert "Lookup #1 algorithm EC | ECDSA | signature | sign" in review.stdout
    result = run("check", "cpp", "x", "--catalogs", argument_catalogs)
    assert "table 'unused' is used by no rule" in result.stdout
