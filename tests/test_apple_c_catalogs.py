"""The C catalogs of Apple's Security and CommonCrypto, for C and Objective-C."""

import json
from pathlib import Path
from typing import Any

from cryptogrep.scanner import create_scanner

ROOT = Path(__file__).parent.parent
CPP = ROOT / "src" / "cryptogrep" / "catalogs" / "cpp"
SWIFT = ROOT / "src" / "cryptogrep" / "catalogs" / "swift"
NAMES = ROOT / "scripts" / "catalogs" / "apple-c-names.tsv"


def module(name: str) -> tuple[str, dict[str, Any]]:
    data = json.loads((CPP / f"{name.lower()}.json").read_text())
    assert data["library"] == name
    [(key, entry)] = data["modules"].items()
    return key, entry


def test_security_c_catalog() -> None:
    key, entry = module("Security")
    assert key == "Security/Security.h"
    assert {"Security/SecKey.h", "Foundation/Foundation.h"} <= set(entry["paths"])
    for name in (
        "SecKeyCreateRandomKey",
        "kSecKeyAlgorithmRSASignatureRaw",
        "kSecAttrKeyTypeRSA",
        "SecItemAdd",
        "SecKeyRef",
    ):
        assert name in entry["symbols"], name
    assert "SecKeyRef" in entry["types"]


def test_commoncrypto_c_catalog() -> None:
    key, entry = module("CommonCrypto")
    assert key == "CommonCrypto/CommonCrypto.h"
    assert "CommonCrypto/CommonDigest.h" in entry["paths"]
    for name in ("CC_SHA1", "CCCrypt", "kCCAlgorithm3DES", "kCCOptionECBMode"):
        assert name in entry["symbols"], name


def test_c_names_cover_the_c_catalogs() -> None:
    rows = [line.split("\t") for line in NAMES.read_text().splitlines()]
    for library in ("Security", "CommonCrypto"):
        swift = json.loads((SWIFT / f"{library.lower()}.json").read_text())
        [entry] = swift["modules"].values()
        mapped = {c for m, n, c in rows if m == library and n in entry["symbols"]}
        assert mapped == set(module(library)[1]["symbols"]), library


def test_objective_c_file_with_apple_catalogs(tmp_path: Path) -> None:
    source = tmp_path / "a.m"
    source.write_text(
        "#import <Foundation/Foundation.h>\n"
        "#import <CommonCrypto/CommonDigest.h>\n"
        "void f(NSData *d, unsigned char *out) {\n"
        "    CC_SHA1(d.bytes, (CC_LONG)d.length, out);\n"
        "    SecRandomCopyBytes(kSecRandomDefault, 16, out);\n"
        "}\n"
    )
    scanner = create_scanner(["cpp"])
    found = [(f.library, f.symbol) for f in scanner.scan([source]).findings]
    assert found == [
        ("CommonCrypto", "CC_SHA1"),
        ("Security", "SecRandomCopyBytes"),
        ("Security", "kSecRandomDefault"),
    ]
