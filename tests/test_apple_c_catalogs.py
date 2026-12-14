"""The C catalogs of Apple's Security and CommonCrypto, for C and Objective-C."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from cryptogrep.registry import default_registry
from cryptogrep.scanner import create_scanner

ROOT = Path(__file__).parent.parent
CPP = ROOT / "src" / "cryptogrep" / "catalogs" / "cpp"
SWIFT = ROOT / "src" / "cryptogrep" / "catalogs" / "swift"
NAMES = ROOT / "scripts" / "catalogs" / "apple-c-names.tsv"
# Names that only C has, with their hand-written rules.
C_ONLY = ROOT / "scripts" / "catalogs" / "apple-c-only.json"


def module(name: str) -> tuple[str, dict[str, Any]]:
    data = json.loads((CPP / f"{name.lower()}.json").read_text())
    assert data["library"] == name
    [(key, entry)] = data["modules"].items()
    return key, entry


def test_security_c_catalog() -> None:
    key, entry = module("Security")
    assert key == "Security/Security.h"
    assert {
        "Security/SecKey.h",
        "Foundation/Foundation.h",
        "XCTest/XCTest.h",
    } <= set(entry["paths"])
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
        only = json.loads(C_ONLY.read_text()).get(library, {}).get("symbols", {})
        assert mapped | set(only) == set(module(library)[1]["symbols"]), library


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


def test_c_classifications_are_the_swift_ones() -> None:
    # The C rules are made from the Swift rules by apple_c.py, one exact
    # rule per C name, so that both say the same.
    script = ROOT / "scripts" / "catalogs" / "apple_c.py"
    for library in ("Security", "CommonCrypto"):
        swift = SWIFT / f"{library.lower()}.classification.json"
        module = f"{library}/{library}.h"
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "classification",
                str(NAMES),
                str(swift),
                module,
                "--c-only",
                str(C_ONLY),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        c = CPP / f"{library.lower()}.classification.json"
        assert json.loads(result.stdout) == json.loads(c.read_text()), library


def test_names_only_c_has() -> None:
    # Swift does not import APIs deprecated before it, nor the zero value of
    # an options type, but C code still uses them.
    only = json.loads(C_ONLY.read_text())["Security"]["symbols"]
    _, entry = module("Security")
    rules = json.loads((CPP / "security.classification.json").read_text())
    [c] = rules["modules"].values()
    for name in (
        "SSLSetEnableCertVerify",
        "SSLSetAllowsAnyRoot",
        "SSLSetAllowsExpiredCerts",
        "SSLSetAllowsExpiredRoots",
        "SSLSetProtocolVersionEnabled",
        "SSLSetProtocolVersion",
        "kSecPaddingNone",
        "SecKeyGenerate",
        "SecTrustGetResult",
    ):
        assert name in only, name
        assert name in entry["symbols"], name
        assert c["symbols"][name] == only[name], name
    paddings = rules["tables"]["sec-encryption-paddings"]["flags"]["constants"]
    assert paddings["kSecPaddingNone"] == {"algorithm": "RSA", "padding": "raw"}


def test_objective_c_file_with_names_only_c_has(tmp_path: Path) -> None:
    source = tmp_path / "a.m"
    source.write_text(
        "#import <Security/Security.h>\n"
        "void f(SSLContextRef ctx, SecKeyRef k, uint8_t *p, uint8_t *c, size_t *n) {\n"
        "    SSLSetEnableCertVerify(ctx, false);\n"
        "    SecKeyEncrypt(k, kSecPaddingNone, p, 256, c, n);\n"
        "}\n"
    )
    scanner = create_scanner(["cpp"])
    found = [
        (f.symbol, f.classification.to_dict(default_registry()).get("padding"))
        for f in scanner.scan([source]).findings
        if f.classification is not None
    ]
    assert found == [
        ("SSLContextRef", None),
        ("SecKeyRef", None),
        ("SSLSetEnableCertVerify", None),
        ("SecKeyEncrypt", "raw"),
        ("kSecPaddingNone", "raw"),
    ]
