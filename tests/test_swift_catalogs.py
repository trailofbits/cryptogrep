"""The built-in Swift catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol

SWIFT = Path(__file__).parent.parent / "src" / "cryptogrep" / "catalogs" / "swift"
VERSION = "iOS 27.2 SDK (24B8118), macOS 27.2 SDK (26B118)"


def swift_catalog() -> Catalog:
    catalog = Catalog()
    for path in sorted(SWIFT.glob("*.json")):
        if not path.name.endswith(".classification.json"):
            catalog.add_symbols_file(path)
    return catalog


def module(name: str) -> dict[str, Any]:
    data = json.loads((SWIFT / f"{name.lower()}.json").read_text())
    assert data["library"] == name
    [entry] = data["modules"].values()
    return entry


def symbol(name: str, *modules: str) -> Symbol:
    return Symbol(name, frozenset(modules))


def test_cryptokit_catalog() -> None:
    entry = module("CryptoKit")
    assert entry["version"] == VERSION
    assert entry["paths"] == ["Crypto", "CryptoKit"]
    catalog = swift_catalog()
    ck = "CryptoKit"
    assert catalog.returns(symbol("SHA256.hash", ck)) == (
        symbol("SHA256Digest", "Crypto", ck),
    )
    assert catalog.parameters(symbol("AES.GCM.seal", ck))[1:2] == ("using",)
    assert catalog.parameter_type(symbol("SymmetricKey", ck), 1) == symbol(
        "SymmetricKeySize", "Crypto", ck
    )
    assert catalog.field_type(symbol("P256.Signing.PrivateKey.publicKey", ck)) == (
        symbol("P256.Signing.PublicKey", "Crypto", ck)
    )
    assert catalog.declares(symbol("P256.Signing.PrivateKey.publicKey", "Crypto"))
    assert catalog.is_type(symbol("HMAC", ck))
    assert "SecureEnclave.P256.Signing.PrivateKey" in entry["symbols"]


def test_security_catalog() -> None:
    entry = module("Security")
    assert entry["version"] == VERSION
    assert {"Foundation", "UIKit", "SwiftUI", "Security"} <= set(entry["paths"])
    # A developer framework: test files that import only XCTest.
    assert "XCTest" in entry["paths"]
    assert "CryptoKit" not in entry["paths"]
    catalog = swift_catalog()
    sec = "Security"
    assert catalog.parameter_type(symbol("SecKeyCreateSignature", sec), 2) == symbol(
        "SecKeyAlgorithm", *entry["paths"]
    )
    for name in (
        "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256",
        "kSecAttrKeyTypeECSECPrimeRandom",
        "SecItemAdd",
        "SecRandomCopyBytes",
    ):
        assert catalog.declares(symbol(name, "Foundation")), name
    assert not any(s.startswith(("errSec", "CSSM")) for s in entry["symbols"])


def test_commoncrypto_catalog() -> None:
    entry = module("CommonCrypto")
    assert entry["version"] == VERSION
    assert entry.get("paths", ["CommonCrypto"]) == ["CommonCrypto"]
    for name in ("CCCrypt", "CC_SHA256", "kCCAlgorithmAES", "kCCOptionECBMode"):
        assert name in entry["symbols"], name
    # Integer type aliases are left out: their conversions carry values.
    assert "CCAlgorithm" not in entry["symbols"]


def test_cryptoextras_catalog() -> None:
    entry = module("CryptoExtras")
    assert entry["version"] == "5.2.0"
    assert entry["paths"] == ["CryptoExtras", "_CryptoExtras"]
    for name in (
        "_RSA.Signing.PrivateKey.signature",
        "AES._CBC.encrypt",
        "KDF.Insecure.PBKDF2.deriveKey",
        "AES.CMAC",
    ):
        assert name in entry["symbols"], name


def test_cryptoextras_extends_cryptokit_types() -> None:
    catalog = swift_catalog()
    # AES is CryptoKit's; _CBC is what CryptoExtras adds to it.
    imported = ("CryptoKit", "_CryptoExtras")
    assert catalog.is_type(symbol("AES", *imported))
    assert catalog.is_type(symbol("AES._CBC", *imported))
    assert catalog.parameter_type(
        symbol("_RSA.Signing.PrivateKey.signature", "CryptoExtras"), 2
    ) == symbol("_RSA.Signing.Padding", "CryptoExtras", "_CryptoExtras")
    references = [
        ref
        for refs in module("CryptoExtras").get("returns", {}).values()
        for ref in refs
        if ref and ref["module"] == "CryptoKit"
    ]
    assert references
    for ref in references:
        assert catalog.is_type(symbol(ref["name"], "CryptoKit")), ref


def test_cryptoextras_static_and_instance_properties() -> None:
    catalog = swift_catalog()
    count = symbol("SHA512256Digest.byteCount", "CryptoExtras")
    assert catalog.declares(count)
    assert not catalog.is_field(count)
    assert catalog.is_field(symbol("AES.CMAC.MAC.byteCount", "CryptoExtras"))
