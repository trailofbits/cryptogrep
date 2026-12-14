"""A small synthetic Apple catalog and scanning helpers for the Swift plugin tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import FileScan, LocalOrigin, SourceFile, UsageSite


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


CRYPTOKIT = "CryptoKit"
EXTRAS = "CryptoExtras"
SECURITY = "Security"
COMMONCRYPTO = "CommonCrypto"


APPLE: dict[str, dict[str, Any]] = {
    "CryptoKit": {
        CRYPTOKIT: {
            "paths": ["Crypto", "CryptoKit"],
            "symbols": [
                "SHA256",
                "SHA256.hash",
                "SHA256.update",
                "SHA256.finalize",
                "SHA256Digest",
                "SHA512",
                "Insecure",
                "Insecure.MD5",
                "Insecure.MD5.hash",
                "HashFunction",
                "HashFunction.hash",
                "HMAC",
                "HMAC.authenticationCode",
                "HMAC.update",
                "HMAC.MAC",
                "HMAC.MAC.byteCount",
                "SymmetricKey",
                "SymmetricKey.bitCount",
                "SymmetricKeySize",
                "SymmetricKeySize.bits128",
                "SymmetricKeySize.bits256",
                "AES",
                "AES.GCM",
                "AES.GCM.seal",
                "AES.GCM.open",
                "AES.GCM.SealedBox",
                "AES.GCM.SealedBox.combined",
                "AES.GCM.Nonce",
                "ChaChaPoly",
                "ChaChaPoly.seal",
                "P256",
                "P256.Signing",
                "P256.Signing.PrivateKey",
                "P256.Signing.PrivateKey.signature",
                "P256.Signing.PrivateKey.publicKey",
                "P256.Signing.PublicKey",
                "P256.Signing.PublicKey.isValidSignature",
                "P256.KeyAgreement",
                "P256.KeyAgreement.PrivateKey",
                "P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement",
                "P256.KeyAgreement.PublicKey",
                "SharedSecret",
                "SharedSecret.hkdfDerivedSymmetricKey",
            ],
            "types": {
                "SHA256": [ref(CRYPTOKIT, "HashFunction")],
                "SHA512": [ref(CRYPTOKIT, "HashFunction")],
                "SHA256Digest": [],
                "Insecure": [],
                "Insecure.MD5": [ref(CRYPTOKIT, "HashFunction")],
                "HashFunction": [],
                "HMAC": [],
                "HMAC.MAC": [],
                "SymmetricKey": [],
                "SymmetricKeySize": [],
                "AES": [],
                "AES.GCM": [],
                "AES.GCM.SealedBox": [],
                "AES.GCM.Nonce": [],
                "ChaChaPoly": [],
                "P256": [],
                "P256.Signing": [],
                "P256.Signing.PrivateKey": [],
                "P256.Signing.PublicKey": [],
                "P256.KeyAgreement": [],
                "P256.KeyAgreement.PrivateKey": [],
                "P256.KeyAgreement.PublicKey": [],
                "SharedSecret": [],
            },
            "returns": {
                "SHA256.hash": [ref(CRYPTOKIT, "SHA256Digest")],
                "HMAC.authenticationCode": [ref(CRYPTOKIT, "HMAC.MAC")],
                "SHA256.finalize": [ref(CRYPTOKIT, "SHA256Digest")],
                "AES.GCM.seal": [ref(CRYPTOKIT, "AES.GCM.SealedBox")],
                "P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement": [
                    ref(CRYPTOKIT, "SharedSecret")
                ],
                "SharedSecret.hkdfDerivedSymmetricKey": [
                    ref(CRYPTOKIT, "SymmetricKey")
                ],
            },
            "fields": {
                "P256.Signing.PrivateKey.publicKey": ref(
                    CRYPTOKIT, "P256.Signing.PublicKey"
                ),
                "SymmetricKeySize.bits128": ref(CRYPTOKIT, "SymmetricKeySize"),
                "SymmetricKeySize.bits256": ref(CRYPTOKIT, "SymmetricKeySize"),
            },
            "parameters": {
                "SymmetricKey": ["size"],
                "AES.GCM.seal": ["_", "using", "nonce", "authenticating"],
                "ChaChaPoly.seal": ["_", "using", "nonce", "authenticating"],
                "HMAC.authenticationCode": ["for", "using"],
                "SharedSecret.hkdfDerivedSymmetricKey": [
                    "using",
                    "salt",
                    "sharedInfo",
                    "outputByteCount",
                ],
            },
            "parameter_types": {
                "SymmetricKey": {"1": ref(CRYPTOKIT, "SymmetricKeySize")},
                "AES.GCM.seal": {"2": ref(CRYPTOKIT, "SymmetricKey")},
                "HMAC.authenticationCode": {"2": ref(CRYPTOKIT, "SymmetricKey")},
            },
        }
    },
    "CryptoExtras": {
        EXTRAS: {
            "paths": ["CryptoExtras", "_CryptoExtras"],
            "symbols": ["AES._CBC", "AES._CBC.encrypt"],
            "types": {"AES._CBC": []},
        }
    },
    "Security": {
        SECURITY: {
            "paths": ["Foundation", "Security", "UIKit"],
            "symbols": [
                "SecRandomCopyBytes",
                "kSecRandomDefault",
                "SecKeyCreateRandomKey",
                "SecKeyCreateSignature",
                "SecKey",
                "SecKeyAlgorithm",
                "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256",
                "SecAccessControlCreateFlags",
                "SecAccessControlCreateFlags.privateKeyUsage",
                "SecAccessControlCreateFlags.biometryAny",
                "SecAccessControlCreateWithFlags",
                "kSecAttrKeyType",
                "kSecAttrKeyTypeECSECPrimeRandom",
                "kSecAttrKeySizeInBits",
                "kSecPrivateKeyAttrs",
                "kSecAttrIsPermanent",
                "kSecClass",
                "kSecClassKey",
                "SecItemAdd",
            ],
            "types": {
                "SecKey": [],
                "SecKeyAlgorithm": [],
                "SecAccessControlCreateFlags": [],
            },
            "returns": {"SecKeyCreateRandomKey": [ref(SECURITY, "SecKey")]},
            "fields": {
                "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256": ref(
                    SECURITY, "SecKeyAlgorithm"
                ),
            },
            "parameter_types": {
                "SecKeyCreateSignature": {"2": ref(SECURITY, "SecKeyAlgorithm")},
                "SecAccessControlCreateWithFlags": {
                    "3": ref(SECURITY, "SecAccessControlCreateFlags")
                },
            },
        }
    },
    "CommonCrypto": {
        COMMONCRYPTO: {
            "symbols": [
                "CC_SHA256",
                "CC_MD5",
                "CCCrypt",
                "kCCEncrypt",
                "kCCAlgorithmAES",
                "kCCOptionPKCS7Padding",
                "kCCOptionECBMode",
                "kCCKeySizeAES256",
            ]
        }
    },
}


def catalog(data: dict[str, dict[str, Any]] = APPLE) -> Catalog:
    found = Catalog()
    for library, modules in data.items():
        found.add_symbols(
            {
                "library": library,
                "version": 3,
                "modules": {
                    name: {"version": "1", **entry} for name, entry in modules.items()
                },
            },
            library,
        )
    return found


Site = tuple[str, str, list[str]]


def scan_swift(
    tmp_path: Path, code: str, data: dict[str, dict[str, Any]] = APPLE
) -> FileScan:
    source = tmp_path / "A.swift"
    source.write_text(code)
    plugin = load_plugin("swift")
    plugin.start_scan()
    return plugin.scan_file(SourceFile(source, LocalOrigin()), catalog(data))


def scanned_sites(
    tmp_path: Path, code: str, data: dict[str, dict[str, Any]] = APPLE
) -> list[UsageSite]:
    return scan_swift(tmp_path, code, data).sites


def sites_of(
    tmp_path: Path, code: str, data: dict[str, dict[str, Any]] = APPLE
) -> list[Site]:
    """The sites of `code` in walk order: text, symbol and its modules."""
    return [
        (site.text, site.target.name, sorted(site.target.modules))
        for site in scanned_sites(tmp_path, code, data)
    ]


def names_of(tmp_path: Path, code: str) -> list[tuple[str, str]]:
    """The sites of `code` in walk order: text and symbol."""
    return [(site.text, site.target.name) for site in scanned_sites(tmp_path, code)]
