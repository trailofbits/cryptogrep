"""A small synthetic catalog and scanning helpers for the JavaScript plugin tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import FileScan, LocalOrigin, SourceFile, UsageSite


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


NODE: dict[str, Any] = {
    "library": "Node.js",
    "version": 3,
    "modules": {
        "crypto": {
            "version": "1",
            "paths": ["crypto", "node:crypto"],
            "symbols": [
                "createHash",
                "createHmac",
                "Hash",
                "Hash.update",
                "Hash.digest",
                "Hash.copy",
                "createCipheriv",
                "Cipheriv",
                "Cipheriv.update",
                "Cipheriv.final",
                "CipherGCM",
                "CipherGCM.getAuthTag",
                "KeyObject",
                "KeyObject.export",
                "KeyObject.from",
                "constants",
                "constants.RSA_PKCS1_PADDING",
                "webcrypto",
                "subtle",
                "generateKeyPair",
                "generateKeyPairSync",
                "publicEncrypt",
                "createSign",
                "getHashes",
            ],
            "types": {
                "Hash": [],
                "Cipheriv": [],
                "CipherGCM": [ref("crypto", "Cipheriv")],
                "KeyObject": [],
                "constants": [],
            },
            "returns": {
                "createHash": [ref("crypto", "Hash")],
                "Hash.update": [ref("crypto", "Hash")],
                "Hash.copy": [ref("crypto", "Hash")],
                "createCipheriv": [ref("crypto", "Cipheriv")],
                "KeyObject.from": [ref("crypto", "KeyObject")],
            },
            "argument_returns": {
                "createCipheriv": {
                    "argument": 1,
                    "strings": {"aes-256-gcm": [ref("crypto", "CipherGCM")]},
                }
            },
            "fields": {
                "webcrypto": ref("globalThis", "Crypto"),
                "subtle": ref("globalThis", "SubtleCrypto"),
            },
        },
        "tls": {
            "version": "1",
            "paths": ["node:tls", "tls"],
            "symbols": [
                "connect",
                "createSecureContext",
                "ConnectionOptions",
                "ConnectionOptions.minVersion",
                "ConnectionOptions.ciphers",
                "ConnectionOptions.secureContext",
                "SecureContextOptions",
                "SecureContextOptions.minVersion",
                "SecureContext",
                "TLSSocket",
                "TLSSocket.getCipher",
                "DEFAULT_MIN_VERSION",
            ],
            "types": {
                "ConnectionOptions": [],
                "SecureContextOptions": [],
                "SecureContext": [],
                "TLSSocket": [],
            },
            "returns": {
                "connect": [ref("tls", "TLSSocket")],
                "createSecureContext": [ref("tls", "SecureContext")],
            },
            "fields": {
                "ConnectionOptions.secureContext": ref("tls", "SecureContextOptions"),
            },
            "parameter_types": {
                "connect": {"1": ref("tls", "ConnectionOptions")},
                "createSecureContext": {"1": ref("tls", "SecureContextOptions")},
            },
        },
        "globalThis": {
            "version": "1",
            "symbols": [
                "crypto",
                "Crypto",
                "Crypto.subtle",
                "Crypto.getRandomValues",
                "SubtleCrypto",
                "SubtleCrypto.digest",
                "SubtleCrypto.encrypt",
                "SubtleCrypto.generateKey",
                "SubtleCrypto.importKey",
                "SubtleCrypto.sign",
                "CryptoKey",
                "CryptoKey.algorithm",
            ],
            "types": {"Crypto": [], "SubtleCrypto": [], "CryptoKey": []},
            "fields": {
                "crypto": ref("globalThis", "Crypto"),
                "Crypto.subtle": ref("globalThis", "SubtleCrypto"),
            },
            "returns": {
                "SubtleCrypto.generateKey": [ref("globalThis", "CryptoKey")],
                "SubtleCrypto.importKey": [ref("globalThis", "CryptoKey")],
            },
        },
        "jose": {
            "version": "1",
            "symbols": [
                "SignJWT",
                "SignJWT.setProtectedHeader",
                "SignJWT.setIssuer",
                "SignJWT.sign",
                "jwtVerify",
                "JWTHeaderParameters",
                "JWTHeaderParameters.alg",
            ],
            "types": {"SignJWT": [], "JWTHeaderParameters": []},
            "returns": {
                "SignJWT.setProtectedHeader": [ref("jose", "SignJWT")],
                "SignJWT.setIssuer": [ref("jose", "SignJWT")],
            },
            "parameter_types": {
                "SignJWT.setProtectedHeader": {"1": ref("jose", "JWTHeaderParameters")},
            },
        },
        "jsonwebtoken": {
            "version": "1",
            "symbols": ["sign", "verify", "default"],
        },
    },
}


def catalog(data: dict[str, Any] = NODE) -> Catalog:
    loaded = Catalog()
    loaded.add_symbols(data, "<test>")
    return loaded


def scan_js(
    tmp_path: Path,
    code: str,
    data: dict[str, Any] = NODE,
    name: str = "a.ts",
) -> FileScan:
    path = tmp_path / name
    path.write_text(code, encoding="utf-8")
    plugin = load_plugin("javascript")
    plugin.start_scan()
    return plugin.scan_file(SourceFile(path, LocalOrigin()), catalog(data))


Site = tuple[str, str, list[str]]


def sites_of(
    tmp_path: Path, code: str, data: dict[str, Any] = NODE, name: str = "a.ts"
) -> list[Site]:
    """The sites of `code` in walk order: text, symbol and its modules."""
    return [
        (site.text, site.target.name, sorted(site.target.modules))
        for site in scan_js(tmp_path, code, data, name).sites
    ]


def targets(
    tmp_path: Path, code: str, data: dict[str, Any] = NODE, name: str = "a.ts"
) -> list[str]:
    """The symbols of the sites of `code`, in walk order."""
    return [site.target.name for site in scan_js(tmp_path, code, data, name).sites]


def scanned_sites(
    tmp_path: Path, code: str, data: dict[str, Any] = NODE, name: str = "a.ts"
) -> list[UsageSite]:
    return scan_js(tmp_path, code, data, name).sites


# The modules of a name imported from "crypto", and from "node:crypto".
C = ["crypto"]
NC = ["node:crypto"]
# The modules of a type of the crypto module, which has both paths.
CRYPTO = ["crypto", "node:crypto"]
TLS = ["node:tls", "tls"]
GLOBAL = ["globalThis"]
