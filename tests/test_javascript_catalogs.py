"""The built-in JavaScript catalogs."""

import json
from pathlib import Path

import pytest

from cryptogrep.classification import Unknown
from cryptogrep.scanner import create_scanner

CATALOGS = Path(__file__).parent.parent / "src" / "cryptogrep" / "catalogs"
JAVASCRIPT = CATALOGS / "javascript"


def tables(path: Path) -> dict[str, object]:
    return json.loads(path.read_text())["tables"]


@pytest.mark.parametrize(
    "name",
    [
        "evp-ciphers",
        "evp-digests",
        "evp-hashes",
        "evp-curves",
        "tls-groups",
        "tls13-suites",
    ],
)
def test_openssl_tables_match(name: str) -> None:
    # Node.js passes these names to OpenSSL; the Node.js file keeps
    # identical copies of OpenSSL's tables.
    node = tables(JAVASCRIPT / "node.classification.json")
    openssl = tables(CATALOGS / "cpp" / "openssl.classification.json")
    assert node[name] == openssl[name]


def test_node_stream_methods() -> None:
    symbols = json.loads((JAVASCRIPT / "node.json").read_text())["modules"]["crypto"][
        "symbols"
    ]
    for owner in ("Hash", "Hmac", "Cipheriv", "Decipheriv", "CipherGCM"):
        assert {f"{owner}.write", f"{owner}.end", f"{owner}.pipe"} <= set(symbols)
    for owner in ("Sign", "Verify"):
        assert {f"{owner}.write", f"{owner}.end"} <= set(symbols)
        assert f"{owner}.pipe" not in symbols
    assert "DiffieHellmanGroup.generateKeys" in symbols
    assert "DiffieHellmanGroup.setPublicKey" not in symbols


def hashes(tmp_path: Path, source: str) -> list[object]:
    path = tmp_path / "main.ts"
    path.write_text(source, encoding="utf-8")
    findings = create_scanner(["javascript"]).scan([path]).findings
    return [f.classification and f.classification.hash for f in findings]


def test_rsa_digest_names_give_the_hash(tmp_path: Path) -> None:
    source = 'import { createSign } from "node:crypto";\ncreateSign("RSA-SHA256");\n'
    assert hashes(tmp_path, source) == ["SHA-256"]


@pytest.mark.parametrize(
    ("name", "hash"),
    [
        ("sha256WithRSAEncryption", "SHA-256"),
        ("SHA512-224WITHRSAENCRYPTION", "SHA-512-224"),
        ("id-rsassa-pkcs1-v1_5-with-sha3-384", "SHA3-384"),
        ("md5WithRSAEncryption", "MD5"),
        ("RSA-MD5", "MD5"),
        ("ripemd160WithRSA", "RIPEMD-160"),
        ("RSA-SM3", "SM3"),
        ("DSS1", "SHA-1"),
    ],
)
def test_signature_digest_names_give_the_hash(
    tmp_path: Path, name: str, hash: str
) -> None:
    source = f'import {{ createVerify }} from "node:crypto";\ncreateVerify("{name}");\n'
    assert hashes(tmp_path, source) == [hash]


def test_result_type_by_name_ignores_case(tmp_path: Path) -> None:
    path = tmp_path / "main.ts"
    path.write_text(
        'import { createCipheriv } from "node:crypto";\n'
        'createCipheriv("AES-256-GCM", k, iv).getAuthTag();\n',
        encoding="utf-8",
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [(f.symbol, f.columns.algorithm) for f in findings] == [
        ("CipherGCM.getAuthTag", "AES-256-GCM"),
        ("createCipheriv", "AES-256-GCM"),
    ]


def test_ed25519_has_no_separate_hash(tmp_path: Path) -> None:
    source = 'await crypto.subtle.sign("Ed25519", key, data);\n'
    assert hashes(tmp_path, source) == [None]


def test_facts_that_cannot_apply_are_dropped(tmp_path: Path) -> None:
    path = tmp_path / "main.ts"
    path.write_text(
        'import jwt from "jsonwebtoken";\n'
        'jwt.sign(p, k, { header: { alg: "none" } });\n'
        'crypto.subtle.generateKey("ML-DSA-65", false, ["sign"]);\n',
        encoding="utf-8",
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    facts = {
        f.symbol: (f.classification.hash, f.classification.key_bits)
        for f in findings
        if f.classification is not None
        and f.symbol in ("JwtHeader.alg", "SubtleCrypto.generateKey")
    }
    assert facts == {
        "JwtHeader.alg": (None, None),
        # ML-DSA takes a pre-hash, which generateKey does not give.
        "SubtleCrypto.generateKey": (Unknown("selected-by-argument", 1), None),
    }


@pytest.mark.parametrize(
    "symbol", ["SubtleCrypto.generateKey", "SubtleCrypto.exportKey"]
)
def test_webcrypto_kdf_keys_are_neither_generated_nor_exported(symbol: str) -> None:
    # PBKDF2, HKDF and Argon2 keys are only imported (and derived from).
    path = JAVASCRIPT / "webcrypto.classification.json"
    use = json.loads(path.read_text())["modules"]["globalThis"]["symbols"][symbol]
    assert not {"kdf", "password-hash"} & set(use["primitive"])
