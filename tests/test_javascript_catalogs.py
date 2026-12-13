"""The built-in JavaScript catalogs."""

import json
from pathlib import Path

import pytest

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


def test_ed25519_has_no_separate_hash(tmp_path: Path) -> None:
    source = 'await crypto.subtle.sign("Ed25519", key, data);\n'
    assert hashes(tmp_path, source) == [None]
