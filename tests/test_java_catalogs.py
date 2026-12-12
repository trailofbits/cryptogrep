"""The built-in Java catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol

JAVA = Path(__file__).parent.parent / "src" / "cryptogrep" / "catalogs" / "java"
JDK = JAVA / "jdk.json"


def java_catalog() -> Catalog:
    catalog = Catalog()
    for path in sorted(JAVA.glob("*.json")):
        if not path.name.endswith(".classification.json"):
            catalog.add_symbols_file(path)
    return catalog


def symbol(name: str, module: str) -> Symbol:
    return Symbol(name, frozenset({module}))


def test_jdk_catalog_loads() -> None:
    data = json.loads(JDK.read_text())
    assert data["library"] == "JDK"
    assert sorted(data["modules"]) == [
        "java.security",
        "java.security.cert",
        "java.security.interfaces",
        "java.security.spec",
        "javax.crypto",
        "javax.crypto.interfaces",
        "javax.crypto.spec",
        "javax.net.ssl",
        "javax.security.cert",
    ]
    assert {e["version"] for e in data["modules"].values()} == {"25.0.1"}


def test_jdk_types_and_returns() -> None:
    catalog = java_catalog()
    cases = [
        ("Cipher.getInstance", "javax.crypto", ("Cipher", "javax.crypto")),
        (
            "KeyPairGenerator.generateKeyPair",
            "java.security",
            ("KeyPair", "java.security"),
        ),
        ("KeyPair.getPublic", "java.security", ("PublicKey", "java.security")),
        (
            "SSLContext.getSocketFactory",
            "javax.net.ssl",
            ("SSLSocketFactory", "javax.net.ssl"),
        ),
        (
            "CertificateFactory.generateCertificate",
            "java.security.cert",
            ("Certificate", "java.security.cert"),
        ),
        ("KeyStore.getKey", "java.security", ("Key", "java.security")),
        (
            "KeyStore.PrivateKeyEntry.getPrivateKey",
            "java.security",
            ("PrivateKey", "java.security"),
        ),
    ]
    for name, module, (result, result_module) in cases:
        assert catalog.returns(symbol(name, module)) == (symbol(result, result_module),)
    assert catalog.bases(symbol("SecretKeySpec", "javax.crypto.spec")) == [
        symbol("KeySpec", "java.security.spec"),
        symbol("SecretKey", "javax.crypto"),
    ]
    assert catalog.bases(symbol("SSLSocket", "javax.net.ssl")) == [
        symbol("Socket", "java.net")
    ]
    # Inherited from outside the library, through --types-from.
    assert catalog.declares(symbol("SSLSocketFactory.createSocket", "javax.net.ssl"))
    assert catalog.declares(symbol("SecretKey.destroy", "javax.crypto"))


def test_jdk_named_type() -> None:
    catalog = java_catalog()
    spec = symbol("RSAPublicKeySpec", "java.security.spec")
    for name, position in [
        ("KeyFactory.getKeySpec", 2),
        ("AlgorithmParameters.getParameterSpec", 1),
    ]:
        arguments: list[Symbol | None] = [None] * (position - 1) + [spec]
        assert catalog.returns(symbol(name, "java.security"), arguments) == (spec,)


def test_jdk_excludes() -> None:
    data = json.loads(JDK.read_text())
    symbols = {s for entry in data["modules"].values() for s in entry["symbols"]}
    assert "NoSuchAlgorithmException" not in symbols
    assert "AccessController" not in symbols
    assert "ProtectionDomain" not in symbols
    assert not any(s.endswith("serialVersionUID") for s in symbols)
    assert not any(
        m.startswith(("java.util", "javax.security.auth")) for m in data["modules"]
    )
