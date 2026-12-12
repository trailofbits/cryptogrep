"""The built-in Java catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol
from cryptogrep.scopes import find_member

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


BOUNCY_CASTLE = JAVA / "bouncycastle.json"
BC = "org.bouncycastle"


def ancestors(catalog: Catalog, start: Symbol) -> list[Symbol]:
    found: list[Symbol] = []
    queue = [start]
    while queue:
        current = queue.pop(0)
        for base in catalog.bases(current):
            if base not in found:
                found.append(base)
                queue.append(base)
    return found


def test_bouncy_castle_catalog_loads() -> None:
    data = json.loads(BOUNCY_CASTLE.read_text())
    assert data["library"] == "Bouncy Castle"
    assert {e["version"] for e in data["modules"].values()} == {"1.87"}
    modules = set(data["modules"])
    assert f"{BC}.crypto.engines" in modules
    assert f"{BC}.operator.jcajce" in modules
    assert not any(
        m.startswith((f"{BC}.asn1", f"{BC}.pqc", f"{BC}.math", f"{BC}.cms"))
        for m in modules
    )
    assert BC not in modules
    # Exceptions say nothing about the cryptography used. (The build leaves
    # out their files; an exception nested in another class stays.)
    types = {t for entry in data["modules"].values() for t in entry.get("types", {})}
    assert not any(t.endswith("Exception") for t in types if "." not in t)


def test_bouncy_castle_types_and_returns() -> None:
    catalog = java_catalog()
    modes = f"{BC}.crypto.modes"
    assert catalog.returns(symbol("GCMBlockCipher.newInstance", modes)) == (
        symbol("GCMModeCipher", modes),
    )
    engine = symbol("AESEngine", f"{BC}.crypto.engines")
    assert symbol("BlockCipher", f"{BC}.crypto") in ancestors(catalog, engine)
    builder = symbol("JcaContentSignerBuilder.build", f"{BC}.operator.jcajce")
    assert catalog.returns(builder) == (symbol("ContentSigner", f"{BC}.operator"),)


def test_bouncy_castle_bases_in_the_jdk_resolve_through_its_catalog() -> None:
    catalog = java_catalog()
    provider = symbol("BouncyCastleProvider", f"{BC}.jce.provider")
    assert symbol("Provider", "java.security") in catalog.bases(provider)
    assert find_member(catalog, provider, "getName", ".") == symbol(
        "Provider.getName", "java.security"
    )


def test_signature_tables_match() -> None:
    # Bouncy Castle's JcaContentSignerBuilder reads the JDK's signature
    # names; the two files keep identical copies of the table.
    def table(name: str) -> object:
        path = JAVA / f"{name}.classification.json"
        return json.loads(path.read_text())["tables"]["jca-signatures"]

    assert table("bouncycastle") == table("jdk")
