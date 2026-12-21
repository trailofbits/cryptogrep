"""The built-in Java catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol
from cryptogrep.scanner import create_scanner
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


def bc_symbol(name: str, module: str) -> Symbol:
    """A Bouncy Castle type, also under Spongy Castle's package name."""
    spongy = module.replace("org.bouncycastle", "org.spongycastle", 1)
    return Symbol(name, frozenset({module, spongy}))


def test_bouncy_castle_types_and_returns() -> None:
    catalog = java_catalog()
    modes = f"{BC}.crypto.modes"
    assert catalog.returns(symbol("GCMBlockCipher.newInstance", modes)) == (
        bc_symbol("GCMModeCipher", modes),
    )
    engine = symbol("AESEngine", f"{BC}.crypto.engines")
    assert bc_symbol("BlockCipher", f"{BC}.crypto") in ancestors(catalog, engine)
    builder = symbol("JcaContentSignerBuilder.build", f"{BC}.operator.jcajce")
    assert catalog.returns(builder) == (bc_symbol("ContentSigner", f"{BC}.operator"),)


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
        return json.loads(path.read_bytes())["tables"]["jca-signatures"]

    assert table("bouncycastle") == table("jdk")


ANDROID = JAVA / "android.json"
KEYSTORE = "android.security.keystore"


def test_android_catalogs_load() -> None:
    versions = {
        "android.json": {
            "android.hardware.biometrics": "37.2-r2",
            "android.hardware.fingerprint": "36.1-r1",
            "android.net": "37.2-r2",
            "android.net.http": "37.2-r2",
            "android.security": "37.2-r2",
            "android.security.keystore": "37.2-r2",
            "android.security.net.config": "37.2-r2",
            "android.webkit": "37.2-r2",
        },
        "androidx-security.json": {"androidx.security.crypto": "1.1.0"},
        "androidx-biometric.json": {"androidx.biometric": "1.4.0"},
    }
    libraries = {
        "android.json": "Android",
        "androidx-security.json": "AndroidX Security",
        "androidx-biometric.json": "AndroidX Biometric",
    }
    for name, modules in versions.items():
        data = json.loads((JAVA / name).read_text())
        assert data["library"] == libraries[name]
        assert {m: e["version"] for m, e in data["modules"].items()} == modules
        Catalog().add_symbols(data, name)


def test_android_types_and_returns() -> None:
    catalog = java_catalog()
    builder = symbol("KeyGenParameterSpec.Builder", KEYSTORE)
    assert catalog.returns(
        symbol("KeyGenParameterSpec.Builder.setBlockModes", KEYSTORE)
    ) == (builder,)
    assert catalog.returns(symbol("KeyGenParameterSpec.Builder.build", KEYSTORE)) == (
        symbol("KeyGenParameterSpec", KEYSTORE),
    )
    assert catalog.bases(symbol("KeyGenParameterSpec", KEYSTORE)) == [
        symbol("AlgorithmParameterSpec", "java.security.spec")
    ]
    assert catalog.bases(symbol("KeyProtection", KEYSTORE)) == [
        symbol("KeyStore.ProtectionParameter", "java.security")
    ]
    for module in ("android.hardware.biometrics", "androidx.biometric"):
        assert catalog.returns(
            symbol("BiometricPrompt.CryptoObject.getCipher", module)
        ) == (symbol("Cipher", "javax.crypto"),)
        assert catalog.returns(
            symbol("BiometricPrompt.CryptoObject.getKeyAgreement", module)
        ) == (symbol("KeyAgreement", "javax.crypto"),)
    assert catalog.returns(symbol("KeyChain.getPrivateKey", "android.security")) == (
        symbol("PrivateKey", "java.security"),
    )
    crypto = "androidx.security.crypto"
    assert catalog.returns(symbol("MasterKey.Builder.build", crypto)) == (
        symbol("MasterKey", crypto),
    )


def test_android_values() -> None:
    catalog = java_catalog()
    assert catalog.value(symbol("KeyProperties.KEY_ALGORITHM_AES", KEYSTORE)) == "AES"
    assert catalog.value(symbol("KeyProperties.PURPOSE_ENCRYPT", KEYSTORE)) == 1
    assert (
        catalog.value(symbol("KeyProperties.KEY_ALGORITHM_ML_DSA_65", KEYSTORE))
        == "ML-DSA-65"
    )
    assert catalog.value(symbol("KeyProperties.BLOCK_MODE_GCM", KEYSTORE)) == "GCM"


def test_android_bases_resolve_through_the_jdk() -> None:
    catalog = java_catalog()
    base = catalog.bases(symbol("WrappedKeyEntry", KEYSTORE))[0]
    assert base == symbol("KeyStore.Entry", "java.security")
    assert catalog.is_type(base)
    assert catalog.is_type(catalog.bases(symbol("KeyGenParameterSpec", KEYSTORE))[0])
    socket_factory = symbol("SSLCertificateSocketFactory", "android.net")
    assert find_member(catalog, socket_factory, "getDefault", ".") is not None


def test_android_excludes() -> None:
    names = {
        f"{module}.{name}"
        for path in JAVA.glob("android*.json")
        if not path.name.endswith(".classification.json")
        for module, entry in json.loads(path.read_text())["modules"].items()
        for name in entry["symbols"]
    }
    assert not any(n.rpartition(".")[2].endswith("Exception") for n in names)
    for prefix in (
        "android.security.identity.",
        "android.hardware.biometrics.BiometricPrompt.Builder",
        "android.hardware.biometrics.BiometricPrompt.AuthenticationCallback",
        "android.hardware.biometrics.BiometricPrompt.BIOMETRIC_",
        "android.hardware.fingerprint.FingerprintManager.FINGERPRINT_",
        "androidx.biometric.BiometricPrompt.PromptInfo",
        "androidx.biometric.BiometricPrompt.AuthenticationCallback",
        "androidx.biometric.BiometricPrompt.LifecycleContainer",
        "androidx.biometric.BiometricManager",
        "android.security.ConfirmationPrompt",
    ):
        assert not any(n.startswith(prefix) for n in names), prefix
    assert "androidx.biometric.BiometricPrompt.authenticate" in names
    assert "android.hardware.fingerprint.FingerprintManager.CryptoObject" in names


def test_jdk_values() -> None:
    catalog = java_catalog()
    assert catalog.value(symbol("Cipher.ENCRYPT_MODE", "javax.crypto")) == 1


def test_spongycastle_paths(tmp_path: Path) -> None:
    code = (
        "import org.spongycastle.crypto.engines.AESEngine;\n"
        "import org.bouncycastle.crypto.engines.DESEngine;\n"
        "class A { void f() { new AESEngine(); new DESEngine();\n"
        "  new org.spongycastle.crypto.engines.DESEngine(); } }\n"
    )
    for name, text in (
        ("Spongy.java", code),
        ("Bouncy.java", code.replace("spongy", "bouncy")),
    ):
        (tmp_path / name).write_text(text)
    findings = create_scanner(["java"]).scan([tmp_path]).findings
    spongy = [f for f in findings if f.location.path.name == "Spongy.java"]
    bouncy = [f for f in findings if f.location.path.name == "Bouncy.java"]
    assert [(f.library, f.module, f.symbol) for f in spongy] == [
        ("Bouncy Castle", "org.bouncycastle.crypto.engines", "AESEngine"),
        ("Bouncy Castle", "org.bouncycastle.crypto.engines", "DESEngine"),
        ("Bouncy Castle", "org.bouncycastle.crypto.engines", "DESEngine"),
    ]
    assert [f.columns for f in spongy] == [f.columns for f in bouncy]
    assert spongy[0].columns.algorithm == "AES"
