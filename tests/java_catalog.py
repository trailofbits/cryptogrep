"""A small synthetic JDK catalog and scanning helpers for the Java plugin tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import FileScan, LocalOrigin, SourceFile, UsageSite


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


CRYPTO = "javax.crypto"
SPEC = "javax.crypto.spec"
SECURITY = "java.security"
SSL = "javax.net.ssl"
CERT = "java.security.cert"
SECURITY_SPEC = "java.security.spec"
INTERFACES = "java.security.interfaces"

JCA: dict[str, Any] = {
    "library": "JDK",
    "version": 3,
    "modules": {
        CRYPTO: {
            "version": "1",
            "symbols": [
                "Cipher",
                "Cipher.getInstance",
                "Cipher.doFinal",
                "Cipher.update",
                "Cipher.init",
                "Cipher.getIV",
                "Cipher.getBlockSize",
                "Cipher.ENCRYPT_MODE",
                "Cipher.DECRYPT_MODE",
                "Mac",
                "Mac.getInstance",
                "Mac.doFinal",
                "CipherInputStream",
                "CipherInputStream.read",
                "AEADBadTagException",
                "BadPaddingException",
                "SecretKey",
            ],
            "types": {
                "Cipher": [],
                "Mac": [],
                "CipherInputStream": [],
                "AEADBadTagException": [ref(CRYPTO, "BadPaddingException")],
                "BadPaddingException": [],
                "SecretKey": [ref(SECURITY, "Key")],
            },
            "returns": {
                "Cipher.getInstance": [ref(CRYPTO, "Cipher")],
                "Mac.getInstance": [ref(CRYPTO, "Mac")],
            },
            "fields": {
                "Cipher.ENCRYPT_MODE": ref("java.lang", "int"),
            },
        },
        SPEC: {
            "version": "1",
            "symbols": ["SecretKeySpec", "GCMParameterSpec", "IvParameterSpec"],
            "types": {
                "SecretKeySpec": [
                    ref(SECURITY_SPEC, "KeySpec"),
                    ref(CRYPTO, "SecretKey"),
                ],
                "GCMParameterSpec": [],
                "IvParameterSpec": [],
            },
        },
        SECURITY_SPEC: {
            "version": "1",
            "symbols": ["KeySpec", "RSAPublicKeySpec", "RSAPublicKeySpec.getModulus"],
            "types": {
                "KeySpec": [],
                "RSAPublicKeySpec": [ref(SECURITY_SPEC, "KeySpec")],
            },
        },
        SECURITY: {
            "version": "1",
            "symbols": [
                "MessageDigest",
                "MessageDigest.getInstance",
                "MessageDigest.digest",
                "KeyPairGenerator",
                "KeyPairGenerator.getInstance",
                "KeyPairGenerator.generateKeyPair",
                "KeyPair",
                "KeyPair.getPublic",
                "PublicKey",
                "Key",
                "Key.getEncoded",
                "SecureRandom",
                "SecureRandom.nextBytes",
                "KeyStore",
                "KeyStore.PrivateKeyEntry",
                "KeyStore.PrivateKeyEntry.getPrivateKey",
                "KeyStore.Entry",
                "KeyFactory",
                "KeyFactory.getInstance",
                "KeyFactory.getKeySpec",
                "PrivateKey",
            ],
            "types": {
                "MessageDigest": [],
                "KeyPairGenerator": [],
                "KeyPair": [],
                "PublicKey": [ref(SECURITY, "Key")],
                "PrivateKey": [ref(SECURITY, "Key")],
                "Key": [],
                "SecureRandom": [],
                "KeyStore": [],
                "KeyStore.Entry": [],
                "KeyStore.PrivateKeyEntry": [ref(SECURITY, "KeyStore.Entry")],
                "KeyFactory": [],
            },
            "returns": {
                "MessageDigest.getInstance": [ref(SECURITY, "MessageDigest")],
                "KeyPairGenerator.getInstance": [ref(SECURITY, "KeyPairGenerator")],
                "KeyPairGenerator.generateKeyPair": [ref(SECURITY, "KeyPair")],
                "KeyPair.getPublic": [ref(SECURITY, "PublicKey")],
                "KeyStore.PrivateKeyEntry.getPrivateKey": [ref(SECURITY, "PrivateKey")],
                "KeyFactory.getInstance": [ref(SECURITY, "KeyFactory")],
            },
            "argument_returns": {
                "KeyFactory.getKeySpec": {"argument": 2, "named_type": True}
            },
        },
        INTERFACES: {
            "version": "1",
            "symbols": ["RSAPublicKey"],
            "types": {"RSAPublicKey": [ref(SECURITY, "PublicKey")]},
        },
        CERT: {
            "version": "1",
            "symbols": ["X509Certificate"],
            "types": {"X509Certificate": []},
        },
        SSL: {
            "version": "1",
            "symbols": [
                "X509TrustManager",
                "X509TrustManager.checkServerTrusted",
                "HostnameVerifier",
                "HostnameVerifier.verify",
                "SSLSession",
                "SSLSession.isValid",
                "SSLContext",
                "SSLContext.getInstance",
            ],
            "types": {
                "X509TrustManager": [],
                "HostnameVerifier": [],
                "SSLSession": [],
                "SSLContext": [],
            },
            "returns": {"SSLContext.getInstance": [ref(SSL, "SSLContext")]},
        },
    },
}

Site = tuple[str, str, list[str]]


def catalog(data: dict[str, Any] = JCA) -> Catalog:
    loaded = Catalog()
    loaded.add_symbols(data, "test")
    return loaded


def scan_java(
    tmp_path: Path,
    code: str,
    data: dict[str, Any] = JCA,
    name: str = "A.java",
) -> FileScan:
    source = tmp_path / name
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(code)
    plugin = load_plugin("java")
    plugin.start_scan()
    return plugin.scan_file(SourceFile(source, LocalOrigin()), catalog(data))


def sites_of(tmp_path: Path, code: str, data: dict[str, Any] = JCA) -> list[Site]:
    """The sites of `code` in walk order: text, symbol and its modules."""
    return [
        (site.text, site.target.name, sorted(site.target.modules))
        for site in scan_java(tmp_path, code, data).sites
    ]


def scanned_sites(tmp_path: Path, code: str) -> list[UsageSite]:
    return scan_java(tmp_path, code).sites


def in_method(body: str, imports: str = "") -> str:
    """Java code with `body` in a method of a class."""
    method = "void f(Object o, byte[] d) throws Exception"
    return f"{imports}\nclass A {{\n  {method} {{\n{body}\n  }}\n}}\n"
