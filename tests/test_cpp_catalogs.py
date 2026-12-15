"""The built-in OpenSSL and libsodium catalogs."""

import json
from pathlib import Path

import pytest

from cryptogrep.arguments import resolve
from cryptogrep.catalog import Catalog
from cryptogrep.model import (
    Literal,
    LocalOrigin,
    Location,
    SourceFile,
    Symbol,
    UsageSite,
)

OPENSSL = (
    Path(__file__).parent.parent
    / "src"
    / "cryptogrep"
    / "catalogs"
    / "cpp"
    / "openssl.json"
)
CATALOG = Catalog()
CATALOG.add_symbols_file(OPENSSL)


def symbol(name: str, *headers: str) -> Symbol:
    return Symbol(name, frozenset(headers))


@pytest.mark.parametrize(
    ("name", "header"),
    [
        # Declared through DECLARE_ASN1_FUNCTIONS and DECLARE_PEM_rw.
        ("X509_new", "openssl/x509.h"),
        ("d2i_X509", "openssl/x509.h"),
        ("PEM_read_bio_X509", "openssl/pem.h"),
        ("d2i_RSAPrivateKey", "openssl/rsa.h"),
        # Function-like macros; OPENSSL_free is in crypto.h, included by evp.h.
        ("EVP_MD_CTX_create", "openssl/evp.h"),
        ("OPENSSL_free", "openssl/evp.h"),
        # A deprecated macro and aliases.
        ("SSL_library_init", "openssl/ssl.h"),
        ("EVP_MD_size", "openssl/evp.h"),
        ("EVP_aes_128_cfb", "openssl/evp.h"),
        # Trailing attributes and function pointer results.
        ("BIO_printf", "openssl/bio.h"),
        ("UI_method_get_closer", "openssl/ui.h"),
        # A type declared in types.h.
        ("EVP_CIPHER_CTX", "openssl/evp.h"),
        # Disabled by default.
        ("MD2", "openssl/md2.h"),
        ("SSLv3_method", "openssl/ssl.h"),
    ],
)
def test_openssl_declares(name: str, header: str) -> None:
    assert CATALOG.declares(symbol(name, header))


def test_openssl_types_and_returns() -> None:
    [ctx] = CATALOG.returns(symbol("EVP_MD_CTX_new", "openssl/evp.h"))
    assert ctx is not None and ctx.name == "EVP_MD_CTX"
    assert "openssl/types.h" in ctx.modules
    assert CATALOG.is_type(symbol("EVP_PKEY", "openssl/x509.h"))


@pytest.mark.parametrize(
    ("name", "header"),
    [
        ("NID_sha256", "openssl/obj_mac.h"),
        ("NID_secp384r1", "openssl/obj_mac.h"),
        ("NID_sha1WithRSAEncryption", "openssl/x509.h"),
        ("TLS1_2_VERSION", "openssl/ssl.h"),
        ("RSA_PKCS1_PADDING", "openssl/rsa.h"),
        ("AES_ENCRYPT", "openssl/aes.h"),
        ("EVP_CIPH_GCM_MODE", "openssl/evp.h"),
        # An alias of NID_rsaEncryption.
        ("EVP_PKEY_RSA", "openssl/evp.h"),
    ],
)
def test_openssl_selected_constants_are_symbols(name: str, header: str) -> None:
    assert CATALOG.declares(symbol(name, header))


@pytest.mark.parametrize(
    ("name", "header"),
    [
        ("SSL_OP_NO_SSLv3", "openssl/ssl.h"),
        ("SSL_VERIFY_NONE", "openssl/ssl.h"),
        ("SN_sha256", "openssl/obj_mac.h"),
        ("NID_undef", "openssl/obj_mac.h"),
        ("EVP_PKEY_NONE", "openssl/evp.h"),
    ],
)
def test_openssl_other_constants_are_not_symbols(name: str, header: str) -> None:
    assert not CATALOG.declares(symbol(name, header))


def test_openssl_modules_record_the_release() -> None:
    data = json.loads(OPENSSL.read_text(encoding="utf-8"))
    assert {(e["version"], e.get("commit")) for e in data["modules"].values()} == {
        ("3.6.5", "c8bd5a57108599ac650bbae77fcabe3109dab2e8")
    }


@pytest.mark.parametrize(
    ("name", "bits"),
    [
        ("RC4-40", 40),
        ("rc2-40-cbc", 40),
        ("RC2-40", 40),
        ("rc2-64-cbc", 64),
        ("RC2-64", 64),
    ],
)
def test_openssl_cipher_names_with_a_fixed_key_length(name: str, bits: int) -> None:
    catalog = Catalog()
    catalog.add_dirs([OPENSSL.parent])
    site = UsageSite(
        target=symbol("EVP_get_cipherbyname", "openssl/evp.h"),
        text="EVP_get_cipherbyname",
        location=Location(SourceFile(Path("/a.c"), LocalOrigin()), 1, 1, 1, 2),
        arguments=(Literal(name),),
    )
    [[found]] = resolve(catalog, [site])
    assert found.classification is not None
    assert found.classification.key_bits == bits


LIBSODIUM = OPENSSL.parent / "libsodium.json"
SODIUM = Catalog()
SODIUM.add_symbols_file(LIBSODIUM)


@pytest.mark.parametrize(
    ("name", "header"),
    [
        ("crypto_secretbox_easy", "sodium.h"),
        ("crypto_box_seal", "sodium/crypto_box.h"),
        ("crypto_aead_aegis256_encrypt", "sodium.h"),
        ("crypto_kem_mlkem768_keypair", "sodium.h"),
        # A constant, listed because crypto_pwhash's last argument selects it.
        ("crypto_pwhash_ALG_ARGON2ID13", "sodium.h"),
        ("crypto_generichash_state", "sodium.h"),
        ("randombytes_buf", "sodium/randombytes.h"),
    ],
)
def test_libsodium_declares(name: str, header: str) -> None:
    assert SODIUM.declares(symbol(name, header))


def test_libsodium_sizes_are_not_symbols() -> None:
    assert not SODIUM.declares(symbol("crypto_box_NONCEBYTES", "sodium.h"))


def test_libsodium_leaves_out_compiler_keywords() -> None:
    # sodium/export.h defines __attribute__ away for other compilers.
    assert not SODIUM.declares(symbol("__attribute__", "sodium.h"))


def test_libsodium_modules_record_the_release() -> None:
    data = json.loads(LIBSODIUM.read_text(encoding="utf-8"))
    assert {(e["version"], e.get("commit")) for e in data["modules"].values()} == {
        ("1.0.22", "77e1ce5d6dee871c49ef211222ba18ef0c486bda")
    }
    assert all(
        "sodium.h" in e.get("paths", ["sodium.h"]) for e in data["modules"].values()
    )
