"""The built-in OpenSSL and libsodium catalogs."""

import json
from pathlib import Path

import pytest
from source_paths import ANCHOR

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
        location=Location(SourceFile(ANCHOR / "a.c", LocalOrigin()), 1, 1, 1, 2),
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


WINDOWS = {name: Catalog() for name in ("windows-cryptoapi", "windows-cng")}
for _name, _catalog in WINDOWS.items():
    _catalog.add_symbols_file(OPENSSL.parent / f"{_name}.json")


@pytest.mark.parametrize(
    ("library", "name", "header"),
    [
        # An alias of CryptAcquireContextW in a UNICODE build.
        ("windows-cryptoapi", "CryptAcquireContext", "Windows.h"),
        ("windows-cryptoapi", "CryptAcquireContextW", "windows.h"),
        # A constant that is an expression of other constants.
        ("windows-cryptoapi", "CALG_AES_256", "wincrypt.h"),
        ("windows-cryptoapi", "CryptProtectData", "Windows.h"),
        ("windows-cryptoapi", "SP_PROT_TLS1_0_CLIENT", "schannel.h"),
        ("windows-cryptoapi", "SCH_CREDENTIALS", "schannel.h"),
        ("windows-cryptoapi", "WinVerifyTrust", "wintrust.h"),
        ("windows-cng", "BCryptOpenAlgorithmProvider", "Windows.h"),
        ("windows-cng", "BCRYPT_AES_ALGORITHM", "bcrypt.h"),
        ("windows-cng", "BCRYPT_MLKEM_ALGORITHM", "bcrypt.h"),
        ("windows-cng", "NCryptCreatePersistedKey", "wincrypt.h"),
    ],
)
def test_windows_declares(library: str, name: str, header: str) -> None:
    assert WINDOWS[library].declares(symbol(name, header))


def test_windows_header_names_are_matched_exactly() -> None:
    # The SDK's spelling and lower case only; CNG is not in CryptoAPI.
    cryptoapi = WINDOWS["windows-cryptoapi"]
    assert not cryptoapi.declares(symbol("CryptAcquireContext", "WINDOWS.H"))
    assert not cryptoapi.declares(symbol("CryptAcquireContext", "bcrypt.h"))
    assert not cryptoapi.declares(symbol("BCryptOpenAlgorithmProvider", "Windows.h"))


@pytest.mark.parametrize(
    "name", ["HRESULT", "NTSTATUS", "PNTSTATUS", "SECURITY_STATUS"]
)
def test_windows_status_types_are_not_symbols(name: str) -> None:
    for catalog in WINDOWS.values():
        assert not catalog.declares(symbol(name, "Windows.h", "bcrypt.h", "wincrypt.h"))


def test_cng_algorithm_constants_have_values() -> None:
    cng = WINDOWS["windows-cng"]
    assert cng.value(symbol("BCRYPT_AES_ALGORITHM", "bcrypt.h")) == "AES"
    assert cng.value(symbol("BCRYPT_MLKEM_ALGORITHM", "bcrypt.h")) == "ML-KEM"


def test_windows_modules_record_the_sdk() -> None:
    for name in WINDOWS:
        data = json.loads((OPENSSL.parent / f"{name}.json").read_text(encoding="utf-8"))
        assert {e["version"] for e in data["modules"].values()} == {"10.0.28000.0"}


def test_windows_names_are_listed_once() -> None:
    # ncrypt.h repeats CryptoAPI's handle types and wincrypt.h the blob types
    # of dpapi.h, which it includes: one use would give two findings.
    seen: dict[str, str] = {}
    for name in WINDOWS:
        data = json.loads((OPENSSL.parent / f"{name}.json").read_text(encoding="utf-8"))
        for module, entry in data["modules"].items():
            for symbol_name in entry["symbols"]:
                assert symbol_name not in seen, (symbol_name, seen[symbol_name], module)
                seen[symbol_name] = module
    assert seen["HCRYPTPROV"] == "wincrypt.h"
    assert seen["DATA_BLOB"] == "dpapi.h"


MBEDTLS = OPENSSL.parent / "mbedtls.json"
MBED = Catalog()
MBED.add_symbols_file(MBEDTLS)
MBED_MODULES = json.loads(MBEDTLS.read_text(encoding="utf-8"))["modules"]


@pytest.mark.parametrize(
    ("name", "header", "version"),
    [
        ("mbedtls_ssl_setup", "mbedtls/ssl.h", "4.3.0, 3.6.8, 2.28.10"),
        # Gone in 4.x, but its header is not.
        ("mbedtls_ssl_conf_min_version", "mbedtls/ssl.h", "4.3.0, 3.6.8, 2.28.10"),
        # Private in 4.x.
        ("mbedtls_aes_crypt_ecb", "mbedtls/aes.h", "3.6.8, 2.28.10"),
        # A 2.x name.
        ("mbedtls_sha256_ret", "mbedtls/sha256.h", "3.6.8, 2.28.10"),
        ("mbedtls_arc4_crypt", "mbedtls/arc4.h", "2.28.10"),
        ("psa_aead_encrypt", "psa/crypto.h", "4.3.0, 3.6.8, 2.28.10"),
        # A constant written as a cast, declared in crypto_values.h.
        ("PSA_ALG_SHA_256", "psa/crypto.h", None),
        # A function-like macro.
        ("PSA_ALG_HMAC", "psa/crypto.h", None),
        # Enum values.
        ("MBEDTLS_CIPHER_AES_128_ECB", "mbedtls/cipher.h", "3.6.8, 2.28.10"),
        ("MBEDTLS_ECP_DP_SECP192R1", "mbedtls/ecp.h", "3.6.8, 2.28.10"),
    ],
)
def test_mbedtls_declares(name: str, header: str, version: str | None) -> None:
    assert MBED.declares(symbol(name, header))
    if version is not None:
        assert MBED_MODULES[header]["version"] == version
        # A header of several releases has no single commit.
        assert ("commit" in MBED_MODULES[header]) == ("," not in version)


def test_mbedtls_leaves_out_1_3_aliases_and_private_headers() -> None:
    assert not MBED.declares(symbol("aes_init", "mbedtls/compat-1.3.h"))
    assert not any(module.startswith("mbedtls/private/") for module in MBED_MODULES)


def test_mbedtls_modules_of_one_release_keep_its_commit() -> None:
    assert MBED_MODULES["mbedtls/arc4.h"]["commit"] == (
        "2fc8413bfcb51354c8e679141b17b3f1a5942561"
    )
    assert "commit" not in MBED_MODULES["mbedtls/ssl.h"]


def test_mbedtls_lists_a_moved_name_once() -> None:
    # psa/crypto.h includes psa/crypto_struct.h, and compat-2.x.h repeats
    # 2.x names: one use gives one finding.
    modules = [m for m, e in MBED_MODULES.items() if "psa_set_key_type" in e["symbols"]]
    assert modules == ["psa/crypto_struct.h"]
    # Every name of 3.6's compat-2.x.h is a 2.x name that a 2.x header declares.
    assert "mbedtls/compat-2.x.h" not in MBED_MODULES


@pytest.mark.parametrize(
    ("name", "header"),
    [
        ("MBEDTLS_ENCRYPT", "mbedtls/cipher.h"),
        ("MBEDTLS_SHA3_256", "mbedtls/sha3.h"),
        ("MBEDTLS_KW_MODE_KW", "mbedtls/nist_kw.h"),
        ("MBEDTLS_SSL_VERIFY_NONE", "mbedtls/ssl.h"),
    ],
)
def test_mbedtls_selector_constants(name: str, header: str) -> None:
    assert MBED.declares(symbol(name, header))
