"""The built-in OpenSSL catalog."""

import json
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol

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


def test_openssl_constants_are_not_symbols() -> None:
    assert not CATALOG.declares(symbol("NID_sha256", "openssl/obj_mac.h"))
    assert not CATALOG.declares(symbol("SSL_OP_NO_SSLv3", "openssl/ssl.h"))


def test_openssl_modules_record_the_release() -> None:
    data = json.loads(OPENSSL.read_text(encoding="utf-8"))
    assert {(e["version"], e.get("commit")) for e in data["modules"].values()} == {
        ("3.6.5", "c8bd5a57108599ac650bbae77fcabe3109dab2e8")
    }
