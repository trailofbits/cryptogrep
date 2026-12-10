import tomllib

import pytest

# tests/conftest.py puts tools/ on sys.path at runtime.
from migrate_catalog import migrate  # ty: ignore[import-not-found]


def test_go_keywords_lose_their_package_prefix():
    legacy = {
        "name": "crypto",
        "version": 1,
        "crypto/sha512": {
            "algorithm/hash/SHA2": ["sha512.New", "sha512.Sum512"],
            "generic/Crypto": ["sha512.Sum512"],
        },
        "crypto/crypto": {"algorithm/hash/Hash": ["crypto.RegisterHash"]},
    }
    assert tomllib.loads(migrate("go", legacy)) == {
        "library": "crypto",
        "version": 2,
        "modules": {
            "crypto": {"symbols": {"RegisterHash": ["algorithm/hash/Hash"]}},
            "crypto/sha512": {
                "symbols": {
                    "New": ["algorithm/hash/SHA2"],
                    "Sum512": ["algorithm/hash/SHA2", "generic/Crypto"],
                }
            },
        },
    }


def test_tink_modules_get_real_import_paths():
    legacy = {
        "name": "Tink",
        "version": 1,
        "tink/registry": {"library/Tink": ["registry.NewKey"]},
    }
    module = tomllib.loads(migrate("go", legacy))["modules"][
        "github.com/tink-crypto/tink-go/v2/core/registry"
    ]
    assert module["paths"] == [
        "github.com/tink-crypto/tink-go/v2/core/registry",
        "github.com/google/tink/go/core/registry",
    ]
    assert module["symbols"] == {"NewKey": ["library/Tink"]}


def test_cpp_modules_and_symbols_are_unchanged():
    legacy = {
        "name": "OpenSSL",
        "version": 1,
        "openssl/evp.h": {"generic/Crypto": ["EVP_EncryptInit"]},
    }
    assert tomllib.loads(migrate("cpp", legacy))["modules"] == {
        "openssl/evp.h": {"symbols": {"EVP_EncryptInit": ["generic/Crypto"]}}
    }


def test_umbrella_headers_are_added_as_paths():
    legacy = {
        "name": "libsodium",
        "version": 1,
        "sodium/crypto_box.h": {"generic/Crypto": ["crypto_box_easy"]},
    }
    module = tomllib.loads(migrate("cpp", legacy))["modules"]["sodium/crypto_box.h"]
    assert module["paths"] == ["sodium/crypto_box.h", "sodium.h"]


def test_unexpected_go_keyword_is_an_error():
    legacy = {"name": "x", "version": 1, "crypto/aes": {"t": ["des.NewCipher"]}}
    with pytest.raises(ValueError, match="unexpected keyword"):
        migrate("go", legacy)
