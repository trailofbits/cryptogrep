from cryptogrep.keyword_matcher import KeywordMatcher
from cryptogrep.language import Language

import pytest


common_keywords = [
    ("EVP_aes_256_gcm", {"algorithm/symmetric/block-cipher/AES"}),
    ("EVP_EncryptInit", {"generic/Crypto"}),
    ("tigerbalm", set()),
]


@pytest.mark.parametrize("function_name, expected_result", common_keywords)
def test_common_keywords(function_name, expected_result):
    kw_matcher = KeywordMatcher()
    actual_result = set(match[2] for match in kw_matcher.search(function_name))
    assert actual_result == expected_result


cpp_keywords = [
    (
        "EVP_aes_256_gcm",
        "openssl/evp.h",
        {("OpenSSL", "openssl/evp.h", "algorithm/symmetric/block-cipher/AES")},
    ),
    ("EVP_EncryptInit", "evp.h", set()),
    ("tigerbalm", "fruitfly.h", set()),
]


@pytest.mark.parametrize("function_name, module_name, expected_result", cpp_keywords)
def test_cpp_keywords(function_name, module_name, expected_result):
    kw_matcher = KeywordMatcher(language=Language.CPP)
    actual_result = set(kw_matcher.search(function_name, module_name))
    assert actual_result == expected_result


go_keywords = [
    (
        "aes.NewCipher",
        "crypto/aes",
        {("crypto", "crypto/aes", "algorithm/symmetric/block-cipher/AES")},
    ),
    ("NewCipher", "crypto/aes", set()),
    ("aes.BlockSize", "crypto", set()),
    ("Tigerbalm", "fruitfly", set()),
]


@pytest.mark.parametrize("function_name, module_name, expected_result", go_keywords)
def test_go_keywords(function_name, module_name, expected_result):
    kw_matcher = KeywordMatcher(language=Language.GO)
    actual_result = set(kw_matcher.search(function_name, module_name))
    assert actual_result == expected_result
