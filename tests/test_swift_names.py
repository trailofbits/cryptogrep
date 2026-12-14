from pathlib import Path

from swift_catalog import COMMONCRYPTO, CRYPTOKIT, SECURITY, names_of, sites_of


def test_file_without_imports_has_no_sites(tmp_path: Path) -> None:
    assert sites_of(tmp_path, "func f() { SHA256.hash(data: d) }\n") == []


def test_unqualified_names_from_imports(tmp_path: Path) -> None:
    code = "import CryptoKit\nlet d = SHA256.hash(data: x)\n"
    assert sites_of(tmp_path, code) == [("SHA256.hash", "SHA256.hash", ["CryptoKit"])]


def test_swift_crypto_is_cryptokit(tmp_path: Path) -> None:
    code = "import Crypto\nlet d = SHA256.hash(data: x)\n"
    assert names_of(tmp_path, code) == [("SHA256.hash", "SHA256.hash")]


def test_other_imports_see_nothing_of_cryptokit(tmp_path: Path) -> None:
    code = "import Foundation\nlet d = SHA256.hash(data: x)\n"
    assert sites_of(tmp_path, code) == []


def test_union_of_imported_modules(tmp_path: Path) -> None:
    code = "import Foundation\nimport CryptoKit\nSHA256.hash(data: x)\n"
    assert sites_of(tmp_path, code) == [
        ("SHA256.hash", "SHA256.hash", ["CryptoKit", "Foundation"])
    ]


def test_security_through_foundation(tmp_path: Path) -> None:
    code = "import Foundation\nSecRandomCopyBytes(kSecRandomDefault, n, &b)\n"
    assert names_of(tmp_path, code) == [
        ("SecRandomCopyBytes", "SecRandomCopyBytes"),
        ("kSecRandomDefault", "kSecRandomDefault"),
    ]


def test_commoncrypto_needs_its_import(tmp_path: Path) -> None:
    call = "CC_SHA256(p, n, &out)\n"
    assert sites_of(tmp_path, "import Foundation\n" + call) == []
    assert sites_of(tmp_path, "import CommonCrypto\n" + call) == [
        ("CC_SHA256", "CC_SHA256", [COMMONCRYPTO])
    ]


def test_import_forms(tmp_path: Path) -> None:
    for line in (
        "@preconcurrency import CommonCrypto",
        "@testable import CommonCrypto",
        "@_implementationOnly import CommonCrypto",
        "@_exported import CommonCrypto",
        "public import CommonCrypto",
        "internal import CommonCrypto",
        "import func CommonCrypto.CC_SHA256",
        "import CommonCrypto.CommonDigest",
        "#if canImport(Foo)\nimport Foo\n#else\nimport CommonCrypto\n#endif",
    ):
        code = f"{line}\nCC_SHA256(p, n, &out)\n"
        assert names_of(tmp_path, code) == [("CC_SHA256", "CC_SHA256")], line


def test_module_qualified_name(tmp_path: Path) -> None:
    code = "import CryptoKit\nCryptoKit.SHA256.hash(data: d)\n"
    assert sites_of(tmp_path, code) == [
        ("CryptoKit.SHA256.hash", "SHA256.hash", ["CryptoKit"])
    ]


def test_module_name_shadowed_by_a_local(tmp_path: Path) -> None:
    code = (
        "import CryptoKit\nfunc f() {\n  let CryptoKit = x\n"
        "  CryptoKit.SHA256.hash(data: d)\n}\n"
    )
    assert sites_of(tmp_path, code) == []


def test_local_names_shadow_imports(tmp_path: Path) -> None:
    for code in (
        "import CryptoKit\nstruct SHA256 {}\nSHA256.hash(data: d)\n",
        "import CryptoKit\nfunc f(SHA256: X) { SHA256.hash(data: d) }\n",
        "import CommonCrypto\nfunc CC_SHA256(_ a: Int) {}\nCC_SHA256(1)\n",
        "import CryptoKit\nfunc f() {\n  let SHA256 = x\n  SHA256.hash(data: d)\n}\n",
    ):
        assert sites_of(tmp_path, code) == [], code


def test_imports_are_not_sites(tmp_path: Path) -> None:
    code = "import struct CryptoKit.SHA256\nimport func CommonCrypto.CC_SHA256\n"
    assert sites_of(tmp_path, code) == []


def test_module_selector_is_skipped(tmp_path: Path) -> None:
    code = (
        "import CryptoKit\nlet a = Crypto::SHA256.hash(data: d)\nSHA256.hash(data: d)\n"
    )
    assert names_of(tmp_path, code) == [("SHA256.hash", "SHA256.hash")]


def test_modules_are_exact(tmp_path: Path) -> None:
    code = "import CryptoKit\nimport Security\nSecItemAdd(q, nil)\n"
    assert sites_of(tmp_path, code) == [
        ("SecItemAdd", "SecItemAdd", sorted([CRYPTOKIT, SECURITY]))
    ]
