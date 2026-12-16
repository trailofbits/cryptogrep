from pathlib import Path

from java_catalog import CRYPTO, SECURITY
from kotlin_catalog import names, sites_of


def test_import_class(tmp_path: Path) -> None:
    code = 'import javax.crypto.Cipher\nfun f() { Cipher.getInstance("AES") }\n'
    assert sites_of(tmp_path, code) == [
        ("Cipher.getInstance", "Cipher.getInstance", [CRYPTO])
    ]


def test_import_nested_class(tmp_path: Path) -> None:
    code = (
        "import java.security.KeyStore.PrivateKeyEntry\n"
        "fun f(e: PrivateKeyEntry) { e.getPrivateKey() }\n"
    )
    assert sites_of(tmp_path, code) == [
        ("PrivateKeyEntry", "KeyStore.PrivateKeyEntry", [SECURITY]),
        ("e.getPrivateKey", "KeyStore.PrivateKeyEntry.getPrivateKey", [SECURITY]),
    ]


def test_star_import_package(tmp_path: Path) -> None:
    assert names(tmp_path, 'Mac.getInstance("H")', "import javax.crypto.*") == [
        "Mac.getInstance"
    ]


def test_star_import_union_is_exact(tmp_path: Path) -> None:
    imports = "import javax.crypto.*\nimport java.security.*"
    assert sites_of(
        tmp_path, f'{imports}\nfun f() {{ MessageDigest.getInstance("x") }}'
    ) == [("MessageDigest.getInstance", "MessageDigest.getInstance", [SECURITY])]


def test_import_static_member(tmp_path: Path) -> None:
    code = "import javax.crypto.Cipher.ENCRYPT_MODE\nfun f() = g(ENCRYPT_MODE)\n"
    assert sites_of(tmp_path, code) == [
        ("ENCRYPT_MODE", "Cipher.ENCRYPT_MODE", [CRYPTO])
    ]


def test_import_static_function(tmp_path: Path) -> None:
    code = (
        "import java.security.MessageDigest.getInstance\n"
        'fun f() { getInstance("MD5") }\n'
    )
    assert sites_of(tmp_path, code) == [
        ("getInstance", "MessageDigest.getInstance", [SECURITY])
    ]


def test_star_import_statics(tmp_path: Path) -> None:
    code = (
        'import javax.crypto.Cipher.*\nfun f() { getInstance("A"); g(ENCRYPT_MODE) }\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher.getInstance",
        "Cipher.ENCRYPT_MODE",
    ]


def test_explicit_import_wins_over_star_import(tmp_path: Path) -> None:
    code = (
        "import java.security.MessageDigest.getInstance\n"
        "import javax.crypto.Cipher.*\n"
        'fun f() { getInstance("MD5") }\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "MessageDigest.getInstance"
    ]


def test_import_of_another_name_hides_star_imports(tmp_path: Path) -> None:
    code = (
        "import com.example.Mac\nimport javax.crypto.*\nfun f() { Mac.getInstance() }\n"
    )
    assert sites_of(tmp_path, code) == []


def test_import_alias_type(tmp_path: Path) -> None:
    code = 'import java.security.KeyFactory as KF\nfun f() { KF.getInstance("RSA") }\n'
    assert sites_of(tmp_path, code) == [
        ("KF.getInstance", "KeyFactory.getInstance", [SECURITY])
    ]


def test_import_alias_function(tmp_path: Path) -> None:
    code = 'import javax.crypto.Cipher.getInstance as gi\nfun f() { gi("AES") }\n'
    assert sites_of(tmp_path, code) == [("gi", "Cipher.getInstance", [CRYPTO])]


def test_alias_hides_original_name(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.Cipher as C\n"
        "import javax.crypto.*\n"
        'fun f() { Cipher.getInstance("AES"); C.getInstance("AES") }\n'
    )
    assert sites_of(tmp_path, code) == [
        ("C.getInstance", "Cipher.getInstance", [CRYPTO])
    ]


def test_fully_qualified_call(tmp_path: Path) -> None:
    code = 'fun f() { javax.crypto.Mac.getInstance("x") }\n'
    assert sites_of(tmp_path, code) == [
        ("javax.crypto.Mac.getInstance", "Mac.getInstance", [CRYPTO])
    ]


def test_fully_qualified_type(tmp_path: Path) -> None:
    code = "fun f(m: javax.crypto.Mac) { m.doFinal() }\n"
    assert sites_of(tmp_path, code) == [
        ("javax.crypto.Mac", "Mac", [CRYPTO]),
        ("m.doFinal", "Mac.doFinal", [CRYPTO]),
    ]


def test_fully_qualified_constructor(tmp_path: Path) -> None:
    code = 'fun f(k: ByteArray) = javax.crypto.spec.SecretKeySpec(k, "AES")\n'
    assert sites_of(tmp_path, code) == [
        ("javax.crypto.spec.SecretKeySpec", "SecretKeySpec", ["javax.crypto.spec"])
    ]


def test_typealias(tmp_path: Path) -> None:
    code = (
        "typealias C = javax.crypto.Cipher\n"
        'fun f(c: C) { C.getInstance("AES"); c.doFinal() }\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher",
        "Cipher",
        "Cipher.getInstance",
        "Cipher.doFinal",
    ]


def test_explicit_import_wins_over_file_declaration(tmp_path: Path) -> None:
    # Kotlin looks up explicit imports before the file's package, which
    # holds its top-level declarations.
    code = (
        "import javax.crypto.Cipher\n"
        "class Cipher { fun mine() = 1 }\n"
        "fun g(c: Cipher) = c.doFinal()\n"
        'fun h() = Cipher.getInstance("AES")\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher",
        "Cipher.doFinal",
        "Cipher.getInstance",
    ]


def test_explicit_import_wins_over_file_function_and_property(
    tmp_path: Path,
) -> None:
    code = (
        "import javax.crypto.Cipher.getInstance\n"
        "import javax.crypto.Cipher.ENCRYPT_MODE\n"
        "fun getInstance(s: String): Int = 7\n"
        "val ENCRYPT_MODE = 99\n"
        'fun k() = getInstance("AES")\n'
        "fun e() = ENCRYPT_MODE\n"
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher.getInstance",
        "Cipher.ENCRYPT_MODE",
    ]


def test_file_function_and_property_win_over_star_import(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.Cipher.*\n"
        "fun getInstance(s: String): Int = 7\n"
        "val ENCRYPT_MODE = 99\n"
        'fun k() = getInstance("AES")\n'
        "fun e() = ENCRYPT_MODE\n"
    )
    assert sites_of(tmp_path, code) == []


def test_nested_and_local_declarations_win_over_import(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.Cipher\n"
        "class A {\n"
        "  class Cipher { fun doFinal() = 1 }\n"
        "  fun g(c: Cipher) = c.doFinal()\n"
        "}\n"
        "fun h() { class Cipher { fun doFinal() = 1 }; Cipher().doFinal() }\n"
    )
    assert sites_of(tmp_path, code) == []


def test_file_declaration_wins_over_star_import(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.*\n"
        "class Cipher { fun doFinal() = 1 }\n"
        "fun g(c: Cipher) = c.doFinal()\n"
    )
    assert sites_of(tmp_path, code) == []


def test_local_variable_named_like_a_package(tmp_path: Path) -> None:
    code = 'fun f() { val javax = ""; javax.crypto.Mac.getInstance("x") }\n'
    assert sites_of(tmp_path, code) == []


def test_types_of_the_own_package_are_visible(tmp_path: Path) -> None:
    code = 'package javax.crypto\nfun f() { Cipher.getInstance("AES") }\n'
    assert [name for _, name, _ in sites_of(tmp_path, code)] == ["Cipher.getInstance"]


def test_imports_and_package_are_not_sites(tmp_path: Path) -> None:
    code = "package javax.crypto\nimport javax.crypto.Cipher\nimport javax.crypto.*\n"
    assert sites_of(tmp_path, code) == []
