import json
from pathlib import Path

from java_catalog import CRYPTO, JCA, SECURITY, in_method, scan_java, sites_of

from cryptogrep.catalog import Catalog
from cryptogrep.languages import available_languages, load_plugin
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.scanner import create_scanner


def test_java_is_available() -> None:
    assert "java" in available_languages()
    plugin = load_plugin("java")
    assert (plugin.name, plugin.extensions, plugin.separator) == ("java", {"java"}, ".")


def test_single_type_import(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance("AES");', "import javax.crypto.Cipher;")
    assert sites_of(tmp_path, code) == [
        ("Cipher.getInstance", "Cipher.getInstance", [CRYPTO])
    ]


def test_nested_type_import(tmp_path: Path) -> None:
    code = in_method(
        "PrivateKeyEntry e = null;\ne.getPrivateKey();",
        "import java.security.KeyStore.PrivateKeyEntry;",
    )
    assert sites_of(tmp_path, code) == [
        ("PrivateKeyEntry", "KeyStore.PrivateKeyEntry", [SECURITY]),
        ("e.getPrivateKey", "KeyStore.PrivateKeyEntry.getPrivateKey", [SECURITY]),
    ]


def test_on_demand_import(tmp_path: Path) -> None:
    code = in_method('Mac.getInstance("HmacSHA256");', "import javax.crypto.*;")
    assert sites_of(tmp_path, code) == [
        ("Mac.getInstance", "Mac.getInstance", [CRYPTO])
    ]


def test_on_demand_union_is_exact(tmp_path: Path) -> None:
    code = in_method(
        'MessageDigest.getInstance("MD5");',
        "import javax.crypto.*;\nimport java.security.*;",
    )
    assert sites_of(tmp_path, code) == [
        ("MessageDigest.getInstance", "MessageDigest.getInstance", [SECURITY])
    ]


def test_on_demand_import_of_nested_types(tmp_path: Path) -> None:
    code = in_method("PrivateKeyEntry e = null;", "import java.security.KeyStore.*;")
    assert sites_of(tmp_path, code) == [
        ("PrivateKeyEntry", "KeyStore.PrivateKeyEntry", [SECURITY])
    ]


def test_static_import(tmp_path: Path) -> None:
    code = in_method(
        'getInstance("MD5");',
        "import static java.security.MessageDigest.getInstance;",
    )
    assert sites_of(tmp_path, code) == [
        ("getInstance", "MessageDigest.getInstance", [SECURITY])
    ]


def test_static_on_demand_import(tmp_path: Path) -> None:
    code = in_method(
        "int m = ENCRYPT_MODE;\nfoo();", "import static javax.crypto.Cipher.*;"
    )
    assert sites_of(tmp_path, code) == [
        ("ENCRYPT_MODE", "Cipher.ENCRYPT_MODE", [CRYPTO])
    ]


def test_fully_qualified_call(tmp_path: Path) -> None:
    code = in_method('java.security.MessageDigest.getInstance("MD5").digest(d);')
    assert sites_of(tmp_path, code) == [
        (
            "java.security.MessageDigest.getInstance",
            "MessageDigest.getInstance",
            [SECURITY],
        ),
        (
            'java.security.MessageDigest.getInstance("MD5").digest',
            "MessageDigest.digest",
            [SECURITY],
        ),
    ]


def test_fully_qualified_type(tmp_path: Path) -> None:
    code = in_method("javax.crypto.Mac m = null;\nnew org.example.Mac();")
    assert sites_of(tmp_path, code) == [("javax.crypto.Mac", "Mac", [CRYPTO])]


def test_same_package_class_wins(tmp_path: Path) -> None:
    code = "package p;\nimport javax.crypto.*;\nclass A { Cipher c; }\n"
    (tmp_path / "p").mkdir()
    sibling = tmp_path / "p" / "Cipher.java"
    result = scan_java(tmp_path, code, name="p/A.java")
    assert [s.text for s in result.sites] == ["Cipher"]
    assert result.dependencies[sibling] is None
    sibling.write_text("package p;\nclass Cipher {}\n")
    result = scan_java(tmp_path, code, name="p/A.java")
    assert result.sites == []
    assert result.dependencies[sibling] is not None


def test_a_sibling_file_differing_in_case_is_no_class(tmp_path: Path) -> None:
    # On a file system that ignores case, Javax.java answers for javax.java;
    # `javax` in a qualified name must still be the package.
    (tmp_path / "Javax.java").write_text("class Javax {}\n")
    code = in_method("javax.crypto.Mac m = null;")
    assert sites_of(tmp_path, code) == [("javax.crypto.Mac", "Mac", [CRYPTO])]


def test_own_package_names_catalog_types(tmp_path: Path) -> None:
    (tmp_path / "javax" / "crypto").mkdir(parents=True)
    (tmp_path / "javax" / "crypto" / "Cipher.java").write_text("")
    code = "package javax.crypto;\nclass A { Cipher c; }\n"
    result = scan_java(tmp_path, code, name="javax/crypto/A.java")
    assert [
        (s.text, s.target.name, sorted(s.target.modules)) for s in result.sites
    ] == [("Cipher", "Cipher", [CRYPTO])]


def test_imports_and_package_are_not_sites(tmp_path: Path) -> None:
    code = (
        "package com.example;\n"
        "import javax.crypto.Cipher;\n"
        "import static javax.crypto.Cipher.ENCRYPT_MODE;\n"
        "import java.security.*;\n"
        "class A {}\n"
    )
    assert sites_of(tmp_path, code) == []


def test_local_variable_named_like_a_package(tmp_path: Path) -> None:
    code = in_method('String java = "";\njava.length();\njava.security.length();')
    assert sites_of(tmp_path, code) == []


def test_single_type_import_of_another_class_shadows_on_demand(tmp_path: Path) -> None:
    code = "import javax.crypto.*;\nimport com.example.Cipher;\nclass A { Cipher c; }\n"
    assert sites_of(tmp_path, code) == []


def test_unknown_receiver_method_is_not_reported(tmp_path: Path) -> None:
    code = in_method("o.getInstance();\ngetInstance();", "import javax.crypto.*;")
    assert sites_of(tmp_path, code) == []


def test_java_files_are_found(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "java"
    catalogs.mkdir(parents=True)
    (catalogs / "jca.json").write_text(json.dumps(JCA))
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.java").write_text(
        in_method('MessageDigest.getInstance("MD5");', "import java.security.*;")
    )
    (source / "B.txt").write_text("MessageDigest.getInstance")
    scanner = create_scanner(["java"], [tmp_path / "catalogs"])
    findings = scanner.scan([source]).findings
    assert [(f.relative_path.name, f.symbol) for f in findings] == [
        ("A.java", "MessageDigest.getInstance")
    ]


def test_deep_concatenation_and_chains(tmp_path: Path) -> None:
    terms = " + ".join(['"a"'] * 3000)
    chain = "c" + ".getInstance(d)" * 3000
    code = in_method(
        f"String s = {terms};\nCipher c = null;\n{chain};", "import javax.crypto.*;"
    )
    sites = sites_of(tmp_path, code)
    assert len(sites) == 3001


def test_long_else_if_chain(tmp_path: Path) -> None:
    chain = " else ".join(f"if (x == {i}) {{ c.doFinal(); }}" for i in range(3000))
    code = in_method(f"Cipher c = null;\n{chain}", "import javax.crypto.*;")
    sites = sites_of(tmp_path, code)
    assert len(sites) == 3001


def test_scan_file_reads_the_file(tmp_path: Path) -> None:
    source = tmp_path / "A.java"
    source.write_text("class A {}\n")
    result = load_plugin("java").scan_file(SourceFile(source, LocalOrigin()), Catalog())
    assert list(result.dependencies) == [source]
