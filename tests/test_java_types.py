import json
from pathlib import Path

import pytest
from java_catalog import (
    CERT,
    CRYPTO,
    INTERFACES,
    JCA,
    SECURITY,
    in_method,
    scanned_sites,
    sites_of,
)

from cryptogrep.model import SiteValue
from cryptogrep.scanner import create_scanner

JCA_IMPORTS = "import javax.crypto.*;\nimport java.security.*;"


def names(tmp_path: Path, body: str, imports: str = JCA_IMPORTS) -> list[str]:
    return [name for _, name, _ in sites_of(tmp_path, in_method(body, imports))]


def test_declared_local(tmp_path: Path) -> None:
    assert sites_of(
        tmp_path, in_method("Cipher c = make();\nc.doFinal();", JCA_IMPORTS)
    ) == [
        ("Cipher", "Cipher", [CRYPTO]),
        ("c.doFinal", "Cipher.doFinal", [CRYPTO]),
    ]


def test_var_from_return(tmp_path: Path) -> None:
    body = 'var c = Cipher.getInstance("AES");\nc.init(1, k);'
    assert names(tmp_path, body) == ["Cipher.getInstance", "Cipher.init"]


def test_parameter_types(tmp_path: Path) -> None:
    code = "import javax.crypto.Mac;\nclass A { void f(Mac m) { m.doFinal(); } }\n"
    assert [n for _, n, _ in sites_of(tmp_path, code)] == ["Mac", "Mac.doFinal"]


def test_chain(tmp_path: Path) -> None:
    body = (
        'KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic().getEncoded();'
    )
    assert names(tmp_path, body) == [
        "KeyPairGenerator.getInstance",
        "KeyPairGenerator.generateKeyPair",
        "KeyPair.getPublic",
        "Key.getEncoded",
    ]


def test_cast(tmp_path: Path) -> None:
    assert names(tmp_path, "((Cipher) o).doFinal();") == ["Cipher", "Cipher.doFinal"]


def test_instanceof_pattern(tmp_path: Path) -> None:
    body = "if (o instanceof Cipher k && k.getBlockSize() > 0) k.update(d);"
    assert names(tmp_path, body) == ["Cipher", "Cipher.getBlockSize", "Cipher.update"]


def test_negated_instanceof_pattern(tmp_path: Path) -> None:
    body = "if (!(o instanceof Mac m)) return;\nm.doFinal();"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_record_pattern(tmp_path: Path) -> None:
    body = "if (o instanceof P(Cipher q)) q.getIV();"
    assert names(tmp_path, body) == ["Cipher", "Cipher.getIV"]


def test_switch_pattern(tmp_path: Path) -> None:
    body = "switch (o) { case Cipher k -> k.doFinal(); default -> {} }"
    assert names(tmp_path, body) == ["Cipher", "Cipher.doFinal"]


def test_switch_pattern_with_guard(tmp_path: Path) -> None:
    body = (
        "var x = switch (o) {\n"
        "  case Mac m when m.doFinal() != null -> 1; default -> 0; };"
    )
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_enhanced_for_and_resources(tmp_path: Path) -> None:
    body = (
        "Cipher[] arr = null;\n"
        "for (Cipher each : arr) each.getIV();\n"
        "try (var in = new CipherInputStream(s, c)) { in.read(); }"
    )
    assert names(tmp_path, body) == [
        "Cipher",
        "Cipher",
        "Cipher.getIV",
        "CipherInputStream",
        "CipherInputStream.read",
    ]


def test_catch_types(tmp_path: Path) -> None:
    body = (
        "try { }\n"
        "catch (AEADBadTagException | BadPaddingException e) { e.getMessage(); }"
    )
    assert names(tmp_path, body) == ["AEADBadTagException", "BadPaddingException"]


def test_ternary_join(tmp_path: Path) -> None:
    body = (
        'var x = c ? Cipher.getInstance("A") : Cipher.getInstance("B");\nx.doFinal();'
    )
    assert names(tmp_path, body)[-1] == "Cipher.doFinal"
    body = 'var x = c ? Cipher.getInstance("A") : null;\nx.doFinal();'
    assert names(tmp_path, body) == ["Cipher.getInstance"]


def test_unknown_receiver_is_not_reported(tmp_path: Path) -> None:
    assert names(tmp_path, "Object x = o;\nx.doFinal();") == []


def test_inherited_member(tmp_path: Path) -> None:
    code = in_method(
        "RSAPublicKey k = null;\nk.getEncoded();",
        "import java.security.interfaces.RSAPublicKey;",
    )
    assert sites_of(tmp_path, code) == [
        ("RSAPublicKey", "RSAPublicKey", [INTERFACES]),
        ("k.getEncoded", "Key.getEncoded", [SECURITY]),
    ]


def test_static_call_has_no_receiver(tmp_path: Path) -> None:
    [site] = scanned_sites(tmp_path, in_method('Cipher.getInstance("A");', JCA_IMPORTS))
    assert site.receiver is None


def test_method_call_has_receiver_site(tmp_path: Path) -> None:
    body = 'Cipher.getInstance("A").doFinal();'
    sites = scanned_sites(tmp_path, in_method(body, JCA_IMPORTS))
    assert sites[1].receiver == SiteValue(0)


def test_a_variable_hides_a_type_of_the_same_name(tmp_path: Path) -> None:
    body = "Object Cipher = o;\nCipher.getInstance();"
    assert names(tmp_path, body) == []


def test_a_name_in_a_block_ends_with_it(tmp_path: Path) -> None:
    body = "{ Cipher c = null; }\nc.doFinal();"
    assert names(tmp_path, body) == ["Cipher"]


def test_named_type_chain(tmp_path: Path) -> None:
    body = (
        'KeyFactory kf = KeyFactory.getInstance("RSA");\n'
        "kf.getKeySpec(k, RSAPublicKeySpec.class).getModulus();"
    )
    imports = "import java.security.*;\nimport java.security.spec.*;"
    assert names(tmp_path, body, imports) == [
        "KeyFactory",
        "KeyFactory.getInstance",
        "KeyFactory.getKeySpec",
        "RSAPublicKeySpec",
        "RSAPublicKeySpec.getModulus",
    ]


# Type references (Task 6).


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("class A { Cipher c; }", ["Cipher"]),
        ("class A { void f(Cipher c) {} }", ["Cipher"]),
        ("class A { Cipher f() { return null; } }", ["Cipher"]),
        ("class A extends SecureRandom {}", ["SecureRandom"]),
        ("class A implements SecretKey {}", ["SecretKey"]),
        ("interface A extends SecretKey {}", ["SecretKey"]),
        ("class A { Map<String, Cipher> m; }", ["Cipher"]),
        ("class A { List<? extends Key> m; }", ["Key"]),
        ("class A<T extends Key> {}", ["Key"]),
        ("class A { <T extends Key> void f() {} }", ["Key"]),
        ("class A { Cipher[] c; }", ["Cipher"]),
        ("class A { void f(Object o) { var x = (Mac) o; } }", ["Mac"]),
        ("class A { boolean f(Object o) { return o instanceof Mac; } }", ["Mac"]),
        (
            "class A { void f(Object o) {\n"
            "  switch (o) { case Mac m -> {} default -> {} } } }",
            ["Mac"],
        ),
        ("class A { Object o = Cipher.class; }", ["Cipher"]),
        (
            "class A { void f() { try {} catch (BadPaddingException e) {} } }",
            ["BadPaddingException"],
        ),
        ("class A { void f() throws BadPaddingException {} }", ["BadPaddingException"]),
        ("record A(Cipher c) {}", ["Cipher"]),
        ("class A { Object o = new ArrayList<Cipher>(); }", ["Cipher"]),
        ("class A { Object o = new Cipher[3]; }", ["Cipher"]),
        ("class A { void f() { Collections.<Cipher>emptyList(); } }", ["Cipher"]),
        ("class A { Object o = (Runnable & Key) null; }", ["Key"]),
        ("class A { void f(Mac... macs) {} }", ["Mac"]),
    ],
)
def test_type_reference_positions(
    tmp_path: Path, code: str, expected: list[str]
) -> None:
    found = sites_of(tmp_path, f"{JCA_IMPORTS}\n{code}\n")
    assert [name for _, name, _ in found] == expected
    assert all(
        not s.construction for s in scanned_sites(tmp_path, f"{JCA_IMPORTS}\n{code}\n")
    )


def test_two_findings_on_one_line(tmp_path: Path) -> None:
    body = 'Cipher c = Cipher.getInstance("AES");'
    assert names(tmp_path, body) == ["Cipher", "Cipher.getInstance"]


def test_qualifier_is_not_a_type_reference(tmp_path: Path) -> None:
    assert names(tmp_path, 'Cipher.getInstance("AES");') == ["Cipher.getInstance"]


def test_annotations_are_not_walked(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "@Uses(Cipher.class) class A { @Uses(Mac.class) void f() {} }\n"
    )
    assert sites_of(tmp_path, code) == []


def test_a_type_parameter_is_not_a_reference_to_its_bound(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "class A { <T extends Key> void f(T k) { k.getEncoded(); } }\n"
    )
    assert [n for _, n, _ in sites_of(tmp_path, code)] == ["Key", "Key.getEncoded"]


def test_fully_qualified_nested_type(tmp_path: Path) -> None:
    code = "class A { java.security.KeyStore.PrivateKeyEntry e; KeyStore.Entry x; }\n"
    assert sites_of(tmp_path, f"import java.security.KeyStore;\n{code}") == [
        (
            "java.security.KeyStore.PrivateKeyEntry",
            "KeyStore.PrivateKeyEntry",
            [SECURITY],
        ),
        ("KeyStore.Entry", "KeyStore.Entry", [SECURITY]),
    ]


def test_finding_type_reference_flag(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "java"
    catalogs.mkdir(parents=True)
    (catalogs / "jca.json").write_text(json.dumps(JCA))
    (catalogs / "jca.classification.json").write_text(
        json.dumps(
            {
                "library": "JDK",
                "version": 3,
                "modules": {
                    "javax.crypto.spec": {
                        "symbols": {
                            "SecretKeySpec": {
                                "asset_type": "related-crypto-material",
                                "related_material": "secret-key",
                            }
                        }
                    },
                    CERT: {"default": {}},
                },
            }
        )
    )
    source = tmp_path / "src" / "A.java"
    source.parent.mkdir()
    source.write_text(
        "import javax.crypto.spec.SecretKeySpec;\n"
        "class K extends SecretKeySpec {\n"
        '  K(byte[] b) { super(b, "AES"); }\n'
        '  SecretKeySpec f(byte[] b) { return new SecretKeySpec(b, "AES"); }\n'
        "}\n"
    )
    findings = create_scanner(["java"], [tmp_path / "catalogs"]).scan([source]).findings
    assert [(f.location.start_line, f.text, f.type_reference) for f in findings] == [
        (2, "SecretKeySpec", True),
        (3, "super", False),
        (4, "SecretKeySpec", True),
        (4, "SecretKeySpec", False),
    ]
