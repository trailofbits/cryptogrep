from pathlib import Path

from java_catalog import SPEC, in_method, scanned_sites, sites_of

from cryptogrep.model import Literal

IMPORTS = (
    "import javax.crypto.*;\nimport javax.crypto.spec.*;\nimport java.security.*;\n"
    "import java.security.cert.*;\nimport javax.net.ssl.*;\n"
)


def names(tmp_path: Path, code: str) -> list[str]:
    return [name for _, name, _ in sites_of(tmp_path, IMPORTS + code)]


def test_field_types(tmp_path: Path) -> None:
    code = "class A { private Cipher c; void f() { c.doFinal(); this.c.update(d); } }"
    assert names(tmp_path, code) == ["Cipher", "Cipher.doFinal", "Cipher.update"]


def test_fields_declared_after_use(tmp_path: Path) -> None:
    code = "class A { void f() { c.doFinal(); } private Cipher c; }"
    assert names(tmp_path, code) == ["Cipher.doFinal", "Cipher"]


def test_local_method_results(tmp_path: Path) -> None:
    code = "class A { void f() { make().doFinal(); } Cipher make() { return null; } }"
    assert names(tmp_path, code) == ["Cipher.doFinal", "Cipher"]


def test_overloads_with_different_results_are_unknown(tmp_path: Path) -> None:
    code = (
        "class A { void f() { make().doFinal(); }\n"
        "Cipher make() { return null; } Mac make(int x) { return null; } }"
    )
    assert names(tmp_path, code) == ["Cipher", "Mac"]


def test_extends_catalog_class(tmp_path: Path) -> None:
    code = (
        "class R extends SecureRandom {\n"
        "  void f(byte[] b) { nextBytes(b); super.nextBytes(b); }\n}"
    )
    assert names(tmp_path, code) == [
        "SecureRandom",
        "SecureRandom.nextBytes",
        "SecureRandom.nextBytes",
    ]


def test_override_hides_catalog_method(tmp_path: Path) -> None:
    code = (
        "class T implements X509TrustManager {\n"
        "  public void checkServerTrusted(X509Certificate[] c, String a) {}\n"
        '  void g() { checkServerTrusted(null, "");\n'
        '    this.checkServerTrusted(null, ""); }\n'
        "}"
    )
    assert names(tmp_path, code) == ["X509TrustManager", "X509Certificate"]


def test_outer_fields_from_inner_class(tmp_path: Path) -> None:
    code = "class A { Cipher c; class B { void f() { c.doFinal(); } } }"
    assert names(tmp_path, code) == ["Cipher", "Cipher.doFinal"]


def test_outer_this(tmp_path: Path) -> None:
    code = "class A { Cipher c; class B { void f() { A.this.c.doFinal(); } } }"
    assert names(tmp_path, code) == ["Cipher", "Cipher.doFinal"]


def test_inherited_local_field(tmp_path: Path) -> None:
    code = "class A { Cipher c; } class B extends A { void f() { c.doFinal(); } }"
    assert names(tmp_path, code) == ["Cipher", "Cipher.doFinal"]


def test_nested_local_type_shadows_import(tmp_path: Path) -> None:
    code = "import javax.crypto.Cipher;\nclass A { static class Cipher {} Cipher c; }\n"
    assert sites_of(tmp_path, code) == []


def test_super_constructor_call(tmp_path: Path) -> None:
    code = 'class K extends SecretKeySpec { K(byte[] b) { super(b, "AES"); } }'
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SecretKeySpec", "SecretKeySpec", False),
        ("super", "SecretKeySpec", True),
    ]
    assert sites[1].arguments == (None, Literal("AES"))
    assert sites[1].target.modules == {SPEC}


def test_this_constructor_call_is_local(tmp_path: Path) -> None:
    code = (
        "class K extends SecretKeySpec { K() { this(new byte[0]); }\n"
        '  K(byte[] b) { super(b, "AES"); } }'
    )
    assert names(tmp_path, code) == ["SecretKeySpec", "SecretKeySpec"]


def test_enum_and_record_members(tmp_path: Path) -> None:
    code = (
        "enum E { A, B; Cipher c() { return null; } }\n"
        "record P(Cipher a) {}\n"
        "class U { void f(P p, E e) {\n"
        "  p.a().doFinal(); E.A.c().getIV(); e.c().update(d); } }"
    )
    assert names(tmp_path, code) == [
        "Cipher",
        "Cipher",
        "Cipher.doFinal",
        "Cipher.getIV",
        "Cipher.update",
    ]


def test_type_parameter_bound(tmp_path: Path) -> None:
    code = (
        "class A { <T extends Key> void f(T k) { k.getEncoded(); }\n"
        "<T> void g(T x) { x.getEncoded(); } }"
    )
    assert names(tmp_path, code) == ["Key", "Key.getEncoded"]


def test_class_type_parameter_bound(tmp_path: Path) -> None:
    code = "class A<T extends Key> { T k; void f() { k.getEncoded(); } }"
    assert names(tmp_path, code) == ["Key", "Key.getEncoded"]


def test_local_class_in_method(tmp_path: Path) -> None:
    code = (
        "class A { void f() {\n"
        "  class L { Cipher c; Cipher g() { return c; } }\n"
        "  new L().g().doFinal();\n"
        "  new L().c.getIV();\n"
        "} }"
    )
    assert names(tmp_path, code) == [
        "Cipher",
        "Cipher",
        "Cipher.doFinal",
        "Cipher.getIV",
    ]


def test_interface_methods(tmp_path: Path) -> None:
    code = "interface I { Cipher c(); } class A { void f(I i) { i.c().doFinal(); } }"
    assert names(tmp_path, code) == ["Cipher", "Cipher.doFinal"]


# Lambdas, method references and anonymous classes (Task 4).


def test_typed_lambda_parameter(tmp_path: Path) -> None:
    body = "F f = (Cipher x) -> x.update(d);\nF g = x -> x.update(d);"
    assert names(tmp_path, in_method(body)) == ["Cipher", "Cipher.update"]


def test_lambda_sees_enclosing_locals(tmp_path: Path) -> None:
    body = 'Cipher c = Cipher.getInstance("A");\nRunnable r = () -> c.doFinal();'
    assert names(tmp_path, in_method(body)) == [
        "Cipher",
        "Cipher.getInstance",
        "Cipher.doFinal",
    ]


def test_lambda_block_body(tmp_path: Path) -> None:
    body = "Runnable r = () -> { Mac m = null; m.doFinal(); };"
    assert names(tmp_path, in_method(body)) == ["Mac", "Mac.doFinal"]


def test_method_references(tmp_path: Path) -> None:
    body = (
        "Cipher c = null;\n"
        "F a = MessageDigest::getInstance;\n"
        "F b = c::doFinal;\n"
        "F e = SecretKeySpec::new;\n"
        "F g = javax.crypto.Mac::getInstance;"
    )
    sites = scanned_sites(tmp_path, IMPORTS + in_method(body))
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("Cipher", "Cipher", False),
        ("MessageDigest::getInstance", "MessageDigest.getInstance", False),
        ("c::doFinal", "Cipher.doFinal", False),
        ("SecretKeySpec::new", "SecretKeySpec", True),
        ("javax.crypto.Mac::getInstance", "Mac.getInstance", False),
    ]


def test_anonymous_class(tmp_path: Path) -> None:
    body = (
        "HostnameVerifier v = new HostnameVerifier() {\n"
        "  public boolean verify(String h, SSLSession s) { return s.isValid(); }\n"
        "};"
    )
    sites = scanned_sites(tmp_path, IMPORTS + in_method(body))
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("HostnameVerifier", "HostnameVerifier", False),
        ("HostnameVerifier", "HostnameVerifier", True),
        ("SSLSession", "SSLSession", False),
        ("s.isValid", "SSLSession.isValid", False),
    ]


def test_anonymous_class_calls_inherited(tmp_path: Path) -> None:
    body = "new SecureRandom() { { nextBytes(d); } };"
    assert names(tmp_path, in_method(body)) == [
        "SecureRandom",
        "SecureRandom.nextBytes",
    ]


def test_anonymous_class_overrides_hide_catalog_methods(tmp_path: Path) -> None:
    body = (
        "X509TrustManager t = new X509TrustManager() {\n"
        "  public void checkServerTrusted(X509Certificate[] c, String a) {}\n"
        "};\n"
        't.checkServerTrusted(null, "");'
    )
    assert names(tmp_path, in_method(body)) == [
        "X509TrustManager",
        "X509TrustManager",
        "X509Certificate",
        "X509TrustManager.checkServerTrusted",
    ]


def test_enum_constant_bodies(tmp_path: Path) -> None:
    code = (
        "enum E { A { void f() { nextBytes(null); } }; }\n"
        "class S extends SecureRandom {}"
    )
    assert names(tmp_path, code) == ["SecureRandom"]
