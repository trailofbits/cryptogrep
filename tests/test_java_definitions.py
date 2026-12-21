import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import Definition, TypeRef


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def build(
    root: Path,
    files: dict[str, str],
    fields: Sequence[str] = (),
    type_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    write(root, files)
    result = build_catalog(
        load_plugin("java"), root, "lib", "1", fields=fields, type_roots=type_roots
    )
    modules = json.loads(result.catalog)["modules"]
    for entry in modules.values():
        del entry["version"]
    return modules


def definitions(root: Path, relative: str, text: str) -> list[Definition]:
    write(root, {relative: text})
    return load_plugin("java").definitions(root / relative, root)


def test_public_types_methods_fields(tmp_path: Path) -> None:
    code = (
        "package javax.crypto;\n"
        "public class Cipher {\n"
        "  public static final int ENCRYPT_MODE = 1;\n"
        "  public void update() {}\n"
        "  protected void engine() {}\n"
        "  void hidden() {}\n"
        "  private void secret() {}\n"
        "  public Cipher() {}\n"
        "}\n"
        "class Helper { public void f() {} }\n"
    )
    other = "package javax.crypto;\npublic interface Spec { int SIZE = 1; void f(); }\n"
    modules = build(
        tmp_path, {"javax/crypto/Cipher.java": code, "javax/crypto/Spec.java": other}
    )
    assert modules == {
        "javax.crypto": {
            "symbols": [
                "Cipher",
                "Cipher.ENCRYPT_MODE",
                "Cipher.engine",
                "Cipher.update",
                "Spec",
                "Spec.SIZE",
                "Spec.f",
            ],
            "types": {"Cipher": [], "Spec": []},
            "values": {"Cipher.ENCRYPT_MODE": 1, "Spec.SIZE": 1},
        }
    }


def test_nested_types(tmp_path: Path) -> None:
    code = (
        "package java.security;\n"
        "public class KeyStore {\n"
        "  public static interface Entry {}\n"
        "  public static final class PrivateKeyEntry implements Entry {\n"
        "    public PrivateKey getPrivateKey() { return null; }\n"
        "  }\n"
        "  private static class Hidden {}\n"
        "  public Entry getEntry(String a) { return null; }\n"
        "}\n"
    )
    files = {
        "java/security/KeyStore.java": code,
        "java/security/PrivateKey.java": (
            "package java.security;\npublic interface PrivateKey {}\n"
        ),
    }
    modules = build(tmp_path, files)
    entry = ref("java.security", "KeyStore.Entry")
    assert modules["java.security"]["types"] == {
        "KeyStore": [],
        "KeyStore.Entry": [],
        "KeyStore.PrivateKeyEntry": [entry],
        "PrivateKey": [],
    }
    assert modules["java.security"]["returns"] == {
        "KeyStore.PrivateKeyEntry.getPrivateKey": [ref("java.security", "PrivateKey")],
        "KeyStore.getEntry": [entry],
    }


def test_bases_resolved_through_imports_same_package_and_on_demand(
    tmp_path: Path,
) -> None:
    files = {
        "p/Base.java": "package p;\npublic class Base {}\n",
        "q/Other.java": "package q;\npublic interface Other {}\n",
        "r/Third.java": "package r;\npublic interface Third {}\n",
        "p/A.java": (
            "package p;\n"
            "import q.Other;\n"
            "import r.*;\n"
            "import java.net.*;\n"
            "public class A extends Base implements Other, Third {}\n"
        ),
        "p/B.java": (
            "package p;\nimport java.net.*;\npublic class B extends Socket {}\n"
        ),
        "p/C.java": (
            "package p;\nimport java.net.*;\nimport java.io.*;\n"
            "public class C extends Socket implements Serializable, Cloneable {}\n"
        ),
    }
    types = build(tmp_path, files)["p"]["types"]
    assert types["A"] == [ref("p", "Base"), ref("q", "Other"), ref("r", "Third")]
    assert types["B"] == [ref("java.net", "Socket")]
    # Two on-demand packages outside the library: unknown; java.lang names
    # are unknown.
    assert types["C"] == []


def test_fully_qualified_and_nested_names(tmp_path: Path) -> None:
    files = {
        "p/A.java": (
            "package p;\n"
            "public class A extends java.net.Socket {\n"
            "  public q.B.Inner f() { return null; }\n"
            "}\n"
        ),
        "q/B.java": "package q;\npublic class B { public static class Inner {} }\n",
    }
    modules = build(tmp_path, files)
    assert modules["p"]["types"]["A"] == [ref("java.net", "Socket")]
    assert modules["p"]["returns"] == {"A.f": [ref("q", "B.Inner")]}


def test_members_of_package_private_bases_are_copied(tmp_path: Path) -> None:
    files = {
        "p/Digest.java": (
            "package p;\npublic interface Digest { void update(byte b); }\n"
        ),
        "p/BaseDigest.java": (
            "package p;\n"
            "abstract class BaseDigest implements Digest {\n"
            "  public void update(byte b) {}\n"
            "  public int doFinal(byte[] out, int off) { return 0; }\n"
            "  void internal() {}\n"
            "  protected static class Buffer { public void put() {} }\n"
            "}\n"
        ),
        "p/Hash256.java": (
            "package p;\npublic class Hash256 extends BaseDigest {\n"
            "  public String getAlgorithmName() { return null; }\n}\n"
        ),
    }
    module = build(tmp_path, files)["p"]
    assert module["symbols"] == [
        "Digest",
        "Digest.update",
        "Hash256",
        "Hash256.doFinal",
        "Hash256.getAlgorithmName",
        "Hash256.update",
    ]


def test_result_types(tmp_path: Path) -> None:
    code = (
        "package javax.crypto;\n"
        "public class Cipher {\n"
        "  public static Cipher getInstance(String t) { return null; }\n"
        "  public void init() {}\n"
        "  public byte[] doFinal() { return null; }\n"
        "  public int getBlockSize() { return 0; }\n"
        "  public String getAlgorithm() { return null; }\n"
        "}\n"
    )
    found = definitions(tmp_path, "javax/crypto/Cipher.java", code)
    returns = {d.name: d.returns for d in found if not d.is_type}
    cipher = TypeRef("javax.crypto", "Cipher")
    assert returns == {
        "Cipher.getInstance": (cipher,),
        "Cipher.init": (None,),
        "Cipher.doFinal": (None,),
        "Cipher.getBlockSize": (None,),
        "Cipher.getAlgorithm": (None,),
    }


def test_class_parameter_result(tmp_path: Path) -> None:
    code = (
        "package java.security;\n"
        "import java.security.spec.KeySpec;\n"
        "public class KeyFactory {\n"
        "  public final <T extends KeySpec> T getKeySpec(Key key, Class<T> spec) {\n"
        "    return null; }\n"
        "  public <T> T other(Class<? extends T> c) { return null; }\n"
        "}\n"
    )
    found = {
        d.name: d for d in definitions(tmp_path, "java/security/KeyFactory.java", code)
    }
    assert found["KeyFactory.getKeySpec"].named_type == 2
    assert found["KeyFactory.getKeySpec"].returns == (None,)
    assert found["KeyFactory.other"].named_type is None


def test_static_fields_and_constants(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "public class A {\n"
        "  public static final int MODE = 1;\n"
        "  public static A DEFAULT;\n"
        "  public A instance;\n"
        "}\n"
        "public enum E { X, Y; public int f; }\n"
        "public record R(A key, int n) {}\n"
    )
    found = {
        d.name: d for d in definitions(tmp_path, "p/A.java", code) if not d.is_type
    }
    a = TypeRef("p", "A")
    assert (found["A.MODE"].value_type, found["A.MODE"].is_field) == (None, False)
    assert (found["A.DEFAULT"].value_type, found["A.DEFAULT"].is_field) == (a, False)
    assert (found["A.instance"].value_type, found["A.instance"].is_field) == (a, True)
    assert found["E.X"].value_type == TypeRef("p", "E")
    assert found["E.f"].is_field
    assert found["R.key"].returns == (a,)
    assert found["R.n"].returns == (None,)


def test_constant_values(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "public class K {\n"
        '  public static final String A = "AES";\n'
        '  public static final java.lang.String Q = "A\\u0042\\n";\n'
        "  public static final int P = 1; // 0x1\n"
        "  public static final int H = 0xFFFFFFFF;\n"
        "  public static final long L = 3L, N = -2;\n"
        "  public static final short S = -(4);\n"
        '  public static String NOT_FINAL = "x";\n'
        '  public final String INSTANCE = "x";\n'
        '  public static final String COMPUTED = A + "x";\n'
        "  public static final char C = 'c';\n"
        "  public static final int CHAR_CODE = 'c';\n"
        "  public static final double D = 1;\n"
        '  public static final Object O = "x";\n'
        '  public static final String[] ARRAY = {"x"};\n'
        "  public static final String NONE = null;\n"
        "}\n"
        'public interface I { String B = "GCM"; int M = -0x10; }\n'
    )
    values = {d.name: d.value for d in definitions(tmp_path, "p/K.java", code)}
    assert {name: value for name, value in values.items() if value is not None} == {
        "K.A": "AES",
        "K.Q": "AB\n",
        "K.P": 1,
        "K.H": -1,
        "K.L": 3,
        "K.N": -2,
        "I.B": "GCM",
        "I.M": -16,
    }


def test_serial_version_uid_is_not_api(tmp_path: Path) -> None:
    code = (
        "package p;\npublic interface K { long serialVersionUID = 1L; int SIZE = 2; }\n"
    )
    assert [d.name for d in definitions(tmp_path, "p/K.java", code)] == ["K", "K.SIZE"]


def test_generics_stripped(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "import java.util.List;\n"
        "public class B extends Base<X> {\n"
        "  public List<B> f() { return null; }\n"
        "  public Base<B> g() { return null; }\n"
        "  public B[] h() { return null; }\n"
        "}\n"
    )
    files = {"p/B.java": code, "p/Base.java": "package p;\npublic class Base<T> {}\n"}
    modules = build(tmp_path, files)
    assert modules["p"]["types"]["B"] == [ref("p", "Base")]
    assert modules["p"]["returns"] == {
        "B.f": [ref("java.util", "List")],
        "B.g": [ref("p", "Base")],
    }


def test_type_parameters_are_unknown(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "public class Box<T> {\n"
        "  public T get() { return null; }\n"
        "  public <S> S as() { return null; }\n"
        "}\n"
    )
    found = {d.name: d for d in definitions(tmp_path, "p/Box.java", code)}
    assert found["Box.get"].returns == (None,)
    assert found["Box.as"].returns == (None,)


def test_module_from_package_declaration(tmp_path: Path) -> None:
    code = "package real.pkg;\npublic class A {}\n"
    assert [
        (d.module, d.name) for d in definitions(tmp_path, "other/A.java", code)
    ] == [("real.pkg", "A")]


def test_annotations_are_skipped(tmp_path: Path) -> None:
    code = "package p;\npublic @interface Marker { String value(); }\n"
    assert definitions(tmp_path, "p/Marker.java", code) == []


def test_module_files(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "a/b/X.java": "",
            "a/b/Y.java": "",
            "a/b/Extra.JAVA": "",
            "a/b/c/Z.java": "",
            "a/b/n.txt": "",
        },
    )
    assert load_plugin("java").module_files(tmp_path, "a.b") == [
        tmp_path / "a/b/X.java",
        tmp_path / "a/b/Y.java",
    ]


def test_build_java_library(tmp_path: Path) -> None:
    library = tmp_path / "lib"
    types = tmp_path / "types"
    write(
        types,
        {
            "javax/net/Extra.JAVA": (
                "package javax.net; public class Extra { public void hidden() {} }"
            ),
            "javax/net/SocketFactory.java": (
                "package javax.net;\n"
                "public abstract class SocketFactory extends Extra {\n"
                "  public java.net.Socket createSocket(String h, int p) {\n"
                "    return null; }\n"
                "}\n"
            ),
        },
    )
    files = {
        "javax/net/ssl/SSLSocketFactory.java": (
            "package javax.net.ssl;\n"
            "import javax.net.SocketFactory;\n"
            "public abstract class SSLSocketFactory extends SocketFactory {\n"
            "  public static SSLContext context() { return null; }\n"
            "}\n"
        ),
        "javax/net/ssl/SSLContext.java": (
            "package javax.net.ssl;\npublic class SSLContext {\n"
            "  public SSLSocketFactory getSocketFactory() { return null; }\n}\n"
        ),
        "javax/crypto/Cipher.java": "package javax.crypto;\npublic class Cipher {}\n",
        "META-INF/versions/9/javax/crypto/Cipher.java": (
            "package javax.crypto;\npublic class Cipher { public void extra() {} }\n"
        ),
        "javax/crypto/package-info.java": "package javax.crypto;\n",
    }
    modules = build(library, files, type_roots=[types])
    assert modules["javax.net.ssl"]["symbols"] == [
        "SSLContext",
        "SSLContext.getSocketFactory",
        "SSLSocketFactory",
        "SSLSocketFactory.context",
        "SSLSocketFactory.createSocket",
    ]
    assert modules["javax.net.ssl"]["types"]["SSLSocketFactory"] == []
    assert modules["javax.crypto"] == {"symbols": ["Cipher"], "types": {"Cipher": []}}


def test_type_use_annotations_are_left_out_of_type_names(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "public class A {\n"
        "  public javax.crypto.@Nullable Cipher cipher() { return null; }\n"
        "  public java.security.@A.B(1) Signature signature() { return null; }\n"
        "  public @Nullable javax.crypto.Mac mac() { return null; }\n"
        "}\n"
    )
    found = {d.name: d.returns for d in definitions(tmp_path, "p/A.java", code)}
    assert found["A.cipher"] == (TypeRef("javax.crypto", "Cipher"),)
    assert found["A.signature"] == (TypeRef("java.security", "Signature"),)
    assert found["A.mac"] == (TypeRef("javax.crypto", "Mac"),)


def test_varargs_methods(tmp_path: Path) -> None:
    code = (
        "package p;\n"
        "public class B {\n"
        "  public B setDigests(String... digests) { return this; }\n"
        "  public void join(int n, final String @A ... parts) {}\n"
        "  public void plain(String[] parts) {}\n"
        "}\n"
    )
    found = {d.name: d.varargs for d in definitions(tmp_path, "p/B.java", code)}
    assert found == {"B": None, "B.setDigests": 1, "B.join": 2, "B.plain": None}
