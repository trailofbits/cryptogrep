from pathlib import Path

import pytest
from java_catalog import CRYPTO, SECURITY
from kotlin_catalog import JCA_IMPORTS, in_function, names, scanned_sites, sites_of

from cryptogrep.model import SiteValue
from cryptogrep.scanner import create_scanner


def test_declared_local_and_parameter(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "fun f(m: Mac) { val c: Cipher = make(); c.doFinal(); m.doFinal() }\n"
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Mac",
        "Cipher",
        "Cipher.doFinal",
        "Mac.doFinal",
    ]


def test_inferred_from_call(tmp_path: Path) -> None:
    body = 'val c = Cipher.getInstance("AES")\nc.init(1, k)'
    assert names(tmp_path, body) == ["Cipher.getInstance", "Cipher.init"]


def test_nullable_declared_type(tmp_path: Path) -> None:
    body = "var c: Cipher? = null\nc?.doFinal(d)\nc!!.update(d)"
    assert names(tmp_path, body) == ["Cipher", "Cipher.doFinal", "Cipher.update"]


def test_lateinit_property(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\nclass A {{\n  lateinit var c: Cipher\n"
        "  fun f() { c.doFinal() }\n}\n"
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher",
        "Cipher.doFinal",
    ]


def test_inferred_property_used_by_a_method(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\nclass A {{\n  fun f() {{ m.doFinal() }}\n"
        '  private val m = Mac.getInstance("H")\n}\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Mac.getInstance",
        "Mac.doFinal",
    ]


def test_top_level_property(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\nfun f() = md.digest()\n"
        'val md = MessageDigest.getInstance("MD5")\n'
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "MessageDigest.getInstance",
        "MessageDigest.digest",
    ]


def test_constructor_call_without_new(tmp_path: Path) -> None:
    sites = scanned_sites(
        tmp_path, in_function('val k = SecretKeySpec(d, "AES")\nk.getEncoded()')
    )
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SecretKeySpec", "SecretKeySpec", True),
        ("k.getEncoded", "Key.getEncoded", False),
    ]


def test_nested_constructor(tmp_path: Path) -> None:
    sites = scanned_sites(
        tmp_path, in_function("KeyStore.PrivateKeyEntry(k, c).getPrivateKey()")
    )
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("KeyStore.PrivateKeyEntry", "KeyStore.PrivateKeyEntry", True),
        (
            "KeyStore.PrivateKeyEntry(k, c).getPrivateKey",
            "KeyStore.PrivateKeyEntry.getPrivateKey",
            False,
        ),
    ]


def test_chain(tmp_path: Path) -> None:
    body = (
        'KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic().getEncoded()'
    )
    assert names(tmp_path, body) == [
        "KeyPairGenerator.getInstance",
        "KeyPairGenerator.generateKeyPair",
        "KeyPair.getPublic",
        "Key.getEncoded",
    ]


def test_chain_locations(tmp_path: Path) -> None:
    body = 'KeyPairGenerator.getInstance("EC")\n    .generateKeyPair()'
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.location.start_line, s.location.end_line) for s in sites] == [
        (5, 5),
        (5, 6),
    ]


def test_as_casts(tmp_path: Path) -> None:
    body = "(o as Cipher).doFinal()\n(o as? Mac)?.doFinal()"
    assert names(tmp_path, body) == ["Cipher", "Cipher.doFinal", "Mac", "Mac.doFinal"]


def test_smart_cast_after_as_statement(tmp_path: Path) -> None:
    body = "o as Mac\no.doFinal()"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_no_smart_cast_after_safe_cast_or_outside_block(tmp_path: Path) -> None:
    body = "o as? Mac\no.doFinal()\nif (d.isEmpty()) { o as Cipher }\no.update(d)"
    assert names(tmp_path, body) == ["Mac", "Cipher"]


def test_assignment_ends_smart_cast_of_as(tmp_path: Path) -> None:
    body = 'var v: Any = o\nv as Mac\nv = Cipher.getInstance("AES")\nv.doFinal()'
    assert names(tmp_path, body) == ["Mac", "Cipher.getInstance", "Cipher.doFinal"]


def test_assignment_ends_smart_cast_of_is(tmp_path: Path) -> None:
    body = (
        "var v: Any = o\nif (v !is Mac) return\n"
        'v = Cipher.getInstance("AES")\nv.doFinal()'
    )
    assert names(tmp_path, body) == ["Mac", "Cipher.getInstance", "Cipher.doFinal"]


def test_assignment_of_unknown_value_keeps_declared_type(tmp_path: Path) -> None:
    body = "var c: Cipher = make()\nif (o is Cipher) c = o\nc = make()\nc.doFinal()"
    assert names(tmp_path, body) == ["Cipher", "Cipher", "Cipher.doFinal"]


def test_is_smart_cast_in_if(tmp_path: Path) -> None:
    body = "if (o is Cipher && o.getBlockSize() > 0) o.update(d) else o.doFinal()"
    assert names(tmp_path, body) == ["Cipher", "Cipher.getBlockSize", "Cipher.update"]


def test_when_subject_smart_cast(tmp_path: Path) -> None:
    body = (
        "when (o) {\n  is Cipher -> o.doFinal()\n  is Mac -> o.doFinal()\n"
        "  else -> o.doFinal()\n}"
    )
    assert names(tmp_path, body) == ["Cipher", "Cipher.doFinal", "Mac", "Mac.doFinal"]


def test_when_with_val_subject(tmp_path: Path) -> None:
    body = "when (val c = o) { is Cipher -> c.getIV(); !is Mac -> c.doFinal() }"
    assert names(tmp_path, body) == ["Cipher", "Cipher.getIV", "Mac"]


def test_when_without_subject(tmp_path: Path) -> None:
    body = "when { o is Mac -> o.doFinal(); else -> o.doFinal() }"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_negated_is_with_return(tmp_path: Path) -> None:
    body = "if (o !is Mac) return\no.doFinal()"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_negated_is_with_throw_in_a_block(tmp_path: Path) -> None:
    body = "if (o !is Mac) { throw E() }\no.doFinal()"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_elvis_with_return(tmp_path: Path) -> None:
    body = "val c = o as? Cipher ?: return\nc.doFinal()"
    assert names(tmp_path, body) == ["Cipher", "Cipher.doFinal"]


def test_smart_cast_does_not_leak(tmp_path: Path) -> None:
    body = "if (o is Cipher) { o.getIV() }\no.doFinal()"
    assert names(tmp_path, body) == ["Cipher", "Cipher.getIV"]


def test_for_loop_variable_hides_outer_name(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "class N(val c: Cipher) {\n"
        "  fun l(ms: List<Mac>) { for (c in ms) c.doFinal() }\n"
        "  fun p(ms: List<Mac>) { for ((c, i) in ms) c.doFinal() }\n"
        "}\n"
    )
    assert [name for _, name, _ in sites_of(tmp_path, code)] == [
        "Cipher",
        "Mac",
        "Mac",
    ]


def test_for_loop_variable_with_declared_type(tmp_path: Path) -> None:
    body = "val ms = make()\nfor (c: Mac in ms) c.doFinal()\nc.update(d)"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_for_loop_iterable_in_outer_scope(tmp_path: Path) -> None:
    body = 'val c = Cipher.getInstance("A")\nfor (c in c.doFinal()) c.update(d)'
    assert names(tmp_path, body) == ["Cipher.getInstance", "Cipher.doFinal"]


def test_smart_cast_of_for_loop_variable(tmp_path: Path) -> None:
    body = "for (m in os) {\n  if (m !is Mac) continue\n  m.doFinal()\n}"
    assert names(tmp_path, body) == ["Mac", "Mac.doFinal"]


def test_if_and_elvis_join(tmp_path: Path) -> None:
    body = (
        'fun g(a: Cipher?, b: Boolean) {\n  val x = a ?: Cipher.getInstance("A")\n'
        '  x.doFinal()\n  val y = if (b) a else Cipher.getInstance("B")\n'
        "  y.update(d)\n}"
    )
    assert names(tmp_path, body) == [
        "Cipher",
        "Cipher.getInstance",
        "Cipher.doFinal",
        "Cipher.getInstance",
        "Cipher.update",
    ]


def test_branches_of_different_types_are_unknown(tmp_path: Path) -> None:
    body = (
        'val x = if (o == 1) Cipher.getInstance("A") else Mac.getInstance("B")\n'
        "x.doFinal()"
    )
    assert names(tmp_path, body) == ["Cipher.getInstance", "Mac.getInstance"]


def test_unknown_receiver_is_not_reported(tmp_path: Path) -> None:
    assert names(tmp_path, "o.doFinal()\nval x = o.foo()\nx.getInstance()") == []


def test_inherited_member(tmp_path: Path) -> None:
    code = f"{JCA_IMPORTS}\nfun f(k: SecretKey) = k.getEncoded()\n"
    assert sites_of(tmp_path, code) == [
        ("SecretKey", "SecretKey", [CRYPTO]),
        ("k.getEncoded", "Key.getEncoded", [SECURITY]),
    ]


def test_static_call_has_no_receiver(tmp_path: Path) -> None:
    sites = scanned_sites(tmp_path, in_function('Cipher.getInstance("AES")'))
    assert [s.receiver for s in sites] == [None]


def test_method_call_has_receiver_site(tmp_path: Path) -> None:
    body = (
        'val c = Cipher.getInstance("AES")\nc.doFinal()\n'
        'Cipher.getInstance("A").update(d)'
    )
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.target.name, s.receiver) for s in sites] == [
        ("Cipher.getInstance", None),
        ("Cipher.doFinal", SiteValue(0)),
        ("Cipher.getInstance", None),
        ("Cipher.update", SiteValue(2)),
    ]


def test_receiver_through_parentheses_and_not_null(tmp_path: Path) -> None:
    body = '(Cipher.getInstance("A"))!!.update(d)'
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.target.name, s.receiver) for s in sites] == [
        ("Cipher.getInstance", None),
        ("Cipher.update", SiteValue(0)),
    ]


def test_try_and_catch_types(tmp_path: Path) -> None:
    body = (
        'val c = try { Cipher.getInstance("A") }\n'
        "catch (e: AEADBadTagException) { throw e }\n"
        "c.doFinal()"
    )
    assert names(tmp_path, body) == [
        "Cipher.getInstance",
        "AEADBadTagException",
        "Cipher.doFinal",
    ]


TYPE_POSITIONS = [
    ("property", "class A { val c: Cipher? = null }"),
    ("parameter", "fun f(c: Cipher) {}"),
    ("result", "fun f(): Cipher = g()"),
    ("receiver", "fun Cipher.f() {}"),
    ("extension property", "val Cipher.f: Int get() = 1"),
    ("interface supertype", "abstract class A : SecretKey"),
    ("type argument", "val l: List<Map<String, Cipher>> = g()"),
    ("bound", "fun <T : Cipher> f(t: T) {}"),
    ("where bound", "fun <T> f(t: T) where T : Cipher {}"),
    ("class bound", "class A<T : Cipher>"),
    ("as", "fun f(o: Any) = o as Cipher"),
    ("is", "fun f(o: Any) = o is Cipher"),
    ("when is", "fun f(o: Any) = when (o) { is Cipher -> 1; else -> 2 }"),
    ("catch", "fun f() { try { g() } catch (e: AEADBadTagException) {} }"),
    ("class literal", "val c = Cipher::class"),
    ("typealias", "typealias C = Cipher"),
    ("object expression", "val x = object : SecretKey {}"),
    ("lambda parameter", "val f = { c: Cipher -> 1 }"),
    ("function type", "val f: (Cipher) -> Unit = {}"),
    ("call type argument", "val x = listOf<Cipher>()"),
    ("local variable", "fun f() { val c: Cipher? = null }"),
    ("nullable", "fun f(c: Cipher?) {}"),
]


@pytest.mark.parametrize(
    "code",
    [code for _, code in TYPE_POSITIONS],
    ids=[name for name, _ in TYPE_POSITIONS],
)
def test_type_positions_are_type_references(tmp_path: Path, code: str) -> None:
    sites = scanned_sites(tmp_path, f"{JCA_IMPORTS}\n{code}\n")
    assert [s.target.name for s in sites] in (
        ["Cipher"],
        ["SecretKey"],
        ["AEADBadTagException"],
    )


def test_two_findings_on_one_line(tmp_path: Path) -> None:
    sites = scanned_sites(
        tmp_path, in_function('val c: Cipher = Cipher.getInstance("AES")')
    )
    assert [(s.text, s.target.name, s.location.start_line) for s in sites] == [
        ("Cipher", "Cipher", 5),
        ("Cipher.getInstance", "Cipher.getInstance", 5),
    ]


def test_qualifier_is_not_a_type_reference(tmp_path: Path) -> None:
    assert names(tmp_path, 'Cipher.getInstance("AES")\nCipher.ENCRYPT_MODE') == [
        "Cipher.getInstance",
        "Cipher.ENCRYPT_MODE",
    ]


def test_annotations_are_not_walked(tmp_path: Path) -> None:
    code = (
        f'{JCA_IMPORTS}\n@file:Suppress("x")\n'
        "@Throws(AEADBadTagException::class)\nfun f() {}\n"
        "class A(@Foo(Cipher::class) val x: Int)\n"
    )
    assert sites_of(tmp_path, code) == []


def test_findings_of_type_references(tmp_path: Path) -> None:
    source = tmp_path / "A.kt"
    source.write_text(
        'import javax.crypto.Cipher\nval c: Cipher = Cipher.getInstance("AES")\n'
    )
    findings = create_scanner(["kotlin"]).scan([source]).findings
    assert [(f.symbol, f.type_reference) for f in findings] == [
        ("Cipher", True),
        ("Cipher.getInstance", False),
    ]
