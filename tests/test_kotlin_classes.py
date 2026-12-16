from pathlib import Path

import pytest
from kotlin_catalog import JCA_IMPORTS, in_function, names, scanned_sites, sites_of
from test_kotlin_properties import builder_catalog

from cryptogrep.model import Literal, SiteValue

IMPORTS = JCA_IMPORTS + "\nimport javax.net.ssl.*\nimport java.security.cert.*"


def file_names(tmp_path: Path, code: str) -> list[str]:
    return [name for _, name, _ in sites_of(tmp_path, f"{IMPORTS}\n{code}")]


def test_primary_constructor_properties(tmp_path: Path) -> None:
    code = "class Box(private val c: Cipher, m: Mac) {\n  fun f() = c.doFinal()\n}"
    assert file_names(tmp_path, code) == ["Cipher", "Mac", "Cipher.doFinal"]


def test_constructor_parameters_in_initialisers(tmp_path: Path) -> None:
    code = "class Box(m: Mac) {\n  val n = m.doFinal()\n  init { m.doFinal() }\n}"
    assert file_names(tmp_path, code) == ["Mac", "Mac.doFinal", "Mac.doFinal"]


def test_members_declared_after_use(tmp_path: Path) -> None:
    code = "class A {\n  fun f() = make().doFinal()\n  fun make(): Cipher = g()\n}"
    # Function bodies are walked in order; `make`'s result type is known
    # before.
    assert file_names(tmp_path, code) == ["Cipher.doFinal", "Cipher"]


def test_object_and_companion_members(tmp_path: Path) -> None:
    code = (
        "object K { fun mac(): Mac = g() }\n"
        "class A {\n"
        "  companion object { fun cipher(): Cipher = g() }\n"
        "  fun f() { K.mac().doFinal(); A.cipher().doFinal(); cipher().update(d) }\n"
        "}"
    )
    assert file_names(tmp_path, code) == [
        "Mac",
        "Cipher",
        "Mac.doFinal",
        "Cipher.doFinal",
        "Cipher.update",
    ]


def test_local_function_results(tmp_path: Path) -> None:
    code = (
        'fun make() = Cipher.getInstance("A")\n'
        "fun f() { make().doFinal(); later().doFinal() }\n"
        'fun later() = Mac.getInstance("H")\n'
    )
    assert file_names(tmp_path, code) == [
        "Cipher.getInstance",
        "Mac.getInstance",
        "Cipher.doFinal",
        "Mac.doFinal",
    ]


def test_supertype_with_constructor_call(tmp_path: Path) -> None:
    code = "class R : SecureRandom() {\n  init { nextBytes(b) }\n}"
    sites = scanned_sites(tmp_path, f"{IMPORTS}\n{code}")
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SecureRandom", "SecureRandom", False),
        ("SecureRandom()", "SecureRandom", True),
        ("nextBytes", "SecureRandom.nextBytes", False),
    ]


def test_secondary_constructor_calls_super(tmp_path: Path) -> None:
    code = "class R : SecureRandom {\n  constructor(s: ByteArray) : super(s)\n}"
    sites = scanned_sites(tmp_path, f"{IMPORTS}\n{code}")
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SecureRandom", "SecureRandom", False),
        ("super(s)", "SecureRandom", True),
    ]


def test_override_hides_catalog_method(tmp_path: Path) -> None:
    code = (
        "class T : X509TrustManager {\n"
        "  override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}\n"
        "  fun g() { checkServerTrusted(x, y) }\n"
        "}"
    )
    assert file_names(tmp_path, code) == ["X509TrustManager", "X509Certificate"]


def test_object_expression(tmp_path: Path) -> None:
    code = (
        "fun f() = object : X509TrustManager {\n"
        "  override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}\n"
        "}"
    )
    sites = scanned_sites(tmp_path, f"{IMPORTS}\n{code}")
    assert [(s.target.name, s.construction) for s in sites] == [
        ("X509TrustManager", True),
        ("X509Certificate", False),
    ]


def test_sam_constructor(tmp_path: Path) -> None:
    sites = scanned_sites(
        tmp_path, f"{IMPORTS}\nval h = HostnameVerifier {{ _, _ -> true }}"
    )
    assert [(s.text, s.target.name, s.construction, s.arguments) for s in sites] == [
        ("HostnameVerifier", "HostnameVerifier", True, ())
    ]


def test_extension_function_body(tmp_path: Path) -> None:
    code = "fun Cipher.seal(d: ByteArray) = doFinal(d) + this.iv + iv"
    assert file_names(tmp_path, code) == [
        "Cipher",
        "Cipher.doFinal",
        "Cipher.getIV",
        "Cipher.getIV",
    ]


def test_extension_call_member_wins(tmp_path: Path) -> None:
    code = (
        "fun Cipher.wrap(): Mac = g()\n"
        "fun Cipher.doFinal(): Mac = g()\n"
        "fun f(c: Cipher) { c.wrap().doFinal(); c.doFinal() }"
    )
    assert file_names(tmp_path, code) == [
        "Cipher",
        "Mac",
        "Cipher",
        "Mac",
        "Cipher",
        "Mac.doFinal",
        "Cipher.doFinal",
    ]


def test_extension_of_a_base_type(tmp_path: Path) -> None:
    code = "fun Key.mac(): Mac = g()\nfun f(k: SecretKey) = k.mac().doFinal()"
    # `f`'s result is not declared, so its body is walked first.
    assert file_names(tmp_path, code) == ["SecretKey", "Mac.doFinal", "Key", "Mac"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('Cipher.getInstance("A").let { it.update(d) }', ["Cipher.update"]),
        ('Cipher.getInstance("A").let { c -> c.update(d) }', ["Cipher.update"]),
        (
            'Cipher.getInstance("A").also { it.update(d) }.doFinal()',
            ["Cipher.update", "Cipher.doFinal"],
        ),
        (
            'Cipher.getInstance("A").apply { update(d) }.doFinal()',
            ["Cipher.update", "Cipher.doFinal"],
        ),
        ('Cipher.getInstance("A").run { update(d) }.size', ["Cipher.update"]),
        ('Cipher.getInstance("A").run { this }.doFinal()', ["Cipher.doFinal"]),
        ('with(Cipher.getInstance("A")) { update(d) }', ["Cipher.update"]),
        ('run { Cipher.getInstance("A") }.doFinal()', ["Cipher.doFinal"]),
        (
            'Cipher.getInstance("A").takeIf { it.blockSize > 0 }?.doFinal()',
            ["Cipher.getBlockSize", "Cipher.doFinal"],
        ),
        (
            'Cipher.getInstance("A").takeUnless { false }!!.doFinal()',
            ["Cipher.doFinal"],
        ),
        ("CipherInputStream(s, c).use { it.read() }", ["CipherInputStream.read"]),
        ('Cipher.getInstance("A")?.let { it }?.doFinal()', ["Cipher.doFinal"]),
    ],
)
def test_scope_functions(tmp_path: Path, body: str, expected: list[str]) -> None:
    found = names(tmp_path, body)
    assert [
        n for n in found if n not in ("Cipher.getInstance", "CipherInputStream")
    ] == expected


def test_scope_function_receiver_and_its_value(tmp_path: Path) -> None:
    body = 'Cipher.getInstance("A").apply { init(1, k) }'
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.text, s.target.name, s.receiver) for s in sites] == [
        ("Cipher.getInstance", "Cipher.getInstance", None),
        ("init", "Cipher.init", SiteValue(0)),
    ]


def test_scope_functions_that_return_their_receiver_keep_its_value(
    tmp_path: Path,
) -> None:
    body = 'Cipher.getInstance("A").apply { }.also { }.doFinal()'
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.target.name, s.receiver) for s in sites] == [
        ("Cipher.getInstance", None),
        ("Cipher.doFinal", SiteValue(0)),
    ]


def test_receiver_lambda_lookup_order(tmp_path: Path) -> None:
    body = (
        "val iv = 1\n"
        'Cipher.getInstance("A").apply {\n'
        "  val blockSize = 2\n"
        "  g(iv, blockSize)\n"
        "}"
    )
    # A local wins over a member of an implicit receiver.
    assert names(tmp_path, body) == ["Cipher.getInstance"]


@pytest.mark.parametrize(
    "body",
    [
        'val iv = 1\nwith(Cipher.getInstance("A")) { g(iv) }',
        'val iv = 1\nCipher.getInstance("A").run { g(iv) }',
        'val iv = 1\nCipher.getInstance("A").apply { run { g(iv) } }',
        "val iv = 1\nobject : Cipher() { fun h() = g(iv) }",
        "val iv = 1\nclass L : Cipher() { fun h() = g(iv) }",
    ],
)
def test_local_wins_over_receiver_member(tmp_path: Path, body: str) -> None:
    assert "Cipher.getIV" not in names(tmp_path, body)


def test_local_function_wins_over_receiver_member(tmp_path: Path) -> None:
    body = 'fun doFinal() = 1\nCipher.getInstance("A").apply { doFinal() }'
    assert names(tmp_path, body) == ["Cipher.getInstance"]


def test_receiver_member_wins_over_file_property(tmp_path: Path) -> None:
    code = 'val iv = 1\nfun f() = Cipher.getInstance("A").run { g(iv) }'
    assert file_names(tmp_path, code) == ["Cipher.getInstance", "Cipher.getIV"]


def test_inner_receiver_wins_over_class_member(tmp_path: Path) -> None:
    code = (
        'class A(val iv: Int) {\n  fun f() = Cipher.getInstance("A").run { g(iv) }\n}'
    )
    assert file_names(tmp_path, code) == ["Cipher.getInstance", "Cipher.getIV"]


def test_only_plain_constructor_parameters_win_over_receiver_member(
    tmp_path: Path,
) -> None:
    # A `val` or `var` constructor parameter is a property of the class, so
    # the inner receiver's member wins over it.
    code = (
        "class A(iv: ByteArray, val blockSize: Int) {\n"
        '  val c: Cipher = Cipher.getInstance("AES")\n'
        "  val x = c.run { iv }\n"
        "  val y = c.run { blockSize }\n"
        "}\n"
        "class B(var iv: ByteArray) {\n"
        '  val z = Cipher.getInstance("AES").run { iv }\n'
        "}"
    )
    assert file_names(tmp_path, code) == [
        "Cipher",
        "Cipher.getInstance",
        "Cipher.getBlockSize",
        "Cipher.getInstance",
        "Cipher.getIV",
    ]


def test_setter_in_apply(tmp_path: Path) -> None:
    code = in_function(
        "val b: Builder = make()\nb.apply { keySize = 256 }", "import x.Builder"
    )
    sites = scanned_sites(tmp_path, code, builder_catalog())
    assert [(s.text, s.target.name, s.arguments, s.receiver) for s in sites[1:]] == [
        ("keySize", "Builder.setKeySize", (Literal(256),), None)
    ]


def test_by_lazy(tmp_path: Path) -> None:
    code = (
        'class A {\n  val m by lazy { Mac.getInstance("H") }\n'
        "  fun f() = m.doFinal()\n}"
    )
    assert file_names(tmp_path, code) == ["Mac.getInstance", "Mac.doFinal"]


def test_shadowed_scope_function(tmp_path: Path) -> None:
    code = (
        "fun <T> T.apply(f: () -> Unit): T = this\n"
        'fun f() = Cipher.getInstance("A").apply { update(d) }'
    )
    assert file_names(tmp_path, code) == ["Cipher.getInstance"]


def test_imported_function_shadows_scope_function(tmp_path: Path) -> None:
    code = (
        'import com.example.let\nfun f() = Cipher.getInstance("A").let { it.update(d) }'
    )
    assert file_names(tmp_path, code) == ["Cipher.getInstance"]


def test_typed_and_untyped_lambda_parameters(tmp_path: Path) -> None:
    body = (
        "xs.forEach { c: Cipher -> c.update(d) }\nxs.forEach { it.update(d) }\n"
        "ys.map { c -> c.update(d) }"
    )
    assert names(tmp_path, body) == ["Cipher", "Cipher.update"]


def test_it_is_the_innermost_lambda_parameter(tmp_path: Path) -> None:
    body = 'Cipher.getInstance("A").let { xs.forEach { it.update(d) } }'
    assert names(tmp_path, body) == ["Cipher.getInstance"]


def test_callable_references(tmp_path: Path) -> None:
    body = (
        "val f = Cipher::doFinal\nval g = ::SecretKeySpec\n"
        "val c: Cipher = make()\nval h = c::update"
    )
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("Cipher::doFinal", "Cipher.doFinal", False),
        ("::SecretKeySpec", "SecretKeySpec", True),
        ("Cipher", "Cipher", False),
        ("c::update", "Cipher.update", False),
    ]


def test_nested_types_are_walked_everywhere(tmp_path: Path) -> None:
    md = 'val m = MessageDigest.getInstance("SHA-256")'
    code = (
        f"class A {{\n  class B {{ {md} }}\n"
        f"  object O {{ class C {{ {md} }} }}\n"
        f"  companion object {{ class D {{ {md} }} }}\n"
        f"  val x = object {{ inner class E {{ {md} }} }}\n"
        f"  fun f() {{\n    class F {{ class G {{ {md} }} }}\n    {md}\n  }}\n}}"
    )
    assert file_names(tmp_path, code) == ["MessageDigest.getInstance"] * 6


def test_labelled_this(tmp_path: Path) -> None:
    code = (
        "class Outer(val c: Cipher) {\n"
        '  fun f() = Mac.getInstance("H").apply {\n'
        "    this@Outer.c.doFinal(); this@apply.doFinal()\n  }\n"
        "}"
    )
    assert file_names(tmp_path, code) == [
        "Cipher",
        "Mac.getInstance",
        "Cipher.doFinal",
        "Mac.doFinal",
    ]


def test_super_calls(tmp_path: Path) -> None:
    code = (
        "class R : SecureRandom(), Key {\n"
        "  override fun nextBytes(b: ByteArray) {\n"
        "    super.nextBytes(b); super<SecureRandom>.nextBytes(b)\n  }\n"
        "}"
    )
    assert file_names(tmp_path, code) == [
        "SecureRandom",
        "SecureRandom",
        "Key",
        "SecureRandom.nextBytes",
        "SecureRandom.nextBytes",
    ]


def test_enum_entry_bodies(tmp_path: Path) -> None:
    code = 'enum class E {\n  A { val m = Mac.getInstance("H") },\n  B\n}'
    assert file_names(tmp_path, code) == ["Mac.getInstance"]


def test_a_lambda_receiver_ends_with_the_lambda(tmp_path: Path) -> None:
    # Scopes are created and dropped as the walk goes; a scope made after a
    # lambda with a receiver must not see that receiver.
    pairs = "\n".join(
        f"fun a{i}(c: Cipher) {{ c.apply {{ }} }}\n"
        f"fun b{i}(iv: Int) {{ if (t) {{ g(iv) }} }}"
        for i in range(200)
    )
    assert set(file_names(tmp_path, pairs)) == {"Cipher"}
