from pathlib import Path

import pytest
from kotlin_catalog import JCA_IMPORTS, in_function, scanned_sites

from cryptogrep.languages.kotlin.literals import integer_value, unescaped
from cryptogrep.model import MAX_LITERAL, Argument, Literal


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("a\\tb", "a\tb"),
        ("AES", "AES"),
        ("\\$x", "$x"),
        ("\\\"\\\\\\'", "\"\\'"),
        ("\\u0041\\n\\r\\b", "A\n\r\b"),
        ("\\x", None),
    ],
)
def test_escapes(text: str, value: str | None) -> None:
    assert unescaped(text) == value


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("2048", 2048),
        ("0x800", 2048),
        ("0X800", 2048),
        ("0b1000_0000_0000", 2048),
        ("1_000", 1000),
        ("0xFFFFFFFF", 0xFFFFFFFF),
        ("abc", None),
    ],
)
def test_integer_literals(text: str, value: int | None) -> None:
    assert integer_value(text) == value


def first_argument(
    tmp_path: Path, body: str, imports: str = JCA_IMPORTS
) -> Argument | None:
    """The first argument of the last `getInstance` site of `body`."""
    sites = scanned_sites(tmp_path, in_function(body, imports))
    found = [s for s in sites if s.target.name.endswith(".getInstance")]
    arguments = found[-1].arguments
    return arguments[0] if arguments else None


@pytest.mark.parametrize(
    ("argument", "value"),
    [
        ('"a\\tb"', "a\tb"),
        ('"""raw\\t$"""', "raw\\t$"),
        ("2048", 2048),
        ("2048L", 2048),
        ("0x10", 16),
        ("0b11", 3),
        ('"AES" + 128', "AES128"),
        ('"A" + "E" + "S"', "AES"),
        ('("AES")', "AES"),
        ('"AES" as String', "AES"),
        ('"AES"!!', "AES"),
    ],
)
def test_known_literals(tmp_path: Path, argument: str, value: str | int) -> None:
    body = f"Cipher.getInstance({argument})"
    assert first_argument(tmp_path, body) == Literal(value)


@pytest.mark.parametrize(
    "argument",
    [
        "1u",
        "1.5",
        "'a'",
        "true",
        "null",
        "1 + 2",
        '"x".toByteArray()',
        "String(d)",
        "-1",
        f'"{"a" * (MAX_LITERAL + 1)}"',
    ],
)
def test_unknown_values(tmp_path: Path, argument: str) -> None:
    assert first_argument(tmp_path, f"Cipher.getInstance({argument})") is None


def test_template_with_known_parts(tmp_path: Path) -> None:
    code = (
        f'{JCA_IMPORTS}\nconst val ALG = "AES"\nconst val BITS = 128\n'
        "fun f(x: String) {\n"
        '  Cipher.getInstance("$ALG/GCM/NoPadding")\n'
        '  Cipher.getInstance("${ALG}_$BITS")\n'
        '  Cipher.getInstance("$x/GCM")\n'
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.arguments for s in sites] == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES_128"),),
        (),
    ]


def test_const_val_places(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "class A {\n"
        "  fun f() {\n"
        "    Cipher.getInstance(X); Cipher.getInstance(A.X)\n"
        "    Cipher.getInstance(Companion.X); Cipher.getInstance(O.Y)\n"
        "    Cipher.getInstance(TOP); Cipher.getInstance(this.V)\n"
        "  }\n"
        '  val V = "v"\n'
        '  companion object { const val X = "x" }\n'
        "}\n"
        'object O { const val Y = "y" }\n'
        'private const val TOP = "top"\n'
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.arguments for s in sites] == [
        (Literal("x"),),
        (Literal("x"),),
        (Literal("x"),),
        (Literal("y"),),
        (Literal("top"),),
        (Literal("v"),),
    ]


def test_constants_built_from_constants_declared_later(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "class A {\n"
        "  private val c = Cipher.getInstance(T)\n"
        "}\n"
        'private const val T = "$ALG/GCM/" + PAD\n'
        'private const val ALG = "AES"\n'
        'private const val PAD = "NoPadding"\n'
    )
    assert [s.arguments for s in scanned_sites(tmp_path, code)] == [
        (Literal("AES/GCM/NoPadding"),)
    ]


def test_open_val_getter_or_var_property_is_unknown(tmp_path: Path) -> None:
    code = (
        f"{JCA_IMPORTS}\n"
        "open class A {\n"
        '  open val a = "a"\n'
        '  val b: String get() = "b"\n'
        '  var c = "c"\n'
        '  val d by lazy { "d" }\n'
        "  fun f() { Cipher.getInstance(a); Cipher.getInstance(b)\n"
        "    Cipher.getInstance(c); Cipher.getInstance(d) }\n"
        "}\n"
    )
    assert [s.arguments for s in scanned_sites(tmp_path, code)] == [(), (), (), ()]


def test_local_val_known(tmp_path: Path) -> None:
    assert first_argument(tmp_path, 'val a = "AES"\nCipher.getInstance(a)') == Literal(
        "AES"
    )


def test_local_var_never_assigned_is_known(tmp_path: Path) -> None:
    body = 'var a = "AES"\nCipher.getInstance(a)'
    assert first_argument(tmp_path, body) == Literal("AES")


@pytest.mark.parametrize(
    "change", ['a = "DES"', 'a += "x"', 'run { a = "DES" }', 'fun g() { a = "x" }']
)
def test_local_var_reassigned_is_unknown(tmp_path: Path, change: str) -> None:
    body = f'var a = "AES"\n{change}\nCipher.getInstance(a)'
    assert first_argument(tmp_path, body) is None


def test_parameter_default_is_unknown(tmp_path: Path) -> None:
    code = f'{JCA_IMPORTS}\nfun f(a: String = "AES") = Cipher.getInstance(a)\n'
    assert [s.arguments for s in scanned_sites(tmp_path, code)] == [()]
