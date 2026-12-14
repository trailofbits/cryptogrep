import pytest

from cryptogrep.languages.java.literals import char_value, integer_value, string_value


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('"a\\tb"', "a\tb"),
        ('"A"', "A"),
        ('"\\u0041"', "A"),
        ('"\\uu0041"', "A"),
        ('"\\101"', "A"),
        ('"\\0"', "\0"),
        ('"\\377"', "\xff"),
        ('"\\400"', " 0"),
        ('"\\s"', " "),
        ('"\\""', '"'),
        ('"\\\\"', "\\"),
        ('"AES/GCM/NoPadding"', "AES/GCM/NoPadding"),
        ('""', ""),
    ],
)
def test_string_escapes(text: str, expected: str) -> None:
    assert string_value(text) == expected


@pytest.mark.parametrize("text", ['"""\nAES"""', "'A'", '"\\q"', '"' + "a" * 300 + '"'])
def test_strings_that_are_not_known(text: str) -> None:
    assert string_value(text) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("'/'", "/"),
        ("'\\''", "'"),
        ("'\"'", '"'),
        ("'\\u002F'", "/"),
        ("'\\57'", "/"),
        ("'ab'", None),
        ("''", None),
        ('"/"', None),
    ],
)
def test_char_values(text: str, expected: str | None) -> None:
    assert char_value(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2048", 2048),
        ("0x800", 2048),
        ("0X800", 2048),
        ("0_4000", 2048),
        ("04000", 2048),
        ("0b1000_0000_0000", 2048),
        ("2048L", 2048),
        ("2048l", 2048),
        ("1_000", 1000),
        ("0", 0),
        ("0xFFFFFFFF", -1),
        ("0xFFFFFFFFL", 4294967295),
    ],
)
def test_integer_literals(text: str, expected: int) -> None:
    assert integer_value(text) == expected
