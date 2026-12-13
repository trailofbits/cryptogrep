import pytest

from cryptogrep.languages.swift.literals import integer_value, string_value


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ('"AES"', "AES"),
        ('""', ""),
        (r'"a\nb\tc\rd\0e"', "a\nb\tc\rd\0e"),
        (r'"q\"q\'q\\q"', "q\"q'q\\q"),
        (r'"\u{41}\u{1F600}"', "A\U0001f600"),
        ('#"a\\nb"#', "a\\nb"),
        ('##"a"#b"##', 'a"#b'),
        ('"""\n    line one\n      two\n    """', "line one\n  two"),
        ('"""\n  a \\\n  b\n  """', "a b"),
        ('#"""\n  raw \\n\n  """#', "raw \\n"),
        (r'"a\(x)b"', None),
        ('#"a\\#(x)b"#', None),
        (r'"\q"', None),
        ('"' + "x" * 300 + '"', None),
    ],
)
def test_string_literals(text: str, value: str | None) -> None:
    assert string_value(text) == value


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("256", 256),
        ("0x100", 256),
        ("0o400", 256),
        ("0b1_0000_0000", 256),
        ("1_024", 1024),
        ("1.5", None),
        ("0x1p4", None),
        ("abc", None),
    ],
)
def test_integers(text: str, value: int | None) -> None:
    assert integer_value(text) == value
