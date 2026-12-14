import pytest

from cryptogrep.languages.javascript.literals import integer_value, string_value
from cryptogrep.model import MAX_LITERAL


@pytest.mark.parametrize(
    "text, value",
    [
        ('"aes-256-gcm"', "aes-256-gcm"),
        ("'sha256'", "sha256"),
        ("`sha256`", "sha256"),
        (r'"a\nb\tc\rd\be\ff\vg\0"', "a\nb\tc\rd\be\ff\vg\0"),
        (r'"\\ \' \""', "\\ ' \""),
        (r'"\x41B\u{43}\u{1F600}"', "ABC\U0001f600"),
        ('"a\\\nb"', "ab"),
        (r'"\q"', "q"),
    ],
)
def test_string_escapes(text: str, value: str) -> None:
    assert string_value(text) == value


@pytest.mark.parametrize(
    "text", [r'"\01"', r'"\1"', r'"\x4"', r'"\u12"', r'"\u{110000}"', '"x', "x"]
)
def test_invalid_strings(text: str) -> None:
    assert string_value(text) is None


def test_long_strings_are_not_known() -> None:
    assert string_value('"' + "a" * MAX_LITERAL + '"') == "a" * MAX_LITERAL
    assert string_value('"' + "a" * (MAX_LITERAL + 1) + '"') is None


@pytest.mark.parametrize(
    "text, value",
    [
        ("256", 256),
        ("0x100", 256),
        ("0X100", 256),
        ("0o400", 256),
        ("0b100000000", 256),
        ("1_024", 1024),
        ("2048n", 2048),
        ("0", 0),
        ("1.5", None),
        ("1e3", None),
        (".5", None),
        ("0755", None),
        ("08", None),
    ],
)
def test_numbers(text: str, value: int | None) -> None:
    assert integer_value(text) == value
