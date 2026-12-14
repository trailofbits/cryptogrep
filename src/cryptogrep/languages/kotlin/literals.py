"""The values of the parts of Kotlin string literals and of integer literals."""

from __future__ import annotations

import re

ESCAPES = {
    "t": "\t",
    "b": "\b",
    "n": "\n",
    "r": "\r",
    "'": "'",
    '"': '"',
    "\\": "\\",
    "$": "$",
}
# A Unicode escape or another escape.
ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)


def unescaped(text: str) -> str | None:
    """
    The text of a part of a string literal with its escapes replaced; None
    if one is invalid.
    """
    invalid = False

    def unescape(match: re.Match[str]) -> str:
        nonlocal invalid
        unicode, other = match.groups()
        if unicode is not None:
            return chr(int(unicode, 16))
        if other in ESCAPES:
            return ESCAPES[other]
        invalid = True
        return ""

    value = ESCAPE.sub(unescape, text)
    return None if invalid else value


def integer_value(text: str) -> int | None:
    """
    The value of an integer literal without its `L` suffix: decimal,
    hexadecimal or binary, with `_` between digits.
    """
    digits = text.replace("_", "").lower()
    try:
        if digits.startswith("0x"):
            return int(digits[2:], 16)
        if digits.startswith("0b"):
            return int(digits[2:], 2)
        return int(digits, 10)
    except ValueError:
        return None
