"""The values of Java string, char and integer literals, from their source text."""

from __future__ import annotations

import re

from ...model import MAX_LITERAL

ESCAPES = {
    "b": "\b",
    "s": " ",
    "t": "\t",
    "n": "\n",
    "f": "\f",
    "r": "\r",
    '"': '"',
    "'": "'",
    "\\": "\\",
}
# A Unicode escape (any number of `u`s), an octal escape (up to \377) or
# another escape.
ESCAPE = re.compile(r"\\(?:u+([0-9a-fA-F]{4})|([0-3][0-7]{0,2}|[4-7][0-7]?)|(.))", re.S)


def string_value(text: str) -> str | None:
    """
    The value of the string literal written `text`, quotes included; None
    for a text block, an invalid escape, or a value longer than
    `MAX_LITERAL` characters.
    """
    if text.startswith('"""') or len(text) < 2:
        return None
    if not (text.startswith('"') and text.endswith('"')):
        return None
    value = _unescaped(text[1:-1])
    if value is None or len(value) > MAX_LITERAL:
        return None
    return value


def char_value(text: str) -> str | None:
    """
    The character of the char literal written `text`, quotes included;
    None for an invalid escape.
    """
    if len(text) < 3 or not (text.startswith("'") and text.endswith("'")):
        return None
    value = _unescaped(text[1:-1])
    return value if value is not None and len(value) == 1 else None


def _unescaped(text: str) -> str | None:
    """`text` with its escapes replaced; None if one is invalid."""
    invalid = False

    def unescape(match: re.Match[str]) -> str:
        nonlocal invalid
        unicode, octal, other = match.groups()
        if unicode is not None:
            return chr(int(unicode, 16))
        if octal is not None:
            return chr(int(octal, 8))
        if other in ESCAPES:
            return ESCAPES[other]
        invalid = True
        return ""

    value = ESCAPE.sub(unescape, text)
    return None if invalid else value


def integer_value(text: str) -> int | None:
    """
    The value of the integer literal written `text`: decimal, hexadecimal,
    octal or binary, with `_` between digits and an optional `l`/`L` suffix.
    Hexadecimal, octal and binary literals wrap around as Java's `int`
    (`long` with the suffix) does: `0xFFFFFFFF` is -1.
    """
    digits = text.replace("_", "")
    bits = 32
    if digits[-1:] in ("l", "L"):
        digits, bits = digits[:-1], 64
    lowered = digits.lower()
    try:
        if lowered.startswith("0x"):
            value, wraps = int(lowered[2:], 16), True
        elif lowered.startswith("0b"):
            value, wraps = int(lowered[2:], 2), True
        elif len(lowered) > 1 and lowered.startswith("0"):
            value, wraps = int(lowered[1:], 8), True
        else:
            value, wraps = int(lowered, 10), False
    except ValueError:
        return None
    if wraps and value >= 1 << (bits - 1):
        value -= 1 << bits
    return value
