"""The values of JavaScript string and number literals, from their source text."""

from __future__ import annotations

import re

from ...model import MAX_LITERAL

ESCAPES = {
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "0": "\0",
}
# A hexadecimal escape, a Unicode escape (four digits or a code point in
# braces), a line continuation, or another escaped character.
ESCAPE = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\}"
    r"|(\r\n|[\n\r\u2028\u2029])|(.))",
    re.S,
)
# Decimal digits after a 0, as in the legacy octal literal `0755`.
LEGACY_OCTAL = re.compile(r"0[0-9]")


def string_value(text: str) -> str | None:
    """
    The value of the string literal written `text`, quotes included, or of
    a template literal without substitutions; None for an invalid or legacy
    octal escape, or a value longer than `MAX_LITERAL` characters.
    """
    if len(text) < 2 or text[0] not in "'\"`" or text[-1] != text[0]:
        return None
    value = decode_escapes(text[1:-1])
    return value if value is not None and len(value) <= MAX_LITERAL else None


def decode_escapes(body: str) -> str | None:
    """Decode escapes in an identifier or the contents of a string literal."""
    invalid = False

    def unescape(match: re.Match[str]) -> str:
        nonlocal invalid
        hexadecimal, unicode, point, line, other = match.groups()
        digits = hexadecimal or unicode or point
        if digits is not None:
            value = int(digits, 16)
            if value > 0x10FFFF:
                invalid = True
                return ""
            return chr(value)
        if line is not None:
            return ""
        if other == "0" and match.end() < len(body) and body[match.end()].isdigit():
            invalid = True
            return ""
        if other in "123456789" or other in "xu":
            invalid = True
            return ""
        return ESCAPES.get(other, other)

    value = ESCAPE.sub(unescape, body)
    return None if invalid else value


def integer_value(text: str) -> int | None:
    """
    The value of the number literal written `text` if it is an integer
    written without a fraction or exponent: decimal, hexadecimal, octal
    (`0o`) or binary, with `_` between digits and an optional `n` (BigInt)
    suffix. None for other numbers and for legacy octal literals (`0755`).
    """
    digits = text.replace("_", "").removesuffix("n").lower()
    try:
        if digits.startswith("0x"):
            return int(digits[2:], 16)
        if digits.startswith("0o"):
            return int(digits[2:], 8)
        if digits.startswith("0b"):
            return int(digits[2:], 2)
        if LEGACY_OCTAL.match(digits) or not digits.isdigit():
            return None
        return int(digits, 10)
    except ValueError:
        return None
