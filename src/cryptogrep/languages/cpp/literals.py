"""The values of C and C++ integer and string literals."""

from __future__ import annotations

import re

# C's simple escape sequences.
ESCAPES = {
    "a": 7,
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    "'": 39,
    '"': 34,
    "?": 63,
}
# A string literal: its encoding prefix and its text between the quotes.
STRING = re.compile(r'(L|u8|u|U)?"((?:[^"\\\n]|\\.)*)"', re.DOTALL)
ESCAPE = re.compile(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)", re.DOTALL)


def c_int(text: str) -> int | None:
    """
    The value of a C or C++ integer literal, with its sign: decimal, `0x`,
    `0b` or `0` octal, with `u`/`l`/`z` suffixes and `'` separators.
    """
    digits = text.replace("'", "")
    sign = -1 if digits.startswith("-") else 1
    digits = digits.lstrip("+-").rstrip("uUlLzZ")
    try:
        if len(digits) > 1 and digits[0] == "0" and digits[1].isdigit():
            return sign * int(digits, 8)
        if digits[:2] in ("0x", "0X") or digits[:2] in ("0b", "0B"):
            return sign * int(digits, 0)
        return sign * int(digits, 10)
    except ValueError:
        return None


def c_string(literals: list[str]) -> str | None:
    """
    The value of adjacent string literals, each given as written: plain,
    `u8`, or wide (`L`, `u`, `U`), whose text is the value too. None for
    escapes other than simple, octal and hexadecimal ones, and for bytes of
    plain or `u8` literals that are not UTF-8 text.
    """
    value = bytearray()
    for literal in literals:
        match = STRING.fullmatch(literal)
        if match is None:
            return None
        wide = match.group(1) in ("L", "u", "U")
        text = match.group(2)
        end = 0
        for escape in ESCAPE.finditer(text):
            value += text[end : escape.start()].encode("utf-8")
            end = escape.end()
            code = escape.group(1)
            if code in ESCAPES:
                number = ESCAPES[code]
            elif code[0] == "x":
                number = int(code[1:], 16)
            elif code[0].isdigit():
                number = int(code, 8)
            else:
                return None
            if wide:
                if number > 0x10FFFF:
                    return None
                value += chr(number).encode("utf-8", "surrogatepass")
            else:
                value.append(number & 0xFF)
        value += text[end:].encode("utf-8")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return None
