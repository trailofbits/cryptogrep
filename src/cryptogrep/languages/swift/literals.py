"""The values of Swift string and integer literals."""

from __future__ import annotations

import re

from ...model import MAX_LITERAL

ESCAPES = {"0": "\0", "\\": "\\", "t": "\t", "n": "\n", "r": "\r", '"': '"', "'": "'"}
UNICODE = re.compile(r"u\{([0-9A-Fa-f]{1,8})\}")
DIGITS = {"0x": 16, "0o": 8, "0b": 2}


def string_value(text: str) -> str | None:
    """
    The value of a string literal as written in source (`"…"`, `#"…"#`,
    `\"\"\"…\"\"\"`), with escapes decoded; None for a string with
    interpolation, an invalid escape, or more than `MAX_LITERAL`
    characters.
    """
    hashes = len(text) - len(text.lstrip("#"))
    body = text[hashes : len(text) - hashes]
    if body.startswith('"""') and body.endswith('"""') and len(body) >= 6:
        content = _multiline(body[3:-3])
        if content is None:
            return None
    elif body.startswith('"') and body.endswith('"') and len(body) >= 2:
        content = body[1:-1]
    else:
        return None
    value = _unescaped(content, "\\" + "#" * hashes)
    if value is None or len(value) > MAX_LITERAL:
        return None
    return value


def _multiline(content: str) -> str | None:
    """
    The lines of a multi-line string between its delimiters, without the
    indentation of the closing delimiter; a line that ends in a backslash
    continues on the next one (kept for `_unescaped`, which joins them).
    """
    if not content.startswith("\n"):
        return None
    lines = content[1:].split("\n")
    indent = lines[-1]
    if indent.strip():
        return None
    body = [line.removeprefix(indent) for line in lines[:-1]]
    return "\n".join(body)


def _unescaped(content: str, escape: str) -> str | None:
    """`content` with escapes that start with `escape` decoded."""
    parts: list[str] = []
    index = 0
    while True:
        found = content.find(escape, index)
        if found < 0:
            parts.append(content[index:])
            return "".join(parts)
        parts.append(content[index:found])
        index = found + len(escape)
        if index >= len(content):
            return None
        char = content[index]
        if char in ESCAPES:
            parts.append(ESCAPES[char])
            index += 1
        elif char == "\n":
            # A line continuation in a multi-line string.
            index += 1
        elif match := UNICODE.match(content, index):
            code = int(match.group(1), 16)
            if code > 0x10FFFF:
                return None
            parts.append(chr(code))
            index = match.end()
        else:
            # Interpolation (`\(…)`) or an escape Swift does not have.
            return None


def integer_value(text: str) -> int | None:
    """The value of a decimal, hexadecimal, octal or binary integer literal."""
    digits = text.replace("_", "")
    base = DIGITS.get(digits[:2].lower(), 10)
    if base != 10:
        digits = digits[2:]
    try:
        return int(digits, base)
    except ValueError:
        return None
