from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class _Rule:
    regex: re.Pattern[str]
    anchored: bool
    directories_only: bool


class Excludes:
    """
    Exclude patterns with gitignore-like semantics, matched against paths
    relative to the scan root (with `/` separators):

      - A pattern without a slash matches a name at any depth (`testdata`,
        `*_test.go`).
      - A pattern with a slash is anchored to the root (`vendor/legacy`,
        `/gen`).
      - `*` and `?` match within one path component, `[...]` matches one
        character from a set, and `**` matches any number of directories.
      - A trailing slash matches directories only (`build/`).

    `match` only looks at the path itself, not its parent directories: the
    caller is expected to skip the contents of excluded directories.
    """

    def __init__(self, patterns: Iterable[str]) -> None:
        self._rules = [_compile(pattern) for pattern in patterns]

    def match(self, path: str, is_dir: bool) -> bool:
        name = path.rsplit("/", 1)[-1]
        return any(
            rule.regex.fullmatch(path if rule.anchored else name)
            for rule in self._rules
            if is_dir or not rule.directories_only
        )


def _compile(pattern: str) -> _Rule:
    directories_only = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    anchored = "/" in pattern
    pattern = pattern.lstrip("/")
    return _Rule(re.compile(_translate(pattern)), anchored, directories_only)


def _translate(pattern: str) -> str:
    """Translates a glob pattern into a regular expression."""
    parts = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            # Gitignore's escape: the next character is always literal.
            parts.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if pattern.startswith("**", i) and (i == 0 or pattern[i - 1] == "/"):
            if i + 2 == len(pattern):
                parts.append(".*")
                i += 2
                continue
            if pattern[i + 2] == "/":
                parts.append("(?:.*/)?")
                i += 3
                continue
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        elif char == "[" and (end := _class_end(pattern, i)) is not None:
            parts.append(_translate_class(pattern[i + 1 : end]))
            i = end
        else:
            parts.append(re.escape(char))
        i += 1
    return "".join(parts)


def _class_end(pattern: str, start: int) -> int | None:
    """Returns the index of the `]` closing the class that starts at `start`."""
    i = start + 1
    if i < len(pattern) and pattern[i] == "!":
        i += 1
    if i < len(pattern) and pattern[i] == "]":
        i += 1
    end = pattern.find("]", i)
    return end if end >= 0 else None


def _translate_class(content: str) -> str:
    negated = content.startswith("!")
    if negated:
        content = content[1:]
    # A `]` right after `[` or `[!` is a literal member, not the closing
    # bracket (see `_class_end`); it must stay first so `re` reads it the
    # same way. A `^` there would otherwise be read as negation.
    prefix = ""
    if content.startswith("]"):
        prefix, content = "]", content[1:]
    elif not negated and content.startswith("^"):
        prefix, content = "\\^", content[1:]
    members = []
    for member in content:
        if member == "/":
            continue  # Like `*` and `?`, a class never matches a separator.
        if member in "\\[&~|":
            members.append("\\" + member)
        else:
            members.append(member)
    body = "".join(members)
    if negated:
        return f"[^{prefix}/{body}]"
    if not prefix and not body:
        return "(?!)"  # An empty class never matches.
    return f"[{prefix}{body}]"
