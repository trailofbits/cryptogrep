"""
Copies of a file with one branch of each `#if` kept, for the parts of the
file that tree-sitter cannot parse because `#if` branches split a statement
(`x =` followed by `#ifdef A` / `a` / `#else` / `b` / `#endif` / `;`), and
the parts of a copy that parse differently from the file.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

import tree_sitter

DIRECTIVE = re.compile(
    rb"[ \t]*#[ \t]*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b"
)


@dataclass(frozen=True)
class Group:
    """
    An `#if` ... `#endif` group: the byte spans of its directive lines and
    of the code between them, one span per branch.
    """

    start: int
    end: int
    directives: tuple[tuple[int, int], ...]
    branches: tuple[tuple[int, int], ...]


def groups(data: bytes, root: tree_sitter.Node | None = None) -> list[Group] | None:
    """
    The `#if` groups of `data`, nested ones too, or None if the directives
    do not pair up (an `#endif` without `#if`, or an unclosed `#if`). With
    the syntax tree `root`, a line in a comment or a raw string literal is
    no directive.
    """
    found: list[Group] = []
    # Of each open group: its start, and the spans of its directives.
    stack: list[tuple[int, list[tuple[int, int]]]] = []
    offset = 0
    while offset < len(data):
        end = data.find(b"\n", offset)
        end = len(data) if end < 0 else end + 1
        match = DIRECTIVE.match(data, offset, end)
        if match is None or (
            root is not None and _quoted(root, data.index(b"#", offset))
        ):
            offset = end
            continue
        # A directive continues on the next line after a backslash.
        while end < len(data) and data[offset:end].rstrip(b"\r\n").endswith(b"\\"):
            next_end = data.find(b"\n", end)
            end = len(data) if next_end < 0 else next_end + 1
        word = match.group(1)
        if word in (b"if", b"ifdef", b"ifndef"):
            stack.append((offset, [(offset, end)]))
        elif not stack:
            return None
        elif word == b"endif":
            start, directives = stack.pop()
            directives.append((offset, end))
            branches = tuple(
                (directives[i][1], directives[i + 1][0])
                for i in range(len(directives) - 1)
            )
            found.append(Group(start, end, tuple(directives), branches))
        else:
            stack[-1][1].append((offset, end))
        offset = end
    return None if stack else found


def variants(data: bytes, root: tree_sitter.Node) -> list[bytes]:
    """
    Copies of `data` in which each `#if` group that splits a statement
    keeps one branch, until every branch of those groups has been kept in a
    copy, also a branch of a group inside another group's branch. A group
    splits a statement when tree-sitter could not parse one of its
    directives as part of the group (it is in an `ERROR` node, or read as
    some other directive) or when it holds a group that does. The other
    branches and the directives become spaces, so every byte keeps its line
    and column. No copies if no such group has two branches.
    """
    if not root.has_error:
        return []
    found = groups(data, root)
    if found is None:
        return []
    split = [
        group
        for group in found
        if any(not _in_place(root, data, start) for start, _ in group.directives)
    ]
    # A group that holds one that splits a statement splits it too.
    chosen = sorted(
        (
            group
            for group in found
            if any(group.start <= s.start and s.end <= group.end for s in split)
        ),
        key=lambda group: group.start,
    )
    if all(len(group.branches) < 2 for group in chosen):
        return []
    # The groups directly inside each branch, by group and branch number,
    # and the branch that holds each group that is inside one.
    inner: dict[tuple[int, int], list[int]] = {}
    holder_of: dict[int, tuple[int, int]] = {}
    # The groups that hold the current one, innermost last.
    open_groups: list[int] = []
    for number, group in enumerate(chosen):
        while open_groups and chosen[open_groups[-1]].end <= group.start:
            open_groups.pop()
        if open_groups:
            outer = open_groups[-1]
            for branch, (start, end) in enumerate(chosen[outer].branches):
                if start <= group.start and group.end <= end:
                    inner.setdefault((outer, branch), []).append(number)
                    holder_of[number] = outer, branch
        open_groups.append(number)
    kept_once: set[tuple[int, int]] = set()
    memo: dict[tuple[int, int], bool] = {}

    def wanted(number: int, branch: int) -> bool:
        """Whether a copy that keeps this branch keeps a branch not kept yet."""
        key = number, branch
        if key not in memo:
            memo[key] = key not in kept_once or any(
                wanted(other, b)
                for other in inner.get(key, [])
                for b in range(len(chosen[other].branches))
            )
        return memo[key]

    copies: list[bytes] = []
    total = sum(len(group.branches) for group in chosen)
    # Each copy keeps at least one branch not kept before.
    while len(kept_once) < total and len(copies) < total:
        copy = bytearray(data)
        blanked: list[tuple[int, int]] = []
        kept_now: set[tuple[int, int]] = set()
        memo.clear()
        for number, group in enumerate(chosen):
            branches = range(len(group.branches))
            kept = next((b for b in branches if wanted(number, b)), 0)
            holder = holder_of.get(number)
            if holder is None or holder in kept_now:
                kept_now.add((number, kept))
            blanked += group.directives
            blanked += [span for b, span in enumerate(group.branches) if b != kept]
        kept_once |= kept_now
        for start, end in blanked:
            copy[start:end] = _spaces(data[start:end])
        copies.append(bytes(copy))
    return copies


def _spaces(part: bytes) -> bytes:
    """`part` with every byte but line ends replaced by a space."""
    return bytes(b if b in b"\r\n" else 0x20 for b in part)


# The nodes whose text is not code: a directive in them is none.
QUOTED = frozenset({"comment", "raw_string_literal"})


def _quoted(root: tree_sitter.Node, offset: int) -> bool:
    """Whether the byte at `offset` is in a comment or a raw string literal."""
    node: tree_sitter.Node | None = root.descendant_for_byte_range(offset, offset + 1)
    while node is not None:
        if node.type in QUOTED:
            return True
        node = node.parent
    return False


# The nodes of an `#if` group's directives that tree-sitter parsed as one.
CONDITIONALS = frozenset(
    {"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef", "preproc_else"}
)


def _in_place(root: tree_sitter.Node, data: bytes, start: int) -> bool:
    """Whether tree-sitter parsed the directive at `start` as part of its group."""
    offset = data.index(b"#", start)
    sign = root.descendant_for_byte_range(offset, offset)
    return (
        sign is not None
        and sign.parent is not None
        and sign.parent.type in CONDITIONALS
    )


# The nodes whose children are the parts of a file (see `changed`), and the
# nodes whose body holds parts.
HOLDERS = frozenset(
    {"translation_unit", "declaration_list", "field_declaration_list", "ERROR"}
    | CONDITIONALS
)
BODIES = frozenset(
    {
        "namespace_definition",
        "linkage_specification",
        "class_specifier",
        "struct_specifier",
        "union_specifier",
    }
)


def changed(
    original: tree_sitter.Node, copy: tree_sitter.Node
) -> list[tree_sitter.Node]:
    """
    The parts of the syntax tree of a copy (see `variants`) that the file's
    tree `original` does not have as they are: its definitions and other
    declarations, also those in namespaces, `extern "C"` blocks and class
    bodies, that the original has with another span or type, or with a
    parse error in them.
    """
    same = {
        (part.type, part.start_byte, part.end_byte)
        for part in _parts(original)
        if not part.has_error
    }
    return [
        part
        for part in _parts(copy)
        if (part.type, part.start_byte, part.end_byte) not in same
    ]


def _parts(root: tree_sitter.Node) -> list[tree_sitter.Node]:
    """
    The definitions and declarations in `root`, and the other nodes there,
    also inside namespaces, `extern "C"` blocks, class bodies, `#if`
    branches and parse errors.
    """
    found: list[tree_sitter.Node] = []
    pending = [root]
    while pending:
        node = pending.pop()
        for child in reversed(node.named_children):
            if child.type in HOLDERS:
                pending.append(child)
            elif child.type in BODIES and child.child_by_field_name("body"):
                pending.append(child)
            elif child.type != "comment":
                found.append(child)
    return found


class Spans:
    """Byte spans of a file, merged where they overlap."""

    def __init__(self, spans: list[tuple[int, int]]) -> None:
        merged: list[tuple[int, int]] = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = merged[-1][0], max(merged[-1][1], end)
            else:
                merged.append((start, end))
        self.starts = [start for start, _ in merged]
        self.ends = [end for _, end in merged]

    def holds(self, start: int, end: int) -> bool:
        """Whether one span holds all of `start` to `end`."""
        index = bisect.bisect_right(self.starts, start) - 1
        return index >= 0 and end <= self.ends[index]

    def meets(self, start: int, end: int) -> bool:
        """Whether a span and `start` to `end` overlap."""
        index = bisect.bisect_left(self.ends, start + 1)
        return index < len(self.starts) and self.starts[index] < end
