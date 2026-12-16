"""
Copies of a file with one branch of each `#if` kept, for the parts of the
file that tree-sitter cannot parse because `#if` branches split a statement
(`x =` followed by `#ifdef A` / `a` / `#else` / `b` / `#endif` / `;`).
"""

from __future__ import annotations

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


def errors(root: tree_sitter.Node) -> list[tree_sitter.Node]:
    """The outermost `ERROR` and missing nodes under `root`."""
    found: list[tree_sitter.Node] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if not node.has_error:
            continue
        if node.type == "ERROR" or node.is_missing:
            found.append(node)
            continue
        pending.extend(node.children)
    return found


def error_regions(root: tree_sitter.Node) -> list[tree_sitter.Node]:
    """
    The parts that tree-sitter could not parse: for each error, the
    function it is in, or else the node at the top level that holds it.
    """
    regions: list[tree_sitter.Node] = []
    for error in errors(root):
        region = error
        while (
            region.parent is not None
            and region.parent.type != "translation_unit"
            and region.type != "function_definition"
        ):
            region = region.parent
        regions.append(region)
    return regions


def variants(data: bytes, root: tree_sitter.Node) -> list[bytes]:
    """
    Copies of `data` in which each `#if` group that splits a statement
    keeps one branch, until every branch of those groups has been kept in a
    copy, also a branch of a group inside another group's branch. A group
    splits a statement when tree-sitter could not parse one of its
    directives in place (the directive is inside an `ERROR` node) or when
    it holds a group that does. The other
    branches and the directives become spaces, so every byte keeps its line
    and column. No copies if no such group has two branches.
    """
    spans = [(node.start_byte, node.end_byte) for node in errors(root)]
    if not spans:
        return []
    found = groups(data, root)
    if found is None:
        return []
    split = [
        group
        for group in found
        if any(
            start <= directive < end
            for directive, _ in group.directives
            for start, end in spans
        )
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
