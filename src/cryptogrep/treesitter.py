from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass, replace

import tree_sitter
import tree_sitter_language_pack

from cryptogrep.scopes import JumpGraph

Captures = dict[str, list[tree_sitter.Node]]


Steps = Generator["Steps", bool, bool]


def run_statements(root: Steps) -> bool:
    """Run nested statements on a stack. Each child returns whether it completes."""
    stack = [root]
    completes = None
    while stack:
        current = stack[-1]
        try:
            child = next(current) if completes is None else current.send(completes)
        except StopIteration as done:
            completes = done.value
            stack.pop()
        else:
            stack.append(child)
            completes = None
    assert completes is not None
    return completes


class Grammar:
    """A tree-sitter grammar from tree-sitter-language-pack (fetched on first use)."""

    def __init__(self, name: str) -> None:
        self.language = tree_sitter_language_pack.get_language(name)
        self.parser = tree_sitter.Parser(self.language)

    def parse(self, data: bytes) -> tree_sitter.Tree:
        return self.parser.parse(data)

    def query(self, source: str) -> tree_sitter.Query:
        return tree_sitter.Query(self.language, source)


def matches(query: tree_sitter.Query, node: tree_sitter.Node) -> list[Captures]:
    """Returns the captures of each match of `query` under `node`."""
    return [captures for _, captures in tree_sitter.QueryCursor(query).matches(node)]


def unparenthesized(node: tree_sitter.Node) -> tree_sitter.Node:
    """Return the expression inside parentheses, leaving other operators intact."""
    while node.type == "parenthesized_expression":
        children = [c for c in node.named_children if c.type != "comment"]
        if len(children) != 1:
            break
        node = children[0]
    return node


def node_text(data: bytes, node: tree_sitter.Node) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


@dataclass(frozen=True)
class Statement:
    """One statement and the offsets reached by normal exit, break and continue."""

    node: tree_sitter.Node
    after: int | None = None
    stop: int | None = None
    again: int | None = None

    def sequence(
        self, graph: JumpGraph, children: list[tree_sitter.Node]
    ) -> list[Statement]:
        """Link siblings and return them in stack order."""
        pending = []
        after = self.after
        for child in reversed(children):
            pending.append(replace(self, node=child, after=after))
            after = child.start_byte
        graph.edge(self.node.start_byte, after)
        return pending

    def alternatives(
        self, graph: JumpGraph, arms: list[tree_sitter.Node | None]
    ) -> list[Statement]:
        """Link each arm to the same continuation, including an absent arm."""
        pending = []
        for child in reversed(arms):
            graph.edge(self.node.start_byte, child.start_byte if child else self.after)
            if child:
                pending.append(replace(self, node=child))
        return pending

    def body(
        self, graph: JumpGraph, child: tree_sitter.Node, *, loop: bool
    ) -> Statement:
        """A break leaves the construct. A continue targets the nearest loop."""
        pos = self.node.start_byte
        graph.edge(pos, child.start_byte)
        return Statement(
            child, pos if loop else self.after, self.after, pos if loop else self.again
        )
