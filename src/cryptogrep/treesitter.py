from __future__ import annotations

import tree_sitter
import tree_sitter_language_pack

Captures = dict[str, list[tree_sitter.Node]]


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


def node_text(data: bytes, node: tree_sitter.Node) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
