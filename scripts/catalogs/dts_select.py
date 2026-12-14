"""
Prints the top-level declarations of a TypeScript declaration file that
have the given names, in file order: every declaration of an interface
(TypeScript merges them), `declare var` and `declare function`
declarations, and type aliases. Exits with status 1 if a name has none.

    uv run scripts/catalogs/dts_select.py lib.dom.d.ts Crypto SubtleCrypto > out.d.ts

TypeScript's `lib.dom.d.ts` declares the whole browser; a catalog of one
browser API is built from the declarations of that API alone.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import tree_sitter

from cryptogrep.treesitter import Grammar, node_text


def name_of(node: tree_sitter.Node, data: bytes) -> str | None:
    """The name a top-level declaration declares, if it declares one."""
    if node.type == "ambient_declaration" and node.named_children:
        node = node.named_children[0]
    if node.type in ("variable_declaration", "lexical_declaration"):
        declarators = [
            c for c in node.named_children if c.type == "variable_declarator"
        ]
        if len(declarators) == 1:
            name = declarators[0].child_by_field_name("name")
            return None if name is None else node_text(data, name)
        return None
    name = node.child_by_field_name("name")
    return None if name is None else node_text(data, name)


def select(path: Path, names: list[str]) -> tuple[str, list[str]]:
    """The declarations of `names` in the file at `path`, and the names it lacks."""
    data = path.read_bytes()
    root = Grammar("typescript").parse(data).root_node
    wanted = set(names)
    found: set[str] = set()
    parts: list[str] = []
    for node in root.named_children:
        name = name_of(node, data)
        if name in wanted:
            found.add(name)
            parts.append(node_text(data, node))
    return "\n".join(parts) + "\n", [n for n in names if n not in found]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("file", type=Path)
    parser.add_argument("names", nargs="+")
    arguments = parser.parse_args()
    text, missing = select(arguments.file, arguments.names)
    if missing:
        print(f"'{arguments.file}' declares no {', '.join(missing)}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
