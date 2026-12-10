from cryptogrep.treesitter import Grammar, matches, node_text

SOURCE = b'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'


def test_matches_returns_named_captures() -> None:
    grammar = Grammar("go")
    tree = grammar.parse(SOURCE)
    query = grammar.query(
        "(import_spec path: (_) @path)\n(call_expression function: (_) @callee)"
    )
    captures = matches(query, tree.root_node)
    assert [
        {name: [node_text(SOURCE, node) for node in nodes] for name, nodes in c.items()}
        for c in captures
    ] == [{"path": ['"crypto/md5"']}, {"callee": ["md5.Sum"]}]
