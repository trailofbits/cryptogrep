"""Build the digest catalogs from the crates unpacked by rust-hashes.sh."""

import json
import sys
import tomllib
from pathlib import Path

from cryptogrep.catalog import ModuleEntry, dump_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import TypeRef
from cryptogrep.treesitter import matches, node_text

# sha2 declares type aliases. In sha3 the second argument of impl_sha3!
# names the public wrapper. Keccak256Full exposes the entire state.
TYPES = {
    "sha2": "(type_item (visibility_modifier) name: (type_identifier) @name)",
    "sha3": """
        (macro_invocation macro: (identifier) @macro
            (token_tree . (identifier) . (identifier) @name)
            (#eq? @macro "impl_sha3")
            (#not-eq? @name "Keccak256Full"))
    """,
}
METHODS = """
    (trait_item name: (type_identifier) @trait
        body: (declaration_list (function_signature_item
            name: (identifier) @name return_type: (_)? @result))
        (#eq? @trait "Digest")
        (#any-of? @name "new" "new_with_prefix" "chain_update" "update"
            "finalize" "finalize_reset" "finalize_into" "finalize_into_reset" "digest"))
"""
FIXED_OUTPUT_METHODS = """
    (trait_item name: (type_identifier) @trait
        body: (declaration_list (function_item name: (identifier) @name))
        (#any-of? @trait "FixedOutput" "FixedOutputReset")
        (#any-of? @name "finalize_fixed" "finalize_fixed_reset"))
"""


def main(root: Path) -> None:
    plugin = load_plugin("rust")

    def select(path: str, query: str) -> list[dict[str, str]]:
        data, tree, _ = plugin.parse(root / path)
        compiled = plugin.grammars["rust"].query(query)
        return [
            {k: node_text(data, v[0]) for k, v in capture.items()}
            for capture in matches(compiled, tree.root_node)
        ]

    def save(
        crate: str,
        module: str,
        types: list[str],
        symbols: list[str],
        returns: dict[str, str],
    ) -> None:
        # Catch queries that miss a declaration in these pinned sources.
        expected = {"sha2": (78, 24), "sha3": (104, 32), "ring": (10, 1)}
        if (len(set(symbols)), len(returns)) != expected[crate]:
            raise ValueError(f"Unexpected exports or return types for '{crate}'")
        source = root / crate
        manifest = tomllib.loads((source / "Cargo.toml").read_text("utf-8"))
        vcs = json.loads((source / ".cargo_vcs_info.json").read_bytes())
        entry: ModuleEntry = {
            "version": manifest["package"]["version"],
            "commit": vcs["git"]["sha1"],
            "symbols": symbols,
            "types": {t: [] for t in types},
            "returns": {k: [TypeRef(module, t)] for k, t in returns.items()},
        }
        (root / f"{crate}.json").write_text(
            dump_catalog(crate, {module: entry}), encoding="utf-8"
        )

    methods = select("digest/src/digest.rs", METHODS)
    methods.extend(select("digest/src/lib.rs", FIXED_OUTPUT_METHODS))
    # Both crates expose CoreWrapper types. CoreWrapper derives Default in
    # digest/src/core_api/wrapper.rs, outside the Digest trait.
    methods.append({"name": "default", "result": "Self"})
    for crate, query in TYPES.items():
        types = [c["name"] for c in select(f"{crate}/src/lib.rs", query)]
        symbols = list(types)
        returns = {}
        for owner in types:
            for method in methods:
                symbol = owner + "::" + method["name"]
                symbols.append(symbol)
                if method.get("result") == "Self":
                    returns[symbol] = owner
        save(crate, crate, types, symbols, returns)

    src = root / "ring/src"
    exported = {d.name for d in plugin.definitions(src / "digest.rs", src)}
    names = {"Context", "Context::new", "Context::update", "Context::finish", "digest"}
    names.update(
        n for n in exported if n.startswith("SHA") and not n.endswith("_OUTPUT_LEN")
    )
    if missing := names - exported:
        raise ValueError(f"Missing ring exports: {sorted(missing)}")
    save(
        "ring",
        "ring/digest",
        ["Context"],
        sorted(names),
        {"Context::new": "Context"},
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
