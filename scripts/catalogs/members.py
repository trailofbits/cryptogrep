"""
Prints a catalog with some members added from another build of it and
some removed, in the modules given with `--module`: `--add NAME` adds each
member `T.NAME` that the catalog given with `--from` has and CATALOG lacks
(members that its types inherit from type sources), and `--remove NAME`
removes each member `T.NAME` of CATALOG's types. A NAME of the form
`T.NAME` names the member of type `T` only.

    uv run scripts/catalogs/members.py tls.json --module node:tls --remove on

TLS sockets declare their event methods (`on`, `once`, …) themselves;
they handle connections, not cryptography, and stay out of the catalog.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

TABLES = (
    "returns",
    "fields",
    "parameter_types",
    "argument_returns",
    "parameters",
    "values",
    "varargs",
)


def members(
    base: dict[str, Any],
    full: dict[str, Any],
    modules: list[str],
    add: list[str],
    remove: list[str],
) -> dict[str, Any]:
    """`base` with the members of `full` named in `add`, without those in `remove`."""
    for module in modules:
        entry = base["modules"].get(module)
        source = full["modules"].get(module, {})
        if entry is None:
            continue
        types = frozenset(entry.get("types", {}))
        symbols = set(entry["symbols"])
        added = [
            s
            for s in source.get("symbols", [])
            if s not in symbols and _member(s, types, add)
        ]
        removed = {s for s in [*symbols, *added] if _member(s, types, remove)}
        entry["symbols"] = sorted((symbols | set(added)) - removed)
        for table in TABLES:
            values = dict(entry.get(table, {}))
            for symbol in added:
                if symbol in source.get(table, {}):
                    values[symbol] = source[table][symbol]
            values = {n: v for n, v in sorted(values.items()) if n not in removed}
            if values:
                entry[table] = values
            else:
                entry.pop(table, None)
    return base


def _member(symbol: str, types: frozenset[str], names: list[str]) -> bool:
    """
    Whether `symbol` is a member of one of `types` that `names` names: by
    its name, or by its type and name.
    """
    owner, _, name = symbol.rpartition(".")
    return owner in types and (name in names or symbol in names)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--from", dest="full", type=Path)
    parser.add_argument("--module", action="append", default=[], required=True)
    parser.add_argument("--add", action="append", default=[])
    parser.add_argument("--remove", action="append", default=[])
    arguments = parser.parse_args()
    base = json.loads(arguments.catalog.read_text("utf-8"))
    full_path = arguments.full or arguments.catalog
    full = json.loads(full_path.read_text("utf-8"))
    result = members(base, full, arguments.module, arguments.add, arguments.remove)
    sys.stdout.write(json.dumps(result, indent=4, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
