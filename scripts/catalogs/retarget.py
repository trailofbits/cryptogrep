"""
Prints a catalog with the types of one of its namespaces replaced by the
types of another module: every type reference {"module": MODULE, "name":
PREFIX + X} becomes {"module": TARGET, "name": X}, and the names that start
with PREFIX leave MODULE, as does the namespace's own type. A reference to
an X that TARGET does not declare as a type becomes unknown; such names are
listed on standard error.

    uv run scripts/catalogs/retarget.py node.json crypto webcrypto. globalThis

Node's `webcrypto` namespace declares the Web Crypto API again: with this,
Node's catalog uses the Web Crypto catalog's types, so that one set of
classifications covers both.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol
from cryptogrep.scanner import BUILTIN_CATALOGS


def retarget(
    data: dict[str, Any], module: str, prefix: str, target: str, catalog: Catalog
) -> tuple[dict[str, Any], list[str]]:
    """The catalog `data` retargeted, and the names TARGET lacks."""
    missing: set[str] = set()
    owner = prefix.rstrip(".")

    def ref(value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None or value.get("module") != module:
            return value
        name = value["name"]
        if not name.startswith(prefix):
            return value
        rest = name.removeprefix(prefix)
        if catalog.is_type(Symbol(rest, frozenset({target}))):
            return {"module": target, "name": rest}
        missing.add(rest)
        return None

    def moved(name: str) -> bool:
        return name.startswith(prefix)

    for key, entry in data["modules"].items():
        if key == module:
            entry["symbols"] = [s for s in entry["symbols"] if not moved(s)]
        for table in (
            "types",
            "returns",
            "fields",
            "parameter_types",
            "argument_returns",
        ):
            values = entry.get(table)
            if values is None:
                continue
            if key == module:
                values = {n: v for n, v in values.items() if not moved(n)}
                if table == "types":
                    values.pop(owner, None)
            if table == "types":
                values = {n: [b for b in map(ref, v) if b] for n, v in values.items()}
            elif table == "returns":
                values = {n: [ref(r) for r in v] for n, v in values.items()}
                values = {n: v for n, v in values.items() if any(v)}
            elif table == "fields":
                values = {n: r for n, v in values.items() if (r := ref(v))}
            elif table == "parameter_types":
                values = {
                    n: {p: r for p, t in v.items() if (r := ref(t))}
                    for n, v in values.items()
                }
                values = {n: v for n, v in values.items() if v}
            else:
                for table_entry in values.values():
                    for kind in ("strings", "integers", "constants"):
                        if kind in table_entry:
                            table_entry[kind] = {
                                k: [ref(r) for r in v]
                                for k, v in table_entry[kind].items()
                            }
            if values:
                entry[table] = values
            else:
                entry.pop(table)
    return data, sorted(missing)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("catalog", type=Path)
    parser.add_argument("module")
    parser.add_argument("prefix")
    parser.add_argument("target")
    parser.add_argument(
        "--catalogs",
        type=Path,
        default=BUILTIN_CATALOGS / "javascript",
        help="the catalogs that declare TARGET (default: the built-in ones)",
    )
    arguments = parser.parse_args()
    catalog = Catalog()
    catalog.add_dirs([arguments.catalogs])
    data = json.loads(arguments.catalog.read_text("utf-8"))
    data, missing = retarget(
        data, arguments.module, arguments.prefix, arguments.target, catalog
    )
    for name in missing:
        print(f"'{arguments.target}' declares no type '{name}'", file=sys.stderr)
    sys.stdout.write(json.dumps(data, indent=4, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
