"""
Prints one catalog made of the modules of several catalogs of one library,
e.g. a repository's nested Go modules built with their own versions:
`uv run scripts/catalogs/merge.py LIBRARY FILE...`. The catalogs must all be
of LIBRARY and must not share a module.
"""

import json
import sys
from typing import Any

from cryptogrep.catalog import ArgumentReturns, ModuleEntry, dump_catalog
from cryptogrep.model import TypeRef


def ref(data: dict[str, str]) -> TypeRef:
    return TypeRef(data["module"], data["name"])


def module_entry(data: dict[str, Any]) -> ModuleEntry:
    """A module of a catalog file as `dump_catalog` takes it."""
    entry: ModuleEntry = {"version": data["version"], "symbols": data["symbols"]}
    if "commit" in data:
        entry["commit"] = data["commit"]
    if "paths" in data:
        entry["paths"] = data["paths"]
    if "types" in data:
        entry["types"] = {
            name: [ref(base) for base in bases] for name, bases in data["types"].items()
        }
    if "returns" in data:
        entry["returns"] = {
            name: [None if result is None else ref(result) for result in results]
            for name, results in data["returns"].items()
        }
    if "fields" in data:
        entry["fields"] = {name: ref(t) for name, t in data["fields"].items()}
    if "parameters" in data:
        entry["parameters"] = data["parameters"]
    if "parameter_types" in data:
        entry["parameter_types"] = {
            name: {int(position): ref(t) for position, t in types.items()}
            for name, types in data["parameter_types"].items()
        }
    if "argument_returns" in data:
        entry["argument_returns"] = {
            name: ArgumentReturns(
                argument=table["argument"],
                **{
                    kind: {
                        value: [None if r is None else ref(r) for r in results]
                        for value, results in table[kind].items()
                    }
                    for kind in ("strings", "integers", "constants")
                    if kind in table
                },
                **({"named_type": True} if table.get("named_type") else {}),
            )
            for name, table in data["argument_returns"].items()
        }
    if "values" in data:
        entry["values"] = data["values"]
    if "varargs" in data:
        entry["varargs"] = data["varargs"]
    return entry


def main(library: str, paths: list[str]) -> None:
    modules: dict[str, ModuleEntry] = {}
    for path in paths:
        with open(path, encoding="utf-8") as file:
            catalog = json.load(file)
        if catalog["library"] != library:
            raise ValueError(path)
        for module, data in catalog["modules"].items():
            if module in modules:
                raise ValueError(module)
            modules[module] = module_entry(data)
    print(dump_catalog(library, modules), end="")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
