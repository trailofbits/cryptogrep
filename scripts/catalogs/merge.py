"""
Prints one catalog made of the modules of several catalogs of one library,
e.g. a repository's nested Go modules built with their own versions:
`uv run scripts/catalogs/merge.py LIBRARY FILE...`. The catalogs must all be
of LIBRARY and must not share a module.
"""

import json
import sys
from typing import Any

from cryptogrep.catalog import ModuleEntry, dump_catalog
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
