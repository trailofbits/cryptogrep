"""
Prints one catalog made of the modules of several catalogs of one library,
e.g. a repository's nested Go modules built with their own versions:
`uv run scripts/catalogs/merge.py LIBRARY FILE...`. The catalogs must not
share a module.
"""

import json
import sys
from typing import Any

from cryptogrep.catalog import FORMAT_VERSION


def main(library: str, paths: list[str]) -> None:
    modules: dict[str, Any] = {}
    for path in paths:
        with open(path, encoding="utf-8") as file:
            for module, entry in json.load(file)["modules"].items():
                assert module not in modules, module
                modules[module] = entry
    catalog = {
        "library": library,
        "version": FORMAT_VERSION,
        "modules": dict(sorted(modules.items())),
    }
    print(json.dumps(catalog, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
