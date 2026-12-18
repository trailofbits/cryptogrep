"""The built-in Go catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol

GO = Path(__file__).parent.parent / "src" / "cryptogrep" / "catalogs" / "go"
CATALOGS = sorted(
    p for p in GO.glob("*.json") if not p.name.endswith(".classification.json")
)


def go_catalog() -> Catalog:
    catalog = Catalog()
    for path in CATALOGS:
        catalog.add_symbols_file(path)
    return catalog


def references(entry: dict[str, Any]) -> list[dict[str, str]]:
    """Every type reference in a module: bases, results and field types."""
    found = [ref for bases in entry.get("types", {}).values() for ref in bases]
    found += [r for results in entry.get("returns", {}).values() for r in results if r]
    found += [t for t in entry.get("fields", {}).values() if t is not None]
    return found


def test_references_into_go_catalogs_name_declared_types() -> None:
    modules: dict[str, dict[str, Any]] = {}
    for path in CATALOGS:
        modules |= json.loads(path.read_text(encoding="utf-8"))["modules"]
    dangling = {
        (module, ref["module"], ref["name"])
        for module, entry in modules.items()
        for ref in references(entry)
        if ref["module"] in modules
        and ref["name"] not in modules[ref["module"]].get("types", {})
    }
    assert dangling == set()


def test_library_functions_return_standard_library_types() -> None:
    catalog = go_catalog()
    new = Symbol("New", frozenset({"golang.org/x/crypto/chacha20poly1305"}))
    aead = Symbol("AEAD", frozenset({"crypto/cipher"}))
    assert catalog.returns(new) == (aead, None)
    assert catalog.is_type(aead)


def test_aliases_of_standard_library_types_keep_them_as_bases() -> None:
    # x/crypto's ed25519.PrivateKey is crypto/ed25519's: its methods are
    # found through the crypto catalog, not copied into x/crypto's.
    catalog = go_catalog()
    private_key = Symbol("PrivateKey", frozenset({"golang.org/x/crypto/ed25519"}))
    assert catalog.bases(private_key) == [
        Symbol("PrivateKey", frozenset({"crypto/ed25519"}))
    ]
    assert not catalog.declares(
        Symbol("PrivateKey.Sign", frozenset({"golang.org/x/crypto/ed25519"}))
    )
