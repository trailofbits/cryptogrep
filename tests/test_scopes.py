from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol
from cryptogrep.scopes import Module, Namespace, Scope, Value, find_member


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def test_inner_scopes_shadow_outer_ones() -> None:
    outer = Scope()
    outer.bind("sha256", Module(frozenset({"crypto/sha256"})))
    inner = Scope(outer)
    assert inner.lookup("sha256") == Module(frozenset({"crypto/sha256"}))
    inner.bind("sha256", Value(None))
    assert inner.lookup("sha256") == Value(None)
    assert outer.lookup("sha256") == Module(frozenset({"crypto/sha256"}))
    assert inner.lookup("missing") is None


def test_find_member_searches_base_types() -> None:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "lib": {
                    "version": "1",
                    "symbols": ["Base", "Base.update", "Hash", "SHA256", "SHA256.copy"],
                    "types": {
                        "Base": [ref("lib", "Hash")],
                        "Hash": [ref("lib", "Base")],
                        "SHA256": [ref("lib", "Hash")],
                    },
                    "fields": {"Hash.state": ref("lib", "Base")},
                }
            },
        },
        "test",
    )
    sha256 = Symbol("SHA256", frozenset({"lib"}))
    assert find_member(catalog, sha256, "copy", "::") is None
    assert find_member(catalog, sha256, "copy", ".") == Symbol(
        "SHA256.copy", frozenset({"lib"})
    )
    assert find_member(catalog, sha256, "update", ".") == Symbol(
        "Base.update", frozenset({"lib"})
    )
    # A field that catalogs type but do not list is a member too.
    assert find_member(catalog, sha256, "state", ".") == Symbol(
        "Hash.state", frozenset({"lib"})
    )
    # The bases form a cycle, which ends the search.
    assert find_member(catalog, sha256, "missing", ".") is None


def test_namespace_bindings() -> None:
    outer = Scope()
    outer.bind("B", Namespace("Botan"))
    assert Scope(outer).lookup("B") == Namespace("Botan")
