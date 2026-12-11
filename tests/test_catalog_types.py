from typing import Any

import pytest

from cryptogrep.catalog import Catalog, CatalogError
from cryptogrep.model import Symbol

TYPE = 'must be a type: {"module": "<module>", "name": "<name>"}'
RESULTS = "must be a list of result types, null where unknown, with at least one type"


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def symbol(name: str, *modules: str) -> Symbol:
    return Symbol(name, frozenset(modules))


def module(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "library": "x",
        "version": 3,
        "modules": {"m": {"version": "1", "symbols": ["f", "T"], **entry}},
    }


@pytest.mark.parametrize(
    "entry, message",
    [
        (
            {"types": []},
            "modules.m.types: must be a non-empty object of types and their base types",
        ),
        (
            {"types": {"T": {}}},
            "modules.m.types.T: must be a list of distinct base types",
        ),
        ({"types": {"T": ["U"]}}, f"modules.m.types.T.0: {TYPE}"),
        ({"types": {"T": [{"module": "m"}]}}, "modules.m.types.T.0: missing 'name'"),
        (
            {"types": {"T": [{"module": "m", "name": "U", "x": 1}]}},
            "modules.m.types.T.0: unknown key 'x'",
        ),
        (
            {"returns": []},
            "modules.m.returns: must be a non-empty object of functions and "
            "their result types",
        ),
        ({"returns": {"f": []}}, f"modules.m.returns.f: {RESULTS}"),
        ({"returns": {"f": [None]}}, f"modules.m.returns.f: {RESULTS}"),
        ({"returns": {"f": [1]}}, f"modules.m.returns.f: {RESULTS}"),
        (
            {"fields": {}},
            "modules.m.fields: must be a non-empty object of fields and their types",
        ),
        ({"fields": {"f": 1}}, f"modules.m.fields.f: {TYPE}"),
        ({"types": {"g": []}}, "modules.m.types.g: not a symbol of this module"),
        (
            {"returns": {"g": [ref("m", "T")]}},
            "modules.m.returns.g: not a symbol of this module",
        ),
    ],
)
def test_invalid_type_information_is_rejected(
    entry: dict[str, Any], message: str
) -> None:
    with pytest.raises(CatalogError) as error:
        Catalog().add_symbols(module(entry), "'x.json'")
    assert str(error.value) == f"'x.json': {message}"
