"""
Validation of CBOMs against the official CycloneDX 1.7.2 JSON Schemas, which
are copied into `data/cyclonedx/1.7.2/` so that tests need no network.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema.exceptions import ValidationError
from jsonschema.protocols import Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).parent / "data" / "cyclonedx" / "1.7.2"
BOM_SCHEMA = "bom-1.7.schema.json"
# The schemas that the BOM schema refers to by relative `$ref`.
REFERENCED = (
    BOM_SCHEMA,
    "cryptography-defs.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
)


def schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / name).read_bytes())


def enum(definition: str) -> frozenset[str]:
    """The values of an enum in `cryptography-defs.schema.json`."""
    definitions = schema("cryptography-defs.schema.json")["definitions"]
    return frozenset(definitions[definition]["enum"])


def crypto_enum(*path: str) -> frozenset[str]:
    """
    The values of an enum under `cryptoProperties` in the BOM schema,
    reached through `properties` (and `items` for arrays): `crypto_enum(
    "algorithmProperties", "mode")`.
    """
    node = schema(BOM_SCHEMA)["definitions"]["cryptoProperties"]
    for name in path:
        node = node["properties"][name]
        if node.get("type") == "array":
            node = node["items"]
    return frozenset(node["enum"])


@functools.cache
def _validator() -> Validator:
    registry: Registry = Registry().with_resources(
        (f"http://cyclonedx.org/schema/{name}", Resource.from_contents(schema(name)))
        for name in REFERENCED
    )
    return jsonschema.Draft7Validator(
        schema(BOM_SCHEMA),
        registry=registry,
        format_checker=jsonschema.FormatChecker(),
    )


def errors(document: object) -> list[str]:
    """The schema errors of `document`, each with its JSON path."""
    found: list[ValidationError] = list(_validator().iter_errors(document))
    return sorted(f"{error.json_path}: {error.message}" for error in found)


def validate_cbom(document: object) -> None:
    """Fails with every schema error if `document` is not a valid CBOM."""
    found = errors(document)
    assert not found, "\n".join(found)
