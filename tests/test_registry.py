import json
from collections.abc import Mapping
from typing import Any

import jsonschema

from cryptogrep import vocabulary
from cryptogrep.registry import (
    ALGORITHMS,
    DATA,
    Registry,
    default_registry,
    normalise,
)

SCHEMA = DATA / "algorithms.schema.json"


def check(data: Mapping[str, Any]) -> list[str]:
    """
    Returns the problems with registry data: schema violations first, then
    the rules a schema cannot express.
    """
    schema = json.loads(SCHEMA.read_bytes())
    validator = jsonschema.Draft202012Validator(schema)
    problems = [
        f"{error.json_path}: {error.message}" for error in validator.iter_errors(data)
    ]
    if problems:
        return problems
    registry = Registry.from_data(data)
    seen: dict[str, str] = {}
    for algorithm in registry.algorithms():
        for name in (algorithm.id, *algorithm.aliases):
            key = normalise(name)
            if key in seen and seen[key] != algorithm.id:
                problems.append(f"'{name}' of '{algorithm.id}' is '{seen[key]}'")
            seen.setdefault(key, algorithm.id)
    for algorithm in registry.algorithms():
        where = f"'{algorithm.id}'"
        family = registry.algorithm(algorithm.family)
        if not algorithm.primitives <= family.primitives:
            problems.append(f"{where}: primitive not one of its family's")
        if algorithm.curve is not None and not registry.has_curve(algorithm.curve):
            problems.append(f"{where}: unknown curve '{algorithm.curve}'")
        if algorithm.hash is not None and (
            algorithm.hash not in registry
            or not registry.algorithm(algorithm.hash).primitives & {"hash", "xof"}
        ):
            problems.append(f"{where}: '{algorithm.hash}' is not a hash")
        for component in algorithm.components:
            if component not in registry:
                problems.append(f"{where}: unknown component '{component}'")
        if family.key_sizes and algorithm.key_bits not in (None, *family.key_sizes):
            problems.append(f"{where}: key size not one of its family's")
    return problems


def registry_data(**families: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "families": families,
        "curves": {"P-256": {"security_bits": 128, "source": "SP 800-186"}},
    }


def test_shipped_registry_is_valid() -> None:
    assert check(json.loads(ALGORITHMS.read_bytes())) == []


def test_check_reports_schema_violations() -> None:
    data = registry_data(SHA1={"primitives": ["digest"], "quantum_safe": True})
    assert check(data) == [
        "$.families.SHA1.primitives[0]: 'digest' is not one of "
        + repr(list(vocabulary.PRIMITIVES))
    ]


def test_check_reports_unknown_references() -> None:
    data = registry_data(
        ECDSA={
            "primitives": ["signature"],
            "quantum_safe": False,
            "strength": "curve",
            "variants": {"ECDSA-P-999": {"curve": "P-999", "hash": "SHA-999"}},
        },
    )
    assert check(data) == [
        "'ECDSA-P-999': unknown curve 'P-999'",
        "'ECDSA-P-999': 'SHA-999' is not a hash",
    ]


def test_check_reports_names_that_normalise_alike() -> None:
    data = registry_data(
        SHA1={"primitives": ["hash"], "quantum_safe": True},
        RC4={
            "primitives": ["stream-cipher"],
            "quantum_safe": True,
            "aliases": ["sha-1"],
        },
    )
    assert check(data) == ["'sha-1' of 'RC4' is 'SHA1'"]


def test_check_reports_variant_primitive_outside_family() -> None:
    data = registry_data(
        AES={
            "primitives": ["block-cipher"],
            "quantum_safe": True,
            "variants": {"AES-GCM": {"primitive": "aead"}},
        }
    )
    assert check(data) == ["'AES-GCM': primitive not one of its family's"]


def test_variants_inherit_family_facts() -> None:
    registry = default_registry()
    gcm = registry.algorithm("AES-GCM")
    assert gcm.family == "AES"
    assert not gcm.is_family
    assert gcm.primitives == {"aead"}
    assert gcm.mode == "gcm"
    assert gcm.quantum_safe
    assert gcm.strength == "symmetric"
    aes = registry.algorithm("AES")
    assert aes.is_family
    assert aes.primitives == {"aead", "block-cipher"}
    assert aes.key_sizes == (128, 192, 256)
