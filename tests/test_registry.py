import json
from collections.abc import Mapping
from typing import Any

import jsonschema
import pytest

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
    assert aes.primitives == {"aead", "block-cipher", "key-wrap", "mac"}
    assert aes.key_sizes == (128, 192, 256)


@pytest.mark.parametrize(
    ("id", "key_bits", "curve", "expected"),
    [
        # SP 800-57 Part 1 Rev. 5, Table 2
        ("RSA", 1024, None, 80),
        ("RSA", 2048, None, 112),
        ("RSA", 3072, None, 128),
        ("RSA", 7680, None, 192),
        ("RSA", 15360, None, 256),
        ("RSA", None, None, None),
        ("DSA", 2047, None, 80),
        ("FFDH", 4096, None, 128),
        ("3DES-2KEY", None, None, 80),
        ("3DES-3KEY", None, None, 112),
        # Symmetric keys provide their length.
        ("AES", None, None, None),
        ("AES", 128, None, 128),
        ("AES-256", None, None, 256),
        ("DES", None, None, 56),
        # SP 800-186, Table 1
        ("ECDSA", None, "P-224", 112),
        ("ECDSA", None, "P-256", 128),
        ("ECDSA", None, "P-384", 192),
        ("ECDSA", None, "P-521", 256),
        ("ECDSA", None, None, None),
        ("Ed25519", None, None, 128),
        ("Ed448", None, None, 224),
        ("X25519", None, None, 128),
        ("NaCl-box", None, None, 128),
        ("ECMQV", None, "P-384", 192),
        ("FFMQV", 2048, None, 112),
        # NIST IR 8547, Tables 3 and 5
        ("ML-KEM-512", None, None, 128),
        ("ML-KEM-1024", None, None, 256),
        ("ML-DSA-65", None, None, 192),
        # Unkeyed algorithms have no strength rule.
        ("SHA-1", None, None, None),
        ("SHA-256", None, None, None),
        ("HMAC-SHA-256", None, None, None),
    ],
)
def test_security_bits(
    id: str, key_bits: int | None, curve: str | None, expected: int | None
) -> None:
    assert default_registry().security_bits(id, key_bits, curve) == expected


def test_elliptic_curve_algorithms() -> None:
    registry = default_registry()
    assert registry.algorithm("ECDSA").elliptic_curve
    assert registry.algorithm("Ed25519").elliptic_curve
    assert registry.algorithm("ECMQV").elliptic_curve
    assert not registry.algorithm("FFMQV").elliptic_curve
    assert not registry.algorithm("MQV").elliptic_curve
    assert not registry.algorithm("RSA").elliptic_curve


def test_quantum_safety() -> None:
    registry = default_registry()
    vulnerable = {"RSA", "RSAES-OAEP", "DSA", "ECDSA", "Ed25519", "X25519", "FFDH"}
    for id in vulnerable:
        assert not registry.algorithm(id).quantum_safe, id
    for id in ("AES-128", "SHA-256", "ML-KEM-768", "ML-DSA-44", "SLH-DSA", "LMS"):
        assert registry.algorithm(id).quantum_safe, id
    assert registry.algorithm("GOSTR3411-2012").quantum_safe
    assert not registry.algorithm("GOSTR3410-2012").quantum_safe


def test_names_include_aliases() -> None:
    names = default_registry().names()
    assert names["tdea"] == "3DES"
    assert names["sha256"] == "SHA-256"
    assert names[normalise("SHA-512/256")] == "SHA-512-256"
    assert names[normalise("A5/1")] == "A5-1"
    assert names["arcfour"] == "RC4"


def test_registry_ids_have_no_slash() -> None:
    registry = default_registry()
    assert all("/" not in a.id for a in registry.algorithms())


def test_schema_enums_match_vocabulary() -> None:
    defs = json.loads(SCHEMA.read_bytes())["$defs"]
    assert defs["primitive"]["enum"] == list(vocabulary.PRIMITIVES)
    assert defs["mode"]["enum"] == list(vocabulary.MODES)
    assert defs["padding"]["enum"] == list(vocabulary.PADDINGS)


def test_curve_sources() -> None:
    registry = default_registry()
    assert registry.curve("P-256").security_bits == 128
    assert registry.curve("Curve448").security_bits == 224
    assert "prime256v1" in registry.curve("P-256").aliases


def test_password_hashes() -> None:
    registry = default_registry()
    for id in ("Argon2", "Argon2id", "bcrypt", "scrypt", "yescrypt", "PBKDF2"):
        assert registry.algorithm(id).primitives == {"kdf", "password-hash"}, id


def test_families_cryptogrep_adds() -> None:
    registry = default_registry()
    for id in ("RSA", "OS-RNG", "NaCl-box", "Tiger", "MDC2", "KASUMI"):
        assert registry.algorithm(id).is_family, id
