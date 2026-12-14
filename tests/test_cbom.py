from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest
from cyclonedx import crypto_enum, errors, validate_cbom

from cryptogrep import cbom, vocabulary
from cryptogrep.classification import Classification, Unknown
from cryptogrep.registry import default_registry


def minimal_cbom(primitive: str) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "algorithm/AES-256-GCM@00000000",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": primitive,
                        "algorithmFamily": "AES",
                        "ellipticCurve": "nist/P-256",
                    },
                },
            }
        ],
    }


def test_the_schema_accepts_a_valid_cbom() -> None:
    validate_cbom(minimal_cbom("ae"))


def test_the_schema_rejects_an_invalid_cbom() -> None:
    found = errors(minimal_cbom("aead"))
    assert len(found) == 1
    assert "algorithmProperties.primitive" in found[0]


REGISTRY = default_registry()
NOT_STATED = Unknown("not-stated")
RUNTIME = Unknown("runtime-value")


@pytest.mark.parametrize(
    ("table", "values", "target"),
    [
        (cbom.PRIMITIVES, vocabulary.PRIMITIVES, ("algorithmProperties", "primitive")),
        (
            cbom.FUNCTIONS,
            vocabulary.OPERATIONS,
            ("algorithmProperties", "cryptoFunctions"),
        ),
        (cbom.MODES, vocabulary.MODES, ("algorithmProperties", "mode")),
        (cbom.PADDINGS, vocabulary.PADDINGS, ("algorithmProperties", "padding")),
        (cbom.PROTOCOLS, vocabulary.PROTOCOLS, ("protocolProperties", "type")),
        (
            cbom.MATERIALS,
            vocabulary.RELATED_MATERIALS,
            ("relatedCryptoMaterialProperties", "type"),
        ),
    ],
)
def test_every_value_has_a_cyclonedx_value(
    table: Mapping[str, str], values: tuple[str, ...], target: tuple[str, ...]
) -> None:
    assert set(table) == set(values)
    assert set(table.values()) <= crypto_enum(*target) - {"unknown"}


@pytest.mark.parametrize(
    ("ours", "theirs"),
    [
        ("aead", "ae"),
        ("rng", "drbg"),
        ("public-key-encryption", "pke"),
        ("key-agreement", "key-agree"),
        ("password-hash", "kdf"),
        ("hash", "hash"),
        ("non-cryptographic-hash", "other"),
    ],
)
def test_primitives(ours: str, theirs: str) -> None:
    assert cbom.PRIMITIVES[ours] == theirs


def test_same_values_keep_their_name() -> None:
    assert (cbom.MODES["gcm"], cbom.MODES["xts"]) == ("gcm", "other")
    assert (cbom.PADDINGS["oaep"], cbom.PADDINGS["pss"]) == ("oaep", "other")
    assert (cbom.PROTOCOLS["tls"], cbom.PROTOCOLS["ocsp"]) == ("tls", "other")
    assert (cbom.MATERIALS["salt"], cbom.MATERIALS["key-pair"]) == ("salt", "other")
    assert (cbom.FUNCTIONS["hash"], cbom.FUNCTIONS["zeroize"]) == ("digest", "other")


def algorithm_properties(c: Classification) -> dict[str, Any]:
    return cbom.asset(c, REGISTRY)["cryptoProperties"]["algorithmProperties"]


def test_an_algorithm() -> None:
    c = Classification(
        asset_type="algorithm",
        primitive="aead",
        algorithm="AES-GCM",
        operation="encrypt",
        key_bits=256,
    )
    assert cbom.asset(c, REGISTRY) == {
        "name": "AES-256-GCM",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "ae",
                "algorithmFamily": "AES",
                "parameterSetIdentifier": "256",
                "mode": "gcm",
                "classicalSecurityLevel": 256,
            },
        },
    }


def test_unknown_facts_are_unknown_where_cyclonedx_has_the_value() -> None:
    c = Classification(
        asset_type="algorithm",
        primitive=RUNTIME,
        algorithm="AES",
        mode=RUNTIME,
        padding=Unknown("selected-by-argument", 2),
        key_bits=RUNTIME,
    )
    assert algorithm_properties(c) == {
        "primitive": "unknown",
        "algorithmFamily": "AES",
        "mode": "unknown",
        "padding": "unknown",
    }


def test_a_setting_the_use_takes_and_does_not_state_is_unknown() -> None:
    # The hash of an ECDSA signature, and its curve.
    c = Classification(
        asset_type="algorithm",
        primitive="signature",
        algorithm="ECDSA",
        operation="sign",
    )
    assert algorithm_properties(c) == {
        "primitive": "signature",
        "algorithmFamily": "ECDSA",
        "nistQuantumSecurityLevel": 0,
    }


def test_several_values_are_unknown() -> None:
    c = Classification(
        asset_type="algorithm",
        primitive=frozenset({"aead", "block-cipher"}),
        algorithm="AES",
    )
    assert algorithm_properties(c)["primitive"] == "unknown"


def test_absent_facts_are_left_out() -> None:
    c = Classification(
        asset_type="algorithm", primitive="hash", algorithm="SHA-256", operation="hash"
    )
    assert algorithm_properties(c) == {"primitive": "hash", "algorithmFamily": "SHA-2"}


def test_an_unknown_algorithm_is_named_by_its_primitive() -> None:
    c = Classification(asset_type="algorithm", primitive="aead", algorithm=RUNTIME)
    asset = cbom.asset(c, REGISTRY)
    assert asset["name"] == "AEAD"
    assert asset["cryptoProperties"]["algorithmProperties"] == {"primitive": "ae"}


def test_an_algorithm_without_algorithm_or_primitive_is_unknown() -> None:
    c = Classification(asset_type="algorithm", primitive=RUNTIME, algorithm=RUNTIME)
    asset = cbom.asset(c, REGISTRY)
    assert asset["name"] == "unknown"
    assert asset["cryptoProperties"]["algorithmProperties"] == {"primitive": "unknown"}


def test_values_cyclonedx_does_not_have_are_other() -> None:
    c = Classification(
        asset_type="algorithm",
        primitive="password-hash",
        algorithm="Argon2id",
        operation="derive-key",
    )
    assert algorithm_properties(c)["primitive"] == "kdf"
    c = Classification(
        asset_type="algorithm", primitive="block-cipher", algorithm="AES", mode="xts"
    )
    assert algorithm_properties(c)["mode"] == "other"


def test_curves() -> None:
    c = Classification(
        asset_type="algorithm", primitive="signature", algorithm="ECDSA", curve="P-256"
    )
    assert algorithm_properties(c)["ellipticCurve"] == "nist/P-256"
    assert algorithm_properties(c)["classicalSecurityLevel"] == 128
    c = Classification(
        asset_type="algorithm", primitive="key-agreement", algorithm="X25519"
    )
    assert algorithm_properties(c)["ellipticCurve"] == "other/Curve25519"
    # CycloneDX does not have ristretto255.
    c = Classification(
        asset_type="algorithm",
        primitive="key-agreement",
        algorithm="ECDH",
        curve="ristretto255",
    )
    assert "ellipticCurve" not in algorithm_properties(c)


@pytest.mark.parametrize(
    ("algorithm", "level"),
    [("ML-KEM-768", 3), ("RSA", 0), ("X25519", 0), ("AES", None), ("ML-KEM", None)],
)
def test_nist_quantum_levels(algorithm: str, level: int | None) -> None:
    properties = algorithm_properties(
        Classification(asset_type="algorithm", algorithm=algorithm)
    )
    assert properties.get("nistQuantumSecurityLevel") == level


def test_a_family_cyclonedx_does_not_have() -> None:
    assert "algorithmFamily" not in algorithm_properties(
        Classification(
            asset_type="algorithm", primitive="signature", algorithm="Falcon"
        )
    )


def test_related_material() -> None:
    c = Classification(
        asset_type="related-crypto-material",
        algorithm="RSA",
        key_bits=2048,
        related_material="private-key",
        material_format="pem",
    )
    assert cbom.asset(c, REGISTRY) == {
        "name": "RSA-2048 private key",
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "private-key",
                "size": 2048,
                "format": "pem",
            },
        },
    }


@pytest.mark.parametrize(
    ("facts", "name", "properties"),
    [
        (
            {"curve": "P-256", "related_material": "domain-parameters"},
            "P-256 domain parameters",
            {"type": "other"},
        ),
        (
            {"algorithm": RUNTIME, "related_material": "private-key"},
            "private key",
            {"type": "private-key"},
        ),
        (
            {"algorithm": "ECDSA", "related_material": RUNTIME},
            "ECDSA",
            {"type": "unknown"},
        ),
        (
            {"related_material": RUNTIME, "key_bits": RUNTIME},
            "unknown",
            {"type": "unknown"},
        ),
        (
            {"related_material": "secret-key", "key_bits": 128},
            "secret key",
            {"type": "secret-key", "size": 128},
        ),
    ],
)
def test_names_of_related_material(
    facts: dict[str, Any], name: str, properties: dict[str, Any]
) -> None:
    c = Classification(asset_type="related-crypto-material", **facts)
    asset = cbom.asset(c, REGISTRY)
    assert asset["name"] == name
    assert asset["cryptoProperties"]["relatedCryptoMaterialProperties"] == properties


@pytest.mark.parametrize(
    ("facts", "name", "properties"),
    [
        (
            {"protocol": "tls", "version": "1.2"},
            "TLS 1.2",
            {"type": "tls", "version": "1.2"},
        ),
        (
            {"protocol": "tls", "version": "ssl3"},
            "SSL 3.0",
            {"type": "tls", "version": "ssl3"},
        ),
        ({"protocol": "ocsp"}, "OCSP", {"type": "other"}),
        ({"protocol": "tls", "version": RUNTIME}, "TLS", {"type": "tls"}),
        ({"protocol": RUNTIME}, "protocol", {"type": "unknown"}),
    ],
)
def test_protocols(
    facts: dict[str, Any], name: str, properties: dict[str, Any]
) -> None:
    asset = cbom.asset(Classification(asset_type="protocol", **facts), REGISTRY)
    assert asset == {
        "name": name,
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": properties},
    }


def test_certificates() -> None:
    c = Classification(
        asset_type="certificate",
        algorithm="RSASSA-PKCS1",
        hash="SHA-256",
        operation="sign",
        material_format="pem",
    )
    assert cbom.asset(c, REGISTRY) == {
        "name": "certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"certificateFormat": "pem"},
        },
    }
    c = Classification(asset_type="certificate", algorithm=RUNTIME)
    assert cbom.asset(c, REGISTRY)["cryptoProperties"]["certificateProperties"] == {}


def test_split_gives_one_classification_per_algorithm() -> None:
    c = Classification(
        primitive="signature", algorithm=frozenset({"RSA", "ECDSA"}), operation="sign"
    )
    assert cbom.split(c) == [
        Classification(primitive="signature", algorithm="ECDSA", operation="sign"),
        Classification(primitive="signature", algorithm="RSA", operation="sign"),
    ]
    one = Classification(primitive="hash", algorithm="SHA-256")
    assert cbom.split(one) == [one]


@pytest.mark.parametrize(
    ("operation", "functions"),
    [
        ("hash", {"digest"}),
        ("generate-key", {"keygen"}),
        ("compare", {"other"}),
        (frozenset({"encrypt", "decrypt"}), {"encrypt", "decrypt"}),
        (RUNTIME, {"unknown"}),
        (None, set()),
    ],
)
def test_functions(
    operation: str | frozenset[str] | Unknown | None, functions: set[str]
) -> None:
    assert cbom.functions(Classification(operation=operation)) == functions


def test_the_algorithm_of_material_and_certificates() -> None:
    key = Classification(
        asset_type="related-crypto-material",
        algorithm="ECDSA",
        operation="generate-key",
        curve="P-256",
        related_material="private-key",
    )
    linked = cbom.linked_algorithm(key)
    assert linked == Classification(
        asset_type="algorithm", algorithm="ECDSA", curve="P-256"
    )
    assert cbom.asset(linked, REGISTRY) == {
        "name": "ECDSA-P-256",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "algorithmFamily": "ECDSA",
                "ellipticCurve": "nist/P-256",
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
        },
    }
    certificate = Classification(
        asset_type="certificate", algorithm="RSASSA-PKCS1", hash="SHA-256"
    )
    assert cbom.linked_algorithm(certificate) == Classification(
        asset_type="algorithm", algorithm="RSASSA-PKCS1", hash="SHA-256"
    )
    unknown = Classification(asset_type="related-crypto-material", algorithm=RUNTIME)
    assert cbom.linked_algorithm(unknown) is None
    algorithm = Classification(
        asset_type="algorithm", primitive="hash", algorithm="SHA-256"
    )
    assert cbom.linked_algorithm(algorithm) is None
