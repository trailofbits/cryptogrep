from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from cyclonedx import crypto_enum, errors, validate_cbom
from source_paths import CHECKOUT, SRC, SRC_URI

from cryptogrep import cbom, vocabulary
from cryptogrep.classification import Classification, Unknown, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.registry import default_registry
from cryptogrep.remote import GitOrigin, Host
from cryptogrep.scanner import create_scanner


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
    assert set(table.values()) - {None} <= crypto_enum(*target) - {"unknown"}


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


def test_key_wrapping_encrypts_and_decrypts() -> None:
    # The primitive, `key-wrap`, says that the key is wrapped.
    assert (cbom.FUNCTIONS["wrap-key"], cbom.FUNCTIONS["unwrap-key"]) == (
        "encrypt",
        "decrypt",
    )


def test_no_padding_is_left_out() -> None:
    c = Classification(
        asset_type="algorithm", primitive="aead", algorithm="AES-GCM", padding="none"
    )
    assert "padding" not in algorithm_properties(c)
    without = Classification(
        asset_type="algorithm", primitive="aead", algorithm="AES-GCM"
    )
    assert cbom.asset(c, REGISTRY) == cbom.asset(without, REGISTRY)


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
            {"type": "other", "size": 256},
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
    assert cbom.split(c, REGISTRY) == [
        Classification(primitive="signature", algorithm="ECDSA", operation="sign"),
        Classification(primitive="signature", algorithm="RSA", operation="sign"),
    ]
    one = Classification(primitive="hash", algorithm="SHA-256")
    assert cbom.split(one, REGISTRY) == [one]


def test_split_clears_what_an_algorithm_does_not_take() -> None:
    # ECDSA takes no padding and only signs; RSA takes a padding and also
    # encrypts.
    c = Classification(
        primitive=frozenset({"signature", "public-key-encryption"}),
        algorithm=frozenset({"RSA", "ECDSA"}),
        operation="sign",
        padding=RUNTIME,
        hash="SHA-256",
    )
    assert cbom.split(c, REGISTRY) == [
        Classification(
            primitive="signature",
            algorithm="ECDSA",
            operation="sign",
            hash="SHA-256",
        ),
        Classification(
            primitive=frozenset({"signature", "public-key-encryption"}),
            algorithm="RSA",
            operation="sign",
            padding=RUNTIME,
            hash="SHA-256",
        ),
    ]
    # RSASSA-PKCS1 fixes its padding, which a set of algorithms cannot.
    fixed = Classification(
        primitive="signature",
        algorithm=frozenset({"RSASSA-PKCS1", "ECDSA"}),
        padding=RUNTIME,
    )
    assert [
        one.setting("padding", REGISTRY) for one in cbom.split(fixed, REGISTRY)
    ] == [
        None,
        "pkcs1v15",
    ]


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
    linked = cbom.linked_algorithm(key, REGISTRY)
    assert linked == Classification(
        asset_type="algorithm", primitive="signature", algorithm="ECDSA", curve="P-256"
    )
    assert cbom.asset(linked, REGISTRY) == {
        "name": "ECDSA-P-256",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "algorithmFamily": "ECDSA",
                "parameterSetIdentifier": "256",
                "ellipticCurve": "nist/P-256",
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
        },
    }
    certificate = Classification(
        asset_type="certificate", algorithm="RSASSA-PKCS1", hash="SHA-256"
    )
    assert cbom.linked_algorithm(certificate, REGISTRY) == Classification(
        asset_type="algorithm",
        primitive="signature",
        algorithm="RSASSA-PKCS1",
        hash="SHA-256",
    )
    # RSA has several primitives.
    rsa = dataclasses.replace(key, algorithm="RSA", curve=None, key_bits=2048)
    assert cbom.linked_algorithm(rsa, REGISTRY) == Classification(
        asset_type="algorithm", algorithm="RSA", key_bits=2048
    )
    unknown = Classification(asset_type="related-crypto-material", algorithm=RUNTIME)
    assert cbom.linked_algorithm(unknown, REGISTRY) is None
    algorithm = Classification(
        asset_type="algorithm", primitive="hash", algorithm="SHA-256"
    )
    assert cbom.linked_algorithm(algorithm, REGISTRY) is None


# The document

FIXTURES = Path(__file__).parent / "fixtures"
SERIAL = UUID("3e671687-395b-41f5-a30f-a58921a69b79")
TIMESTAMP = datetime(2026, 12, 14, 19, 40, tzinfo=UTC)


def finding(
    facts: dict[str, Any] | None,
    line: int = 1,
    library: str = "Go",
    module: str = "crypto/aes",
    symbol: str = "NewCipher",
    file: SourceFile | None = None,
) -> Finding:
    classification = None if facts is None else Classification.from_data(facts)
    file = file or SourceFile(SRC / "a.go", LocalOrigin())
    return Finding(
        location=Location(file, line, 3, line, 20),
        root=SRC,
        text=f"{module.rsplit('/', 1)[-1]}.{symbol}",
        library=library,
        module=module,
        symbol=symbol,
        classification=classification,
        columns=columns(classification, REGISTRY),
    )


def document(findings: list[Finding]) -> dict[str, Any]:
    result = cbom.document(
        findings, REGISTRY, tool_version="1.2.3", serial=SERIAL, timestamp=TIMESTAMP
    )
    validate_cbom(result)
    return result


def assets(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The asset components by name, which must be unique."""
    found = [c for c in document["components"] if c["type"] == "cryptographic-asset"]
    by_name = {c["name"]: c for c in found}
    assert len(by_name) == len(found)
    return by_name


AES_GCM = {"primitive": "aead", "algorithm": "AES-GCM", "key_bits": 256}


def test_the_document() -> None:
    result = document([finding({**AES_GCM, "operation": "encrypt"}, line=15)])
    ref = result["components"][1]["bom-ref"]
    assert result == {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-14T19:40:00Z",
            "tools": {
                "components": [
                    {"type": "application", "name": "cryptogrep", "version": "1.2.3"}
                ]
            },
        },
        "components": [
            {"type": "library", "bom-ref": "library/Go", "name": "Go"},
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "algorithmFamily": "AES",
                        "parameterSetIdentifier": "256",
                        "mode": "gcm",
                        "cryptoFunctions": ["encrypt"],
                        "classicalSecurityLevel": 256,
                    },
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{SRC_URI}/a.go#L15",
                            "line": 15,
                            "symbol": "crypto/aes.NewCipher",
                            "additionalContext": "aes.NewCipher",
                        }
                    ]
                },
            },
        ],
        "dependencies": [{"ref": "library/Go", "provides": [ref]}],
    }
    assert re.fullmatch(r"algorithm/AES-256-GCM@[0-9a-f]{8}", ref)


def test_the_timestamp_is_in_utc() -> None:
    timestamp = datetime(
        2026, 12, 14, 20, 40, 5, 123, tzinfo=timezone(timedelta(hours=1))
    )
    result = cbom.document(
        [], REGISTRY, tool_version="1.2.3", serial=SERIAL, timestamp=timestamp
    )
    assert result["metadata"]["timestamp"] == "2026-12-14T19:40:05Z"
    assert (result["components"], result["dependencies"]) == ([], [])
    validate_cbom(result)


def test_uses_of_one_asset_are_one_component() -> None:
    result = document(
        [
            finding({**AES_GCM, "operation": "encrypt"}, line=1),
            finding({**AES_GCM, "operation": "decrypt"}, line=2),
            finding({**AES_GCM, "operation": "encrypt"}, line=3),
            finding({**AES_GCM, "key_bits": 128}, line=4),
        ]
    )
    found = assets(result)
    assert set(found) == {"AES-256-GCM", "AES-128-GCM"}
    gcm = found["AES-256-GCM"]
    properties = gcm["cryptoProperties"]["algorithmProperties"]
    assert properties["cryptoFunctions"] == ["decrypt", "encrypt"]
    assert [o["line"] for o in gcm["evidence"]["occurrences"]] == [1, 2, 3]
    # A component without operations has no cryptoFunctions.
    assert (
        "cryptoFunctions"
        not in (found["AES-128-GCM"]["cryptoProperties"]["algorithmProperties"])
    )


def test_occurrences_are_in_the_order_of_findings() -> None:
    result = document([finding({**AES_GCM}, line=9), finding({**AES_GCM}, line=2)])
    occurrences = assets(result)["AES-256-GCM"]["evidence"]["occurrences"]
    assert [o["line"] for o in occurrences] == [2, 9]


def test_a_use_of_several_algorithms_is_listed_under_each() -> None:
    result = document(
        [
            finding(
                {
                    "primitive": "signature",
                    "algorithm": ["ECDSA", "RSA"],
                    "operation": "sign",
                },
                line=7,
            )
        ]
    )
    found = assets(result)
    assert set(found) == {"ECDSA", "RSA"}
    for component in found.values():
        assert [o["line"] for o in component["evidence"]["occurrences"]] == [7]
    assert (
        found["RSA"]["cryptoProperties"]["algorithmProperties"][
            "nistQuantumSecurityLevel"
        ]
        == 0
    )
    (dependency,) = result["dependencies"]
    assert sorted(dependency["provides"]) == sorted(
        c["bom-ref"] for c in found.values()
    )


def test_findings_that_are_not_assets_are_left_out() -> None:
    result = document(
        [
            finding({}),
            finding(None),
            finding({"asset_type": "key-storage"}),
            finding({"asset_type": "encoding"}),
            finding({"asset_type": "utility"}),
        ]
    )
    assert (result["components"], result["dependencies"]) == ([], [])


def test_libraries_provide_the_assets_found_through_them() -> None:
    sha = {"primitive": "hash", "algorithm": "SHA-256", "operation": "hash"}
    result = document(
        [
            finding(sha, library="OpenSSL", module="openssl/sha.h", symbol="SHA256"),
            finding({**AES_GCM}, library="OpenSSL", module="openssl/evp.h"),
            finding(sha, library="Go", module="crypto/sha256", symbol="Sum256"),
            finding({}, library="Tink"),
        ]
    )
    libraries = [c for c in result["components"] if c["type"] == "library"]
    assert libraries == [
        {"type": "library", "bom-ref": "library/Go", "name": "Go"},
        {"type": "library", "bom-ref": "library/OpenSSL", "name": "OpenSSL"},
    ]
    refs = {name: c["bom-ref"] for name, c in assets(result).items()}
    assert result["dependencies"] == [
        {"ref": "library/Go", "provides": [refs["SHA-256"]]},
        {
            "ref": "library/OpenSSL",
            "provides": sorted([refs["AES-256-GCM"], refs["SHA-256"]]),
        },
    ]


def test_material_refers_to_its_algorithm() -> None:
    key = {
        "asset_type": "related-crypto-material",
        "algorithm": "RSA",
        "key_bits": 2048,
        "related_material": "private-key",
        "operation": "generate-key",
    }
    result = document([finding(key)])
    found = assets(result)
    assert set(found) == {"RSA-2048 private key", "RSA-2048"}
    material = found["RSA-2048 private key"]["cryptoProperties"]
    assert material["relatedCryptoMaterialProperties"][
        "relatedCryptographicAssets"
    ] == [{"type": "algorithm", "ref": found["RSA-2048"]["bom-ref"]}]
    algorithm = found["RSA-2048"]
    assert "evidence" not in algorithm
    assert algorithm["cryptoProperties"]["algorithmProperties"] == {
        "parameterSetIdentifier": "2048",
        "classicalSecurityLevel": 112,
        "nistQuantumSecurityLevel": 0,
    }
    # Only the key was found through the library.
    (dependency,) = result["dependencies"]
    assert dependency["provides"] == [found["RSA-2048 private key"]["bom-ref"]]


def links(component: dict[str, Any]) -> list[dict[str, str]]:
    properties = component["cryptoProperties"]
    kind = cbom.PROPERTIES[properties["assetType"]]
    return properties[kind].get("relatedCryptographicAssets", [])


def test_a_link_to_an_algorithm_a_finding_has_is_that_component() -> None:
    key = {
        "asset_type": "related-crypto-material",
        "algorithm": "Ed25519",
        "related_material": "private-key",
        "operation": "generate-key",
    }
    sign = {"primitive": "signature", "algorithm": "Ed25519", "operation": "sign"}
    result = document([finding(key), finding(sign, line=2)])
    found = assets(result)
    assert set(found) == {"Ed25519 private key", "Ed25519"}
    assert links(found["Ed25519 private key"]) == [
        {"type": "algorithm", "ref": found["Ed25519"]["bom-ref"]}
    ]
    assert len(found["Ed25519"]["evidence"]["occurrences"]) == 1


def test_a_link_to_one_of_several_found_components_is_its_own() -> None:
    key = {
        "asset_type": "related-crypto-material",
        "algorithm": "AES",
        "key_bits": 256,
        "related_material": "secret-key",
    }
    result = document(
        [
            finding(key),
            finding({"primitive": "aead", "algorithm": "AES", "key_bits": 256}),
            finding({"primitive": "mac", "algorithm": "AES", "key_bits": 256}),
        ]
    )
    components = result["components"]
    (material,) = [c for c in components if c["name"] == "AES-256 secret key"]
    (link,) = links(material)
    (linked,) = [c for c in components if c["bom-ref"] == link["ref"]]
    assert "evidence" not in linked
    assert "primitive" not in linked["cryptoProperties"]["algorithmProperties"]


def test_a_link_to_a_component_with_other_facts_is_its_own() -> None:
    certificate = {"asset_type": "certificate", "algorithm": "ECDSA", "hash": "SHA-256"}
    sign = {
        "primitive": "signature",
        "algorithm": "ECDSA",
        "operation": "sign",
        "hash": "SHA-384",
    }
    result = document([finding(certificate), finding(sign, line=2)])
    found = assets(result)
    assert set(found) == {"certificate", "ECDSA-SHA-256", "ECDSA-SHA-384"}
    assert links(found["certificate"]) == [
        {"type": "signature", "ref": found["ECDSA-SHA-256"]["bom-ref"]}
    ]


def test_certificates_refer_to_their_signing_algorithm() -> None:
    def certificate(algorithm: str) -> dict[str, Any]:
        return {"asset_type": "certificate", "algorithm": algorithm, "hash": "SHA-256"}

    result = document(
        [
            finding(certificate("RSASSA-PKCS1"), line=1),
            finding(certificate("ECDSA"), line=2),
            finding(
                {
                    "asset_type": "certificate",
                    "algorithm": {"unknown": "runtime-value"},
                },
                line=3,
            ),
        ]
    )
    certificates = [c for c in result["components"] if c["name"] == "certificate"]
    assert len(certificates) == 3
    refs = {c["bom-ref"]: c["name"] for c in result["components"]}
    signing = sorted(
        refs[link["ref"]]
        for c in certificates
        for link in c["cryptoProperties"]["certificateProperties"].get(
            "relatedCryptographicAssets", []
        )
        if link["type"] == "signature"
    )
    assert signing == ["ECDSA-SHA-256", "RSASSA-PKCS1-SHA-256"]


def test_bom_refs_are_unique_and_the_same_in_every_scan() -> None:
    findings = [
        finding({"primitive": "block-cipher", "algorithm": "AES", "mode": "cbc"}),
        finding({"primitive": "block-cipher", "algorithm": "AES"}),
        finding({"primitive": "aead", "algorithm": "AES"}),
        finding({"primitive": "mac", "algorithm": "AES"}),
    ]
    first = document(findings)
    refs = [c["bom-ref"] for c in first["components"]]
    assert len(refs) == len(set(refs)) == 5
    again = document(list(reversed(findings[1:])))
    assert {c["bom-ref"] for c in again["components"]} <= set(refs)


def test_a_key_has_the_same_bom_ref_whatever_its_link_goes_to() -> None:
    key = {
        "asset_type": "related-crypto-material",
        "algorithm": "RSA",
        "key_bits": 2048,
        "related_material": "private-key",
    }
    sign = {
        "primitive": "signature",
        "algorithm": "RSA",
        "key_bits": 2048,
        "operation": "sign",
    }
    alone = assets(document([finding(key)]))["RSA-2048 private key"]
    linked = assets(document([finding(key), finding(sign, line=2)]))
    assert links(linked["RSA-2048 private key"]) == [
        {"type": "algorithm", "ref": linked["RSA-2048"]["bom-ref"]}
    ]
    assert links(alone) != links(linked["RSA-2048 private key"])
    assert alone["bom-ref"] == linked["RSA-2048 private key"]["bom-ref"]


def test_keys_whose_facts_the_cbom_writes_alike_are_one_component() -> None:
    # A key length that is not stated and one known only at run time are
    # both left out.
    key = {
        "asset_type": "related-crypto-material",
        "algorithm": "RSA",
        "related_material": "private-key",
    }
    runtime = {**key, "key_bits": {"unknown": "runtime-value"}}
    result = document([finding(key), finding(runtime, line=2)])
    (material,) = [c for c in result["components"] if c["name"] == "RSA private key"]
    assert len(material["evidence"]["occurrences"]) == 2


def test_local_occurrence_escapes_the_path() -> None:
    file = SourceFile(SRC / "my dir/é#%.go", LocalOrigin())
    result = document([finding({**AES_GCM}, line=3, file=file)])
    (occurrence,) = assets(result)["AES-256-GCM"]["evidence"]["occurrences"]
    assert occurrence["location"] == f"{SRC_URI}/my%20dir/%C3%A9%23%25.go#L3"


def test_a_remote_file_has_a_permalink() -> None:
    origin = GitOrigin("https://github.com/o/r", "a" * 40, CHECKOUT, Host.GITHUB)
    file = SourceFile(CHECKOUT / "my dir/é#%.go", origin)
    result = document([finding({**AES_GCM}, line=3, file=file)])
    (occurrence,) = assets(result)["AES-256-GCM"]["evidence"]["occurrences"]
    assert occurrence["location"] == (
        f"https://github.com/o/r/blob/{'a' * 40}/my%20dir/%C3%A9%23%25.go#L3"
    )


def test_the_cbom_of_every_fixture_is_valid() -> None:
    result = create_scanner().scan([FIXTURES])
    cbom_ = document(result.findings)
    refs = [c["bom-ref"] for c in cbom_["components"]]
    assert len(refs) == len(set(refs))
    known = set(refs)
    for component in cbom_["components"]:
        properties = component.get("cryptoProperties", {})
        for kind in properties.values():
            if isinstance(kind, dict):
                for link in kind.get("relatedCryptographicAssets", []):
                    assert link["ref"] in known
    for dependency in cbom_["dependencies"]:
        assert set(dependency["provides"]) <= known


def test_signature_material_has_no_key_size_of_its_own() -> None:
    signature = Classification(
        asset_type="related-crypto-material",
        related_material="signature",
        algorithm="ECDSA",
        curve="P-256",
    )
    properties = cbom.asset(signature, REGISTRY)["cryptoProperties"]
    assert "size" not in properties["relatedCryptoMaterialProperties"]
    linked = cbom.linked_algorithm(signature, REGISTRY)
    assert linked is not None
    assert algorithm_properties(linked)["parameterSetIdentifier"] == "256"


def test_configuring_a_certificate_does_not_identify_its_signature() -> None:
    config = Classification(
        asset_type="certificate", operation="configure", algorithm="RSA"
    )
    assert cbom.linked_algorithm(config, REGISTRY) is None
