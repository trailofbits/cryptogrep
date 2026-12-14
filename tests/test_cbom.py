from __future__ import annotations

from typing import Any

from cyclonedx import errors, validate_cbom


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
