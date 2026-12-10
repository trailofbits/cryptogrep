from typing import Any

import pytest

from cryptogrep.classification import Classification, Columns, Unknown, columns
from cryptogrep.registry import default_registry


def unknown(reason: str, argument: int | None = None) -> dict[str, Any]:
    return {"unknown": reason} | ({"argument": argument} if argument else {})


def found(data: dict[str, Any]) -> Classification:
    return Classification.from_data(data).as_found()


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # The algorithm, with the parameters its ID does not fix.
        ({"algorithm": "AES-GCM", "key_bits": 256}, ("AES-256-GCM", "", "256")),
        (
            {"algorithm": "AES", "mode": "cbc", "key_bits": 128},
            ("AES-128-CBC", "", "128"),
        ),
        (
            {
                "algorithm": "AES",
                "primitive": "block-cipher",
                "key_bits": unknown("runtime-value"),
            },
            ("AES", "", "unknown"),
        ),
        (
            {"algorithm": "RSA", "key_bits": 1024, "operation": "generate-key"},
            ("RSA-1024", "generate-key", "80"),
        ),
        (
            {
                "algorithm": "RSA",
                "key_bits": unknown("selected-by-argument", 2),
                "operation": "generate-key",
            },
            ("RSA", "generate-key", "unknown"),
        ),
        (
            {
                "algorithm": "ECDSA",
                "curve": "P-256",
                "hash": "SHA-256",
                "operation": "sign",
            },
            ("ECDSA-P-256-SHA-256", "sign", "128"),
        ),
        (
            {
                "algorithm": "ECDSA",
                "curve": unknown("set-elsewhere"),
                "operation": "sign",
            },
            ("ECDSA", "sign", "unknown"),
        ),
        ({"algorithm": "FFDH", "group": "ffdhe2048"}, ("FFDH-ffdhe2048", "", "112")),
        ({"algorithm": "HMAC", "hash": "SHA-256"}, ("HMAC-SHA-256", "", "")),
        ({"algorithm": "3DES", "key_bits": 112}, ("3DES-112", "", "80")),
        ({"algorithm": "DES"}, ("DES", "", "56")),
        (
            {"algorithm": "Ed25519", "operation": ["sign", "verify"]},
            ("Ed25519", "sign or verify", "128"),
        ),
        ({"algorithm": "SHA-256", "operation": "hash"}, ("SHA-256", "hash", "")),
        (
            {"algorithm": "OS-RNG", "operation": "generate-random"},
            ("OS-RNG", "generate-random", ""),
        ),
        ({"algorithm": ["RSA", "ECDSA"]}, ("ECDSA or RSA", "", "unknown")),
        # Else the primitive, with the algorithm unknown; bits only if keyed.
        (
            {
                "primitive": "aead",
                "mode": "gcm",
                "algorithm": unknown("selected-by-argument", 1),
            },
            ("aead", "", "unknown"),
        ),
        (
            {"primitive": "hash", "algorithm": unknown("selected-by-receiver")},
            ("hash", "", ""),
        ),
        # Else unknown.
        (
            {
                "primitive": ["aead", "block-cipher"],
                "algorithm": unknown("set-elsewhere"),
            },
            ("unknown", "", "unknown"),
        ),
        # Kinds that are not algorithms.
        (
            {
                "asset_type": "protocol",
                "protocol": "tls",
                "version": "1.0",
                "operation": "configure",
            },
            ("TLS 1.0", "configure", ""),
        ),
        (
            {"asset_type": "protocol", "protocol": "tls", "version": "ssl3"},
            ("SSL 3.0", "", ""),
        ),
        (
            {
                "asset_type": "protocol",
                "protocol": "tls",
                "version": unknown("selected-by-argument", 2),
            },
            ("TLS", "", ""),
        ),
        (
            {"asset_type": "certificate", "operation": "parse"},
            ("certificate", "parse", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
            },
            ("private key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "curve": "P-256",
            },
            ("private key (P-256)", "", "128"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "key-pair",
                "group": "ffdhe2048",
            },
            ("key pair (ffdhe2048)", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "public-key",
                "curve": unknown("set-elsewhere"),
            },
            ("public key", "", "unknown"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "curve": "P-256",
            },
            ("domain parameters (P-256)", "", "128"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "group": "dh2048_256",
            },
            ("domain parameters (dh2048_256)", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "curve": unknown("selected-by-argument", 1),
            },
            ("domain parameters", "", "unknown"),
        ),
        ({"asset_type": "utility", "operation": "compare"}, ("utility", "compare", "")),
        ({}, ("library", "", "")),
        ({"note": "memory management"}, ("library", "", "")),
    ],
)
def test_columns(data: dict[str, Any], expected: tuple[str, str, str]) -> None:
    assert columns(found(data), default_registry()) == Columns(*expected)


def test_unclassified_columns() -> None:
    assert columns(None, default_registry()) == Columns("unclassified", "", "")


def test_asset_type_defaults_to_algorithm() -> None:
    assert Classification.from_data({"algorithm": "AES"}).asset_type == "algorithm"
    assert Classification.from_data({}).asset_type is None


def test_as_found() -> None:
    c = Classification.from_data(
        {
            "algorithm": unknown("selected-by-argument", 1),
            "key_bits": unknown("runtime-value"),
        }
    ).as_found()
    assert c.algorithm == Unknown("not-captured-yet", 1)
    assert c.key_bits == Unknown("runtime-value")


def test_to_dict() -> None:
    registry = default_registry()
    c = found(
        {
            "primitive": "aead",
            "mode": "gcm",
            "algorithm": unknown("selected-by-argument", 1),
        }
    )
    nca = {"unknown": "not-captured-yet", "argument": 1}
    assert c.to_dict(registry) == {
        "asset_type": "algorithm",
        "primitive": "aead",
        "algorithm": nca,
        "family": nca,
        "mode": "gcm",
        "security_bits": nca,
        "basis": nca,
        "quantum_safe": nca,
    }
    assert found({"algorithm": ["RSA", "ECDSA"]}).to_dict(registry) == {
        "asset_type": "algorithm",
        "algorithm": ["ECDSA", "RSA"],
        "family": ["ECDSA", "RSA"],
        "security_bits": {"unknown": "runtime-value"},
        "basis": ["elliptic-curve", "integer-factorization"],
        "quantum_safe": False,
    }
    assert found({}).to_dict(registry) == {}


def test_to_dict_round_trips_the_facts() -> None:
    registry = default_registry()
    data = {
        "asset_type": "algorithm",
        "algorithm": "ECDSA",
        "curve": "P-256",
        "operation": ["sign", "verify"],
    }
    derived = {"family", "security_bits", "basis", "quantum_safe"}
    facts = {
        k: v
        for k, v in Classification.from_data(data).to_dict(registry).items()
        if k not in derived
    }
    assert Classification.from_data(facts) == Classification.from_data(data)
