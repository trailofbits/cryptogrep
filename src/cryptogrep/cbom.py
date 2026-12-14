"""
CycloneDX 1.7 CBOM output: findings as cryptographic-asset components.

Every CBOM field comes from facts that classifications and the registry
already have, read as `Classification.to_dict` reads them. The tables below
only translate cryptogrep's names (`vocabulary.py`) into CycloneDX's.

A fact that is not known, or that has several values, is CycloneDX's
`unknown` in the fields that have that value and is left out of the others.
A fact that does not apply is left out.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from typing import Any

from . import vocabulary
from .classification import Classification, Unknown, columns
from .registry import Registry

SPEC_VERSION = "1.7"

# The asset types that are CycloneDX assets; key storage, encodings and
# utilities are cryptogrep's own.
ASSET_TYPES = ("algorithm", "certificate", "protocol", "related-crypto-material")

UNKNOWN = "unknown"
OTHER = "other"

PRIMITIVES = {
    "rng": "drbg",
    "hash": "hash",
    "xof": "xof",
    "mac": "mac",
    "block-cipher": "block-cipher",
    "stream-cipher": "stream-cipher",
    "aead": "ae",
    "public-key-encryption": "pke",
    "signature": "signature",
    "key-agreement": "key-agree",
    "kem": "kem",
    "kdf": "kdf",
    # CycloneDX has no primitive for password hashes, which derive keys.
    "password-hash": "kdf",
    "key-wrap": "key-wrap",
    "combiner": "combiner",
    "non-cryptographic-hash": OTHER,
    "secret-sharing": OTHER,
    "oprf": OTHER,
    "anonymous-credential": OTHER,
}
FUNCTIONS = {
    "generate-random": "generate",
    "generate-key": "keygen",
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "hash": "digest",
    "authenticate": "tag",
    "derive-key": "keyderive",
    "sign": "sign",
    "verify": "verify",
    "encapsulate": "encapsulate",
    "decapsulate": "decapsulate",
    "blind": OTHER,
    "evaluate": OTHER,
    "finalize": OTHER,
    "issue": OTHER,
    "present": OTHER,
    "inspect": OTHER,
    "parse": OTHER,
    "configure": OTHER,
    "serialize": OTHER,
    "wrap-key": OTHER,
    "unwrap-key": OTHER,
    "validate": OTHER,
    "compare": OTHER,
    "zeroize": OTHER,
}


def _same_or_other(values: tuple[str, ...], cyclonedx: set[str]) -> dict[str, str]:
    """Each value, as itself if CycloneDX has it, else as `other`."""
    return {value: value if value in cyclonedx else OTHER for value in values}


MODES = _same_or_other(
    vocabulary.MODES, {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
)
PADDINGS = _same_or_other(
    vocabulary.PADDINGS, {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw"}
)
PROTOCOLS = _same_or_other(
    vocabulary.PROTOCOLS,
    {
        "tls",
        "ssh",
        "ipsec",
        "ike",
        "sstp",
        "wpa",
        "dtls",
        "quic",
        "eap-aka",
        "eap-aka-prime",
        "prins",
        "5g-aka",
    },
)
MATERIALS = _same_or_other(
    vocabulary.RELATED_MATERIALS,
    {
        "private-key",
        "public-key",
        "secret-key",
        "key",
        "ciphertext",
        "signature",
        "digest",
        "initialization-vector",
        "nonce",
        "seed",
        "salt",
        "shared-secret",
        "tag",
        "additional-data",
        "password",
        "credential",
        "token",
    },
)


def split(classification: Classification) -> list[Classification]:
    """
    One classification per possible algorithm, so that the facts derived
    from the algorithm belong to that algorithm.
    """
    if isinstance(classification.algorithm, frozenset):
        return [
            dataclasses.replace(classification, algorithm=id)
            for id in sorted(classification.algorithm)
        ]
    return [classification]


def asset(classification: Classification, registry: Registry) -> dict[str, Any]:
    """
    The `name` and `cryptoProperties` of the component of a classification
    with one of `ASSET_TYPES` and at most one algorithm (see `split`),
    without `cryptoFunctions` (see `functions`) and links to other
    components.
    """
    c = classification
    properties: dict[str, Any] = {"assetType": c.asset_type}
    match c.asset_type:
        case "algorithm":
            properties["algorithmProperties"] = _algorithm(c, registry)
        case "related-crypto-material":
            properties["relatedCryptoMaterialProperties"] = _material(c, registry)
        case "protocol":
            properties["protocolProperties"] = _protocol(c)
        case "certificate":
            properties["certificateProperties"] = _certificate(c)
        case asset_type:
            raise ValueError(f"not a CycloneDX asset type: {asset_type}")
    return {"name": _name(c, registry), "cryptoProperties": properties}


def functions(classification: Classification) -> set[str]:
    """The `cryptoFunctions` of a classification's operation, or of each of a set."""
    operation = classification.operation
    if operation is None:
        return set()
    if isinstance(operation, Unknown):
        return {UNKNOWN}
    if isinstance(operation, str):
        return {FUNCTIONS[operation]}
    return {FUNCTIONS[o] for o in operation}


def linked_algorithm(classification: Classification) -> Classification | None:
    """
    The algorithm of related material, or the signing algorithm of a
    certificate, as an algorithm with the facts of the key (algorithm, key
    length, curve, group and hash), or None if it is not known or the
    classification is neither.
    """
    c = classification
    if c.asset_type not in ("related-crypto-material", "certificate"):
        return None
    if not isinstance(c.algorithm, str):
        return None
    return Classification(
        asset_type="algorithm",
        algorithm=c.algorithm,
        key_bits=c.key_bits,
        curve=c.curve,
        group=c.group,
        hash=c.hash,
    )


def _name(c: Classification, registry: Registry) -> str:
    """
    The report's algorithm column, else its type column; related material
    has both (`RSA private key`).
    """
    if c.asset_type == "certificate":
        return "certificate"
    shown = columns(c, registry)
    if c.asset_type == "related-crypto-material":
        return " ".join(part for part in (shown.algorithm, shown.type) if part) or (
            UNKNOWN
        )
    return shown.algorithm or shown.type or UNKNOWN


def _enum(value: object, table: Mapping[str, str]) -> str | None:
    """
    The CycloneDX value of a fact whose CycloneDX field has `unknown`:
    unknown for an unknown fact or several values, None if absent.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return table[value]
    return UNKNOWN


def _algorithm(c: Classification, registry: Registry) -> dict[str, Any]:
    family = level = None
    if isinstance(c.algorithm, str):
        algorithm = registry.algorithm(c.algorithm)
        family, level = algorithm.cyclonedx, algorithm.nist_quantum_level
    key_bits = c.setting("key_bits", registry)
    curve = c.setting("curve", registry)
    bits = c.security_bits(registry)
    properties = {
        "primitive": _enum(c.primitive, PRIMITIVES),
        "algorithmFamily": family,
        "parameterSetIdentifier": str(key_bits) if isinstance(key_bits, int) else None,
        "ellipticCurve": (
            registry.curve(curve).cyclonedx if isinstance(curve, str) else None
        ),
        "mode": _enum(c.setting("mode", registry), MODES),
        "padding": _enum(c.setting("padding", registry), PADDINGS),
        "classicalSecurityLevel": bits if isinstance(bits, int) else None,
        "nistQuantumSecurityLevel": level,
    }
    return _present(properties)


def _material(c: Classification, registry: Registry) -> dict[str, Any]:
    key_bits = c.setting("key_bits", registry)
    return _present(
        {
            "type": _enum(c.related_material, MATERIALS),
            "size": key_bits if isinstance(key_bits, int) else None,
            "format": c.material_format if isinstance(c.material_format, str) else None,
        }
    )


def _protocol(c: Classification) -> dict[str, Any]:
    return _present(
        {
            "type": _enum(c.protocol, PROTOCOLS),
            "version": c.version if isinstance(c.version, str) else None,
        }
    )


def _certificate(c: Classification) -> dict[str, Any]:
    return _present(
        {
            "certificateFormat": (
                c.material_format if isinstance(c.material_format, str) else None
            )
        }
    )


def _present(properties: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in properties.items() if value is not None}
