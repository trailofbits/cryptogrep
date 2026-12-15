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

import copy
import dataclasses
import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from . import vocabulary
from .classification import PARAMETERS, Classification, Unknown, columns
from .model import Finding
from .registry import Algorithm, Registry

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
    # CycloneDX has no function for key wrapping; the primitive is key-wrap.
    "wrap-key": "encrypt",
    "unwrap-key": "decrypt",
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
# No padding is left out: CycloneDX's `other` is a padding it does not list.
PADDINGS: dict[str, str | None] = {
    **_same_or_other(
        vocabulary.PADDINGS, {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw"}
    ),
    "none": None,
}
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


# How a component refers to the algorithm of related material and to the
# signing algorithm of a certificate.
LINKS = {"related-crypto-material": "algorithm", "certificate": "signature"}
PROPERTIES = {
    "algorithm": "algorithmProperties",
    "related-crypto-material": "relatedCryptoMaterialProperties",
    "protocol": "protocolProperties",
    "certificate": "certificateProperties",
}


def document(
    findings: Iterable[Finding],
    registry: Registry,
    *,
    tool_version: str,
    serial: UUID,
    timestamp: datetime,
) -> dict[str, Any]:
    """
    The CBOM of `findings`: a component per asset, with every finding that
    uses it as an occurrence, and a component per library that provides
    them. Findings that are not assets of `ASSET_TYPES` are left out.
    """
    components: dict[str, _Component] = {}
    provides: dict[str, set[str]] = {}
    # The algorithm components of findings, by the facts a link names.
    found: dict[tuple[object, ...], dict[str, _Component]] = {}

    def add(
        classification: Classification, linked: Classification | None
    ) -> _Component:
        """
        The component of `classification`, whose key has the facts of its
        linked algorithm and not the component the link goes to, which
        depends on the other findings.
        """
        data = asset(classification, registry)
        facts = None if linked is None else _linked_facts(linked, registry)
        key = json.dumps([data, facts], sort_keys=True)
        if key not in components:
            target = None if linked is None else link(linked)
            components[key] = _Component(key, data, target)
        return components[key]

    def link(linked: Classification) -> _Component:
        """
        The component of the algorithm of related material or a certificate:
        the one findings gave that algorithm with its facts if there is
        exactly one, else one of its own.
        """
        matches = found.get(_linked_facts(linked, registry), {})
        if len(matches) == 1:
            return next(iter(matches.values()))
        return add(linked, None)

    uses = [
        (finding, one)
        for finding in sorted(findings, key=Finding.sort_key)
        if (c := finding.classification) is not None and c.asset_type in ASSET_TYPES
        for one in split(c, registry)
    ]
    # Algorithms first, so that links find them.
    for finding, one in sorted(uses, key=lambda use: use[1].asset_type != "algorithm"):
        if one.asset_type == "algorithm":
            component = add(one, None)
            found.setdefault(_linked_facts(one, registry), {})[component.key] = (
                component
            )
        else:
            component = add(one, linked_algorithm(one, registry))
        component.functions |= functions(one)
        component.occur(finding)
        provides.setdefault(finding.library, set()).add(component.key)

    assets = sorted(
        (component.to_dict() for component in components.values()),
        key=lambda data: data["bom-ref"],
    )
    libraries = sorted(provides)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial.urn,
        "version": 1,
        "metadata": {
            "timestamp": timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cryptogrep",
                        "version": tool_version,
                    }
                ]
            },
        },
        "components": [
            {"type": "library", "bom-ref": _library_ref(name), "name": name}
            for name in libraries
        ]
        + assets,
        "dependencies": [
            {
                "ref": _library_ref(name),
                "provides": sorted(components[key].ref for key in provides[name]),
            }
            for name in libraries
        ],
    }


@dataclass
class _Component:
    """
    An asset component while the document is built. `key` identifies it:
    its name and properties, and the facts of the algorithm it refers to.
    """

    key: str
    asset: dict[str, Any]
    link: _Component | None
    functions: set[str] = field(default_factory=set)
    occurrences: list[dict[str, Any]] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)

    def occur(self, finding: Finding) -> None:
        """
        Adds the finding's location, once: several findings at one site
        can be uses of the same asset.
        """
        occurrence = {
            "location": str(finding.location),
            "line": finding.location.start_line,
            "symbol": f"{finding.module}.{finding.symbol}",
            "additionalContext": finding.text,
        }
        key = json.dumps(occurrence, sort_keys=True)
        if key not in self._seen:
            self._seen.add(key)
            self.occurrences.append(occurrence)

    @property
    def ref(self) -> str:
        """
        `<assetType>/<name>@<hash>`: readable, and the same for the same
        asset in every scan, though names are not unique (`AES` is a block
        cipher, an AEAD or a MAC).
        """
        digest = hashlib.sha256(self.key.encode()).hexdigest()[:8]
        properties = self.asset["cryptoProperties"]
        return f"{properties['assetType']}/{self.asset['name']}@{digest}"

    def to_dict(self) -> dict[str, Any]:
        cryptographic = copy.deepcopy(self.asset["cryptoProperties"])
        asset_type = cryptographic["assetType"]
        name = PROPERTIES[asset_type]
        properties = cryptographic[name]
        if self.functions and asset_type == "algorithm":
            # In the schema's order: before the security levels.
            levels = ("classicalSecurityLevel", "nistQuantumSecurityLevel")
            properties = cryptographic[name] = {
                **{k: v for k, v in properties.items() if k not in levels},
                "cryptoFunctions": sorted(self.functions),
                **{k: v for k, v in properties.items() if k in levels},
            }
        if self.link is not None:
            properties["relatedCryptographicAssets"] = [
                {"type": LINKS[asset_type], "ref": self.link.ref}
            ]
        data: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": self.ref,
            "name": self.asset["name"],
            "cryptoProperties": cryptographic,
        }
        if self.occurrences:
            data["evidence"] = {"occurrences": self.occurrences}
        return data


def _library_ref(name: str) -> str:
    return f"library/{name}"


def split(classification: Classification, registry: Registry) -> list[Classification]:
    """
    One classification per possible algorithm, so that the facts derived
    from the algorithm belong to that algorithm. Each keeps only the
    settings its algorithm takes, so that one it fixes shows, and the
    primitives of a set that its algorithm has: ECDSA of `ECDSA or RSA`
    has no padding.
    """
    if not isinstance(classification.algorithm, frozenset):
        return [classification]
    return [
        _only(classification, registry.algorithm(id))
        for id in sorted(classification.algorithm)
    ]


def _only(classification: Classification, algorithm: Algorithm) -> Classification:
    """`classification` for `algorithm` alone, one of the set it names."""
    primitive = classification.primitive
    if isinstance(primitive, frozenset):
        own = primitive & algorithm.primitives
        if own:
            primitive = next(iter(own)) if len(own) == 1 else own
    cleared = {
        name: None
        for name in PARAMETERS
        if getattr(classification, name) is not None
        and name not in algorithm.parameters
    }
    return dataclasses.replace(
        classification, algorithm=algorithm.id, primitive=primitive, **cleared
    )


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


def linked_algorithm(
    classification: Classification, registry: Registry
) -> Classification | None:
    """
    The algorithm of related material, or the signing algorithm of a
    certificate, as an algorithm with the facts of the key (algorithm, key
    length, curve, group and hash) and its primitive if the registry gives
    it only one, or None if it is not known or the classification is
    neither.
    """
    c = classification
    if c.asset_type not in ("related-crypto-material", "certificate"):
        return None
    if not isinstance(c.algorithm, str):
        return None
    primitives = registry.algorithm(c.algorithm).primitives
    return Classification(
        asset_type="algorithm",
        primitive=next(iter(primitives)) if len(primitives) == 1 else None,
        algorithm=c.algorithm,
        key_bits=c.key_bits,
        curve=c.curve,
        group=c.group,
        hash=c.hash,
    )


def _linked_facts(c: Classification, registry: Registry) -> tuple[object, ...]:
    """
    The facts of an algorithm that `linked_algorithm` keeps, given or fixed,
    with every fact that is unknown or not given alike, as the CBOM writes
    them: it leaves both out.
    """
    facts = (
        c.algorithm,
        *(
            c.given_or_fixed(name, registry)
            for name in ("key_bits", "curve", "group", "hash")
        ),
    )
    return tuple(
        UNKNOWN if fact is None or isinstance(fact, Unknown) else fact for fact in facts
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


def _enum(value: object, table: Mapping[str, str | None]) -> str | None:
    """
    The CycloneDX value of a fact whose CycloneDX field has `unknown`:
    unknown for an unknown fact or several values, None if absent or if
    `table` leaves the value out.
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
