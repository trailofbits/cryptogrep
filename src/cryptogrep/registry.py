"""
The algorithm registry: the algorithm families, their variants, the elliptic
curves and the named finite-field (Diffie-Hellman) groups that
classifications and policies refer to by ID, with the facts policies need.
The registry holds facts only (primitives, parameters, security strength,
quantum safety), never a verdict such as "deprecated": verdicts belong in
policies.

The registry ships with cryptogrep and is checked by the tests, so loading
it does not validate it again.
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DATA = Path(__file__).parent / "data"
ALGORITHMS = DATA / "algorithms.json"

# Comparable security strengths of IFC (RSA) and FFC (DSA, DH) keys by
# modulus length, from SP 800-57 Part 1 Rev. 5, Table 2. A length between two
# rows gets the strength of the shorter one (RSA-4096 provides 128 bits).
# Table 2 lists 1024 bits as "<= 80", so shorter moduli are given 80 as well:
# an upper bound, since NIST gives no figure below 1024.
MODULUS_STRENGTHS = ((15360, 256), (7680, 192), (3072, 128), (2048, 112))
WEAKEST_MODULUS_STRENGTH = 80

# Security strengths of Triple DES by effective key length (without parity
# bits): two-key 2TDEA and three-key 3TDEA, SP 800-57 Part 1 Rev. 5, Table 2.
TDEA_STRENGTHS = {112: 80, 168: 112}

# Bases of public-key algorithms that a quantum computer breaks, and of those
# it is not known to break. An algorithm on a classical basis is quantum-safe
# only when it combines it with a post-quantum one (X-Wing).
CLASSICAL_BASES = frozenset(
    {"elliptic-curve", "finite-field", "integer-factorization", "pairing"}
)
POST_QUANTUM_BASES = frozenset({"lattice", "hash-based", "code-based", "isogeny"})

# Facts a variant takes from its family when it does not set them.
_INHERITED = (
    "quantum_safe",
    "nist_quantum_level",
    "strength",
    "curve",
    "mode",
    "padding",
    "hash",
    "security_bits",
)


@dataclass(frozen=True)
class Algorithm:
    """
    A family or a variant, with the facts a variant inherits from its family
    filled in. `family` is the ID of the family, which is `id` itself for a
    family. `primitives` has several elements when the algorithm can be used
    in several ways (the AES family encrypts, wraps keys and computes MACs).
    `basis` has several elements in two cases with different meanings: when
    the family's variants differ, it means one of them (MQV runs over finite
    fields or elliptic curves, J-PAKE too, and the GOST family has symmetric
    and elliptic-curve algorithms); when the algorithm combines several, it
    means all of them together (the hybrids X-Wing, ECDH-MLKEM and
    Composite-ML-DSA). `nist_quantum_level` is the NIST post-quantum security category
    (0 for quantum-vulnerable algorithms), or None if it is not known.
    `cyclonedx` is the family's name in CycloneDX's list of algorithm
    families, or None if the list does not have it.
    """

    id: str
    family: str
    primitives: frozenset[str]
    basis: frozenset[str]
    quantum_safe: bool
    nist_quantum_level: int | None = None
    strength: str | None = None
    key_bits: int | frozenset[int] | None = None
    default_key_bits: int | None = None
    max_key_bits: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    hash: str | None = None
    security_bits: int | None = None
    # The parameters the algorithm takes and does not fix: "mode",
    # "padding", "key_bits", "curve", "group", "hash".
    parameters: frozenset[str] = frozenset()
    components: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    cyclonedx: str | None = None

    @property
    def fixed_key_bits(self) -> int | None:
        """The single required length, independent of any default."""
        return self.key_bits if isinstance(self.key_bits, int) else None

    def fixed(self, name: str) -> str | int | None:
        """Return only a fixed parameter, never a set of allowed lengths."""
        if name == "key_bits":
            return self.fixed_key_bits
        return getattr(self, name, None)

    @property
    def is_family(self) -> bool:
        return self.id == self.family


@dataclass(frozen=True)
class Curve:
    """
    An elliptic curve or a prime-order group built on one (ristretto255).
    `cyclonedx` is its name in CycloneDX's list of curves, or None if the
    list does not have it.
    """

    id: str
    security_bits: int
    key_bits: int
    field_bits: int
    basis: str  # "elliptic-curve" or "pairing"
    aliases: tuple[str, ...] = ()
    cyclonedx: str | None = None


@dataclass(frozen=True)
class Group:
    """A named finite-field Diffie-Hellman group, with its modulus length."""

    id: str
    key_bits: int
    aliases: tuple[str, ...] = ()

    @property
    def security_bits(self) -> int:
        return modulus_strength(self.key_bits)


def modulus_strength(key_bits: int) -> int:
    """The security strength of an RSA, DSA or DH modulus of `key_bits` bits."""
    for length, strength in MODULUS_STRENGTHS:
        if key_bits >= length:
            return strength
    return WEAKEST_MODULUS_STRENGTH


def normalise(name: str) -> str:
    """The form in which names are compared: `SHA-256` and `sha256` are equal."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Registry:
    def __init__(
        self,
        algorithms: Mapping[str, Algorithm],
        curves: Mapping[str, Curve],
        groups: Mapping[str, Group],
        used_by: Mapping[str, frozenset[str]],
    ) -> None:
        self._algorithms = dict(algorithms)
        self._curves = dict(curves)
        self._groups = dict(groups)
        self._used_by = dict(used_by)

    @staticmethod
    def load(path: Path = ALGORITHMS) -> Registry:
        return Registry.from_data(json.loads(path.read_bytes()))

    @staticmethod
    def from_data(data: Mapping[str, Any]) -> Registry:
        """Builds a registry from data in the format of `data/algorithms.json`."""
        algorithms: dict[str, Algorithm] = {}
        for family_id, family in data["families"].items():
            algorithms[family_id] = _algorithm(family_id, family_id, family, {})
            for variant_id, variant in family.get("variants", {}).items():
                algorithms[variant_id] = _algorithm(
                    variant_id, family_id, family, variant
                )
        curves = {
            id: Curve(
                id,
                entry["security_bits"],
                entry["key_bits"],
                entry["field_bits"],
                entry["basis"],
                tuple(entry.get("aliases", ())),
                entry.get("cyclonedx"),
            )
            for id, entry in data["curves"].items()
        }
        groups = {
            id: Group(id, entry["key_bits"], tuple(entry.get("aliases", ())))
            for id, entry in data["groups"].items()
        }
        used_by = {name: frozenset(ops) for name, ops in data["used_by"].items()}
        return Registry(algorithms, curves, groups, used_by)

    def __contains__(self, id: object) -> bool:
        return id in self._algorithms

    def algorithm(self, id: str) -> Algorithm:
        """Returns the algorithm with this ID. Raises `KeyError` if there is none."""
        return self._algorithms[id]

    def algorithms(self) -> list[Algorithm]:
        return list(self._algorithms.values())

    def curves(self) -> list[Curve]:
        return list(self._curves.values())

    def has_curve(self, id: str) -> bool:
        return id in self._curves

    def curve(self, id: str) -> Curve:
        """Returns the curve with this ID. Raises `KeyError` if there is none."""
        return self._curves[id]

    def find_curve(self, name: str) -> Curve | None:
        """Returns the curve with this ID or alias, compared normalised."""
        id = self.curve_names().get(normalise(name))
        return None if id is None else self._curves[id]

    def curve_names(self) -> dict[str, str]:
        """Every curve ID and alias, normalised, mapped to its curve ID."""
        return {
            normalise(name): curve.id
            for curve in self._curves.values()
            for name in (curve.id, *curve.aliases)
        }

    def groups(self) -> list[Group]:
        return list(self._groups.values())

    def has_group(self, id: str) -> bool:
        return id in self._groups

    def group(self, id: str) -> Group:
        """Returns the group with this ID. Raises `KeyError` if there is none."""
        return self._groups[id]

    def used_by(self, parameter: str) -> frozenset[str] | None:
        """
        The operations that use `parameter` (a hash is used to sign, not to
        generate a key), or None if every use does: the key length, curve
        and group belong to the key.
        """
        return self._used_by.get(parameter)

    def members(self, family: str) -> list[Algorithm]:
        """The family and its variants."""
        return [a for a in self._algorithms.values() if a.family == family]

    def mode_variant(self, id: str, mode: str) -> Algorithm | None:
        """
        The variant of algorithm `id`'s family that fixes `mode` and is not
        built from other algorithms (AES with `gcm` is AES-GCM, with `cbc`
        AES-CBC rather than AES-CBC-HMAC-SHA-1), or None if `id` fixes a
        mode itself or the family has no such variant.
        """
        if self._algorithms[id].mode is not None:
            return None
        family = self._algorithms[id].family
        found = [
            a
            for a in self.members(family)
            if a.mode == mode and not a.is_family and not a.components
        ]
        return found[0] if len(found) == 1 else None

    def curve_variant(self, id: str, curve: str) -> Algorithm | None:
        """
        The variant of algorithm `id`'s family that fixes `curve` and is not
        built from other algorithms (ECDH with Curve25519 is X25519), or
        None if `id` fixes a curve itself or the family has no such variant.
        Only a family whose variants each fix a curve has one: Schnorr also
        has EC-SDSA, for any curve, so its BIP-340 variant is more than
        Schnorr on secp256k1.
        """
        if self._algorithms[id].curve is not None:
            return None
        family = self._algorithms[id].family
        variants = [a for a in self.members(family) if not a.is_family]
        if any(a.curve is None for a in variants):
            return None
        found = [a for a in variants if a.curve == curve and not a.components]
        return found[0] if len(found) == 1 else None

    def curve_key_bits(self, curve: str, algorithm: Algorithm | None) -> int:
        """Return the scheme input length or the curve's scalar length."""
        if algorithm is not None and algorithm.is_family:
            # RFC 9180 section 7.1 uses the DHKEM key for the selected curve.
            family = "DHKEM" if algorithm.id == "HPKE" else algorithm.id
            variant = self.curve_variant(family, curve) if family in self else None
            if variant is not None and variant.fixed_key_bits is not None:
                return variant.fixed_key_bits
        return self._curves[curve].key_bits

    def security_bits(
        self,
        id: str,
        key_bits: int | None = None,
        curve: str | None = None,
        group: str | None = None,
    ) -> int | None:
        """
        Returns the classical security strength of algorithm `id` used with
        `key_bits`, `curve` or `group` (each defaulting to the algorithm's
        own), or None if the algorithm has no strength rule (hashes, MACs),
        the parameter it needs is not known, or `key_bits` is not a key length
        of the algorithm. `key_bits` is the effective key length, without
        parity bits. A group gives the modulus length. IDs of algorithms,
        curves and groups must exist (`KeyError` otherwise); aliases are
        resolved by `names()` and `find_curve()`, not here.
        """
        algorithm = self._algorithms[id]
        if key_bits is not None and not self.is_key_length(id, key_bits):
            return None
        if algorithm.security_bits is not None:
            return algorithm.security_bits
        if group is not None and key_bits is None:
            key_bits = self._groups[group].key_bits
        if key_bits is None:
            key_bits = algorithm.fixed_key_bits or algorithm.default_key_bits
        curve = curve if curve is not None else algorithm.curve
        return self._strength_from_parameters(algorithm, key_bits, curve)

    def _strength_from_parameters(
        self, algorithm: Algorithm, key_bits: int | None, curve: str | None
    ) -> int | None:
        if algorithm.strength == "tdea":
            return None if key_bits is None else TDEA_STRENGTHS.get(key_bits)
        if algorithm.strength == "symmetric":
            return key_bits
        if algorithm.strength == "double-length":
            return None if key_bits is None else key_bits // 2
        if algorithm.strength == "modulus" and key_bits is not None:
            return modulus_strength(key_bits)
        if algorithm.strength == "curve" and curve is not None:
            return self._curves[curve].security_bits
        return None

    def is_key_length(self, id: str, key_bits: int) -> bool:
        """Check a proposed length against the effective variant or family limits."""
        if key_bits <= 0:
            return False
        algorithm = self._algorithms[id]
        if isinstance(algorithm.key_bits, frozenset):
            return key_bits in algorithm.key_bits
        if algorithm.fixed_key_bits is not None:
            return key_bits == algorithm.fixed_key_bits
        return algorithm.max_key_bits is None or key_bits <= algorithm.max_key_bits

    def names(self) -> dict[str, str]:
        """Every algorithm ID and alias, normalised, mapped to its algorithm ID."""
        return {
            normalise(name): algorithm.id
            for algorithm in self._algorithms.values()
            for name in (algorithm.id, *algorithm.aliases)
        }


def _algorithm(
    id: str, family_id: str, family: Mapping[str, Any], variant: Mapping[str, Any]
) -> Algorithm:
    facts = {key: variant.get(key, family.get(key)) for key in _INHERITED}
    if not facts["quantum_safe"]:
        facts["nist_quantum_level"] = 0
    primitives = variant.get("primitive", family["primitives"])
    basis = variant.get("basis", family["basis"])
    entry = variant if id != family_id else family
    lengths = variant if "key_bits" in variant else family
    bits = lengths.get("key_bits")
    if isinstance(bits, list):
        bits = frozenset(bits)
    default = variant.get("default_key_bits", lengths.get("default_key_bits"))
    if default is not None and (not isinstance(bits, frozenset) or default not in bits):
        raise ValueError(
            f"'{id}': default_key_bits must be one of the permitted key_bits"
        )
    return Algorithm(
        id=id,
        family=family_id,
        primitives=frozenset(
            [primitives] if isinstance(primitives, str) else primitives
        ),
        basis=frozenset([basis] if isinstance(basis, str) else basis),
        default_key_bits=default,
        max_key_bits=lengths.get("max_key_bits"),
        components=tuple(entry.get("components", ())),
        aliases=tuple(entry.get("aliases", ())),
        cyclonedx=family.get("cyclonedx"),
        parameters=frozenset(
            name
            for name in variant.get("parameters", family.get("parameters", ()))
            if facts.get(name) is None
            and not (name == "key_bits" and isinstance(bits, int))
        ),
        key_bits=bits,
        **facts,
    )


@functools.cache
def default_registry() -> Registry:
    """The registry that ships with cryptogrep, loaded once."""
    return Registry.load()
