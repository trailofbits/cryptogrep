"""
The algorithm registry: the algorithm families, their variants and the
elliptic curves that classifications and policies refer to by ID, with the
facts policies need. The registry holds facts only (primitives, parameters,
security strength, quantum safety), never a verdict such as "deprecated":
verdicts belong in policies.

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
# modulus length, from SP 800-57 Part 1 Rev. 5, Table 2. Shorter moduli
# provide at most 80 bits, so they are given 80.
MODULUS_STRENGTHS = ((15360, 256), (7680, 192), (3072, 128), (2048, 112))
WEAKEST_MODULUS_STRENGTH = 80

# Facts a variant takes from its family when it does not set them.
_INHERITED = (
    "quantum_safe",
    "strength",
    "key_bits",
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
    """

    id: str
    family: str
    primitives: frozenset[str]
    quantum_safe: bool
    strength: str | None = None
    key_bits: int | None = None
    key_sizes: tuple[int, ...] = ()
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    hash: str | None = None
    security_bits: int | None = None
    components: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()

    @property
    def is_family(self) -> bool:
        return self.id == self.family

    @property
    def elliptic_curve(self) -> bool:
        """Whether the algorithm's strength depends on an elliptic curve."""
        return self.strength == "curve"


@dataclass(frozen=True)
class Curve:
    id: str
    security_bits: int
    aliases: tuple[str, ...] = ()


def normalise(name: str) -> str:
    """The form in which names are compared: `SHA-256` and `sha256` are equal."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Registry:
    def __init__(
        self, algorithms: Mapping[str, Algorithm], curves: Mapping[str, Curve]
    ) -> None:
        self._algorithms = dict(algorithms)
        self._curves = dict(curves)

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
            id: Curve(id, entry["security_bits"], tuple(entry.get("aliases", ())))
            for id, entry in data["curves"].items()
        }
        return Registry(algorithms, curves)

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

    def members(self, family: str) -> list[Algorithm]:
        """The family and its variants."""
        return [a for a in self._algorithms.values() if a.family == family]

    def security_bits(
        self, id: str, key_bits: int | None = None, curve: str | None = None
    ) -> int | None:
        """
        Returns the classical security strength of algorithm `id` used with
        `key_bits` or `curve` (each defaulting to the algorithm's own), or
        None if the algorithm has no strength rule (hashes, MACs) or the
        parameter it needs is not known.
        """
        algorithm = self._algorithms[id]
        if algorithm.security_bits is not None:
            return algorithm.security_bits
        key_bits = key_bits if key_bits is not None else algorithm.key_bits
        curve = curve if curve is not None else algorithm.curve
        if algorithm.strength == "symmetric":
            return key_bits
        if algorithm.strength == "modulus" and key_bits is not None:
            for length, strength in MODULUS_STRENGTHS:
                if key_bits >= length:
                    return strength
            return WEAKEST_MODULUS_STRENGTH
        if algorithm.strength == "curve" and curve is not None:
            return self._curves[curve].security_bits
        return None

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
    primitives = (
        [variant["primitive"]] if "primitive" in variant else family["primitives"]
    )
    entry = variant if id != family_id else family
    return Algorithm(
        id=id,
        family=family_id,
        primitives=frozenset(primitives),
        key_sizes=tuple(family.get("key_sizes", ())) if id == family_id else (),
        components=tuple(entry.get("components", ())),
        aliases=tuple(entry.get("aliases", ())),
        **facts,
    )


@functools.cache
def default_registry() -> Registry:
    """The registry that ships with cryptogrep, loaded once."""
    return Registry.load()
