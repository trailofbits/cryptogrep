"""
What a catalog symbol is and does: its classification, the facts that follow
from it through the registry, and how findings show it (the algorithm,
operation and bits columns).

A fact is absent (None) when it does not apply, such as the curve of AES, and
`Unknown` when it applies but is not known. `primitive`, `algorithm` and
`operation` can also be a set of two or more values, meaning "one of these".
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, TypeAlias, TypeVar

from . import vocabulary
from .registry import Algorithm, Registry

UNCLASSIFIED = "unclassified"
NOT_AN_ASSET = "library"

# How protocols are named in the algorithm column.
PROTOCOL_NAMES = {
    "tls": "TLS",
    "ssh": "SSH",
    "ipsec": "IPsec",
    "ike": "IKE",
    "sstp": "SSTP",
    "wpa": "WPA",
    "dtls": "DTLS",
    "quic": "QUIC",
    "eap-aka": "EAP-AKA",
    "eap-aka-prime": "EAP-AKA'",
    "prins": "PRINS",
    "5g-aka": "5G-AKA",
    "openpgp": "OpenPGP",
    "cms": "CMS",
    "jose": "JOSE",
    "ocsp": "OCSP",
    "acme": "ACME",
}
SSL_VERSIONS = {"ssl2": "SSL 2.0", "ssl3": "SSL 3.0"}
NOT_ALGORITHMS = {
    "certificate": "certificate",
    "key-storage": "key storage",
    "encoding": "encoding",
    "utility": "utility",
}


class CatalogError(Exception):
    pass


@dataclass(frozen=True)
class Unknown:
    """A fact that applies but is not known, and why."""

    reason: str
    argument: int | None = None  # 1-based, for the selected-by-*argument reasons

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"unknown": self.reason}
        if self.argument is not None:
            data["argument"] = self.argument
        return data


Value = str | frozenset[str] | Unknown  # primitive, algorithm, operation
Single = str | Unknown  # the other text facts
T = TypeVar("T", bound=Hashable)
# A fact derived through the registry: a value, a set of two or more values
# (one per algorithm of a set), an Unknown, or None.
Derived: TypeAlias = T | frozenset[T] | Unknown | None

ALGORITHM_FACTS = ("primitive", "algorithm", "mode", "padding", "key_bits", "hash")
# Every algorithm with these primitives is symmetric and quantum-safe.
SYMMETRIC_PRIMITIVES = frozenset({"hash", "xof", "kdf", "mac", "rng", "password-hash"})


@dataclass(frozen=True)
class Classification:
    asset_type: str | None = None  # None only for {}: not a cryptographic asset
    primitive: Value | None = None
    algorithm: Value | None = None
    operation: Value | None = None
    mode: Single | None = None
    padding: Single | None = None
    key_bits: int | Unknown | None = None
    curve: Single | None = None
    group: Single | None = None
    hash: Single | None = None
    protocol: Single | None = None
    version: Single | None = None
    related_material: Single | None = None
    material_format: Single | None = None

    @staticmethod
    def from_data(data: Mapping[str, Any]) -> Classification:
        """
        Builds a classification from schema-valid data. `asset_type` defaults
        to `algorithm` when an algorithm fact is given; `note` is dropped.
        """
        facts: dict[str, Any] = {}
        for field in dataclasses.fields(Classification):
            if field.name in data:
                facts[field.name] = _fact(data[field.name])
        if "asset_type" not in facts and any(f in facts for f in ALGORITHM_FACTS):
            facts["asset_type"] = "algorithm"
        return Classification(**facts)

    def as_found(self) -> Classification:
        """
        The classification as a finding reports it: a fact selected by an
        argument is `not-captured-yet`, because cryptogrep does not read
        argument values yet.
        """
        changes = {
            field.name: Unknown("not-captured-yet", value.argument)
            for field in dataclasses.fields(self)
            if isinstance(value := getattr(self, field.name), Unknown)
            and value.reason == "selected-by-argument"
        }
        return dataclasses.replace(self, **changes)

    def family(self, registry: Registry) -> Derived[str]:
        return _over_algorithms(self.algorithm, lambda a: registry.algorithm(a).family)

    def basis(self, registry: Registry) -> Derived[str]:
        if self.algorithm is None or self._by_parameter():
            if isinstance(self.curve, str):
                return registry.curve(self.curve).basis
            if isinstance(self.group, str):
                return "finite-field"
            return None
        if self._symmetric_by_primitive():
            return "symmetric"
        return _over_algorithms(self.algorithm, lambda a: self._basis_of(registry, a))

    def _basis_of(self, registry: Registry, id: str) -> str | frozenset[str]:
        """
        A family used with one primitive has the basis of its variants with
        that primitive, when they agree: hashing with the GOST family is
        symmetric, although its signatures are on elliptic curves.
        """
        bases = self._of_variants(registry, id, lambda a: _single(a.basis))
        if isinstance(self.primitive, str) and len(bases) == 1:
            return bases.pop()
        return _single(registry.algorithm(id).basis)

    def quantum_safe(self, registry: Registry) -> Derived[bool]:
        if self.algorithm is None or self._by_parameter():
            # A classical curve or group without a post-quantum basis.
            if isinstance(self.curve, str) or isinstance(self.group, str):
                return False
            return None
        if self._symmetric_by_primitive():
            return True
        return _over_algorithms(
            self.algorithm, lambda a: self._quantum_safe_of(registry, a)
        )

    def _quantum_safe_of(self, registry: Registry, id: str) -> bool | frozenset[bool]:
        """
        A family used with some of its primitives is as quantum-safe as its
        variants with those primitives: hashing with the GOST family is
        quantum-safe, although its signatures are not. When they disagree,
        it is one of their values.
        """
        values = self._of_variants(registry, id, lambda a: a.quantum_safe)
        if not values:
            return registry.algorithm(id).quantum_safe
        return _single(frozenset(values))

    def _symmetric_by_primitive(self) -> bool:
        """
        Whether an unknown algorithm is symmetric because of its primitives:
        hashing, deriving keys or generating random numbers is symmetric
        whatever the algorithm. An `aead` is not: NaCl-box is on a curve.
        """
        primitives = (
            frozenset({self.primitive})
            if isinstance(self.primitive, str)
            else self.primitive
        )
        return (
            isinstance(self.algorithm, Unknown)
            and isinstance(primitives, frozenset)
            and primitives <= SYMMETRIC_PRIMITIVES
        )

    def _of_variants(
        self, registry: Registry, id: str, fact: Callable[[Algorithm], T]
    ) -> set[T]:
        """
        The values of `fact` for the variants of family `id` that have one of
        the classification's primitives, or every variant when the primitive
        is not known. Empty if `id` is not a family or has no such variants.
        """
        if not registry.algorithm(id).is_family:
            return set()
        primitives = (
            None
            if isinstance(self.primitive, Unknown | None)
            else {self.primitive}
            if isinstance(self.primitive, str)
            else self.primitive
        )
        return {
            fact(a)
            for a in registry.members(id)
            if not a.is_family
            and (primitives is None or not primitives.isdisjoint(a.primitives))
        }

    def security_bits(self, registry: Registry) -> Derived[int]:
        """
        The classical security strength: from the algorithm and its key
        length, curve or group; for keys, domain parameters and other related
        material, the same when they name their algorithm, else from their
        curve or group. Unknown when a parameter it needs is unknown or not
        given (a catalog that does not state a key length, or the parameter
        set of a family such as ML-DSA, means it is chosen at run time).
        None when nothing here has a strength (hashes, MACs, keys without an
        algorithm, curve or group).
        """
        if self.algorithm is None or self._by_parameter():
            if self.asset_type != "related-crypto-material":
                return None
            if isinstance(self.curve, str):
                return registry.curve(self.curve).security_bits
            if isinstance(self.group, str):
                return registry.group(self.group).security_bits
            return self.curve if self.curve is not None else self.group
        if isinstance(self.algorithm, Unknown):
            if isinstance(self.primitive, str) and not _keyed(registry, self.primitive):
                return None
            return self.algorithm
        return _over_algorithms(self.algorithm, lambda a: self._bits_of(registry, a))

    def _by_parameter(self) -> bool:
        """
        Whether related material with an unknown algorithm takes its strength
        and basis from its curve or group, as it does without an algorithm:
        every algorithm on a curve or group has that curve's or group's.
        """
        return (
            self.asset_type == "related-crypto-material"
            and isinstance(self.algorithm, Unknown)
            and isinstance(self.curve if self.curve is not None else self.group, str)
        )

    def _bits_of(self, registry: Registry, id: str) -> int | Unknown | None:
        algorithm = registry.algorithm(id)
        if algorithm.security_bits is not None:
            return algorithm.security_bits
        if algorithm.strength is None:
            # A family of parameter sets, such as ML-DSA, has its variant's
            # strength; without one, the variant is chosen at run time.
            strengths = self._of_variants(registry, id, lambda a: a.security_bits)
            if len(strengths) == 1 and None not in strengths:
                return strengths.pop()
            if strengths - {None}:
                return Unknown("runtime-value")
            return None
        key_bits = self.key_bits if isinstance(self.key_bits, int) else None
        curve = self.curve if isinstance(self.curve, str) else None
        group = self.group if isinstance(self.group, str) else None
        bits = registry.security_bits(id, key_bits, curve, group)
        if bits is not None:
            return bits
        needs = {
            "symmetric": [self.key_bits],
            "tdea": [self.key_bits],
            "modulus": [self.key_bits, self.group],
            "curve": [self.curve],
        }[algorithm.strength]
        return next(
            (fact for fact in needs if isinstance(fact, Unknown)),
            Unknown("runtime-value"),
        )

    def to_dict(self, registry: Registry) -> dict[str, Any]:
        """The classification and its derived facts as JSON-compatible data."""
        facts: dict[str, Any] = {
            "asset_type": self.asset_type,
            "primitive": self.primitive,
            "algorithm": self.algorithm,
            "family": self.family(registry),
            "operation": self.operation,
            "mode": self.mode,
            "padding": self.padding,
            "key_bits": self.key_bits,
            "curve": self.curve,
            "group": self.group,
            "hash": self.hash,
            "security_bits": self.security_bits(registry),
            "basis": self.basis(registry),
            "quantum_safe": self.quantum_safe(registry),
            "protocol": self.protocol,
            "version": self.version,
            "related_material": self.related_material,
            "material_format": self.material_format,
        }
        return {
            key: json_value(value) for key, value in facts.items() if value is not None
        }


@dataclass(frozen=True)
class Rules:
    """
    The classification rules of one module of a library. A symbol's
    classification is its exact entry, else the entry of the longest prefix
    it starts with, else the default. The most specific entry replaces the
    others; entries are not merged. An exact entry may give several
    classifications: each use of the symbol is a use of each of them (a TLS
    cipher suite uses its key exchange, cipher and hash).
    """

    default: Classification | None
    prefixes: dict[str, Classification]
    symbols: dict[str, tuple[Classification, ...]]

    @staticmethod
    def from_data(entry: Mapping[str, Any]) -> Rules:
        """Builds the rules from a schema-valid module entry."""
        default = entry.get("default")
        return Rules(
            default=None if default is None else Classification.from_data(default),
            prefixes={
                prefix: Classification.from_data(data)
                for prefix, data in entry.get("prefixes", {}).items()
            },
            symbols={
                symbol: tuple(map(Classification.from_data, _several(data)))
                for symbol, data in entry.get("symbols", {}).items()
            },
        )

    def resolve(self, symbol: str) -> tuple[Classification, ...]:
        """The classifications of `symbol`, none if no rule classifies it."""
        match self.rule_of(symbol):
            case ("symbol", name):
                return self.symbols[name]
            case ("prefix", prefix):
                return (self.prefixes[prefix],)
            case ("default", _) if self.default is not None:
                return (self.default,)
        return ()

    def rule_of(self, symbol: str) -> tuple[str, str] | None:
        """
        The rule that classifies `symbol`: `("symbol", name)`, `("prefix",
        prefix)` or `("default", "")`, or None if no rule does.
        """
        if symbol in self.symbols:
            return ("symbol", symbol)
        prefix = _longest_prefix(self.prefixes, symbol)
        if prefix is not None:
            return ("prefix", prefix)
        if self.default is not None:
            return ("default", "")
        return None


def _several(data: Mapping[str, Any] | list[Mapping[str, Any]]) -> list[Any]:
    """The classifications of an exact entry: one object, or a list of them."""
    return data if isinstance(data, list) else [data]


def _longest_prefix(prefixes: Iterable[str], symbol: str) -> str | None:
    matching = [prefix for prefix in prefixes if symbol.startswith(prefix)]
    return max(matching, key=len, default=None)


# The asset types a fact belongs to; the first is named in errors.
FACT_ASSET_TYPES = {
    **{fact: ("algorithm",) for fact in ALGORITHM_FACTS},
    "algorithm": ("algorithm", "related-crypto-material", "certificate"),
    "key_bits": ("algorithm", "related-crypto-material"),
    "curve": ("algorithm", "related-crypto-material"),
    "hash": ("algorithm", "related-crypto-material"),
    "group": ("algorithm", "related-crypto-material"),
    "material_format": ("related-crypto-material", "algorithm"),
    "protocol": ("protocol",),
    "version": ("protocol",),
    "related_material": ("related-crypto-material",),
}


def check_rules(
    entry: Mapping[str, Any],
    declared: frozenset[str],
    registry: Registry,
    source: str,
    module: str,
) -> None:
    """
    Checks a schema-valid module entry of a classification file against the
    symbols that the library's catalogs declare for the module and against
    the registry. Raises `CatalogError` with a message that starts with
    `source`.
    """
    where = f"modules.{module}"
    for symbol in entry.get("symbols", {}):
        if symbol not in declared:
            raise CatalogError(
                f"{source}: {where}.symbols.{symbol}: not a symbol of this module"
            )
    for prefix in entry.get("prefixes", {}):
        if not any(symbol.startswith(prefix) for symbol in declared):
            raise CatalogError(
                f"{source}: {where}.prefixes.{prefix}: matches no symbol of this module"
            )
    rules: list[tuple[str, Mapping[str, Any]]] = []
    if "default" in entry:
        rules.append((f"{where}.default", entry["default"]))
    for name, data in entry.get("prefixes", {}).items():
        rules.append((f"{where}.prefixes.{name}", data))
    for name, data in entry.get("symbols", {}).items():
        if isinstance(data, list):
            rules += [(f"{where}.symbols.{name}.{i}", d) for i, d in enumerate(data)]
        else:
            rules.append((f"{where}.symbols.{name}", data))
    for path, data in rules:
        _check_facts(data, registry, f"{source}: {path}")


def _check_facts(data: Mapping[str, Any], registry: Registry, where: str) -> None:
    asset_type = Classification.from_data(data).asset_type
    for fact, asset_types in FACT_ASSET_TYPES.items():
        if fact in data and asset_type not in asset_types:
            raise CatalogError(f"{where}: '{fact}' needs asset_type '{asset_types[0]}'")
    algorithms = _values(data.get("algorithm"))
    for id in algorithms:
        if id not in registry:
            raise CatalogError(f"{where}.algorithm: unknown algorithm '{id}'")
    key_bits = data.get("key_bits")
    if isinstance(key_bits, int):
        for id in algorithms:
            if not registry.is_key_length(id, key_bits):
                raise CatalogError(
                    f"{where}.key_bits: {key_bits} is not a key length of '{id}'"
                )
    for primitive in _values(data.get("primitive")):
        for id in algorithms:
            if primitive not in registry.algorithm(id).primitives:
                raise CatalogError(
                    f"{where}.primitive: '{primitive}' is not a primitive of '{id}'"
                )
    curve = data.get("curve")
    if isinstance(curve, str) and not registry.has_curve(curve):
        raise CatalogError(f"{where}.curve: unknown curve '{curve}'")
    group = data.get("group")
    if isinstance(group, str) and not registry.has_group(group):
        raise CatalogError(f"{where}.group: unknown group '{group}'")
    hash = data.get("hash")
    if isinstance(hash, str) and not (
        hash in registry and registry.algorithm(hash).primitives & {"hash", "xof"}
    ):
        raise CatalogError(f"{where}.hash: '{hash}' is not a hash function")
    protocol, version = data.get("protocol"), data.get("version")
    if isinstance(protocol, str) and isinstance(version, str):
        versions = vocabulary.PROTOCOL_VERSIONS.get(protocol, (version,))
        if version not in versions:
            raise CatalogError(
                f"{where}.version: '{version}' is not a version of '{protocol}'"
            )


def _values(value: object) -> list[str]:
    """The known values of a fact that may be a list or an unknown, sorted."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return sorted(value)
    return []


@dataclass(frozen=True)
class Columns:
    """
    How a finding is shown in text reports. A cell is empty when its fact
    does not apply or is unknown.
    """

    algorithm: str
    operation: str
    bits: str


def columns(classification: Classification | None, registry: Registry) -> Columns:
    if classification is None:
        return Columns(UNCLASSIFIED, "", "")
    operation = _show(classification.operation)
    if classification.asset_type is None:
        return Columns(NOT_AN_ASSET, operation, "")
    bits = ""
    if classification.asset_type in ("algorithm", "related-crypto-material"):
        bits = _show(classification.security_bits(registry))
    return Columns(_algorithm_column(classification, registry), operation, bits)


def _algorithm_column(c: Classification, registry: Registry) -> str:
    """The most specific thing known about what the finding uses."""
    match c.asset_type:
        case "algorithm":
            if isinstance(c.algorithm, str | frozenset):
                return _algorithm_names(c, c.algorithm, registry)
            return c.primitive if isinstance(c.primitive, str) else ""
        case "protocol":
            if not isinstance(c.protocol, str):
                return "protocol"
            name = PROTOCOL_NAMES[c.protocol]
            if not isinstance(c.version, str):
                return name
            return SSL_VERSIONS.get(c.version, f"{name} {c.version}")
        case "related-crypto-material":
            if not isinstance(c.related_material, str):
                return "crypto material"
            name = c.related_material.replace("-", " ")
            if isinstance(c.algorithm, str | frozenset):
                return f"{name} ({_algorithm_names(c, c.algorithm, registry)})"
            parameter = c.curve if isinstance(c.curve, str) else c.group
            if isinstance(parameter, str):
                return f"{name} ({parameter})"
            return name
        case asset_type:
            return NOT_ALGORITHMS[str(asset_type)]


def _algorithm_names(
    c: Classification, algorithm: str | frozenset[str], registry: Registry
) -> str:
    """The name of the algorithm, or of each of a set joined with `or`."""
    if isinstance(algorithm, str):
        return algorithm_name(c, algorithm, registry)
    return " or ".join(algorithm_name(c, id, registry) for id in sorted(algorithm))


def algorithm_name(c: Classification, id: str, registry: Registry) -> str:
    """
    The registry ID with the parameters the classification adds and the ID
    does not fix, in CycloneDX's order: `AES-GCM` with 256-bit keys is
    `AES-256-GCM`, `ECDSA` on P-256 with SHA-256 is `ECDSA-P-256-SHA-256`.
    """
    algorithm = registry.algorithm(id)
    name = id
    if isinstance(c.key_bits, int) and algorithm.key_bits is None:
        if algorithm.strength in ("symmetric", "tdea") and id.startswith(
            algorithm.family
        ):
            name = f"{algorithm.family}-{c.key_bits}{id[len(algorithm.family) :]}"
        elif algorithm.strength == "modulus":
            name = f"{name}-{c.key_bits}"
    if isinstance(c.mode, str) and algorithm.mode is None:
        name = f"{name}-{c.mode.upper()}"
    if algorithm.curve is None and algorithm.strength in ("curve", "modulus"):
        parameter = c.curve if algorithm.strength == "curve" else c.group
        if isinstance(parameter, str):
            name = f"{name}-{parameter}"
    if isinstance(c.hash, str) and algorithm.hash is None:
        name = f"{name}-{c.hash}"
    return name


def _show(value: Value | Derived[int]) -> str:
    if value is None or isinstance(value, Unknown):
        return ""
    if isinstance(value, frozenset):
        return " or ".join(str(v) for v in sorted(value))
    return str(value)


def _keyed(registry: Registry, primitive: str) -> bool:
    """Whether some algorithm with this primitive has a security strength."""
    return any(
        primitive in a.primitives
        and (a.strength is not None or a.security_bits is not None)
        for a in registry.algorithms()
    )


def _over_algorithms(
    algorithm: Value | None, fact: Callable[[str], Derived[T]]
) -> Derived[T]:
    """
    A derived fact of one algorithm, or of a set of them: the common value,
    or the set of values. An unknown algorithm makes the fact unknown too.
    """
    if algorithm is None or isinstance(algorithm, Unknown):
        return algorithm
    if isinstance(algorithm, str):
        return fact(algorithm)
    known: list[T | frozenset[T]] = []
    for value in map(fact, sorted(algorithm)):
        if isinstance(value, Unknown):
            return value
        if value is not None:
            known.append(value)
    if not known:
        return None
    return _single(frozenset(_flatten(known)))


def _flatten(values: Iterable[T | frozenset[T]]) -> Iterator[T]:
    for value in values:
        if isinstance(value, frozenset):
            yield from value
        else:
            yield value


def _single(values: frozenset[T]) -> T | frozenset[T]:
    return next(iter(values)) if len(values) == 1 else values


def _fact(value: object) -> object:
    if isinstance(value, dict):
        return Unknown(value["unknown"], value.get("argument"))
    if isinstance(value, list):
        return frozenset(value)
    return value


def json_value(value: object) -> object:
    """A fact as JSON-compatible data."""
    if isinstance(value, Unknown):
        return value.to_dict()
    if isinstance(value, frozenset):
        # Numbers sort numerically, before strings.
        return sorted(value, key=lambda v: (isinstance(v, str), v))
    return value
