"""
What a catalog symbol is and does: its classification, the facts that follow
from it through the registry, and how findings show it.

A fact is absent (None) when it does not apply, such as the curve of AES, and
`Unknown` when it applies but is not known. `primitive`, `algorithm` and
`operation` can also be a set of two or more values, meaning "one of these".
"""

from __future__ import annotations

import bisect
import dataclasses
from collections.abc import (
    Callable,
    Collection,
    Hashable,
    Iterable,
    Iterator,
    Mapping,
)
from dataclasses import dataclass
from typing import Any, TypeAlias, TypeVar

from . import vocabulary
from .registry import CLASSICAL_BASES, POST_QUANTUM_BASES, Algorithm, Registry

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
# How the type column names primitives, related material and asset types.
PRIMITIVE_NAMES = {
    "rng": "RNG",
    "hash": "hash",
    "xof": "XOF",
    "mac": "MAC",
    "block-cipher": "block cipher",
    "stream-cipher": "stream cipher",
    "aead": "AEAD",
    "public-key-encryption": "public-key encryption",
    "signature": "signature",
    "key-agreement": "key agreement",
    "kem": "KEM",
    "kdf": "KDF",
    "password-hash": "password hash",
    "key-wrap": "key wrap",
    "non-cryptographic-hash": "non-cryptographic hash",
    "secret-sharing": "secret sharing",
    "oprf": "OPRF",
    "anonymous-credential": "anonymous credential",
}
MATERIAL_NAMES = {
    "private-key": "private key",
    "public-key": "public key",
    "secret-key": "secret key",
    "key": "key",
    "ciphertext": "ciphertext",
    "signature": "signature value",
    "digest": "digest",
    "initialization-vector": "IV",
    "nonce": "nonce",
    "seed": "seed",
    "salt": "salt",
    "shared-secret": "shared secret",
    "tag": "tag",
    "additional-data": "additional data",
    "password": "password",
    "credential": "credential",
    "token": "token",
    "certificate-signing-request": "CSR",
    "certificate-revocation-list": "CRL",
    "key-pair": "key pair",
    "domain-parameters": "domain parameters",
}
ASSET_TYPE_NAMES = {
    "certificate": "certificate",
    "protocol": "protocol",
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
    # 1-based, for the selected-by-*argument reasons: a position, or several
    # when overloads pass the value at different ones.
    argument: int | tuple[int, ...] | None = None

    @property
    def positions(self) -> tuple[int, ...]:
        """The positions of `argument`."""
        if self.argument is None:
            return ()
        if isinstance(self.argument, int):
            return (self.argument,)
        return self.argument

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"unknown": self.reason}
        if isinstance(self.argument, tuple):
            data["argument"] = list(self.argument)
        elif self.argument is not None:
            data["argument"] = self.argument
        return data


Value = str | frozenset[str] | Unknown  # primitive, algorithm, operation
Single = str | Unknown  # the other text facts
T = TypeVar("T", bound=Hashable)
# A fact derived through the registry: a value, a set of two or more values
# (one per algorithm of a set), an Unknown, or None.
Derived: TypeAlias = T | frozenset[T] | Unknown | None

# The facts an algorithm can fix (X25519's curve, AES-GCM's mode).
FIXED = ("mode", "padding", "key_bits", "curve", "hash")
# A setting that the use takes but its classification does not state.
NOT_STATED = Unknown("not-stated")
# The facts the registry lists as an algorithm's parameters.
PARAMETERS = ("mode", "padding", "key_bits", "curve", "group", "hash")
ALGORITHM_FACTS = ("primitive", "algorithm", "mode", "padding", "key_bits", "hash")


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
    # Stated where the algorithm is unknown but the library uses only
    # symmetric algorithms for the use (OpenSSL's RAND).
    basis: Single | None = None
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
        facts: dict[str, Any] = {
            name: _fact(value) for name, value in data.items() if name in _FIELDS
        }
        if "asset_type" not in facts and not facts.keys().isdisjoint(ALGORITHM_FACTS):
            facts["asset_type"] = "algorithm"
        return Classification(**facts)

    def family(self, registry: Registry) -> Derived[str]:
        return _over_algorithms(self.algorithm, lambda a: registry.algorithm(a).family)

    def resolved_basis(self, registry: Registry) -> Derived[str]:
        """
        The basis of the algorithm, or the one stated for an unknown
        algorithm; of a curve or group when there is no algorithm.
        """
        if self.algorithm is None or self._by_parameter():
            if isinstance(self.curve, str):
                return registry.curve(self.curve).basis
            if isinstance(self.group, str):
                return "finite-field"
            return None
        if isinstance(self.algorithm, Unknown) and isinstance(self.basis, str):
            return self.basis
        return _over_algorithms(
            self.algorithm, lambda a: _single(registry.algorithm(a).basis)
        )

    def quantum_safe(self, registry: Registry) -> Derived[bool]:
        if self.algorithm is None or self._by_parameter():
            # A classical curve or group without a post-quantum basis.
            if isinstance(self.curve, str) or isinstance(self.group, str):
                return False
            return None
        if isinstance(self.algorithm, Unknown) and self.basis == "symmetric":
            return True
        return _over_algorithms(
            self.algorithm, lambda a: self._quantum_safe_of(registry, a)
        )

    def _quantum_safe_of(self, registry: Registry, id: str) -> bool | frozenset[bool]:
        """
        A family whose variants differ in quantum safety (GOST) is one of
        them; catalogs name the variant.
        """
        algorithm = registry.algorithm(id)
        values = {a.quantum_safe for a in registry.members(id) if not a.is_family}
        if not algorithm.is_family or not values:
            return algorithm.quantum_safe
        return _single(frozenset(values))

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
        The classical security strength: from the algorithm and its key length,
        curve or group; for keys, domain parameters and other related material,
        the same when they name their algorithm, else from their curve or group;
        a secret key without an algorithm has its length. Unknown when a
        parameter it needs is unknown or not given (a catalog that does not
        state a key length, or the parameter set of a family such as ML-DSA,
        means it is chosen at run time). None when nothing here has a strength
        (hashes, MACs, keys without an algorithm, curve or group).
        """
        if self.algorithm is None or self._by_parameter():
            if self.asset_type != "related-crypto-material":
                return None
            if self.algorithm is None and self.related_material == "secret-key":
                # A symmetric key that any cipher or MAC may use is as
                # strong as it is long.
                return self.key_bits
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
        if (
            isinstance(self.key_bits, Unknown)
            and algorithm.default_key_bits is not None
        ):
            return self.key_bits
        key_bits = self.key_bits if isinstance(self.key_bits, int) else None
        curve = self.curve if isinstance(self.curve, str) else None
        group = self.group if isinstance(self.group, str) else None
        bits = registry.security_bits(id, key_bits, curve, group)
        if bits is not None:
            return bits
        needs = {
            "symmetric": [self.key_bits],
            "double-length": [self.key_bits],
            "tdea": [self.key_bits],
            "modulus": [self.key_bits, self.group],
            "curve": [self.curve],
        }[algorithm.strength]
        return next((fact for fact in needs if isinstance(fact, Unknown)), NOT_STATED)

    def given_or_fixed(
        self, name: str, registry: Registry
    ) -> str | int | Unknown | frozenset[str | int | None] | None:
        """
        The value of fact `name`: the classification's, else for `mode`,
        `padding`, `key_bits`, `curve` and `hash` the one its algorithm
        fixes (X25519's curve), or of a set of algorithms each one's.
        """
        value = getattr(self, name)
        if value is not None or name not in FIXED:
            return value
        if isinstance(self.algorithm, str):
            return registry.algorithm(self.algorithm).fixed(name)
        if isinstance(self.algorithm, frozenset):
            values: frozenset[str | int | None] = frozenset(
                registry.algorithm(a).fixed(name) for a in self.algorithm
            )
            if values == {None}:
                return None
            return _single(values)
        return None

    def for_algorithm(self, algorithm: Algorithm) -> Classification:
        """Keep the parameters and primitives of one algorithm alternative."""
        primitive = self.primitive
        if isinstance(primitive, frozenset):
            own = primitive & algorithm.primitives
            if own:
                primitive = next(iter(own)) if len(own) == 1 else own
        cleared = {
            name: None
            for name in PARAMETERS
            if getattr(self, name) is not None and name not in algorithm.parameters
        }
        return dataclasses.replace(
            self, algorithm=algorithm.id, primitive=primitive, **cleared
        )

    def key_lengths(self, registry: Registry) -> Derived[int | None]:
        """Resolve whole-key lengths for policy evaluation, one per alternative."""
        if isinstance(self.algorithm, str):
            return self._key_length(registry, registry.algorithm(self.algorithm))
        if not isinstance(self.algorithm, frozenset):
            return self._key_length(registry, None)
        sizes: set[int | None] = set()
        unknown = None
        for id in sorted(self.algorithm):
            algorithm = registry.algorithm(id)
            size = self.for_algorithm(algorithm)._key_length(registry, algorithm)
            if isinstance(size, Unknown):
                # A stated reason takes precedence over a missing parameter.
                if unknown is None or unknown == NOT_STATED:
                    unknown = size
            else:
                sizes.add(size)
        return unknown if unknown is not None else _single(frozenset(sizes))

    def _key_length(
        self, registry: Registry, algorithm: Algorithm | None
    ) -> int | Unknown | None:
        if isinstance(self.key_bits, Unknown):
            return self.key_bits
        if isinstance(self.curve, str) and isinstance(self.group, str):
            return Unknown("runtime-value")
        if algorithm is not None and algorithm.curve is not None:
            if isinstance(self.curve, str) and self.curve != algorithm.curve:
                return Unknown("runtime-value")
        size = self._registry_length(registry, algorithm)
        if self.key_bits is None:
            return size
        if algorithm is not None and not registry.is_key_length(
            algorithm.id, self.key_bits
        ):
            return Unknown("runtime-value")
        if isinstance(size, int) and size != self.key_bits:
            return Unknown("runtime-value")
        return self.key_bits

    def _registry_length(
        self, registry: Registry, algorithm: Algorithm | None
    ) -> int | Unknown | None:
        if algorithm is None:
            return self._parameter_length(registry, None)
        if algorithm.fixed_key_bits is not None:
            return algorithm.fixed_key_bits
        parameter = self._parameter_length(registry, algorithm)
        if parameter is not None:
            return parameter
        if self.key_bits is None and algorithm.default_key_bits is not None:
            return algorithm.default_key_bits
        return NOT_STATED if "key_bits" in algorithm.parameters else None

    def _parameter_length(
        self, registry: Registry, algorithm: Algorithm | None
    ) -> int | Unknown | None:
        """A curve or group determines the length only for keys that use it."""
        if algorithm is not None:
            # A hybrid's curve describes only one component of the key.
            if (
                algorithm.basis & POST_QUANTUM_BASES
                and algorithm.basis & CLASSICAL_BASES
            ):
                return None
            if algorithm.curve is not None:
                return registry.curve(algorithm.curve).key_bits
        takes_curve = algorithm is None or "curve" in algorithm.parameters
        takes_group = algorithm is None or "group" in algorithm.parameters
        if takes_curve and isinstance(self.curve, str):
            return registry.curve_key_bits(self.curve, algorithm)
        if takes_group and isinstance(self.group, str):
            return registry.group(self.group).key_bits
        if takes_curve and isinstance(self.curve, Unknown):
            return self.curve
        if takes_group and isinstance(self.group, Unknown):
            return self.group
        return NOT_STATED if algorithm is not None and takes_curve else None

    def setting(
        self, name: str, registry: Registry
    ) -> str | int | Unknown | frozenset[str | int | None] | None:
        """
        The value of fact `name` as `given_or_fixed` gives it, except that a
        setting (`PARAMETERS`) that the use takes and the classification
        does not state is unknown: an RSA signature whose hash is not named.
        """
        if name == "key_bits":
            lengths = self.key_lengths(registry)
            return (
                Unknown("runtime-value") if isinstance(lengths, frozenset) else lengths
            )
        value = self.given_or_fixed(name, registry)
        if name not in PARAMETERS or getattr(self, name) is not None:
            return value
        return NOT_STATED if self._takes(name, registry) else value

    def _takes(self, name: str, registry: Registry) -> bool:
        """
        Whether the use takes setting `name` without fixing it: its
        operation uses the setting (a hash is used to sign, not to generate
        a key; a use without an operation uses only the key's settings), and
        its algorithm, or one of a set, takes it. A known curve or group
        fixes the key length and excludes the other. The registry cannot say
        what an unknown algorithm takes.
        """
        if (name, isinstance(self.group, str), isinstance(self.curve, str)) in (
            ("curve", True, False),
            ("group", False, True),
        ):
            return False
        operations = registry.used_by(name)
        if operations is not None and not (
            isinstance(self.operation, Unknown)
            or bool(_values_of(self.operation) & operations)
        ):
            return False
        return any(
            self._algorithm_takes(registry, id, name)
            for id in _values_of(self.algorithm)
        )

    def _algorithm_takes(self, registry: Registry, id: str, name: str) -> bool:
        """
        Whether algorithm `id` takes setting `name`. A family takes it only
        if, for each value the classification states that some of its
        variants fix, one of those variants takes or fixes it: AES with the
        mode GCM is AES-GCM, which takes no padding, and EdDSA with the hash
        SHA-512 is Ed25519, which has a curve.
        """
        algorithm = registry.algorithm(id)
        if name not in algorithm.parameters:
            return False
        if not algorithm.is_family:
            return True
        for fact in FIXED:
            stated = getattr(self, fact)
            if fact == name or not isinstance(stated, str | int):
                continue
            variants = [
                v
                for v in registry.members(id)
                if not v.is_family and v.fixed(fact) == stated
            ]
            if variants and not any(
                name in v.parameters or v.fixed(name) is not None for v in variants
            ):
                return False
        return True

    def to_dict(self, registry: Registry) -> dict[str, Any]:
        """The classification and its derived facts as JSON-compatible data."""
        facts: dict[str, Any] = {
            "asset_type": self.asset_type,
            "primitive": self.primitive,
            "algorithm": self.algorithm,
            "family": self.family(registry),
            "operation": self.operation,
            "mode": self.setting("mode", registry),
            "padding": self.setting("padding", registry),
            "key_bits": self.setting("key_bits", registry),
            "curve": self.setting("curve", registry),
            "group": self.setting("group", registry),
            "hash": self.setting("hash", registry),
            "security_bits": self.security_bits(registry),
            "basis": self.resolved_basis(registry),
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
class Facts:
    """Facts that an argument value gives, by `Classification` field name."""

    facts: tuple[tuple[str, object], ...]

    @staticmethod
    def from_data(data: Mapping[str, Any]) -> Facts:
        return Facts(
            tuple(
                (name, _fact(value)) for name, value in data.items() if name != "note"
            )
        )


# What an argument value means: facts that fill those the argument selects,
# or classifications that replace the site's (each one a use).
Outcome = Facts | tuple[Classification, ...]


@dataclass(frozen=True)
class ValueTable:
    """
    How an argument's value selects facts: string literals, integer
    literals and constants of the library mapped to outcomes, or integer
    literals read as key lengths (`key_bits_unit` bits per unit). With
    `case_insensitive`, strings are compared after `str.casefold()`; with
    `separator`, a string is a list of names, each looked up, which are each
    a use (`merge` false) or together one (`merge` true); with `parts`, a
    list of any other number of names selects nothing. A string listed
    in `whole` is looked up as a whole before it is split: names whose parts
    do not add up to their meaning. `properties` are the rules for the
    properties of an object argument, by name, whose results together fill
    the facts; `items` is the rule for each element of an array argument,
    each element that it finds a use of its own. `flags` is the rule for
    each flag of a set of flags (an array, or a single value), whose
    results together fill the facts. `algorithms` maps the agreed algorithm
    of another site to facts before its remaining parameters carry over.
    `library_if_null` leaves only the library match for an explicit null.
    """

    strings: Mapping[str, Outcome]
    integers: Mapping[int, Outcome]
    constants: Mapping[str, Outcome]
    algorithms: Mapping[str, Facts] = dataclasses.field(default_factory=dict)
    key_bits_unit: int | None = None
    case_insensitive: bool = False
    separator: str | None = None
    merge: bool = False
    parts: frozenset[int] | None = None
    whole: Mapping[str, Outcome] = dataclasses.field(default_factory=dict)
    properties: Mapping[str, Rule] = dataclasses.field(default_factory=dict)
    items: Rule | None = None
    flags: Rule | None = None
    library_if_null: bool = False

    @staticmethod
    def from_data(
        data: Mapping[str, Any], tables: Mapping[str, ValueTable] | None = None
    ) -> ValueTable:
        """
        Builds a table from a schema-valid value table, whose property and
        item rules may name the `tables` of its file (looked up when used,
        since a table may name itself).
        """
        tables = {} if tables is None else tables
        insensitive = data.get("case") == "insensitive"
        integer = data.get("integer")
        unit = None
        if integer is not None:
            unit = 8 if isinstance(integer, dict) and integer["unit"] == "bytes" else 1
        split = data.get("split")
        items = data.get("items")
        flags = data.get("flags")
        return ValueTable(
            strings={
                key.casefold() if insensitive else key: _outcome(value)
                for key, value in data.get("strings", {}).items()
            },
            integers={
                int(key): _outcome(value)
                for key, value in data.get("integers", {}).items()
            },
            constants={
                key: _outcome(value) for key, value in data.get("constants", {}).items()
            },
            algorithms={
                key: Facts.from_data(value)
                for key, value in data.get("algorithms", {}).items()
            },
            key_bits_unit=unit,
            case_insensitive=insensitive,
            separator=None if split is None else split["separator"],
            merge=split is not None and split["join"] == "merge",
            parts=None
            if split is None or "parts" not in split
            else frozenset(split["parts"]),
            whole={
                key.casefold() if insensitive else key: _outcome(value)
                for key, value in data.get("whole", {}).items()
            },
            properties={
                name: _rule(rule, tables)
                for name, rule in data.get("properties", {}).items()
            },
            items=None if items is None else _rule(items, tables),
            flags=None if flags is None else _rule(flags, tables),
            library_if_null=data.get("if_null") == "library",
        )

    def string(self, text: str) -> Outcome | None:
        """The outcome of one name, not split."""
        return self.strings.get(text.casefold() if self.case_insensitive else text)

    def whole_string(self, text: str) -> Outcome | None:
        """The outcome of a string as a whole, before it is split."""
        return self.whole.get(text.casefold() if self.case_insensitive else text)


@dataclass(frozen=True)
class TableName:
    """A rule that names a table of its file, which is looked up when used."""

    name: str
    tables: Mapping[str, ValueTable] = dataclasses.field(compare=False, repr=False)

    @property
    def table(self) -> ValueTable:
        return self.tables[self.name]


# A rule for a property or an element: a table, or the name of one.
Rule: TypeAlias = "ValueTable | TableName"


def rule_table(rule: Rule) -> ValueTable:
    """The table a rule is or names."""
    return rule.table if isinstance(rule, TableName) else rule


def _rule(data: Mapping[str, Any], tables: Mapping[str, ValueTable]) -> Rule:
    if "table" in data:
        return TableName(data["table"], tables)
    return ValueTable.from_data(data, tables)


def value_tables(
    data: Mapping[str, Any], registry: Registry, source: str
) -> dict[str, ValueTable]:
    """The value tables of a schema-valid classification file, by name."""
    tables: dict[str, ValueTable] = {}
    for name, table in data.get("tables", {}).items():
        _check_algorithm_table(table, registry, f"{source}: tables.{name}")
        tables[name] = ValueTable.from_data(table, tables)
    return tables


# The argument rules of a classification, by 1-based position.
ArgumentRules = Mapping[int, ValueTable]


# The facts of a classification.
_FIELDS = frozenset(f.name for f in dataclasses.fields(Classification))


def _outcome(data: Mapping[str, Any] | list[Mapping[str, Any]]) -> Outcome:
    if isinstance(data, list):
        return tuple(map(Classification.from_data, data))
    return Facts.from_data(data)


def argument_rules(
    data: Mapping[str, Any], tables: Mapping[str, ValueTable]
) -> ArgumentRules:
    """The argument rules of schema-valid classification data."""
    return {
        int(position): tables[rule["table"]]
        if "table" in rule
        else ValueTable.from_data(rule, tables)
        for position, rule in data.get("arguments", {}).items()
    }


V = TypeVar("V")


class Converted(Mapping[str, V]):
    """
    A mapping whose values are made from its raw data when first read:
    loading a library's rules builds only the classifications a scan uses.
    """

    def __init__(self, raw: Mapping[str, Any], convert: Callable[[Any], V]) -> None:
        self._raw = raw
        self._convert = convert
        self._made: dict[str, V] = {}

    def __getitem__(self, key: str) -> V:
        made = self._made.get(key)
        if made is None:
            made = self._made[key] = self._convert(self._raw[key])
        return made

    def __iter__(self) -> Iterator[str]:
        return iter(self._raw)

    def __len__(self) -> int:
        return len(self._raw)

    def __contains__(self, key: object) -> bool:
        return key in self._raw

    def __or__(self, other: Converted[V]) -> Converted[V]:
        """The entries of both, `other`'s for a key in both."""
        merged = Converted({**self._raw, **other._raw}, self._convert)
        merged._made = {
            **{k: v for k, v in self._made.items() if k not in other._raw},
            **other._made,
        }
        return merged


def _classifications(
    data: Mapping[str, Any] | list[Mapping[str, Any]],
) -> tuple[Classification, ...]:
    """The classifications of an exact entry."""
    return tuple(map(Classification.from_data, _several(data)))


@dataclass(frozen=True)
class Rules:
    """
    The classification rules of one module of a library. A symbol's
    classification is its exact entry, else the entry of the longest prefix
    it starts with, else the default. The most specific entry replaces the
    others; entries are not merged. An exact entry may give several
    classifications: each use of the symbol is a use of each of them (a TLS
    cipher suite uses its key exchange, cipher and hash). Each
    classification may come with argument rules (`arguments`, by the rule
    as `rule_of` names it).
    """

    default: Classification | None
    prefixes: Converted[Classification]
    symbols: Converted[tuple[Classification, ...]]
    arguments: dict[tuple[str, str], tuple[ArgumentRules, ...]] = dataclasses.field(
        default_factory=dict
    )

    @staticmethod
    def from_data(
        entry: Mapping[str, Any], tables: Mapping[str, ValueTable] | None = None
    ) -> Rules:
        """
        Builds the rules from a schema-valid module entry, whose argument
        rules may name the `tables` of its file.
        """
        tables = tables or {}
        default = entry.get("default")
        arguments: dict[tuple[str, str], tuple[ArgumentRules, ...]] = {}
        for key, several in _entry_rules(entry):
            if any("arguments" in data for data in several):
                arguments[key] = tuple(argument_rules(d, tables) for d in several)
        return Rules(
            default=None if default is None else Classification.from_data(default),
            prefixes=Converted(entry.get("prefixes", {}), Classification.from_data),
            symbols=Converted(entry.get("symbols", {}), _classifications),
            arguments=arguments,
        )

    def arguments_of(self, symbol: str) -> tuple[ArgumentRules, ...]:
        """The argument rules of each of `symbol`'s classifications, in order."""
        rule = self.rule_of(symbol)
        count = len(self.resolve(symbol))
        if rule is None or rule not in self.arguments:
            return ({},) * count
        return self.arguments[rule]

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


def _entry_rules(
    entry: Mapping[str, Any],
) -> Iterator[tuple[tuple[str, str], list[Mapping[str, Any]]]]:
    """The rules of a module entry as `rule_of` names them, with their data."""
    if "default" in entry:
        yield ("default", ""), [entry["default"]]
    for prefix, data in entry.get("prefixes", {}).items():
        yield ("prefix", prefix), [data]
    for symbol, data in entry.get("symbols", {}).items():
        yield ("symbol", symbol), _several(data)


def _longest_prefix(prefixes: Iterable[str], symbol: str) -> str | None:
    matching = [prefix for prefix in prefixes if symbol.startswith(prefix)]
    return max(matching, key=len, default=None)


# The asset types a fact belongs to; the first is named in errors.
FACT_ASSET_TYPES = {
    **{fact: ("algorithm",) for fact in ALGORITHM_FACTS},
    "primitive": ("algorithm", "certificate"),
    "padding": ("algorithm", "certificate"),
    "algorithm": ("algorithm", "related-crypto-material", "certificate"),
    "key_bits": ("algorithm", "related-crypto-material", "certificate"),
    "curve": ("algorithm", "related-crypto-material", "certificate"),
    "hash": ("algorithm", "related-crypto-material", "certificate"),
    "group": ("algorithm", "related-crypto-material"),
    "basis": ("algorithm",),
    "material_format": ("related-crypto-material", "algorithm", "certificate"),
    "protocol": ("protocol",),
    "version": ("protocol",),
    "related_material": ("related-crypto-material",),
}
_FACT_ORDER = {fact: index for index, fact in enumerate(FACT_ASSET_TYPES)}


def _check_algorithm_table(
    table: Mapping[str, Any], registry: Registry, where: str
) -> None:
    """Validate an algorithm table even if no classification uses it."""
    if "algorithms" not in table:
        return
    if len(table) != 1:
        raise CatalogError(
            f"{where}.algorithms: cannot be combined with other value rules"
        )
    for source, facts in table["algorithms"].items():
        for name in (source, facts["algorithm"]):
            if name not in registry:
                raise CatalogError(
                    f"{where}.algorithms.{source}: unknown algorithm '{name}'"
                )


def check_rules(
    entry: Mapping[str, Any],
    declared: frozenset[str],
    registry: Registry,
    source: str,
    module: str,
    tables: Mapping[str, Any] | None = None,
    library: str = "",
    library_symbols: frozenset[str] = frozenset(),
    merged: bool = True,
    facts: bool = True,
) -> None:
    """
    Checks a schema-valid module entry of a classification file against the
    symbols that the library's catalogs declare for the module and, with
    `facts`, each rule's facts against the registry, and its argument rules
    against the file's `tables` and the symbols of `library`. With
    `merged`, every argument value is also checked merged with each
    classification that uses it. Raises `CatalogError` with a message that
    starts with `source`.
    """
    where = f"modules.{module}"
    for symbol in entry.get("symbols", {}):
        if symbol not in declared:
            raise CatalogError(
                f"{source}: {where}.symbols.{symbol}: not a symbol of this module"
            )
    ordered = sorted(declared)
    for prefix in entry.get("prefixes", {}):
        index = bisect.bisect_left(ordered, prefix)
        if index == len(ordered) or not ordered[index].startswith(prefix):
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
        if facts:
            _check_facts(data, registry, f"{source}: {path}")
        if "arguments" in data:
            arguments = _Arguments(
                tables or {}, library, library_symbols, registry, source, merged
            )
            arguments.check(path, data)


@dataclass(frozen=True)
class _Arguments:
    """Checks the argument rules of the classifications of one file."""

    tables: Mapping[str, Any]
    library: str
    library_symbols: frozenset[str]
    registry: Registry
    source: str
    merged: bool

    def check(self, rule: str, data: Mapping[str, Any]) -> None:
        """Checks the argument rules of the classification `data` at `rule`."""
        source = self.source
        for key, argument in data["arguments"].items():
            position = int(key)
            where = f"{rule}.arguments.{key}"
            selected = {
                name
                for name, value in data.items()
                if isinstance(value, dict)
                and value.get("unknown") == "selected-by-argument"
                and position in _positions(value.get("argument"))
            }
            table, path, seen = argument, where, frozenset[str]()
            if "table" in argument:
                name = argument["table"]
                if name not in self.tables:
                    raise CatalogError(
                        f"{source}: {where}.table: no table '{name}' in this file"
                    )
                table, path = self.tables[name], f"tables.{name}"
                seen = frozenset({name})
            # A rule whose values all replace the classification needs no
            # fact to fill.
            replaces = (
                "integer" not in table
                and "properties" not in table
                and "items" not in table
                and "flags" not in table
                and all(
                    isinstance(value, list)
                    for kind in VALUE_KINDS
                    for value in table.get(kind, {}).values()
                )
            )
            # A set of primitives, algorithms or operations is a fact this
            # argument's own values can narrow (the Argon2 type picks one
            # of three).
            narrows = self.narrows_a_fact(table, data, seen)
            if not selected and not replaces and not narrows:
                raise CatalogError(
                    f"{source}: {where}: argument {position} selects no fact "
                    "of this classification"
                )
            self.check_table(
                table, path, rule, data, position, selected, seen, direct=True
            )

    def check_mapping(
        self,
        table: Mapping[str, Any],
        path: str,
        data: Mapping[str, Any],
        position: int,
    ) -> None:
        """A mapping owns the algorithm selection for exactly one argument."""
        where = f"{self.source}: {path}.algorithms"
        _check_algorithm_table(table, self.registry, f"{self.source}: {path}")
        selector = data.get("algorithm")
        if (
            not isinstance(selector, dict)
            or selector.get("unknown") != "selected-by-argument"
            or _positions(selector.get("argument")) != (position,)
        ):
            raise CatalogError(
                f"{where}: algorithm must be selected by argument {position} alone"
            )
        stated = {k for k in PARAMETERS if isinstance(data.get(k), str | int)}
        for name, facts in table["algorithms"].items():
            _check_parameters(
                data, [facts["algorithm"]], self.registry, f"{where}.{name}", stated
            )

    def mapping_context(
        self, data: Mapping[str, Any], value: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """A fixed digest replaces a separate hash selector, as for Ed25519."""
        algorithm = value["algorithm"]
        digest = data.get("hash")
        if (
            isinstance(digest, dict)
            and digest.get("unknown") == "selected-by-argument"
            and self.registry.algorithm(algorithm).hash is not None
        ):
            return {k: v for k, v in data.items() if k != "hash"}
        return data

    def check_options(self, table: Mapping[str, Any], path: str) -> None:
        """Reject conflicting or unused rules in the same table."""
        source = self.source
        if "whole" in table and "split" not in table:
            raise CatalogError(
                f"{source}: {path}.whole: only used together with 'split'"
            )
        if "flags" in table:
            # A set of flags reads only its own rule; another value key
            # beside it would be ignored.
            for key in FLAGS_EXCLUDE:
                if key in table:
                    raise CatalogError(
                        f"{source}: {path}: 'flags' cannot be combined with '{key}'"
                    )
        if "items" in table and "split" in table:
            raise CatalogError(
                f"{source}: {path}.items: not used together with 'split'"
            )
        if table.get("case") == "insensitive":
            for kind in ("strings", "whole"):
                _check_folded(table.get(kind, {}), f"{source}: {path}.{kind}")

    def check_table(
        self,
        table: Mapping[str, Any],
        path: str,
        rule: str,
        data: Mapping[str, Any],
        position: int,
        selected: set[str],
        seen: frozenset[str],
        *,
        direct: bool = False,
    ) -> None:
        """
        Checks a rule of argument `position` of the classification `data` at
        `rule`, and the rules of its properties and items; `seen` are the
        named tables being checked, which a rule may name again.
        """
        source = self.source
        if "algorithms" in table:
            if not direct:
                raise CatalogError(
                    f"{source}: {path}.algorithms: only valid on a direct argument"
                )
            self.check_mapping(table, path, data, position)
        if path.startswith("tables.") and not self.gives_values(table, seen):
            raise CatalogError(
                f"{source}: {path}: gives no values, only rules that refer "
                "to this table"
            )
        integer = table.get("integer")
        if integer is not None:
            fact = integer if isinstance(integer, str) else integer["fact"]
            if fact != "key_bits":
                raise CatalogError(
                    f"{source}: {path}.integer: '{fact}' cannot be read from an integer"
                )
            if fact not in selected:
                raise CatalogError(
                    f"{source}: {path}.integer: '{fact}' is not selected by "
                    f"argument {position} of {rule}"
                )
        self.check_options(table, path)
        for kind in VALUE_KINDS:
            for name, value in table.get(kind, {}).items():
                if kind == "constants" and name not in self.library_symbols:
                    raise CatalogError(
                        f"{source}: {path}.constants.{name}: not a symbol "
                        f"of library '{self.library}'"
                    )
                self.check_value(
                    f"{path}.{kind}.{name}",
                    value,
                    rule,
                    self.mapping_context(data, value) if kind == "algorithms" else data,
                    position,
                    selected,
                )
        rules = [
            (f"{path}.properties.{name}", inner)
            for name, inner in table.get("properties", {}).items()
        ]
        for kind in ("items", "flags"):
            if kind in table:
                rules.append((f"{path}.{kind}", table[kind]))
        for where, inner in rules:
            if "table" not in inner:
                self.check_table(inner, where, rule, data, position, selected, seen)
                continue
            name = inner["table"]
            if name not in self.tables:
                raise CatalogError(
                    f"{source}: {where}.table: no table '{name}' in this file"
                )
            if name not in seen:
                self.check_table(
                    self.tables[name],
                    f"tables.{name}",
                    rule,
                    data,
                    position,
                    selected,
                    seen | {name},
                )

    def gives_values(self, table: Mapping[str, Any], seen: frozenset[str]) -> bool:
        """
        Whether a rule gives a value of its own or through rules that do not
        name the tables in `seen` (those it is part of).
        """
        if "integer" in table or any(table.get(kind) for kind in VALUE_KINDS):
            return True
        inner = list(table.get("properties", {}).values())
        inner += [table[kind] for kind in ("items", "flags") if kind in table]
        for rule in inner:
            if "table" not in rule:
                if self.gives_values(rule, seen):
                    return True
                continue
            name = rule["table"]
            if name in seen or name not in self.tables:
                continue
            if self.gives_values(self.tables[name], seen | {name}):
                return True
        return False

    def narrows_a_fact(
        self, table: Mapping[str, Any], data: Mapping[str, Any], seen: frozenset[str]
    ) -> bool:
        """
        Whether a rule's own values, or those of rules it refers to, narrow
        a primitive, algorithm or operation that `data` states as a list.
        """
        for kind in VALUE_KINDS:
            for value in table.get(kind, {}).values():
                if not isinstance(value, dict):
                    continue
                if any(
                    fact in ("primitive", "algorithm", "operation")
                    and isinstance(data.get(fact), list)
                    for fact in value
                ):
                    return True
        inner = list(table.get("properties", {}).values())
        inner += [table[kind] for kind in ("items", "flags") if kind in table]
        for rule in inner:
            if "table" not in rule:
                if self.narrows_a_fact(rule, data, seen):
                    return True
                continue
            name = rule["table"]
            if name in seen or name not in self.tables:
                continue
            if self.narrows_a_fact(self.tables[name], data, seen | {name}):
                return True
        return False

    def check_value(
        self,
        path: str,
        value: Mapping[str, Any] | list[Any],
        rule: str,
        data: Mapping[str, Any],
        position: int,
        selected: set[str],
    ) -> None:
        """
        Checks a value of argument `position` of the classification `data`
        at `rule`, which selects the facts `selected`.
        """
        source = self.source
        if isinstance(value, list):
            if self.merged:
                for index, classification in enumerate(value):
                    _check_facts(
                        classification, self.registry, f"{source}: {path}.{index}"
                    )
            return
        for fact, given in value.items():
            if fact == "note" or fact in selected:
                continue
            if fact in ("primitive", "algorithm", "operation") and isinstance(
                data.get(fact), list
            ):
                outside = set(_values(given)) - set(data[fact])
                if outside:
                    raise CatalogError(
                        f"{source}: {path}.{fact}: '{min(outside)}' is not one of "
                        f"the values of {rule}"
                    )
                continue
            raise CatalogError(
                f"{source}: {path}: '{fact}' is not selected by argument "
                f"{position} of {rule}"
            )
        if self.merged:
            facts = {
                name: fact
                for name, fact in data.items()
                if name not in selected and name not in ("arguments", "note")
            }
            facts |= {name: fact for name, fact in value.items() if name != "note"}
            # A separate hash selector still has to fit the chosen algorithm.
            checked = set(value)
            if "algorithm" in value and "hash" in facts:
                checked.add("hash")
            _check_facts(facts, self.registry, f"{source}: {path}", checked)


# The value keys that cannot stand beside `flags`, in the order errors name
# them.
FLAGS_EXCLUDE = (
    "items",
    "split",
    "case",
    "whole",
    "integer",
    "integers",
    "strings",
    "constants",
    "properties",
)

# The parts of a value table that map values to facts.
VALUE_KINDS = ("strings", "whole", "integers", "constants", "algorithms")


def _check_folded(names: Mapping[str, Any], where: str) -> None:
    """Checks that no two of `names` are equal when case is ignored."""
    seen: dict[str, str] = {}
    for name in names:
        other = seen.setdefault(name.casefold(), name)
        if other != name:
            raise CatalogError(
                f"{where}.{name}: the same name as '{other}' when case is ignored"
            )


def _check_asset_type(data: Mapping[str, Any], asset_type: object, where: str) -> None:
    # In the order of FACT_ASSET_TYPES, so that the first problem is reported.
    for fact in sorted(
        data.keys() & FACT_ASSET_TYPES.keys(), key=_FACT_ORDER.__getitem__
    ):
        asset_types = FACT_ASSET_TYPES[fact]
        if asset_type not in asset_types or (
            asset_type == "certificate"
            and fact in ("key_bits", "curve", "padding")
            and data.get("primitive") != "signature"
        ):
            raise CatalogError(f"{where}: '{fact}' needs asset_type '{asset_types[0]}'")


def _check_facts(
    data: Mapping[str, Any],
    registry: Registry,
    where: str,
    value: Collection[str] | None = None,
) -> None:
    """
    Checks the facts of a classification against the registry, or of an
    argument value merged with its classification, whose `value` facts are
    the ones the value gives.
    """
    # The asset type as `Classification.from_data` sets it.
    asset_type = data.get("asset_type")
    if asset_type is None and not data.keys().isdisjoint(ALGORITHM_FACTS):
        asset_type = "algorithm"
    _check_asset_type(data, asset_type, where)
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
    _check_primitive(data, asset_type, algorithms, registry, where)
    _check_parameters(data, algorithms, registry, where, value)
    basis = data.get("basis")
    if isinstance(basis, str):
        for id in algorithms:
            if basis not in registry.algorithm(id).basis:
                raise CatalogError(f"{where}.basis: '{basis}' is not a basis of '{id}'")


def _uses_primitive(data: Mapping[str, Any], asset_type: object, where: str) -> bool:
    if asset_type != "certificate":
        return asset_type == "algorithm"
    if "primitive" not in data and "sign" not in _values(data.get("operation")):
        return False
    if data.get("primitive") != "signature":
        raise CatalogError(f"{where}.primitive: a certificate requires 'signature'")
    return True


def _check_primitive(
    data: Mapping[str, Any],
    asset_type: object,
    algorithms: list[str],
    registry: Registry,
    where: str,
) -> None:
    """
    Checks that a use of known algorithms names its primitive, and that the
    primitives and algorithms fit: each primitive is one of some algorithm,
    and each algorithm has one of the primitives.
    """
    if not _uses_primitive(data, asset_type, where) or not algorithms:
        return
    if "primitive" not in data:
        # Facts known before a scan are written down, not derived at run time.
        primitives = sorted(
            {p for id in algorithms for p in registry.algorithm(id).primitives}
        )
        have = "has" if len(algorithms) == 1 else "have"
        if len(primitives) == 1:
            known = f"only the primitive {primitives[0]}"
        else:
            known = f"the primitives {', '.join(primitives[:-1])} and {primitives[-1]}"
        raise CatalogError(
            f"{where}: names no primitive, but {' and '.join(algorithms)} {have} "
            f"{known}"
        )
    given = _values(data.get("primitive"))
    if not given:
        return
    for primitive in given:
        if not any(primitive in registry.algorithm(id).primitives for id in algorithms):
            raise CatalogError(
                f"{where}.primitive: '{primitive}' is not a primitive of "
                f"'{algorithms[0]}'"
            )
    for id in algorithms:
        if registry.algorithm(id).primitives.isdisjoint(given):
            raise CatalogError(
                f"{where}.primitive: '{given[0]}' is not a primitive of '{id}'"
            )


def _check_parameters(
    data: Mapping[str, Any],
    algorithms: list[str],
    registry: Registry,
    where: str,
    value: Collection[str] | None,
) -> None:
    """
    Checks that a fact given or selected for known algorithms is a parameter
    one of them takes, or the value one of them fixes (X25519's curve). Of
    an argument value merged with its classification, only the facts the
    `value` gives are checked: the algorithm the value picks may leave out
    a fact of the classification (a key size is not a fact of EC keys).
    """
    for fact in PARAMETERS:
        if fact not in data or not algorithms:
            continue
        if value is not None and fact not in value:
            continue
        given = data[fact]
        if any(
            fact in registry.algorithm(id).parameters
            or registry.algorithm(id).fixed(fact) == given
            for id in algorithms
        ):
            continue
        names = " and ".join(f"'{id}'" for id in algorithms)
        take = "takes" if len(algorithms) == 1 else "take"
        raise CatalogError(f"{where}.{fact}: {names} {take} no {fact}")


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
    Display values for a classification. A cell is empty when its fact
    does not apply or is unknown. Catalog checks use security strength
    (bits). Reports show the whole key length (key_size).
    """

    algorithm: str
    type: str
    operation: str
    bits: str
    key_size: str = ""


def columns(classification: Classification | None, registry: Registry) -> Columns:
    if classification is None:
        return Columns("", "", "", "")
    operation = _show(classification.operation)
    if classification.asset_type is None:
        return Columns("", NOT_AN_ASSET, operation, "")
    bits = ""
    if classification.asset_type in (
        "algorithm",
        "related-crypto-material",
        "certificate",
    ):
        bits = _show(classification.security_bits(registry))
    size = classification.setting("key_bits", registry)
    return Columns(
        _algorithm_column(classification, registry),
        _type_column(classification),
        operation,
        bits,
        str(size) if isinstance(size, int) else "",
    )


def _algorithm_column(c: Classification, registry: Registry) -> str:
    """The algorithm, curve or protocol that the finding uses, if known."""
    match c.asset_type:
        case "algorithm" | "certificate":
            if isinstance(c.algorithm, str | frozenset):
                return _algorithm_names(c, c.algorithm, registry)
        case "protocol":
            if isinstance(c.protocol, str):
                name = PROTOCOL_NAMES[c.protocol]
                if not isinstance(c.version, str):
                    return name
                return SSL_VERSIONS.get(c.version, f"{name} {c.version}")
        case "related-crypto-material":
            if isinstance(c.algorithm, str | frozenset):
                return _algorithm_names(c, c.algorithm, registry)
            parameter = c.curve if isinstance(c.curve, str) else c.group
            if isinstance(parameter, str):
                return parameter
    return ""


def _type_column(c: Classification) -> str:
    """
    What kind of thing the finding uses: an algorithm's primitive, the kind
    of related material, or the asset type. Empty unless exactly one is
    given.
    """
    match c.asset_type:
        case "algorithm":
            if isinstance(c.primitive, str):
                return PRIMITIVE_NAMES[c.primitive]
            return ""
        case "related-crypto-material":
            if isinstance(c.related_material, str):
                return MATERIAL_NAMES[c.related_material]
            return ""
        case asset_type:
            return ASSET_TYPE_NAMES[str(asset_type)]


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
    if (
        isinstance(c.key_bits, int)
        and algorithm.fixed_key_bits is None
        and algorithm.default_key_bits is None
    ):
        if algorithm.strength in ("symmetric", "tdea") and id.startswith(
            algorithm.family
        ):
            name = f"{algorithm.family}-{c.key_bits}{id[len(algorithm.family) :]}"
        elif algorithm.strength == "double-length" and id.startswith(algorithm.family):
            # Named by the length of each of its two keys: a 512-bit
            # AES-SIV key is AES-256-SIV.
            half = c.key_bits // 2
            name = f"{algorithm.family}-{half}{id[len(algorithm.family) :]}"
        elif algorithm.strength == "modulus":
            name = f"{name}-{c.key_bits}"
    if isinstance(c.mode, str) and algorithm.mode is None:
        name = f"{name}-{c.mode.upper()}"
    if algorithm.curve is None and algorithm.strength in ("curve", "modulus"):
        parameter = c.curve if algorithm.strength == "curve" else c.group
        if isinstance(parameter, str):
            name = parameter if id == "EC" else f"{name}-{parameter}"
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


def _values_of(value: Value | None) -> frozenset[str]:
    """The known values of a fact that may be a set of them."""
    if isinstance(value, str):
        return frozenset({value})
    if isinstance(value, frozenset):
        return value
    return frozenset()


def _single(values: frozenset[T]) -> T | frozenset[T]:
    return next(iter(values)) if len(values) == 1 else values


def _positions(argument: object) -> tuple[object, ...]:
    """The positions of an unknown's `argument` in a classification file."""
    return tuple(argument) if isinstance(argument, list) else (argument,)


def _fact(value: object) -> object:
    if isinstance(value, dict):
        argument = value.get("argument")
        if isinstance(argument, list):
            argument = tuple(argument)
        return Unknown(value["unknown"], argument)
    if isinstance(value, list):
        return frozenset(value)
    return value


def json_value(value: object) -> object:
    """A fact as JSON-compatible data."""
    if isinstance(value, Unknown):
        return value.to_dict()
    if isinstance(value, frozenset):
        # None first, then numbers sorted numerically, then strings.
        return sorted(value, key=lambda v: (v is not None, isinstance(v, str), v))
    return value
