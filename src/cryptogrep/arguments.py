"""
Resolution of argument values: the facts that a classification marks as
selected by an argument or by the receiver, filled in from the values that
a language plugin captured on the usage sites of one file.

A value fills a fact only exactly: a literal or constant that the
classification's argument rules list, an integer literal that is a key
length of the algorithm, or the value of another site (a library call or
constant), whose own resolved facts carry over.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .catalog import Catalog, Hit
from .classification import (
    FIXED,
    PARAMETERS,
    Classification,
    Columns,
    Facts,
    Outcome,
    Unknown,
    ValueTable,
    columns,
    rule_table,
)
from .model import (
    Argument,
    ArrayValue,
    Evidence,
    Literal,
    ObjectValue,
    SiteValue,
    UsageSite,
)
from .registry import Registry

# The facts a value of another site carries over, as they are; `hash` also
# comes from the algorithm of a site that hashes.
TRANSFERRED = (
    "primitive",
    "algorithm",
    "operation",
    "key_bits",
    "curve",
    "group",
    "mode",
    "padding",
    "protocol",
    "version",
    "material_format",
    "hash",
)
# Facts that a classification may give as a set, which a value can narrow.
NARROWED = ("primitive", "algorithm", "operation")
# Unknowns that say only where a value would come from: a source fact that
# is still one of these says nothing.
UNRESOLVED = (
    "selected-by-argument",
    "selected-by-receiver",
    "selected-by-type-argument",
)

# A fact value that leaves the classification's fact as it is.
KEEP = object()
# Objects nested deeper than this in an argument are not read.
MAX_DEPTH = 8

# What an argument does to a classification: the classifications it becomes.
Effect = Callable[[Classification], list[Classification]]


@dataclass(frozen=True)
class Resolved:
    """A hit of a site, with its classification resolved."""

    hit: Hit
    classification: Classification | None
    columns: Columns
    evidence: tuple[Evidence, ...]


def resolve(catalog: Catalog, sites: Sequence[UsageSite]) -> list[list[Resolved]]:
    """
    The hits of each of `sites`, the usage sites of one file scan, with
    their classifications resolved from the sites' argument values.
    """
    resolver = _Resolver(catalog, sites)
    return [resolver.site(index) for index in range(len(sites))]


class _Resolver:
    def __init__(self, catalog: Catalog, sites: Sequence[UsageSite]) -> None:
        self.catalog = catalog
        self.registry: Registry = catalog.registry
        self.sites = sites
        self.hits: dict[int, list[Hit]] = {}
        self.done: dict[int, list[Resolved]] = {}
        self.active: set[int] = set()

    def hits_of(self, index: int) -> list[Hit]:
        if index not in self.hits:
            self.hits[index] = self.catalog.lookup(self.sites[index].target)
        return self.hits[index]

    def site(self, index: int) -> list[Resolved]:
        """
        The resolved hits of site `index`. A site that is reached again
        while it is being resolved resolves without arguments.
        """
        if index in self.done:
            return self.done[index]
        if index in self.active:
            return [self.unresolved(hit) for hit in self.hits_of(index)]
        self.active.add(index)
        found = [r for hit in self.hits_of(index) for r in self.hit(index, hit)]
        self.active.discard(index)
        self.done[index] = found
        return found

    def unresolved(self, hit: Hit) -> Resolved:
        c = hit.classification
        return Resolved(hit, c, columns(c, self.registry), ())

    def hit(self, index: int, hit: Hit) -> list[Resolved]:
        c = hit.classification
        if c is None:
            return [self.unresolved(hit)]
        site = self.sites[index]
        if any(
            rule.library_if_null and position in site.null_arguments
            for position, rule in hit.arguments.items()
        ):
            empty = Classification()
            return [Resolved(hit, empty, columns(empty, self.registry), ())]
        return self.with_arguments(site, hit, c)

    def with_arguments(
        self, site: UsageSite, hit: Hit, c: Classification
    ) -> list[Resolved]:
        positions = sorted(
            {
                position
                for value in _facts(c).values()
                if isinstance(value, Unknown) and value.reason == "selected-by-argument"
                for position in value.positions
            }
            | set(hit.arguments)
        )
        by_receiver = _selected(c, "selected-by-receiver", None)
        by_type = sorted(
            {
                position
                for value in _facts(c).values()
                if isinstance(value, Unknown)
                and value.reason == "selected-by-type-argument"
                for position in value.positions
            }
        )
        if not positions and not by_receiver and not by_type:
            return [self.unresolved(hit)]
        effects: list[Effect] = []
        # Key lengths are applied last, to the algorithm the other
        # arguments select.
        key_lengths: list[Effect] = []
        keys: list[Effect] = []
        evidence: list[Evidence] = []
        for position in positions:
            offset = position - 1
            argument = site.arguments[offset] if offset < len(site.arguments) else None
            if argument is None:
                continue
            found = _Found()
            selected = _selected(c, "selected-by-argument", position)
            self.value(
                hit, hit.arguments.get(position), selected, position, argument, found
            )
            effects += found.leading(position, self.registry)
            keys += found.keys
            key_lengths += found.key_lengths
            evidence += found.evidence
        if by_receiver and site.receiver is not None:
            effect = self.transfer(
                by_receiver, site.receiver.site, "selected-by-receiver", None
            )
            if effect is not None:
                effects.append(effect)
                evidence.append(self.evidence(None, site.receiver))
        self.type_arguments(site, c, by_type, effects, evidence)
        found = [c]
        for effect in effects + keys + key_lengths:
            found = [result for one in found for result in effect(one)]
        found = [self.settled(one, c) for one in found]
        shown = tuple(evidence)
        return [Resolved(hit, one, columns(one, self.registry), shown) for one in found]

    def type_arguments(
        self,
        site: UsageSite,
        c: Classification,
        by_type: list[int],
        effects: list[Effect],
        evidence: list[Evidence],
    ) -> None:
        """Add the facts selected by known type arguments and their sources."""
        for position in by_type:
            offset = position - 1
            types = site.type_arguments
            type_argument = types[offset] if offset < len(types) else None
            if type_argument is None:
                continue
            selected = _selected(c, "selected-by-type-argument", position)
            effect = self.transfer(
                selected, type_argument.site, "selected-by-type-argument", position
            )
            if effect is not None:
                effects.append(effect)
                evidence.append(
                    dataclasses.replace(
                        self.evidence(position, type_argument), type_argument=True
                    )
                )

    def settled(self, c: Classification, given: Classification) -> Classification:
        """
        `c` once all its arguments are read: a fact that still waits for an
        argument or the receiver does not apply if the algorithm cannot have
        it (the curve of the key that `Ed25519` signs with), and neither does
        a curve, group or key length that a value set (`given` is the
        classification before) where the algorithm cannot have it: a size
        that picks a curve for EC keys is only a key length for RSA keys.
        A cipher and a mode, or an algorithm and a curve, that its family
        has a variant for name that variant (see `_named_by_mode` and
        `_named_by_curve`), and a key of symmetric algorithms is a secret
        key (see `_secret_key`).
        """
        c = _named_by_curve(self.registry, _named_by_mode(self.registry, c))
        c = _secret_key(self.registry, c)
        dropped = {
            name: None
            for name, value in _facts(c).items()
            if isinstance(value, Unknown)
            and value.reason in UNRESOLVED
            and _cannot_have(self.registry, c, name)
        }
        c = dataclasses.replace(c, **dropped) if dropped else c
        for name in ("curve", "group", "key_bits"):
            value = getattr(c, name)
            if (
                value is not None
                and not isinstance(value, Unknown)
                and value != getattr(given, name)
                and _cannot_have(self.registry, c, name)
            ):
                c = dataclasses.replace(c, **{name: None})
        return c

    def value(
        self,
        hit: Hit,
        table: ValueTable | None,
        selected: list[str],
        position: int,
        value: Argument,
        found: _Found,
        path: str | None = None,
        depth: int = 0,
    ) -> None:
        """
        Adds to `found` what `value`, argument `position` or the property
        `path` of it, does through the rule `table`: literals and constants
        that the rule lists, key lengths, the facts of another site, and the
        properties and elements of objects and arrays, each with its rule.
        """
        if table is not None and table.flags is not None and depth < MAX_DEPTH:
            self.flags(hit, rule_table(table.flags), position, value, found, path)
        elif isinstance(value, Literal):
            self.literal(table, position, value, found, path)
        elif isinstance(value, SiteValue):
            if table is not None and table.algorithms:
                self.mapped(table, value, position, selected, found)
                return
            outcome = None
            if table is not None:
                outcome = self.constant(hit, table, value)
                if outcome is None:
                    outcome = self.constant_value(table, value)
            self.site_value(value, position, selected, outcome, found, path=path)
        elif table is None or depth >= MAX_DEPTH:
            return
        elif isinstance(value, ObjectValue):
            for name, inner in value.properties:
                rule = table.properties.get(name)
                if rule is None or inner is None:
                    continue
                where = name if path is None else f"{path}.{name}"
                self.value(
                    hit,
                    rule_table(rule),
                    selected,
                    position,
                    inner,
                    found,
                    where,
                    depth + 1,
                )
        elif isinstance(value, ArrayValue) and table.items is not None:
            # Each element that the rule finds is a use of its own.
            uses: list[list[Effect]] = []
            for item in value.items:
                if item is None:
                    continue
                one = _Found()
                self.value(
                    hit,
                    rule_table(table.items),
                    selected,
                    position,
                    item,
                    one,
                    path,
                    depth + 1,
                )
                effects = one.leading(position, self.registry) + one.key_lengths
                if effects:
                    uses.append(effects)
                    found.evidence += one.evidence
            if uses:
                found.effects.append(_each(uses))

    def mapped(
        self,
        table: ValueTable,
        value: SiteValue,
        position: int,
        selected: list[str],
        found: _Found,
    ) -> None:
        """Only an agreed, explicitly listed algorithm selects facts."""
        sources = []
        for hit in self.site(value.site):
            if hit.classification is None:
                return
            sources.append(hit.classification)
        algorithm = self.agreed(sources, "algorithm")
        if not isinstance(algorithm, str) or algorithm not in table.algorithms:
            return
        facts = table.algorithms[algorithm]
        found.effects.append(
            lambda c: [apply_mapping(facts, c, position, self.registry)]
        )
        # Transfer rechecks which selectors remain after the mapped facts apply.
        effect = self.transfer(selected, value.site, "selected-by-argument", position)
        found.add(None, effect, self.evidence(position, value))

    def site_value(
        self,
        value: SiteValue,
        position: int,
        selected: list[str],
        outcome: Outcome | None,
        found: _Found,
        *,
        path: str | None,
    ) -> None:
        """Fill listed facts first, then transfer remaining facts from the site."""
        effect = None
        # A listed call gives the facts the rule lists for it, and its
        # own facts the rest (PSA_KEY_TYPE_ECC_KEY_PAIR(family): the
        # primitives from the rule, the algorithm from the family).
        rest = selected
        if isinstance(outcome, Facts):
            listed = {name for name, _ in outcome.facts}
            rest = [name for name in selected if name not in listed]
        if outcome is None or isinstance(outcome, Facts):
            effect = self.transfer(rest, value.site, "selected-by-argument", position)
            # An argument that gives the key length or curve is the key:
            # its algorithm narrows a set of algorithms.
            if outcome is None and {"key_bits", "curve"} & set(selected):
                narrowing = self.key_narrowing(value.site)
                if narrowing is not None:
                    found.keys.append(narrowing)
        if outcome is not None or effect is not None:
            found.add(outcome, effect, self.evidence(position, value, path))

    def flags(
        self,
        hit: Hit,
        table: ValueTable,
        position: int,
        value: Argument,
        found: _Found,
        path: str | None,
    ) -> None:
        """
        A set of flags (`a | b`, `[.a, .b]`) or one flag: each that `table`
        lists adds its facts, which fill the classification together;
        flags it does not list are ignored.
        """
        items = value.items if isinstance(value, ArrayValue) else (value,)
        for item in items:
            if isinstance(item, SiteValue):
                outcome = self.constant(hit, table, item)
                if outcome is not None:
                    found.add(outcome, None, self.evidence(position, item, path))
            elif isinstance(item, Literal):
                if isinstance(item.value, str):
                    outcome = table.string(item.value)
                else:
                    outcome = table.integers.get(item.value)
                if outcome is not None:
                    evidence = Evidence(position, item.value, None, None, path)
                    found.add(outcome, None, evidence)

    def literal(
        self,
        table: ValueTable | None,
        position: int,
        value: Literal,
        found: _Found,
        path: str | None,
    ) -> None:
        """A literal: a listed string or integer, or a key length."""
        evidence = Evidence(position, value.value, None, None, path)
        if table is None:
            if path is None:
                found.evidence.append(evidence)
            return
        if isinstance(value.value, str):
            if table.separator is None:
                outcome = table.string(value.value)
                if outcome is not None:
                    found.add(outcome, None, evidence)
                    return
            else:
                effect = _strings(table, value.value, position, self.registry)
                if effect is not None:
                    found.add(None, effect, evidence)
                    return
        elif value.value in table.integers:
            found.add(table.integers[value.value], None, evidence)
            return
        elif table.key_bits_unit is not None:
            found.key_lengths.append(self.key_length(table, value.value))
            found.evidence.append(evidence)
            return
        found.evidence.append(evidence)

    def constant(self, hit: Hit, table: ValueTable, value: SiteValue) -> Outcome | None:
        """The outcome of a library constant that `table` lists, if `value` is one."""
        for other in self.hits_of(value.site):
            # Rules name constants without their module: a name that two
            # modules of the library declare selects nothing.
            if (
                other.library == hit.library
                and other.symbol in table.constants
                and not self.catalog.shared(other.library, other.symbol)
            ):
                return table.constants[other.symbol]
        return None

    def constant_value(self, table: ValueTable, value: SiteValue) -> Outcome | None:
        """
        The outcome of the value that the catalog records for a library
        constant, if `table` lists it as a string or integer: one table reads
        `BCRYPT_AES_ALGORITHM` and `L"AES"` alike.
        """
        found = self.catalog.value(self.sites[value.site].target)
        if isinstance(found, str):
            return table.string(found) if table.separator is None else None
        return None if found is None else table.integers.get(found)

    def key_length(self, table: ValueTable, value: int) -> Effect:
        """
        An integer literal that the rule reads as a key length (one it does
        not list as a value). The length is kept only if the registry
        accepts it for the algorithm of the classification it is applied
        to, after the other arguments, or if another call names that
        algorithm (Android's `setKeySize`): the length is then as given.
        """
        assert table.key_bits_unit is not None
        bits = value * table.key_bits_unit

        def effect(c: Classification) -> list[Classification]:
            algorithms = (
                [c.algorithm]
                if isinstance(c.algorithm, str)
                else sorted(c.algorithm)
                if isinstance(c.algorithm, frozenset)
                else []
            )
            elsewhere = c.algorithm == Unknown("set-elsewhere")
            if elsewhere or (
                algorithms
                and all(self.registry.is_key_length(id, bits) for id in algorithms)
            ):
                return [dataclasses.replace(c, key_bits=bits)]
            return [c]

        return effect

    def transferred(
        self, sources: list[Classification], reason: str
    ) -> dict[str, object]:
        """Collect agreed parameters, including those fixed by the registry."""
        given = {}
        hash_argument = reason != "selected-by-receiver"
        for name in TRANSFERRED:
            value = self.agreed(sources, name, hash_argument=hash_argument)
            if value is not None:
                given[name] = value
        return given

    def transfer(
        self, selected: list[str], index: int, reason: str, position: int | None
    ) -> Effect | None:
        """
        Takes the facts that a classification selects for `reason` (and
        `position`) from the resolved classifications of site `index`, where
        they agree on them, and narrows the sets of primitives and
        operations to theirs. A classification that an earlier argument
        replaced takes only the facts it selects itself: PKCS #1 v1.5
        encryption does not read the hash of OAEP and the signatures. None
        if the sources give none of the `selected` facts of the
        classification before its arguments.
        """
        sources = [
            r.classification for r in self.site(index) if r.classification is not None
        ]
        given = self.transferred(sources, reason)
        if given.keys().isdisjoint(selected):
            return None
        narrowed = {
            name: value
            for name in ("primitive", "operation")
            if isinstance(value := given.get(name), str)
        }

        def effect(c: Classification) -> list[Classification]:
            names = _selected(c, reason, position)
            changes = {name: given[name] for name in names if name in given}
            if not changes:
                return [c]
            # A fact that the use's algorithm fixes is not stated again
            # (Ed25519's hash).
            algorithm = changes.get("algorithm", c.algorithm)
            for name in FIXED:
                if name in changes and changes[name] == self.fixed(algorithm, name):
                    changes[name] = None
            # Selected facts the sources do not give, which their algorithm
            # cannot have, do not apply.
            known = {n: v for n, v in changes.items() if n in _FIELDS}
            for name in names:
                if name not in changes and _cannot_have(
                    self.registry, dataclasses.replace(Classification(), **known), name
                ):
                    changes[name] = None
            more = {
                name: value
                for name, value in narrowed.items()
                if isinstance(current := getattr(c, name), frozenset)
                and value in current
            }
            return [dataclasses.replace(c, **changes, **more)]

        return effect

    def key_narrowing(self, index: int) -> Effect | None:
        """
        Narrows a set of algorithms to those on the basis of the algorithm
        of the key that site `index` makes: a padding that serves ECDSA and
        RSASSA-PKCS1 with an EC key is ECDSA. None if the key's algorithm
        is not known.
        """
        sources = [
            r.classification for r in self.site(index) if r.classification is not None
        ]
        algorithm = self.agreed(sources, "algorithm")
        if not isinstance(algorithm, str) or algorithm not in self.registry:
            return None
        basis = self.registry.algorithm(algorithm).basis

        def effect(c: Classification) -> list[Classification]:
            if not isinstance(c.algorithm, frozenset):
                return [c]
            kept = frozenset(
                a
                for a in c.algorithm
                if a in self.registry and self.registry.algorithm(a).basis & basis
            )
            if not kept or kept == c.algorithm:
                return [c]
            single = next(iter(kept)) if len(kept) == 1 else kept
            return [dataclasses.replace(c, algorithm=single)]

        return effect

    def agreed(
        self, sources: list[Classification], name: str, *, hash_argument: bool = False
    ) -> object | None:
        """
        The value of fact `name` that every source gives, None if one does
        not or they disagree. An omitted fact can come from the algorithm
        (X25519's fixed curve, HMAC-SHA-256's digest or DES's default length).
        A hash function can itself select the digest when passed as an argument.
        A fact still selected by an argument or receiver is no value.
        """
        values = []
        for source in sources:
            value = getattr(source, name)
            if (
                value is None
                and name in FIXED
                and isinstance(source.algorithm, str)
                and source.algorithm in self.registry
            ):
                algorithm = self.registry.algorithm(source.algorithm)
                value = algorithm.fixed(name)
                if name == "key_bits" and value is None:
                    value = algorithm.default_key_bits
            if hash_argument and name == "hash" and value is None:
                value = self.hash_algorithm(source)
            if value is None or (
                isinstance(value, Unknown) and value.reason in UNRESOLVED
            ):
                return None
            values.append(value)
        if not values or any(value != values[0] for value in values):
            return None
        return values[0]

    def fixed(self, algorithm: object, name: str) -> object | None:
        """The value of fact `name` that `algorithm` fixes, if it is known."""
        if not isinstance(algorithm, str) or algorithm not in self.registry:
            return None
        return self.registry.algorithm(algorithm).fixed(name)

    def hash_algorithm(self, source: Classification) -> str | None:
        """The algorithm of a source that hashes: `crypto.SHA256`, `sha256.New`."""
        algorithm = source.algorithm
        if not isinstance(algorithm, str):
            return None
        primitives = self.registry.algorithm(algorithm).primitives
        return algorithm if primitives and primitives <= {"hash", "xof"} else None

    def evidence(
        self, position: int | None, argument: SiteValue, path: str | None = None
    ) -> Evidence:
        site = self.sites[argument.site]
        return Evidence(position, None, site.location, site.text, path)


@dataclass
class _Found:
    """
    What the value of one argument does: the facts its parts give, which
    fill the classification together; other effects; the narrowing by a
    key and key lengths, applied last; and the values it was resolved with.
    """

    facts: list[Facts] = dataclasses.field(default_factory=list)
    effects: list[Effect] = dataclasses.field(default_factory=list)
    # A key's narrowing of a set of algorithms, applied after the effects.
    keys: list[Effect] = dataclasses.field(default_factory=list)
    key_lengths: list[Effect] = dataclasses.field(default_factory=list)
    evidence: list[Evidence] = dataclasses.field(default_factory=list)

    def add(
        self, outcome: Outcome | None, effect: Effect | None, evidence: Evidence
    ) -> None:
        if isinstance(outcome, Facts):
            self.facts.append(outcome)
        elif outcome is not None:
            self.effects.append(lambda c: list(outcome))
        if effect is not None:
            self.effects.append(effect)
        self.evidence.append(evidence)

    def leading(self, position: int, registry: Registry) -> list[Effect]:
        """
        The effects before key lengths: the facts of the parts merged (two
        parts that give a fact different values leave it as it is), then
        the others.
        """
        merged = (
            [_outcome(_merged(self.facts), position, registry)] if self.facts else []
        )
        return merged + self.effects


def _each(uses: list[list[Effect]]) -> Effect:
    """An effect that makes each of `uses` (effects applied in turn) a use."""

    def effect(c: Classification) -> list[Classification]:
        results: list[Classification] = []
        for effects in uses:
            found = [c]
            for one in effects:
                found = [result for each in found for result in one(each)]
            results += found
        return results

    return effect


def _facts(c: Classification) -> dict[str, object]:
    return {field.name: getattr(c, field.name) for field in dataclasses.fields(c)}


def _selected(c: Classification, reason: str, position: int | None) -> list[str]:
    """The facts of `c` that are unknown for `reason` (and `position`)."""
    return [
        name
        for name, value in _facts(c).items()
        if isinstance(value, Unknown)
        and value.reason == reason
        and (
            position in value.positions if position is not None else not value.positions
        )
    ]


def _strings(
    table: ValueTable, text: str, position: int, registry: Registry
) -> Effect | None:
    """A string literal: one listed name, or a list of them."""
    if table.separator is None:
        outcome = table.string(text)
        return None if outcome is None else _outcome(outcome, position, registry)
    whole = table.whole_string(text)
    if whole is not None:
        return _outcome(whole, position, registry)
    names = text.split(table.separator)
    if table.parts is not None and len(names) not in table.parts:
        return None
    parts = [table.string(name) for name in names]
    found = [part for part in parts if part is not None]
    if len(found) < len(parts):
        return None
    if table.merge:
        if not all(isinstance(part, Facts) for part in found):
            return None
        merged = _merged([p for p in found if isinstance(p, Facts)])
        return _outcome(merged, position, registry)
    effects = [_outcome(part, position, registry) for part in found]
    return lambda c: [result for effect in effects for result in effect(c)]


def _merged(parts: list[Facts]) -> Facts:
    """
    The facts of the parts of one value together. A part narrows a set
    that another gives (`AES` may be an AEAD or a block cipher, `GCM` says
    which); otherwise a fact that two parts give different values is left
    out, and stays as the classification has it.
    """
    values: dict[str, object] = {}
    conflicting: set[str] = set()
    for part in parts:
        for name, value in part.facts:
            if name not in values or values[name] == value:
                values[name] = value
                continue
            common = _as_set(values[name]) & _as_set(value)
            if name in NARROWED and common:
                values[name] = next(iter(common)) if len(common) == 1 else common
            else:
                conflicting.add(name)
    return Facts(
        tuple(
            (name, value) for name, value in values.items() if name not in conflicting
        )
        + tuple((name, KEEP) for name in sorted(conflicting))
    )


def _as_set(value: object) -> frozenset[object]:
    """A fact's values: a set as it is, a known value alone, else none."""
    if isinstance(value, frozenset):
        return value
    if isinstance(value, str):
        return frozenset({value})
    return frozenset()


def apply_mapping(
    facts: Facts, c: Classification, position: int, registry: Registry
) -> Classification:
    """Apply the mapped scheme and keep only parameters it takes."""
    if "algorithm" not in _selected(c, "selected-by-argument", position):
        return c
    result = _fill(c, position, facts, registry, transfer_parameters=True)
    assert isinstance(result.algorithm, str)
    return result.for_algorithm(registry.algorithm(result.algorithm))


def apply(
    outcome: Outcome, c: Classification, position: int, registry: Registry
) -> list[Classification]:
    """The classifications that `c` becomes when argument `position` has `outcome`."""
    return _outcome(outcome, position, registry)(c)


def _outcome(outcome: Outcome, position: int, registry: Registry) -> Effect:
    if isinstance(outcome, tuple):
        return lambda c: list(outcome)
    return lambda c: [_fill(c, position, outcome, registry)]


def _fill(
    c: Classification,
    position: int,
    facts: Facts,
    registry: Registry,
    *,
    transfer_parameters: bool = False,
) -> Classification:
    """
    `c` with the facts that argument `position` selects taken from `facts`,
    and its sets narrowed. A selected fact that `facts` does not give does
    not apply if the resulting algorithm cannot have it, and stays unknown
    otherwise.
    """
    given = dict(facts.facts)
    result = dataclasses.replace(
        c, **{n: v for n, v in given.items() if n in _FIELDS and v is not KEEP}
    )
    changes: dict[str, object] = {}
    # A name such as DES-CBC can omit the length. When mapping a site,
    # leave the selector for transfer to distinguish omitted and unknown.
    algorithm = given.get("algorithm")
    if (
        not transfer_parameters
        and isinstance(algorithm, str)
        and c.key_bits == Unknown("selected-by-argument", position)
        and "key_bits" not in given
        and registry.algorithm(algorithm).default_key_bits is not None
    ):
        changes["key_bits"] = None
    for name in _selected(c, "selected-by-argument", position):
        value = given.get(name)
        if value is None and not _cannot_have(registry, result, name):
            continue
        if value is not KEEP:
            changes[name] = value
    for name in NARROWED:
        current = getattr(c, name)
        value = given.get(name)
        if isinstance(current, frozenset) and value is not None and value is not KEEP:
            changes[name] = value
    return dataclasses.replace(c, **changes)


def _named_by_mode(registry: Registry, c: Classification) -> Classification:
    """
    `c` naming the variant that its mode selects, when values gave the
    cipher and the mode separately: AES from `aes.NewCipher` and `gcm` from
    `cipher.NewGCM` is AES-GCM, as a catalog names `EVP_aes_256_gcm`. The
    variant fixes the mode, and the use keeps only the primitives it has and
    no padding `none` if the variant takes no padding (`AES/GCM/NoPadding`,
    like the catalog's AES-GCM). A use none of whose primitives the variant
    has stays as it is.
    """
    algorithm, mode = c.algorithm, c.mode
    if not (isinstance(algorithm, str) and algorithm in registry):
        return c
    if not isinstance(mode, str):
        return c
    variant = registry.mode_variant(algorithm, mode)
    if variant is None:
        return c
    primitives = _as_set(c.primitive) & variant.primitives
    if c.primitive is not None and not isinstance(c.primitive, Unknown):
        if not primitives:
            return c
        primitive = next(iter(primitives)) if len(primitives) == 1 else primitives
    else:
        primitive = c.primitive
    # A variant for a key length (AES-256) gives its length to the use.
    key_bits = c.key_bits
    if key_bits is None:
        key_bits = registry.algorithm(algorithm).fixed_key_bits
    padding = c.padding
    if padding == "none" and "padding" not in variant.parameters:
        padding = None
    return dataclasses.replace(
        c,
        algorithm=variant.id,
        mode=None,
        primitive=primitive,
        key_bits=key_bits,
        padding=padding,
    )


def _named_by_curve(registry: Registry, c: Classification) -> Classification:
    """
    `c` naming the variant that its curve selects, when values gave the
    algorithm and the curve separately: ECDH from `mbedtls_ecdh_setup` and
    Curve25519 from its argument is X25519, as PSA's Montgomery keys name
    it. The variant fixes the curve, and the use keeps only the primitives
    it has. A use none of whose primitives the variant has, or whose hash
    differs from the one the variant fixes, stays as it is.
    """
    algorithm, curve = c.algorithm, c.curve
    if not (isinstance(algorithm, str) and algorithm in registry):
        return c
    if not isinstance(curve, str):
        return c
    variant = registry.curve_variant(algorithm, curve)
    if variant is None:
        return c
    if variant.hash is not None and isinstance(c.hash, str) and c.hash != variant.hash:
        return c
    primitives = _as_set(c.primitive) & variant.primitives
    if c.primitive is not None and not isinstance(c.primitive, Unknown):
        if not primitives:
            return c
        primitive = next(iter(primitives)) if len(primitives) == 1 else primitives
    else:
        primitive = c.primitive
    return dataclasses.replace(c, algorithm=variant.id, curve=None, primitive=primitive)


def _secret_key(registry: Registry, c: Classification) -> Classification:
    """
    `c` as a secret key when it is a key and its algorithms, which values
    resolved, are all known and symmetric: Tink's `keyset.NewHandle` with
    an AES-GCM template makes a secret key, with an ECDSA template a key
    pair. HKDF's input keying material (any secret, such as a shared
    secret) and a secret-sharing scheme's secret stay a key.
    """
    if c.related_material != "key":
        return c
    algorithm = c.algorithm
    if isinstance(algorithm, str):
        ids: frozenset[str] = frozenset({algorithm})
    elif isinstance(algorithm, frozenset):
        ids = algorithm
    else:
        return c
    if not all(id in registry for id in ids):
        return c
    for id in ids:
        known = registry.algorithm(id)
        if (
            known.basis != {"symmetric"}
            or known.family == "HKDF"
            or "secret-sharing" in known.primitives
        ):
            return c
    return dataclasses.replace(c, related_material="secret-key")


def _cannot_have(registry: Registry, c: Classification, fact: str) -> bool:
    """
    Whether `fact` does not apply to the classification `c` that values
    resolved: its key length is fixed by a known curve or group, a known
    group leaves no curve (and a curve no group), or the registry does not
    list it among the parameters of its algorithm, which takes it (a curve
    of ECDSA), fixes it (AES-GCM's mode) or does not take it (a hash of
    AES).
    """
    if fact == "key_bits" and (isinstance(c.curve, str) or isinstance(c.group, str)):
        return True
    # A curve and a finite-field group exclude each other.
    if (fact, isinstance(c.group, str), isinstance(c.curve, str)) in (
        ("curve", True, False),
        ("group", False, True),
    ):
        return True
    algorithm = c.algorithm
    if not isinstance(algorithm, str) or algorithm not in registry:
        return False
    return fact in PARAMETERS and fact not in registry.algorithm(algorithm).parameters


_FIELDS = frozenset(field.name for field in dataclasses.fields(Classification))

__all__ = ["Resolved", "apply", "apply_mapping", "resolve"]
