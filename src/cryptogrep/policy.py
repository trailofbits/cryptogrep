"""
Policies: JSON files of rules that flag findings. A rule's conditions name
facts of a finding: its classification, the facts derived from it through
the registry, and its library, module and symbol. Evaluation is
three-valued (Kleene): a condition on an unknown fact is unknown, and a
fact that does not apply matches no value. A setting the use takes but its
classification does not state is unknown. Findings are flagged only on
evidence: unless a rule has `flag_unknown`, a condition on a parameter
holds only if the parameter is known to match it.
"""

from __future__ import annotations

import dataclasses
import enum
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeAlias

from . import vocabulary
from .classification import Classification, Unknown, json_value
from .registry import Algorithm, Registry
from .validate import ValidationError, read_json, validate

if TYPE_CHECKING:
    from .model import Finding

# The facts conditions on numbers and booleans name; every other fact but
# `any` is text.
NUMBER_FACTS = ("key_bits", "security_bits")
FLAG_FACTS = ("quantum_safe",)

# Text facts whose values are cryptogrep's vocabulary.
VOCABULARY = {
    "asset_type": vocabulary.ASSET_TYPES,
    "primitive": vocabulary.PRIMITIVES,
    "operation": vocabulary.OPERATIONS,
    "mode": vocabulary.MODES,
    "padding": vocabulary.PADDINGS,
    "basis": vocabulary.BASES,
    "protocol": vocabulary.PROTOCOLS,
    "related_material": vocabulary.RELATED_MATERIALS,
    "material_format": vocabulary.MATERIAL_FORMATS,
}
VERSIONS = frozenset(v for vs in vocabulary.PROTOCOL_VERSIONS.values() for v in vs)


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Text:
    values: frozenset[str]
    negated: bool = False

    def test(self, value: object) -> bool:
        return (value in self.values) != self.negated

    def absent(self) -> bool:
        return self.negated


@dataclass(frozen=True)
class Number:
    values: frozenset[int] | None = None  # equal to one of these
    lt: int | None = None
    le: int | None = None
    gt: int | None = None
    ge: int | None = None
    excluded: frozenset[int] = frozenset()  # "not"

    def test(self, value: object) -> bool:
        if not isinstance(value, int) or isinstance(value, bool):
            return False
        return (
            (self.values is None or value in self.values)
            and (self.lt is None or value < self.lt)
            and (self.le is None or value <= self.le)
            and (self.gt is None or value > self.gt)
            and (self.ge is None or value >= self.ge)
            and value not in self.excluded
        )

    def absent(self) -> bool:
        """Only `not` holds for a fact that does not apply."""
        return self.values is None and {self.lt, self.le, self.gt, self.ge} == {None}


@dataclass(frozen=True)
class Flag:
    value: bool

    def test(self, value: object) -> bool:
        return value is self.value

    def absent(self) -> bool:
        return False


@dataclass(frozen=True)
class AnyOf:
    branches: tuple[Conditions, ...]


Leaf: TypeAlias = Text | Number | Flag
Condition: TypeAlias = Leaf | AnyOf


@dataclass(frozen=True)
class Conditions:
    # (fact or "any", condition), in file order
    items: tuple[tuple[str, Condition], ...]


@dataclass(frozen=True)
class Rule:
    id: str
    message: str
    when: Conditions
    flag_unknown: bool  # the rule's own value, else the policy's
    source: str | None = None  # where the rule comes from, as the file says


@dataclass(frozen=True)
class Policy:
    name: str
    description: str
    rules: tuple[Rule, ...]
    source: str | None = None  # where the policy comes from, as the file says


def load_policy(path: Path, registry: Registry) -> Policy:
    """Reads, validates and checks a policy file. Raises `PolicyError`."""
    source = f"'{path}'"
    try:
        data = read_json(path)
        validate("policy", data, source)
    except ValidationError as e:
        raise PolicyError(str(e)) from e
    assert isinstance(data, dict)
    _check(data, registry, source)
    flag_unknown = data.get("flag_unknown", False)
    return Policy(
        name=data["name"],
        description=data["description"],
        source=data.get("source"),
        rules=tuple(
            Rule(
                id=rule["id"],
                message=rule["message"],
                when=_conditions(rule["when"]),
                flag_unknown=rule.get("flag_unknown", flag_unknown),
                source=rule.get("source"),
            )
            for rule in data["rules"]
        ),
    )


def load_policies(paths: Sequence[Path], registry: Registry) -> tuple[Policy, ...]:
    """
    Loads each file in order, then rejects a name used twice, naming the
    later file.
    """
    policies = tuple(load_policy(path, registry) for path in paths)
    seen: set[str] = set()
    for path, policy in zip(paths, policies, strict=True):
        if policy.name in seen:
            raise PolicyError(
                f"'{path}': name: another policy is also named '{policy.name}'"
            )
        seen.add(policy.name)
    return policies


def _conditions(when: Mapping[str, Any]) -> Conditions:
    items: list[tuple[str, Condition]] = []
    for name, value in when.items():
        if name == "any":
            items.append((name, AnyOf(tuple(_conditions(b) for b in value))))
        elif name in FLAG_FACTS:
            items.append((name, Flag(value)))
        elif name in NUMBER_FACTS:
            items.append((name, _number(value)))
        elif isinstance(value, dict):
            items.append((name, Text(_strings(value["not"]), negated=True)))
        else:
            items.append((name, Text(_strings(value))))
    return Conditions(tuple(items))


def _number(value: int | list[int] | dict[str, Any]) -> Number:
    if isinstance(value, int):
        return Number(values=frozenset({value}))
    if isinstance(value, list):
        return Number(values=frozenset(value))
    excluded = value.get("not", [])
    return Number(
        lt=value.get("lt"),
        le=value.get("le"),
        gt=value.get("gt"),
        ge=value.get("ge"),
        excluded=frozenset([excluded] if isinstance(excluded, int) else excluded),
    )


def _strings(value: str | list[str]) -> frozenset[str]:
    return frozenset([value] if isinstance(value, str) else value)


def _check(data: Mapping[str, Any], registry: Registry, source: str) -> None:
    """Checks a schema-valid policy against the registry and the vocabulary."""
    ids: set[str] = set()
    for i, rule in enumerate(data["rules"]):
        if rule["id"] in ids:
            raise PolicyError(
                f"{source}: rules.{i}.id: '{rule['id']}' is used by another rule"
            )
        ids.add(rule["id"])
        _check_conditions(rule["when"], registry, f"{source}: rules.{i}.when")


def _check_conditions(when: Mapping[str, Any], registry: Registry, where: str) -> None:
    for name, value in when.items():
        if name == "any":
            for i, branch in enumerate(value):
                _check_conditions(branch, registry, f"{where}.any.{i}")
        elif name not in NUMBER_FACTS + FLAG_FACTS:
            for path, text in _texts(value, f"{where}.{name}"):
                error = _text_error(name, text, registry)
                if error is not None:
                    raise PolicyError(f"{path}: {error}")


def _texts(
    value: str | list[str] | dict[str, Any], where: str
) -> list[tuple[str, str]]:
    """Each value of a text condition with its dotted path."""
    if isinstance(value, dict):
        return _texts(value["not"], f"{where}.not")
    if isinstance(value, str):
        return [(where, value)]
    return [(f"{where}.{i}", text) for i, text in enumerate(value)]


def _text_error(fact: str, value: str, registry: Registry) -> str | None:
    if fact in VOCABULARY:
        if value not in VOCABULARY[fact]:
            return "must be one of: " + ", ".join(VOCABULARY[fact])
    elif fact == "algorithm":
        if value not in registry:
            return f"unknown algorithm '{value}'"
    elif fact == "family":
        if value not in registry:
            return f"unknown family '{value}'"
        family = registry.algorithm(value).family
        if family != value:
            return f"'{value}' is a variant of '{family}', not a family"
    elif fact == "curve":
        if not registry.has_curve(value):
            return f"unknown curve '{value}'"
    elif fact == "group":
        if not registry.has_group(value):
            return f"unknown group '{value}'"
    elif fact == "hash":
        if value not in registry or not (
            registry.algorithm(value).primitives & {"hash", "xof"}
        ):
            return f"unknown hash '{value}'"
    elif fact == "version":
        if value not in VERSIONS:
            return f"'{value}' is not a protocol version"
    return None


class Truth(enum.IntEnum):
    FALSE = 0
    UNKNOWN = 1
    TRUE = 2


# A fact as evaluated: a value, a set of possible values (members may be
# None where one algorithm of a set does not fix the fact), an Unknown, or
# None (absent).
Fact: TypeAlias = str | int | bool | frozenset[str | int | bool | None] | Unknown | None

UNCLASSIFIED = Unknown("unclassified")
CLASSIFICATION_FACTS = (
    "asset_type",
    "primitive",
    "algorithm",
    "family",
    "operation",
    "mode",
    "padding",
    "key_bits",
    "curve",
    "group",
    "hash",
    "security_bits",
    "basis",
    "quantum_safe",
    "protocol",
    "version",
    "related_material",
    "material_format",
)
# Without flag_unknown, conditions on these are false unless the value is
# known to match.
PARAMETERS = ("key_bits", "security_bits", "curve", "group", "mode", "padding", "hash")


def facts(finding: Finding, registry: Registry) -> dict[str, Fact]:
    """
    Every fact a condition can name. The classification's own facts come as
    found; `mode`, `padding`, `key_bits`, `curve` and `hash` that it leaves
    out come from what its algorithm fixes in the registry, and a setting
    the use takes but does not state is unknown; `family`,
    `basis`, `security_bits` and `quantum_safe` are derived through the
    registry. An unclassified finding knows only its library, module and
    symbol.
    """
    found: dict[str, Fact] = {
        "library": finding.library,
        "module": finding.module,
        "symbol": finding.symbol,
    }
    c = finding.classification
    for name in CLASSIFICATION_FACTS:
        found[name] = UNCLASSIFIED if c is None else _fact(c, name, registry)
    return found


def candidates(
    finding: Finding, registry: Registry
) -> tuple[dict[str, Fact], ...] | None:
    """
    For a finding whose algorithm is unknown and whose primitive is known,
    its facts with each algorithm it may be in place of the unknown one:
    every algorithm with one of its primitives, and with its basis if the
    classification states one. An explicit size rules out algorithms that
    cannot use that length. A family whose bases mean one of its
    variants, which is when each variant's basis is a proper subset of the
    family's, is replaced by those variants that have the primitive (the
    GOST block ciphers are symmetric). Any other family stays, since its
    variants do not cover it: ECDH on P-256, or the hybrid ECDH-MLKEM on
    P-384, whose variants have both its bases. None for any other finding,
    and when no algorithm has the primitive.
    """
    c = finding.classification
    if c is None or not isinstance(c.algorithm, Unknown):
        return None
    primitives = _known(c.primitive)
    if not primitives:
        return None

    def possible(algorithm: Algorithm) -> bool:
        if isinstance(c.key_bits, int) and not registry.is_key_length(
            algorithm.id, c.key_bits
        ):
            return False
        return bool(algorithm.primitives & primitives) and (
            not isinstance(c.basis, str) or c.basis in algorithm.basis
        )

    def one_of_variants(family: Algorithm) -> bool:
        return all(
            a.basis < family.basis
            for a in registry.members(family.id)
            if not a.is_family
        )

    algorithms = [a for a in registry.algorithms() if possible(a)]
    families = {a.family for a in algorithms if not a.is_family}
    found = tuple(
        facts(dataclasses.replace(finding, classification=candidate), registry)
        for algorithm in algorithms
        if not (
            algorithm.is_family
            and algorithm.id in families
            and one_of_variants(algorithm)
        )
        for candidate in [dataclasses.replace(c, algorithm=algorithm.id)]
    )
    return found or None


def _known(value: str | frozenset[str] | Unknown | None) -> frozenset[str]:
    if isinstance(value, str):
        return frozenset({value})
    return value if isinstance(value, frozenset) else frozenset()


def _fact(c: Classification, name: str, registry: Registry) -> Fact:
    match name:
        case "family":
            return c.family(registry)
        case "basis":
            return c.resolved_basis(registry)
        case "key_bits":
            return c.key_lengths(registry)
        case "security_bits":
            return c.security_bits(registry)
        case "quantum_safe":
            return c.quantum_safe(registry)
    return c.setting(name, registry)


class Status(enum.Enum):
    VIOLATION = "violation"
    UNKNOWN = "unknown"
    OK = "ok"


@dataclass(frozen=True)
class RuleResult:
    rule: Rule
    unknown: Mapping[str, Fact]  # the undecided facts; empty for a violated rule


@dataclass(frozen=True)
class PolicyResult:
    policy: Policy
    status: Status
    rules: tuple[RuleResult, ...]

    @property
    def flagged(self) -> bool:
        return self.status is Status.VIOLATION or (
            self.status is Status.UNKNOWN
            and any(r.rule.flag_unknown for r in self.rules)
        )

    def to_dict(self) -> dict[str, Any]:
        """
        The result as JSON-compatible data: a violated rule with its message,
        an undecided rule with the facts it could not decide.
        """
        data: dict[str, Any] = {"policy": self.policy.name, "status": self.status.value}
        if self.status is Status.VIOLATION:
            data["rules"] = [
                {"id": r.rule.id, "message": r.rule.message} for r in self.rules
            ]
        elif self.status is Status.UNKNOWN:
            data["rules"] = [
                {
                    "id": r.rule.id,
                    "unknown": {name: json_value(v) for name, v in r.unknown.items()},
                }
                for r in self.rules
            ]
        return data


def evaluate(
    policy: Policy,
    facts: Mapping[str, Fact],
    type_reference: bool = False,
    candidates: Sequence[Mapping[str, Fact]] | None = None,
) -> PolicyResult:
    """
    The policy's status for a finding with these facts: `violation` with the
    rules that hold, else `unknown` with the undecided rules, else `ok`. A
    `type_reference` (a type only named, without an operation) is never
    `unknown`: it violates a policy only through what is known about it. A
    rule with `flag_unknown` has the result it has for all of the
    `candidates`, the facts with each algorithm the unknown one may be, and
    is unknown if they differ; it then names the unknown algorithm unless
    other facts are undecided.
    """
    violated: list[RuleResult] = []
    undecided: list[RuleResult] = []
    for rule in policy.rules:
        truth, unknown = _conditions_truth(rule.when, facts, rule.flag_unknown)
        if rule.flag_unknown and candidates is not None:
            truths = {_conditions_truth(rule.when, c, True)[0] for c in candidates}
            truth = truths.pop() if len(truths) == 1 else Truth.UNKNOWN
            if truth is Truth.UNKNOWN and not unknown:
                unknown = {"algorithm": facts["algorithm"]}
        if truth is Truth.TRUE:
            violated.append(RuleResult(rule, {}))
        elif truth is Truth.UNKNOWN:
            undecided.append(RuleResult(rule, unknown))
    if violated:
        return PolicyResult(policy, Status.VIOLATION, tuple(violated))
    if undecided and not (type_reference and facts.get("operation") is None):
        return PolicyResult(policy, Status.UNKNOWN, tuple(undecided))
    return PolicyResult(policy, Status.OK, ())


def _leaf(condition: Leaf, value: Fact) -> Truth:
    if isinstance(value, Unknown):
        return Truth.UNKNOWN
    if isinstance(value, frozenset):
        truths = {_leaf(condition, member) for member in value}
        return truths.pop() if len(truths) == 1 else Truth.UNKNOWN
    if value is None:
        return Truth(2 * condition.absent())
    return Truth(2 * condition.test(value))


def _conditions_truth(
    conditions: Conditions, facts: Mapping[str, Fact], flag_unknown: bool = False
) -> tuple[Truth, dict[str, Fact]]:
    """
    The AND of the conditions, and the facts left undecided when it is
    UNKNOWN. Without `flag_unknown`, an undecided parameter is FALSE.
    """
    truths: list[Truth] = []
    unknown: dict[str, Fact] = {}
    for name, condition in conditions.items:
        if isinstance(condition, AnyOf):
            outcomes = [
                _conditions_truth(b, facts, flag_unknown) for b in condition.branches
            ]
            truth = max(t for t, _ in outcomes)
            if truth is Truth.UNKNOWN:
                for t, left in outcomes:
                    if t is Truth.UNKNOWN:
                        unknown.update(left)
        else:
            truth = _leaf(condition, facts[name])
            if truth is Truth.UNKNOWN and name in PARAMETERS and not flag_unknown:
                truth = Truth.FALSE
            elif truth is Truth.UNKNOWN:
                unknown[name] = facts[name]
        if truth is Truth.FALSE:
            return Truth.FALSE, {}
        truths.append(truth)
    truth = min(truths, default=Truth.TRUE)
    return truth, unknown if truth is Truth.UNKNOWN else {}


class Checker:
    """
    Every policy's result for each finding, evaluated once per symbol and
    classification.
    """

    def __init__(self, policies: Sequence[Policy], registry: Registry) -> None:
        self._policies = tuple(policies)
        self._registry = registry
        self._flag_unknown = any(r.flag_unknown for p in policies for r in p.rules)
        self._results: dict[
            tuple[str, str, str, Classification | None, bool],
            tuple[PolicyResult, ...],
        ] = {}

    @property
    def policies(self) -> tuple[Policy, ...]:
        return self._policies

    def results(self, finding: Finding) -> tuple[PolicyResult, ...]:
        """The result of each policy, in order. Results do not depend on location."""
        key = (
            finding.library,
            finding.module,
            finding.symbol,
            finding.classification,
            finding.type_reference,
        )
        results = self._results.get(key)
        if results is None:
            found = facts(finding, self._registry)
            named = finding.type_reference
            others = candidates(finding, self._registry) if self._flag_unknown else None
            results = tuple(evaluate(p, found, named, others) for p in self._policies)
            self._results[key] = results
        return results

    def flagged(self, finding: Finding) -> bool:
        return any(result.flagged for result in self.results(finding))

    def keeps(self, finding: Finding, statuses: AbstractSet[Status]) -> bool:
        """Whether some policy gives the finding one of these statuses."""
        return any(result.status in statuses for result in self.results(finding))
