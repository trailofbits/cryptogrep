"""
Policies: JSON files of rules that flag findings. A rule's conditions name
facts of a finding: its classification, the facts derived from it through
the registry, and its library, module and symbol. Evaluation is
three-valued (Kleene): a condition on an unknown fact is unknown, and a
fact that does not apply matches no value.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeAlias

from . import vocabulary
from .registry import Registry
from .validate import ValidationError, read_json, validate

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


@dataclass(frozen=True)
class Policy:
    name: str
    rules: tuple[Rule, ...]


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
        rules=tuple(
            Rule(
                id=rule["id"],
                message=rule["message"],
                when=_conditions(rule["when"]),
                flag_unknown=rule.get("flag_unknown", flag_unknown),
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
