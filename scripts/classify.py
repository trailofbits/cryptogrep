"""
The tooling of the classification workflow: drafting packets, checks, review
tables and snapshots for a library's classification file. A developer tool,
not part of the installed package; its output is for maintainers.

    uv run scripts/classify.py packet <language> <library>
    uv run scripts/classify.py check <language> <library> [--file DRAFT]
    uv run scripts/classify.py review <language> <library> [--changed-since REF]
    uv run scripts/classify.py snapshot <language> <library>

`<library>` is the catalog's file name without `.json`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import subprocess
import sys
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptogrep import vocabulary
from cryptogrep.arguments import apply, apply_mapping
from cryptogrep.catalog import CLASSIFICATION_SUFFIX, Catalog, CatalogError
from cryptogrep.classification import (
    Classification,
    Facts,
    Rules,
    Unknown,
    ValueTable,
    columns,
    rule_table,
    value_tables,
)
from cryptogrep.registry import Registry, default_registry, normalise
from cryptogrep.scanner import BUILTIN_CATALOGS

REPOSITORY = Path(__file__).resolve().parent.parent
PROMPT = Path(__file__).resolve().parent / "classify_prompt.md"
ACCEPTANCE = REPOSITORY / "tests" / "acceptance"
SNAPSHOTS = "tests/snapshots"
# cryptogrep 0.2, whose API types are the drafting hints.
HINTS_COMMIT = "2ff9205"
# Facts that the type and operation columns always show.
SHOWN = ("asset_type", "operation")


@dataclass
class Library:
    """A library's symbols and, if they load, its classification rules."""

    language: str
    stem: str  # the catalog's file name without `.json`
    name: str
    symbols: dict[str, list[str]]
    versions: dict[str, str]  # module -> the catalog's version
    # module -> the catalog's type information: `types`, `returns`, `fields`,
    # `parameters`
    types: dict[str, dict[str, Any]]
    rules: dict[str, Rules]
    reviewed: dict[str, str | None]  # module -> the version its rules classify
    notes: dict[tuple[str, str], str]  # (module, rule) -> note
    errors: list[str]
    registry: Registry
    # The classification file's value tables, by name.
    tables: dict[str, ValueTable] = dataclasses.field(default_factory=dict)

    def symbols_sorted(self) -> Iterable[tuple[str, str]]:
        for module in sorted(self.symbols):
            for symbol in sorted(self.symbols[module]):
                yield module, symbol

    def rule_of(self, module: str, symbol: str) -> tuple[str, str] | None:
        rules = self.rules.get(module)
        return rules.rule_of(symbol) if rules else None

    def resolve(self, module: str, symbol: str) -> tuple[Classification, ...]:
        """The classifications of a symbol: none, one or (exact entries) several."""
        rules = self.rules.get(module)
        return rules.resolve(symbol) if rules else ()


def load(catalogs: Path, language: str, library: str, file: Path | None) -> Library:
    directory = catalogs / language
    data = json.loads((directory / f"{library}.json").read_text())
    path = file or directory / f"{library}{CLASSIFICATION_SUFFIX}"
    registry = default_registry()
    result = Library(
        language, library, data["library"], {}, {}, {}, {}, {}, {}, [], registry
    )
    for module, entry in data["modules"].items():
        result.symbols[module] = list(entry["symbols"])
        result.versions[module] = entry["version"]
        result.types[module] = {
            table: entry[table]
            for table in ("types", "returns", "fields", "parameters")
            if table in entry
        }
    if not path.exists():
        return result
    catalog = Catalog(registry)
    try:
        for symbols in sorted(directory.glob("*.json")):
            if not symbols.name.endswith(CLASSIFICATION_SUFFIX):
                catalog.add_symbols_file(symbols)
        catalog.add_classification_file(path)
    except CatalogError as e:
        result.errors.append(str(e))
        return result
    classification = json.loads(path.read_text())
    result.tables = value_tables(classification, registry, f"'{path}'")
    for module, entry in classification["modules"].items():
        result.rules[module] = Rules.from_data(entry, result.tables)
        result.reviewed[module] = entry.get("version")
        for kind, name, facts in _entries(entry):
            if "note" in facts:
                key = (module, _rule_key(kind, name))
                notes = [result.notes[key]] if key in result.notes else []
                result.notes[key] = "; ".join([*notes, facts["note"]])
    return result


def _entries(entry: dict[str, Any]) -> Iterable[tuple[str, str, dict[str, Any]]]:
    if "default" in entry:
        yield "default", "", entry["default"]
    for kind, single in (("prefixes", "prefix"), ("symbols", "symbol")):
        for name, facts in entry.get(kind, {}).items():
            # An exact entry may be a list of classifications.
            for one in facts if isinstance(facts, list) else [facts]:
                yield single, name, one


def _rule_key(kind: str, name: str) -> str:
    return f"{kind}:{name}" if name else kind


def _rule_text(rule: tuple[str, str] | None) -> str:
    if rule is None:
        return ""
    kind, name = rule
    return f"{kind} `{name}`" if name else kind


# Name tokens -------------------------------------------------------------

TOKEN = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")


def tokens(name: str) -> list[str]:
    """Splits a symbol on `_`, `.`, `::` and case changes."""
    return [t for part in re.split(r"::|[_.]", name) for t in TOKEN.findall(part)]


# Registry names that are also ordinary words in symbols (`Capability.NONE`).
# Words that are also registry names: `none`, and `arc` (an OID arc, as in
# Bouncy Castle's `TrustAnchorIDs.LOGS_ARC`, not the ARC credentials).
WORDS = frozenset({normalise("none"), normalise("arc")})


def named_algorithms(name: str, registry: Registry) -> list[str]:
    """The registry algorithms and curves that tokens of `name` name."""
    names = registry.names()
    curves = registry.curve_names()
    parts = tokens(name)
    candidates = parts + [a + b for a, b in zip(parts, parts[1:], strict=False)]
    found: dict[str, None] = {}
    for candidate in candidates:
        key = normalise(candidate)
        if key in WORDS:
            continue
        if key in names:
            found[names[key]] = None
        elif key in curves:
            found[curves[key]] = None
    return list(found)


def reflects(c: Classification, id: str, registry: Registry) -> bool:
    """Whether the classification names `id`, its family or a component."""
    if registry.has_curve(id):
        return c.curve == id
    target = {id, registry.algorithm(id).family}
    algorithms = c.algorithm if isinstance(c.algorithm, frozenset) else {c.algorithm}
    for value in [*algorithms, c.hash]:
        if isinstance(value, str) and value in registry:
            algorithm = registry.algorithm(value)
            if target & {value, algorithm.family, *algorithm.components}:
                return True
    return False


# Shared views ------------------------------------------------------------


def cells(c: Classification | None, registry: Registry) -> tuple[str, str, str, str]:
    shown = columns(c, registry)
    return shown.algorithm, shown.type, shown.operation, shown.bits


def other_facts(c: Classification) -> list[tuple[str, object]]:
    """The facts other than the asset type, operation and a known algorithm."""
    facts = []
    for field in dataclasses.fields(c):
        value = getattr(c, field.name)
        if value is None or field.name in SHOWN:
            continue
        if field.name == "algorithm" and not isinstance(value, Unknown):
            continue
        facts.append((field.name, value))
    return facts


def _value(value: object, unknown: str) -> str:
    if isinstance(value, Unknown):
        if not value.positions:
            return value.reason
        argument = ",".join(str(position) for position in value.positions)
        return unknown.format(reason=value.reason, argument=argument)
    if isinstance(value, frozenset):
        return ",".join(sorted(value))
    return str(value)


def snapshot_lines(library: Library) -> list[str]:
    lines = []
    for module, symbol in library.symbols_sorted():
        rule = library.rule_of(module, symbol)
        # One line per classification, or one for an unclassified symbol.
        for c in library.resolve(module, symbol) or (None,):
            facts = ""
            if c is not None:
                pairs = [
                    (k, _value(v, "{reason}:{argument}")) for k, v in other_facts(c)
                ]
                facts = ";".join(f"{k}={v}" for k, v in pairs)
            shown = cells(c, library.registry)
            lines.append("\t".join([module, symbol, *shown, facts, _tsv_rule(rule)]))
    for row in argument_rows(library):
        for c in row.found:
            pairs = [(k, _value(v, "{reason}:{argument}")) for k, v in other_facts(c)]
            facts = ";".join(f"{k}={v}" for k, v in pairs)
            shown = cells(c, library.registry)
            lines.append(
                "\t".join([row.module, row.label, *shown, facts, _tsv_rule(row.rule)])
            )
    return lines


@dataclass(frozen=True)
class ArgumentRow:
    """
    An argument rule or one of its values, with the classifications it
    gives: `label` is `<symbol> #<n> '<string>'`, `<symbol> #<n> <integer>`,
    `<symbol> #<n> <CONSTANT>`, `<symbol> #<n> integer → key_bits`,
    `<symbol> #<n> algorithm <id>`, `<symbol> #<n> table <name>` or
    `table <name>: '<string>'`.
    """

    module: str
    label: str
    found: tuple[Classification, ...]
    rule: tuple[str, str]


def argument_rows(library: Library) -> list[ArgumentRow]:
    """
    A row per argument rule and per value of an inline rule, then a row
    per value of each table, applied to the first classification that
    uses the table.
    """
    rows: list[ArgumentRow] = []
    users: dict[str, tuple[str, tuple[str, str], Classification, int]] = {}
    names = {id(table): name for name, table in library.tables.items()}
    for module in sorted(library.rules):
        rules = library.rules[module]
        for rule in sorted(rules.arguments):
            subject = rule[1] if rule[0] == "symbol" else _tsv_rule(rule)
            several = _classifications(rules, rule)
            for c, arguments in zip(several, rules.arguments[rule], strict=True):
                for position, table in sorted(arguments.items()):
                    label = f"{subject} #{position}"
                    if (name := names.get(id(table))) is not None:
                        users.setdefault(name, (module, rule, c, position))
                        rows.append(
                            ArgumentRow(module, f"{label} table {name}", (c,), rule)
                        )
                        continue
                    for value, found in _table_rows(
                        table, c, position, library.registry
                    ):
                        rows.append(
                            ArgumentRow(module, f"{label} {value}", found, rule)
                        )
    for name in sorted(users):
        module, rule, c, position = users[name]
        for value, found in _table_rows(
            library.tables[name], c, position, library.registry
        ):
            rows.append(ArgumentRow(module, f"table {name}: {value}", found, rule))
    return rows


def _table_rows(
    table: ValueTable, c: Classification, position: int, registry: Registry
) -> list[tuple[str, tuple[Classification, ...]]]:
    rows = [
        (f"whole '{key}'", tuple(apply(outcome, c, position, registry)))
        for key, outcome in sorted(table.whole.items())
    ]
    rows += [
        (f"'{key}'", tuple(apply(outcome, c, position, registry)))
        for key, outcome in sorted(table.strings.items())
    ]
    rows += [
        (str(key), tuple(apply(outcome, c, position, registry)))
        for key, outcome in sorted(table.integers.items())
    ]
    rows += [
        (key, tuple(apply(outcome, c, position, registry)))
        for key, outcome in sorted(table.constants.items())
    ]
    rows += [
        (f"algorithm {key}", (apply_mapping(outcome, c, position, registry),))
        for key, outcome in sorted(table.algorithms.items())
    ]
    if table.library_if_null:
        rows.append(("null", (Classification(),)))
    if table.key_bits_unit is not None:
        rows.append(("integer → key_bits", (c,)))
    return rows


def unused_tables(library: Library) -> list[str]:
    """The tables that no rule names, also through properties and items."""
    pending = [
        table
        for rules in library.rules.values()
        for several in rules.arguments.values()
        for arguments in several
        for table in arguments.values()
    ]
    used: set[int] = set()
    while pending:
        table = pending.pop()
        if id(table) in used:
            continue
        used.add(id(table))
        inner = [*table.properties.values(), *([table.items] if table.items else [])]
        pending.extend(rule_table(rule) for rule in inner)
    return [name for name, table in library.tables.items() if id(table) not in used]


def lint_arguments(library: Library) -> list[tuple[str, str, int, list[str]]]:
    """
    Classifications with facts that an argument selects, without a rule for
    that argument, whose note names a literal or constant: rules to write.
    """
    hits = []
    for module in sorted(library.rules):
        rules = library.rules[module]
        for kind, name in _rule_keys(rules):
            note = library.notes.get((module, _rule_key(kind, name)), "")
            if not LITERAL_NOTE.search(note):
                continue
            several = _classifications(rules, (kind, name))
            arguments = rules.arguments.get((kind, name), ({},) * len(several))
            for c, rule_arguments in zip(several, arguments, strict=True):
                selected: dict[int, list[str]] = defaultdict(list)
                for fact, value in other_facts(c):
                    if (
                        isinstance(value, Unknown)
                        and value.reason == "selected-by-argument"
                    ):
                        for position in value.positions:
                            selected[position].append(fact)
                for position, facts in sorted(selected.items()):
                    if position not in rule_arguments:
                        subject = name if kind == "symbol" else _rule_key(kind, name)
                        hits.append((module, subject, position, facts))
    return hits


# Notes that say an argument is a literal or a constant.
LITERAL_NOTE = re.compile(r'literal|constant|"[^"]+"', re.IGNORECASE)


def _rule_keys(rules: Rules) -> list[tuple[str, str]]:
    keys = [("default", "")] if rules.default is not None else []
    keys += [("prefix", p) for p in sorted(rules.prefixes)]
    keys += [("symbol", s) for s in sorted(rules.symbols)]
    return keys


def _tsv_rule(rule: tuple[str, str] | None) -> str:
    """The rule in a snapshot: `symbol`, `prefix:<p>` or `default`."""
    if rule is None:
        return ""
    return "symbol" if rule[0] == "symbol" else _rule_key(*rule)


def lint(library: Library) -> list[tuple[str, str, tuple[str, str], list[str]]]:
    """Symbols covered by a prefix or default whose names are not reflected."""
    hits = []
    for module, symbol in library.symbols_sorted():
        rule = library.rule_of(module, symbol)
        if rule is None or rule[0] == "symbol":
            continue
        # Prefixes and defaults have one classification.
        [c] = library.resolve(module, symbol)
        missing = [
            id
            for id in named_algorithms(symbol, library.registry)
            if not reflects(c, id, library.registry)
        ]
        if missing:
            hits.append((module, symbol, rule, missing))
    return hits


def lint_prefixes(library: Library) -> list[tuple[str, str]]:
    """
    Prefixes that cover both members of a type (`Hash.Write`) and other
    symbols (`HashFunc`), as (module, prefix): a prefix for a type's members
    should end with the separator.
    """
    covered: dict[tuple[str, str], list[str]] = defaultdict(list)
    for module, symbol in library.symbols_sorted():
        rule = library.rule_of(module, symbol)
        if rule is not None and rule[0] == "prefix":
            covered[(module, rule[1])].append(symbol)
    return [
        (module, prefix)
        for (module, prefix), symbols in sorted(covered.items())
        if any(s.startswith(f"{prefix}.") for s in symbols)
        and any("." not in s[len(prefix) :] for s in symbols)
    ]


def lint_constructors(library: Library) -> list[tuple[str, str, str, str]]:
    """
    Types and their members that the module default covers with `{}` while
    a function returning the type has an exact, non-empty classification,
    as (module, symbol, function, type): a remote KMS signer's `Sign` is a
    signature like its constructor, not a library call.
    """
    constructors: dict[tuple[str, str], list[str]] = defaultdict(list)
    for module in sorted(library.types):
        for function, results in sorted(
            library.types[module].get("returns", {}).items()
        ):
            if library.rule_of(module, function) != ("symbol", function) or not any(
                c.asset_type for c in library.resolve(module, function)
            ):
                continue
            for result in results:
                if result is not None and result["module"] == module:
                    constructors[(module, result["name"])].append(function)
    hits = []
    for module, symbol in library.symbols_sorted():
        owner = symbol.split(".", 1)[0]
        functions = constructors.get((module, owner))
        if (
            functions
            and library.rule_of(module, symbol) == ("default", "")
            and not any(c.asset_type for c in library.resolve(module, symbol))
        ):
            hits.append((module, symbol, functions[0], owner))
    return hits


def contradictions(library: Library) -> list[tuple[str, str, str]]:
    """
    Rules whose facts contradict each other, as (module, rule, problem): an
    algorithm asset without an algorithm, a curve on none of the
    algorithms' bases, a curve other than the one an algorithm fixes or than
    the EdDSA curves, related material other than a digest that names a
    hash, or facts without an asset type. Loading the rules already rejects
    a curve, group or key length that none of the algorithms takes.
    """
    hits = []
    for module in sorted(library.rules):
        rules = library.rules[module]
        entries = [(("default", ""), rules.default)]
        entries += [(("prefix", p), c) for p, c in sorted(rules.prefixes.items())]
        entries += [
            (("symbol", s), c)
            for s, several in sorted(rules.symbols.items())
            for c in several
        ]
        for rule, c in entries:
            if c is not None:
                text = _rule_text(rule).replace("`", "")
                hits += [(module, text, p) for p in _contradictions(c, library)]
    return hits


def _contradictions(c: Classification, library: Library) -> list[str]:
    if c.asset_type is None:
        return ["operation without an asset type"] if c.operation is not None else []
    if c.asset_type == "algorithm" and c.algorithm is None:
        return ["algorithm asset without an algorithm"]
    if isinstance(c.algorithm, str):
        ids = [c.algorithm]
    elif isinstance(c.algorithm, frozenset):
        ids = sorted(c.algorithm)
    else:
        return []
    registry = library.registry
    algorithms = [registry.algorithm(id) for id in ids]
    problems = []
    curve = registry.curve(c.curve) if isinstance(c.curve, str) else None
    if curve is not None and not any(curve.basis in a.basis for a in algorithms):
        problems.append(f"curve {c.curve} does not apply to {' or '.join(ids)}")
    if curve is not None:
        problems += [
            f"curve {c.curve} is not the curve of {a.id}"
            for a in algorithms
            if a.curve is not None and a.curve != curve.id
        ]
        # EdDSA is defined on the curves of its variants alone.
        problems += [
            f"curve {c.curve} is not a curve of {a.id}"
            for a in algorithms
            if a.id == "EdDSA"
            and curve.id not in {v.curve for v in registry.members(a.id)}
        ]
    if isinstance(c.algorithm, str) and isinstance(c.curve, str):
        problems += _variant_problems(c.algorithm, c.curve, registry)
    # A digest is its hash's output, so it names the hash as its algorithm;
    # other material that names a hash (a key) is a mistake.
    if c.asset_type == "related-crypto-material" and c.related_material != "digest":
        problems += [
            f"related material names the hash {a.id}"
            for a in algorithms
            if a.primitives <= {"hash", "xof"}
        ]
    return problems


def _variant_problems(algorithm: str, curve: str, registry: Registry) -> list[str]:
    """
    The variant to write for an algorithm and a curve that one rule or
    value states together (ECDH on Curve25519 is X25519): facts known
    before a scan are not renamed during it.
    """
    variant = registry.curve_variant(algorithm, curve)
    return [] if variant is None else [f"{algorithm} on curve {curve} is {variant.id}"]


def value_variants(library: Library) -> list[tuple[str, str]]:
    """
    Argument values, inline and in tables, that state an algorithm and a
    curve that a variant fixes, as (where, problem).
    """
    hits: list[tuple[str, str]] = []
    named = {id(table) for table in library.tables.values()}
    for module in sorted(library.rules):
        rules = library.rules[module]
        for rule in sorted(rules.arguments):
            text = _rule_text(rule).replace("`", "")
            for arguments in rules.arguments[rule]:
                for position, table in sorted(arguments.items()):
                    if id(table) not in named:
                        where = f"{module} {text} argument {position}"
                        hits += _table_variants(table, where, library.registry)
    for name in sorted(library.tables):
        table = library.tables[name]
        hits += _table_variants(table, f"table {name}", library.registry)
    return hits


def _table_variants(
    table: ValueTable, where: str, registry: Registry
) -> list[tuple[str, str]]:
    outcomes = [(f"whole '{k}'", o) for k, o in sorted(table.whole.items())]
    outcomes += [(f"'{k}'", o) for k, o in sorted(table.strings.items())]
    outcomes += [(str(k), o) for k, o in sorted(table.integers.items())]
    outcomes += sorted(table.constants.items())
    outcomes += [(f"algorithm {k}", o) for k, o in sorted(table.algorithms.items())]
    hits = []
    for key, outcome in outcomes:
        if isinstance(outcome, Facts):
            facts = dict(outcome.facts)
            pairs = [(facts.get("algorithm"), facts.get("curve"))]
        else:
            pairs = [(c.algorithm, c.curve) for c in outcome]
        for algorithm, curve in pairs:
            if isinstance(algorithm, str) and isinstance(curve, str):
                hits += [
                    (f"{where} {key}", problem)
                    for problem in _variant_problems(algorithm, curve, registry)
                ]
    return hits


def version_problems(library: Library) -> list[str]:
    """Modules whose rules were reviewed against another catalog version."""
    problems = []
    for module in sorted(library.reviewed):
        reviewed, version = library.reviewed[module], library.versions.get(module)
        if reviewed is None:
            problems.append(f"version: {module}: no version recorded")
        elif version is not None and reviewed != version:
            problems.append(
                f"version: {module}: reviewed against {reviewed}, "
                f"the catalog has {version}"
            )
    return problems


def unclassified(library: Library) -> list[tuple[str, str]]:
    return [
        (module, symbol)
        for module, symbol in library.symbols_sorted()
        if not library.resolve(module, symbol)
    ]


# Commands ----------------------------------------------------------------


def snapshot(library: Library) -> int:
    for line in snapshot_lines(library):
        print(line)
    return 0


def check(library: Library, acceptance: Path) -> int:
    problems = list(library.errors)
    if not problems:
        problems += version_problems(library)
        for module, symbol, rule, missing in lint(library):
            problems.append(
                f"lint: {module}.{symbol}: names {', '.join(missing)}, which "
                f"{_rule_text(rule).replace('`', '')} does not reflect"
            )
        problems += [
            f"lint: {module}.{prefix}: prefix covers members of '{prefix}' and "
            f"other symbols; use '{prefix}.' for its members"
            for module, prefix in lint_prefixes(library)
        ]
        problems += [
            f"lint: {module}.{symbol}: default covers it, but {function}, which "
            f"returns '{owner}', is classified"
            for module, symbol, function, owner in lint_constructors(library)
        ]
        problems += [f"lint: {m} {r}: {p}" for m, r, p in contradictions(library)]
        problems += [f"lint: {w}: {p}" for w, p in value_variants(library)]
        problems += [
            f"lint: {module}.{subject}: argument {position} selects "
            f"{', '.join(facts)}, and the note names a literal or constant, but "
            "no rule reads it"
            for module, subject, position, facts in lint_arguments(library)
        ]
        problems += [
            f"table '{name}' is used by no rule" for name in unused_tables(library)
        ]
        problems += [f"unclassified: {m}.{s}" for m, s in unclassified(library)]
        problems += acceptance_problems(library, acceptance)
    for problem in problems:
        print(problem)
    return 1 if problems else 0


def acceptance_problems(library: Library, acceptance: Path) -> list[str]:
    path = acceptance / library.language / f"{library.stem}.json"
    if not path.exists():
        return []
    problems = []
    registry = library.registry
    for query in json.loads(path.read_text()):
        module, symbol = query["module"], query["symbol"]
        # A symbol with several classifications passes if one of them does.
        found = [
            dict(
                zip(
                    ("algorithm", "type", "operation", "bits"),
                    cells(c, registry),
                    strict=True,
                )
            )
            for c in library.resolve(module, symbol) or (None,)
        ]
        wrong = [
            [
                (key, actual[key])
                for key in actual
                if key in query and query[key] != actual[key]
            ]
            for actual in found
        ]
        if all(wrong):
            problems += [
                f"acceptance: {module}.{symbol}: {key} is '{value}', "
                f"expected '{query[key]}'"
                for key, value in wrong[0]
            ]
    return problems


def review(library: Library, changed_since: str | None) -> int:
    print(f"# Classification review: {library.name} ({library.language})\n")
    if library.errors:
        for error in library.errors:
            print(f"- {error}")
        return 1
    hints = load_hints(library)
    attention: list[list[str]] = []
    for module, symbol, rule, missing in lint(library):
        c = library.resolve(module, symbol)
        why = f"names {', '.join(missing)}"
        attention.append(_attention(library, module, symbol, rule, c, why))
    for module, symbol in library.symbols_sorted():
        rule = library.rule_of(module, symbol)
        c = library.resolve(module, symbol)
        if rule is None:
            attention.append(_attention(library, module, symbol, None, (), "no rule"))
            continue
        note = library.notes.get((module, _rule_key(*rule)), "")
        if note.startswith("UNSURE:"):
            attention.append(_attention(library, module, symbol, rule, c, note))
        for hint in hints.get((module, symbol), []):
            named = named_algorithms(hint.rsplit("/", 1)[-1], library.registry)
            reflected = any(
                reflects(one, i, library.registry) for one in c for i in named
            )
            if c and named and not reflected:
                why = f"0.2 said {hint}"
                attention.append(_attention(library, module, symbol, rule, c, why))
    number = 0
    print("## Needs attention\n")
    print(_row(["#", "Module", "Symbol", "Rule", "Algorithm", "Type", "Why"]))
    print(_row(["---"] * 7).replace(" ", ""))
    for row in attention:
        number += 1
        print(_row([str(number), *row]))
    print("\n## Rules\n")
    headers = ["#", "Module", "Rule", "Algorithm", "Type", "Operation", "Bits"]
    headers += ["Other facts", "Symbols", "Examples", "Note"]
    print(_row(headers))
    print(_row(["---"] * len(headers)).replace(" ", ""))
    changed = changed_rules(library, changed_since) if changed_since else None
    for module, rule, covered in rule_coverage(library):
        if changed is not None and (module, _rule_key(*rule)) not in changed:
            continue
        # One row per classification of the rule.
        for c in _classifications(library.rules[module], rule):
            number += 1
            algorithm, type, operation, bits = cells(c, library.registry)
            facts = ", ".join(
                f"{k}: {_value(v, '{reason} (argument {argument})')}"
                for k, v in other_facts(c)
            )
            examples = "" if rule[0] == "symbol" else _examples(covered)
            note = library.notes.get((module, _rule_key(*rule)), "")
            row = [str(number), f"`{module}`", _rule_text(rule), algorithm, type]
            row += [operation, bits, facts, str(len(covered)), examples, note]
            print(_row(row))
    rows = argument_rows(library)
    if rows:
        print("\n## Argument rules\n")
        headers = ["#", "Module", "Value", "Algorithm", "Type", "Operation", "Bits"]
        headers += ["Other facts"]
        print(_row(headers))
        print(_row(["---"] * len(headers)).replace(" ", ""))
        for row in rows:
            for c in row.found:
                number += 1
                algorithm, type, operation, bits = cells(c, library.registry)
                facts = ", ".join(
                    f"{k}: {_value(v, '{reason} (argument {argument})')}"
                    for k, v in other_facts(c)
                )
                fields = [str(number), f"`{row.module}`", row.label, algorithm]
                print(_row([*fields, type, operation, bits, facts]))
    return 0


def _classifications(rules: Rules, rule: tuple[str, str]) -> tuple[Classification, ...]:
    kind, name = rule
    if kind == "symbol":
        return rules.symbols[name]
    if kind == "prefix":
        return (rules.prefixes[name],)
    assert rules.default is not None
    return (rules.default,)


def _attention(
    library: Library,
    module: str,
    symbol: str,
    rule: tuple[str, str] | None,
    c: tuple[Classification, ...],
    why: str,
) -> list[str]:
    shown = [cells(one, library.registry) for one in c or (None,)]
    algorithm = ", ".join(cell[0] for cell in shown)
    type = ", ".join(cell[1] for cell in shown)
    return [f"`{module}`", f"`{symbol}`", _rule_text(rule), algorithm, type, why]


def _row(cells: Sequence[str]) -> str:
    return "|" + "".join(f" {cell} |" if cell else " |" for cell in cells)


def _examples(covered: list[str]) -> str:
    if len(covered) <= 3:
        picked = covered
    else:
        picked = [covered[0], covered[len(covered) // 2], covered[-1]]
    return ", ".join(f"`{name}`" for name in picked)


def rule_coverage(library: Library) -> list[tuple[str, tuple[str, str], list[str]]]:
    """Every rule of every module with the symbols it classifies, sorted."""
    result = []
    for module in sorted(library.rules):
        rules = library.rules[module]
        covered: dict[tuple[str, str], list[str]] = defaultdict(list)
        for symbol in sorted(library.symbols.get(module, [])):
            rule = rules.rule_of(symbol)
            if rule is not None:
                covered[rule].append(symbol)
        order = [("default", "")] if rules.default is not None else []
        order += [("prefix", p) for p in sorted(rules.prefixes)]
        order += [("symbol", s) for s in sorted(rules.symbols)]
        result += [(module, rule, covered[rule]) for rule in order]
    return result


def changed_rules(library: Library, ref: str) -> set[tuple[str, str]]:
    """The rules whose symbols or snapshot lines differ from those at `ref`."""
    path = f"{SNAPSHOTS}/{library.language}/{library.stem}.tsv"
    old = _git_show(f"{ref}:{path}") or ""
    now = "\n".join(snapshot_lines(library))

    def by_rule(text: str) -> dict[tuple[str, str], set[str]]:
        rules: dict[tuple[str, str], set[str]] = defaultdict(set)
        for line in text.splitlines():
            fields = line.split("\t")
            module, symbol, rule = fields[0], fields[1], fields[-1]
            rules[(module, f"symbol:{symbol}" if rule == "symbol" else rule)].add(line)
        return rules

    before, after = by_rule(old), by_rule(now)
    return {key for key in after if after[key] != before.get(key)}


def load_hints(library: Library) -> dict[tuple[str, str], list[str]]:
    """0.2's API types per (module, symbol): hints with known errors."""
    text = _git_show(
        f"{HINTS_COMMIT}:src/cryptogrep/data/{library.language}/{library.stem}.toml"
    )
    if text is None:
        return {}
    by_name: dict[str, set[str]] = defaultdict(set)
    by_module: dict[tuple[str, str], list[str]] = defaultdict(list)
    for module, table in tomllib.loads(text).items():
        if not isinstance(table, dict):
            continue
        for api_type, names in table.items():
            for name in names:
                # Go's 0.2 names are qualified by their package: `sha512.New`.
                symbol = name.split(".", 1)[1] if library.language == "go" else name
                by_module[(module, symbol)].append(api_type)
                by_name[symbol].add(api_type)
    hints: dict[tuple[str, str], list[str]] = {}
    for module, symbol in library.symbols_sorted():
        found = by_module.get((module, symbol)) or sorted(by_name.get(symbol, ()))
        if found:
            hints[(module, symbol)] = list(found)
    return hints


def _git_show(spec: str) -> str | None:
    result = subprocess.run(
        ["git", "show", spec], cwd=REPOSITORY, capture_output=True, text=True
    )
    return result.stdout if result.returncode == 0 else None


def packet(library: Library) -> int:
    print(PROMPT.read_text())
    print("## Format\n")
    print(
        "A JSON object with `library`, `version` (3) and `modules`. Each module "
        "has `version`, the catalog version of the module that it classifies "
        "(given with each module below), a `default` classification, "
        "`prefixes` and `symbols` (objects of classifications). A symbol's "
        "classification is its `symbols` entry, else the longest matching "
        "prefix, else the default; entries are not merged. A classification "
        "is an object of facts; `primitive`, `algorithm` and `operation` can "
        "be a list of two or more values, and "
        'any fact can be `{"unknown": "<reason>"}` (plus `"argument": <n>` for '
        "the selected-by-*argument reasons). `asset_type` defaults to "
        "`algorithm` when an algorithm fact is given. `note` is free text.\n"
    )
    print("## Vocabulary\n")
    dimensions = {
        "asset_type": vocabulary.ASSET_TYPES,
        "primitive": vocabulary.PRIMITIVES,
        "operation": vocabulary.OPERATIONS,
        "mode": vocabulary.MODES,
        "padding": vocabulary.PADDINGS,
        "protocol": vocabulary.PROTOCOLS,
        "related_material": vocabulary.RELATED_MATERIALS,
        "material_format": vocabulary.MATERIAL_FORMATS,
        "unknown reasons": vocabulary.UNKNOWN_REASONS,
    }
    for name, values in dimensions.items():
        print(f"- {name}: {', '.join(values)}")
    for protocol, versions in vocabulary.PROTOCOL_VERSIONS.items():
        print(f"- {protocol} versions: {', '.join(versions)}")
    registry = library.registry
    print("\n## Registry\n")
    for family in (a for a in registry.algorithms() if a.is_family):
        primitives = ", ".join(sorted(family.primitives))
        basis = ", ".join(sorted(family.basis))
        print(f"- `{family.id}`: {primitives}; basis {basis}")
        for variant in registry.members(family.id):
            if variant.id != family.id:
                print(f"  - `{variant.id}`: {', '.join(sorted(variant.primitives))}")
    print("\nCurves:\n")
    for curve in registry.curves():
        aliases = f" (aliases: {', '.join(curve.aliases)})" if curve.aliases else ""
        print(f"- `{curve.id}`{aliases}: {curve.security_bits} bits")
    print("\nGroups:\n")
    for group in registry.groups():
        aliases = f" (aliases: {', '.join(group.aliases)})" if group.aliases else ""
        print(f"- `{group.id}`{aliases}: {group.key_bits}-bit modulus")
    print(f"\n## Symbols of {library.name}\n")
    print(
        "Per symbol: the registry names its name contains, and 0.2's API types "
        "(hints with known errors).\n"
    )
    hints = load_hints(library)
    for module in sorted(library.symbols):
        print(f"### `{module}` (version {library.versions[module]})\n")
        for prefix, names in prefix_groups(library.symbols[module]):
            if prefix:
                print(f"Prefix `{prefix}`:\n")
            for name in names:
                notes = []
                named = named_algorithms(name, registry)
                if named:
                    notes.append(f"names {', '.join(named)}")
                if (module, name) in hints:
                    notes.append(f"0.2: {', '.join(hints[(module, name)])}")
                if kind := symbol_kind(library.types[module], name):
                    notes.append(kind)
                if parameters := library.types[module].get("parameters", {}).get(name):
                    numbered = (f"{n} `{p}`" for n, p in enumerate(parameters, 1))
                    notes.append(f"parameters {', '.join(numbered)}")
                print(f"- `{name}`" + (f": {'; '.join(notes)}" if notes else ""))
            print()
    return 0


def symbol_kind(types: dict[str, Any], name: str) -> str | None:
    """
    What the catalog's type information says `name` is: a type, a member of
    a type, a field, a value or a function with known result types.
    """

    def ref(ref: dict[str, str] | None) -> str:
        return "unknown" if ref is None else f"{ref['module']}.{ref['name']}"

    owner = name.rsplit(".", 1)[0] if "." in name else None
    member = owner is not None and owner in types.get("types", {})
    if name in types.get("types", {}):
        bases = types["types"][name]
        return "type" + (f", bases {', '.join(map(ref, bases))}" if bases else "")
    if name in types.get("returns", {}):
        return f"returns {', '.join(map(ref, types['returns'][name]))}"
    if name in types.get("fields", {}):
        kind = "field" if member else "value"
        return f"{kind}, type {ref(types['fields'][name])}"
    if member:
        return f"member of `{owner}`"
    return None


def prefix_groups(symbols: Sequence[str]) -> list[tuple[str, list[str]]]:
    """
    Groups symbols by the longest token prefix that at least three of them
    share; the rest come last, under the empty prefix.
    """
    counts: dict[str, int] = defaultdict(int)
    for name in set(symbols):
        for prefix in _prefixes(name):
            counts[prefix] += 1
    groups: dict[str, list[str]] = defaultdict(list)
    for name in sorted(set(symbols)):
        shared = [p for p in _prefixes(name) if counts[p] >= 3]
        groups[max(shared, key=len, default="")].append(name)
    ordered = sorted((p for p in groups if p), key=lambda p: (-len(p), p))
    return [(p, groups[p]) for p in ordered] + (
        [("", groups[""])] if "" in groups else []
    )


def _prefixes(name: str) -> list[str]:
    """The proper prefixes of `name` that end at a token boundary."""
    ends = {m.end() for m in TOKEN.finditer(name)}
    ends |= {m.end() for m in re.finditer(r"::|[_.]", name)}
    return [name[:end] for end in sorted(ends) if 0 < end < len(name)]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["packet", "check", "review", "snapshot"])
    parser.add_argument("language")
    parser.add_argument("library")
    parser.add_argument("--catalogs", type=Path, default=BUILTIN_CATALOGS)
    parser.add_argument("--file", type=Path, help="a draft classification file")
    parser.add_argument("--acceptance", type=Path, default=ACCEPTANCE)
    parser.add_argument("--changed-since", metavar="REF")
    args = parser.parse_args(argv)
    library = load(args.catalogs, args.language, args.library, args.file)
    match args.command:
        case "packet":
            return packet(library)
        case "check":
            return check(library, args.acceptance)
        case "review":
            return review(library, args.changed_since)
    return snapshot(library)


if __name__ == "__main__":
    sys.exit(main())
