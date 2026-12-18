"""Text reports: a series of tables per report, as in cryptogrep 0.2."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TypeVar

import click

from . import vocabulary
from .classification import Unknown
from .model import Finding
from .policy import PolicyResult, Status

HOTSPOT_LIMIT = 10
# The title of the tables of uses whose algorithm and type, or whose
# operation, are unknown.
UNKNOWN = "unknown"

# Whether a finding is highlighted: policies flag it. Nothing is by default.
Flagged = Callable[[Finding], bool]
K = TypeVar("K", bound=Hashable)


def _nothing(finding: Finding) -> bool:
    return False


@dataclass
class Table:
    """A titled table. Reports only create tables that have rows."""

    name: str
    kind: str
    flagged: bool
    headers: list[str]
    right_aligned: set[int] = field(default_factory=set)
    # Each row is (cells, flagged).
    rows: list[tuple[list[str], bool]] = field(default_factory=list)


def render(tables: Sequence[Table]) -> str:
    """
    Renders tables separated by blank lines. All tables get the same column
    widths: as wide as the widest header or cell of the column.
    """
    if not tables:
        return ""
    widths = [len(header) for header in tables[0].headers]
    for table in tables:
        for cells, _ in table.rows:
            widths = [max(w, len(cell)) for w, cell in zip(widths, cells, strict=True)]
    return "\n".join(_render_table(table, widths) for table in tables)


def _render_table(table: Table, widths: list[int]) -> str:
    border = "+" + "-" * (sum(widths) + 3 * len(widths) - 1) + "+"

    def row(cells: list[str], color: str | None) -> str:
        line = "|"
        for column, (cell, width) in enumerate(zip(cells, widths, strict=True)):
            if column in table.right_aligned:
                padded = cell.rjust(width)
            else:
                padded = cell.ljust(width)
            line += " " + (click.style(padded, fg=color) if color else padded) + " |"
        return line

    title = click.style(f"\n  {table.name}", fg="red" if table.flagged else "blue")
    title += f" ({table.kind})" + (" 💥" if table.flagged else "")
    lines = [title, border, row(table.headers, "yellow"), border]
    for cells, flagged in table.rows:
        lines.append(row(cells, "red") + " 💥" if flagged else row(cells, None))
    lines.append(border)
    return "\n".join(lines)


def _by_count(counts: Counter[K]) -> list[tuple[K, int]]:
    """Most common first; ties keep the order in which they were first seen."""
    return sorted(counts.items(), key=lambda entry: -entry[1])


def libraries_report(findings: Sequence[Finding], flagged: Flagged = _nothing) -> str:
    """
    The algorithms used from each library, with their types, operations and
    bits.
    """
    counts: dict[str, Counter[tuple[str, str, str, str]]] = defaultdict(Counter)
    flagged_rows: set[tuple[str, tuple[str, str, str, str]]] = set()
    for finding in findings:
        cells = (
            finding.columns.algorithm,
            finding.columns.type,
            finding.report_operation,
            finding.columns.bits,
        )
        counts[finding.library][cells] += 1
        if flagged(finding):
            flagged_rows.add((finding.library, cells))
    tables = []
    for library, rows in sorted(counts.items()):
        table = Table(
            library,
            "API use by library",
            False,
            ["Algorithm", "Type", "Operation", "Bits", "Calls"],
            {3, 4},
        )
        for cells, count in _by_count(rows):
            table.rows.append(([*cells, str(count)], (library, cells) in flagged_rows))
        tables.append(table)
    return render(tables)


def hotspots_report(findings: Sequence[Finding], flagged: Flagged = _nothing) -> str:
    """The files with the most uses of each algorithm, by type."""
    counts: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    flagged_algorithms: set[str] = set()
    for finding in findings:
        row = (str(finding.relative_path), finding.columns.type)
        counts[_algorithm_title(finding)][row] += 1
        if flagged(finding):
            flagged_algorithms.add(_algorithm_title(finding))
    tables = []
    for algorithm, rows in sorted(counts.items()):
        table = Table(
            algorithm,
            "Hotspots by algorithm",
            algorithm in flagged_algorithms,
            ["Relative path", "Type", "Calls"],
            {2},
        )
        for (path, kind), count in _by_count(rows)[:HOTSPOT_LIMIT]:
            table.rows.append(([path, kind, str(count)], False))
        tables.append(table)
    return render(tables)


def _algorithm_title(finding: Finding) -> str:
    """
    The title of a finding's algorithm table: its algorithm cell, else its
    type cell, else `unknown`.
    """
    return finding.columns.algorithm or finding.columns.type or UNKNOWN


def _algorithm_group(finding: Finding) -> str | None:
    """Leave helpers and unclassified names out of the algorithms report."""
    if finding.columns.algorithm:
        return finding.columns.algorithm
    c = finding.classification
    if c and any(
        isinstance(v, Unknown) for v in (c.algorithm, c.curve, c.group, c.protocol)
    ):
        return "Unknown"
    return None


def algorithm_report(
    findings: Sequence[Finding], pattern: str = "*", flagged: Flagged = _nothing
) -> str:
    """Group by displayed algorithm, including unresolved algorithms."""
    selected: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        title = _algorithm_group(finding)
        if title is not None and fnmatchcase(title, pattern):
            selected[title].append(finding)
    return _matches_by_location(
        sorted(selected.items()),
        ["Location", "Type", "Operation", "Bits"],
        lambda finding: [
            finding.columns.type,
            finding.report_operation,
            finding.columns.bits,
        ],
        flagged,
    )


def operation_report(
    findings: Sequence[Finding], pattern: str = "*", flagged: Flagged = _nothing
) -> str:
    """
    Every use of each operation matching `pattern`, a glob, in the order of
    the vocabulary, then the uses whose operation is unknown. A use with
    several possible operations is listed under each; one with no operation
    is left out.
    """
    selected: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        for operation in _operations(finding):
            if fnmatchcase(operation, pattern):
                selected[operation].append(finding)
    order = [*vocabulary.OPERATIONS, "reference", UNKNOWN]
    return _matches_by_location(
        sorted(selected.items(), key=lambda entry: order.index(entry[0])),
        ["Location", "Algorithm", "Type", "Bits"],
        lambda finding: [
            finding.columns.algorithm,
            finding.columns.type,
            finding.columns.bits,
        ],
        flagged,
    )


def _operations(finding: Finding) -> list[str]:
    """The operations a finding may perform, `unknown` if it is not known."""
    if finding.report_operation == "reference":
        return ["reference"]
    if finding.classification is None or finding.classification.operation is None:
        return []
    operation = finding.classification.operation
    if isinstance(operation, Unknown):
        return [UNKNOWN]
    if isinstance(operation, str):
        return [operation]
    return sorted(operation)


def _matches_by_location(
    groups: Sequence[tuple[str, list[Finding]]],
    headers: list[str],
    cells: Callable[[Finding], list[str]],
    flagged: Flagged,
) -> str:
    """
    One table per group, titled by its name, listing its findings by
    location followed by `cells`. The last column is right-aligned.
    """
    tables = []
    for name, matches in groups:
        table = Table(
            name,
            "Matches by location",
            any(flagged(finding) for finding in matches),
            headers,
            {len(headers) - 1},
        )
        for finding in _by_location(matches):
            table.rows.append(([_location(finding), *cells(finding)], flagged(finding)))
        tables.append(table)
    return render(tables)


def _by_location(findings: Sequence[Finding]) -> list[Finding]:
    return sorted(findings, key=_location_key)


def _location_key(finding: Finding) -> tuple[Path, int, int]:
    location = finding.location
    return (location.path, location.start_line, location.start_column)


def _location(finding: Finding) -> str:
    return f"{finding.relative_path}#{finding.location.fragment}"


def policy_report(
    findings: Sequence[Finding],
    results: Callable[[Finding], tuple[PolicyResult, ...]],
    statuses: AbstractSet[Status] = frozenset({Status.VIOLATION, Status.UNKNOWN}),
) -> str:
    """
    The findings that violate each rule, one table per (policy, rule) in
    policy and rule order, then the findings each policy cannot decide; only
    the groups of `statuses`. A violation title is flagged; an unknown title
    only when one of its findings is flagged.
    """
    violations: dict[tuple[int, int], list[Finding]] = defaultdict(list)
    undecided: dict[int, list[tuple[Finding, PolicyResult]]] = defaultdict(list)
    policies: list[PolicyResult] = []
    for finding in findings:
        finding_results = results(finding)
        policies = policies or list(finding_results)
        for index, result in enumerate(finding_results):
            if result.status not in statuses:
                continue
            if result.status is Status.VIOLATION:
                rules = list(result.policy.rules)
                for rule_result in result.rules:
                    violations[(index, rules.index(rule_result.rule))].append(finding)
            elif result.status is Status.UNKNOWN:
                undecided[index].append((finding, result))
    columns = ["Location", "Algorithm", "Type", "Operation", "Bits"]
    violation_tables = []
    for index, rule_index in sorted(violations):
        rule = policies[index].policy.rules[rule_index]
        table = Table(
            f"{policies[index].policy.name} {rule.id}",
            "Policy violations",
            True,
            columns,
            {4},
        )
        for finding in _by_location(violations[(index, rule_index)]):
            table.rows.append((_policy_cells(finding), False))
        violation_tables.append(table)
    unknown_tables = []
    for index in sorted(undecided):
        entries = undecided[index]
        table = Table(
            policies[index].policy.name,
            "Unknown",
            any(result.flagged for _, result in entries),
            columns,
            {4},
        )
        for finding, _ in sorted(entries, key=lambda pair: _location_key(pair[0])):
            table.rows.append((_policy_cells(finding), False))
        unknown_tables.append(table)
    return render([*violation_tables, *unknown_tables])


def _policy_cells(finding: Finding) -> list[str]:
    columns = finding.columns
    return [
        _location(finding),
        columns.algorithm,
        columns.type,
        finding.report_operation,
        columns.bits,
    ]
