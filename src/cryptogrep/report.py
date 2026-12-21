"""Text reports of cryptographic API use and policy results."""

from __future__ import annotations

import shutil
import sys
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Iterator, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TypeVar

import click

from cryptogrep import vocabulary
from cryptogrep.classification import Unknown
from cryptogrep.model import Finding
from cryptogrep.policy import PolicyResult, Status

UNKNOWN = "unknown"
MATCHES_BY_LOCATION = "Matches by location"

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


def _character_width(char: str) -> int:
    if unicodedata.category(char) in {"Mn", "Me", "Cf"}:
        return 0
    return 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1


def _display_width(text: str) -> int:
    """Count terminal columns without changing the source spelling."""
    if text.isascii():
        return len(text)
    return sum(_character_width(char) for char in text)


def render(tables: Sequence[Table]) -> str:
    """
    Renders tables separated by blank lines. All tables get the same column
    widths. Only symbols may wrap, and only on a terminal.
    """
    if not tables:
        return ""
    widths = [_display_width(header) for header in tables[0].headers]
    for table in tables:
        for cells, _ in table.rows:
            widths = [
                max(w, _display_width(cell))
                for w, cell in zip(widths, cells, strict=True)
            ]
    symbol = _fit_symbols(tables, widths)
    return "\n".join(_render_table(table, widths, symbol) for table in tables)


def _fit_symbols(tables: Sequence[Table], widths: list[int]) -> int | None:
    """Shrink the symbol column if necessary and return its index when wrapping."""
    headers = tables[0].headers
    if "Symbol" not in headers or not sys.stdout.isatty():
        return None
    symbol = headers.index("Symbol")
    flagged = any(flag for table in tables for _, flag in table.rows)
    marker = _display_width(" 💥") if flagged else 0
    total = sum(widths) + 3 * len(widths) + 1 + marker
    excess = total - shutil.get_terminal_size().columns
    if excess <= 0:
        return None
    widths[symbol] = max(_display_width("Symbol"), widths[symbol] - excess)
    return symbol


def _render_table(table: Table, widths: list[int], symbol: int | None) -> str:
    border = "+" + "-" * (sum(widths) + 3 * len(widths) - 1) + "+"

    title = click.style(f"\n  {table.name}", fg="red" if table.flagged else "blue")
    title += f" ({table.kind})"
    if table.flagged and table.kind == MATCHES_BY_LOCATION:
        title += " 💥"
    lines = [title, border, _row(table, widths, table.headers, "yellow"), border]
    for cells, flagged in table.rows:
        color = "red" if flagged else None
        for index, part in enumerate(_wrap(cells, widths, symbol)):
            marker = " 💥" if flagged and index == 0 else ""
            lines.append(_row(table, widths, part, color) + marker)
    lines.append(border)
    return "\n".join(lines)


def _symbol_parts(symbol: str, width: int) -> Iterator[str]:
    if symbol.isascii():
        for start in range(0, len(symbol), width):
            yield symbol[start : start + width]
        return
    start = used = 0
    for index, char in enumerate(symbol):
        size = _character_width(char)
        if used + size > width:
            yield symbol[start:index]
            start = index
            used = 0
        used += size
    yield symbol[start:]


def _wrap(
    cells: list[str], widths: list[int], symbol: int | None
) -> Iterator[list[str]]:
    if symbol is None or _display_width(cells[symbol]) <= widths[symbol]:
        yield cells
        return
    row = cells.copy()
    for part in _symbol_parts(cells[symbol], widths[symbol]):
        row[symbol] = part
        yield row
        row = [""] * len(cells)


def _row(table: Table, widths: list[int], cells: list[str], color: str | None) -> str:
    line = "|"
    for column, (cell, width) in enumerate(zip(cells, widths, strict=True)):
        padding = " " * (width - _display_width(cell))
        padded = padding + cell if column in table.right_aligned else cell + padding
        line += " " + (click.style(padded, fg=color) if color else padded) + " |"
    return line


def _by_count(counts: Counter[K]) -> list[tuple[K, int]]:
    """Most common first; ties keep the order in which they were first seen."""
    return sorted(counts.items(), key=lambda entry: -entry[1])


def libraries_report(findings: Sequence[Finding], flagged: Flagged = _nothing) -> str:
    """Count findings by the three displayed cells in each library."""
    counts: dict[str, Counter[tuple[str, str, str]]] = defaultdict(Counter)
    flagged_rows: set[tuple[str, tuple[str, str, str]]] = set()
    for finding in findings:
        cells = (
            finding.report_algorithm or "",
            finding.report_operation,
            finding.columns.key_size,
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
            ["Algorithm", "Operation", "Key size", "Calls"],
            {2, 3},
        )
        for cells, count in _by_count(rows):
            table.rows.append(([*cells, str(count)], (library, cells) in flagged_rows))
        tables.append(table)
    return render(tables)


def algorithm_report(
    findings: Sequence[Finding], pattern: str = "*", flagged: Flagged = _nothing
) -> str:
    """Group by displayed algorithm, including unresolved algorithms."""
    selected: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        title = finding.report_algorithm
        if title is not None and fnmatchcase(title, pattern):
            selected[title].append(finding)
    return _matches_by_location(
        sorted(selected.items()),
        "Operation",
        lambda finding: finding.report_operation,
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
        "Algorithm",
        lambda finding: finding.report_algorithm or "",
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
    heading: str,
    value: Callable[[Finding], str],
    flagged: Flagged,
) -> str:
    """
    One table per group, titled by its name, listing its findings by
    location with the selected operation or algorithm.
    """
    tables = []
    for name, matches in groups:
        table = Table(
            name,
            MATCHES_BY_LOCATION,
            any(flagged(finding) for finding in matches),
            ["Location", "Symbol", heading, "Key size"],
            {3},
        )
        for finding in _by_location(matches):
            cells = [
                _location(finding),
                finding.symbol,
                value(finding),
                finding.columns.key_size,
            ]
            table.rows.append((cells, flagged(finding)))
        tables.append(table)
    return render(tables)


def _by_location(findings: Sequence[Finding]) -> list[Finding]:
    return sorted(findings, key=_location_key)


def _location_key(finding: Finding) -> tuple[Path, int, int]:
    location = finding.location
    return (location.path, location.start_line, location.start_column)


def _location(finding: Finding) -> str:
    return f"{finding.relative_path.as_posix()}#{finding.location.fragment}"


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
    return render(_policy_tables(policies, violations, undecided))


def _policy_tables(
    policies: Sequence[PolicyResult],
    violations: dict[tuple[int, int], list[Finding]],
    undecided: dict[int, list[tuple[Finding, PolicyResult]]],
) -> list[Table]:
    tables = []
    for index, rule_index in sorted(violations):
        policy = policies[index].policy
        name = f"{policy.name}: {policy.rules[rule_index].id}"
        matches = violations[(index, rule_index)]
        tables.append(_policy_table(name, "Policy violations", True, matches))
    for index in sorted(undecided):
        entries = undecided[index]
        flagged = any(result.flagged for _, result in entries)
        matches = [finding for finding, _ in entries]
        name = policies[index].policy.name
        tables.append(_policy_table(name, "Unknown", flagged, matches))
    return tables


def _policy_table(
    name: str, kind: str, flagged: bool, findings: Sequence[Finding]
) -> Table:
    table = Table(
        name,
        kind,
        flagged,
        ["Location", "Symbol", "Algorithm", "Operation", "Key size"],
        {4},
    )
    for finding in _by_location(findings):
        cells = [
            _location(finding),
            finding.symbol,
            finding.report_algorithm or "",
            finding.report_operation,
            finding.columns.key_size,
        ]
        table.rows.append((cells, False))
    return table
