"""Text reports: a series of tables per report, as in cryptogrep 0.2."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import TypeVar

import click

from .model import Finding

HOTSPOT_LIMIT = 10

# Whether a finding is highlighted. Nothing is, until policies decide it.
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


def render(tables: Sequence[Table], min_widths: Sequence[int]) -> str:
    """
    Renders tables separated by blank lines. All tables get the same column
    widths: at least `min_widths`, and wide enough for every row.
    """
    widths = list(min_widths)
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
    """The algorithms used from each library, with their operations and bits."""
    counts: dict[str, Counter[tuple[str, str, str]]] = defaultdict(Counter)
    flagged_rows: set[tuple[str, tuple[str, str, str]]] = set()
    for finding in findings:
        cells = (
            finding.columns.algorithm,
            finding.columns.operation,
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
            ["Algorithm", "Operation", "Bits", "Calls"],
            {2, 3},
        )
        for cells, count in _by_count(rows):
            table.rows.append(([*cells, str(count)], (library, cells) in flagged_rows))
        tables.append(table)
    return render(tables, [30, 15, 7, 5])


def hotspots_report(findings: Sequence[Finding], flagged: Flagged = _nothing) -> str:
    """The files with the most uses of each algorithm."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    flagged_algorithms: set[str] = set()
    for finding in findings:
        counts[finding.columns.algorithm][str(finding.relative_path)] += 1
        if flagged(finding):
            flagged_algorithms.add(finding.columns.algorithm)
    tables = []
    for algorithm, paths in sorted(counts.items()):
        table = Table(
            algorithm,
            "Hotspots by algorithm",
            algorithm in flagged_algorithms,
            ["Relative path", "Calls"],
            {1},
        )
        for path, count in _by_count(paths)[:HOTSPOT_LIMIT]:
            table.rows.append(([path, str(count)], False))
        tables.append(table)
    return render(tables, [50, 5])


def algorithm_report(
    findings: Sequence[Finding], pattern: str = "*", flagged: Flagged = _nothing
) -> str:
    """Every use of each algorithm matching `pattern`, a glob."""
    selected: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if fnmatchcase(finding.columns.algorithm, pattern):
            selected[finding.columns.algorithm].append(finding)
    tables = []
    for algorithm, matches in sorted(selected.items()):
        table = Table(
            algorithm,
            "Matches by location",
            any(flagged(finding) for finding in matches),
            ["Location", "Library", "API", "Operation", "Bits"],
            {4},
        )
        by_location = sorted(
            matches,
            key=lambda f: (
                f.location.path,
                f.location.start_line,
                f.location.start_column,
            ),
        )
        for finding in by_location:
            location = f"{finding.relative_path}#{finding.location.fragment}"
            cells = [location, finding.library, finding.text]
            cells += [finding.columns.operation, finding.columns.bits]
            table.rows.append((cells, flagged(finding)))
        tables.append(table)
    return render(tables, [25, 15, 15, 15, 7])
