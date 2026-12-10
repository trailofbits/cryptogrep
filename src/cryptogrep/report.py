"""Text reports: a series of tables per report, as in cryptogrep 0.2."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import PurePath

import click

from .model import Finding

# API types that are highlighted in reports.
DENY_LIST = re.compile(
    "|".join(
        [
            # Hash functions
            "md2", "md4", "md5", "ripemd", "sha1", "whirlpool", "streebog",
            # Symmetric ciphers
            "arcfour", "blowfish", "cast", "camellia", "des", "idea",
            "kasumi", "magma", "rc2", "rc4", "tdea",
        ]
    ),
    re.ASCII | re.IGNORECASE,
)  # fmt: skip

HOTSPOT_LIMIT = 10


def is_denied(api_type: str) -> bool:
    return DENY_LIST.search(api_type) is not None


@dataclass
class Table:
    """A titled table. Reports only create tables that have rows."""

    name: str
    kind: str
    denied: bool
    headers: list[str]
    right_aligned: set[int] = field(default_factory=set)
    # Each row is (cells, denied).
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

    title = click.style(f"\n  {table.name}", fg="red" if table.denied else "blue")
    title += f" ({table.kind})" + (" 💥" if table.denied else "")
    lines = [title, border, row(table.headers, "yellow"), border]
    for cells, denied in table.rows:
        lines.append(row(cells, "red") + " 💥" if denied else row(cells, None))
    lines.append(border)
    return "\n".join(lines)


def _by_count(counts: Counter[str]) -> list[tuple[str, int]]:
    """Most common first; ties keep the order in which they were first seen."""
    return sorted(counts.items(), key=lambda entry: -entry[1])


def libraries_report(findings: Sequence[Finding]) -> str:
    """API types used, by library."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for finding in findings:
        counts[finding.library][finding.api_type] += 1
    tables = []
    for library, api_types in sorted(counts.items()):
        table = Table(library, "API use by library", False, ["API type", "Calls"], {1})
        for api_type, count in _by_count(api_types):
            table.rows.append(([api_type, str(count)], is_denied(api_type)))
        tables.append(table)
    return render(tables, [50, 5])


def hotspots_report(findings: Sequence[Finding]) -> str:
    """The files with the most uses of each API type."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for finding in findings:
        counts[finding.api_type][str(finding.relative_path)] += 1
    tables = []
    for api_type, paths in sorted(counts.items()):
        table = Table(
            api_type,
            "Hotspots by API type",
            is_denied(api_type),
            ["Relative path", "Calls"],
            {1},
        )
        for path, count in _by_count(paths)[:HOTSPOT_LIMIT]:
            table.rows.append(([path, str(count)], False))
        tables.append(table)
    return render(tables, [50, 5])


def api_type_report(findings: Sequence[Finding], pattern: str = "**/*") -> str:
    """
    Every use of each API type matching `pattern`, a glob that matches from
    the right like `PurePath.match`.
    """
    selected: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if PurePath(finding.api_type).match(pattern):
            selected[finding.api_type].append(finding)
    tables = []
    for api_type, matches in sorted(selected.items()):
        table = Table(
            api_type,
            "Matches by location",
            is_denied(api_type),
            ["Location", "Library", "API"],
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
            table.rows.append(([location, finding.library, finding.text], False))
        tables.append(table)
    return render(tables, [25, 15, 15])
