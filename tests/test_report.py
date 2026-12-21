import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import click
import pytest

from cryptogrep.classification import Classification, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.policy import (
    Checker,
    Condition,
    Conditions,
    Number,
    Policy,
    PolicyResult,
    Rule,
    Status,
    Text,
)
from cryptogrep.registry import default_registry
from cryptogrep.report import (
    algorithm_report,
    libraries_report,
    operation_report,
    policy_report,
)

MD5 = {"primitive": "hash", "algorithm": "MD5", "operation": "hash"}
AES = {
    "algorithm": "AES",
    "primitive": "block-cipher",
    "key_bits": {"unknown": "runtime-value"},
}
P256 = {
    "asset_type": "related-crypto-material",
    "related_material": "domain-parameters",
    "curve": "P-256",
}


def finding(
    path: str, line: int, data: dict[str, Any] | None, library: str = "crypto"
) -> Finding:
    file = SourceFile(Path("/src") / path, LocalOrigin())
    classification = None if data is None else Classification.from_data(data)
    return Finding(
        location=Location(file, line, 2, line, 9),
        root=Path("/src"),
        text="md5.Sum",
        library=library,
        module="crypto/md5",
        symbol="Sum",
        classification=classification,
        columns=columns(classification, default_registry()),
    )


FINDINGS = [
    finding("a.go", 3, MD5),
    finding("a.go", 4, MD5),
    finding("b.go", 1, AES),
]


def test_libraries_report() -> None:
    assert click.unstyle(libraries_report(FINDINGS)) == (
        "\n  crypto (API use by library)\n"
        "+------------------------------------------+\n"
        "| Algorithm | Operation | Key size | Calls |\n"
        "+------------------------------------------+\n"
        "| MD5       | hash      |          |     2 |\n"
        "| AES       |           |          |     1 |\n"
        "+------------------------------------------+"
    )


def test_libraries_report_colors_and_flags() -> None:
    report = libraries_report(FINDINGS, lambda f: f.columns.algorithm == "MD5")
    assert report.startswith("\x1b[34m\n  crypto\x1b[0m (API use by library)\n")
    assert "| \x1b[33mAlgorithm\x1b[0m |" in report
    assert "| \x1b[31m    2\x1b[0m | 💥\n" in report
    assert "| AES " in report


def test_libraries_report_counts_rows_by_operation() -> None:
    findings = [
        finding("a.go", 1, MD5),
        finding("a.go", 2, {"primitive": "hash", "algorithm": "MD5"}),
    ]
    report = click.unstyle(libraries_report(findings))
    assert "| MD5       | hash      |" in report
    assert "| MD5       |           |" in report


def test_reports_flag_nothing_by_default() -> None:
    for report in (
        libraries_report(FINDINGS),
        algorithm_report(FINDINGS),
        operation_report(FINDINGS),
    ):
        assert "💥" not in report
        assert "\x1b[31m" not in report


def test_algorithm_report() -> None:
    border = "+" + "-" * 42 + "+"
    assert click.unstyle(algorithm_report(FINDINGS, "A*")).split("\n") == [
        "",
        "  AES (Matches by location)",
        border,
        "| Location | Symbol | Operation | Key size |",
        border,
        "| b.go#L1  | Sum    |           |          |",
        border,
    ]


def test_algorithm_report_filters_by_pattern() -> None:
    report = click.unstyle(algorithm_report(FINDINGS, "MD?"))
    assert "AES" not in report
    assert "| a.go#L3  | Sum    | hash      |          |" in report
    assert "| a.go#L4  " in report


def test_default_glob_selects_every_algorithm() -> None:
    findings = [
        finding("a.go", 1, {}),
        finding("b.go", 1, {"asset_type": "certificate"}),
        finding("c.go", 1, P256),
        finding("d.go", 1, None),
    ]
    report = click.unstyle(algorithm_report(findings))
    assert report == click.unstyle(algorithm_report([findings[2]]))
    assert "\n  P-256 (Matches by location)\n" in report
    assert "| Sum    |           |      256 |" in report


def test_algorithm_report_groups_by_the_algorithm_cell() -> None:
    key = {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
        "algorithm": "RSA",
    }
    signature = {"algorithm": "RSA", "primitive": "signature", "operation": "sign"}
    findings = [finding("a.go", 1, key), finding("a.go", 2, signature)]
    report = click.unstyle(algorithm_report(findings, "RSA"))
    assert report.count("(Matches by location)") == 1
    assert "\n  RSA (Matches by location)\n" in report
    assert "| a.go#L1  | Sum    |           |" in report
    assert "| a.go#L2  | Sum    | sign      |" in report


def test_algorithm_pattern_does_not_match_the_type() -> None:
    findings = [
        finding("a.go", 1, {"asset_type": "certificate"}),
        finding("b.go", 1, MD5),
    ]
    report = click.unstyle(algorithm_report(findings, "cert*"))
    assert report == ""


NOTHING_KNOWN = {
    "primitive": "aead",
    "algorithm": {"unknown": "set-elsewhere"},
    "operation": {"unknown": "set-elsewhere"},
}


def test_unresolved_algorithm_has_a_name_but_no_operation_or_size() -> None:
    findings = [finding("a.go", 1, NOTHING_KNOWN), finding("b.go", 1, AES)]
    libraries = click.unstyle(libraries_report(findings)).split("\n")
    assert libraries[5:7] == [
        "| Unknown   |           |          |     1 |",
        "| AES       |           |          |     1 |",
    ]
    operation = click.unstyle(operation_report(findings))
    assert "| a.go#L1  | Sum    | Unknown   |          |" in operation


def test_unresolved_algorithm_does_not_group_by_primitive() -> None:
    findings = [finding("a.go", 1, NOTHING_KNOWN)]
    assert algorithm_report(findings, "AEAD*") == ""
    for pattern in ("*", "Unknown"):
        report = click.unstyle(algorithm_report(findings, pattern))
        assert report.startswith("\n  Unknown (Matches by location)\n")
        assert "| a.go#L1  | Sum    |" in report


def test_titles_without_an_algorithm_or_type_read_unknown() -> None:
    nothing = {
        "primitive": {"unknown": "set-elsewhere"},
        "algorithm": {"unknown": "set-elsewhere"},
    }
    findings = [finding("a.go", 1, nothing)]
    for pattern in ("*", "Unknown"):
        report = click.unstyle(algorithm_report(findings, pattern))
        assert report.startswith("\n  Unknown (Matches by location)\n")


def test_empty_report() -> None:
    assert libraries_report([]) == ""
    assert algorithm_report([]) == ""
    assert operation_report([]) == ""


def test_operation_report() -> None:
    border = "+" + "-" * 42 + "+"
    assert click.unstyle(operation_report(FINDINGS)).split("\n") == [
        "",
        "  hash (Matches by location)",
        border,
        "| Location | Symbol | Algorithm | Key size |",
        border,
        "| a.go#L3  | Sum    | MD5       |          |",
        "| a.go#L4  | Sum    | MD5       |          |",
        border,
    ]


def test_operation_report_orders_operations_as_the_vocabulary() -> None:
    findings = [
        finding(
            "a.go",
            1,
            {"primitive": "hash", "algorithm": "MD5", "operation": {"unknown": "x"}},
        ),
        finding(
            "a.go",
            2,
            {"primitive": "signature", "algorithm": "Ed25519", "operation": "verify"},
        ),
        finding(
            "a.go",
            3,
            {"primitive": "signature", "algorithm": "Ed25519", "operation": "sign"},
        ),
        finding("a.go", 4, MD5),
        finding(
            "a.go",
            5,
            {"primitive": "block-cipher", "algorithm": "AES", "operation": "encrypt"},
        ),
    ]
    report = click.unstyle(operation_report(findings))
    titles = [line for line in report.split("\n") if "(Matches by location)" in line]
    assert titles == [
        f"  {operation} (Matches by location)"
        for operation in ("encrypt", "hash", "sign", "verify", "unknown")
    ]


def test_operation_report_lists_uses_under_each_possible_operation() -> None:
    signs = {
        "primitive": "signature",
        "algorithm": "Ed25519",
        "operation": ["sign", "verify"],
    }
    report = click.unstyle(operation_report([finding("b.go", 7, signs)]))
    row = "| b.go#L7  | Sum    | Ed25519   |      256 |"
    assert report.count(row) == 2
    assert "\n  sign (Matches by location)\n" in report
    assert "\n  verify (Matches by location)\n" in report


def test_operation_report_leaves_out_uses_without_an_operation() -> None:
    findings = [
        finding("a.go", 1, AES),
        finding("b.go", 1, {}),
        finding("c.go", 1, None),
    ]
    assert operation_report(findings) == ""


def test_operation_report_sorts_rows_by_location() -> None:
    findings = [
        finding("b.go", 1, MD5),
        finding("a.go", 9, MD5),
        finding("a.go", 2, MD5),
    ]
    report = click.unstyle(operation_report(findings))
    locations = [line.split()[1] for line in report.split("\n") if ".go#" in line]
    assert locations == ["a.go#L2", "a.go#L9", "b.go#L1"]


def test_operation_report_filters_by_pattern() -> None:
    findings = [
        finding(
            "a.go",
            1,
            {"primitive": "signature", "algorithm": "Ed25519", "operation": "sign"},
        ),
        finding(
            "a.go",
            2,
            {"primitive": "signature", "algorithm": "Ed25519", "operation": "verify"},
        ),
        finding(
            "a.go",
            3,
            {"primitive": "hash", "algorithm": "MD5", "operation": {"unknown": "x"}},
        ),
    ]
    report = click.unstyle(operation_report(findings, "[su]*"))
    assert "\n  sign (Matches by location)\n" in report
    assert "\n  unknown (Matches by location)\n" in report
    assert "verify" not in report


def test_operation_report_flags_titles_and_rows() -> None:
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = operation_report(findings, flagged=lambda f: f.library == "other")
    assert report.startswith("\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n")
    assert "| a.go#L3  | Sum    | MD5       |          |\n" in report
    assert "| \x1b[31mMD5      \x1b[0m | \x1b[31m        \x1b[0m | 💥\n" in report


LOCATION_BORDER = "+" + "-" * 42 + "+"


def test_algorithm_report_marks_flagged_rows() -> None:
    BORDER = LOCATION_BORDER
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = algorithm_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  MD5\x1b[0m (Matches by location) 💥\n"
        f"{BORDER}\n"
        "| \x1b[33mLocation\x1b[0m | \x1b[33mSymbol\x1b[0m"
        " | \x1b[33mOperation\x1b[0m | \x1b[33mKey size\x1b[0m |\n"
        f"{BORDER}\n"
        "| a.go#L3  | Sum    | hash      |          |\n"
        "| \x1b[31ma.go#L4 \x1b[0m | \x1b[31mSum   \x1b[0m"
        " | \x1b[31mhash     \x1b[0m | \x1b[31m        \x1b[0m | 💥\n"
        f"{BORDER}"
    )


def test_operation_report_marks_flagged_rows() -> None:
    BORDER = LOCATION_BORDER
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = operation_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n"
        f"{BORDER}\n"
        "| \x1b[33mLocation\x1b[0m | \x1b[33mSymbol\x1b[0m"
        " | \x1b[33mAlgorithm\x1b[0m | \x1b[33mKey size\x1b[0m |\n"
        f"{BORDER}\n"
        "| a.go#L3  | Sum    | MD5       |          |\n"
        "| \x1b[31ma.go#L4 \x1b[0m | \x1b[31mSum   \x1b[0m"
        " | \x1b[31mMD5      \x1b[0m | \x1b[31m        \x1b[0m | 💥\n"
        f"{BORDER}"
    )


def test_operation_report_flags_a_finding_in_each_of_its_operations() -> None:
    both = {
        "primitive": "signature",
        "algorithm": "ECDSA",
        "operation": ["sign", "verify"],
    }
    report = operation_report([finding("a.go", 1, both)], flagged=lambda f: True)
    assert "\x1b[31m\n  sign\x1b[0m (Matches by location) 💥\n" in report
    assert "\x1b[31m\n  verify\x1b[0m (Matches by location) 💥\n" in report
    assert report.count("| 💥\n") == 2


def test_libraries_row_flagged_when_any_finding_is() -> None:
    findings = [finding("a.go", 3, MD5), finding("b.go", 4, MD5)]
    report = libraries_report(findings, lambda f: f.location.start_line == 4)
    assert report.count("💥") == 1
    assert "| \x1b[31m    2\x1b[0m | 💥\n" in report


def rule(
    id: str, message: str, when: dict[str, Any], flag_unknown: bool = False
) -> Rule:
    items: list[tuple[str, Condition]] = []
    for name, value in when.items():
        if name == "security_bits":
            items.append((name, Number(lt=value)))
        else:
            items.append((name, Text(frozenset({value}))))
    return Rule(id, message, Conditions(tuple(items)), flag_unknown)


ALPHA = Policy(
    "alpha",
    "Alpha.",
    (
        rule("A1", "No MD5.", {"family": "MD5"}),
        rule("A2", "Really no MD5.", {"algorithm": "MD5"}),
        rule("A3", "No DES.", {"family": "DES"}),
    ),
)
BETA = Policy(
    "beta",
    "Beta.",
    (
        rule("B1", "Too weak.", {"security_bits": 128}),
        rule("B2", "No curves.", {"basis": "elliptic-curve"}),
    ),
)
EITHER = {
    "algorithm": ["ECDSA", "RSA"],
    "primitive": "signature",
    "operation": "sign",
    "curve": {"unknown": "set-elsewhere"},
    "key_bits": {"unknown": "set-elsewhere"},
}
POLICY_FINDINGS = [
    finding("c.go", 2, AES),
    finding("a.go", 3, MD5),
    finding(
        "b.go",
        1,
        {"primitive": "block-cipher", "algorithm": "DES", "operation": "encrypt"},
    ),
    finding("d.go", 5, EITHER),
    finding("e.go", 9, None),
]


def policy_results(*policies: Policy) -> Callable[[Finding], tuple[PolicyResult, ...]]:
    return Checker(policies, default_registry()).results


def test_policy_report() -> None:
    report = click.unstyle(policy_report(POLICY_FINDINGS, policy_results(ALPHA, BETA)))
    assert report == POLICY_REPORT


def test_policy_report_keeps_same_rule_id_in_separate_tables() -> None:
    alpha = Policy("Alpha", "Alpha.", (rule("Shared", "No MD5.", {"family": "MD5"}),))
    beta = Policy("beta", "Beta.", (rule("Shared", "No DES.", {"family": "DES"}),))
    results = policy_results(alpha, beta)
    report = policy_report(POLICY_FINDINGS, results, {Status.VIOLATION})
    first, second = click.unstyle(report).split("\n\n")
    assert first.startswith("\n  Alpha: Shared (Policy violations)\n")
    assert second.startswith("  beta: Shared (Policy violations)\n")
    assert "a.go#L3" in first and "b.go#L1" not in first
    assert "b.go#L1" in second and "a.go#L3" not in second


def test_policy_report_colors() -> None:
    report = policy_report(POLICY_FINDINGS, policy_results(ALPHA, BETA))
    assert report.startswith("\x1b[31m\n  alpha: A1\x1b[0m (Policy violations)\n+")
    assert "\x1b[34m\n  alpha\x1b[0m (Unknown)\n+" in report
    # Rows are never colored; the title carries the flag.
    assert "\x1b[31m|" not in report and "| \x1b[31m" not in report


def test_policy_report_flagged_unknown_title() -> None:
    flagging = replace(
        BETA, rules=tuple(replace(r, flag_unknown=True) for r in BETA.rules)
    )
    report = policy_report(POLICY_FINDINGS, policy_results(ALPHA, flagging))
    assert "\x1b[31m\n  beta\x1b[0m (Unknown)\n+" in report
    assert "\x1b[34m\n  alpha\x1b[0m (Unknown)\n+" in report


def test_policy_report_shows_only_the_given_statuses() -> None:
    results = policy_results(ALPHA, BETA)
    violations = click.unstyle(
        policy_report(POLICY_FINDINGS, results, {Status.VIOLATION})
    )
    # The columns fit the tables shown, without the unknown findings' cells.
    shown = POLICY_REPORT[: POLICY_REPORT.index("\n\n  alpha (Unknown)")]
    shown = shown.replace("-" * 57, "-" * 54)
    shown = shown.replace("| Algorithm    |", "| Algorithm |")
    for algorithm in ("MD5", "DES"):
        shown = shown.replace(f"| {algorithm}          |", f"| {algorithm}       |")
    assert violations == shown
    unknown = click.unstyle(policy_report(POLICY_FINDINGS, results, {Status.UNKNOWN}))
    assert "Policy violations" not in unknown
    unknown_border = POLICY_BORDER
    unknown_header = POLICY_HEADER
    assert unknown == (
        "\n"
        "  alpha (Unknown)\n"
        + unknown_border
        + unknown_header
        + unknown_border
        + "| e.go#L9  | Sum    |              |           |          |\n"
        + unknown_border
        + "\n"
        "  beta (Unknown)\n"
        + unknown_border
        + unknown_header
        + unknown_border
        + "| d.go#L5  | Sum    | ECDSA or RSA | sign      |          |\n"
        + "| e.go#L9  | Sum    |              |           |          |\n"
        + unknown_border[:-1]
    )


def test_policy_report_empty() -> None:
    assert policy_report([], policy_results(ALPHA)) == ""
    ok = [finding("a.go", 1, {"primitive": "hash", "algorithm": "SHA-256"})]
    assert policy_report(ok, policy_results(ALPHA)) == ""


POLICY_BORDER = "+" + "-" * 57 + "+\n"
POLICY_HEADER = "| Location | Symbol | Algorithm    | Operation | Key size |\n"
POLICY_REPORT = (
    "\n"
    + "  alpha: A1 (Policy violations)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| a.go#L3  | Sum    | MD5          | hash      |          |\n"
    + POLICY_BORDER
    + "\n"
    + "  alpha: A2 (Policy violations)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| a.go#L3  | Sum    | MD5          | hash      |          |\n"
    + POLICY_BORDER
    + "\n"
    + "  alpha: A3 (Policy violations)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| b.go#L1  | Sum    | DES          | encrypt   |       56 |\n"
    + POLICY_BORDER
    + "\n"
    + "  beta: B1 (Policy violations)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| b.go#L1  | Sum    | DES          | encrypt   |       56 |\n"
    + POLICY_BORDER
    + "\n"
    + "  alpha (Unknown)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| e.go#L9  | Sum    |              |           |          |\n"
    + POLICY_BORDER
    # B1 is false for AES, whose bits are unknown: flag only on evidence.
    + "\n"
    + "  beta (Unknown)\n"
    + POLICY_BORDER
    + POLICY_HEADER
    + POLICY_BORDER
    + "| d.go#L5  | Sum    | ECDSA or RSA | sign      |          |\n"
    + "| e.go#L9  | Sum    |              |           |          |\n"
    + "+"
    + "-" * 57
    + "+"
)


def test_columns_are_as_wide_as_their_widest_cell_or_header() -> None:
    findings = [finding("a.go", 3, MD5), finding("b/c.go", 1, MD5, library="other")]
    assert click.unstyle(libraries_report(findings)).split("\n")[2:7] == [
        "+" + "-" * 42 + "+",
        "| Algorithm | Operation | Key size | Calls |",
        "+" + "-" * 42 + "+",
        "| MD5       | hash      |          |     1 |",
        "+" + "-" * 42 + "+",
    ]


def test_only_explicitly_unresolved_algorithms_enter_unknown() -> None:
    cases = [
        None,
        {},
        {"asset_type": "utility", "operation": "compare"},
        NOTHING_KNOWN,
        {
            "asset_type": "related-crypto-material",
            "related_material": "key",
            "algorithm": {"unknown": "runtime-value"},
        },
        P256,
    ]
    findings = [finding("x.go", line, c) for line, c in enumerate(cases, 1)]
    assert [
        f.to_dict(default_registry()).get("classification") for f in findings[:2]
    ] == [None, {}]
    assert algorithm_report(findings) == algorithm_report(findings[3:])
    assert algorithm_report(findings, "Unknown") == algorithm_report(findings[3:5])
    assert algorithm_report(findings, "Unknown").count("x.go#") == 2
    assert "  Unknown (Matches by location)" in click.unstyle(
        algorithm_report(findings)
    )
    assert "x.go#L3" in operation_report(findings, "compare")
    assert operation_report(findings, "reference") == ""
    assert operation_report(findings, "unknown").count("x.go#") == 1
    library = click.unstyle(libraries_report(findings))
    assert library.splitlines()[5:-1] == [
        "|           |           |          |     2 |",
        "| Unknown   |           |          |     2 |",
        "|           | compare   |          |     1 |",
        "| P-256     |           |      256 |     1 |",
    ]


def test_library_groups_by_displayed_values_and_flags_merged_rows() -> None:
    des = {"algorithm": "DES", "primitive": "block-cipher", "operation": "encrypt"}
    material = {
        "asset_type": "related-crypto-material",
        "algorithm": "DES",
        "related_material": "key",
        "operation": "encrypt",
    }
    first = finding("a.go", 1, des)
    second = replace(finding("b.go", 2, material), symbol="Other")
    findings = [
        first,
        second,
        finding("a.go", 3, des | {"key_bits": 40}),
        finding("a.go", 4, des | {"key_bits": {"unknown": "runtime-value"}}),
        finding("a.go", 5, None),
        replace(first, library="other"),
    ]
    assert first.columns.type != second.columns.type
    report = libraries_report(findings, lambda f: f == second)
    assert report.count("💥") == 1
    assert click.unstyle(report).splitlines()[5:9] == [
        "| DES       | encrypt   |       56 |     2 | 💥",
        "| DES       | encrypt   |       40 |     1 |",
        "| DES       | encrypt   |          |     1 |",
        "|           |           |          |     1 |",
    ]
    assert click.unstyle(report).splitlines()[-2] == (
        "| DES       | encrypt   |       56 |     1 |"
    )


def test_operation_alternatives_count_once_in_libraries() -> None:
    data = {"algorithm": "Ed25519", "operation": ["verify", "sign"]}
    findings = [finding("a.go", 1, data)]
    assert operation_report(findings).count("a.go#L1") == 2
    assert algorithm_report(findings).count("a.go#L1") == 1
    assert click.unstyle(libraries_report(findings)).splitlines()[5:-1] == [
        "| Ed25519   | sign or verify |      256 |     1 |"
    ]


def test_location_reports_sort_same_line_by_column() -> None:
    left = replace(FINDINGS[0], symbol="Z")
    right = replace(left, symbol="A", location=replace(left.location, start_column=6))
    for report in (
        algorithm_report([right, left]),
        operation_report([right, left]),
        policy_report(
            [right, left], policy_results(replace(ALPHA, rules=ALPHA.rules[:1]))
        ),
    ):
        assert [
            line.split("|")[2].strip()
            for line in report.splitlines()
            if "a.go#L3" in line
        ] == ["Z", "A"]


@pytest.mark.parametrize("width", [80, 100, 120])
def test_long_symbols_on_a_terminal(
    width: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", str(width))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    long = replace(FINDINGS[0], symbol="CertificateBuilder." + "long_name_" * 9)
    report = algorithm_report([FINDINGS[2], long], flagged=lambda f: f == long)
    lines = click.unstyle(report).splitlines()
    assert lines[5].startswith("| b.go#L1  | Sum ")
    assert len({len(line) for line in lines if line.startswith("+")}) == 1
    assert max(len(line) + line.count("💥") for line in lines) == width
    assert lines.count(lines[3]) == 2
    assert lines[12].startswith("| a.go#L3  | CertificateBuilder.")
    assert lines[12].endswith(" | 💥")
    assert report.count("💥") == 2
    parts = lines[12:-1]
    assert "".join(line.split("|")[2].strip() for line in parts) == long.symbol
    assert report.count("\x1b[31m") == 1 + 4 * len(parts)


def test_location_can_overflow_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    path = "nested/" * 14 + "filename.go"
    item = finding(path, 123, MD5)
    item = replace(item, location=replace(item.location, end_line=145))
    report = click.unstyle(algorithm_report([item]))
    assert f"| {path}#L123-L145 | Sum    | hash      |          |" in report


@pytest.mark.parametrize(
    ("field", "name"), [("curve", "P-256"), ("group", "ffdhe2048")]
)
def test_known_parameter_with_unresolved_scheme(field: str, name: str) -> None:
    data = {
        "algorithm": {"unknown": "set-elsewhere"},
        field: name,
        "operation": "configure",
    }
    findings = [finding("a.go", 1, data)]
    assert algorithm_report(findings, "Unknown") == ""
    assert algorithm_report(findings, name).count("a.go#L1") == 1
    assert name in operation_report(findings, "configure")
    assert name in libraries_report(findings)


def test_unicode_locations_and_symbols_align_when_redirected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    first = replace(finding("密钥.py", 1, MD5), symbol="签名密钥")
    second = replace(finding("cafe\u0301.py", 2, MD5), symbol="cafe\u0301")
    lines = click.unstyle(algorithm_report([first, second])).splitlines()
    assert lines[2] == "+" + "-" * 46 + "+"
    assert lines[3] == "| Location   | Symbol   | Operation | Key size |"
    assert lines[5:7] == [
        "| cafe\u0301.py#L2 | cafe\u0301     | hash      |          |",
        "| 密钥.py#L1 | 签名密钥 | hash      |          |",
    ]


@pytest.mark.parametrize("filename", ["密钥.py", "cafe\u0301.py"])
def test_terminal_wraps_symbols_by_display_width(
    filename: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "50")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    item = replace(finding(filename, 1, MD5), symbol="密钥xye\u0301甲乙丙丁z")
    report = algorithm_report([item], flagged=lambda f: True)
    lines = click.unstyle(report).splitlines()
    assert lines[2] == "+" + "-" * 45 + "+"
    assert lines[3] == "| Location   | Symbol  | Operation | Key size |"
    assert lines[5:-1] == [
        f"| {filename}#L1 | 密钥xye\u0301 | hash      |          | 💥",
        "|            | 甲乙丙  |           |          |",
        "|            | 丁z     |           |          |",
    ]
    assert "".join(line.split("|")[2].strip() for line in lines[5:-1]) == item.symbol
    assert report.count("\x1b[31m") == 13
