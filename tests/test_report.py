from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import click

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
    hotspots_report,
    libraries_report,
    operation_report,
    policy_report,
)

MD5 = {"algorithm": "MD5", "operation": "hash"}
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
    BORDER = "+" + "-" * 86 + "+"
    assert click.unstyle(libraries_report(FINDINGS)) == (
        "\n  crypto (API use by library)\n"
        f"{BORDER}\n"
        "| Algorithm                      | Type            | Operation       |"
        "    Bits | Calls |\n"
        f"{BORDER}\n"
        "| MD5                            | hash            | hash            |"
        "         |     2 |\n"
        "| AES                            | block cipher    |                 |"
        "         |     1 |\n"
        f"{BORDER}"
    )


def test_libraries_report_colors_and_flags() -> None:
    report = libraries_report(FINDINGS, lambda f: f.columns.algorithm == "MD5")
    assert report.startswith("\x1b[34m\n  crypto\x1b[0m (API use by library)\n")
    assert "| \x1b[33mAlgorithm                     \x1b[0m |" in report
    assert "| \x1b[31m    2\x1b[0m | 💥\n" in report
    assert "| AES " in report


def test_libraries_report_counts_rows_by_all_four_columns() -> None:
    findings = [finding("a.go", 1, MD5), finding("a.go", 2, {"algorithm": "MD5"})]
    report = click.unstyle(libraries_report(findings))
    assert (
        "| MD5                            | hash            | hash            |"
        in report
    )
    assert (
        "| MD5                            | hash            |                 |"
        in report
    )


def test_reports_flag_nothing_by_default() -> None:
    for report in (
        libraries_report(FINDINGS),
        hotspots_report(FINDINGS),
        algorithm_report(FINDINGS),
        operation_report(FINDINGS),
    ):
        assert "💥" not in report
        assert "\x1b[31m" not in report


def test_hotspots_report() -> None:
    report = click.unstyle(hotspots_report(FINDINGS))
    assert "\n  MD5 (Hotspots by algorithm)\n" in report
    row = f"| {'a.go':50} | hash            |     2 |\n"
    assert row in report
    assert "\n  AES (Hotspots by algorithm)\n" in report


def test_hotspots_report_flags_titles() -> None:
    report = hotspots_report(FINDINGS, lambda f: f.columns.algorithm == "MD5")
    assert "\x1b[31m\n  MD5\x1b[0m (Hotspots by algorithm) 💥\n" in report
    assert "\x1b[34m\n  AES\x1b[0m (Hotspots by algorithm)\n" in report


def test_hotspots_report_lists_the_ten_files_with_most_uses() -> None:
    findings = [
        finding(f"{index:02}.go", line, MD5)
        for index in range(12)
        for line in range(index + 1)
    ]
    report = click.unstyle(hotspots_report(findings))
    assert "| 11.go " in report
    assert "| 02.go " in report
    assert "| 01.go " not in report


def test_algorithm_report() -> None:
    border = "+" + "-" * 73 + "+"
    assert click.unstyle(algorithm_report(FINDINGS, "A*")).split("\n") == [
        "",
        "  AES (Matches by location)",
        border,
        "| Location                  | Type            | Operation       |    Bits |",
        border,
        "| b.go#L1                   | block cipher    |                 |         |",
        border,
    ]


def test_algorithm_report_filters_by_pattern() -> None:
    report = click.unstyle(algorithm_report(FINDINGS, "MD?"))
    assert "AES" not in report
    row = "| a.go#L3                   | hash            | hash            |         |"
    assert row in report
    assert "| a.go#L4    " in report


def test_default_glob_selects_every_algorithm() -> None:
    findings = [
        finding("a.go", 1, {}),
        finding("b.go", 1, {"asset_type": "certificate"}),
        finding("c.go", 1, P256),
        finding("d.go", 1, None),
    ]
    report = click.unstyle(algorithm_report(findings))
    # Uses without an algorithm are titled by their type.
    for title in ("library", "certificate", "P-256", "unclassified"):
        assert f"\n  {title} (Matches by location)\n" in report
    assert "| domain parameters |                 |     128 |" in report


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
    assert "| a.go#L1                   | private key     |" in report
    assert "| a.go#L2                   | signature       | sign            |" in report


def test_algorithm_pattern_matches_the_type_of_uses_without_an_algorithm() -> None:
    findings = [
        finding("a.go", 1, {"asset_type": "certificate"}),
        finding("b.go", 1, MD5),
    ]
    report = click.unstyle(algorithm_report(findings, "cert*"))
    assert report.startswith("\n  certificate (Matches by location)\n")
    assert "MD5" not in report


NOTHING_KNOWN = {
    "primitive": ["aead", "block-cipher"],
    "algorithm": {"unknown": "set-elsewhere"},
    "operation": {"unknown": "set-elsewhere"},
}


def test_unknown_cells_are_empty() -> None:
    findings = [finding("a.go", 1, NOTHING_KNOWN), finding("b.go", 1, AES)]
    libraries = click.unstyle(libraries_report(findings)).split("\n")
    assert libraries[5:7] == [
        "|                                | AEAD or block cipher | "
        "                |         |     1 |",
        "| AES                            | block cipher         | "
        "                |         |     1 |",
    ]
    operation = click.unstyle(operation_report(findings))
    row = "| a.go#L1                   |                 | AEAD or block cipher |  "
    assert row in operation


def test_titles_without_an_algorithm_read_the_type() -> None:
    findings = [finding("a.go", 1, NOTHING_KNOWN)]
    hotspots = click.unstyle(hotspots_report(findings))
    assert hotspots.startswith("\n  AEAD or block cipher (Hotspots by algorithm)\n")
    for pattern in ("*", "AEAD*"):
        report = click.unstyle(algorithm_report(findings, pattern))
        assert report.startswith("\n  AEAD or block cipher (Matches by location)\n")
        assert "| a.go#L1                   | AEAD or block cipher |  " in report


def test_titles_without_an_algorithm_or_type_read_unknown() -> None:
    nothing = {
        "primitive": {"unknown": "set-elsewhere"},
        "algorithm": {"unknown": "set-elsewhere"},
    }
    findings = [finding("a.go", 1, nothing)]
    hotspots = click.unstyle(hotspots_report(findings))
    assert hotspots.startswith("\n  unknown (Hotspots by algorithm)\n")
    for pattern in ("*", "unknown"):
        report = click.unstyle(algorithm_report(findings, pattern))
        assert report.startswith("\n  unknown (Matches by location)\n")


def test_empty_report() -> None:
    assert libraries_report([]) == ""


def test_operation_report() -> None:
    border = "+" + "-" * 73 + "+"
    assert click.unstyle(operation_report(FINDINGS)).split("\n") == [
        "",
        "  hash (Matches by location)",
        border,
        "| Location                  | Algorithm       | Type            |    Bits |",
        border,
        "| a.go#L3                   | MD5             | hash            |         |",
        "| a.go#L4                   | MD5             | hash            |         |",
        border,
    ]


def test_operation_report_orders_operations_as_the_vocabulary() -> None:
    findings = [
        finding("a.go", 1, {"algorithm": "MD5", "operation": {"unknown": "x"}}),
        finding("a.go", 2, {"algorithm": "Ed25519", "operation": "verify"}),
        finding("a.go", 3, {"algorithm": "Ed25519", "operation": "sign"}),
        finding("a.go", 4, MD5),
        finding("a.go", 5, {"algorithm": "AES", "operation": "encrypt"}),
    ]
    report = click.unstyle(operation_report(findings))
    titles = [line for line in report.split("\n") if "(Matches by location)" in line]
    assert titles == [
        f"  {operation} (Matches by location)"
        for operation in ("encrypt", "hash", "sign", "verify", "unknown")
    ]


def test_operation_report_lists_uses_under_each_possible_operation() -> None:
    signs = {"algorithm": "Ed25519", "operation": ["sign", "verify"]}
    report = click.unstyle(operation_report([finding("b.go", 7, signs)]))
    row = "| b.go#L7                   | Ed25519         | signature       |     128 |"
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
        finding("a.go", 1, {"algorithm": "Ed25519", "operation": "sign"}),
        finding("a.go", 2, {"algorithm": "Ed25519", "operation": "verify"}),
        finding("a.go", 3, {"algorithm": "MD5", "operation": {"unknown": "x"}}),
    ]
    report = click.unstyle(operation_report(findings, "[su]*"))
    assert "\n  sign (Matches by location)\n" in report
    assert "\n  unknown (Matches by location)\n" in report
    assert "verify" not in report


def test_operation_report_flags_titles_and_rows() -> None:
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = operation_report(findings, flagged=lambda f: f.library == "other")
    assert report.startswith("\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n")
    row = (
        "| a.go#L3                   | MD5             | hash            |         |\n"
    )
    assert row in report
    assert "| \x1b[31mhash           \x1b[0m | \x1b[31m       \x1b[0m | 💥\n" in report


def test_operation_and_algorithm_reports_share_column_widths() -> None:
    wide = {"algorithm": "AES-GCM", "key_bits": 256, "operation": "encrypt"}
    findings = [finding("a/very/long/path/to/the/file.go", 1, wide)]
    operation = click.unstyle(operation_report(findings)).split("\n")
    algorithm = click.unstyle(algorithm_report(findings)).split("\n")
    assert len(operation[2]) == len(algorithm[2]) == 84


LOCATION_BORDER = "+" + "-" * 73 + "+"


def test_algorithm_report_marks_flagged_rows() -> None:
    BORDER = LOCATION_BORDER
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = algorithm_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  MD5\x1b[0m (Matches by location) 💥\n"
        f"{BORDER}\n"
        "| \x1b[33mLocation                 \x1b[0m | \x1b[33mType           \x1b[0m"
        " | \x1b[33mOperation      \x1b[0m | \x1b[33m   Bits\x1b[0m |\n"
        f"{BORDER}\n"
        "| a.go#L3                   | hash            | hash            |         |\n"
        "| \x1b[31ma.go#L4                  \x1b[0m | \x1b[31mhash           \x1b[0m"
        " | \x1b[31mhash           \x1b[0m | \x1b[31m       \x1b[0m | 💥\n"
        f"{BORDER}"
    )


def test_operation_report_marks_flagged_rows() -> None:
    BORDER = LOCATION_BORDER
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = operation_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n"
        f"{BORDER}\n"
        "| \x1b[33mLocation                 \x1b[0m | \x1b[33mAlgorithm      \x1b[0m"
        " | \x1b[33mType           \x1b[0m | \x1b[33m   Bits\x1b[0m |\n"
        f"{BORDER}\n"
        "| a.go#L3                   | MD5             | hash            |         |\n"
        "| \x1b[31ma.go#L4                  \x1b[0m | \x1b[31mMD5            \x1b[0m"
        " | \x1b[31mhash           \x1b[0m | \x1b[31m       \x1b[0m | 💥\n"
        f"{BORDER}"
    )


def test_operation_report_flags_a_finding_in_each_of_its_operations() -> None:
    both = {"algorithm": "ECDSA", "operation": ["sign", "verify"]}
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
    (
        rule("A1", "No MD5.", {"family": "MD5"}),
        rule("A2", "Really no MD5.", {"algorithm": "MD5"}),
        rule("A3", "No DES.", {"family": "DES"}),
    ),
)
BETA = Policy(
    "beta",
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
    finding("b.go", 1, {"algorithm": "DES", "operation": "encrypt"}),
    finding("d.go", 5, EITHER),
    finding("e.go", 9, None),
]


def policy_results(*policies: Policy) -> Callable[[Finding], tuple[PolicyResult, ...]]:
    return Checker(policies, default_registry()).results


def test_policy_report() -> None:
    report = click.unstyle(policy_report(POLICY_FINDINGS, policy_results(ALPHA, BETA)))
    assert report == POLICY_REPORT


def test_policy_report_colors() -> None:
    report = policy_report(POLICY_FINDINGS, policy_results(ALPHA, BETA))
    assert report.startswith("\x1b[31m\n  alpha A1\x1b[0m (Policy violations) 💥\n+")
    assert "\x1b[34m\n  alpha\x1b[0m (Unknown)\n+" in report
    # Rows are never colored; the title carries the flag.
    assert "\x1b[31m|" not in report and "| \x1b[31m" not in report
    flagging = Policy("beta", tuple(replace(r, flag_unknown=True) for r in BETA.rules))
    report = policy_report(POLICY_FINDINGS, policy_results(ALPHA, flagging))
    assert "\x1b[31m\n  beta\x1b[0m (Unknown) 💥\n+" in report
    assert "\x1b[34m\n  alpha\x1b[0m (Unknown)\n+" in report


def test_policy_report_shows_only_the_given_statuses() -> None:
    results = policy_results(ALPHA, BETA)
    violations = click.unstyle(
        policy_report(POLICY_FINDINGS, results, {Status.VIOLATION})
    )
    assert "(Unknown)" not in violations
    assert violations == POLICY_REPORT[: POLICY_REPORT.index("\n\n  alpha (Unknown)")]
    unknown = click.unstyle(policy_report(POLICY_FINDINGS, results, {Status.UNKNOWN}))
    assert "Policy violations" not in unknown
    assert unknown == POLICY_REPORT[POLICY_REPORT.index("\n  alpha (Unknown)") :]


def test_policy_report_empty() -> None:
    assert policy_report([], policy_results(ALPHA)) == ""
    ok = [finding("a.go", 1, {"algorithm": "SHA-256"})]
    assert policy_report(ok, policy_results(ALPHA)) == ""


POLICY_REPORT = (
    "\n"
    + "  alpha A1 (Policy violations) 💥\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| a.go#L3                   | MD5                            | hash   "
    + "         | hash            |         |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "\n"
    + "  alpha A2 (Policy violations) 💥\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| a.go#L3                   | MD5                            | hash   "
    + "         | hash            |         |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "\n"
    + "  alpha A3 (Policy violations) 💥\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| b.go#L1                   | DES                            | block c"
    + "ipher    | encrypt         |      56 |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "\n"
    + "  beta B1 (Policy violations) 💥\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| b.go#L1                   | DES                            | block c"
    + "ipher    | encrypt         |      56 |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "\n"
    + "  alpha (Unknown)\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| e.go#L9                   |                                | unclass"
    + "ified    |                 |         |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "\n"
    # B1 is false for AES, whose bits are unknown: flag only on evidence.
    + "  beta (Unknown)\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| Location                  | Algorithm                      | Type   "
    + "         | Operation       |    Bits |\n"
    + "+"
    + "-" * 106
    + "+\n"
    + "| d.go#L5                   | ECDSA or RSA                   | signatu"
    + "re       | sign            |         |\n"
    + "| e.go#L9                   |                                | unclass"
    + "ified    |                 |         |\n"
    + "+"
    + "-" * 106
    + "+"
)
