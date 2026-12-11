from pathlib import Path
from typing import Any

import click

from cryptogrep.classification import Classification, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.registry import default_registry
from cryptogrep.report import (
    algorithm_report,
    hotspots_report,
    libraries_report,
    operation_report,
)

MD5 = {"algorithm": "MD5", "operation": "hash"}
AES = {"algorithm": "AES", "key_bits": {"unknown": "runtime-value"}}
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
        "+--------------------------------------------------------------------+\n"
        "| Algorithm                      | Operation       |    Bits | Calls |\n"
        "+--------------------------------------------------------------------+\n"
        "| MD5                            | hash            |         |     2 |\n"
        "| AES                            |                 | unknown |     1 |\n"
        "+--------------------------------------------------------------------+"
    )


def test_libraries_report_colors_and_flags() -> None:
    report = libraries_report(FINDINGS, lambda f: f.columns.algorithm == "MD5")
    assert report.startswith("\x1b[34m\n  crypto\x1b[0m (API use by library)\n")
    assert "| \x1b[33mAlgorithm                     \x1b[0m |" in report
    assert "| \x1b[31m    2\x1b[0m | 💥\n" in report
    assert "| AES " in report


def test_libraries_report_counts_rows_by_all_three_columns() -> None:
    findings = [finding("a.go", 1, MD5), finding("a.go", 2, {"algorithm": "MD5"})]
    report = click.unstyle(libraries_report(findings))
    assert "| MD5                            | hash            |" in report
    assert "| MD5                            |                 |" in report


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
    assert "| a.go                                               |     2 |\n" in report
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
    border = "+" + "-" * 55 + "+"
    assert click.unstyle(algorithm_report(FINDINGS, "A*")).split("\n") == [
        "",
        "  AES (Matches by location)",
        border,
        "| Location                  | Operation       |    Bits |",
        border,
        "| b.go#L1-L1                |                 | unknown |",
        border,
    ]


def test_algorithm_report_filters_by_pattern() -> None:
    report = click.unstyle(algorithm_report(FINDINGS, "MD?"))
    assert "AES" not in report
    assert "| a.go#L3-L3                | hash            |         |" in report
    assert "| a.go#L4-L4 " in report


def test_default_glob_selects_every_algorithm() -> None:
    findings = [
        finding("a.go", 1, {}),
        finding("b.go", 1, {"asset_type": "certificate"}),
        finding("c.go", 1, P256),
        finding("d.go", 1, None),
    ]
    report = click.unstyle(algorithm_report(findings))
    for title in ("library", "certificate", "domain parameters (P-256)"):
        assert f"\n  {title} (Matches by location)\n" in report
    assert "\n  unclassified (Matches by location)\n" in report
    assert "|     128 |" in report


def test_empty_report() -> None:
    assert libraries_report([]) == ""


def test_operation_report() -> None:
    border = "+" + "-" * 55 + "+"
    assert click.unstyle(operation_report(FINDINGS)).split("\n") == [
        "",
        "  hash (Matches by location)",
        border,
        "| Location                  | Algorithm       |    Bits |",
        border,
        "| a.go#L3-L3                | MD5             |         |",
        "| a.go#L4-L4                | MD5             |         |",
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
    row = "| b.go#L7-L7                | Ed25519         |     128 |"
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
    assert locations == ["a.go#L2-L2", "a.go#L9-L9", "b.go#L1-L1"]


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
    assert "| a.go#L3-L3                | MD5             |         |\n" in report
    assert "| \x1b[31mMD5            \x1b[0m | \x1b[31m       \x1b[0m | 💥\n" in report


def test_operation_and_algorithm_reports_share_column_widths() -> None:
    wide = {"algorithm": "AES-GCM", "key_bits": 256, "operation": "encrypt"}
    findings = [finding("a/very/long/path/to/the/file.go", 1, wide)]
    operation = click.unstyle(operation_report(findings)).split("\n")
    algorithm = click.unstyle(algorithm_report(findings)).split("\n")
    assert len(operation[2]) == len(algorithm[2]) == 69


def test_algorithm_report_marks_flagged_rows() -> None:
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = algorithm_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  MD5\x1b[0m (Matches by location) 💥\n"
        "+-------------------------------------------------------+\n"
        "| \x1b[33mLocation                 \x1b[0m | \x1b[33mOperation      \x1b[0m"
        " | \x1b[33m   Bits\x1b[0m |\n"
        "+-------------------------------------------------------+\n"
        "| a.go#L3-L3                | hash            |         |\n"
        "| \x1b[31ma.go#L4-L4               \x1b[0m | \x1b[31mhash           \x1b[0m"
        " | \x1b[31m       \x1b[0m | 💥\n"
        "+-------------------------------------------------------+"
    )


def test_operation_report_marks_flagged_rows() -> None:
    findings = [finding("a.go", 3, MD5), finding("a.go", 4, MD5, library="other")]
    report = operation_report(findings, flagged=lambda f: f.library == "other")
    assert report == (
        "\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n"
        "+-------------------------------------------------------+\n"
        "| \x1b[33mLocation                 \x1b[0m | \x1b[33mAlgorithm      \x1b[0m"
        " | \x1b[33m   Bits\x1b[0m |\n"
        "+-------------------------------------------------------+\n"
        "| a.go#L3-L3                | MD5             |         |\n"
        "| \x1b[31ma.go#L4-L4               \x1b[0m | \x1b[31mMD5            \x1b[0m"
        " | \x1b[31m       \x1b[0m | 💥\n"
        "+-------------------------------------------------------+"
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
