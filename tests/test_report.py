from pathlib import Path
from typing import Any

import click

from cryptogrep.classification import Classification, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.registry import default_registry
from cryptogrep.report import algorithm_report, hotspots_report, libraries_report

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
    border = "+" + "-" * 91 + "+"
    assert click.unstyle(algorithm_report(FINDINGS, "A*")).split("\n") == [
        "",
        "  AES (Matches by location)",
        border,
        "| Location                  | Library         | API             "
        "| Operation       |    Bits |",
        border,
        "| b.go#L1-L1                | crypto          | md5.Sum         "
        "|                 | unknown |",
        border,
    ]


def test_algorithm_report_filters_by_pattern() -> None:
    report = click.unstyle(algorithm_report(FINDINGS, "MD?"))
    assert "AES" not in report
    row = "| a.go#L3-L3                | crypto          | md5.Sum         | hash "
    assert row in report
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
