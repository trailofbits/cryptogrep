from pathlib import Path

import click

from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.report import api_type_report, hotspots_report, libraries_report


def finding(path: str, line: int, api_type: str, library: str = "crypto") -> Finding:
    file = SourceFile(Path("/src") / path, LocalOrigin())
    return Finding(
        location=Location(file, line, 2, line, 9),
        root=Path("/src"),
        text="md5.Sum",
        library=library,
        module="crypto/md5",
        api_type=api_type,
    )


FINDINGS = [
    finding("a.go", 3, "algorithm/hash/MD5"),
    finding("a.go", 4, "algorithm/hash/MD5"),
    finding("b.go", 1, "algorithm/hash/SHA2"),
]


def test_libraries_report() -> None:
    assert click.unstyle(libraries_report(FINDINGS)) == (
        "\n  crypto (API use by library)\n"
        "+------------------------------------------------------------+\n"
        "| API type                                           | Calls |\n"
        "+------------------------------------------------------------+\n"
        "| algorithm/hash/MD5                                 |     2 | 💥\n"
        "| algorithm/hash/SHA2                                |     1 |\n"
        "+------------------------------------------------------------+"
    )


def test_libraries_report_colors() -> None:
    report = libraries_report(FINDINGS)
    assert report.startswith("\x1b[34m\n  crypto\x1b[0m (API use by library)\n")
    assert (
        "| \x1b[33mAPI type                                          \x1b[0m |"
        in report
    )
    assert "| \x1b[31m    2\x1b[0m | 💥\n" in report


def test_hotspots_report() -> None:
    report = click.unstyle(hotspots_report(FINDINGS))
    assert "\n  algorithm/hash/MD5 (Hotspots by API type) 💥\n" in report
    assert "| a.go                                               |     2 |\n" in report
    assert "\n  algorithm/hash/SHA2 (Hotspots by API type)\n" in report


def test_hotspots_report_lists_the_ten_files_with_most_uses() -> None:
    findings = [
        finding(f"{index:02}.go", line, "algorithm/hash/SHA2")
        for index in range(12)
        for line in range(index + 1)
    ]
    report = click.unstyle(hotspots_report(findings))
    assert "| 11.go " in report
    assert "| 02.go " in report
    assert "| 01.go " not in report


def test_api_type_report_filters_by_pattern() -> None:
    report = click.unstyle(api_type_report(FINDINGS, "hash/MD5"))
    assert "algorithm/hash/SHA2" not in report
    assert (
        "| a.go#L3-L3                | crypto          | md5.Sum         |\n" in report
    )
    assert "| a.go#L4-L4                | crypto          | md5.Sum         |" in report


def test_empty_report() -> None:
    assert libraries_report([]) == ""
