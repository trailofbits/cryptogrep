"""Preserve separate occurrences even when reports show the same location."""

from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import click
import pytest

from cryptogrep.policy import Checker, Status, load_policy
from cryptogrep.registry import default_registry
from cryptogrep.report import (
    algorithm_report,
    libraries_report,
    operation_report,
    policy_report,
)
from cryptogrep.scanner import create_scanner

FIXTURES = Path(__file__).parent / "fixtures"
EC = "cryptography.hazmat.primitives.asymmetric.ec"
CHACHA = "golang.org/x/crypto/chacha20poly1305"


@pytest.mark.parametrize(
    "fixture, line, library, sites",
    [
        (
            "python/report_certificates.py",
            7,
            "cryptography",
            [(EC, "generate_private_key", 11, 34), (EC, "SECP256R1", 35, 47)],
        ),
        (
            "go/report_sites.go",
            12,
            "crypto",
            [("crypto/hmac", "New", 8, 16), ("crypto/sha256", "New", 17, 27)],
        ),
        (
            "go/report_sites.go",
            17,
            "x/crypto",
            [(CHACHA, "Overhead", 9, 34), (CHACHA, "Overhead", 37, 62)],
        ),
        (
            "cpp/report_sites.c",
            6,
            "OpenSSL",
            [
                ("openssl/types.h", "DSA", 3, 6),
                ("openssl/evp.h", "EVP_PKEY_get0_DSA", 14, 31),
            ],
        ),
    ],
)
def test_same_line_matches(
    fixture: str, line: int, library: str, sites: list[tuple[str, str, int, int]]
) -> None:
    path = FIXTURES / fixture
    findings = create_scanner([path.parent.name]).scan([path]).findings
    actual = [
        (
            f.library,
            f.module,
            f.symbol,
            f.location.start_column,
            f.location.end_line,
            f.location.end_column,
        )
        for f in findings
        if f.location.start_line == line
    ]
    assert actual == [
        (library, module, symbol, start, line, end)
        for module, symbol, start, end in sites
    ]


def test_repeated_constant_rows() -> None:
    path = FIXTURES / "go/report_sites.go"
    findings = [
        f
        for f in create_scanner(["go"]).scan([path]).findings
        if f.symbol == "Overhead"
    ]
    for report in (algorithm_report, operation_report):
        assert report(findings).count("report_sites.go#L17") == 2
    rows = click.unstyle(libraries_report(findings)).splitlines()
    assert [row.split("|")[-2].strip() for row in rows if row.startswith("|")] == [
        "Calls",
        "2",
    ]


def test_curve_and_key_both_violate_policy() -> None:
    path = FIXTURES / "python/report_certificates.py"
    findings = create_scanner(["python"]).scan([path]).findings
    registry = default_registry()
    policy = FIXTURES.parents[1] / "policies/quantum-vulnerable.json"
    checker = Checker([load_policy(policy, registry)], registry)
    report = policy_report(findings, checker.results, {Status.VIOLATION})
    assert report.count("report_certificates.py#L7") == 2


def test_dsa_type_and_accessor_share_one_table() -> None:
    path = FIXTURES / "cpp/report_sites.c"
    findings = create_scanner(["cpp"]).scan([path]).findings
    report = algorithm_report(findings, "DSA")
    assert report.count("report_sites.c#L6") == 2


def test_certificate_method_ranges() -> None:
    path = FIXTURES / "python/report_certificates.py"
    findings = create_scanner(["python"]).scan([path]).findings
    methods = [
        (f.symbol, f.location.fragment, f.location.start_column, f.location.end_column)
        for f in findings
        if f.symbol in ("CertificateBuilder.public_key", "CertificateBuilder.sign")
    ]
    assert methods == [
        ("CertificateBuilder.public_key", "L9-L10", 9, 20),
        ("CertificateBuilder.sign", "L9-L11", 9, 14),
        ("CertificateBuilder.public_key", "L20", 15, 33),
        ("CertificateBuilder.sign", "L21", 5, 17),
        ("CertificateBuilder.sign", "L22", 5, 17),
    ]
    report = operation_report(findings, "sign")
    assert report.count("report_certificates.py#") == 3
    for span in ("L9-L11", "L21", "L22"):
        assert report.count(f"report_certificates.py#{span}") == 1


def test_hybrid_counts_once_and_has_no_whole_key_size(tmp_path: Path) -> None:
    from cryptogrep import cbom

    path = tmp_path / "hybrid.go"
    path.write_text(
        'package p\nimport "crypto/tls"\nvar group = tls.SecP256r1MLKEM768\n'
    )
    findings = create_scanner(["go"]).scan([path]).findings
    (finding,) = findings
    name = "SecP256r1MLKEM768"
    assert algorithm_report(findings, name).count("hybrid.go#L3") == 1
    rows = click.unstyle(libraries_report(findings)).splitlines()
    assert [row.split("|")[-2].strip() for row in rows if row.startswith("|")] == [
        "Calls",
        "1",
    ]
    registry = default_registry()
    data = finding.to_dict(registry)["classification"]
    assert (data["algorithm"], data["curve"]) == (name, "P-256")
    assert "key_bits" not in data
    document = cbom.document(
        findings,
        registry,
        tool_version="VERSION",
        serial=UUID(int=0),
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
    )
    (component,) = [
        c for c in document["components"] if c["type"] == "cryptographic-asset"
    ]
    assert component["name"] == name
    assert (
        "parameterSetIdentifier"
        not in component["cryptoProperties"]["algorithmProperties"]
    )
