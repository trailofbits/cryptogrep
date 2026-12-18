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
    assert [
        row.split("|")[2].strip()
        for row in click.unstyle(report).splitlines()
        if "report_sites.c#L6" in row
    ] == ["DSA", "EVP_PKEY_get0_DSA"]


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
    report = click.unstyle(algorithm_report(findings, name))
    assert report.count("hybrid.go#L3") == 1
    assert "| hybrid.go#L3 | SecP256r1MLKEM768 | reference |          |" in report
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


def test_syntax_survives_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptogrep.cache import Cache
    from cryptogrep.languages import load_plugin

    files = [FIXTURES / "python/report_aes.py", FIXTURES / "go/report_sites.go"]
    scanner = create_scanner(["python", "go"])
    with Cache(tmp_path / "cache.db") as cache:
        cold = scanner.scan(files, cache)
        for language in ("python", "go"):
            monkeypatch.setattr(type(load_plugin(language)), "scan_file", pytest.fail)
        warm = scanner.scan(files, cache)
    assert cold == warm
    assert [f.text for f in warm.findings if f.construction] == ["algorithms.AES"]
    assert [
        (f.text, f.type_reference, f.report_operation)
        for f in warm.findings
        if f.symbol == "AES" or f.module == "crypto/sha256"
    ] == [
        ("sha256.New", False, "reference"),
        ("sha256.New", False, "reference"),
        ("sha256.New", False, "hash"),
        ("algorithms.AES", True, "reference"),
        ("algorithms.AES", False, "configure"),
    ]


def test_function_references_and_constants() -> None:
    from cryptogrep import sarif

    path = FIXTURES / "go/report_sites.go"
    findings = create_scanner(["go"]).scan([path]).findings
    registry = default_registry()
    assert [f.columns.algorithm for f in findings] == [
        "HMAC-SHA-256",
        "SHA-256",
        "HMAC-SHA-256",
        *(["ChaCha20-Poly1305 or XChaCha20-Poly1305"] * 3),
        "SecP256r1MLKEM768",
        "SHA-256",
        "SHA-256",
    ]
    refs = [f for f in findings if f.report_operation == "reference"]
    assert [f.location.start_line for f in refs] == [12, 17, 17, 20, 21, 24]
    for f in refs:
        assert not f.type_reference
        assert "operation" not in f.to_dict(registry)["classification"]
    assert findings[-1].to_dict(registry)["classification"]["operation"] == "hash"
    assert algorithm_report(findings).count("reference") == 6
    for render in (algorithm_report, operation_report):
        rows = [
            line
            for line in click.unstyle(render(findings)).splitlines()
            if "report_sites.go#L12" in line
        ]
        assert [row.split("|")[2].strip() for row in rows] == ["New", "New"]
    assert libraries_report(findings).count("reference") == 3
    report = sarif.document(
        findings, None, set(Status), tool_version="test", working_directory=path.parent
    )
    assert [r["message"]["text"] for r in report["runs"][0]["results"]][-2:] == [
        "SHA-256 (hash, reference).",
        "SHA-256 (hash, hash).",
    ]


def test_ssh_signing_and_comparison() -> None:
    path = FIXTURES / "go/report_signer.go"
    findings = create_scanner(["go"]).scan([path]).findings
    assert [(f.symbol, f.report_operation) for f in findings] == [
        ("ParseRawPrivateKey", "parse"),
        ("NewSignerFromKey", "configure"),
        ("Signer.Sign", "sign"),
        ("Reader", "reference"),
        ("ConstantTimeCompare", "compare"),
    ]
    report = algorithm_report(findings, "Unknown")
    assert click.unstyle(report) == (
        "\n  Unknown (Matches by location)\n"
        "+------------------------------------------------------------------+\n"
        "| Location             | Symbol             | Operation | Key size |\n"
        "+------------------------------------------------------------------+\n"
        "| report_signer.go#L11 | ParseRawPrivateKey | parse     |          |\n"
        "| report_signer.go#L12 | NewSignerFromKey   | configure |          |\n"
        "| report_signer.go#L13 | Signer.Sign        | sign      |          |\n"
        "+------------------------------------------------------------------+"
    )
    parsed = findings[0].to_dict(default_registry())["classification"]
    assert parsed["algorithm"] == {"unknown": "runtime-value"}
    assert "report_signer.go#L17" not in algorithm_report(findings)
    assert findings[-1].columns.type == "utility"
    assert "|           | compare   |          |     1 |" in libraries_report(findings)


@pytest.mark.parametrize("suffix", [".c", ".cpp", ".m"])
def test_tls_version_reference_and_configuration(tmp_path: Path, suffix: str) -> None:
    path = tmp_path / ("tls" + suffix)
    path.write_bytes((FIXTURES / "cpp/report_sites.c").read_bytes())
    findings = create_scanner(["cpp"]).scan([path]).findings
    registry = default_registry()
    checker = Checker(
        [load_policy(FIXTURES.parents[1] / "policies/legacy.json", registry)], registry
    )
    tls = [f for f in findings if f.columns.algorithm == "SSL 3.0"]
    assert [(f.symbol, f.report_operation) for f in tls] == [
        ("SSL3_VERSION", "reference"),
        ("SSL_CTX_set_min_proto_version", "configure"),
        ("SSL3_VERSION", "reference"),
    ]
    for f in tls:
        (result,) = checker.results(f)
        assert result.status == Status.VIOLATION
        assert [r.rule.id for r in result.rules] == ["OLD-TLS"]
    assert [
        (f.symbol, f.report_operation)
        for f in findings
        if f.columns.algorithm == "AES-256"
    ] == [
        ("CALG_AES_256", "reference"),
    ]


def test_signing_context_setup(tmp_path: Path) -> None:
    path = tmp_path / "sign.c"
    path.write_text(
        "#include <openssl/evp.h>\n"
        "void f(void) { EVP_DigestSignInit(c,a,b,d,k); EVP_DigestSign(c,s,n,m,l); }"
    )
    findings = create_scanner(["cpp"]).scan([path]).findings
    assert [(f.symbol, f.report_operation) for f in findings] == [
        ("EVP_DigestSignInit", "configure"),
        ("EVP_DigestSign", "sign"),
    ]
    assert algorithm_report(findings, "Unknown").count("sign.c#L2") == 2


def test_curve_construction_and_field_write(tmp_path: Path) -> None:
    path = tmp_path / "example.py"
    path.write_text(
        "from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1\n"
        "import ssl\n"
        "curve = SECP256R1()\n"
        "def f(ctx: ssl.SSLContext, version):\n"
        "    ctx.minimum_version = version\n"
        "    return ssl.TLSVersion.TLSv1\n"
    )
    findings = create_scanner(["python"]).scan([path]).findings
    assert [
        (f.location.start_line, f.type_reference, f.report_operation) for f in findings
    ] == [
        (3, False, "reference"),
        (4, True, "reference"),
        (5, False, "configure"),
        (6, False, "reference"),
    ]


def test_go_field_and_composite_literal(tmp_path: Path) -> None:
    path = tmp_path / "conf.go"
    path.write_text(
        'package p\nimport "crypto/tls"\n'
        "func f(v uint16) {\n"
        " c := tls.Config{MinVersion: v}\n"
        " c.MaxVersion = v\n"
        " _ = c.MinVersion\n"
        "}\n"
    )
    findings = create_scanner(["go"]).scan([path]).findings
    assert [(f.symbol, f.type_reference, f.report_operation) for f in findings] == [
        ("Config", False, "configure"),
        ("Config.MinVersion", False, "configure"),
        ("Config.MaxVersion", False, "configure"),
        ("Config.MinVersion", False, "reference"),
    ]


@pytest.mark.parametrize(
    ("filename", "source", "symbol", "operation"),
    [
        (
            "hash.py",
            "from hashlib import sha256 as sha\nf = sha\nh = sha()\n",
            "sha256",
            "hash",
        ),
        (
            "hash.go",
            'package p\nimport . "crypto/sha256"\nvar f = New\nvar h = New()\n',
            "New",
            "hash",
        ),
        (
            "hash.mjs",
            'import { createHash as sha } from "node:crypto"\n'
            'const f = sha\nconst h = sha("sha256")\n',
            "createHash",
            "",
        ),
    ],
)
def test_imported_alias_reference_and_call(
    tmp_path: Path, filename: str, source: str, symbol: str, operation: str
) -> None:
    path = tmp_path / filename
    path.write_text(source)
    findings = create_scanner().scan([path]).findings
    assert [(f.symbol, f.report_operation) for f in findings] == [
        (symbol, "reference"),
        (symbol, operation),
    ]
    assert findings[-1].columns.algorithm == "SHA-256"


def test_reading_a_known_public_key_field_is_inspection() -> None:
    for fixture, symbol in [
        ("go/methods.go", "PublicKey.N"),
        ("swift/cryptokit.swift", "Curve25519.Signing.PrivateKey.publicKey"),
    ]:
        path = FIXTURES / fixture
        findings = create_scanner([path.parent.name]).scan([path]).findings
        assert [f.report_operation for f in findings if f.symbol == symbol] == [
            "inspect"
        ]


def test_parenthesized_function_calls(tmp_path: Path) -> None:
    go = tmp_path / "call.go"
    go.write_text('package p\nimport "crypto/sha256"\nvar f = (sha256.New)()\n')
    c = tmp_path / "call.c"
    c.write_text("#include <openssl/sha.h>\nvoid f(void) { (SHA256)(p, n, md); }\n")
    findings = create_scanner(["cpp", "go"]).scan([go, c]).findings
    assert [(f.symbol, f.report_operation) for f in findings] == [
        ("SHA256", "hash"),
        ("New", "hash"),
    ]


def test_signature_initialization_does_not_sign(tmp_path: Path) -> None:
    path = tmp_path / "Signing.java"
    path.write_text(
        "import java.security.Signature;\n"
        "class Signing { void f(Signature s) { s.initSign(key); s.sign(); } }\n"
    )
    findings = create_scanner(["java"]).scan([path]).findings
    assert [(f.symbol, f.report_operation) for f in findings] == [
        ("Signature", "reference"),
        ("Signature.initSign", "configure"),
        ("Signature.sign", "sign"),
    ]
