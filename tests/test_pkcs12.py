"""The key in a PKCS #12 export is optional and independent of its encryption."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep.cli import main

POLICIES = [
    flag
    for name in ("quantum-vulnerable", "legacy", "ecc-128")
    for flag in (
        "--policy",
        str(Path(__file__).parents[1] / "policies" / f"{name}.json"),
    )
]


@pytest.fixture(params=["PKCS12_create", "PKCS12_create_ex", "PKCS12_create_ex2"])
def export(request: pytest.FixtureRequest) -> str:
    name = request.param
    extra = {"PKCS12_create": 0, "PKCS12_create_ex": 2, "PKCS12_create_ex2": 4}
    tail = ", NULL" * extra[name]
    return f'{name}("pw", "client", {{key}}, cert, NULL, 672, 673, 0, 0, 0{tail});'


@pytest.mark.parametrize("suffix", ["c", "cpp"])
def test_known_private_key(tmp_path: Path, export: str, suffix: str) -> None:
    source = tmp_path / f"export.{suffix}"
    source.write_text(
        "#include <openssl/pkcs12.h>\n#include <openssl/evp.h>\n"
        "void f(X509 *cert, unsigned char *bytes) {\n"
        "EVP_PKEY *key = EVP_PKEY_new_raw_private_key("
        "EVP_PKEY_ED25519, NULL, bytes, 32);\n"
        f"{export.format(key='key')}\n"
        "}\n"
    )
    runner = CliRunner()
    args = ["--no-cache", *POLICIES, "--fail-on", "violations"]
    result = runner.invoke(main, ["scan", *args, str(source)])
    assert result.exit_code == 3, result.output
    (call,) = [row for row in json.loads(result.stdout) if row["uri"].endswith("#L5")]
    facts = call["classification"]
    assert facts["related_material"] == "private-key"
    assert facts["operation"] == "serialize"
    assert facts["material_format"] == "pkcs12"
    assert facts["algorithm"] == "Ed25519"
    assert facts["key_bits"] == 256
    assert facts["security_bits"] == 128
    assert call["arguments"] == [
        {
            "position": 3,
            "uri": f"{source.as_uri()}#L4",
            "text": "EVP_PKEY_new_raw_private_key",
        }
    ]
    assert [p["status"] for p in call["policies"]] == ["violation", "ok", "violation"]
    filtered = runner.invoke(
        main, ["scan", "--ignore-algorithms", "^Ed25519$", *args, str(source)]
    )
    assert filtered.exit_code == 0, filtered.output
    assert all(row["symbol"] != call["symbol"] for row in json.loads(filtered.stdout))


@pytest.mark.parametrize("suffix", ["c", "cpp"])
@pytest.mark.parametrize("key", ["key", "lookup()"])
def test_unresolved_private_key(
    tmp_path: Path, export: str, suffix: str, key: str
) -> None:
    source = tmp_path / f"export.{suffix}"
    source.write_text(
        "#include <openssl/pkcs12.h>\n"
        "void f(EVP_PKEY *key, X509 *cert, EVP_PKEY *(*lookup)(void)) {\n"
        f"{export.format(key=key)}\n"
        "}\n"
    )
    args = [
        "--cache-path",
        str(tmp_path / "cache.db"),
        *POLICIES,
        "--fail-on",
        "unknown",
    ]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", *args, str(source)])
    assert scan.exit_code == 3, scan.output
    (call,) = [row for row in json.loads(scan.stdout) if row["uri"].endswith("#L3")]
    assert "arguments" not in call
    assert call["classification"]["operation"] == "serialize"
    assert call["classification"]["related_material"] == "private-key"
    assert call["classification"]["algorithm"] == {
        "unknown": "selected-by-argument",
        "argument": 3,
    }
    for field in ("key_bits", "curve", "security_bits"):
        assert call["classification"][field] == call["classification"]["algorithm"]
    assert [p["status"] for p in call["policies"]] == ["unknown", "unknown", "ok"]
    report = runner.invoke(
        main, ["report", "algorithms", "--algorithm", "Unknown", *args, str(source)]
    )
    assert report.exit_code == 3, report.output
    assert f"{source.name}#L3" in report.stdout
    assert export.split("(")[0] in report.stdout
    filtered = runner.invoke(
        main, ["scan", "--ignore-algorithms", "^Unknown$", *args, str(source)]
    )
    assert filtered.exit_code == 0, filtered.output
    assert json.loads(filtered.stdout) == []


@pytest.mark.parametrize(
    ("suffix", "null"),
    [
        ("c", "NULL"),
        ("c", "0"),
        ("c", "(void *)0"),
        ("c", "(EVP_PKEY *)NULL"),
        ("cpp", "NULL"),
        ("cpp", "nullptr"),
        ("cpp", "0"),
    ],
)
def test_certificate_only(tmp_path: Path, export: str, suffix: str, null: str) -> None:
    source = tmp_path / f"export.{suffix}"
    source.write_text(
        "#include <openssl/pkcs12.h>\nvoid f(X509 *cert) {\n"
        f"{export.format(key=null)}\n"
        "}\n"
    )
    args = [
        "--cache-path",
        str(tmp_path / "cache.db"),
        *POLICIES,
        "--fail-on",
        "unknown",
    ]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", *args, str(source)])
    assert scan.exit_code == 0, scan.output
    rows = [row for row in json.loads(scan.stdout) if row["uri"].endswith("#L3")]
    symbols = [export.split("(")[0]]
    if null == "(EVP_PKEY *)NULL":
        symbols.append("EVP_PKEY")
    assert [row["symbol"] for row in rows] == symbols
    call = rows[0]
    assert call["classification"] == {}
    assert [p["status"] for p in call["policies"]] == ["ok", "ok", "ok"]
    filtered = runner.invoke(
        main, ["scan", "--ignore-algorithms", "^Unknown$", *args, str(source)]
    )
    assert filtered.exit_code == 0, filtered.output
    assert json.loads(filtered.stdout) == [call]


def test_exported_key_parameters(tmp_path: Path, export: str) -> None:
    source = tmp_path / "params.c"
    source.write_text(
        "#include <openssl/pkcs12.h>\n"
        "#include <openssl/rsa.h>\n"
        "#include <openssl/ec.h>\n"
        "void f(X509 *cert, int bits, const char *name) {\n"
        "EVP_PKEY *rsa = EVP_RSA_gen(1024);\n"
        f"{export.format(key='rsa')}\n"
        'EVP_PKEY *ec = EVP_EC_gen("prime256v1");\n'
        f"{export.format(key='ec')}\n"
        f"{export.format(key='EVP_RSA_gen(2048)')}\n"
        f"{export.format(key='EVP_RSA_gen(bits)')}\n"
        f"{export.format(key='EVP_EC_gen(name)')}\n"
        "}\n"
    )
    symbol = export.split("(")[0]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", "--no-cache", *POLICIES, str(source)])
    assert scan.exit_code == 0, scan.output
    calls = [row for row in json.loads(scan.stdout) if row["symbol"] == symbol]
    assert [row["arguments"][0]["uri"] for row in calls] == [
        f"{source.as_uri()}#L{line}" for line in (5, 7, 9, 10, 11)
    ]
    unknown = {"unknown": "selected-by-argument", "argument": 3}
    facts = [row["classification"] for row in calls]
    assert [
        (c["algorithm"], c.get("curve"), c["key_bits"], c["security_bits"])
        for c in facts
    ] == [
        ("RSA", None, 1024, 80),
        ("EC", "P-256", 256, 128),
        ("RSA", None, 2048, 112),
        ("RSA", None, unknown, unknown),
        ("EC", unknown, unknown, unknown),
    ]
    assert calls[0]["policies"][1]["rules"][0]["id"] == "LOW-STRENGTH"
    assert calls[1]["policies"][2]["rules"][0]["id"] == "ECC-128"
    assert [[p["status"] for p in row["policies"]] for row in calls] == [
        ["violation", "violation", "ok"],
        ["violation", "ok", "violation"],
        ["violation", "ok", "ok"],
        ["violation", "ok", "ok"],
        ["violation", "ok", "ok"],
    ]
    report = runner.invoke(main, ["report", "operations", "--no-cache", str(source)])
    assert report.exit_code == 0, report.output
    assert [
        [cell.strip() for cell in line.split("|")[1:-1]]
        for line in report.stdout.splitlines()
        if symbol in line
    ] == [
        ["params.c#L6", symbol, "RSA-1024", "1024"],
        ["params.c#L8", symbol, "P-256", "256"],
        ["params.c#L9", symbol, "RSA-2048", "2048"],
        ["params.c#L10", symbol, "RSA", ""],
        ["params.c#L11", symbol, "EC", ""],
    ]


def test_policy_can_reject_only_short_rsa_exports(tmp_path: Path, export: str) -> None:
    policy = tmp_path / "export.json"
    policy.write_text(
        """{
            "name": "export-strength",
            "description": "Check RSA key sizes when exporting keys.",
            "rules": [{
                "id": "EXPORT-SMALL",
                "message": "Short RSA private key export",
                "when": {
                    "operation": "serialize",
                    "algorithm": "RSA",
                    "key_bits": {"lt": 2048}
                }
            }]
        }"""
    )
    source = tmp_path / "keys.c"
    source.write_text(
        "#include <openssl/pkcs12.h>\n#include <openssl/rsa.h>\n"
        "void f(X509 *cert) {\n"
        f"{export.format(key='EVP_RSA_gen(1024)')}\n"
        f"{export.format(key='EVP_RSA_gen(2048)')}\n"
        f"{export.format(key='NULL')}\n"
        "}\n"
    )
    result = CliRunner().invoke(
        main,
        [
            "report",
            "policy",
            "--no-cache",
            "--policy",
            str(policy),
            "--fail-on",
            "violations",
            str(source),
        ],
    )
    assert result.exit_code == 3, result.output
    assert "EXPORT-SMALL" in result.stdout
    assert result.stdout.count("keys.c#") == 1
    assert "keys.c#L4" in result.stdout
    assert export.split("(")[0] in result.stdout
