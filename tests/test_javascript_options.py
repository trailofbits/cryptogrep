"""Typed option fields keep their catalog identity when passed to calls."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep.cache import Cache
from cryptogrep.catalog import Catalog
from cryptogrep.cli import main
from cryptogrep.languages import load_plugin
from cryptogrep.model import Syntax
from cryptogrep.scanner import Scanner, create_scanner


@pytest.mark.parametrize("typed", [True, False], ids=["typed", "untyped"])
@pytest.mark.parametrize(
    "module,imported,field,value,call,operation,algorithm",
    [
        (
            "node:tls",
            "tls",
            "ConnectionOptions.rejectUnauthorized",
            "false",
            "tls.connect(o)",
            "validate",
            None,
        ),
        (
            "tls",
            "tls",
            "ConnectionOptions.rejectUnauthorized",
            "false",
            "tls.connect(o)",
            "validate",
            None,
        ),
        (
            "jose",
            "{jwtVerify}",
            "JWTVerifyOptions.algorithms",
            '["HS256"]',
            "await jwtVerify(token, key, o)",
            "verify",
            "HMAC-SHA-256",
        ),
        (
            "jose",
            "{compactDecrypt}",
            "DecryptOptions.keyManagementAlgorithms",
            '["RSA-OAEP"]',
            "await compactDecrypt(token, key, o)",
            "decrypt",
            "RSAES-OAEP",
        ),
    ],
)
def test_option_policy_across_import_paths(
    tmp_path: Path,
    *,
    typed: bool,
    module: str,
    imported: str,
    field: str,
    value: str,
    call: str,
    operation: str,
    algorithm: str | None,
) -> None:
    owner, key = field.split(".")
    annotation = f": {owner}" if typed else ""
    path = tmp_path / "example.ts"
    path.write_text(
        f'import {imported} from "{module}"\n'
        f'import type {{{owner}}} from "{module}"\n'
        f"const o{annotation} = {{{key}: {value}}}\n"
        f"{call}\n"
    )
    when = {"operation": operation}
    if algorithm:
        when["algorithm"] = algorithm
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "name": "test",
                "description": "Check the selected option",
                "flag_unknown": True,
                "rules": [{"id": "CHECK", "message": operation, "when": when}],
            }
        )
    )
    args = ["--no-cache", "--policy", str(policy), "--fail-on", "violations", str(path)]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", *args])
    rows = json.loads(scan.stdout)
    assert [r["symbol"] for r in rows if r["policies"][0]["status"] == "violation"] == [
        field
    ]
    assert [r["symbol"] for r in rows].count(field) == 1
    sarif = runner.invoke(main, ["scan", "--format", "sarif", *args])
    results = json.loads(sarif.stdout)["runs"][0]["results"]
    expected = [("test/CHECK", "error", 3)]
    if operation == "verify":
        # The generic jwtVerify call does not determine the algorithm.
        expected.append(("test/unknown", "warning", 4))
    assert [
        (
            r["ruleId"],
            r["level"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for r in results
    ] == expected
    table = runner.invoke(
        main, ["report", "operations", "--operation", operation, *args]
    )
    assert scan.exit_code == sarif.exit_code == table.exit_code == 3
    assert table.stdout.count("#L") == (1 if operation == "validate" else 2)


@pytest.mark.parametrize(
    "target",
    ["o.rejectUnauthorized", 'o["rejectUnauthorized"]', "alias.rejectUnauthorized"],
)
def test_only_the_supplied_option_is_used_once(tmp_path: Path, target: str) -> None:
    path = tmp_path / "tls.ts"
    path.write_text(
        'import tls from "node:tls"\n'
        'import type {ConnectionOptions} from "tls"\n'
        "const o: ConnectionOptions = {rejectUnauthorized: true}\n"
        "const alias = o\n"
        f"{target} = false\n"
        "tls.connect(o)\n"
        "tls.connect(alias)\n"
        "o.rejectUnauthorized = true\n"
    )
    scanner = create_scanner(["javascript"])
    with Cache(tmp_path / "sites.db") as cache:
        result = scanner.scan([path], cache)
        assert result == scanner.scan([path], cache) == scanner.scan([path])
    assert [
        (f.location.start_line, f.text, f.syntax, f.report_operation)
        for f in result.findings
        if f.symbol == "ConnectionOptions.rejectUnauthorized"
    ] == [
        (3, "rejectUnauthorized", Syntax.PROPERTY_WRITE, "configure"),
        (5, target, Syntax.ARGUMENT, "validate"),
        (8, "o.rejectUnauthorized", Syntax.PROPERTY_WRITE, "configure"),
    ]


def test_same_named_fields_in_unrelated_modules(tmp_path: Path) -> None:
    option = {
        "version": "1",
        "symbols": ["Options", "Options.mode"],
        "types": {"Options": []},
        "fields": {"Options.mode": None},
    }
    api = {
        "version": "1",
        "symbols": ["use"],
        "parameter_types": {"use": {"1": {"module": "second", "name": "Options"}}},
    }
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "example",
            "version": 3,
            "modules": {
                "first": option,
                "second": {**option, "paths": ["second", "alt"]},
                "api": api,
            },
        },
        "test",
    )
    scanner = Scanner([load_plugin("javascript")], {"javascript": catalog})
    path = tmp_path / "modules.ts"
    path.write_text(
        'import type {Options as A} from "first"\n'
        'import type {Options as B} from "alt"\n'
        'import {use} from "api"\n'
        'const a: A = {mode:"a"}\n'
        'const b: B = {mode:"b"}\n'
        "use(a)\nuse(b)\n"
    )
    assert [
        (f.module, f.syntax)
        for f in scanner.scan([path]).findings
        if f.symbol == "Options.mode"
    ] == [("first", Syntax.PROPERTY_WRITE), ("second", Syntax.ARGUMENT)]


def test_repeated_jwt_calls_share_the_selected_field(tmp_path: Path) -> None:
    path = tmp_path / "jwt.ts"
    path.write_text(
        'import jwt, {SignOptions} from "jsonwebtoken"\n'
        'const o: SignOptions = {algorithm:"HS256"}\n'
        "const alias = o\n"
        "jwt.sign(data, key, alias)\n"
        "jwt.sign(data, key, o)\n"
        'alias["algorithm"] = "HS384"\n'
        "jwt.sign(data, key, o)\n"
        'o.algorithm = "HS512"\n'
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [
        (f.location.start_line, f.columns.algorithm, f.report_operation)
        for f in findings
    ] == [
        (2, "", "reference"),
        (2, "HMAC-SHA-256", "sign"),
        (4, "", "sign"),
        (5, "", "sign"),
        (6, "HMAC-SHA-384", "sign"),
        (7, "", "sign"),
        (8, "HMAC-SHA-512", "configure"),
    ]


def test_same_property_name_on_different_option_types(tmp_path: Path) -> None:
    path = tmp_path / "types.ts"
    path.write_text(
        'import tls from "node:tls"\n'
        'import type {TlsOptions} from "node:tls"\n'
        "const server: TlsOptions = {rejectUnauthorized:false}\n"
        "tls.createServer(server)\n"
        "const other: TlsOptions = {rejectUnauthorized:true}\n"
        "tls.connect(other)\n"
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [
        (f.location.start_line, f.report_operation)
        for f in findings
        if f.symbol == "TlsOptions.rejectUnauthorized"
    ] == [(3, "validate"), (5, "configure")]


def test_node_option_reads_and_calls(tmp_path: Path) -> None:
    path = tmp_path / "controls.ts"
    path.write_text(
        "import {generateKeyPairSync, sign, createSign, createPrivateKey}\n"
        '    from "node:crypto"\n'
        "import type {SignPrivateKeyInput, RSAKeyPairOptions, PrivateKeyInput,\n"
        '    PrivateKeyExportOptions} from "node:crypto"\n'
        "export function process(s: SignPrivateKeyInput, g: RSAKeyPairOptions,\n"
        "    o: PrivateKeyInput, e: PrivateKeyExportOptions) {\n"
        "    const key = createPrivateKey(o)\n"
        "    const fmt = e.format\n"
        "    const input = o.format\n"
        '    const signer = createSign("sha256")\n'
        "    const method = signer.sign\n"
        "    const fn = key.export\n"
        "    const keyBytes = key.export(e)\n"
        "    const pad = s.padding\n"
        '    const sig = sign("sha256", keyBytes, s)\n'
        '    const pair = generateKeyPairSync("rsa", g)\n'
        "    return [sig, pair, pad, fmt, input]\n"
        "}\n"
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [
        (f.symbol, f.report_operation) for f in findings if not f.type_reference
    ] == [
        ("createPrivateKey", "parse"),
        ("PrivateKeyExportOptions.format", "reference"),
        ("PrivateKeyInput.format", "reference"),
        ("createSign", "configure"),
        ("Sign.sign", "reference"),
        ("KeyObject.export", "reference"),
        ("KeyObject.export", "serialize"),
        ("SignPrivateKeyInput.padding", "reference"),
        ("sign", "sign"),
        ("generateKeyPairSync", "generate-key"),
    ]
