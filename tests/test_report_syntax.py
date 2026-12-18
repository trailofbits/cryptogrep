"""Operations and policy verdicts for field access and assignment targets."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep.catalog import Catalog
from cryptogrep.cli import main
from cryptogrep.languages import load_plugin
from cryptogrep.model import Syntax
from cryptogrep.scanner import Scanner, create_scanner


def check_operation(
    path: Path, operation: str, expected: list[tuple[str, str | None]]
) -> None:
    policy = path.with_suffix(".json")
    policy.write_text(
        json.dumps(
            {
                "name": "test",
                "description": "Check one operation",
                "flag_unknown": True,
                "rules": [
                    {
                        "id": operation.upper(),
                        "message": operation,
                        "when": {"operation": operation},
                    }
                ],
            }
        )
    )
    args = ["--no-cache", "--policy", str(policy), "--fail-on", "violations", str(path)]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", *args])
    rows = json.loads(scan.stdout)
    assert [
        (r["symbol"], r["classification"].get("operation"), r["policies"][0]["status"])
        for r in rows
    ] == [(name, op, "violation" if op == operation else "ok") for name, op in expected]
    report = runner.invoke(
        main, ["report", "operations", "--operation", operation, *args]
    )
    count = sum(op == operation for _, op in expected)
    assert scan.exit_code == report.exit_code == (3 if count else 0)
    assert report.stdout.count("#L") == count


def test_swift_key_properties_and_method_reference(tmp_path: Path) -> None:
    path = tmp_path / "key.swift"
    path.write_text(
        "import CryptoKit\n"
        "func export(_ key: P256.Signing.PrivateKey) -> String {\n"
        "    let sign = key.signature\n"
        "    _ = key.publicKey\n"
        "    _ = key.rawRepresentation\n"
        "    return key.pemRepresentation\n"
        "}\n"
    )
    key = "P256.Signing.PrivateKey"
    check_operation(
        path,
        "serialize",
        [
            (key, None),
            (key + ".signature", None),
            (key + ".publicKey", "inspect"),
            (key + ".rawRepresentation", "serialize"),
            (key + ".pemRepresentation", "serialize"),
        ],
    )


def test_node_key_properties_and_method_reference(tmp_path: Path) -> None:
    path = tmp_path / "key.mjs"
    path.write_text(
        'import {createPrivateKey} from "node:crypto"\n'
        "const key = createPrivateKey(pem)\n"
        "const details = key.asymmetricKeyDetails\n"
        "const type = key.asymmetricKeyType\n"
        "const fn = key.export\n"
        "key.export(opts)\n"
    )
    check_operation(
        path,
        "inspect",
        [
            ("createPrivateKey", "parse"),
            ("KeyObject.asymmetricKeyDetails", "inspect"),
            ("KeyObject.asymmetricKeyType", "inspect"),
            ("KeyObject.export", None),
            ("KeyObject.export", "serialize"),
        ],
    )


def test_go_rsa_modulus_and_exponent(tmp_path: Path) -> None:
    path = tmp_path / "key.go"
    path.write_text(
        'package p\nimport "crypto/rsa"\nfunc f(k *rsa.PublicKey) int {\n'
        "    _ = k.N\n    return k.E\n}\n"
    )
    check_operation(
        path,
        "inspect",
        [
            ("PublicKey", None),
            ("PublicKey.N", "inspect"),
            ("PublicKey.E", "inspect"),
        ],
    )


@pytest.mark.parametrize(
    "filename,source,owner,field",
    [
        (
            "options.py",
            "import ssl\ndef f(ctx: ssl.SSLContext, mask: int):\n"
            "    ctx.options |= mask\n    return ctx.options\n",
            "SSLContext",
            "SSLContext.options",
        ),
        (
            "protocol.kt",
            "import javax.net.ssl.SSLSocket\nfun f(socket: SSLSocket) {\n"
            '    socket.enabledProtocols += "TLSv1.2"\n}\n',
            "SSLSocket",
            "SSLSocket.setEnabledProtocols",
        ),
        (
            "config.go",
            'package p\nimport "crypto/tls"\nfunc f(c *tls.Config, v uint16) {\n'
            "    ((c.MinVersion)) = v\n}\n",
            "Config",
            "Config.MinVersion",
        ),
        *[
            (
                f"flags.{ext}",
                "#include <schannel.h>\nvoid f(SCHANNEL_CRED *c, int v) {\n"
                "    ((c->dwFlags)) = v;\n}\n",
                "SCHANNEL_CRED",
                "SCHANNEL_CRED::dwFlags",
            )
            for ext in ("c", "cpp", "m")
        ],
    ],
)
def test_configuration_destinations(
    tmp_path: Path, filename: str, source: str, owner: str, field: str
) -> None:
    path = tmp_path / filename
    path.write_text(source)
    expected: list[tuple[str, str | None]] = [(owner, None), (field, "configure")]
    if filename == "options.py":
        expected.append((field, None))
    check_operation(path, "configure", expected)


@pytest.mark.parametrize("reassign", ["", "c = null; h = null;"])
def test_java_local_reassignment_preserves_initializer(
    tmp_path: Path, reassign: str
) -> None:
    path = tmp_path / "Constant.java"
    path.write_text(
        "import java.security.DrbgParameters;\nimport java.security.MessageDigest;\n"
        "class Constant { void f() throws Exception {\n"
        "    DrbgParameters.Capability c = DrbgParameters.Capability.NONE;\n"
        '    var h = MessageDigest.getInstance("SHA-256");\n'
        f"    {reassign}\n}} }}\n"
    )
    cap = "DrbgParameters.Capability"
    check_operation(
        path,
        "configure",
        [
            (cap, None),
            (cap + ".NONE", None),
            ("MessageDigest.getInstance", None),
        ],
    )
    findings = create_scanner(["java"]).scan([path]).findings
    assert [f.syntax for f in findings] == [
        Syntax.REFERENCE,
        Syntax.REFERENCE,
        Syntax.CALL,
    ]


def test_web_crypto_key_reads(tmp_path: Path) -> None:
    path = tmp_path / "web.ts"
    path.write_text(
        "export function show(k: CryptoKey) {\n"
        "    return [k.extractable, k.type, k.usages, k.algorithm]\n"
        "}\n"
    )
    check_operation(
        path,
        "inspect",
        [
            ("CryptoKey", None),
            ("CryptoKey.extractable", "inspect"),
            ("CryptoKey.type", "inspect"),
            ("CryptoKey.usages", "inspect"),
            ("CryptoKey.algorithm", "inspect"),
        ],
    )


@pytest.mark.parametrize("operation", ["sign", "generate-key"])
def test_node_options_read_and_actual_call(tmp_path: Path, operation: str) -> None:
    path = tmp_path / "options.ts"
    path.write_text(
        'import type {SignPrivateKeyInput, RSAKeyPairOptions} from "node:crypto"\n'
        "export function describe(s: SignPrivateKeyInput, g: RSAKeyPairOptions) {\n"
        "    return [s.saltLength, s.padding, g.modulusLength]\n"
        "}\n"
    )
    check_operation(
        path,
        operation,
        [
            ("SignPrivateKeyInput", None),
            ("RSAKeyPairOptions", None),
            ("SignPrivateKeyInput.saltLength", None),
            ("SignPrivateKeyInput.padding", None),
            ("RSAKeyPairOptions.modulusLength", None),
        ],
    )
    path.write_text(
        'import {sign, generateKeyPairSync} from "node:crypto"\n'
        'sign("sha256", data, key)\n'
        'generateKeyPairSync("rsa", {modulusLength: 2048})\n'
    )
    check_operation(
        path, operation, [("sign", "sign"), ("generateKeyPairSync", "generate-key")]
    )


def test_reading_encoding_options_does_not_export_or_parse_a_key(
    tmp_path: Path,
) -> None:
    path = tmp_path / "format.ts"
    path.write_text(
        'import type {PrivateKeyExportOptions, PrivateKeyInput} from "node:crypto"\n'
        "export function show(p: PrivateKeyExportOptions, q: PrivateKeyInput) {\n"
        "    return [p.format, q.format]\n"
        "}\n"
    )
    check_operation(
        path,
        "serialize",
        [
            ("PrivateKeyExportOptions", None),
            ("PrivateKeyInput", None),
            ("PrivateKeyExportOptions.format", None),
            ("PrivateKeyInput.format", None),
        ],
    )


def test_jwt_option_fields_are_reads(tmp_path: Path) -> None:
    path = tmp_path / "jwt.ts"
    path.write_text(
        'import type {SignOptions, VerifyOptions} from "jsonwebtoken"\n'
        'import type {JWTVerifyOptions, DecryptOptions} from "jose"\n'
        "export function show(s: SignOptions, v: VerifyOptions,\n"
        "    j: JWTVerifyOptions, d: DecryptOptions) {\n"
        "    return [s.algorithm, v.algorithms, j.algorithms,\n"
        "            d.contentEncryptionAlgorithms]\n"
        "}\n"
    )
    fields = [
        f
        for f in create_scanner(["javascript"]).scan([path]).findings
        if not f.type_reference
    ]
    assert [(f.symbol, f.syntax, f.report_operation) for f in fields] == [
        ("SignOptions.algorithm", Syntax.READ, "reference"),
        ("VerifyOptions.algorithms", Syntax.READ, "reference"),
        ("JWTVerifyOptions.algorithms", Syntax.READ, "reference"),
        ("DecryptOptions.contentEncryptionAlgorithms", Syntax.READ, "reference"),
    ]


def property_scanner(
    language: str, owner: str, operations: dict[str, object]
) -> Scanner:
    module = {
        "version": "1",
        "symbols": [owner, *operations],
        "types": {owner: []},
        "fields": dict.fromkeys(operations),
    }
    symbols = {
        name: {"primitive": "signature", "algorithm": "Ed25519", "operation": op}
        for name, op in operations.items()
    }
    catalog = Catalog()
    header = {"library": "Sample", "version": 3}
    catalog.add_symbols({**header, "modules": {"Sample": module}}, "test")
    catalog.add_classification(
        {**header, "modules": {"Sample": {"symbols": symbols}}}, "test"
    )
    return Scanner([load_plugin(language)], {language: catalog})


def test_property_read_retains_only_observed_operations(tmp_path: Path) -> None:
    from cryptogrep.cache import Cache
    from cryptogrep.classification import Unknown

    operations: dict[str, object] = {
        "Key.a": ["inspect", "serialize", "sign"],
        "Key.b": "configure",
        "Key.c": {"unknown": "set-elsewhere"},
    }
    scanner = property_scanner("swift", "Key", operations)
    path = tmp_path / "key.swift"
    path.write_text(
        "import Sample\nfunc show(_ k: Key) {\n"
        "    _ = k.a\n    _ = k.b\n    _ = k.c\n}\n"
    )
    with Cache(tmp_path / "cache.db") as cache:
        result = scanner.scan([path], cache)
        assert result == scanner.scan([path], cache) == scanner.scan([path])
    assert [
        (f.symbol, f.classification.operation, f.report_operation)
        for f in result.findings
        if f.classification
    ] == [
        ("Key.a", frozenset({"inspect", "serialize"}), "inspect or serialize"),
        ("Key.b", None, "reference"),
        ("Key.c", Unknown("set-elsewhere"), ""),
    ]


@pytest.mark.parametrize("operation", ["configure", "sign", "generate-key"])
def test_writing_node_options_only_configures(tmp_path: Path, operation: str) -> None:
    path = tmp_path / "writes.ts"
    path.write_text(
        'import type {SignPrivateKeyInput, RSAKeyPairOptions} from "node:crypto"\n'
        "export function configure(s: SignPrivateKeyInput, g: RSAKeyPairOptions) {\n"
        "    s.saltLength = 32\n"
        "    s.padding = 6\n"
        "    g.modulusLength = 2048\n"
        "}\n"
    )
    check_operation(
        path,
        operation,
        [
            ("SignPrivateKeyInput", None),
            ("RSAKeyPairOptions", None),
            ("SignPrivateKeyInput.saltLength", "configure"),
            ("SignPrivateKeyInput.padding", "configure"),
            ("RSAKeyPairOptions.modulusLength", "configure"),
        ],
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [
        (f.columns.algorithm, f.classification.key_bits)
        for f in findings
        if f.classification and f.classification.operation
    ] == [
        ("RSASSA-PSS", None),
        ("", None),
        ("RSA-2048", 2048),
    ]


def test_writing_jwt_algorithm_preserves_selection(tmp_path: Path) -> None:
    path = tmp_path / "assign.ts"
    path.write_text(
        'import type {SignOptions} from "jsonwebtoken"\n'
        "export function chooseAlgorithm(options: SignOptions) {\n"
        '    options.algorithm = "HS256"\n'
        "}\n"
    )
    check_operation(
        path, "sign", [("SignOptions", None), ("SignOptions.algorithm", "configure")]
    )
    _, finding = create_scanner(["javascript"]).scan([path]).findings
    assert finding.classification
    assert (finding.classification.algorithm, finding.classification.hash) == (
        "HMAC-SHA-256",
        "SHA-256",
    )


def test_standalone_and_call_argument_options(tmp_path: Path) -> None:
    from cryptogrep.cache import Cache

    path = tmp_path / "literals.ts"
    path.write_text(
        'import type {SignOptions} from "jsonwebtoken"\n'
        'import jwt from "jsonwebtoken"\n'
        'const unused: SignOptions = {algorithm:"HS256"}\n'
        'const used: SignOptions = {algorithm:"HS384"}\n'
        "jwt.sign(data, key, used)\n"
        'jwt.sign(data, key, {algorithm:"HS512"})\n'
    )
    scanner = create_scanner(["javascript"])
    with Cache(tmp_path / "cache.db") as cache:
        result = scanner.scan([path], cache)
        assert result == scanner.scan([path], cache) == scanner.scan([path])
    assert [
        (f.symbol, f.columns.algorithm, f.report_operation) for f in result.findings
    ] == [
        ("SignOptions", "", "reference"),
        ("SignOptions.algorithm", "HMAC-SHA-256", "configure"),
        ("SignOptions", "", "reference"),
        ("SignOptions.algorithm", "HMAC-SHA-384", "sign"),
        ("sign", "", "sign"),
        ("sign", "", "sign"),
        ("SignOptions.algorithm", "HMAC-SHA-512", "sign"),
    ]


def test_standalone_key_and_token_settings(tmp_path: Path) -> None:
    path = tmp_path / "settings.ts"
    path.write_text(
        'import type {VerifyOptions} from "jsonwebtoken"\n'
        'import type {DecryptOptions} from "jose"\n'
        'import type {PrivateKeyExportOptions, PrivateKeyInput} from "node:crypto"\n'
        "export function f(v: VerifyOptions, d: DecryptOptions,\n"
        "    e: PrivateKeyExportOptions, i: PrivateKeyInput) {\n"
        '    v.algorithms = ["RS256"]\n'
        '    d.keyManagementAlgorithms = ["RSA-OAEP"]\n'
        '    e.format = "pem"\n'
        '    i.format = "der"\n'
        "}\n"
    )
    check_operation(
        path,
        "configure",
        [
            ("VerifyOptions", None),
            ("DecryptOptions", None),
            ("PrivateKeyExportOptions", None),
            ("PrivateKeyInput", None),
            ("VerifyOptions.algorithms", "configure"),
            ("DecryptOptions.keyManagementAlgorithms", "configure"),
            ("PrivateKeyExportOptions.format", "configure"),
            ("PrivateKeyInput.format", "configure"),
        ],
    )


def test_replaced_option_only_contributes_once_to_call(tmp_path: Path) -> None:
    path = tmp_path / "reassigned.ts"
    path.write_text(
        'import type {SignOptions} from "jsonwebtoken"\n'
        'import jwt from "jsonwebtoken"\n'
        'const opts: SignOptions = {algorithm:"HS256"}\n'
        'opts.algorithm = "HS384"\n'
        "jwt.sign(data, key, opts)\n"
    )
    findings = create_scanner(["javascript"]).scan([path]).findings
    assert [(f.text, f.columns.algorithm, f.report_operation) for f in findings] == [
        ("SignOptions", "", "reference"),
        ("algorithm", "HMAC-SHA-256", "configure"),
        ("opts.algorithm", "HMAC-SHA-384", "sign"),
        ("jwt.sign", "", "sign"),
    ]


def test_property_setup_preserves_unknown_and_unrelated_operations(
    tmp_path: Path,
) -> None:

    operations: dict[str, object] = {
        "Choice.a": ["sign", "verify"],
        "Choice.b": {"unknown": "set-elsewhere"},
        "Choice.c": "inspect",
    }
    scanner = property_scanner("javascript", "Choice", operations)
    path = tmp_path / "choice.ts"
    path.write_text(
        'import type {Choice} from "Sample"\n'
        "function set(v: Choice) { v.a = 1; v.b = 2; v.c = 3 }\n"
    )
    assert [(f.symbol, f.report_operation) for f in scanner.scan([path]).findings] == [
        ("Choice", "reference"),
        ("Choice.a", "configure"),
        ("Choice.b", ""),
        ("Choice.c", "inspect"),
    ]
