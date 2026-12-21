"""Call-site parameter evidence for the report examples."""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from cyclonedx import validate_cbom

from cryptogrep.cli import main
from cryptogrep.model import Finding
from cryptogrep.registry import default_registry
from cryptogrep.scanner import create_scanner

REGISTRY = default_registry()
FIXTURE = Path(__file__).parent / "fixtures/python/report_certificates.py"
LEGACY = Path(__file__).parents[1] / "policies/legacy.json"
EC = "ec.generate_private_key(ec.SECP256R1())"
RSA = "rsa.generate_private_key(65537, 2048)"
IMPORTS = """from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, padding
"""


def scan(path: Path, *command: str) -> str:
    result = CliRunner().invoke(
        main, [*command, "--no-cache", "--policy", str(LEGACY), str(path)]
    )
    assert result.exit_code == 0, result.output
    return result.stdout


def facts(finding: Finding) -> dict[str, Any]:
    return finding.to_dict(REGISTRY)["classification"]


@pytest.mark.parametrize(
    ("constructor", "name", "digest"),
    [
        ("hmac.New(sha256.New, key)", "HMAC-SHA-256", "SHA-256"),
        ("hmac.New(sha512.New, key)", "HMAC-SHA-512", "SHA-512"),
        ("sha256.New()", "SHA-256", None),
    ],
)
def test_hash_receivers(
    tmp_path: Path, constructor: str, name: str, digest: str | None
) -> None:
    path = tmp_path / "hash.go"
    path.write_text(
        'package p\nimport ("crypto/hmac"; "crypto/sha256"; "crypto/sha512")\n'
        f"func f(key []byte) {{\nh := {constructor}\n"
        "h.Write(key)\nh.Sum(nil)\nh.Reset()\nh.Size()\nh.BlockSize()\n}\n"
    )
    findings = create_scanner(["go"]).scan([path]).findings
    first = findings[0]
    assert first.columns.algorithm == name
    data = first.to_dict(REGISTRY)
    if digest:
        assert data["arguments"] == [
            {
                "position": 1,
                "uri": data["uri"],
                "text": constructor.split("(")[1].split(",")[0],
            }
        ]
        assert data["classification"]["hash"] == digest
    calls = [f for f in findings if f.module == "hash"]
    assert [f.symbol for f in calls] == [
        "Hash.Write",
        "Hash.Sum",
        "Hash.Reset",
        "Hash.Size",
        "Hash.BlockSize",
    ]
    for f in calls:
        assert f.columns.algorithm == name
        assert facts(f)["primitive"] == ("mac" if digest else "hash")
        if digest:
            assert facts(f)["hash"] == digest
        else:
            assert "hash" not in facts(f)
        assert f.to_dict(REGISTRY)["receiver"] == {
            "uri": path.as_uri() + "#L4",
            "text": first.text,
        }


def test_unresolved_receiver(tmp_path: Path) -> None:
    path = tmp_path / "hash.go"
    path.write_text('package p\nimport "hash"\nfunc f(h hash.Hash) { h.Sum(nil) }\n')
    (result,) = [
        f
        for f in create_scanner(["go"]).scan([path]).findings
        if f.symbol == "Hash.Sum"
    ]
    assert (
        facts(result)["hash"]
        == facts(result)["algorithm"]
        == {"unknown": "selected-by-receiver"}
    )
    assert "receiver" not in result.to_dict(REGISTRY)


def test_certificate_rows() -> None:
    findings = create_scanner(["python"]).scan([FIXTURE]).findings
    assert [
        (
            f.location.fragment,
            f.symbol,
            f.columns.algorithm,
            f.report_operation,
            facts(f)["key_bits"],
            facts(f)["security_bits"],
        )
        for f in findings
        if f.location.start_line <= 13
        and f.symbol not in ("CertificateBuilder", "SHA256")
    ] == [
        ("L7", "generate_private_key", "P-256", "generate-key", 256, 128),
        ("L7", "SECP256R1", "P-256", "reference", 256, 128),
        ("L9-L10", "CertificateBuilder.public_key", "P-256", "configure", 256, 128),
        ("L9-L11", "CertificateBuilder.sign", "ECDSA-P-256-SHA-256", "sign", 256, 128),
        ("L10", "EllipticCurvePrivateKey.public_key", "P-256", "inspect", 256, 128),
        (
            "L13",
            "EllipticCurvePrivateKey.private_bytes",
            "P-256",
            "serialize",
            256,
            128,
        ),
    ]
    assert facts(findings[0])["algorithm"] == "EC"
    signatures = [f for f in findings if f.symbol == "CertificateBuilder.sign"]
    assert [
        (f.columns.algorithm, facts(f)["key_bits"], facts(f)["security_bits"])
        for f in signatures
    ] == [
        ("ECDSA-P-256-SHA-256", 256, 128),
        ("RSA-2048-SHA-1", 2048, 112),
        ("RSA-2048-SHA-256", 2048, 112),
    ]
    assert facts(signatures[0])["curve"] == "P-256"
    assert facts(signatures[0])["algorithm"] == "ECDSA"
    assert signatures[0].to_dict(REGISTRY)["arguments"] == [
        {
            "position": 1,
            "uri": FIXTURE.as_uri() + "#L7",
            "text": "ec.generate_private_key",
        },
        {"position": 2, "uri": FIXTURE.as_uri() + "#L11", "text": "hashes.SHA256"},
    ]


@pytest.mark.parametrize("issuer", [RSA, "unknown"])
@pytest.mark.parametrize("digest", ["SHA1", "SHA256"])
def test_legacy_signature(tmp_path: Path, issuer: str, digest: str) -> None:
    path = tmp_path / "cert.py"
    path.write_text(
        IMPORTS + f"key = {issuer}\nb = x509.CertificateBuilder()\n"
        f"b.sign(algorithm=hashes.{digest}(), private_key=key)\n"
    )
    (sign,) = [
        f
        for f in json.loads(scan(path, "scan"))
        if f["symbol"] == "CertificateBuilder.sign"
    ]
    assert sign["uri"] == path.as_uri() + "#L7"
    c = sign["classification"]
    assert (c["asset_type"], c["primitive"], c["operation"], c["hash"]) == (
        "certificate",
        "signature",
        "sign",
        digest.replace("SHA", "SHA-"),
    )
    if issuer == RSA:
        assert (c["algorithm"], c["key_bits"]) == ("RSA", 2048)
    else:
        assert c["algorithm"] == {"unknown": "selected-by-argument", "argument": 1}
    (policy,) = sign["policies"]
    results = json.loads(scan(path, "scan", "--format", "sarif"))["runs"][0]["results"]
    report = scan(path, "report", "policy")
    rule = "SHA1-SIGNATURE"
    violations = [r for r in results if r["ruleId"] == f"legacy/{rule}"]
    ids = [r["id"] for r in policy.get("rules", [])]
    if digest == "SHA1":
        assert policy["status"] == "violation"
        assert ids == [rule]
        assert f"\n  legacy: {rule} (Policy violations)\n" in report
        assert "cert.py#L7" in report
        (violation,) = violations
        location = violation["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"].endswith("cert.py")
        assert location["region"]["startLine"] == 7
    else:
        assert policy["status"] == ("ok" if issuer == RSA else "unknown")
        assert rule not in ids
        assert rule not in report
        assert violations == []


@pytest.mark.parametrize(
    ("subject", "issuer", "name"),
    [
        (RSA, EC, "ECDSA-P-256-SHA-256"),
        (EC, EC, "ECDSA-P-256-SHA-256"),
        (EC, RSA, "RSA-2048-SHA-256"),
        (RSA, "missing", None),
        (EC, "missing", None),
    ],
)
def test_subject_and_issuer(
    tmp_path: Path, subject: str, issuer: str, name: str | None
) -> None:
    path = tmp_path / "cert.py"
    path.write_text(
        IMPORTS + f"subject = {subject}\nissuer = {issuer}\n"
        "b = x509.CertificateBuilder()"
        ".public_key(key=subject.public_key())\n"
        "b.sign(private_key=issuer, algorithm=hashes.SHA256())\n"
    )
    findings = create_scanner(["python"]).scan([path]).findings
    (config,) = [f for f in findings if f.symbol == "CertificateBuilder.public_key"]
    assert facts(config)["related_material"] == "public-key"
    assert (config.columns.algorithm, facts(config)["key_bits"]) == (
        ("P-256", 256) if subject == EC else ("RSA-2048", 2048)
    )
    (sign,) = [f for f in findings if f.symbol == "CertificateBuilder.sign"]
    assert sign.columns.algorithm == (name or "")
    assert [a["uri"] for a in sign.to_dict(REGISTRY)["arguments"]] == [
        path.as_uri() + f"#L{line}" for line in ([6, 8] if name else [8])
    ]
    doc = json.loads(scan(path, "scan", "--format", "cbom"))
    validate_cbom(doc)
    components = {c["bom-ref"]: c for c in doc["components"]}
    (certificate,) = [c for c in components.values() if c["name"] == "certificate"]
    (occurrence,) = certificate["evidence"]["occurrences"]
    assert occurrence["location"] == path.as_uri() + "#L8"
    props = certificate["cryptoProperties"]["certificateProperties"]
    if name is None:
        assert "relatedCryptographicAssets" not in props
        return
    (link,) = props["relatedCryptographicAssets"]
    assert link["type"] == "signature"
    target = components[link["ref"]]
    assert target["name"] == name
    algorithm = target["cryptoProperties"]["algorithmProperties"]
    assert algorithm["primitive"] == "signature"
    assert algorithm["parameterSetIdentifier"] == ("256" if issuer == EC else "2048")


@pytest.mark.parametrize(
    ("key", "digest", "expected"),
    [
        ("ec.generate_private_key(curve)", "hashes.SHA256()", "ECDSA-SHA-256"),
        (EC, "digest", "ECDSA-P-256"),
        ("ed25519.Ed25519PrivateKey.generate()", "None", "Ed25519"),
    ],
)
def test_partial_signatures(
    tmp_path: Path, key: str, digest: str, expected: str
) -> None:
    path = tmp_path / "cert.py"
    path.write_text(IMPORTS + f"x509.CertificateBuilder().sign({key}, {digest})\n")
    (sign,) = [
        f
        for f in create_scanner(["python"]).scan([path]).findings
        if f.symbol == "CertificateBuilder.sign"
    ]
    assert sign.columns.algorithm == expected
    c = facts(sign)
    if expected == "Ed25519":
        assert (c["hash"], c["key_bits"]) == ("SHA-512", 256)
    elif digest == "digest":
        assert c["curve"] == "P-256"
        assert c["hash"] == {"unknown": "selected-by-argument", "argument": 2}
    else:
        assert c["curve"] == {"unknown": "selected-by-argument", "argument": 1}
        assert c["hash"] == "SHA-256"


@pytest.mark.parametrize(
    ("value", "padding"),
    [
        ("padding.PSS(padding.MGF1(hashes.SHA1()), 32)", "pss"),
        ("padding.PKCS1v15()", "pkcs1v15"),
    ],
)
def test_explicit_padding(tmp_path: Path, value: str, padding: str) -> None:
    path = tmp_path / "cert.py"
    path.write_text(
        IMPORTS + f"k = {RSA}\nx509.CertificateBuilder().sign("
        f"k, hashes.SHA256(), rsa_padding={value})\n"
    )
    (sign,) = [
        f
        for f in create_scanner(["python"]).scan([path]).findings
        if f.symbol == "CertificateBuilder.sign"
    ]
    c = facts(sign)
    assert (c["algorithm"], c["key_bits"], c["hash"], c["padding"]) == (
        "RSA",
        2048,
        "SHA-256",
        padding,
    )
    assert [a["position"] for a in sign.to_dict(REGISTRY)["arguments"]] == [1, 2, 4]


@pytest.mark.parametrize(
    "builder",
    [
        "x509.CertificateSigningRequestBuilder",
        "x509.CertificateRevocationListBuilder",
        "ocsp.OCSPResponseBuilder",
    ],
)
def test_other_signature_builders(tmp_path: Path, builder: str) -> None:
    path = tmp_path / "sign.py"
    path.write_text(IMPORTS + f"{builder}().sign({EC}, hashes.SHA256())\n")
    (sign,) = [
        f
        for f in create_scanner(["python"]).scan([path]).findings
        if f.symbol.endswith(".sign")
    ]
    assert sign.columns.algorithm == "ECDSA-P-256-SHA-256"
    assert facts(sign)["key_bits"] == 256


def test_unknown_digest_does_not_link_to_key_generation(tmp_path: Path) -> None:
    path = tmp_path / "cert.py"
    path.write_text(IMPORTS + f"k = {RSA}\nx509.CertificateBuilder().sign(k, digest)\n")
    doc = json.loads(scan(path, "scan", "--format", "cbom"))
    components = {c["bom-ref"]: c for c in doc["components"]}
    (certificate,) = [c for c in components.values() if c["name"] == "certificate"]
    props = certificate["cryptoProperties"]["certificateProperties"]
    (link,) = props["relatedCryptographicAssets"]
    target = components[link["ref"]]
    assert target["name"] == "RSA-2048"
    assert target["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"


def test_fixed_digest_is_not_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "cert.py"
    path.write_text(
        IMPORTS + "k = ed25519.Ed25519PrivateKey.generate()\n"
        "x509.CertificateBuilder().sign(k, hashes.SHA1())\n"
    )
    (sign,) = [
        f
        for f in create_scanner(["python"]).scan([path]).findings
        if f.symbol == "CertificateBuilder.sign"
    ]
    assert facts(sign)["hash"] == "SHA-512"


def test_padding_selects_distinct_signature_links(tmp_path: Path) -> None:
    path = tmp_path / "cert.py"
    path.write_text(
        IMPORTS + f"k = {RSA}\nb = x509.CertificateBuilder()\n"
        "b.sign(k, hashes.SHA256(), rsa_padding=padding.PKCS1v15())\n"
        "b.sign(k, hashes.SHA256(), rsa_padding=padding.PSS(mgf, 32))\n"
    )
    doc = json.loads(scan(path, "scan", "--format", "cbom"))
    validate_cbom(doc)
    components = {c["bom-ref"]: c for c in doc["components"]}
    links = {}
    for c in components.values():
        if c["name"] != "certificate":
            continue
        (occurrence,) = c["evidence"]["occurrences"]
        props = c["cryptoProperties"]["certificateProperties"]
        (link,) = props["relatedCryptographicAssets"]
        target = components[link["ref"]]
        assert target["name"] == "RSA-2048-SHA-256"
        links[occurrence["line"]] = target["cryptoProperties"]["algorithmProperties"][
            "padding"
        ]
    assert links == {7: "pkcs1v15", 8: "other"}


def test_node_signing_stream_keeps_digest_and_source() -> None:
    path = FIXTURE.parents[1] / "javascript/node.js"
    findings = create_scanner(["javascript"]).scan([path]).findings
    calls = [f for f in findings if f.symbol.startswith("Sign.")]
    assert [f.symbol for f in calls] == ["Sign.write", "Sign.end", "Sign.sign"]
    for call in calls:
        assert facts(call)["hash"] == "SHA-256"
        assert call.to_dict(REGISTRY)["receiver"] == {
            "uri": path.as_uri() + "#L21",
            "text": "crypto.createSign",
        }


def test_node_signature_policy_with_unresolved_keys(tmp_path: Path) -> None:
    path = tmp_path / "sig.js"
    path.write_text(
        'const crypto = require("node:crypto");\n'
        'const s = crypto.createSign("sha1");\n'
        's.update("payload");\ns.sign(key);\n'
        'const v = crypto.createVerify("sha1");\n'
        'v.update("payload");\nv.verify(key, signature);\n'
    )
    result = CliRunner().invoke(
        main,
        [
            "report",
            "policy",
            "--no-cache",
            "--policy",
            str(LEGACY),
            "--fail-on",
            "violations",
            str(path),
        ],
    )
    assert result.exit_code == 3, result.output
    assert "\n  legacy: SHA1-SIGNATURE (Policy violations)\n" in result.stdout
    calls = [f for f in json.loads(scan(path, "scan")) if "." in f["symbol"]]
    assert [c["symbol"] for c in calls] == [
        "Sign.update",
        "Sign.sign",
        "Verify.update",
        "Verify.verify",
    ]
    for call, line, source in zip(calls, (3, 4, 6, 7), (2, 2, 5, 5), strict=True):
        assert f"sig.js#L{line}" in result.stdout
        assert call["uri"] == path.as_uri() + f"#L{line}"
        assert call["classification"]["hash"] == "SHA-1"
        assert call["receiver"]["uri"] == path.as_uri() + f"#L{source}"
        (policy,) = call["policies"]
        assert policy["status"] == "violation"
        assert [rule["id"] for rule in policy["rules"]] == ["SHA1-SIGNATURE"]
