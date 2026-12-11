"""
End to end: scans tests/fixtures/go/policies.go and its C counterpart
tests/fixtures/cpp/policies.c with the three policy files in policies/ and
pins each finding's status under each policy. Findings are
flagged only on evidence: an unknown parameter (a key length, curve or hash
chosen at run time or elsewhere) never makes a rule hold or stay undecided,
while an unknown algorithm does leave a rule undecided.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from cryptogrep.cli import main

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "go" / "policies.go"
C_FIXTURE = ROOT / "tests" / "fixtures" / "cpp" / "policies.c"
POLICIES = [
    ROOT / "policies" / f"{name}.json"
    for name in ("legacy", "ecc-128", "quantum-vulnerable")
]

OK, UNKNOWN, QV = "ok", "unknown", "QUANTUM-VULNERABLE"

# (line, matched text): status under legacy, ecc-128 and quantum-vulnerable;
# a violation is written as the IDs of the rules that hold.
STATUSES: dict[tuple[int, str], tuple[str, str, str]] = {
    (27, "des.NewCipher"): ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK),
    # The key length is chosen at run time, so LOW-STRENGTH does not hold.
    (28, "des.NewTripleDESCipher"): ("TDEA", OK, OK),
    (29, "rc4.NewCipher"): ("BROKEN-CIPHER", OK, OK),
    (30, "aes.NewCipher"): (OK, OK, OK),
    # The block cipher is an argument: the algorithm is unknown.
    (31, "cipher.NewGCM"): (UNKNOWN, OK, UNKNOWN),
    (35, "md5.Sum"): ("BROKEN-HASH", OK, OK),
    # SHA1-SIGNATURE is about signatures only.
    (36, "sha1.Sum"): (OK, OK, OK),
    # Key types named in parameters are uses of their algorithms.
    (39, "rsa.PublicKey"): (OK, OK, QV),
    (39, "rsa.PrivateKey"): (OK, OK, QV),
    (39, "dsa.PrivateKey"): ("DSA", OK, QV),
    (39, "ecdsa.PrivateKey"): (OK, OK, QV),
    (39, "ed25519.PrivateKey"): (OK, "ECC-128", QV),
    (40, "rsa.EncryptPKCS1v15"): ("RSA-PKCS1V15-ENCRYPTION", OK, QV),
    # The random source and the hash ID are uses too.
    (40, "rand.Reader"): (OK, OK, OK),
    # The hash and the key length are not known: no SHA1-SIGNATURE or
    # LOW-STRENGTH.
    (41, "rsa.SignPSS"): (OK, OK, QV),
    (41, "rand.Reader"): (OK, OK, OK),
    (41, "crypto.SHA256"): (OK, OK, OK),
    (42, "dsa.Sign"): ("DSA", OK, QV),
    (42, "rand.Reader"): (OK, OK, OK),
    (43, "ed25519.Sign"): (OK, "ECC-128", QV),
    # The curve is set elsewhere, so ECC-128 does not hold.
    (44, "ecdsa.Sign"): (OK, OK, QV),
    (44, "rand.Reader"): (OK, OK, OK),
    (45, "elliptic.P224"): (OK, "ECC-128", QV),
    (46, "elliptic.P256"): (OK, "ECC-128", QV),
    (47, "x509.ParsePKCS1PrivateKey"): (OK, OK, QV),
    (48, "rand.Read"): (OK, OK, OK),
    # A keyset's algorithms are chosen when the keyset is made.
    (52, "keyset.NewHandle"): (UNKNOWN, OK, UNKNOWN),
    (52, "aead.ChaCha20Poly1305KeyTemplate"): (OK, OK, OK),
    (53, "mac.AESCMACTag128KeyTemplate"): (OK, OK, OK),
    (54, "signature.ECDSAP384KeyWithoutPrefixTemplate"): (OK, OK, QV),
    (55, "signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template"): (OK, OK, QV),
    (
        56,
        "hybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template",
    ): (OK, "ECC-128", QV),
}


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


# The same for the C fixture.
C_STATUSES: dict[tuple[int, str], tuple[str, str, str]] = {
    (8, "RSA"): (OK, OK, QV),
    (8, "BIGNUM"): (OK, OK, OK),
    (9, "MD5"): ("BROKEN-HASH", OK, OK),
    (10, "EVP_des_ede3_cbc"): ("TDEA", OK, OK),
    # The modulus length is an argument, not captured: no LOW-STRENGTH.
    (11, "RSA_generate_key_ex"): (OK, OK, QV),
    (12, "EVP_aes_128_ecb"): (OK, OK, OK),
    (13, "SSLv3_method"): ("OLD-TLS", OK, OK),
    # The curve is an argument, not captured: no ECC-128.
    (14, "EC_GROUP_new_by_curve_name"): (OK, OK, OK),
    (15, "EVP_sha256"): (OK, OK, OK),
}


def scan(
    *arguments: str, fixture: Path = FIXTURE
) -> tuple[int, list[dict[str, Any]], str]:
    policies = [option for path in POLICIES for option in ("--policy", str(path))]
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", *policies, *arguments, str(fixture)]
    )
    return result.exit_code, json.loads(result.stdout), result.stderr


def key(finding: dict[str, Any]) -> tuple[int, str]:
    start = finding["uri"].split("#L", 1)[1].split("-", 1)[0]
    return int(start), finding["text"]


def status(result: dict[str, Any]) -> str:
    if result["status"] == "violation":
        return ", ".join(rule["id"] for rule in result["rules"])
    return result["status"]


def test_status_of_every_finding_under_each_policy() -> None:
    code, findings, _ = scan()
    assert code == 0
    assert all(
        [r["policy"] for r in f["policies"]]
        == ["legacy", "ecc-128", "quantum-vulnerable"]
        for f in findings
    )
    actual = {key(f): tuple(status(r) for r in f["policies"]) for f in findings}
    assert actual == STATUSES


def test_only_the_algorithm_is_left_undecided() -> None:
    _, findings, _ = scan()
    undecided = {
        (key(f)[1], r["policy"]): {
            rule["id"]: sorted(rule["unknown"]) for rule in r["rules"]
        }
        for f in findings
        for r in f["policies"]
        if r["status"] == "unknown"
    }
    # Every legacy rule but LOW-STRENGTH, SHA1-SIGNATURE and OLD-TLS names the
    # family (SMALL-BLOCK also the algorithm); those three are false, on an
    # unknown parameter or an operation or protocol that does not match.
    legacy = {
        rule: ["family"]
        for rule in (
            "TDEA",
            "SKIPJACK",
            "DSA",
            "RSA-X931",
            "RSA-PKCS1V15-ENCRYPTION",
            "BROKEN-HASH",
            "BROKEN-CIPHER",
        )
    } | {"SMALL-BLOCK": ["algorithm", "family"]}
    quantum = {"QUANTUM-VULNERABLE": ["quantum_safe"]}
    assert undecided == {
        ("cipher.NewGCM", "legacy"): legacy,
        ("cipher.NewGCM", "quantum-vulnerable"): quantum,
        ("keyset.NewHandle", "legacy"): legacy,
        ("keyset.NewHandle", "quantum-vulnerable"): quantum,
    }


def test_only_violations() -> None:
    code, findings, _ = scan("--only", "violations")
    assert code == 0
    assert [key(f) for f in findings] == [
        k
        for k, statuses in STATUSES.items()
        if any(s not in (OK, UNKNOWN) for s in statuses)
    ]


def test_only_unknown() -> None:
    _, findings, _ = scan("--only", "unknown")
    assert [key(f) for f in findings] == [
        (31, "cipher.NewGCM"),
        (52, "keyset.NewHandle"),
    ]


def test_fail_on_counts_each_finding_once() -> None:
    code, _, stderr = scan("--fail-on", "violations", "--fail-on", "unknown")
    assert code == 3
    assert stderr.endswith(
        "20 findings violate policies\n2 findings have an unknown policy status\n"
    )


def test_status_of_every_c_finding_under_each_policy() -> None:
    code, findings, _ = scan(fixture=C_FIXTURE)
    assert code == 0
    actual = {key(f): tuple(status(r) for r in f["policies"]) for f in findings}
    assert actual == C_STATUSES


def test_c_fail_on_counts() -> None:
    code, _, stderr = scan(
        "--fail-on", "violations", "--fail-on", "unknown", fixture=C_FIXTURE
    )
    assert code == 3
    assert stderr.endswith("5 findings violate policies\n")


def test_c_only_violations() -> None:
    _, findings, _ = scan("--only", "violations", fixture=C_FIXTURE)
    assert [key(f) for f in findings] == [
        k
        for k, statuses in C_STATUSES.items()
        if any(s not in (OK, UNKNOWN) for s in statuses)
    ]
