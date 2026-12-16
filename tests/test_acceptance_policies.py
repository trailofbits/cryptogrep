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
ARGUMENT_FIXTURE = ROOT / "tests" / "fixtures" / "go" / "arguments.go"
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
    # The block cipher is the argument, the AES block of line 30: AES-GCM.
    (31, "cipher.NewGCM"): (OK, OK, OK),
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
    # The hash is the argument crypto.SHA256, not SHA-1; the key length is
    # not known: no SHA1-SIGNATURE or LOW-STRENGTH.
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
    # The keyset's algorithm is that of its template argument.
    (52, "keyset.NewHandle"): (OK, OK, OK),
    (52, "aead.ChaCha20Poly1305KeyTemplate"): (OK, OK, OK),
    (53, "mac.AESCMACTag128KeyTemplate"): (OK, OK, OK),
    (54, "signature.ECDSAP384KeyWithoutPrefixTemplate"): (OK, OK, QV),
    (55, "signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template"): (OK, OK, QV),
    (
        56,
        "hybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template",
    ): (OK, "ECC-128", QV),
    # A template that is not read leaves the algorithm undecided.
    (57, "keyset.NewHandle"): (UNKNOWN, OK, UNKNOWN),
}


# The same for go/arguments.go: literal and constant arguments, and the keys,
# curves and hashes that flow from them, are evidence.
ARGUMENT_STATUSES: dict[tuple[int, str], tuple[str, str, str]] = {
    # A literal key length is evidence: LOW-STRENGTH holds.
    (23, "rsa.GenerateKey"): ("LOW-STRENGTH", OK, QV),
    (23, "rand.Reader"): (OK, OK, OK),
    (24, "rsa.GenerateKey"): (OK, OK, QV),
    (24, "rand.Reader"): (OK, OK, OK),
    # A length that is a parameter stays unknown: no LOW-STRENGTH.
    (25, "rsa.GenerateKey"): (OK, OK, QV),
    (26, "ecdsa.GenerateKey"): (OK, "ECC-128", QV),
    (26, "elliptic.P224"): (OK, "ECC-128", QV),
    (26, "rand.Reader"): (OK, OK, OK),
    # The key carries its curve from ecdsa.GenerateKey(elliptic.P224(), ...).
    (27, "ecdsa.SignASN1"): (OK, "ECC-128", QV),
    (27, "rand.Reader"): (OK, OK, OK),
    (28, "priv.Sign"): (OK, "ECC-128", QV),
    (28, "rand.Reader"): (OK, OK, OK),
    (28, "crypto.SHA256"): (OK, OK, OK),
    (29, "rsa.GenerateKey"): (OK, OK, QV),
    (29, "rand.Reader"): (OK, OK, OK),
    # The hash constant is evidence: SHA1-SIGNATURE holds.
    (30, "rsa.SignPKCS1v15"): ("SHA1-SIGNATURE", OK, QV),
    (30, "rand.Reader"): (OK, OK, OK),
    (30, "crypto.SHA1"): (OK, OK, OK),
    (31, "k.Sign"): (OK, OK, QV),
    (31, "rand.Reader"): (OK, OK, OK),
    (31, "crypto.SHA256"): (OK, OK, OK),
    (32, "k.Public"): (OK, OK, QV),
    (33, "x509.MarshalPKCS8PrivateKey"): (OK, OK, QV),
    (34, "x509.MarshalPKCS1PrivateKey"): (OK, OK, QV),
    (35, "crypto.Hash"): (OK, OK, OK),
    (36, "ecdh.P256().GenerateKey"): (OK, "ECC-128", QV),
    (36, "ecdh.P256"): (OK, "ECC-128", QV),
    (36, "rand.Reader"): (OK, OK, OK),
    (37, "x.Bytes"): (OK, "ECC-128", QV),
    (38, "hpke.NewKEM"): (OK, "ECC-128", QV),
    (39, "hpke.NewAEAD"): (OK, OK, OK),
    (40, "hpke.NewKDF"): (OK, OK, OK),
    (44, "aes.NewCipher"): (OK, OK, OK),
    (45, "cipher.NewGCM"): (OK, OK, OK),
    (46, "gcm.Seal"): (OK, OK, OK),
    (47, "aes.NewCipher"): (OK, OK, OK),
    (48, "des.NewCipher"): ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK),
    # b is reassigned, so its block cipher is not known.
    (49, "cipher.NewCBCEncrypter"): (UNKNOWN, OK, UNKNOWN),
    (50, "cipher.NewCBCDecrypter"): (OK, OK, OK),
    (51, "cbc.CryptBlocks"): (OK, OK, OK),
    (52, "cipher.NewCFBEncrypter"): (OK, OK, OK),
    (53, "ctr.XORKeyStream"): (OK, OK, OK),
    (54, "hmac.New"): (OK, OK, OK),
    (54, "sha256.New"): (OK, OK, OK),
    (55, "h.Write"): (OK, OK, OK),
    (56, "crypto.SHA256.New"): (OK, OK, OK),
    (56, "crypto.SHA256"): (OK, OK, OK),
    (57, "sha256.New"): (OK, OK, OK),
    (58, "s.Sum"): (OK, OK, OK),
    (63, "ecdh.X25519().GenerateKey"): (OK, "ECC-128", QV),
    (63, "ecdh.X25519"): (OK, "ECC-128", QV),
    (63, "rand.Reader"): (OK, OK, OK),
    # The key's later uses keep the curve that X25519 fixes.
    (64, "k.PublicKey"): (OK, "ECC-128", QV),
    (65, "k.Bytes"): (OK, "ECC-128", QV),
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
    # The literal modulus length 1024 is evidence: LOW-STRENGTH.
    (11, "RSA_generate_key_ex"): ("LOW-STRENGTH", OK, QV),
    (12, "EVP_aes_128_ecb"): (OK, OK, OK),
    (13, "SSLv3_method"): ("OLD-TLS", OK, OK),
    # The curve comes from the NID_secp224r1 constant, a site of its own.
    (14, "EC_GROUP_new_by_curve_name"): (OK, "ECC-128", QV),
    (14, "NID_secp224r1"): (OK, "ECC-128", QV),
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
            "WITHDRAWN-RNG",
        )
    } | {"SMALL-BLOCK": ["algorithm", "family"], "UNSIGNED-JWT": ["family"]}
    quantum = {"QUANTUM-VULNERABLE": ["quantum_safe"]}
    assert undecided == {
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
    assert [key(f) for f in findings] == [(57, "keyset.NewHandle")]


def test_fail_on_counts_each_finding_once() -> None:
    code, _, stderr = scan("--fail-on", "violations", "--fail-on", "unknown")
    assert code == 3
    assert stderr.endswith(
        "20 findings violate policies\n1 finding has an unknown policy status\n"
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
    assert stderr.endswith("7 findings violate policies\n")


def test_c_only_violations() -> None:
    _, findings, _ = scan("--only", "violations", fixture=C_FIXTURE)
    assert [key(f) for f in findings] == [
        k
        for k, statuses in C_STATUSES.items()
        if any(s not in (OK, UNKNOWN) for s in statuses)
    ]


def test_argument_values_are_evidence() -> None:
    _, findings, _ = scan(fixture=ARGUMENT_FIXTURE)
    actual = {key(f): tuple(status(r) for r in f["policies"]) for f in findings}
    assert actual == ARGUMENT_STATUSES


SODIUM_FIXTURE = ROOT / "tests" / "fixtures" / "cpp" / "sodium.c"
# libsodium's findings that are not ok under some policy; every other
# finding of the fixture is ok under all three. X25519 and Ed25519 have
# 128-bit security, which ecc-128 flags. randombytes_buf names no generator.
SODIUM_ECC = (OK, "ECC-128", QV)
SODIUM_STATUSES: list[tuple[int, str, tuple[str, str, str]]] = [
    (8, "crypto_box_keypair", SODIUM_ECC),
    (9, "crypto_box_easy", SODIUM_ECC),
    (11, "crypto_sign_detached", SODIUM_ECC),
    (19, "randombytes_buf", (UNKNOWN, OK, OK)),
    (26, "crypto_box_beforenm", SODIUM_ECC),
    (29, "crypto_box_curve25519xchacha20poly1305_easy", SODIUM_ECC),
    (30, "crypto_box_seal", SODIUM_ECC),
    # Two uses: X25519 is flagged, the BLAKE2b hash of the keys is not.
    (31, "crypto_kx_client_session_keys", SODIUM_ECC),
    (40, "crypto_core_ed25519_add", SODIUM_ECC),
    (44, "crypto_scalarmult_base", SODIUM_ECC),
    (45, "crypto_scalarmult", SODIUM_ECC),
    (46, "crypto_scalarmult_ed25519_base", SODIUM_ECC),
    (47, "crypto_sign_ed25519_pk_to_curve25519", SODIUM_ECC),
]


def test_status_of_every_libsodium_finding_under_each_policy() -> None:
    code, findings, _ = scan(fixture=SODIUM_FIXTURE)
    assert code == 0
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert len(statuses) == 52
    assert [s for s in statuses if s[2] != (OK, OK, OK)] == SODIUM_STATUSES
    # The plan's rows: ML-KEM and Argon2 are ok under all three.
    assert (17, "crypto_kem_mlkem768_keypair", (OK, OK, OK)) in statuses
    assert (14, "crypto_pwhash", (OK, OK, OK)) in statuses
    assert (15, "crypto_pwhash_ALG_ARGON2I13", (OK, OK, OK)) in statuses


def test_libsodium_fail_on_counts() -> None:
    code, _, stderr = scan(
        "--fail-on", "violations", "--fail-on", "unknown", fixture=SODIUM_FIXTURE
    )
    assert code == 3
    assert stderr.endswith(
        "12 findings violate policies\n1 finding has an unknown policy status\n"
    )


CRYPTOAPI_FIXTURE = ROOT / "tests" / "fixtures" / "cpp" / "windows_cryptoapi.c"
CNG_FIXTURE = ROOT / "tests" / "fixtures" / "cpp" / "windows_cng.c"
# The findings of the Windows fixtures that violate a policy; every other
# finding is ok or unknown (an algorithm set elsewhere is never a violation).
CRYPTOAPI_VIOLATIONS: list[tuple[int, str, tuple[str, str, str]]] = [
    (10, "CryptGenKey", ("LOW-STRENGTH", OK, QV)),
    (10, "CALG_KEA_KEYX", ("LOW-STRENGTH", OK, QV)),
    (12, "CryptGenKey", ("LOW-STRENGTH", OK, QV)),
    (12, "CALG_RSA_KEYX", (OK, OK, QV)),
    # A computed key size stays unknown: RSA without a length.
    (13, "CryptGenKey", (OK, OK, QV)),
    (13, "CALG_RSA_KEYX", (OK, OK, QV)),
    (15, "CryptGenKey", ("BROKEN-CIPHER", OK, OK)),
    (15, "CALG_RC4", ("BROKEN-CIPHER", OK, OK)),
    (22, "CryptCreateHash", ("BROKEN-HASH", OK, OK)),
    (22, "CALG_HUGHES_MD5", ("BROKEN-HASH", OK, OK)),
    (25, "CryptCreateHash", ("BROKEN-HASH", OK, OK)),
    (25, "CALG_MD5", ("BROKEN-HASH", OK, OK)),
    (30, "CALG_TEK", ("LOW-STRENGTH, SKIPJACK", OK, OK)),
    (32, "CALG_RSA_KEYX", (OK, OK, QV)),
    # Algorithm 0 is MD5, as Microsoft documents.
    (42, "CryptHashPublicKeyInfo", ("BROKEN-HASH", OK, OK)),
    (54, "SP_PROT_TLS1_0_CLIENT", ("OLD-TLS", OK, OK)),
    (55, "SP_PROT_TLS1_1PLUS", ("OLD-TLS", OK, OK)),
    (62, "CALG_SSL3_MASTER", ("OLD-TLS", OK, OK)),
    (63, "CALG_SSL2_MASTER", ("OLD-TLS", OK, OK)),
    # A set of flags keeps the key size it names.
    (68, "CryptGenKey", ("LOW-STRENGTH", OK, QV)),
    (68, "CALG_RSA_KEYX", (OK, OK, QV)),
    # The redraft page's items. Item 6: turning TLS 1.0 off is flagged as if
    # it were used, the accepted false positive.
    (84, "SP_PROT_TLS1_0", ("OLD-TLS", OK, OK)),
    (88, "CALG_RC4", ("BROKEN-CIPHER", OK, OK)),
    (91, "KEAPUBKEY", ("LOW-STRENGTH", OK, QV)),
    (93, "CALG_CYLINK_MEK", ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK)),
    (96, "TEKPUBKEY", ("LOW-STRENGTH, SKIPJACK", OK, OK)),
    # The Cylink MEK is a 40-bit DES key.
    (102, "CryptGenKey", ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK)),
    (102, "CALG_CYLINK_MEK", ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK)),
    (103, "CryptDeriveKey", ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK)),
    (103, "CALG_CYLINK_MEK", ("LOW-STRENGTH, BROKEN-CIPHER", OK, OK)),
]
CNG_VIOLATIONS: list[tuple[int, str, tuple[str, str, str]]] = [
    (21, "NCRYPT_ECDSA_ALGORITHM_GROUP", (OK, OK, QV)),
    (29, "BCryptOpenAlgorithmProvider", (OK, "ECC-128", QV)),
    (29, "BCRYPT_ECDSA_P256_ALGORITHM", (OK, "ECC-128", QV)),
    (30, "BCryptOpenAlgorithmProvider", ("LOW-STRENGTH, TDEA", OK, OK)),
    (31, "BCryptOpenAlgorithmProvider", (OK, OK, QV)),
    (33, "BCRYPT_ECC_CURVE_SECP160K1", ("LOW-STRENGTH", "ECC-128", QV)),
    (38, "NCryptCreatePersistedKey", (OK, OK, QV)),
    (38, "BCRYPT_ECDH_P384_ALGORITHM", (OK, OK, QV)),
    (39, "BCRYPT_RSAKEY_BLOB", (OK, OK, QV)),
    (40, "BCRYPT_PKCS1_PADDING_INFO", (OK, OK, QV)),
    (48, "BCryptOpenAlgorithmProvider", ("BROKEN-CIPHER", OK, OK)),
    # WTLS curves 7 and 12 are secp160r2 and P-224.
    (63, "BCRYPT_ECC_CURVE_WTLS7", ("LOW-STRENGTH", "ECC-128", QV)),
    (64, "BCRYPT_ECC_CURVE_WTLS9", ("LOW-STRENGTH", "ECC-128", QV)),
    (65, "BCRYPT_ECC_CURVE_WTLS12", (OK, "ECC-128", QV)),
    # The redraft page's items 4 and 13.
    (73, "BCRYPT_3DES_CBC_ALG_HANDLE", ("TDEA", OK, OK)),
    (75, "BCRYPT_HMAC_MD5_ALG_HANDLE", ("BROKEN-HASH", OK, OK)),
    (83, "NCryptCreatePersistedKey", (OK, OK, QV)),
    (83, "NCRYPT_RSA_ALGORITHM", (OK, OK, QV)),
]


@pytest.mark.parametrize(
    ("fixture", "violations"),
    [(CRYPTOAPI_FIXTURE, CRYPTOAPI_VIOLATIONS), (CNG_FIXTURE, CNG_VIOLATIONS)],
)
def test_windows_violations_under_each_policy(
    fixture: Path, violations: list[tuple[int, str, tuple[str, str, str]]]
) -> None:
    code, findings, _ = scan(fixture=fixture)
    assert code == 0
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert [
        s for s in statuses if any(v not in (OK, UNKNOWN) for v in s[2])
    ] == violations


def test_windows_flag_sets_keep_the_padding() -> None:
    # `NCRYPT_PAD_PSS_FLAG | NCRYPT_SILENT_FLAG` selects PSS padding, as the
    # flag alone does.
    _, findings, _ = scan(fixture=CNG_FIXTURE)
    paddings = [
        (key(f)[0], f["classification"]["padding"])
        for f in findings
        if f["text"] == "NCryptSignHash"
    ]
    assert paddings == [(19, "pss"), (53, "pss")]
    # NCrypt's "no padding" flag, as BCRYPT_PAD_NONE for BCrypt.
    [encrypt] = [f for f in findings if f["text"] == "NCryptEncrypt"]
    assert key(encrypt)[0] == 69
    assert encrypt["classification"]["padding"] == "none"


def test_windows_no_sign_placeholder_is_ok() -> None:
    # CALG_NO_SIGN names no signature algorithm; it is not an unsigned JWT.
    _, findings, _ = scan(fixture=CRYPTOAPI_FIXTURE)
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert [s for s in statuses if s[0] == 77] == [
        (77, "ALG_ID", (OK, OK, OK)),
        (77, "CALG_NO_SIGN", (OK, OK, OK)),
    ]


def test_windows_bcrypt_gen_random_is_unknown_to_quantum_vulnerable() -> None:
    # The redraft page's item 21: the handle may be the elliptic-curve
    # DUALECRNG, so BCryptGenRandom has no basis.
    _, findings, _ = scan(fixture=CNG_FIXTURE)
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert (78, "BCryptGenRandom", (UNKNOWN, OK, UNKNOWN)) in statuses


def test_windows_sha1_hash_and_ml_kem_are_ok() -> None:
    # A SHA-1 hash alone is no signature: the legacy policy does not flag it.
    _, findings, _ = scan(fixture=CNG_FIXTURE)
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert [s[2] for s in statuses if s[0] in (47, 49)] == [(OK, OK, OK)] * 3


def test_windows_ncrypt_names_read_the_algorithm_table() -> None:
    # NCRYPT_RSA_ALGORITHM names BCRYPT_RSA_ALGORITHM, so it has its value
    # and reads the table: the hash is chosen when signing, and a hash
    # algorithm is not its own hash.
    _, findings, _ = scan(fixture=CNG_FIXTURE)
    hashes = [
        (*key(f), f["classification"].get("hash"))
        for f in findings
        if key(f)[0] in (83, 84)
    ]
    assert hashes == [
        (83, "NCryptCreatePersistedKey", {"unknown": "set-elsewhere"}),
        (83, "NCRYPT_RSA_ALGORITHM", None),
        (84, "BCryptOpenAlgorithmProvider", None),
        (84, "NCRYPT_SHA256_ALGORITHM", None),
    ]


def test_windows_kdf_names_do_not_wait_for_the_argument() -> None:
    # TRUNCATE derives nothing: the call gives the raw shared secret. HASH
    # and HMAC have no registry name: the KDF is the library's.
    _, findings, _ = scan(fixture=CNG_FIXTURE)
    found = [
        (*key(f), f["classification"].get("related_material"))
        if f["classification"]["asset_type"] != "algorithm"
        else (*key(f), f["classification"]["algorithm"])
        for f in findings
        if key(f)[0] in (11, 57, 58, 88, 89, 90, 91)
    ]
    default = {"unknown": "library-default"}
    assert found == [
        (11, "BCryptDeriveKey", default),
        (11, "BCRYPT_KDF_HASH", default),
        (57, "BCryptDeriveKey", "shared-secret"),
        (57, "BCRYPT_KDF_RAW_SECRET", "shared-secret"),
        (58, "BCryptDeriveKey", default),
        (58, "BCRYPT_KDF_HMAC", default),
        (88, "BCryptDeriveKey", "shared-secret"),
        (89, "NCryptDeriveKey", "shared-secret"),
        (90, "BCryptDeriveKey", default),
        (91, "NCryptDeriveKey", default),
    ]


MBEDTLS_FIXTURES = ROOT / "tests" / "fixtures" / "cpp"
# The findings of the Mbed TLS fixtures (one per review group) that violate a
# policy; every other finding is ok or unknown.
MBEDTLS_VIOLATIONS: dict[str, list[tuple[int, str, tuple[str, str, str]]]] = {
    "C": [
        (14, "mbedtls_arc4_context", ("BROKEN-CIPHER", OK, OK)),
        (19, "mbedtls_cipher_info_from_type", ("TDEA", OK, OK)),
        (19, "MBEDTLS_CIPHER_DES_EDE3_CBC", ("TDEA", OK, OK)),
        (20, "mbedtls_md_info_from_type", ("BROKEN-HASH", OK, OK)),
        (20, "MBEDTLS_MD_MD5", ("BROKEN-HASH", OK, OK)),
        (22, "mbedtls_arc4_setup", ("BROKEN-CIPHER", OK, OK)),
        (26, "mbedtls_des3_context", ("TDEA", OK, OK)),
        (29, "mbedtls_md5", ("BROKEN-HASH", OK, OK)),
        (33, "mbedtls_des3_set2key_enc", ("LOW-STRENGTH, TDEA", OK, OK)),
        (34, "mbedtls_des3_crypt_cbc", ("TDEA", OK, OK)),
    ],
    "D": [
        (15, "mbedtls_rsa_context", (OK, OK, QV)),
        (15, "mbedtls_ecp_group", (OK, OK, QV)),
        (15, "mbedtls_ecdsa_context", (OK, OK, QV)),
        (17, "mbedtls_rsa_gen_key", ("LOW-STRENGTH", OK, QV)),
        (18, "mbedtls_rsa_set_padding", (OK, OK, QV)),
        (18, "mbedtls_rsa_set_padding", (OK, OK, QV)),
        (19, "mbedtls_rsa_rsassa_pss_sign", (OK, OK, QV)),
        (20, "mbedtls_rsa_pkcs1_encrypt", (OK, OK, QV)),
        (21, "mbedtls_ecp_group_load", ("LOW-STRENGTH", "ECC-128", QV)),
        (21, "MBEDTLS_ECP_DP_SECP192R1", ("LOW-STRENGTH", "ECC-128", QV)),
        (22, "mbedtls_ecdsa_genkey", (OK, "ECC-128", QV)),
        (22, "MBEDTLS_ECP_DP_SECP256R1", (OK, "ECC-128", QV)),
        (23, "mbedtls_ecdsa_write_signature", (OK, OK, QV)),
        (24, "mbedtls_pk_setup", (OK, OK, QV)),
        (24, "mbedtls_pk_info_from_type", (OK, OK, QV)),
        (24, "MBEDTLS_PK_ECKEY", (OK, OK, QV)),
        (30, "mbedtls_ecdh_context", (OK, OK, QV)),
        (31, "mbedtls_ecdh_setup", (OK, "ECC-128", QV)),
        (31, "MBEDTLS_ECP_DP_CURVE25519", (OK, "ECC-128", QV)),
        (32, "mbedtls_ecdh_calc_secret", (OK, OK, QV)),
        (45, "mbedtls_rsa_context", (OK, OK, QV)),
        (46, "mbedtls_rsa_init", (OK, OK, QV)),
        (47, "mbedtls_rsa_init", (OK, OK, QV)),
        (47, "mbedtls_rsa_init", (OK, OK, QV)),
        # 2.28's PKCS #1 v1.5 setup, as mbedtls_rsa_set_padding's.
        (48, "mbedtls_rsa_init", ("RSA-PKCS1V15-ENCRYPTION", OK, QV)),
        (48, "mbedtls_rsa_init", (OK, OK, QV)),
        (54, "mbedtls_rsa_context", (OK, OK, QV)),
        # The hash is argument 2; argument 5 is the MGF1 hash (SHA-1 here).
        (55, "mbedtls_rsa_rsassa_pss_verify_ext", (OK, OK, QV)),
        (58, "mbedtls_ecdsa_context", (OK, OK, QV)),
        (59, "mbedtls_ecdsa_write_signature_det", (OK, OK, QV)),
        (62, "mbedtls_rsa_context", (OK, OK, QV)),
        # PKCS #1 v1.5 encryption takes no hash; the signature takes SHA-256.
        (63, "mbedtls_rsa_set_padding", ("RSA-PKCS1V15-ENCRYPTION", OK, QV)),
        (63, "mbedtls_rsa_set_padding", (OK, OK, QV)),
        (64, "mbedtls_rsa_init", ("RSA-PKCS1V15-ENCRYPTION", OK, QV)),
        (64, "mbedtls_rsa_init", (OK, OK, QV)),
    ],
    "E": [
        (20, "psa_sign_hash", (OK, OK, QV)),
        (20, "PSA_ALG_ECDSA", (OK, OK, QV)),
        (21, "psa_verify_hash", ("BROKEN-HASH", OK, QV)),
        (21, "PSA_ALG_RSA_PKCS1V15_SIGN", ("BROKEN-HASH", OK, QV)),
        (21, "PSA_ALG_MD5", ("BROKEN-HASH", OK, OK)),
        (22, "psa_asymmetric_encrypt", (OK, OK, QV)),
        (22, "PSA_ALG_RSA_OAEP", (OK, OK, QV)),
        (23, "psa_raw_key_agreement", (OK, OK, QV)),
        (23, "PSA_ALG_ECDH", (OK, OK, QV)),
        (30, "psa_set_key_type", (OK, OK, QV)),
        (30, "PSA_KEY_TYPE_ECC_KEY_PAIR", (OK, OK, QV)),
        (31, "psa_set_key_type", (OK, OK, QV)),
        (31, "PSA_KEY_TYPE_ECC_KEY_PAIR", (OK, OK, QV)),
        (32, "psa_set_key_type", (OK, OK, QV)),
        (32, "PSA_KEY_TYPE_RSA_KEY_PAIR", (OK, OK, QV)),
        (41, "psa_set_key_type", (OK, OK, QV)),
        (41, "PSA_KEY_TYPE_ECC_PUBLIC_KEY", (OK, OK, QV)),
        (42, "psa_set_key_type", (OK, OK, QV)),
        (42, "PSA_KEY_TYPE_RSA_PUBLIC_KEY", (OK, OK, QV)),
        (43, "psa_set_key_type", (OK, OK, QV)),
        (43, "PSA_KEY_TYPE_DH_KEY_PAIR", (OK, OK, QV)),
        (43, "PSA_DH_FAMILY_RFC7919", (OK, OK, QV)),
        (44, "psa_set_key_type", (OK, OK, QV)),
        (44, "PSA_KEY_TYPE_DH_PUBLIC_KEY", (OK, OK, QV)),
        (44, "PSA_DH_FAMILY_RFC7919", (OK, OK, QV)),
        (45, "psa_set_key_type", (OK, OK, QV)),
        (45, "PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR", (OK, OK, QV)),
        (45, "PSA_KEY_TYPE_RSA_KEY_PAIR", (OK, OK, QV)),
    ],
    "F": [
        (15, "mbedtls_ssl_conf_min_version", ("OLD-TLS", OK, OK)),
        (15, "MBEDTLS_SSL_MINOR_VERSION_1", ("OLD-TLS", OK, OK)),
        (22, "mbedtls_ssl_conf_arc4_support", ("BROKEN-CIPHER", OK, OK)),
    ],
}


@pytest.mark.parametrize("group", sorted(MBEDTLS_VIOLATIONS))
def test_mbedtls_violations_under_each_policy(group: str) -> None:
    code, findings, _ = scan(fixture=MBEDTLS_FIXTURES / f"mbedtls_{group}.c")
    assert code == 0
    statuses = [(*key(f), tuple(status(r) for r in f["policies"])) for f in findings]
    assert [
        s for s in statuses if any(v not in (OK, UNKNOWN) for v in s[2])
    ] == MBEDTLS_VIOLATIONS[group]


JAVA_FIXTURE = ROOT / "tests" / "fixtures" / "java" / "Policies.java"
# The JDK's algorithm names, read from getInstance arguments, and two
# Bouncy Castle generators.
JAVA_STATUSES: dict[tuple[int, str], tuple[str, str, str]] = {
    (9, "MessageDigest.getInstance"): ("BROKEN-HASH", OK, OK),
    (10, "SSLContext.getInstance"): ("OLD-TLS", OK, OK),
    # The bare name "RSA" is PKCS #1 v1.5 encryption.
    (11, "Cipher.getInstance"): ("RSA-PKCS1V15-ENCRYPTION", OK, QV),
    (12, "Cipher.getInstance"): ("TDEA", OK, OK),
    # A name chosen at run time leaves the algorithm unknown.
    (13, "Cipher.getInstance"): (UNKNOWN, OK, UNKNOWN),
    (14, "Cipher.getInstance"): (OK, OK, OK),
    # "AES" alone is ECB, which no shipped policy flags.
    (15, "Cipher.getInstance"): (OK, OK, OK),
    # "SSL" negotiates the version, so OLD-TLS cannot be decided.
    (16, "SSLContext.getInstance"): (UNKNOWN, OK, OK),
    # NIST withdrew both generators.
    (20, "DualECSP800DRBG"): ("WITHDRAWN-RNG", OK, QV),
    (21, "X931SecureRandomBuilder"): ("WITHDRAWN-RNG", OK, OK),
}


def test_legacy_policy_flags_jca_names() -> None:
    code, findings, _ = scan(fixture=JAVA_FIXTURE)
    assert code == 0
    actual = {key(f): tuple(status(r) for r in f["policies"]) for f in findings}
    assert actual == JAVA_STATUSES


JAVASCRIPT = ROOT / "tests" / "fixtures" / "javascript"
# The legacy rules that hold for each JavaScript finding that violates a
# policy: old TLS versions, an RSA-1024 key, MD5, and JSON Web Tokens with
# the algorithm none, also from options held in a variable.
JAVASCRIPT_VIOLATIONS: dict[str, dict[tuple[int, str], str]] = {
    "tls.mjs": {
        (3, "tls.DEFAULT_MIN_VERSION"): "OLD-TLS",
        (4, "minVersion"): "OLD-TLS",
        (6, "minVersion"): "OLD-TLS",
    },
    "node.js": {
        (5, 'createHash("md5").update(data).digest'): "BROKEN-HASH",
        (5, 'createHash("md5").update'): "BROKEN-HASH",
        (5, "createHash"): "BROKEN-HASH",
        (14, "crypto.generateKeyPairSync"): "LOW-STRENGTH",
        (15, "crypto.publicEncrypt"): "RSA-PKCS1V15-ENCRYPTION",
    },
    "jwt.ts": {
        (6, "jwt.verify"): "UNSIGNED-JWT",
        (13, 'new UnsecuredJWT({ sub: "1" }).encode'): "UNSIGNED-JWT",
        (13, "UnsecuredJWT"): "UNSIGNED-JWT",
        (18, "algorithm"): "UNSIGNED-JWT",
        (18, "alg"): "UNSIGNED-JWT",
    },
}


@pytest.mark.parametrize("name", sorted(JAVASCRIPT_VIOLATIONS))
def test_legacy_policy_on_javascript(name: str) -> None:
    result = CliRunner().invoke(
        main,
        [
            "scan",
            "--no-cache",
            "--policy",
            str(POLICIES[0]),
            "--only",
            "violations",
            str(JAVASCRIPT / name),
        ],
    )
    assert result.exit_code == 0
    findings = json.loads(result.stdout)
    actual = {key(f): status(f["policies"][0]) for f in findings}
    assert actual == JAVASCRIPT_VIOLATIONS[name]


SWIFT = ROOT / "tests" / "fixtures" / "swift"
# The legacy rules that hold for each Swift finding that violates a policy:
# MD5 through CryptoKit (whose HMAC-SHA-1 verification is no SHA-1
# signature), DES and MD5 through CommonCrypto, an RSA-1024 key and a SHA-1
# signature through Security, and TLS 1.0, 3DES, RC4 and RSA key transport
# through Network and SecureTransport. A finding can break several rules; a
# suite constant is one finding per algorithm.
SWIFT_VIOLATIONS: dict[str, list[tuple[int, str, str]]] = {
    "cryptokit.swift": [
        (5, "Insecure.MD5.hash", "BROKEN-HASH"),
        (9, "d.description", "BROKEN-HASH"),
    ],
    "commoncrypto.swift": [
        (11, "CCCrypt", "LOW-STRENGTH, BROKEN-CIPHER"),
        (11, "kCCAlgorithmDES", "LOW-STRENGTH, BROKEN-CIPHER"),
        (24, "CC_MD5", "BROKEN-HASH"),
    ],
    "security.swift": [
        (10, "SecKeyCreateRandomKey", "LOW-STRENGTH"),
        (19, "SecKeyCreateSignature", "SHA1-SIGNATURE"),
    ],
    "tls.swift": [
        (6, "sec_protocol_options_set_min_tls_protocol_version", "OLD-TLS"),
        (6, ".TLSv10", "OLD-TLS"),
        (8, ".RSA_WITH_3DES_EDE_CBC_SHA", "RSA-PKCS1V15-ENCRYPTION"),
        (8, ".RSA_WITH_3DES_EDE_CBC_SHA", "TDEA"),
        (13, "SSLSetProtocolVersionMin", "OLD-TLS"),
        (13, ".tlsProtocol1", "OLD-TLS"),
        (14, "kSSLSessionConfig_RC4_fallback", "BROKEN-CIPHER"),
        (14, "kSSLSessionConfig_RC4_fallback", "OLD-TLS"),
        (14, "kSSLSessionConfig_RC4_fallback", "TDEA"),
        (15, "TLS_RSA_WITH_RC4_128_SHA", "BROKEN-CIPHER"),
        (15, "TLS_RSA_WITH_RC4_128_SHA", "RSA-PKCS1V15-ENCRYPTION"),
    ],
}


@pytest.mark.parametrize("name", sorted(SWIFT_VIOLATIONS))
def test_legacy_policy_on_swift(name: str) -> None:
    result = CliRunner().invoke(
        main,
        [
            "scan",
            "--no-cache",
            "--policy",
            str(POLICIES[0]),
            "--only",
            "violations",
            str(SWIFT / name),
        ],
    )
    assert result.exit_code == 0
    findings = json.loads(result.stdout)
    actual = sorted((*key(f), status(f["policies"][0])) for f in findings)
    assert actual == sorted(SWIFT_VIOLATIONS[name])


ANDROID = ROOT / "tests" / "fixtures" / "java"
# Android's constants name 3DES, MD5 and RSA with PKCS #1 v1.5 padding, also
# where code joins them into a transformation. Accepting a certificate
# despite an error (SslErrorHandler.proceed) breaks no shipped policy:
# they cover algorithms, not TLS certificate checks.
ANDROID_VIOLATIONS: dict[tuple[int, str], str] = {
    (41, "KeyGenerator.getInstance"): "TDEA",
    (41, "KeyProperties.KEY_ALGORITHM_3DES"): "TDEA",
    (
        42,
        'new KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests',
    ): "BROKEN-HASH",
    (42, "KeyProperties.DIGEST_MD5"): "BROKEN-HASH",
    (43, "Cipher.getInstance"): "RSA-PKCS1V15-ENCRYPTION",
    (43, "KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1"): "RSA-PKCS1V15-ENCRYPTION",
    # An array of digests passed to the variable-length parameter.
    (
        57,
        'new KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests',
    ): "BROKEN-HASH",
    (57, "KeyProperties.DIGEST_MD5"): "BROKEN-HASH",
}


def test_legacy_policy_flags_android_names() -> None:
    result = CliRunner().invoke(
        main,
        [
            "scan",
            "--no-cache",
            "--policy",
            str(POLICIES[0]),
            "--only",
            "violations",
            str(ANDROID / "Android.java"),
            str(ANDROID / "AndroidTls.java"),
        ],
    )
    assert result.exit_code == 0
    findings = json.loads(result.stdout)
    actual = {key(f): status(f["policies"][0]) for f in findings}
    assert actual == ANDROID_VIOLATIONS


KOTLIN = ROOT / "tests" / "fixtures" / "kotlin"
KOTLIN_VIOLATIONS: dict[tuple[int, str], str] = {
    (46, "KeyGenerator.getInstance"): "TDEA",
    (46, "KeyProperties.KEY_ALGORITHM_3DES"): "TDEA",
    (
        47,
        'KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests',
    ): "BROKEN-HASH",
    (47, "KeyProperties.DIGEST_MD5"): "BROKEN-HASH",
    (48, "Cipher.getInstance"): "RSA-PKCS1V15-ENCRYPTION",
    (48, "KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1"): "RSA-PKCS1V15-ENCRYPTION",
    # The digests passed to the variable-length parameter.
    (
        59,
        'KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests',
    ): "BROKEN-HASH",
    (59, "KeyProperties.DIGEST_MD5"): "BROKEN-HASH",
}


def test_legacy_policy_flags_kotlin() -> None:
    result = CliRunner().invoke(
        main,
        [
            "scan",
            "--no-cache",
            "--policy",
            str(POLICIES[0]),
            "--only",
            "violations",
            str(KOTLIN / "Android.kt"),
            str(KOTLIN / "AndroidTls.kt"),
        ],
    )
    assert result.exit_code == 0
    findings = json.loads(result.stdout)
    actual = {key(f): status(f["policies"][0]) for f in findings}
    assert actual == KOTLIN_VIOLATIONS
