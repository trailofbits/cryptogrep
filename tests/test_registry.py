import json
from collections.abc import Mapping
from typing import Any

import jsonschema
import pytest
from cyclonedx import enum

from cryptogrep import vocabulary
from cryptogrep.registry import (
    ALGORITHMS,
    CLASSICAL_BASES,
    DATA,
    POST_QUANTUM_BASES,
    Algorithm,
    Curve,
    Registry,
    default_registry,
    normalise,
)

SCHEMA = DATA / "algorithms.schema.json"


def check(data: Mapping[str, Any]) -> list[str]:
    """
    Returns the problems with registry data: schema violations first, then
    the rules a schema cannot express.
    """
    schema = json.loads(SCHEMA.read_bytes())
    validator = jsonschema.Draft202012Validator(schema)
    problems = [
        f"{error.json_path}: {error.message}" for error in validator.iter_errors(data)
    ]
    if problems:
        return problems
    registry = Registry.from_data(data)
    problems = _check_names(registry)
    for id, entry in _entries(data):
        algorithm = registry.algorithm(id)
        for fact in entry.get("parameters", ()):
            if algorithm.fixed(fact) is not None:
                problems.append(f"'{id}': takes the {fact} it fixes")
    for algorithm in registry.algorithms():
        problems.extend(_check_algorithm(registry, algorithm))
    return problems


def _check_names(registry: Registry) -> list[str]:
    problems = []
    for entries in (registry.algorithms(), registry.curves(), registry.groups()):
        seen: dict[str, str] = {}
        for entry in entries:
            for name in (entry.id, *entry.aliases):
                key = normalise(name)
                if key in seen and seen[key] != entry.id:
                    problems.append(f"'{name}' of '{entry.id}' is '{seen[key]}'")
                seen.setdefault(key, entry.id)
    return problems


def _check_algorithm(registry: Registry, algorithm: Algorithm) -> list[str]:
    problems = []
    where = f"'{algorithm.id}'"
    family = registry.algorithm(algorithm.family)
    if not algorithm.primitives <= family.primitives:
        problems.append(f"{where}: primitive not one of its family's")
    if not algorithm.basis <= family.basis:
        problems.append(f"{where}: basis not one of its family's")
    if algorithm.strength == "curve" and algorithm.basis.isdisjoint(
        {"elliptic-curve", "pairing"}
    ):
        problems.append(f"{where}: strength 'curve' needs a curve basis")
    if (
        algorithm.quantum_safe
        and algorithm.basis & CLASSICAL_BASES
        and not algorithm.basis & POST_QUANTUM_BASES
    ):
        problems.append(f"{where}: quantum-safe on a classical basis")
    problems.extend(_check_references(registry, algorithm))
    # Check each half of a two-key construction against the family.
    # DESX states its own strength and adds independent whitening keys.
    size = algorithm.fixed_key_bits
    if size is None or algorithm.security_bits is not None:
        return problems
    parts = 2 if algorithm.strength == "double-length" else 1
    if size % parts or not registry.is_key_length(family.id, size // parts):
        problems.append(f"{where}: key size not one of its family's")
    return problems


def _check_references(registry: Registry, algorithm: Algorithm) -> list[str]:
    problems = []
    where = f"'{algorithm.id}'"
    if algorithm.curve is not None and not registry.has_curve(algorithm.curve):
        problems.append(f"{where}: unknown curve '{algorithm.curve}'")
    if algorithm.hash is not None and (
        algorithm.hash not in registry
        or not registry.algorithm(algorithm.hash).primitives & {"hash", "xof"}
    ):
        problems.append(f"{where}: '{algorithm.hash}' is not a hash")
    for component in algorithm.components:
        if component not in registry:
            problems.append(f"{where}: unknown component '{component}'")
    return problems


def _entries(data: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """Every family and variant of registry data, with its own entry."""
    return [
        (id, entry)
        for family_id, family in data["families"].items()
        for id, entry in [
            (family_id, family),
            *family.get("variants", {}).items(),
        ]
    ]


def registry_data(**families: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "families": families,
        "curves": {
            "P-256": {
                "security_bits": 128,
                "field_bits": 256,
                "key_bits": 256,
                "basis": "elliptic-curve",
                "source": "SP 800-186",
            }
        },
        "groups": {"ffdhe2048": {"key_bits": 2048, "source": "RFC 7919"}},
        "used_by": {"mode": ["encrypt"], "padding": ["encrypt"], "hash": ["sign"]},
    }


def test_shipped_registry_is_valid() -> None:
    assert check(json.loads(ALGORITHMS.read_bytes())) == []


def test_check_reports_schema_violations() -> None:
    data = registry_data(
        SHA1={"primitives": ["digest"], "basis": "symmetric", "quantum_safe": True}
    )
    assert check(data) == [
        "$.families.SHA1.primitives[0]: 'digest' is not one of "
        + repr(list(vocabulary.PRIMITIVES))
    ]


def test_check_rejects_pkcs5_padding() -> None:
    data = registry_data(
        RSAES={
            "primitives": ["public-key-encryption"],
            "basis": "integer-factorization",
            "quantum_safe": False,
            "padding": "pkcs5",
        }
    )
    assert (
        "$.families.RSAES.padding: 'pkcs5' is not one of "
        + repr(list(vocabulary.PADDINGS))
    ) in check(data)


def test_check_reports_unknown_references() -> None:
    data = registry_data(
        ECDSA={
            "primitives": ["signature"],
            "basis": "elliptic-curve",
            "quantum_safe": False,
            "strength": "curve",
            "variants": {"ECDSA-P-999": {"curve": "P-999", "hash": "SHA-999"}},
        },
    )
    assert check(data) == [
        "'ECDSA-P-999': unknown curve 'P-999'",
        "'ECDSA-P-999': 'SHA-999' is not a hash",
    ]


def test_check_reports_names_that_normalise_alike() -> None:
    data = registry_data(
        SHA1={"primitives": ["hash"], "basis": "symmetric", "quantum_safe": True},
        RC4={
            "primitives": ["stream-cipher"],
            "basis": "symmetric",
            "quantum_safe": True,
            "aliases": ["sha-1"],
        },
    )
    assert check(data) == ["'sha-1' of 'RC4' is 'SHA1'"]


def test_check_reports_variant_primitive_outside_family() -> None:
    data = registry_data(
        AES={
            "primitives": ["block-cipher"],
            "basis": "symmetric",
            "quantum_safe": True,
            "variants": {"AES-GCM": {"primitive": "aead"}},
        }
    )
    assert check(data) == ["'AES-GCM': primitive not one of its family's"]


def test_variants_inherit_family_facts() -> None:
    registry = default_registry()
    gcm = registry.algorithm("AES-GCM")
    assert gcm.family == "AES"
    assert not gcm.is_family
    assert gcm.primitives == {"aead"}
    assert gcm.mode == "gcm"
    assert gcm.quantum_safe
    assert gcm.strength == "symmetric"
    aes = registry.algorithm("AES")
    assert aes.is_family
    assert aes.primitives == {"aead", "block-cipher", "key-wrap", "mac"}
    assert aes.key_bits == gcm.key_bits == {128, 192, 256}


@pytest.mark.parametrize(
    ("id", "parameters"),
    [
        # A family lists the parameters it takes; a variant takes its
        # family's, without those it fixes, unless it lists its own.
        ("AES", {"mode", "padding", "key_bits"}),
        ("AES-GCM", {"key_bits"}),
        ("AES-CTR-HMAC", {"key_bits", "hash"}),
        ("ECDSA", {"curve", "hash"}),
        ("Ed25519", set()),
        ("J-PAKE", {"key_bits", "curve", "group", "hash"}),
        ("CTR_DRBG", {"key_bits"}),
        ("SHA-256", set()),
    ],
)
def test_parameters(id: str, parameters: set[str]) -> None:
    assert default_registry().algorithm(id).parameters == parameters


@pytest.mark.parametrize(
    ("id", "fact"),
    [
        # A key length picks the AES variant; a hash is no part of AES.
        ("AES-128", "hash"),
        ("AES-256", "hash"),
        # MACs, stream ciphers and password hashes with no hash to choose.
        ("CMAC", "hash"),
        ("Poly1305", "hash"),
        ("SipHash", "hash"),
        ("Kalyna", "hash"),
        ("ZUC", "hash"),
        ("BLAKE2", "hash"),
        ("SHA-3", "hash"),
        ("Argon2", "hash"),
        ("scrypt", "hash"),
        # Signatures and public-key schemes that pad nothing.
        ("RSAES-PKCS1", "hash"),
        ("DSA", "padding"),
        ("EC", "padding"),
        ("Schnorr", "padding"),
        ("SM2", "padding"),
        ("HPKE", "padding"),
        ("NaCl-box", "hash"),
        ("XMSS", "padding"),
        ("Dilithium", "padding"),
        # A parameter set, not a key length or hash, picks a KEM.
        ("ML-KEM", "key_bits"),
        ("ML-KEM", "hash"),
        ("X-Wing", "key_bits"),
        # Raw Diffie-Hellman: a KDF that hashes the shared secret comes
        # after it, not inside it.
        ("ECDH", "hash"),
        ("X25519", "hash"),
        ("X448", "hash"),
        ("FFDH", "hash"),
        # JWT "none" has no key and no padding.
        ("none", "key_bits"),
        ("none", "padding"),
        # DES-crypt is built on DES, not on a hash, and its DES key comes
        # from the password; the other crypt schemes fix their hash.
        ("DES-crypt", "hash"),
        ("DES-crypt", "key_bits"),
        ("crypt", "key_bits"),
        ("MD5-crypt", "hash"),
        ("SHA512-crypt", "hash"),
        # ECIES's padding belongs to its symmetric cipher.
        ("ECIES", "padding"),
        # Hashes and XOFs of SHA-3 take no key; KMAC does.
        ("SHA-3", "key_bits"),
    ],
)
def test_parameters_an_algorithm_does_not_take(id: str, fact: str) -> None:
    assert fact not in default_registry().algorithm(id).parameters


@pytest.mark.parametrize(
    ("parameter", "operation", "used"),
    [
        # A signature, encryption or MAC uses its hash; generating a key,
        # or reading or writing one, does not.
        ("hash", "sign", True),
        ("hash", "verify", True),
        ("hash", "encrypt", True),
        ("hash", "authenticate", True),
        ("hash", "derive-key", True),
        ("hash", "generate-random", True),
        ("hash", "generate-key", False),
        ("hash", "parse", False),
        ("hash", "serialize", False),
        ("hash", "inspect", False),
        ("mode", "encrypt", True),
        ("mode", "generate-key", False),
        ("padding", "sign", True),
        ("padding", "decrypt", True),
        ("padding", "generate-key", False),
        ("padding", "derive-key", False),
    ],
)
def test_operations_that_use_a_parameter(
    parameter: str, operation: str, used: bool
) -> None:
    operations = default_registry().used_by(parameter)
    assert operations is not None
    assert (operation in operations) == used


def test_every_use_uses_the_key_parameters() -> None:
    for parameter in ("key_bits", "curve", "group"):
        assert default_registry().used_by(parameter) is None


def test_check_reports_used_by_outside_the_vocabulary() -> None:
    data = registry_data(
        X={"primitives": ["hash"], "basis": "symmetric", "quantum_safe": True}
    )
    data["used_by"]["hash"] = ["hash-it"]
    assert check(data) != []
    data["used_by"] = {"key_bits": ["sign"]}
    assert check(data) != []


def test_kmac_takes_a_key_length() -> None:
    for id in ("KMAC128", "KMAC256", "KMACXOF128", "KMACXOF256"):
        assert default_registry().algorithm(id).parameters == {"key_bits"}


def test_only_ecb_and_cbc_take_a_padding() -> None:
    # Stream modes (CTR, OFB, CFB), XTS, ciphertext stealing, AEAD and key
    # wrap modes encrypt messages of any length without padding.
    pads = {
        a.id
        for a in default_registry().algorithms()
        if a.mode is not None and "padding" in a.parameters
    }
    assert {default_registry().algorithm(id).mode for id in pads} <= {"ecb", "cbc"}


def test_kems_take_no_hash_or_key_length() -> None:
    # Of the KEMs, only RSA-KEM (its modulus), SAKKE and those that hash the
    # shared secret (DHKEM's KDF, the hybrids in SSH) take one.
    takes = {
        a.family
        for a in default_registry().algorithms()
        if a.primitives == {"kem"} and {"hash", "key_bits"} & a.parameters
    }
    assert takes <= {"RSA", "SAKKE", "DHKEM", "ECDH-MLKEM"}


@pytest.mark.parametrize(
    ("id", "curve"),
    [
        ("X25519MLKEM768", "Curve25519"),
        ("SecP256r1MLKEM768", "P-256"),
        ("SecP384r1MLKEM1024", "P-384"),
    ],
)
def test_hybrid_kems_fix_their_curve(id: str, curve: str) -> None:
    algorithm = default_registry().algorithm(id)
    assert (algorithm.curve, "curve" in algorithm.parameters) == (curve, False)


def test_check_reports_a_family_that_takes_a_parameter_it_fixes() -> None:
    data = registry_data(
        X={
            "primitives": ["aead"],
            "basis": "symmetric",
            "quantum_safe": True,
            "mode": "gcm",
            "parameters": ["mode", "key_bits"],
            "source": "s",
        }
    )
    assert check(data) == ["'X': takes the mode it fixes"]


@pytest.mark.parametrize(
    ("id", "key_bits", "curve", "expected"),
    [
        # SP 800-57 Part 1 Rev. 5, Table 2
        ("RSA", 1024, None, 80),
        ("RSA", 2048, None, 112),
        ("RSA", 3072, None, 128),
        ("RSA", 7680, None, 192),
        ("RSA", 15360, None, 256),
        ("RSA", None, None, None),
        ("DSA", 2047, None, 80),
        ("FFDH", 4096, None, 128),
        ("3DES-2KEY", None, None, 80),
        ("3DES-3KEY", None, None, 112),
        # Triple DES by keying option; key lengths are effective (no parity).
        ("3DES", 112, None, 80),
        ("3DES", 168, None, 112),
        ("3DES", 192, None, None),
        ("3DES", None, None, None),
        # Moduli under 1024 bits get Table 2's "<= 80".
        ("RSA", 512, None, 80),
        # Symmetric keys provide their length.
        ("AES", None, None, None),
        ("AES", 128, None, 128),
        ("AES-256", None, None, 256),
        ("DES", None, None, 56),
        # A 40-bit DES key (the Cylink MEK) has 40 bits.
        ("DES", 40, None, 40),
        # DESX: 184-bit keys with 80 bits of security, as two-key TDEA.
        ("DESX", None, None, 80),
        ("AES", 512, None, None),
        ("XSalsa20", None, None, 256),
        ("Salsa20", None, None, None),
        # Key length is not the strength of RC4 and RC2.
        ("RC4", 128, None, None),
        ("RC2", 128, None, None),
        # A key length the algorithm does not have has no strength, even
        # where the algorithm fixes its own.
        ("DES", 64, None, None),
        ("IDEA", 256, None, None),
        ("ChaCha20", 128, None, None),
        ("XSalsa20", 128, None, None),
        ("AES-128-CBC-HMAC-SHA-256", None, None, 128),
        ("AES-128-CBC-HMAC-SHA-256", 128, None, None),
        ("3DES-2KEY", 168, None, None),
        ("Blowfish", 448, None, 448),
        ("Blowfish", 456, None, None),
        ("RC5", 2040, None, 2040),
        ("RC5", 2048, None, None),
        ("CAST5", 80, None, 80),
        ("CAST5", 132, None, None),
        ("CAST6", 160, None, 160),
        ("CAST6", 168, None, None),
        ("ZUC", None, None, None),
        ("ZUC", 128, None, 128),
        ("ZUC", 256, None, 256),
        ("ZUC-256", None, None, 256),
        ("ZUC", 192, None, None),
        # SP 800-186, Table 1
        ("ECDSA", None, "P-224", 112),
        ("ECDSA", None, "P-256", 128),
        ("ECDSA", None, "P-384", 192),
        ("ECDSA", None, "P-521", 256),
        ("ECDSA", None, None, None),
        ("Ed25519", None, None, 128),
        ("Ed448", None, None, 224),
        ("X25519", None, None, 128),
        ("NaCl-box", None, None, 128),
        ("ECMQV", None, "P-384", 192),
        ("FFMQV", 2048, None, 112),
        ("EC", None, "brainpoolP320t1", 128),
        ("Schnorr-BIP340", None, None, 128),
        ("DHKEM-X448", None, None, 224),
        ("ECDSA", None, "K-163", 80),
        ("ECDSA", None, "B-571", 256),
        # Pairing curves: Table 2 by group-order size.
        ("BLS", None, "BLS12-381", 112),
        ("BLS", None, "BN254", 112),
        ("SM9", None, None, 128),
        ("RSA-KEM", 3072, None, 128),
        ("Kuznyechik", None, None, 256),
        ("XTEA", None, None, 128),
        ("Kyber768", None, None, 192),
        ("Falcon-1024", None, None, 256),
        # NIST IR 8547, Tables 3 and 5
        ("ML-KEM-512", None, None, 128),
        ("ML-KEM-1024", None, None, 256),
        ("ML-DSA-65", None, None, 192),
        ("SLH-DSA-SHAKE-192f", None, None, 192),
        # Unkeyed algorithms have no strength rule.
        ("SHA-1", None, None, None),
        ("SHA-256", None, None, None),
        ("HMAC-SHA-256", None, None, None),
        # RFC 5297, section 2.2: two keys of half the length each.
        ("AES-SIV", 512, None, 256),
        ("AES-SIV", 256, None, 128),
        ("AES-SIV", 128, None, None),
        ("AES-SIV", None, None, None),
        # SP 800-38E: two AES keys of equal length, 128 or 256 bits each.
        ("AES-XTS", 512, None, 256),
        ("AES-XTS", 256, None, 128),
        ("AES-XTS", 384, None, None),
    ],
)
def test_security_bits(
    id: str, key_bits: int | None, curve: str | None, expected: int | None
) -> None:
    assert default_registry().security_bits(id, key_bits, curve) == expected


def test_check_reports_variant_basis_outside_family() -> None:
    data = registry_data(
        MQV={
            "primitives": ["key-agreement"],
            "basis": "finite-field",
            "quantum_safe": False,
            "variants": {"ECMQV": {"basis": "elliptic-curve", "strength": "curve"}},
        }
    )
    assert check(data) == ["'ECMQV': basis not one of its family's"]


def test_check_reports_quantum_safe_classical_algorithms() -> None:
    data = registry_data(
        GOST={
            "primitives": ["block-cipher", "signature"],
            "basis": ["elliptic-curve", "symmetric"],
            "quantum_safe": True,
        }
    )
    assert check(data) == ["'GOST': quantum-safe on a classical basis"]


def test_gost_variants() -> None:
    registry = default_registry()
    expected = {
        "GOSTR3411-94": ({"hash"}, True, None),
        "HMAC-GOSTR3411-94": ({"mac"}, True, "GOSTR3411-94"),
        "GOST28147-MAC": ({"mac"}, True, None),
        "VKO-GOSTR3410-2012": ({"key-agreement"}, False, None),
    }
    for id, (primitives, quantum_safe, hash) in expected.items():
        algorithm = registry.algorithm(id)
        assert algorithm.family == "GOST", id
        assert algorithm.primitives == primitives, id
        assert algorithm.quantum_safe is quantum_safe, id
        assert algorithm.hash == hash, id
    assert "key-agreement" in registry.algorithm("GOST").primitives
    assert registry.algorithm("VKO-GOSTR3410-2012").basis == {"elliptic-curve"}
    assert registry.security_bits("VKO-GOSTR3410-2012", curve="TC26-512-C") == 192
    assert registry.names()["gosthash94"] == "GOSTR3411-94"


@pytest.mark.parametrize(
    ("id", "basis"),
    [
        ("ECDSA", {"elliptic-curve"}),
        ("Ed25519", {"elliptic-curve"}),
        ("ECMQV", {"elliptic-curve"}),
        ("FFMQV", {"finite-field"}),
        ("MQV", {"elliptic-curve", "finite-field"}),
        ("RSA", {"integer-factorization"}),
        ("DSA", {"finite-field"}),
        ("BLS", {"pairing"}),
        ("SM9", {"pairing"}),
        ("ML-KEM-768", {"lattice"}),
        ("SLH-DSA", {"hash-based"}),
        ("HQC", {"code-based"}),
        ("X-Wing", {"elliptic-curve", "lattice"}),
        ("GOSTR3410-2012", {"elliptic-curve"}),
        ("Kuznyechik", {"symmetric"}),
        ("AES-GCM", {"symmetric"}),
        ("SHA-256", {"symmetric"}),
    ],
)
def test_basis(id: str, basis: set[str]) -> None:
    assert default_registry().algorithm(id).basis == basis


@pytest.mark.parametrize(
    ("id", "group", "expected"),
    [
        ("FFDH", "ffdhe2048", 112),
        ("FFDH", "ffdhe3072", 128),
        ("FFDH", "ffdhe4096", 128),
        ("FFDH", "ffdhe8192", 192),
        ("FFDH", "modp768", 80),
        ("FFDH", "modp1536", 80),
        ("FFDH", "dh2048_256", 112),
        ("DSA", "dh1024_160", 80),
    ],
)
def test_security_bits_of_groups(id: str, group: str, expected: int) -> None:
    registry = default_registry()
    assert registry.security_bits(id, group=group) == expected
    assert registry.group(group).security_bits == expected


@pytest.mark.parametrize(
    ("id", "key_bits", "expected"),
    [
        ("AES", 256, True),
        ("AES-GCM", 192, True),
        ("AES", 100, False),
        ("AES-256", 256, True),
        ("AES-256", 128, False),
        ("DES", 56, True),
        ("DES", 40, True),
        ("DES", 64, False),
        ("3DES", 112, True),
        ("3DES", 168, True),
        ("3DES", 128, False),
        ("Blowfish", 40, True),
        ("Blowfish", 456, False),
        ("RC5", 2048, False),
        ("CAST5", 40, True),
        ("CAST5", 44, False),
        ("ZUC", 256, True),
        ("ChaCha20", 128, False),
        ("Salsa20", 128, True),
        ("Salsa20", 256, True),
        ("Salsa20", 192, False),
        ("XSalsa20", 128, False),
        ("AES-128-CBC-HMAC-SHA-256", 128, False),
        ("RSA", 1000, True),
        ("ECDSA", 256, True),
        ("AES-SIV", 384, True),
        ("AES-SIV", 512, True),
        ("AES-SIV", 192, False),
        ("AES-GCM-SIV", 192, True),
        ("AES-XTS", 256, True),
        ("AES-XTS", 512, True),
        ("AES-XTS", 384, False),
    ],
)
def test_is_key_length(id: str, key_bits: int, expected: bool) -> None:
    assert default_registry().is_key_length(id, key_bits) is expected


def test_curves_have_basis_and_field_size() -> None:
    registry = default_registry()
    assert registry.curve("P-256").field_bits == 256
    assert registry.curve("P-256").basis == "elliptic-curve"
    assert registry.curve("BLS12-381").basis == "pairing"
    assert registry.curve("SM9-BN256").basis == "pairing"
    assert "sect163k1" in registry.curve("K-163").aliases


def test_nist_quantum_levels() -> None:
    registry = default_registry()
    levels = {
        "ML-KEM-512": 1,
        "ML-KEM-1024": 5,
        "ML-DSA-44": 2,
        "Falcon-512": 1,
        "Kyber768": 3,
        "Dilithium5": 5,
        "RSA": 0,
        "Ed25519": 0,
        "GOSTR3410-2012": 0,
        "ML-KEM": None,
        "AES": None,
    }
    for id, level in levels.items():
        assert registry.algorithm(id).nist_quantum_level == level, id


def test_quantum_safety() -> None:
    registry = default_registry()
    vulnerable = {"RSA", "RSAES-OAEP", "DSA", "ECDSA", "Ed25519", "X25519", "FFDH"}
    for id in vulnerable:
        assert not registry.algorithm(id).quantum_safe, id
    for id in ("AES-128", "SHA-256", "ML-KEM-768", "ML-DSA-44", "SLH-DSA", "LMS"):
        assert registry.algorithm(id).quantum_safe, id
    assert registry.algorithm("GOSTR3411-2012").quantum_safe
    assert not registry.algorithm("GOSTR3410-2012").quantum_safe


def test_names_include_aliases() -> None:
    names = default_registry().names()
    assert names["tdea"] == "3DES"
    assert names["sha256"] == "SHA-256"
    assert names[normalise("SHA-512/256")] == "SHA-512-256"
    assert names[normalise("SHA-256/192")] == "SHA-256-192"
    assert names[normalise("A5/1")] == "A5-1"
    assert names["arcfour"] == "RC4"
    # Round-3 Kyber and Dilithium are not ML-KEM and ML-DSA.
    assert names["kyber"] == "Kyber"
    assert names["dilithium"] == "Dilithium"
    # FIPS 206 FN-DSA is not round-3 Falcon either.
    assert normalise("FN-DSA") not in names
    assert normalise("FN-DSA-512") not in names
    assert names[normalise("A128CBC-HS256")] == "AES-128-CBC-HMAC-SHA-256"


@pytest.mark.parametrize(
    ("id", "valid"),
    [
        ("fixed-output RNG", True),
        (" RNG", False),
        ("RNG ", False),
        ("fixed  RNG", False),
        ("A5/1", False),
    ],
)
def test_registry_ids_may_have_single_spaces(id: str, valid: bool) -> None:
    family = {"primitives": ["rng"], "basis": "symmetric", "quantum_safe": True}
    assert (check(registry_data(**{id: family})) == []) == valid


def test_registry_ids_have_no_slash() -> None:
    registry = default_registry()
    assert all("/" not in a.id for a in registry.algorithms())


def test_schema_enums_match_vocabulary() -> None:
    defs = json.loads(SCHEMA.read_bytes())["$defs"]
    assert defs["primitive"]["enum"] == list(vocabulary.PRIMITIVES)
    assert defs["mode"]["enum"] == list(vocabulary.MODES)
    assert defs["padding"]["enum"] == list(vocabulary.PADDINGS)
    assert defs["basis"]["enum"] == list(vocabulary.BASES)
    assert defs["operation"]["enum"] == list(vocabulary.OPERATIONS)


def test_curve_sources() -> None:
    registry = default_registry()
    assert registry.curve("P-256").security_bits == 128
    assert registry.curve("Curve448").security_bits == 224
    assert "prime256v1" in registry.curve("P-256").aliases


@pytest.mark.parametrize(
    ("id", "hash"),
    [("MD5-crypt", "MD5"), ("SHA256-crypt", "SHA-256"), ("SHA512-crypt", "SHA-512")],
)
def test_crypt_schemes_fix_their_hash(id: str, hash: str) -> None:
    assert default_registry().algorithm(id).hash == hash


def test_nacl_box_is_public_key_encryption() -> None:
    # crypto_box encrypts to a public key; its symmetric AEAD is
    # XSalsa20-Poly1305.
    assert default_registry().algorithm("NaCl-box").primitives == {
        "public-key-encryption"
    }


def test_families_cryptogrep_adds() -> None:
    registry = default_registry()
    added = (
        "RSA", "OS-RNG", "NaCl-box", "Tiger", "MDC2", "KASUMI", "EC", "Keccak",
        "KangarooTwelve", "TEA", "Schnorr", "DHKEM", "ECDH-MLKEM", "X-Wing",
        "Kyber", "Dilithium", "PKCS12-KDF", "crypt", "X9.42-KDF", "CRMF-PBM",
        "HOTP", "TOTP", "none", "CRC-32", "CRC-64", "Adler-32", "FNV",
    )  # fmt: skip
    for id in added:
        assert registry.algorithm(id).is_family, id


@pytest.mark.parametrize(
    ("id", "family"),
    [
        ("CRC-32", "CRC-32"),
        ("CRC-32C", "CRC-32"),
        ("CRC-32K", "CRC-32"),
        ("CRC-64", "CRC-64"),
        ("CRC-64-ISO", "CRC-64"),
        ("CRC-64-ECMA", "CRC-64"),
        ("Adler-32", "Adler-32"),
        ("FNV", "FNV"),
        ("FNV-1-32", "FNV"),
        ("FNV-1a-32", "FNV"),
        ("FNV-1-64", "FNV"),
        ("FNV-1a-64", "FNV"),
        ("FNV-1-128", "FNV"),
        ("FNV-1a-128", "FNV"),
    ],
)
def test_non_cryptographic_hashes(id: str, family: str) -> None:
    # The checksums behind Go's hash.Hash32 and hash.Hash64.
    algorithm = default_registry().algorithm(id)
    assert algorithm.family == family
    assert (algorithm.primitives, algorithm.basis) == (
        {"non-cryptographic-hash"},
        {"symmetric"},
    )
    assert algorithm.quantum_safe


def test_one_time_passwords() -> None:
    registry = default_registry()
    for id in ("HOTP", "TOTP"):
        algorithm = registry.algorithm(id)
        assert (algorithm.primitives, algorithm.basis) == ({"mac"}, {"symmetric"})
        assert algorithm.quantum_safe


def test_bcrypt_pbkdf_is_a_password_hash_of_the_bcrypt_family() -> None:
    algorithm = default_registry().algorithm("bcrypt-pbkdf")
    assert (algorithm.family, algorithm.primitives) == ("bcrypt", {"password-hash"})


def test_find_curve_resolves_aliases() -> None:
    registry = default_registry()
    assert registry.find_curve("prime256v1") == registry.curve("P-256")
    assert registry.find_curve("nistp384") == registry.curve("P-384")
    assert registry.find_curve("sect571r1") == registry.curve("B-571")
    assert registry.find_curve("P-999") is None
    # Group names: X25519 and X448 are the Montgomery curves, Ed25519 and
    # Ed448 the Edwards curves.
    assert registry.find_curve("X25519") == registry.curve("Curve25519")
    assert registry.find_curve("X448") == registry.curve("Curve448")
    assert registry.find_curve("Ed25519") == registry.curve("Edwards25519")
    assert registry.find_curve("Ed448") == registry.curve("Edwards448")
    assert registry.find_curve("Ed448-Goldilocks") == registry.curve("Edwards448")


@pytest.mark.parametrize(
    ("name", "id"),
    [
        ("TC26-256-B", "CryptoPro-A"),
        ("CryptoPro-XchA", "CryptoPro-A"),
        ("id-tc26-gost-3410-2012-256-paramSetB", "CryptoPro-A"),
        ("gc256b", "CryptoPro-A"),
        ("TC26-256-C", "CryptoPro-B"),
        ("TC26-256-D", "CryptoPro-C"),
        ("CryptoPro-XchB", "CryptoPro-C"),
        ("id-tc26-gost-3410-2012-256-paramSetA", "TC26-256-A"),
        ("id-tc26-gost-3410-12-512-paramSetA", "TC26-512-A"),
        ("gc512a", "TC26-512-A"),
        ("id-tc26-gost-3410-2012-512-paramSetC", "TC26-512-C"),
    ],
)
def test_gost_curve_names(name: str, id: str) -> None:
    registry = default_registry()
    assert registry.find_curve(name) == registry.curve(id)


# The data below decides policy results, so changes to it must be deliberate:
# a test that fails here is updated together with the data, in review.

QUANTUM_VULNERABLE = {
    "BLS", "DHKEM", "DHKEM-P-256", "DHKEM-P-384", "DHKEM-P-521",
    "DHKEM-X25519", "DHKEM-X448", "DSA", "EC", "EC-SDSA", "ECDH", "ECDSA",
    "ECDSA-deterministic", "ECIES", "ECMQV", "Ed25519", "Ed448", "EdDSA",
    "ElGamal", "FFDH", "FFMQV", "GOST", "GOSTR3410-2001", "GOSTR3410-2012",
    "HPKE", "J-PAKE", "MQV", "NaCl-box", "OPAQUE", "RSA", "RSA-KEM",
    "RSA-X931", "RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS",
    "SM2", "SM9", "SPAKE2", "SPAKE2PLUS", "SRP", "Schnorr", "Schnorr-BIP340",
    "VKO-GOSTR3410-2012", "X25519", "X3DH", "X448",
}  # fmt: skip

CURVE_BASED = {
    "BLS", "Composite-ML-DSA", "DHKEM", "DHKEM-P-256", "DHKEM-P-384",
    "DHKEM-P-521", "DHKEM-X25519", "DHKEM-X448", "EC", "EC-SDSA", "ECDH",
    "ECDH-MLKEM", "ECDSA", "ECDSA-deterministic", "ECIES", "ECMQV", "Ed25519",
    "Ed448", "EdDSA", "GOST", "GOSTR3410-2001", "GOSTR3410-2012", "HPKE",
    "J-PAKE", "MQV", "NaCl-box", "OPAQUE", "SM2", "SM9", "SPAKE2",
    "SPAKE2PLUS", "Schnorr", "Schnorr-BIP340", "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024", "VKO-GOSTR3410-2012", "X-Wing", "X25519",
    "X25519MLKEM768", "X3DH", "X448",
}  # fmt: skip

CURVE_STRENGTHS = {
    "secp160r1": 80, "P-192": 80, "P-224": 112, "P-256": 128, "P-384": 192,
    "P-521": 256, "secp256k1": 128, "brainpoolP160r1": 80,
    "brainpoolP160t1": 80, "brainpoolP192r1": 80, "brainpoolP192t1": 80,
    "brainpoolP224r1": 112, "brainpoolP224t1": 112, "brainpoolP256r1": 128,
    "brainpoolP256t1": 128, "brainpoolP320r1": 128, "brainpoolP320t1": 128,
    "brainpoolP384r1": 192, "brainpoolP384t1": 192, "brainpoolP512r1": 256,
    "brainpoolP512t1": 256, "Curve25519": 128, "Curve448": 224,
    "Edwards25519": 128, "Edwards448": 224, "SM2-P256": 128, "K-163": 80,
    "B-163": 80, "K-233": 112, "B-233": 112, "K-283": 128, "B-283": 128,
    "K-409": 192, "B-409": 192, "K-571": 256, "B-571": 256,
    "TC26-256-A": 112, "CryptoPro-A": 128, "CryptoPro-B": 128,
    "CryptoPro-C": 128, "TC26-512-A": 256, "TC26-512-B": 256,
    "TC26-512-C": 192, "ristretto255": 128,
    "decaf448": 224, "BLS12-381": 112, "BN254": 112, "BN256-NNS": 128,
    "SM9-BN256": 128,
}  # fmt: skip

FAMILY_STRENGTHS = {
    "modulus": {
        "DSA", "ElGamal", "FFDH", "RSA", "RSA-X931", "RSAES-OAEP",
        "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "SRP",
    },
    "curve": {
        "BLS", "DHKEM", "EC", "ECDH", "ECDSA", "ECIES", "EdDSA", "HPKE",
        "NaCl-box", "SM2", "SM9", "Schnorr",
    },
    "symmetric": {
        "AES", "ARIA", "Blowfish", "CAMELLIA", "CAST5", "CAST6", "ChaCha",
        "ChaCha20", "DES", "HC", "IDEA", "KASUMI", "RABBIT", "RC5", "RC6",
        "SEED", "SM4", "SNOW3G", "Salsa20", "Serpent", "Skipjack", "TEA",
        "Twofish", "ZUC",
    },
    "tdea": {"3DES"},
}  # fmt: skip


# (strength, curve, fixed_key_bits, security_bits) of every algorithm that has one
# of them; every other algorithm has none.
STRENGTH_FACTS: dict[str, tuple[str | None, str | None, int | None, int | None]] = {
    "RSASSA-PKCS1": ("modulus", None, None, None),
    "RSASSA-PSS": ("modulus", None, None, None),
    "RSA-X931": ("modulus", None, None, None),
    "RSAES-PKCS1": ("modulus", None, None, None),
    "RSAES-OAEP": ("modulus", None, None, None),
    "Poly1305": (None, None, 256, None),
    "SipHash": (None, None, 128, None),
    "MILENAGE": (None, None, 128, None),
    "GOST28147-MAC": (None, None, 256, None),
    "Elephant": (None, None, 128, None),
    "EdDSA": ("curve", None, None, None),
    "Ed25519": ("curve", "Edwards25519", 256, None),
    "Ed448": ("curve", "Edwards448", 456, None),
    "ECDSA": ("curve", None, None, None),
    "ECDSA-deterministic": ("curve", None, None, None),
    "ECIES": ("curve", None, None, None),
    "HPKE": ("curve", None, None, None),
    "FFMQV": ("modulus", None, None, None),
    "ECMQV": ("curve", None, None, None),
    "ElGamal": ("modulus", None, None, None),
    "DSA": ("modulus", None, None, None),
    "ECDH": ("curve", None, None, None),
    "X25519": ("curve", "Curve25519", 256, None),
    "X448": ("curve", "Curve448", 448, None),
    "FFDH": ("modulus", None, None, None),
    "SRP": ("modulus", None, None, None),
    "AES": ("symmetric", None, None, None),
    "AES-128": ("symmetric", None, 128, None),
    "AES-192": ("symmetric", None, 192, None),
    "AES-256": ("symmetric", None, 256, None),
    "AES-ECB": ("symmetric", None, None, None),
    "AES-CBC": ("symmetric", None, None, None),
    "AES-CFB": ("symmetric", None, None, None),
    "AES-OFB": ("symmetric", None, None, None),
    "AES-CTR": ("symmetric", None, None, None),
    "AES-GCM": ("symmetric", None, None, None),
    "AES-CCM": ("symmetric", None, None, None),
    "AES-GCM-SIV": ("symmetric", None, None, None),
    "AES-KW": ("symmetric", None, None, None),
    "AES-KWP": ("symmetric", None, None, None),
    "AES-GMAC": ("symmetric", None, None, None),
    "AES-CMAC": ("symmetric", None, None, None),
    "AES-XTS": ("double-length", None, None, None),
    "AES-CBC-CTS": ("symmetric", None, None, None),
    "AES-OCB": ("symmetric", None, None, None),
    "AES-EAX": ("symmetric", None, None, None),
    "AES-SIV": ("double-length", None, None, None),
    "AES-128-CBC-HMAC-SHA-256": ("double-length", None, 256, None),
    "AES-192-CBC-HMAC-SHA-384": ("double-length", None, 384, None),
    "AES-256-CBC-HMAC-SHA-512": ("double-length", None, 512, None),
    "AES-CBC-HMAC-SHA-1": ("symmetric", None, None, None),
    "AES-CBC-HMAC-SHA-256": ("symmetric", None, None, None),
    "AES-CTR-HMAC": ("symmetric", None, None, None),
    "ChaCha": ("symmetric", None, None, None),
    "ChaCha20": ("symmetric", None, 256, None),
    "XChaCha20": ("symmetric", None, 256, None),
    "ChaCha20-Poly1305": ("symmetric", None, 256, None),
    "XChaCha20-Poly1305": ("symmetric", None, 256, None),
    "ChaCha8": ("symmetric", None, 256, None),
    "ChaCha12": ("symmetric", None, 256, None),
    "ChaCha20-Poly1305-OpenSSH": ("double-length", None, 512, None),
    "Salsa20": ("symmetric", None, None, None),
    "XSalsa20": ("symmetric", None, 256, None),
    "XSalsa20-Poly1305": ("symmetric", None, 256, None),
    "3DES": ("tdea", None, None, None),
    "3DES-2KEY": ("tdea", None, 112, 80),
    "3DES-3KEY": ("tdea", None, 168, 112),
    "DES": ("symmetric", None, None, None),
    "DESX": ("symmetric", None, 184, 80),
    "IDEA": ("symmetric", None, 128, None),
    "ML-DSA-44": (None, None, None, 128),
    "ML-DSA-65": (None, None, None, 192),
    "ML-DSA-87": (None, None, None, 256),
    "SLH-DSA-SHA2-128s": (None, None, None, 128),
    "SLH-DSA-SHA2-128f": (None, None, None, 128),
    "SLH-DSA-SHA2-192s": (None, None, None, 192),
    "SLH-DSA-SHA2-192f": (None, None, None, 192),
    "SLH-DSA-SHA2-256s": (None, None, None, 256),
    "SLH-DSA-SHA2-256f": (None, None, None, 256),
    "SLH-DSA-SHAKE-128s": (None, None, None, 128),
    "SLH-DSA-SHAKE-128f": (None, None, None, 128),
    "SLH-DSA-SHAKE-192s": (None, None, None, 192),
    "SLH-DSA-SHAKE-192f": (None, None, None, 192),
    "SLH-DSA-SHAKE-256s": (None, None, None, 256),
    "SLH-DSA-SHAKE-256f": (None, None, None, 256),
    "Falcon-512": (None, None, None, 128),
    "Falcon-1024": (None, None, None, 256),
    "ML-KEM-512": (None, None, None, 128),
    "ML-KEM-768": (None, None, None, 192),
    "ML-KEM-1024": (None, None, None, 256),
    "GOST28147": ("symmetric", None, 256, None),
    "GOSTR3410-2012": ("curve", None, None, None),
    "Kuznyechik": ("symmetric", None, 256, None),
    "GOSTR3410-2001": ("curve", None, None, None),
    "VKO-GOSTR3410-2012": ("curve", None, None, None),
    "SM2": ("curve", "SM2-P256", None, None),
    "SM4": ("symmetric", None, 128, None),
    "SM9": ("curve", "SM9-BN256", None, None),
    "SEED": ("symmetric", None, 128, None),
    "ARIA": ("symmetric", None, None, None),
    "CAMELLIA": ("symmetric", None, None, None),
    "Twofish": ("symmetric", None, None, None),
    "Blowfish": ("symmetric", None, None, None),
    "Skipjack": ("symmetric", None, 80, None),
    "BLS": ("curve", None, None, None),
    "ZUC": ("symmetric", None, None, None),
    "ZUC-256": ("symmetric", None, 256, None),
    "SNOW3G": ("symmetric", None, 128, None),
    "Serpent": ("symmetric", None, None, None),
    "CAST5": ("symmetric", None, None, None),
    "CAST6": ("symmetric", None, None, None),
    "RC5": ("symmetric", None, None, None),
    "RC6": ("symmetric", None, None, None),
    "HC": ("symmetric", None, None, None),
    "RABBIT": ("symmetric", None, 128, None),
    "Ascon-AEAD128": (None, None, 128, 128),
    "RSA": ("modulus", None, None, None),
    "RSA-KEM": ("modulus", None, None, None),
    "NaCl-box": ("curve", "Curve25519", 256, None),
    "KASUMI": ("symmetric", None, 128, None),
    "EC": ("curve", None, None, None),
    "TEA": ("symmetric", None, 128, None),
    "XTEA": ("symmetric", None, 128, None),
    "Schnorr": ("curve", None, None, None),
    "Schnorr-BIP340": ("curve", "secp256k1", None, None),
    "EC-SDSA": ("curve", None, None, None),
    "DHKEM": ("curve", None, None, None),
    "DHKEM-P-256": ("curve", "P-256", None, None),
    "DHKEM-P-384": ("curve", "P-384", None, None),
    "DHKEM-P-521": ("curve", "P-521", None, None),
    "DHKEM-X25519": ("curve", "Curve25519", 256, None),
    "DHKEM-X448": ("curve", "Curve448", 448, None),
    "Kyber512": (None, None, None, 128),
    "Kyber768": (None, None, None, 192),
    "Kyber1024": (None, None, None, 256),
    "Dilithium2": (None, None, None, 128),
    "Dilithium3": (None, None, None, 192),
    "Dilithium5": (None, None, None, 256),
}

GROUP_KEY_BITS = {
    "ffdhe2048": 2048,
    "ffdhe3072": 3072,
    "ffdhe4096": 4096,
    "ffdhe6144": 6144,
    "ffdhe8192": 8192,
    "modp768": 768,
    "modp1024": 1024,
    "modp1536": 1536,
    "modp2048": 2048,
    "modp3072": 3072,
    "modp4096": 4096,
    "modp6144": 6144,
    "modp8192": 8192,
    "dh1024_160": 1024,
    "dh2048_224": 2048,
    "dh2048_256": 2048,
}

# Explicit permitted lengths and upper bounds, before inheritance.
KEY_LENGTHS = {
    "AES": ((128, 192, 256), None),
    "3DES": ((112, 168), None),
    "AES-SIV": ((256, 384, 512), None),
    "AES-XTS": ((256, 512), None),
    "ARIA": ((128, 192, 256), None),
    "CAMELLIA": ((128, 192, 256), None),
    "Twofish": ((128, 192, 256), None),
    "Serpent": ((128, 192, 256), None),
    "Salsa20": ((128, 256), None),
    "ZUC": ((128, 256), None),
    "CAST5": ((40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128), None),
    "CAST6": ((128, 160, 192, 224, 256), None),
    "DES": ((40, 56), None),
    "Blowfish": ((), 448),
    "RC5": ((), 2040),
}

# NIST post-quantum categories other than 0, which every quantum-vulnerable
# algorithm has; every other algorithm has none.
NIST_QUANTUM_LEVELS = {
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    "SLH-DSA-SHA2-128s": 1,
    "SLH-DSA-SHA2-128f": 1,
    "SLH-DSA-SHA2-192s": 3,
    "SLH-DSA-SHA2-192f": 3,
    "SLH-DSA-SHA2-256s": 5,
    "SLH-DSA-SHA2-256f": 5,
    "SLH-DSA-SHAKE-128s": 1,
    "SLH-DSA-SHAKE-128f": 1,
    "SLH-DSA-SHAKE-192s": 3,
    "SLH-DSA-SHAKE-192f": 3,
    "SLH-DSA-SHAKE-256s": 5,
    "SLH-DSA-SHAKE-256f": 5,
    "Falcon-512": 1,
    "Falcon-1024": 5,
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "Kyber512": 1,
    "Kyber768": 3,
    "Kyber1024": 5,
    "Dilithium2": 2,
    "Dilithium3": 3,
    "Dilithium5": 5,
}


# Added for Bouncy Castle (phase 10, gate F).
QUANTUM_VULNERABLE |= {
    "Cramer-Shoup", "DHIES", "DSTU4145", "Dual_EC_DRBG", "EC-ElGamal",
    "ECCSI", "ECNR", "GOSTR3410-94", "ISO9796-2", "Naccache-Stern", "Owl",
    "RSABSSA", "SAKKE",
}  # fmt: skip
CURVE_BASED |= {
    "DSTU4145", "Dual_EC_DRBG", "EC-ElGamal", "ECCSI", "ECNR", "Owl", "SAKKE",
}  # fmt: skip
CURVE_STRENGTHS |= {"secp192k1": 80, "secp224k1": 112, "FRP256v1": 128}
FAMILY_STRENGTHS["modulus"] |= {"Cramer-Shoup", "DHIES", "ISO9796-2", "Naccache-Stern"}
FAMILY_STRENGTHS["curve"] |= {"DSTU4145", "EC-ElGamal", "ECCSI", "ECNR", "Owl"}
FAMILY_STRENGTHS["symmetric"] |= {
    "Kalyna", "LEA", "Noekeon", "Rijndael", "SHACAL-2", "Threefish",
}  # fmt: skip
STRENGTH_FACTS |= {
    "GOSTR3410-94": ("modulus", None, None, None),
    "GOST28147-KW": ("symmetric", None, 256, None),
    "Ascon-128": (None, None, 128, None),
    "Ascon-128a": (None, None, 128, None),
    "Ascon-80pq": (None, None, 160, None),
    "RSABSSA": ("modulus", None, None, None),
    "Kalyna": ("symmetric", None, None, None),
    "LEA": ("symmetric", None, None, None),
    "Noekeon": ("symmetric", None, 128, None),
    "SHACAL-2": ("symmetric", None, None, None),
    "Threefish": ("symmetric", None, None, None),
    "Rijndael": ("symmetric", None, None, None),
    "Grain-v1": (None, None, 80, None),
    "Grain-128": (None, None, 128, None),
    "Grain-128AEAD": (None, None, 128, None),
    "GIFT-COFB": (None, None, 128, None),
    "Naccache-Stern": ("modulus", None, None, None),
    "Cramer-Shoup": ("modulus", None, None, None),
    "DHIES": ("modulus", None, None, None),
    "Owl": ("curve", None, None, None),
    "ECCSI": ("curve", None, None, None),
    "DSTU4145": ("curve", None, None, None),
    "ECNR": ("curve", None, None, None),
    "EC-ElGamal": ("curve", None, None, None),
    "ISO9796-2": ("modulus", None, None, None),
}
# Swift's CryptoExtras (phase 12): oblivious pseudorandom functions and
# anonymous credentials, both on curves.
SWIFT_ADDITIONS = {"OPRF", "VOPRF", "POPRF", "ARC"}
QUANTUM_VULNERABLE |= SWIFT_ADDITIONS
CURVE_BASED |= SWIFT_ADDITIONS
FAMILY_STRENGTHS["curve"] |= {"OPRF", "ARC"}
STRENGTH_FACTS |= {id: ("curve", None, None, None) for id in SWIFT_ADDITIONS}
# The hybrid KEMs name their curve, but have no strength rule.
STRENGTH_FACTS |= {
    "X25519MLKEM768": (None, "Curve25519", None, None),
    "SecP256r1MLKEM768": (None, "P-256", None, None),
    "SecP384r1MLKEM1024": (None, "P-384", None, None),
}
KEY_LENGTHS |= {
    "Kalyna": ((128, 256, 512), None),
    "LEA": ((128, 192, 256), None),
    "SHACAL-2": ((), 512),
    "Threefish": ((256, 512, 1024), None),
    "Rijndael": ((128, 160, 192, 224, 256), None),
}
# libsodium (phase 7b): AEGIS, IP address encryption, reduced-round Salsa20
# and crypto_box with XChaCha20-Poly1305.
QUANTUM_VULNERABLE |= {"curve25519xchacha20poly1305"}
CURVE_BASED |= {"curve25519xchacha20poly1305"}
FAMILY_STRENGTHS["symmetric"] |= {"AEGIS", "ipcrypt"}
STRENGTH_FACTS |= {
    "AEGIS": ("symmetric", None, None, None),
    "AEGIS-128L": ("symmetric", None, 128, None),
    "AEGIS-256": ("symmetric", None, 256, None),
    "ipcrypt": ("symmetric", None, None, None),
    "ipcrypt-deterministic": ("symmetric", None, 128, None),
    "ipcrypt-nd": ("symmetric", None, 128, None),
    "ipcrypt-ndx": ("double-length", None, 256, None),
    "ipcrypt-pfx": ("double-length", None, 256, None),
    "Salsa20-12": ("symmetric", None, None, None),
    "Salsa20-8": ("symmetric", None, None, None),
    "curve25519xchacha20poly1305": ("curve", "Curve25519", 256, None),
}
KEY_LENGTHS |= {"AEGIS": ((128, 256), None)}
# Windows (phase 7b): KEA, CBC-MAC, CAPI-KDF, FIPS186-RNG, Composite-ML-KEM
# and the curves that CNG names.
QUANTUM_VULNERABLE |= {"KEA"}
CURVE_BASED |= {"Composite-ML-KEM"}
FAMILY_STRENGTHS["modulus"] |= {"KEA"}
STRENGTH_FACTS |= {"KEA": ("modulus", None, 1024, None)}
CURVE_STRENGTHS |= {
    "secp160k1": 80,
    "secp160r2": 80,
    "prime192v2": 80,
    "prime192v3": 80,
    "prime239v1": 112,
    "prime239v2": 112,
    "prime239v3": 112,
    "wtls9": 80,
    "numsP256t1": 128,
    "numsP384t1": 192,
    "numsP512t1": 256,
    "ec192wapi": 80,
}


def test_quantum_vulnerable_algorithms() -> None:
    registry = default_registry()
    vulnerable = {a.id for a in registry.algorithms() if not a.quantum_safe}
    assert vulnerable == QUANTUM_VULNERABLE


def test_curve_based_algorithms() -> None:
    registry = default_registry()
    curve_based = {
        a.id for a in registry.algorithms() if a.basis & {"elliptic-curve", "pairing"}
    }
    assert curve_based == CURVE_BASED


def test_curve_strengths() -> None:
    registry = default_registry()
    assert {c.id: c.security_bits for c in registry.curves()} == CURVE_STRENGTHS


def test_family_strengths() -> None:
    registry = default_registry()
    for strength, ids in FAMILY_STRENGTHS.items():
        families = {
            a.id
            for a in registry.algorithms()
            if a.is_family and a.strength == strength
        }
        assert families == ids, strength


def test_pre_standard_post_quantum_sources() -> None:
    data = json.loads(ALGORITHMS.read_bytes())["families"]
    tables = {"Kyber": "Table 4", "Dilithium": "Table 2", "Falcon": "Table 3.3"}
    for family, table in tables.items():
        for id, variant in data[family]["variants"].items():
            assert table in variant["source"], id
            assert "Section 4.A.5" in variant["source"], id


def test_binary_curve_sources() -> None:
    curves = json.loads(ALGORITHMS.read_bytes())["curves"]
    for size in (233, 283, 409, 571):
        for kind in "KB":
            assert curves[f"{kind}-{size}"]["source"] == "SP 800-186, Table 1"
    # SP 800-186 leaves out K-163 and B-163 (Section 3.3.1.1).
    for id in ("K-163", "B-163"):
        assert curves[id]["source"].startswith("FIPS 186-4"), id


def test_strength_facts() -> None:
    registry = default_registry()
    facts = {
        a.id: (a.strength, a.curve, a.fixed_key_bits, a.security_bits)
        for a in registry.algorithms()
    }
    assert {id: f for id, f in facts.items() if f != (None,) * 4} == STRENGTH_FACTS


def test_group_key_bits() -> None:
    registry = default_registry()
    assert {g.id: g.key_bits for g in registry.groups()} == GROUP_KEY_BITS


def test_key_lengths() -> None:
    lengths = {}
    for id, entry in _entries(json.loads(ALGORITHMS.read_bytes())):
        bits = entry.get("key_bits")
        choices = tuple(sorted(bits)) if isinstance(bits, list) else ()
        lengths[id] = choices, entry.get("max_key_bits")
    assert {id: k for id, k in lengths.items() if k != ((), None)} == KEY_LENGTHS
    for algorithm in default_registry().algorithms():
        if algorithm.fixed_key_bits is not None:
            continue
        choices, maximum = KEY_LENGTHS.get(
            algorithm.id, KEY_LENGTHS.get(algorithm.family, ((), None))
        )
        assert algorithm.key_bits == (frozenset(choices) or None), algorithm.id
        assert algorithm.max_key_bits == maximum, algorithm.id


def test_gost_hash_sources() -> None:
    gost = json.loads(ALGORITHMS.read_bytes())["families"]["GOST"]
    # gosthash94cp is the hash with RFC 4357's CryptoPro S-box.
    assert "RFC 4357, Section 11.2" in gost["variants"]["GOSTR3411-94"]["source"]


def test_every_nist_quantum_level() -> None:
    registry = default_registry()
    for algorithm in registry.algorithms():
        expected = NIST_QUANTUM_LEVELS.get(
            algorithm.id, None if algorithm.quantum_safe else 0
        )
        assert algorithm.nist_quantum_level == expected, algorithm.id


def test_every_family_has_a_source() -> None:
    data = json.loads(ALGORITHMS.read_bytes())
    assert [
        id for id, family in data["families"].items() if "source" not in family
    ] == []


def test_openssl_registry_additions() -> None:
    registry = default_registry()
    desx = registry.algorithm("DESX")
    assert (desx.family, desx.primitives) == ("DES", {"block-cipher"})
    assert registry.algorithm("X9.42-KDF").primitives == {"kdf"}
    assert registry.algorithm("CRMF-PBM").primitives == {"mac"}
    names = registry.names()
    assert (names["desx"], names["x942kdf"], names["passwordbasedmac"]) == (
        "DESX",
        "X9.42-KDF",
        "CRMF-PBM",
    )


def test_java_registry_additions() -> None:
    registry = default_registry()
    families = {
        "SHA1PRNG": {"rng"},
        "Kalyna": {"aead", "block-cipher", "key-wrap", "mac"},
        "LEA": {"block-cipher"},
        "Noekeon": {"block-cipher"},
        "SHACAL-2": {"block-cipher"},
        "Threefish": {"block-cipher"},
        "Rijndael": {"block-cipher"},
        "FPE": {"block-cipher"},
        "Grain": {"aead", "stream-cipher"},
        "ISAAC": {"stream-cipher"},
        "VMPC": {"mac", "rng", "stream-cipher"},
        "Elephant": {"aead"},
        "GIFT-COFB": {"aead"},
        "ISAP": {"aead", "hash"},
        "PHOTON-Beetle": {"aead", "hash"},
        "Romulus": {"aead", "hash"},
        "Sparkle": {"aead", "hash"},
        "Xoodyak": {"aead", "hash"},
        "Kupyna": {"hash", "mac"},
        "Skein": {"hash", "mac"},
        "Haraka": {"hash"},
        "Cramer-Shoup": {"public-key-encryption"},
        "Naccache-Stern": {"public-key-encryption"},
        "DHIES": {"public-key-encryption"},
        "ECCSI": {"signature"},
        "SAKKE": {"kem"},
        "DSTU4145": {"signature"},
        "ECNR": {"signature"},
        "EC-ElGamal": {"public-key-encryption"},
        "ISO9796-2": {"signature"},
        "Owl": {"key-agreement"},
        "MGF1": {"kdf"},
        "ISO18033-KDF1": {"kdf"},
        "EVP_BytesToKey": {"password-hash"},
        "BSI-KDF": {"kdf"},
        "Dual_EC_DRBG": {"rng"},
        "ANSI-X9.31-RNG": {"rng"},
        "BC-DigestRandom": {"rng"},
        "BC-ThreadedSeed": {"rng"},
        "fixed-output RNG": {"rng"},
        "SPHINCS+": {"signature"},
        "SPHINCS-256": {"signature"},
        "Picnic": {"signature"},
        "Shamir-SSS": {"secret-sharing"},
    }
    for id, primitives in families.items():
        algorithm = registry.algorithm(id)
        assert (algorithm.is_family, algorithm.primitives) == (True, primitives), id
    variants = {
        "FF1": "FPE",
        "FF3-1": "FPE",
        "Grain-128AEAD": "Grain",
        "Schwaemm": "Sparkle",
        "BLAKE2Xs": "BLAKE2",
        "Keccak-288": "Keccak",
        "MarsupilamiFourteen": "KangarooTwelve",
        "Ascon-CXOF128": "Ascon",
        "Ascon-128": "Ascon",
        "Ascon-128a": "Ascon",
        "Ascon-80pq": "Ascon",
        "GOSTR3410-94": "GOST",
        "GOST28147-KW": "GOST",
        "RSABSSA": "RSA",
        "XMSS-MT": "XMSS",
    }
    for id, family in variants.items():
        assert registry.algorithm(id).family == family, id
    for id in ("ARIA", "CAMELLIA", "SEED", "3DES", "RC2"):
        assert "key-wrap" in registry.algorithm(id).primitives, id
    # A longer BLAKE3 output is hashing all the same, not a separate use.
    assert registry.algorithm("BLAKE3").primitives == {"hash", "mac"}
    assert "xof" in registry.algorithm("BLAKE2").primitives
    assert not registry.algorithm("Dual_EC_DRBG").quantum_safe
    for curve, bits in (("secp192k1", 80), ("secp224k1", 112), ("FRP256v1", 128)):
        assert registry.curve(curve).security_bits == bits


def test_swift_registry_additions() -> None:
    registry = default_registry()
    assert registry.algorithm("VOPRF").family == "OPRF"
    assert registry.algorithm("POPRF").family == "OPRF"
    assert registry.algorithm("OPRF").primitives == {"oprf"}
    assert registry.algorithm("ARC").primitives == {"anonymous-credential"}
    assert registry.algorithm("RSABSSA").family == "RSA"


def test_cyclonedx_family_names_are_in_the_schema() -> None:
    families = enum("algorithmFamiliesEnum")
    for algorithm in default_registry().algorithms():
        if algorithm.cyclonedx is not None:
            assert algorithm.cyclonedx in families, algorithm.id


def test_every_cyclonedx_family_the_registry_knows_is_named() -> None:
    # A CycloneDX family whose name is a registry name, compared normalised
    # (A5/1 is A5-1), is the CycloneDX name of that algorithm's family.
    registry = default_registry()
    names = registry.names()
    for family in enum("algorithmFamiliesEnum"):
        id = names.get(normalise(family))
        if id is not None:
            assert registry.algorithm(id).cyclonedx == family, family


def test_cyclonedx_family_names() -> None:
    registry = default_registry()
    assert registry.algorithm("AES").cyclonedx == "AES"
    assert registry.algorithm("AES-GCM").cyclonedx == "AES"
    assert registry.algorithm("A5-1").cyclonedx == "A5/1"
    assert registry.algorithm("Falcon").cyclonedx is None
    assert registry.algorithm("X-Wing").cyclonedx is None


PASSWORD_BASED = (
    "Argon2",
    "PBKDF1",
    "PBKDF2",
    "PKCS12-KDF",
    "bcrypt",
    "scrypt",
    "yescrypt",
    "crypt",
    "EVP_BytesToKey",
)


@pytest.mark.parametrize("id", PASSWORD_BASED)
def test_password_based_kdfs_are_password_hashes(id: str) -> None:
    # Deriving a key from a password and hashing a password are one use,
    # so these are never KDFs.
    registry = default_registry()
    for algorithm in registry.members(id):
        assert algorithm.primitives == {"password-hash"}, algorithm.id


@pytest.mark.parametrize("id", ["PBES1", "PBES2"])
def test_password_based_encryption_is_encryption(id: str) -> None:
    # A PBES use always encrypts; the password hash runs inside it.
    assert default_registry().algorithm(id).primitives == {"block-cipher"}


def test_no_algorithm_is_both_a_kdf_and_a_password_hash() -> None:
    both = [
        a.id
        for a in default_registry().algorithms()
        if {"kdf", "password-hash"} <= a.primitives
    ]
    assert both == []


@pytest.mark.parametrize("id", ["X-Wing", "ECDH-MLKEM"])
def test_hybrid_kems_are_kems(id: str) -> None:
    for algorithm in default_registry().members(id):
        assert algorithm.primitives == {"kem"}, algorithm.id


def test_every_primitive_is_an_algorithms_primitive() -> None:
    # A primitive no algorithm has is a second name for one that some have.
    used = {p for a in default_registry().algorithms() for p in a.primitives}
    assert set(vocabulary.PRIMITIVES) - used == set()


@pytest.mark.parametrize("id", ["Keccak-224", "Keccak-256", "Keccak-384", "Keccak-512"])
def test_keccak_sizes_are_hashes(id: str) -> None:
    # Fixed-length hashes; only the bare Keccak sponge is also an XOF.
    assert default_registry().algorithm(id).primitives == {"hash"}


def test_a_variant_may_have_several_primitives() -> None:
    family = {
        "primitives": ["hash", "mac", "xof"],
        "basis": "symmetric",
        "quantum_safe": True,
        "variants": {"B": {"primitive": ["hash", "mac"]}, "X": {"primitive": "xof"}},
    }
    data = registry_data(A=family)
    assert check(data) == []
    registry = Registry.from_data(data)
    assert registry.algorithm("B").primitives == {"hash", "mac"}
    assert registry.algorithm("X").primitives == {"xof"}


@pytest.mark.parametrize("id", ["BLAKE2b", "BLAKE2s"])
def test_blake2b_and_blake2s_are_hashes_and_macs(id: str) -> None:
    # Only BLAKE2X is an XOF.
    assert default_registry().algorithm(id).primitives == {"hash", "mac"}


@pytest.mark.parametrize("id", ["BLAKE2Xb", "BLAKE2Xs"])
def test_blake2x_is_an_xof(id: str) -> None:
    # BLAKE2X builds an XOF on BLAKE2b or BLAKE2s.
    algorithm = default_registry().algorithm(id)
    assert algorithm.family == "BLAKE2"
    assert algorithm.primitives == {"xof"}


def test_no_single_algorithm_is_both_a_hash_and_an_xof() -> None:
    # A fixed-length hash and an XOF are different algorithms, so only a
    # family whose variants differ (SHA-3, the bare Keccak sponge) has both.
    registry = default_registry()
    both = [
        a.id
        for a in registry.algorithms()
        if {"hash", "xof"} <= a.primitives
        and not (a.is_family and len(registry.members(a.id)) > 1)
    ]
    assert both == []


@pytest.mark.parametrize(
    ("id", "mode", "expected"),
    [
        ("AES", "gcm", "AES-GCM"),
        ("AES-256", "gcm", "AES-GCM"),
        # The plain mode, not a composite that uses it.
        ("AES", "cbc", "AES-CBC"),
        ("AES", "ctr", "AES-CTR"),
        # An algorithm that fixes a mode, or a family without that variant.
        ("AES-GCM", "gcm", None),
        ("AES-GCM", "cbc", None),
        ("CAMELLIA", "gcm", None),
    ],
)
def test_mode_variant(id: str, mode: str, expected: str | None) -> None:
    variant = default_registry().mode_variant(id, mode)
    assert (variant.id if variant else None) == expected


@pytest.mark.parametrize(
    ("id", "curve", "expected"),
    [
        ("ECDH", "Curve25519", "X25519"),
        ("ECDH", "Curve448", "X448"),
        ("EdDSA", "Edwards25519", "Ed25519"),
        ("DHKEM", "P-256", "DHKEM-P-256"),
        # A curve that no variant fixes, or an algorithm that fixes a curve.
        ("ECDH", "P-256", None),
        ("ECDSA", "Curve25519", None),
        ("X25519", "Curve25519", None),
        ("X25519", "Curve448", None),
        # A family with a variant for no particular curve: BIP-340 is more
        # than Schnorr on secp256k1, and EC-SDSA on it is not BIP-340.
        ("Schnorr", "secp256k1", None),
        ("EC-SDSA", "secp256k1", None),
    ],
)
def test_curve_variant(id: str, curve: str, expected: str | None) -> None:
    variant = default_registry().curve_variant(id, curve)
    assert (variant.id if variant else None) == expected


def test_families_cryptogrep_adds_have_no_cyclonedx_name() -> None:
    data = json.loads(ALGORITHMS.read_bytes())
    for id, family in data["families"].items():
        assert not ("addition" in family and "cyclonedx" in family), id


# Families in CycloneDX's registry that its algorithmFamiliesEnum lacks:
# in the 1.7.2 schema, or only on CycloneDX's master branch.
NOT_IN_THE_ENUM = {
    "RSA-X931",
    "ANSI-KDF",
    # A variant of CycloneDX's ANSI-KDF.
    "X9.42-KDF",
    "SSH-KDF",
    "TLS-PRF",
    "SP800-56C",
    "Falcon",
    "HQC",
    "FrodoKEM",
    "Classic-McEliece",
    "BIKE",
    "Composite-ML-DSA",
}


def test_a_family_without_a_cyclonedx_name_is_an_addition() -> None:
    data = json.loads(ALGORITHMS.read_bytes())
    unnamed = {
        id
        for id, family in data["families"].items()
        if "cyclonedx" not in family and "addition" not in family
    }
    assert unnamed == NOT_IN_THE_ENUM


def _cyclonedx_curves(curve: Curve) -> set[str]:
    """
    The CycloneDX curves whose name, without its group, is one of `curve`'s,
    also behind the WAP prefix: WTLS curve 9 is wtls/wap-wsg-idm-ecid-wtls9.
    """
    names = {normalise(name) for name in (curve.id, *curve.aliases)}
    return {
        value
        for value in enum("ellipticCurvesEnum")
        if normalise(value.split("/", 1)[1].removeprefix("wap-wsg-idm-ecid-")) in names
    }


def test_cyclonedx_curve_names_are_curves_of_the_same_name() -> None:
    for curve in default_registry().curves():
        matching = _cyclonedx_curves(curve)
        if matching:
            assert curve.cyclonedx in matching, curve.id
        else:
            assert curve.cyclonedx is None, curve.id


@pytest.mark.parametrize(
    ("id", "cyclonedx"),
    [
        # The group that names the curve by its registry ID.
        ("P-256", "nist/P-256"),
        ("K-163", "nist/K-163"),
        ("B-571", "nist/B-571"),
        ("secp256k1", "secg/secp256k1"),
        ("brainpoolP256r1", "brainpool/brainpoolP256r1"),
        ("Curve25519", "other/Curve25519"),
        ("BN254", "bn/bn254"),
        # Otherwise the one name CycloneDX has for it.
        ("Edwards25519", "other/Ed25519"),
        ("SM2-P256", "oscaa/SM2"),
        ("CryptoPro-A", "gost/id-GostR3410-2001-CryptoPro-A-ParamSet"),
        # RFC 8032 calls the curve edwards448.
        ("Edwards448", "other/Ed448"),
        # CycloneDX spells the WTLS curves with OpenSSL's prefix.
        ("wtls9", "wtls/wap-wsg-idm-ecid-wtls9"),
        ("ristretto255", None),
        ("decaf448", None),
        ("BN256-NNS", None),
        ("SM9-BN256", None),
    ],
)
def test_cyclonedx_curve_names(id: str, cyclonedx: str | None) -> None:
    assert default_registry().curve(id).cyclonedx == cyclonedx


def test_libsodium_registry_additions() -> None:
    registry = default_registry()
    assert registry.algorithm("AEGIS-256").family == "AEGIS"
    assert registry.algorithm("ipcrypt-ndx").family == "ipcrypt"
    assert registry.algorithm("Salsa20-8").family == "Salsa20"
    box = registry.algorithm("curve25519xchacha20poly1305")
    assert box.family == "NaCl-box"
    assert box.components == ("X25519", "XChaCha20-Poly1305")


@pytest.mark.parametrize("size", [0, -1, [], [128], [128, 128], [256, 0], [1, -2]])
@pytest.mark.parametrize("variant", [False, True])
def test_bad_registry_lengths(size: object, variant: bool) -> None:
    data = registry_data(
        A={"primitives": ["mac"], "basis": "symmetric", "quantum_safe": True}
    )
    entry = data["families"]["A"]
    if variant:
        entry["variants"] = {"B": {}}
        entry = entry["variants"]["B"]
    entry["key_bits"] = size
    assert check(data)


def test_required_lengths_and_old_spelling() -> None:
    data = registry_data(
        A={"primitives": ["mac"], "basis": "symmetric", "quantum_safe": True}
    )
    assert not check(data)
    for entry in [data["curves"]["P-256"], data["groups"]["ffdhe2048"]]:
        bits = entry.pop("key_bits")
        assert check(data)
        entry["key_bits"] = bits
    data["families"]["A"]["key_sizes"] = [128, 256]
    assert check(data)


def test_defaults_and_overrides() -> None:
    data = registry_data(
        A={
            "primitives": ["mac"],
            "basis": "symmetric",
            "quantum_safe": True,
            "parameters": ["key_bits"],
            "key_bits": [256, 128],
            "default_key_bits": 128,
            "variants": {"B": {}, "C": {"key_bits": [256, 512]}},
        }
    )
    registry = Registry.from_data(data)
    assert registry.algorithm("B").default_key_bits == 128
    assert registry.algorithm("C").default_key_bits is None
    assert not registry.is_key_length("C", 128)
    assert registry.is_key_length("C", 512)
    data["families"]["A"]["default_key_bits"] = 192
    with pytest.raises(ValueError, match="default_key_bits"):
        Registry.from_data(data)


def test_permitted_lengths_have_no_order_or_implicit_default() -> None:
    data = json.loads(ALGORITHMS.read_bytes())
    data["families"]["AES"]["key_bits"].reverse()
    registry = Registry.from_data(data)
    for name in ("AES", "AES-GCM"):
        algorithm = registry.algorithm(name)
        assert algorithm.fixed_key_bits is algorithm.default_key_bits is None
        assert "key_bits" in algorithm.parameters
        for bits in (128, 192, 256):
            assert registry.is_key_length(name, bits)
        assert not registry.is_key_length(name, 512)
        assert registry.security_bits(name) is None
    assert registry.algorithm("DES").default_key_bits == 56
    assert "key_bits" in registry.algorithm("DES").parameters
    for name, size in [("AES-256", 256), ("DESX", 184), ("ChaCha20-Poly1305", 256)]:
        algorithm = registry.algorithm(name)
        assert algorithm.fixed_key_bits == size
        assert algorithm.default_key_bits is None
        assert "key_bits" not in algorithm.parameters


def test_scalar_and_scheme_key_lengths() -> None:
    registry = default_registry()
    # Subgroup order bit lengths (SP 800-186 section 3 and SEC 2 section 2.3.1).
    for name, field, bits in [
        ("P-521", 521, 521),
        ("secp224k1", 224, 225),
        ("Curve25519", 255, 253),
        ("Edwards25519", 255, 253),
        ("Edwards448", 448, 446),
        ("BLS12-381", 381, 255),
    ]:
        curve = registry.curve(name)
        assert (curve.field_bits, curve.key_bits) == (field, bits)
    # RFC 7748 section 5 uses the scalar input before clamping. RFC 8032
    # sections 5.1.5 and 5.2.5 use the seed before hashing and pruning.
    for name, octets in [("X25519", 32), ("Ed25519", 32), ("X448", 56), ("Ed448", 57)]:
        assert registry.algorithm(name).fixed_key_bits == 8 * octets


@pytest.mark.parametrize(
    ("name", "bits", "strength"),
    [
        ("Poly1305", 256, None),
        ("SipHash", 128, None),
        ("MILENAGE", 128, None),
        ("GOST28147-MAC", 256, None),
        ("Elephant", 128, None),
        ("AES-128-CBC-HMAC-SHA-256", 256, 128),
        ("AES-192-CBC-HMAC-SHA-384", 384, 192),
        ("AES-256-CBC-HMAC-SHA-512", 512, 256),
        ("ChaCha20-Poly1305-OpenSSH", 512, 256),
    ],
)
def test_complete_symmetric_keys(name: str, bits: int, strength: int | None) -> None:
    registry = default_registry()
    assert registry.algorithm(name).key_bits == bits
    assert registry.security_bits(name) == strength


def test_double_length_variant_checks_each_half() -> None:
    data = registry_data(
        AES={
            "primitives": ["aead"],
            "basis": "symmetric",
            "quantum_safe": True,
            "key_bits": [128, 192, 256],
            "variants": {"Pair": {"strength": "double-length", "key_bits": 384}},
        }
    )
    assert check(data) == []
    for invalid in [128, 385]:
        data["families"]["AES"]["variants"]["Pair"]["key_bits"] = invalid
        assert check(data) == ["'Pair': key size not one of its family's"]
