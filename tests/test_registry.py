import json
from collections.abc import Mapping
from typing import Any

import jsonschema
import pytest

from cryptogrep import vocabulary
from cryptogrep.registry import (
    ALGORITHMS,
    CLASSICAL_BASES,
    DATA,
    POST_QUANTUM_BASES,
    Algorithm,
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
    for entries in (registry.algorithms(), registry.curves(), registry.groups()):
        seen: dict[str, str] = {}
        for entry in entries:
            for name in (entry.id, *entry.aliases):
                key = normalise(name)
                if key in seen and seen[key] != entry.id:
                    problems.append(f"'{name}' of '{entry.id}' is '{seen[key]}'")
                seen.setdefault(key, entry.id)
    for algorithm in registry.algorithms():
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
        if algorithm.is_family:
            problems += _mixed_quantum_safety(registry, algorithm)
        if algorithm.key_bits is not None and not registry.is_key_length(
            family.id, algorithm.key_bits
        ):
            problems.append(f"{where}: key size not one of its family's")
    return problems


def _mixed_quantum_safety(registry: Registry, family: Algorithm) -> list[str]:
    """
    A use of a family takes its quantum safety from the family's variants
    with its primitive, so a family whose variants differ from it in quantum
    safety needs variants for each primitive, agreeing.
    """
    variants = [a for a in registry.members(family.id) if not a.is_family]
    if all(a.quantum_safe == family.quantum_safe for a in variants):
        return []
    problems = []
    for primitive in sorted(family.primitives):
        values = {a.quantum_safe for a in variants if primitive in a.primitives}
        if len(values) != 1:
            problems.append(
                f"'{family.id}': variants with '{primitive}' do not decide"
                " quantum safety"
            )
    return problems


def registry_data(**families: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "families": families,
        "curves": {
            "P-256": {
                "security_bits": 128,
                "field_bits": 256,
                "basis": "elliptic-curve",
                "source": "SP 800-186",
            }
        },
        "groups": {"ffdhe2048": {"key_bits": 2048, "source": "RFC 7919"}},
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
    assert aes.key_sizes == (128, 192, 256)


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
        ("AES-128-CBC-HMAC-SHA-256", 256, None, None),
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
        # Unkeyed algorithms have no strength rule.
        ("SHA-1", None, None, None),
        ("SHA-256", None, None, None),
        ("HMAC-SHA-256", None, None, None),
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


def test_check_reports_undecided_quantum_safety() -> None:
    data = registry_data(
        GOST={
            "primitives": ["hash", "signature"],
            "basis": ["elliptic-curve", "symmetric"],
            "quantum_safe": False,
            "variants": {
                "GOSTR3411-2012": {
                    "primitive": "hash",
                    "basis": "symmetric",
                    "quantum_safe": True,
                }
            },
        }
    )
    assert check(data) == [
        "'GOST': variants with 'signature' do not decide quantum safety"
    ]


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
        ("AES-128-CBC-HMAC-SHA-256", 256, False),
        ("RSA", 1000, True),
        ("ECDSA", 256, True),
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
    assert names[normalise("A5/1")] == "A5-1"
    assert names["arcfour"] == "RC4"
    # Round-3 Kyber and Dilithium are not ML-KEM and ML-DSA.
    assert names["kyber"] == "Kyber"
    assert names["dilithium"] == "Dilithium"
    # FIPS 206 FN-DSA is not round-3 Falcon either.
    assert normalise("FN-DSA") not in names
    assert normalise("FN-DSA-512") not in names
    assert names[normalise("A128CBC-HS256")] == "AES-128-CBC-HMAC-SHA-256"


def test_registry_ids_have_no_slash() -> None:
    registry = default_registry()
    assert all("/" not in a.id for a in registry.algorithms())


def test_schema_enums_match_vocabulary() -> None:
    defs = json.loads(SCHEMA.read_bytes())["$defs"]
    assert defs["primitive"]["enum"] == list(vocabulary.PRIMITIVES)
    assert defs["mode"]["enum"] == list(vocabulary.MODES)
    assert defs["padding"]["enum"] == list(vocabulary.PADDINGS)
    assert defs["basis"]["enum"] == list(vocabulary.BASES)


def test_curve_sources() -> None:
    registry = default_registry()
    assert registry.curve("P-256").security_bits == 128
    assert registry.curve("Curve448").security_bits == 224
    assert "prime256v1" in registry.curve("P-256").aliases


def test_password_hashes() -> None:
    registry = default_registry()
    for id in (
        "Argon2",
        "Argon2id",
        "bcrypt",
        "scrypt",
        "yescrypt",
        "PBKDF1",
        "PBKDF2",
    ):
        assert registry.algorithm(id).primitives == {"kdf", "password-hash"}, id


def test_families_cryptogrep_adds() -> None:
    registry = default_registry()
    added = (
        "RSA", "OS-RNG", "NaCl-box", "Tiger", "MDC2", "KASUMI", "EC", "Keccak",
        "KangarooTwelve", "TEA", "Schnorr", "DHKEM", "ECDH-MLKEM", "X-Wing",
        "Kyber", "Dilithium", "PKCS12-KDF", "crypt",
    )  # fmt: skip
    for id in added:
        assert registry.algorithm(id).is_family, id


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
    "decaf448": 224, "BLS12-381": 112, "BN254": 112, "SM9-BN256": 128,
}  # fmt: skip

FAMILY_STRENGTHS = {
    "modulus": {
        "DSA", "ElGamal", "FFDH", "RSA", "RSA-X931", "RSAES-OAEP",
        "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "SRP",
    },
    "curve": {
        "BLS", "DHKEM", "EC", "ECDH", "ECDSA", "ECIES", "EdDSA", "NaCl-box",
        "SM2", "SM9", "Schnorr",
    },
    "symmetric": {
        "AES", "ARIA", "Blowfish", "CAMELLIA", "CAST5", "CAST6", "ChaCha",
        "ChaCha20", "DES", "HC", "IDEA", "KASUMI", "RABBIT", "RC5", "RC6",
        "SEED", "SM4", "SNOW3G", "Salsa20", "Serpent", "Skipjack", "TEA",
        "Twofish", "ZUC",
    },
    "tdea": {"3DES"},
}  # fmt: skip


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


def test_every_family_has_a_source() -> None:
    data = json.loads(ALGORITHMS.read_bytes())
    assert [
        id for id, family in data["families"].items() if "source" not in family
    ] == []
