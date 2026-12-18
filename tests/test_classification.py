from typing import Any

import pytest

from cryptogrep import vocabulary
from cryptogrep.classification import (
    CatalogError,
    Classification,
    Columns,
    Rules,
    Unknown,
    check_rules,
    columns,
)
from cryptogrep.registry import default_registry


def unknown(reason: str, argument: int | None = None) -> dict[str, Any]:
    return {"unknown": reason} | ({"argument": argument} if argument else {})


def found(data: dict[str, Any]) -> Classification:
    return Classification.from_data(data)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # The algorithm, with the parameters its ID does not fix.
        (
            {"primitive": "aead", "algorithm": "AES-GCM", "key_bits": 256},
            ("AES-256-GCM", "AEAD", "", "256"),
        ),
        (
            {"algorithm": "AES", "mode": "cbc", "key_bits": 128},
            ("AES-128-CBC", "", "", "128"),
        ),
        (
            {
                "algorithm": "AES",
                "primitive": "block-cipher",
                "key_bits": unknown("runtime-value"),
            },
            ("AES", "block cipher", "", ""),
        ),
        (
            {"algorithm": "RSA", "key_bits": 1024, "operation": "generate-key"},
            ("RSA-1024", "", "generate-key", "80"),
        ),
        (
            {
                "algorithm": "RSA",
                "key_bits": unknown("selected-by-argument", 2),
                "operation": "generate-key",
            },
            ("RSA", "", "generate-key", ""),
        ),
        (
            {
                "primitive": "signature",
                "algorithm": "ECDSA",
                "curve": "P-256",
                "hash": "SHA-256",
                "operation": "sign",
            },
            ("ECDSA-P-256-SHA-256", "signature", "sign", "128"),
        ),
        (
            {
                "primitive": "signature",
                "algorithm": "ECDSA",
                "curve": unknown("set-elsewhere"),
                "operation": "sign",
            },
            ("ECDSA", "signature", "sign", ""),
        ),
        (
            {"primitive": "key-agreement", "algorithm": "FFDH", "group": "ffdhe2048"},
            ("FFDH-ffdhe2048", "key agreement", "", "112"),
        ),
        # HPKE's strength is its DHKEM's curve (RFC 9180, Section 7.1).
        (
            {
                "primitive": "public-key-encryption",
                "algorithm": "HPKE",
                "curve": "P-256",
                "hash": "SHA-256",
            },
            ("HPKE-P-256-SHA-256", "public-key encryption", "", "128"),
        ),
        (
            {
                "primitive": "public-key-encryption",
                "algorithm": "HPKE",
                "curve": "Curve25519",
                "hash": "SHA-256",
            },
            ("HPKE-Curve25519-SHA-256", "public-key encryption", "", "128"),
        ),
        (
            {
                "primitive": "public-key-encryption",
                "algorithm": "HPKE",
                "hash": "SHA-256",
            },
            ("HPKE-SHA-256", "public-key encryption", "", ""),
        ),
        (
            {"primitive": "mac", "algorithm": "HMAC", "hash": "SHA-256"},
            ("HMAC-SHA-256", "MAC", "", ""),
        ),
        (
            {"algorithm": "3DES", "key_bits": 112},
            ("3DES-112", "", "", "80"),
        ),
        (
            {"primitive": "block-cipher", "algorithm": "DES"},
            ("DES", "block cipher", "", "56"),
        ),
        (
            {
                "primitive": "signature",
                "algorithm": "Ed25519",
                "operation": ["sign", "verify"],
            },
            ("Ed25519", "signature", "sign or verify", "128"),
        ),
        (
            {"primitive": "hash", "algorithm": "SHA-256", "operation": "hash"},
            ("SHA-256", "hash", "hash", ""),
        ),
        (
            {
                "primitive": "hash",
                "algorithm": "SHA-256",
                "operation": unknown("set-elsewhere"),
            },
            ("SHA-256", "hash", "", ""),
        ),
        (
            {"primitive": "rng", "algorithm": "OS-RNG", "operation": "generate-random"},
            ("OS-RNG", "RNG", "generate-random", ""),
        ),
        (
            {"algorithm": ["RSA", "ECDSA"]},
            ("ECDSA or RSA", "", "", ""),
        ),
        # Bits are unknown when a key length does not decide them.
        (
            {"primitive": "signature", "algorithm": "ECDSA", "key_bits": 256},
            ("ECDSA", "signature", "", ""),
        ),
        (
            {"algorithm": "AES", "key_bits": 100},
            ("AES-100", "", "", ""),
        ),
        (
            {"algorithm": ["RSA", "ECDSA"], "key_bits": 2048},
            ("ECDSA or RSA-2048", "", "", ""),
        ),
        # With the algorithm unknown, only the type; bits only if keyed.
        (
            {
                "primitive": "aead",
                "mode": "gcm",
                "algorithm": unknown("selected-by-argument", 1),
            },
            ("", "AEAD", "", ""),
        ),
        (
            {"primitive": "hash", "algorithm": unknown("selected-by-receiver")},
            ("", "hash", "", ""),
        ),
        # Several possible primitives: the type cell is empty.
        (
            {
                "primitive": ["aead", "block-cipher"],
                "algorithm": unknown("set-elsewhere"),
            },
            ("", "", "", ""),
        ),
        (
            {
                "primitive": ["aead", "block-cipher", "stream-cipher"],
                "algorithm": ["AES-GCM", "ChaCha20"],
            },
            ("AES-GCM or ChaCha20", "", "", ""),
        ),
        # Kinds that are not algorithms.
        (
            {
                "asset_type": "protocol",
                "protocol": "tls",
                "version": "1.0",
                "operation": "configure",
            },
            ("TLS 1.0", "protocol", "configure", ""),
        ),
        (
            {"asset_type": "protocol", "protocol": "tls", "version": "ssl3"},
            ("SSL 3.0", "protocol", "", ""),
        ),
        (
            {
                "asset_type": "protocol",
                "protocol": "tls",
                "version": unknown("selected-by-argument", 2),
            },
            ("TLS", "protocol", "", ""),
        ),
        (
            {"asset_type": "certificate", "operation": "parse"},
            ("", "certificate", "parse", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
            },
            ("", "private key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "curve": "P-256",
            },
            ("P-256", "private key", "", "128"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "key-pair",
                "group": "ffdhe2048",
            },
            ("ffdhe2048", "key pair", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "public-key",
                "curve": unknown("set-elsewhere"),
            },
            ("", "public key", "", ""),
        ),
        # Keys whose curve or group is not known.
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "key-pair",
                "curve": unknown("selected-by-argument", 1),
                "operation": "generate-key",
            },
            ("", "key pair", "generate-key", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "group": unknown("set-elsewhere"),
            },
            ("", "private key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "curve": "P-256",
            },
            ("P-256", "domain parameters", "", "128"),
        ),
        # Related material that names its algorithm.
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": "RSA",
            },
            ("RSA", "private key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": "RSA",
                "key_bits": 2048,
            },
            ("RSA-2048", "private key", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "public-key",
                "algorithm": "ECDSA",
                "curve": "P-256",
            },
            ("ECDSA-P-256", "public key", "", "128"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "key",
                "algorithm": ["AES", "DES", "3DES"],
            },
            ("3DES or AES or DES", "key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": unknown("set-elsewhere"),
                "curve": "P-256",
            },
            ("P-256", "private key", "", "128"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "public-key",
                "algorithm": unknown("set-elsewhere"),
                "group": "ffdhe2048",
            },
            ("ffdhe2048", "public key", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": unknown("set-elsewhere"),
                "curve": unknown("selected-by-argument", 1),
            },
            ("", "private key", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "group": "dh2048_256",
            },
            ("dh2048_256", "domain parameters", "", "112"),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "domain-parameters",
                "curve": unknown("selected-by-argument", 1),
            },
            ("", "domain parameters", "", ""),
        ),
        # An unknown primitive and algorithm: empty cells, like every unknown fact.
        (
            {
                "primitive": unknown("set-elsewhere"),
                "algorithm": unknown("set-elsewhere"),
            },
            ("", "", "", ""),
        ),
        # A certificate shows the algorithm that signs it when known.
        (
            {"asset_type": "certificate", "algorithm": "ECDSA", "hash": "SHA-256"},
            ("ECDSA-SHA-256", "certificate", "", ""),
        ),
        (
            {"asset_type": "protocol", "protocol": unknown("set-elsewhere")},
            ("", "protocol", "", ""),
        ),
        ({"asset_type": "key-storage"}, ("", "key storage", "", "")),
        (
            {"asset_type": "encoding", "operation": "parse"},
            ("", "encoding", "parse", ""),
        ),
        # Related material kinds that are written as abbreviations.
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "initialization-vector",
            },
            ("", "IV", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "certificate-signing-request",
            },
            ("", "CSR", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "certificate-revocation-list",
            },
            ("", "CRL", "", ""),
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "signature",
                "algorithm": "Ed25519",
            },
            ("Ed25519", "signature value", "", "128"),
        ),
        (
            {"asset_type": "utility", "operation": "compare"},
            ("", "utility", "compare", ""),
        ),
        # An AES-SIV key is two AES keys: named by each, half the strength.
        (
            {"primitive": "aead", "algorithm": "AES-SIV", "key_bits": 512},
            ("AES-256-SIV", "AEAD", "", "256"),
        ),
        ({"primitive": "aead", "algorithm": "AES-SIV"}, ("AES-SIV", "AEAD", "", "")),
        # So is an AES-XTS key (SP 800-38E).
        (
            {"primitive": "block-cipher", "algorithm": "AES-XTS", "key_bits": 512},
            ("AES-256-XTS", "block cipher", "", "256"),
        ),
        ({}, ("", "library", "", "")),
        ({"note": "memory management"}, ("", "library", "", "")),
    ],
)
def test_columns(data: dict[str, Any], expected: tuple[str, str, str, str]) -> None:
    registry = default_registry()
    classification = found(data)
    size = classification.to_dict(registry).get("key_bits")
    assert columns(classification, registry) == Columns(
        *expected, key_size=str(size) if isinstance(size, int) else ""
    )


@pytest.mark.parametrize(
    ("primitive", "expected"),
    [
        ("rng", "RNG"),
        ("xof", "XOF"),
        ("mac", "MAC"),
        ("kdf", "KDF"),
        ("kem", "KEM"),
        ("aead", "AEAD"),
        ("block-cipher", "block cipher"),
        ("stream-cipher", "stream cipher"),
        ("public-key-encryption", "public-key encryption"),
        ("key-agreement", "key agreement"),
        ("password-hash", "password hash"),
        ("key-wrap", "key wrap"),
        ("non-cryptographic-hash", "non-cryptographic hash"),
        ("secret-sharing", "secret sharing"),
        ("oprf", "OPRF"),
        ("anonymous-credential", "anonymous credential"),
    ],
)
def test_primitive_types(primitive: str, expected: str) -> None:
    c = found({"primitive": primitive, "algorithm": unknown("set-elsewhere")})
    assert columns(c, default_registry()).type == expected


def test_every_primitive_and_related_material_has_a_type() -> None:
    registry = default_registry()
    for primitive in vocabulary.PRIMITIVES:
        c = found({"primitive": primitive, "algorithm": unknown("set-elsewhere")})
        assert columns(c, registry).type
    for material in vocabulary.RELATED_MATERIALS:
        c = found(
            {"asset_type": "related-crypto-material", "related_material": material}
        )
        assert columns(c, registry).type


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # The Type cell shows only the primitive written in the classification.
        ({"algorithm": "HMAC"}, ""),
        ({"primitive": ["hash", "mac"], "algorithm": "BLAKE2b"}, ""),
        ({"primitive": "mac", "algorithm": "HMAC"}, "MAC"),
    ],
)
def test_type_shows_the_written_primitive(data: dict[str, Any], expected: str) -> None:
    assert columns(found(data), default_registry()).type == expected


def test_json_shows_the_facts_an_algorithm_fixes() -> None:
    # Policies and JSON read the same facts: X25519's curve, AES-GCM's mode.
    registry = default_registry()
    x25519 = found({"primitive": "key-agreement", "algorithm": "X25519"})
    assert x25519.to_dict(registry)["curve"] == "Curve25519"
    gcm = found({"primitive": "aead", "algorithm": "AES-GCM", "key_bits": 128})
    assert gcm.to_dict(registry)["mode"] == "gcm"
    rsa = found({"primitive": "signature", "algorithm": ["RSASSA-PKCS1", "RSASSA-PSS"]})
    assert rsa.to_dict(registry)["padding"] == ["pkcs1v15", "pss"]
    # One algorithm fixes it, the other has none: one of them.
    either = found({"primitive": "key-agreement", "algorithm": ["X25519", "FFDH"]})
    assert either.to_dict(registry)["curve"] == [None, "Curve25519"]
    # The other takes one that the finding does not state: unknown.
    signer = found({"primitive": "signature", "algorithm": ["Ed25519", "ECDSA"]})
    assert signer.to_dict(registry)["curve"] == {"unknown": "not-stated"}
    # The classification's own value wins.
    assert "curve" not in found({"primitive": "aead", "algorithm": "AES"}).to_dict(
        registry
    )


def test_unclassified_columns() -> None:
    assert columns(None, default_registry()) == Columns("", "", "", "")


def test_asset_type_defaults_to_algorithm() -> None:
    assert Classification.from_data({"algorithm": "AES"}).asset_type == "algorithm"
    assert Classification.from_data({}).asset_type is None


def test_to_dict() -> None:
    registry = default_registry()
    c = found(
        {
            "primitive": "aead",
            "mode": "gcm",
            "algorithm": unknown("selected-by-argument", 1),
        }
    )
    nca = {"unknown": "selected-by-argument", "argument": 1}
    assert c.to_dict(registry) == {
        "asset_type": "algorithm",
        "primitive": "aead",
        "algorithm": nca,
        "family": nca,
        "mode": "gcm",
        "security_bits": nca,
        "basis": nca,
        "quantum_safe": nca,
    }
    assert found({"algorithm": ["RSA", "ECDSA"]}).to_dict(registry) == {
        "asset_type": "algorithm",
        "algorithm": ["ECDSA", "RSA"],
        "family": ["ECDSA", "RSA"],
        # A setting the use takes but does not state is unknown.
        "key_bits": {"unknown": "not-stated"},
        "curve": {"unknown": "not-stated"},
        "security_bits": {"unknown": "not-stated"},
        "basis": ["elliptic-curve", "integer-factorization"],
        "quantum_safe": False,
    }
    key = {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
        "algorithm": "RSA",
        "material_format": "pkcs1",
    }
    assert found(key).to_dict(registry) == {
        "asset_type": "related-crypto-material",
        "algorithm": "RSA",
        "family": "RSA",
        "key_bits": {"unknown": "not-stated"},
        "security_bits": {"unknown": "not-stated"},
        "basis": "integer-factorization",
        "quantum_safe": False,
        "related_material": "private-key",
        "material_format": "pkcs1",
    }
    sign = found({"algorithm": "RSA", "operation": "sign"}).to_dict(registry)
    assert {k: v for k, v in sign.items() if v == {"unknown": "not-stated"}} == {
        "padding": {"unknown": "not-stated"},
        "key_bits": {"unknown": "not-stated"},
        "hash": {"unknown": "not-stated"},
        "security_bits": {"unknown": "not-stated"},
    }
    # Numbers are sorted as numbers.
    assert found({"algorithm": ["DES", "Ed448"]}).to_dict(registry)[
        "security_bits"
    ] == [56, 224]
    assert found({}).to_dict(registry) == {}


BOTH = frozenset({False, True})


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # A use that names a family whose variants differ is one of them:
        # catalogs name the variant (GOSTR3411-94, VKO-GOSTR3410-2012).
        ({"primitive": "hash", "algorithm": "GOST"}, BOTH),
        ({"primitive": "key-agreement", "algorithm": "GOST"}, BOTH),
        ({"algorithm": "GOST"}, BOTH),
        ({"primitive": "key-agreement", "algorithm": "VKO-GOSTR3410-2012"}, False),
        ({"primitive": "aead", "algorithm": "NaCl-box"}, False),
        ({"primitive": "hash", "algorithm": "GOSTR3411-94"}, True),
        ({"primitive": "aead", "algorithm": "AES"}, True),
    ],
)
def test_quantum_safe(data: dict[str, Any], expected: bool | frozenset[bool]) -> None:
    assert found(data).quantum_safe(default_registry()) == expected


def test_family_quantum_safety_is_a_set_when_variants_disagree() -> None:
    registry = default_registry()
    for data in (
        {"algorithm": "GOST"},
        {"algorithm": "GOST", "primitive": ["hash", "signature"]},
    ):
        assert found(data).to_dict(registry)["quantum_safe"] == [False, True]


def test_family_basis_is_the_familys() -> None:
    # The primitive does not narrow a family to some of its variants.
    registry = default_registry()
    gost = frozenset({"elliptic-curve", "finite-field", "symmetric"})
    assert (
        found({"algorithm": "GOST", "primitive": "hash"}).resolved_basis(registry)
        == gost
    )
    assert (
        found({"algorithm": "GOSTR3410-94"}).resolved_basis(registry) == "finite-field"
    )


@pytest.mark.parametrize("primitive", ["hash", "kdf", "rng", ["hash", "mac"]])
def test_an_unknown_algorithm_has_an_unknown_basis(primitive: str | list[str]) -> None:
    # Nothing is derived from the primitive: an RNG may be Dual_EC_DRBG.
    registry = default_registry()
    data = {"primitive": primitive, "algorithm": unknown("set-elsewhere")}
    assert found(data).resolved_basis(registry) == Unknown("set-elsewhere")
    assert found(data).quantum_safe(registry) == Unknown("set-elsewhere")


def test_a_stated_symmetric_basis() -> None:
    # The library uses only symmetric algorithms for it (OpenSSL's RAND).
    registry = default_registry()
    data = {
        "primitive": "rng",
        "algorithm": unknown("library-default"),
        "basis": "symmetric",
    }
    assert found(data).resolved_basis(registry) == "symmetric"
    assert found(data).quantum_safe(registry) is True
    assert found(data).to_dict(registry)["basis"] == "symmetric"
    # A known algorithm has its own.
    data = {"primitive": "rng", "algorithm": "CTR_DRBG", "basis": "symmetric"}
    assert found(data).resolved_basis(registry) == "symmetric"


@pytest.mark.parametrize(
    ("facts", "message"),
    [
        (
            {"primitive": "rng", "algorithm": "Dual_EC_DRBG", "basis": "symmetric"},
            "modules.m.default.basis: 'symmetric' is not a basis of 'Dual_EC_DRBG'",
        ),
        (
            {"asset_type": "protocol", "protocol": "tls", "basis": "symmetric"},
            "modules.m.default: 'basis' needs asset_type 'algorithm'",
        ),
    ],
)
def test_check_stated_basis(facts: dict[str, Any], message: str) -> None:
    assert check({"default": facts}) == f"'f.json': {message}"


@pytest.mark.parametrize("parameter", [{"curve": "P-256"}, {"group": "dh2048_256"}])
def test_domain_parameters_are_not_quantum_safe(parameter: dict[str, str]) -> None:
    data = {
        "asset_type": "related-crypto-material",
        "related_material": "domain-parameters",
        **parameter,
    }
    assert found(data).to_dict(default_registry())["quantum_safe"] is False


def test_key_without_curve_has_no_quantum_safety() -> None:
    data = {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
        "curve": unknown("set-elsewhere"),
    }
    assert "quantum_safe" not in found(data).to_dict(default_registry())


@pytest.mark.parametrize(
    ("parameter", "bits", "basis"),
    [
        ({"curve": "P-256"}, 128, "elliptic-curve"),
        ({"curve": "BLS12-381"}, 112, "pairing"),
        ({"group": "ffdhe3072"}, 128, "finite-field"),
    ],
)
def test_related_material_with_an_unknown_algorithm_takes_facts_from_parameters(
    parameter: dict[str, str], bits: int, basis: str
) -> None:
    data = {
        "asset_type": "related-crypto-material",
        "related_material": "private-key",
        "algorithm": unknown("set-elsewhere"),
        **parameter,
    }
    facts = found(data).to_dict(default_registry())
    assert facts["security_bits"] == bits
    assert facts["basis"] == basis
    # Every algorithm on a classical curve or group is quantum-vulnerable.
    assert facts["family"] == {"unknown": "set-elsewhere"}
    assert facts["quantum_safe"] is False


@pytest.mark.parametrize(
    ("data", "bits"),
    [
        # A family whose parameter sets have different strengths.
        ({"algorithm": "ML-DSA"}, {"unknown": "runtime-value"}),
        (
            {"algorithm": "ML-KEM", "operation": "encapsulate"},
            {"unknown": "runtime-value"},
        ),
        (
            {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": "ML-DSA",
            },
            {"unknown": "runtime-value"},
        ),
        ({"algorithm": "SLH-DSA"}, {"unknown": "runtime-value"}),
        ({"algorithm": "ML-DSA-65"}, 192),
        # Hashes have no strength, whichever variant it is.
        ({"algorithm": "SHA-2"}, None),
    ],
)
def test_a_family_of_parameter_sets_has_unknown_bits(
    data: dict[str, Any], bits: object
) -> None:
    assert found(data).to_dict(default_registry()).get("security_bits") == bits


def test_to_dict_round_trips_the_facts() -> None:
    registry = default_registry()
    data = {
        "asset_type": "algorithm",
        "algorithm": "ECDSA",
        "curve": "P-256",
        "operation": ["sign", "verify"],
    }
    derived = {"family", "security_bits", "basis", "quantum_safe"}
    facts = {
        k: v
        for k, v in Classification.from_data(data).to_dict(registry).items()
        if k not in derived and v != {"unknown": "not-stated"}
    }
    assert Classification.from_data(facts) == Classification.from_data(
        data | {"key_bits": 256}
    )


D = {"primitive": "block-cipher", "algorithm": "AES"}
P = {"algorithm": "AES", "mode": "ctr"}
Q = {"algorithm": "AES", "mode": "cbc"}
S = {"algorithm": "AES", "mode": "cbc", "operation": "encrypt"}
RULES = {
    "default": D,
    "prefixes": {"New": P, "NewCBC": Q},
    "symbols": {"NewCBCEncrypter": S},
}


def test_resolution_order() -> None:
    rules = Rules.from_data(RULES)
    assert rules.resolve("NewCBCEncrypter") == (Classification.from_data(S),)
    assert rules.resolve("NewCBCDecrypter") == (Classification.from_data(Q),)
    assert rules.resolve("NewCTR") == (Classification.from_data(P),)
    assert rules.resolve("Other") == (Classification.from_data(D),)
    without_default = Rules.from_data({"prefixes": {"New": P}})
    assert without_default.resolve("Other") == ()


def test_a_symbol_may_have_several_classifications() -> None:
    rules = Rules.from_data({"default": D, "symbols": {"Suite": [P, S]}})
    assert rules.resolve("Suite") == (
        Classification.from_data(P),
        Classification.from_data(S),
    )
    assert rules.rule_of("Suite") == ("symbol", "Suite")


def test_rule_of() -> None:
    rules = Rules.from_data(RULES)
    assert rules.rule_of("NewCBCEncrypter") == ("symbol", "NewCBCEncrypter")
    assert rules.rule_of("NewCBCDecrypter") == ("prefix", "NewCBC")
    assert rules.rule_of("NewCTR") == ("prefix", "New")
    assert rules.rule_of("Other") == ("default", "")
    without_default = Rules.from_data({"prefixes": {"New": P}})
    assert without_default.rule_of("Other") is None


DECLARED = frozenset({"NewCipher", "NewGCM"})


def check(entry: dict[str, Any]) -> str:
    with pytest.raises(CatalogError) as error:
        check_rules(entry, DECLARED, default_registry(), "'f.json'", "m")
    return str(error.value)


def test_check_accepts_valid_rules() -> None:
    entry = {
        "default": {"algorithm": "AES", "primitive": "block-cipher"},
        "prefixes": {"New": {"asset_type": "protocol", "protocol": "tls"}},
        "symbols": {
            "NewGCM": {"primitive": "mac", "algorithm": "HMAC", "hash": "SHA-256"},
            "NewCipher": {
                "asset_type": "related-crypto-material",
                "related_material": "private-key",
                "algorithm": "ECDSA",
                "curve": "P-256",
                "material_format": "pkcs8",
            },
        },
    }
    check_rules(entry, DECLARED, default_registry(), "'f.json'", "m")


def test_a_certificate_may_name_its_algorithm() -> None:
    # The algorithm of the key that signs it, or that it holds.
    data = {"asset_type": "certificate", "algorithm": unknown("runtime-value")}
    check_rules({"default": data}, DECLARED, default_registry(), "'f.json'", "m")
    registry = default_registry()
    classification = Classification.from_data(data)
    assert columns(classification, registry) == Columns("", "certificate", "", "")
    facts = classification.to_dict(registry)
    assert facts["algorithm"] == facts["quantum_safe"] == unknown("runtime-value")


def test_check_checks_each_of_several_classifications() -> None:
    entry = {"symbols": {"NewGCM": [D, {"algorithm": "Foo"}]}}
    assert check(entry) == (
        "'f.json': modules.m.symbols.NewGCM.1.algorithm: unknown algorithm 'Foo'"
    )


def test_check_undeclared_symbol() -> None:
    assert check({"symbols": {"Other": {}}}) == (
        "'f.json': modules.m.symbols.Other: not a symbol of this module"
    )


def test_check_prefix_matching_nothing() -> None:
    assert check({"prefixes": {"Old": {}}}) == (
        "'f.json': modules.m.prefixes.Old: matches no symbol of this module"
    )


def test_check_unknown_algorithm() -> None:
    assert check({"default": {"algorithm": ["AES", "XYZ"]}}) == (
        "'f.json': modules.m.default.algorithm: unknown algorithm 'XYZ'"
    )


def test_check_unknown_curve() -> None:
    entry = {"symbols": {"NewGCM": {"algorithm": "ECDSA", "curve": "P-999"}}}
    assert check(entry) == (
        "'f.json': modules.m.symbols.NewGCM.curve: unknown curve 'P-999'"
    )


def test_check_unknown_group() -> None:
    entry = {"prefixes": {"New": {"algorithm": "FFDH", "group": "ffdhe1"}}}
    assert check(entry) == (
        "'f.json': modules.m.prefixes.New.group: unknown group 'ffdhe1'"
    )


@pytest.mark.parametrize("hash", ["AES", "XYZ"])
def test_check_hash_not_a_hash(hash: str) -> None:
    assert check({"default": {"algorithm": "HMAC", "hash": hash}}) == (
        f"'f.json': modules.m.default.hash: '{hash}' is not a hash function"
    )


def test_check_shake_is_a_hash() -> None:
    entry = {"default": {"primitive": "mac", "algorithm": "HMAC", "hash": "SHAKE128"}}
    check_rules(entry, DECLARED, default_registry(), "'f.json'", "m")


def test_check_primitive_of_algorithm() -> None:
    entry = {"default": {"algorithm": ["AES", "SHA-256"], "primitive": "hash"}}
    assert check(entry) == (
        "'f.json': modules.m.default.primitive: 'hash' is not a primitive of 'AES'"
    )


@pytest.mark.parametrize(
    ("algorithm", "message"),
    [
        ("RSASSA-PKCS1", "RSASSA-PKCS1 has only the primitive signature"),
        (
            ["ECDSA", "RSASSA-PKCS1"],
            "ECDSA and RSASSA-PKCS1 have only the primitive signature",
        ),
        ("RSA", "RSA has the primitives kem, public-key-encryption and signature"),
        (
            ["ECDSA", "RSAES-PKCS1"],
            "ECDSA and RSAES-PKCS1 have the primitives public-key-encryption "
            "and signature",
        ),
    ],
)
def test_check_algorithm_without_primitive(algorithm: object, message: str) -> None:
    # Facts known before a scan are written in the classification.
    assert check({"default": {"algorithm": algorithm}}) == (
        f"'f.json': modules.m.default: names no primitive, but {message}"
    )


def test_check_merged_argument_value_without_primitive() -> None:
    entry = {
        "default": {
            "primitive": unknown("selected-by-argument", 1),
            "algorithm": unknown("selected-by-argument", 1),
            "arguments": {
                "1": {
                    "strings": {
                        "a": {"primitive": "hash", "algorithm": "SHA-256"},
                        "b": {"algorithm": "SHA-1"},
                    }
                }
            },
        }
    }
    assert check(entry) == (
        "'f.json': modules.m.default.arguments.1.strings.b: names no primitive, "
        "but SHA-1 has only the primitive hash"
    )


@pytest.mark.parametrize(
    "facts",
    [
        {"algorithm": unknown("set-elsewhere")},
        {
            "asset_type": "related-crypto-material",
            "related_material": "key",
            "algorithm": "RSA",
        },
        {
            "primitive": ["public-key-encryption", "signature"],
            "algorithm": ["RSAES-OAEP", "RSASSA-PSS"],
        },
    ],
)
def test_check_accepts_primitives(facts: dict[str, Any]) -> None:
    check_rules({"default": facts}, DECLARED, default_registry(), "'f.json'", "m")


@pytest.mark.parametrize(
    ("facts", "message"),
    [
        # A primitive that none of the algorithms has.
        (
            {
                "primitive": ["hash", "signature"],
                "algorithm": ["RSAES-OAEP", "RSASSA-PSS"],
            },
            "'hash' is not a primitive of 'RSAES-OAEP'",
        ),
        # An algorithm that has none of the primitives.
        (
            {"primitive": "signature", "algorithm": ["RSAES-OAEP", "RSASSA-PSS"]},
            "'signature' is not a primitive of 'RSAES-OAEP'",
        ),
    ],
)
def test_check_primitives_of_several_algorithms(
    facts: dict[str, Any], message: str
) -> None:
    assert (
        check({"default": facts}) == f"'f.json': modules.m.default.primitive: {message}"
    )


@pytest.mark.parametrize(
    ("facts", "message"),
    [
        (
            {"primitive": "aead", "algorithm": "AES-GCM", "hash": "SHA-256"},
            "hash: 'AES-GCM' takes no hash",
        ),
        (
            {
                "primitive": "hash",
                "algorithm": ["SHA-256", "SHA-1"],
                "key_bits": unknown("selected-by-argument", 1),
            },
            "key_bits: 'SHA-1' and 'SHA-256' take no key_bits",
        ),
        (
            {
                "primitive": "signature",
                "algorithm": "Ed25519",
                "hash": unknown("selected-by-receiver"),
            },
            "hash: 'Ed25519' takes no hash",
        ),
        (
            {
                "primitive": "block-cipher",
                "algorithm": "DESX",
                "key_bits": unknown("selected-by-argument", 1),
            },
            "key_bits: 'DESX' takes no key_bits",
        ),
    ],
)
def test_check_parameter_the_algorithm_does_not_take(
    facts: dict[str, Any], message: str
) -> None:
    assert check({"default": facts}) == f"'f.json': modules.m.default.{message}"


@pytest.mark.parametrize(
    "facts",
    [
        # One of the algorithms takes it.
        {
            "primitive": "signature",
            "algorithm": ["ECDSA", "RSA"],
            "key_bits": 2048,
            "curve": "P-256",
        },
        # The value the algorithm fixes.
        {"primitive": "key-agreement", "algorithm": "X25519", "curve": "Curve25519"},
        {
            "primitive": "key-agreement",
            "algorithm": "J-PAKE",
            "curve": unknown("selected-by-argument", 1),
        },
        {
            "primitive": "block-cipher",
            "algorithm": "DES",
            "key_bits": unknown("selected-by-argument", 1),
        },
        {"primitive": "block-cipher", "algorithm": "DES", "key_bits": 40},
    ],
)
def test_check_accepts_parameters_the_algorithm_takes(facts: dict[str, Any]) -> None:
    check_rules({"default": facts}, DECLARED, default_registry(), "'f.json'", "m")


# An encryption padding argument; the classification's hash, read from
# argument 2 or stated, reaches the use that each value names.
PADDING = {"PKCS1": {"algorithm": "RSAES-PKCS1"}, "OAEP": {"algorithm": "RSAES-OAEP"}}
PKCS1 = {"primitive": "public-key-encryption", "algorithm": "RSAES-PKCS1"}


@pytest.mark.parametrize("hash", [unknown("selected-by-argument", 2), "SHA-256"])
@pytest.mark.parametrize("in_table", [False, True])
def test_check_hash_from_the_classification_on_a_value(
    hash: object, in_table: bool
) -> None:
    # PKCS #1 v1.5 encryption takes no hash, wherever the hash comes from.
    rule = {"table": "paddings"} if in_table else {"strings": PADDING}
    entry = {
        "default": {
            "primitive": "public-key-encryption",
            "algorithm": unknown("selected-by-argument", 1),
            "hash": hash,
            "arguments": {"1": rule},
        }
    }
    with pytest.raises(CatalogError) as error:
        check_rules(
            entry,
            DECLARED,
            default_registry(),
            "'f.json'",
            "m",
            tables={"paddings": {"strings": PADDING}},
        )
    where = "tables.paddings" if in_table else "modules.m.default.arguments.1"
    assert str(error.value) == (
        f"'f.json': {where}.strings.PKCS1.hash: 'RSAES-PKCS1' takes no hash"
    )


def test_check_hash_on_a_replacing_value() -> None:
    value = [{**PKCS1, "hash": unknown("selected-by-argument", 2)}]
    entry = {
        "default": {
            "primitive": "public-key-encryption",
            "algorithm": unknown("selected-by-argument", 1),
            "arguments": {"1": {"strings": {"PKCS1": value}}},
        }
    }
    assert check(entry) == (
        "'f.json': modules.m.default.arguments.1.strings.PKCS1.0.hash: "
        "'RSAES-PKCS1' takes no hash"
    )


def test_check_accepts_a_hash_that_a_replacing_value_leaves_out() -> None:
    # A value that replaces the classification has only its own facts.
    entry = {
        "default": {
            "primitive": "public-key-encryption",
            "algorithm": unknown("selected-by-argument", 1),
            "hash": unknown("selected-by-argument", 2),
            "arguments": {
                "1": {
                    "strings": {
                        "PKCS1": [PKCS1],
                        "OAEP": PADDING["OAEP"],
                    }
                }
            },
        }
    }
    check_rules(entry, DECLARED, default_registry(), "'f.json'", "m")


def test_check_protocol_version() -> None:
    entry = {"default": {"asset_type": "protocol", "protocol": "ssh", "version": "3"}}
    assert check(entry) == (
        "'f.json': modules.m.default.version: '3' is not a version of 'ssh'"
    )


@pytest.mark.parametrize(
    ("algorithm", "key_bits", "id"),
    [("AES", 100, "AES"), (["AES-256", "RSA"], 128, "AES-256"), ("3DES", 128, "3DES")],
)
def test_check_key_length(algorithm: object, key_bits: int, id: str) -> None:
    entry = {"default": {"algorithm": algorithm, "key_bits": key_bits}}
    assert check(entry) == (
        f"'f.json': modules.m.default.key_bits: {key_bits} is not a key length "
        f"of '{id}'"
    )


@pytest.mark.parametrize(
    "facts",
    [
        {"primitive": "signature", "algorithm": "DSA", "key_bits": 2048},
        {"primitive": "signature", "algorithm": ["RSA", "ECDSA"], "key_bits": 2048},
        {
            "primitive": "block-cipher",
            "algorithm": "AES",
            "key_bits": unknown("runtime-value"),
        },
    ],
)
def test_check_accepts_key_length(facts: dict[str, Any]) -> None:
    check_rules({"default": facts}, DECLARED, default_registry(), "'f.json'", "m")


@pytest.mark.parametrize("protocol", ["jose", unknown("set-elsewhere")])
def test_check_version_without_known_versions(protocol: object) -> None:
    entry = {
        "default": {"asset_type": "protocol", "protocol": protocol, "version": "x"}
    }
    check_rules(entry, DECLARED, default_registry(), "'f.json'", "m")


def test_check_key_material_may_name_its_hash() -> None:
    # An HMAC key is used with a hash that its parameters choose.
    key = {
        "asset_type": "related-crypto-material",
        "related_material": "secret-key",
        "algorithm": "HMAC",
        "hash": unknown("set-elsewhere"),
    }
    check_rules({"default": key}, DECLARED, default_registry(), "'f.json'", "m")
    assert check({"default": {"asset_type": "utility", "hash": "SHA-256"}}) == (
        "'f.json': modules.m.default: 'hash' needs asset_type 'algorithm'"
    )


@pytest.mark.parametrize(
    ("facts", "fact", "asset_type"),
    [
        ({"asset_type": "utility", "algorithm": "RSA"}, "algorithm", "algorithm"),
        ({"asset_type": "certificate", "key_bits": 2048}, "key_bits", "algorithm"),
        ({"asset_type": "utility", "key_bits": 128}, "key_bits", "algorithm"),
        ({"asset_type": "protocol", "key_bits": 128}, "key_bits", "algorithm"),
        ({"asset_type": "algorithm", "protocol": "tls"}, "protocol", "protocol"),
        ({"version": "1.2"}, "version", "protocol"),
        (
            {"asset_type": "algorithm", "related_material": "private-key"},
            "related_material",
            "related-crypto-material",
        ),
        ({"asset_type": "protocol", "curve": "P-256"}, "curve", "algorithm"),
        ({"group": "ffdhe2048"}, "group", "algorithm"),
        (
            {"asset_type": "utility", "material_format": "pem"},
            "material_format",
            "related-crypto-material",
        ),
    ],
)
def test_check_fact_needs_asset_type(
    facts: dict[str, Any], fact: str, asset_type: str
) -> None:
    assert check({"default": facts}) == (
        f"'f.json': modules.m.default: '{fact}' needs asset_type '{asset_type}'"
    )


def test_a_certificate_may_name_its_hash_and_format() -> None:
    # X509_sign(x, k, EVP_sha1()) signs with SHA-1; d2i_X509 reads DER.
    data = {"asset_type": "certificate", "hash": "SHA-1", "material_format": "der"}
    check_rules({"default": data}, DECLARED, default_registry(), "'f.json'", "m")


def test_a_protocol_may_not_name_a_hash() -> None:
    data = {"asset_type": "protocol", "protocol": "tls", "hash": "SHA-256"}
    assert check({"default": data}) == (
        "'f.json': modules.m.default: 'hash' needs asset_type 'algorithm'"
    )


@pytest.mark.parametrize(
    "operation", ["blind", "evaluate", "finalize", "issue", "present"]
)
def test_operations_of_blind_protocols(operation: str) -> None:
    c = found(
        {
            "primitive": "oprf",
            "algorithm": unknown("set-elsewhere"),
            "operation": operation,
        }
    )
    assert columns(c, default_registry()).operation == operation


@pytest.mark.parametrize(
    ("key_bits", "bits"),
    [(128, 128), (256, 256), (unknown("runtime-value"), Unknown("runtime-value"))],
)
def test_secret_key_without_algorithm_has_its_size(
    key_bits: object, bits: object
) -> None:
    c = found(
        {
            "asset_type": "related-crypto-material",
            "related_material": "secret-key",
            "key_bits": key_bits,
        }
    )
    assert c.security_bits(default_registry()) == bits
    shown = "" if isinstance(bits, Unknown) else str(bits)
    assert columns(c, default_registry()).bits == shown


def test_other_material_without_algorithm_shows_no_bits() -> None:
    c = found(
        {
            "asset_type": "related-crypto-material",
            "related_material": "key",
            "key_bits": 128,
        }
    )
    assert columns(c, default_registry()).bits == ""


@pytest.mark.parametrize(
    ("data", "bits", "strength"),
    [
        ({"algorithm": "AES-128"}, 128, 128),
        ({"algorithm": "AES"}, unknown("not-stated"), unknown("not-stated")),
        ({"algorithm": "AES-XTS", "key_bits": 512}, 512, 256),
        ({"algorithm": "DES"}, 56, 56),
        ({"algorithm": "DES", "key_bits": 40}, 40, 40),
        ({"algorithm": "RSA", "key_bits": 2048}, 2048, 112),
        ({"algorithm": "ECDH", "curve": "P-256"}, 256, 128),
        ({"algorithm": "EC", "curve": "P-521"}, 521, 256),
        ({"algorithm": "FFDH", "group": "ffdhe2048"}, 2048, 112),
        ({"algorithm": "X25519"}, 256, 128),
        ({"algorithm": "Ed25519"}, 256, 128),
        ({"algorithm": "HMAC", "key_bits": 384}, 384, None),
        ({"algorithm": "HMAC"}, unknown("not-stated"), None),
        ({"algorithm": "SHA-256"}, None, None),
        ({"algorithm": "ML-KEM-768"}, None, 192),
        ({"algorithm": "SecP256r1MLKEM768"}, None, None),
        ({"algorithm": ["X25519", "Ed25519"]}, 256, 128),
        ({"algorithm": ["AES-128", "AES-256"]}, unknown("runtime-value"), [128, 256]),
        (
            {"algorithm": ["AES-128", "AES-GCM"]},
            unknown("not-stated"),
            unknown("not-stated"),
        ),
    ],
)
def test_whole_key_and_strength(
    data: dict[str, Any], bits: object, strength: object
) -> None:
    registry = default_registry()
    c = found(data)
    facts = c.to_dict(registry)
    assert ("key_bits" in facts) == (bits is not None)
    assert facts.get("key_bits") == bits
    assert facts.get("security_bits") == strength
    if isinstance(bits, int):
        assert c.setting("key_bits", registry) == bits


def test_des_selection_is_not_a_default() -> None:
    selection = unknown("selected-by-argument", 2)
    c = found({"algorithm": "DES", "key_bits": selection})
    facts = c.to_dict(default_registry())
    assert facts["key_bits"] == facts["security_bits"] == selection


def test_curve_display_keeps_scheme_and_hash() -> None:
    registry = default_registry()
    for name, title in [("EC", "P-384"), ("ECDSA", "ECDSA-P-384")]:
        c = found({"algorithm": name, "curve": "P-384", "hash": "SHA-256"})
        assert columns(c, registry).algorithm == f"{title}-SHA-256"
        assert c.to_dict(registry)["algorithm"] == name
        assert c.setting("key_bits", registry) == 384


def test_curve_conflict_cannot_establish_one_size() -> None:
    c = found({"algorithm": "J-PAKE", "key_bits": 384, "curve": "P-256"})
    assert isinstance(c.setting("key_bits", default_registry()), Unknown)


def test_key_parameters_apply_to_their_own_alternatives() -> None:
    c = found({"algorithm": ["ECDSA", "RSA"], "curve": "P-256", "key_bits": 2048})
    assert c.key_lengths(default_registry()) == {256, 2048}
    assert c.setting("key_bits", default_registry()) == Unknown("runtime-value")


@pytest.mark.parametrize(
    ("name", "curve", "bits"),
    [
        ("HPKE", "Curve25519", 256),
        ("DHKEM", "Curve448", 448),
        ("ECDH", "Curve25519", 256),
        ("EdDSA", "Edwards448", 456),
        ("EC", "Curve25519", 253),
    ],
)
def test_scheme_input_size_precedes_scalar_size(
    name: str, curve: str, bits: int
) -> None:
    c = found({"algorithm": name, "curve": curve})
    assert c.setting("key_bits", default_registry()) == bits


def test_key_parameter_uncertainty_survives_resolution() -> None:
    registry = default_registry()
    c = found(
        {
            "asset_type": "related-crypto-material",
            "related_material": "key-pair",
            "curve": unknown("selected-by-argument", 1),
        }
    )
    assert c.setting("key_bits", registry) == Unknown("selected-by-argument", 1)
    for conflict in (
        {"algorithm": "X25519", "curve": "P-384"},
        {"algorithm": "J-PAKE", "group": "ffdhe2048", "curve": "P-256"},
    ):
        assert isinstance(found(conflict).setting("key_bits", registry), Unknown)


def test_certificate_signature_parameters() -> None:
    signature = {
        "asset_type": "certificate",
        "operation": "sign",
        "primitive": "signature",
    }
    for params in (
        {"algorithm": "RSA", "key_bits": 2048},
        {"algorithm": "ECDSA", "curve": "P-256"},
    ):
        check_rules(
            {"default": signature | params},
            DECLARED,
            default_registry(),
            "'f.json'",
            "m",
        )
    assert "signature" in check({"default": signature | {"primitive": "hash"}})
    assert "not a primitive" in check({"default": signature | {"algorithm": "AES"}})
    assert "signature" in check(
        {"default": {"asset_type": "certificate", "operation": "sign"}}
    )
