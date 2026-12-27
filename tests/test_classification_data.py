"""Checks the shipped classification files."""

import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.classification import Rules, ValueTable
from cryptogrep.languages import available_languages
from cryptogrep.registry import default_registry
from cryptogrep.scanner import BUILTIN_CATALOGS
from cryptogrep.validate import validate

# The libraries whose classification covers every symbol of their catalog.
COMPLETE = {
    ("cpp", "libsodium"),
    ("cpp", "mbedtls"),
    ("cpp", "openssl"),
    ("cpp", "windows-cng"),
    ("cpp", "windows-cryptoapi"),
    ("go", "crypto"),
    ("go", "tink"),
    ("go", "x-crypto"),
    ("java", "android"),
    ("java", "androidx-biometric"),
    ("java", "androidx-security"),
    ("java", "bouncycastle"),
    ("java", "jdk"),
    ("python", "bcrypt"),
    ("python", "cryptography"),
    ("python", "hashlib"),
    ("python", "hmac"),
    ("python", "secrets"),
    ("python", "ssl"),
    ("rust", "ring"),
    ("rust", "sha2"),
    ("rust", "sha3"),
}


def catalog_files() -> list[tuple[str, Path]]:
    return [
        (language, path)
        for language in available_languages()
        for path in sorted((BUILTIN_CATALOGS / language).glob("*.json"))
    ]


@pytest.mark.parametrize(
    ("language", "path"), catalog_files(), ids=lambda p: getattr(p, "name", p)
)
def test_shipped_files_match_their_schemas(language: str, path: Path) -> None:
    # The scanner skips the schema check for the built-in catalogs, so this
    # test is what guarantees it.
    schema = (
        "classification" if path.name.endswith(".classification.json") else "catalog"
    )
    validate(schema, json.loads(path.read_bytes()), f"'{path}'")


def test_every_classification_file_loads() -> None:
    for language in available_languages():
        directory = BUILTIN_CATALOGS / language
        Catalog().add_dirs([directory], prevalidated=[directory])


def test_every_classification_file_passes_the_full_checks() -> None:
    # The scanner skips the schema, the registry checks of facts and the
    # checks of argument values merged with their classifications for the
    # built-in catalogs; this runs them all.
    for language in available_languages():
        Catalog().add_dirs([BUILTIN_CATALOGS / language])


@pytest.mark.parametrize(("language", "library"), sorted(COMPLETE))
def test_completeness(language: str, library: str) -> None:
    symbols = json.loads((BUILTIN_CATALOGS / language / f"{library}.json").read_bytes())
    classification = json.loads(
        (BUILTIN_CATALOGS / language / f"{library}.classification.json").read_bytes()
    )
    unclassified = []
    for module, entry in symbols["modules"].items():
        tables = {
            name: ValueTable.from_data(table)
            for name, table in classification.get("tables", {}).items()
        }
        rules = Rules.from_data(classification["modules"].get(module, {}), tables)
        unclassified += [
            f"{module}.{name}" for name in entry["symbols"] if not rules.resolve(name)
        ]
    assert unclassified == []


def _classifications(entry: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """The classifications of a module entry, with their rule names."""
    for part in ("symbols", "prefixes"):
        for name, rule in entry.get(part, {}).items():
            for one in rule if isinstance(rule, list) else [rule]:
                yield name, one
    if "default" in entry:
        yield "default", entry["default"]


def test_uses_whose_algorithm_another_site_gives_take_its_primitive() -> None:
    # The receiver or type argument that gives the algorithm also gives the
    # primitive; nothing derives it from the algorithm during a scan.
    selected = ("selected-by-receiver", "selected-by-type-argument")
    missing: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        data = json.loads(path.read_bytes())
        for module, entry in data["modules"].items():
            for name, c in _classifications(entry):
                algorithm = c.get("algorithm")
                if (
                    c.get("asset_type", "algorithm") == "algorithm"
                    and isinstance(algorithm, dict)
                    and algorithm["unknown"] in selected
                    and "primitive" not in c
                ):
                    missing.append(f"{language}/{path.name} {module} {name}")
    assert missing == []


def test_uses_name_the_variant_when_a_familys_variants_differ() -> None:
    # A family whose variants differ in basis or quantum safety (GOST) is
    # named by the variant the library uses; a family use would be any of
    # them.
    registry = default_registry()
    mixed = {
        a.id
        for a in registry.algorithms()
        if a.is_family
        and len(
            {
                (v.basis, v.quantum_safe)
                for v in registry.members(a.id)
                if not v.is_family
            }
        )
        > 1
    }
    named: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        data = json.loads(path.read_bytes())
        for module, entry in data["modules"].items():
            for name, c in _classifications(entry):
                algorithm = c.get("algorithm")
                ids = algorithm if isinstance(algorithm, list) else [algorithm]
                if mixed & {id for id in ids if isinstance(id, str)}:
                    named.append(f"{language}/{path.name} {module} {name}")
    assert named == []


def _rules(data: object) -> Iterator[dict[str, Any]]:
    """Every classification in a file, also in tables and argument values."""
    if isinstance(data, dict):
        if "primitive" in data or "algorithm" in data or "padding" in data:
            yield data
        for value in data.values():
            yield from _rules(value)
    elif isinstance(data, list):
        for value in data:
            yield from _rules(value)


def test_uses_of_known_algorithms_are_not_both_kdf_and_password_hash() -> None:
    # A password-based KDF is a password hash; only a use whose algorithm
    # is not known can be either (WebCrypto's deriveBits: HKDF or PBKDF2).
    both: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        for c in _rules(json.loads(path.read_bytes())):
            primitive = c.get("primitive")
            if (
                isinstance(primitive, list)
                and {"kdf", "password-hash"} <= set(primitive)
                and not isinstance(c.get("algorithm"), dict)
            ):
                both.append(f"{language}/{path.name} {c}")
    assert both == []


@pytest.mark.parametrize(
    ("module", "xof"), [("blake2b", "BLAKE2Xb"), ("blake2s", "BLAKE2Xs")]
)
def test_go_blake2_xofs_are_blake2x(module: str, xof: str) -> None:
    # blake2b.NewXOF and its XOF type are BLAKE2Xb, not BLAKE2b.
    path = BUILTIN_CATALOGS / "go" / "x-crypto.classification.json"
    symbols = json.loads(path.read_bytes())["modules"][f"golang.org/x/crypto/{module}"]
    wrong = [
        name
        for name, use in symbols["symbols"].items()
        if (name.startswith("XOF") or name in ("NewXOF", "OutputLengthUnknown"))
        and (use.get("algorithm"), use.get("primitive")) != (xof, "xof")
    ]
    assert wrong == []


def test_uses_with_a_mode_name_the_variant_with_that_mode() -> None:
    # AES with mode gcm is AES-GCM, as OpenSSL's EVP_aes_256_gcm names it.
    registry = default_registry()
    named: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        for c in _rules(json.loads(path.read_bytes())):
            algorithm, mode = c.get("algorithm"), c.get("mode")
            if (
                isinstance(algorithm, str)
                and algorithm in registry
                and isinstance(mode, str)
                and registry.mode_variant(algorithm, mode) is not None
            ):
                named.append(f"{language}/{path.name} {c}")
    assert named == []


def test_keys_of_symmetric_algorithms_are_secret_keys() -> None:
    # Only HKDF's input keying material (any secret, such as a shared
    # secret) and a secret-sharing scheme's secret stay a plain key.
    registry = default_registry()
    plain: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        for c in _rules(json.loads(path.read_bytes())):
            algorithm = c.get("algorithm")
            given = algorithm if isinstance(algorithm, list) else [algorithm]
            ids = [id for id in given if isinstance(id, str) and id in registry]
            if c.get("related_material") != "key" or len(ids) != len(given):
                continue
            algorithms = [registry.algorithm(id) for id in ids]
            if all(
                a.basis == {"symmetric"}
                and a.family != "HKDF"
                and "secret-sharing" not in a.primitives
                for a in algorithms
            ):
                plain.append(f"{language}/{path.name} {c}")
    assert plain == []


# Names of key-wrap algorithms: Bouncy Castle's wrap engines and their
# methods, OpenSSL's EVP_aes_128_wrap and DES3-WRAP, the JDK's DESedeWrap.
KEY_WRAP_NAME = re.compile(r"Wrap(Pad)?Engine|[-_]wrap([-_]pad)?$|wrap$", re.I)


def _named_uses(data: object) -> Iterator[tuple[str, dict[str, Any]]]:
    """The uses of every symbol, prefix and table string, with their names."""
    if isinstance(data, dict):
        for key, value in data.items():
            if key in ("symbols", "prefixes", "strings") and isinstance(value, dict):
                for name, uses in value.items():
                    for use in uses if isinstance(uses, list) else [uses]:
                        if isinstance(use, dict):
                            yield name, use
            yield from _named_uses(value)
    elif isinstance(data, list):
        for value in data:
            yield from _named_uses(value)


def test_key_wrap_algorithms_are_key_wrap() -> None:
    # A key-wrap algorithm is a key wrap, not the block cipher it is built
    # on (ARIAWrapEngine like AESWrapEngine). A general cipher used to wrap
    # a key (Cipher.wrap, WebCrypto's wrapKey with AES-GCM) keeps its own.
    wrong: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        for name, use in _named_uses(json.loads(path.read_bytes())):
            if KEY_WRAP_NAME.search(name.split(".")[0]) and (
                "primitive" in use or "algorithm" in use
            ):
                if use.get("primitive") != "key-wrap":
                    wrong.append(f"{language}/{path.name} {name}")
    assert wrong == []


def test_shipped_files_end_with_a_newline_and_indent_with_four_spaces() -> None:
    for _, path in catalog_files():
        text = path.read_text(encoding="utf-8")
        assert text == json.dumps(json.loads(text), indent=4, ensure_ascii=False) + "\n"


@pytest.mark.slow
def test_catalogs_load_quickly() -> None:
    start = time.perf_counter()
    for language in available_languages():
        directory = BUILTIN_CATALOGS / language
        Catalog().add_dirs([directory], prevalidated=[directory])
    # About 0.075 s for all six languages, 0.025 s each for the C/C++ and
    # Java catalogs and their classifications (classifications are built
    # when a scan first looks them up); the budget is 0.15 s.
    assert time.perf_counter() - start < 0.15


# Names of the PRF of TLS 1.0 and 1.1: CryptoAPI's CALG_TLS1PRF, CNG's
# TLS1_1_KDF.
OLD_TLS_PRF_NAME = re.compile(r"TLS1PRF|TLS1_[01]_KDF")


def test_tls_1_0_and_1_1_prfs_state_their_hash() -> None:
    # The PRF of TLS 1.0 and 1.1 always hashes with MD5 and SHA-1 together
    # (RFC 2246, section 5), so every use that names it states MD5-SHA1.
    wrong: list[str] = []
    for language, path in catalog_files():
        if not path.name.endswith(".classification.json"):
            continue
        data = json.loads(path.read_bytes())
        tables = [t.get("constants", {}) for t in data.get("tables", {}).values()]
        named = [*_named_uses(data), *(i for t in tables for i in t.items())]
        for name, use in named:
            if OLD_TLS_PRF_NAME.search(name) and use.get("hash") != "MD5-SHA1":
                wrong.append(f"{language}/{path.name} {name}")
    assert wrong == []


def test_parsed_and_serialized_keys_state_an_algorithm_or_unknown_reason() -> None:
    missing = []
    for language, path in catalog_files():
        if language not in {"go", "python", "cpp"} or not path.name.endswith(
            ".classification.json"
        ):
            continue
        for module, entry in json.loads(path.read_bytes())["modules"].items():
            for name, c in _classifications(entry):
                if (
                    c.get("related_material") in ("private-key", "public-key")
                    and c.get("operation") in ("parse", "serialize")
                    and not c.keys() & {"algorithm", "curve", "group"}
                ):
                    missing.append((module, name))
    assert missing == []


def test_signer_setup_is_configuration() -> None:
    for name, symbols in [
        (
            "go/x-crypto",
            {
                "NewCertSigner",
                "NewSignerFromKey",
                "NewSignerFromSigner",
                "NewSignerWithAlgorithms",
            },
        ),
        (
            "go/tink",
            {
                "NewSigner",
                "NewPrehashSigner",
                "NewGRPCSigner",
                "NewED25519Signer",
                "NewECDSASigner",
                "NewECDSASignerFromPrivateKey",
            },
        ),
        (
            "cpp/openssl",
            {
                "EVP_SignInit",
                "EVP_SignInit_ex",
                "EVP_DigestSignInit",
                "EVP_DigestSignInit_ex",
                "EVP_PKEY_sign_init",
                "EVP_PKEY_sign_init_ex",
                "EVP_PKEY_sign_init_ex2",
                "EVP_PKEY_sign_message_init",
                "PEM_SignInit",
            },
        ),
        ("cpp/libsodium", {"crypto_sign_init", "crypto_sign_ed25519ph_init"}),
        ("cpp/security", {"SecSignTransformCreate"}),
        ("swift/security", {"SecSignTransformCreate"}),
        (
            "java/jdk",
            {
                "Signature.initSign",
                "Signature.engineInitSign",
                "SignatureSpi.engineInitSign",
            },
        ),
        (
            "java/bouncycastle",
            {
                "JcaContentSignerBuilder.build",
                "BcContentSignerBuilder.build",
                "MLDSAEngine.initSign",
            },
        ),
        ("javascript/node", {"createSign"}),
    ]:
        data = json.loads(
            (BUILTIN_CATALOGS / f"{name}.classification.json").read_bytes()
        )
        found = set()
        for entry in data["modules"].values():
            for symbol, rule in _classifications(entry):
                if symbol in symbols:
                    assert rule.get("operation") == "configure", symbol
                    found.add(symbol)
        assert found == symbols
