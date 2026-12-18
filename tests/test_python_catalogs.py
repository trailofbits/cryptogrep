"""The built-in Python catalogs, loaded together as a scan loads them."""

import json
from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.model import Symbol

PYTHON = Path(__file__).parent.parent / "src" / "cryptogrep" / "catalogs" / "python"
CATALOGS = sorted(
    p for p in PYTHON.glob("*.json") if not p.name.endswith(".classification.json")
)
PRIMITIVES = "cryptography.hazmat.primitives"


def python_catalog() -> Catalog:
    catalog = Catalog()
    for path in CATALOGS:
        catalog.add_symbols_file(path)
    return catalog


def symbol(name: str, module: str) -> Symbol:
    return Symbol(name, frozenset({module}))


def names(types: tuple[Symbol | None, ...]) -> list[tuple[str, str] | None]:
    """Result types as (name, module): the module that lists the type is one
    of the type's modules, which include the modules that re-export it."""
    return [None if t is None else (t.name, min(t.modules, key=len)) for t in types]


def references(entry: dict[str, Any]) -> list[dict[str, str]]:
    """Every type reference in a module: bases, results and field types."""
    found = [ref for bases in entry.get("types", {}).values() for ref in bases]
    found += [r for results in entry.get("returns", {}).values() for r in results if r]
    found += [t for t in entry.get("fields", {}).values() if t is not None]
    return found


def test_the_python_catalogs_are_built() -> None:
    assert [p.stem for p in CATALOGS] == [
        "bcrypt",
        "cryptography",
        "hashlib",
        "hmac",
        "secrets",
        "ssl",
    ]


def test_references_into_python_catalogs_name_declared_types() -> None:
    modules: dict[str, dict[str, Any]] = {}
    for path in CATALOGS:
        modules |= json.loads(path.read_text(encoding="utf-8"))["modules"]
    dangling = {
        (module, ref["module"], ref["name"])
        for module, entry in modules.items()
        for ref in references(entry)
        if ref["module"] in modules
        and ref["name"] not in modules[ref["module"]].get("types", {})
    }
    assert dangling == set()


def test_hashlib_and_hmac() -> None:
    catalog = python_catalog()
    hash_type = symbol("HASH", "_hashlib")
    assert catalog.returns(symbol("sha256", "hashlib")) == (hash_type,)
    assert catalog.declares(symbol("HASH.hexdigest", "_hashlib"))
    assert catalog.returns(symbol("new", "hmac")) == (symbol("HMAC", "hmac"),)
    assert catalog.parameters(symbol("new", "hmac")) == ("key", "msg", "digestmod")
    assert catalog.declares(symbol("blake2b", "hashlib"))


def test_ssl() -> None:
    catalog = python_catalog()
    context = symbol("SSLContext", "ssl")
    assert catalog.returns(symbol("create_default_context", "ssl")) == (context,)
    for member in ("wrap_socket", "set_ciphers", "load_verify_locations"):
        assert catalog.declares(symbol(f"SSLContext.{member}", "ssl")), member
    for field in ("verify_mode", "check_hostname", "minimum_version", "options"):
        assert catalog.declares(symbol(f"SSLContext.{field}", "ssl")), field
    assert catalog.field_type(symbol("CERT_NONE", "ssl")) == symbol("VerifyMode", "ssl")
    assert catalog.declares(symbol("_create_unverified_context", "ssl"))
    assert catalog.declares(symbol("TLSVersion.TLSv1", "ssl"))


def test_secrets() -> None:
    catalog = python_catalog()
    assert catalog.declares(symbol("compare_digest", "secrets"))
    assert catalog.declares(symbol("SystemRandom.randbytes", "secrets"))
    assert catalog.declares(symbol("token_bytes", "secrets"))


def test_cryptography() -> None:
    catalog = python_catalog()
    ciphers = f"{PRIMITIVES}.ciphers"
    rsa = f"{PRIMITIVES}.asymmetric.rsa"
    assert names(catalog.returns(symbol("Cipher.encryptor", ciphers))) == [
        ("CipherContext", ciphers)
    ]
    assert names(catalog.returns(symbol("generate_private_key", rsa))) == [
        ("RSAPrivateKey", rsa)
    ]
    assert catalog.parameters(symbol("generate_private_key", rsa)) == (
        "public_exponent",
        "key_size",
        "backend",
    )
    for name, module in [
        ("AESGCM.encrypt", f"{ciphers}.aead"),
        ("Hash.update", f"{PRIMITIVES}.hashes"),
        ("Fernet.encrypt", "cryptography.fernet"),
        ("PBKDF2HMAC.derive", f"{PRIMITIVES}.kdf.pbkdf2"),
    ]:
        assert catalog.declares(symbol(name, module)), name
    loaded = catalog.returns(symbol("load_pem_x509_certificate", "cryptography.x509"))
    assert names(loaded) == [("Certificate", "cryptography.x509")]
    # A module that re-exports names from another lists them, under both.
    assert catalog.declares(symbol("Cipher", f"{ciphers}.base"))


def test_private_modules_are_not_catalog_modules() -> None:
    modules = json.loads((PYTHON / "cryptography.json").read_text())["modules"]
    assert not [module for module in modules if "._rust" in module]


def test_bcrypt() -> None:
    catalog = python_catalog()
    for name in ("gensalt", "hashpw", "checkpw", "kdf"):
        assert catalog.declares(symbol(name, "bcrypt")), name


def test_no_type_used_with_with_returns_another_object() -> None:
    # `with x as y` binds y to x: no catalog type's `__enter__` returns
    # anything else, as the catalogs list no `__enter__`.
    for path in CATALOGS:
        for entry in json.loads(path.read_text())["modules"].values():
            assert not [s for s in entry["symbols"] if s.endswith("__enter__")]
