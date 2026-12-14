from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


CIPHERS = "cryptography.hazmat.primitives.ciphers"
RSA = "cryptography.hazmat.primitives.asymmetric.rsa"
AEAD = "cryptography.hazmat.primitives.ciphers.aead"
CONTEXT = ref(CIPHERS, "CipherContext")
KEY = ref(RSA, "RSAPrivateKey")
TYPED: dict[str, Any] = {
    "library": "lib",
    "version": 3,
    "modules": {
        CIPHERS: {
            "version": "1",
            "symbols": [
                "Cipher",
                "Cipher.encryptor",
                "CipherContext",
                "CipherContext.update",
            ],
            "types": {"Cipher": [], "CipherContext": []},
            "returns": {"Cipher.encryptor": [CONTEXT]},
        },
        f"{CIPHERS}.algorithms": {
            "version": "1",
            "symbols": ["AES"],
            "types": {"AES": []},
        },
        f"{CIPHERS}.modes": {
            "version": "1",
            "symbols": ["GCM"],
            "types": {"GCM": []},
        },
        AEAD: {
            "version": "1",
            "symbols": ["AESGCM", "AESGCM.generate_key"],
            "types": {"AESGCM": []},
        },
        RSA: {
            "version": "1",
            "symbols": [
                "RSAPrivateKey",
                "RSAPrivateKey.sign",
                "RSAPublicKey",
                "generate_private_key",
                "load",
                "pair",
            ],
            "types": {"RSAPrivateKey": [], "RSAPublicKey": []},
            "returns": {"generate_private_key": [KEY], "pair": [KEY, KEY]},
        },
        "ssl": {
            "version": "1",
            "symbols": [
                "CERT_NONE",
                "SSLContext",
                "SSLContext.verify_mode",
                "TLSVersion",
                "TLSVersion.TLSv1",
                "VerifyMode",
                "create_default_context",
            ],
            "types": {"SSLContext": [], "TLSVersion": [], "VerifyMode": []},
            "returns": {"create_default_context": [ref("ssl", "SSLContext")]},
            "fields": {
                "CERT_NONE": ref("ssl", "VerifyMode"),
                "SSLContext.verify_mode": ref("ssl", "VerifyMode"),
                "SSLContext.options": ref("ssl", "Options"),
                "TLSVersion.TLSv1": ref("ssl", "TLSVersion"),
            },
        },
    },
}
IMPORTS = (
    "import ssl\n"
    "import typing\n"
    "from typing import Optional, Union, cast\n"
    f"from {CIPHERS} import Cipher, algorithms, modes\n"
    f"from {AEAD} import AESGCM\n"
    "from cryptography.hazmat.primitives.ciphers import aead\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
)


def sites(tmp_path: Path, code: str) -> list[tuple[str, str]]:
    source = tmp_path / "main.py"
    source.write_text(IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [(site.text, site.target.name) for site in result.sites]


def test_construction_and_chain(tmp_path: Path) -> None:
    code = "Cipher(algorithms.AES(k), modes.GCM(iv)).encryptor().update(d)\n"
    assert sites(tmp_path, code) == [
        ("Cipher", "Cipher"),
        ("algorithms.AES", "AES"),
        ("modes.GCM", "GCM"),
        ("Cipher(algorithms.AES(k), modes.GCM(iv)).encryptor", "Cipher.encryptor"),
        (
            "Cipher(algorithms.AES(k), modes.GCM(iv)).encryptor().update",
            "CipherContext.update",
        ),
    ]


def test_catalog_returns(tmp_path: Path) -> None:
    code = "k = rsa.generate_private_key(65537, 2048)\nk.sign(d, p, h)\n"
    assert sites(tmp_path, code) == [
        ("rsa.generate_private_key", "generate_private_key"),
        ("k.sign", "RSAPrivateKey.sign"),
    ]


def test_tuple_results_are_unknown(tmp_path: Path) -> None:
    code = "a, b = rsa.pair()\na.sign()\nc = rsa.pair()\nc.sign()\n"
    assert sites(tmp_path, code) == [("rsa.pair", "pair"), ("rsa.pair", "pair")]


def test_static_member_on_type(tmp_path: Path) -> None:
    # A class that only qualifies a member it names, called or not, is not a
    # use of the class; read as a value or for another attribute, it is.
    code = (
        "AESGCM.generate_key(256)\n"
        "aead.AESGCM.generate_key(256)\n"
        "f = AESGCM.generate_key\n"
        "AESGCM(AESGCM.generate_key(128))\n"
        "AESGCM.__name__\n"
    )
    assert sites(tmp_path, code) == [
        ("AESGCM.generate_key", "AESGCM.generate_key"),
        ("aead.AESGCM.generate_key", "AESGCM.generate_key"),
        ("AESGCM.generate_key", "AESGCM.generate_key"),
        ("AESGCM", "AESGCM"),
        ("AESGCM.generate_key", "AESGCM.generate_key"),
        ("AESGCM", "AESGCM"),
    ]


def test_field_write_and_constant(tmp_path: Path) -> None:
    code = (
        "ctx = ssl.create_default_context()\n"
        "ctx.verify_mode = ssl.CERT_NONE\n"
        "ctx.options |= 4\n"
        "ctx.verify_mode.name\n"
    )
    assert sites(tmp_path, code) == [
        ("ssl.create_default_context", "create_default_context"),
        ("ssl.CERT_NONE", "CERT_NONE"),
        ("ctx.verify_mode", "SSLContext.verify_mode"),
        ("ctx.verify_mode", "SSLContext.verify_mode"),
    ]


def test_constants_are_values_not_aliases(tmp_path: Path) -> None:
    code = "mode = ssl.CERT_NONE\nmode\nverify = mode\n"
    assert sites(tmp_path, code) == [("ssl.CERT_NONE", "CERT_NONE")]


def test_enum_member(tmp_path: Path) -> None:
    # The class only qualifies the member, so only the member is a use.
    code = "v = ssl.TLSVersion.TLSv1\nssl.TLSVersion.TLSv1.name\nssl.TLSVersion\n"
    assert sites(tmp_path, code) == [
        ("ssl.TLSVersion.TLSv1", "TLSVersion.TLSv1"),
        ("ssl.TLSVersion.TLSv1", "TLSVersion.TLSv1"),
        ("ssl.TLSVersion", "TLSVersion"),
    ]


def test_parameter_annotations(tmp_path: Path) -> None:
    code = (
        "def f(k: rsa.RSAPrivateKey, j: 'rsa.RSAPrivateKey' = None) -> None:\n"
        "    k.sign()\n"
        "    j.sign()\n"
    )
    assert sites(tmp_path, code) == [
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("k.sign", "RSAPrivateKey.sign"),
        ("j.sign", "RSAPrivateKey.sign"),
    ]


def test_optional_and_union_none(tmp_path: Path) -> None:
    code = (
        "def f(\n"
        "    a: Optional[rsa.RSAPrivateKey],\n"
        "    b: rsa.RSAPrivateKey | None,\n"
        "    c: Union[None, rsa.RSAPrivateKey],\n"
        "    d: typing.Optional[rsa.RSAPrivateKey],\n"
        "    e: rsa.RSAPrivateKey | rsa.RSAPublicKey,\n"
        "    f: Union[rsa.RSAPrivateKey, rsa.RSAPublicKey],\n"
        "    g: typing.Final[rsa.RSAPrivateKey],\n"
        "):\n"
        "    a.sign(); b.sign(); c.sign(); d.sign(); e.sign(); f.sign(); g.sign()\n"
    )
    found = sites(tmp_path, code)
    assert found.count(("rsa.RSAPrivateKey", "RSAPrivateKey")) == 7
    assert found.count(("rsa.RSAPublicKey", "RSAPublicKey")) == 2
    assert [s for s in found if s[1] == "RSAPrivateKey.sign"] == [
        ("a.sign", "RSAPrivateKey.sign"),
        ("b.sign", "RSAPrivateKey.sign"),
        ("c.sign", "RSAPrivateKey.sign"),
        ("d.sign", "RSAPrivateKey.sign"),
        ("g.sign", "RSAPrivateKey.sign"),
    ]


def test_string_annotations(tmp_path: Path) -> None:
    code = (
        'def f(k: "rsa.RSAPrivateKey", l: typing.Literal["rsa.RSAPrivateKey"]):\n'
        "    k.sign()\n"
        "x: '''Optional[\n"
        "    rsa.RSAPrivateKey]''' = y\n"
        "x.sign()\n"
    )
    source = tmp_path / "main.py"
    source.write_text(IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    first = IMPORTS.count("\n") + 1
    assert [
        (s.text, s.location.start_line - first, s.location.start_column)
        for s in result.sites
    ] == [
        ("rsa.RSAPrivateKey", 0, 11),
        ("rsa.RSAPrivateKey", 3, 5),
        ("x.sign", 4, 1),
        # Function bodies are walked after the module.
        ("k.sign", 1, 5),
    ]


def test_variable_annotation_wins(tmp_path: Path) -> None:
    code = "k: rsa.RSAPrivateKey = rsa.load()\nk.sign()\n"
    assert sites(tmp_path, code) == [
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("rsa.load", "load"),
        ("k.sign", "RSAPrivateKey.sign"),
    ]


def test_cast(tmp_path: Path) -> None:
    code = (
        "cast(rsa.RSAPrivateKey, x).sign()\n"
        "typing.cast('rsa.RSAPrivateKey', x).sign()\n"
        "cast(Optional[rsa.RSAPrivateKey], x).sign()\n"
    )
    assert sites(tmp_path, code) == [
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("cast(rsa.RSAPrivateKey, x).sign", "RSAPrivateKey.sign"),
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("typing.cast('rsa.RSAPrivateKey', x).sign", "RSAPrivateKey.sign"),
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("cast(Optional[rsa.RSAPrivateKey], x).sign", "RSAPrivateKey.sign"),
    ]


def test_return_annotation_of_local_function(tmp_path: Path) -> None:
    code = (
        "def mk() -> Cipher:\n"
        "    ...\n"
        "mk().encryptor()\n"
        "async def amk() -> Cipher:\n"
        "    ...\n"
        "async def g():\n"
        "    (await amk()).encryptor()\n"
        "    amk().encryptor()\n"
    )
    assert sites(tmp_path, code) == [
        ("Cipher", "Cipher"),
        ("mk().encryptor", "Cipher.encryptor"),
        ("Cipher", "Cipher"),
        ("(await amk()).encryptor", "Cipher.encryptor"),
    ]


def test_conditional_and_boolean_values(tmp_path: Path) -> None:
    code = (
        "k = rsa.generate_private_key() if c else rsa.generate_private_key()\n"
        "k.sign()\n"
        "j = x or rsa.generate_private_key()\n"
        "j.sign()\n"
        "i = rsa.generate_private_key() or rsa.generate_private_key()\n"
        "i.sign()\n"
    )
    assert sites(tmp_path, code) == [
        ("rsa.generate_private_key", "generate_private_key"),
        ("rsa.generate_private_key", "generate_private_key"),
        ("k.sign", "RSAPrivateKey.sign"),
        ("rsa.generate_private_key", "generate_private_key"),
        ("rsa.generate_private_key", "generate_private_key"),
        ("rsa.generate_private_key", "generate_private_key"),
        ("i.sign", "RSAPrivateKey.sign"),
    ]


def test_unknown_receiver_is_not_reported(tmp_path: Path) -> None:
    code = "def f(x):\n    x.sign()\n    x.encryptor()\n"
    assert sites(tmp_path, code) == []


def test_type_references(tmp_path: Path) -> None:
    code = (
        "class K(rsa.RSAPrivateKey):\n"
        "    pass\n"
        "isinstance(x, rsa.RSAPrivateKey)\n"
        "def f(c: list[Cipher] = Cipher(a, b)) -> dict[str, rsa.RSAPublicKey]:\n"
        "    pass\n"
        "type Key = rsa.RSAPrivateKey\n"
    )
    assert sites(tmp_path, code) == [
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
        ("Cipher", "Cipher"),
        ("Cipher", "Cipher"),
        ("rsa.RSAPublicKey", "RSAPublicKey"),
        ("rsa.RSAPrivateKey", "RSAPrivateKey"),
    ]


def test_results_of_unannotated_functions(tmp_path: Path) -> None:
    code = (
        "def mk(k):\n"
        "    if not k:\n"
        "        raise ValueError()\n"
        "    return Cipher(algorithms.AES(k), modes.GCM(iv))\n"
        "def two(k):\n"
        "    if k:\n"
        "        return Cipher(k)\n"
        "    return rsa.generate_private_key()\n"
        "def maybe(k):\n"
        "    if k:\n"
        "        return Cipher(k)\n"
        "def loop(k):\n"
        "    return loop(k)\n"
        "def gen(k):\n"
        "    yield Cipher(k)\n"
        "    return Cipher(k)\n"
        "async def coroutine(k):\n"
        "    return Cipher(k)\n"
        "async def g():\n"
        "    mk(k).encryptor()\n"
        "    two(k).encryptor()\n"
        "    maybe(k).encryptor()\n"
        "    loop(k).encryptor()\n"
        "    gen(k).encryptor()\n"
        "    (await coroutine(k)).encryptor()\n"
        "mk(k).encryptor()\n"
    )
    # Only function bodies, which run after the code around the functions,
    # use inferred results.
    assert [s for s in sites(tmp_path, code) if s[1] == "Cipher.encryptor"] == [
        ("mk(k).encryptor", "Cipher.encryptor"),
        ("(await coroutine(k)).encryptor", "Cipher.encryptor"),
    ]


def test_results_of_unannotated_methods(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def make(self):\n"
        "        return self.key\n"
        "    def __init__(self):\n"
        "        self.key = rsa.generate_private_key()\n"
        "    def run(self):\n"
        "        self.make().sign()\n"
        "A().make().sign()\n"
    )
    # The module's code runs before the fields' types are known.
    assert [s for s in sites(tmp_path, code) if s[1] == "RSAPrivateKey.sign"] == [
        ("self.make().sign", "RSAPrivateKey.sign"),
    ]


def test_inference_records_nothing(tmp_path: Path) -> None:
    code = (
        "def mk(k):\n"
        "    return rsa.generate_private_key()\n"
        "def use():\n"
        "    mk(1).sign()\n"
        "    mk(2).sign()\n"
    )
    assert sites(tmp_path, code) == [
        ("rsa.generate_private_key", "generate_private_key"),
        ("mk(1).sign", "RSAPrivateKey.sign"),
        ("mk(2).sign", "RSAPrivateKey.sign"),
    ]


def test_functions_bound_on_two_paths_are_unknown(tmp_path: Path) -> None:
    code = (
        "def a():\n"
        "    return Cipher(k)\n"
        "def b():\n"
        "    return rsa.generate_private_key()\n"
        "f = a if c else b\n"
        "if c:\n"
        "    g = a\n"
        "else:\n"
        "    g = b\n"
        "def use():\n"
        "    f().encryptor()\n"
        "    g().encryptor()\n"
        "    a().encryptor()\n"
    )
    assert [s for s in sites(tmp_path, code) if s[1] == "Cipher.encryptor"] == [
        ("a().encryptor", "Cipher.encryptor")
    ]
