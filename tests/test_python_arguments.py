"""Argument values and receivers that the Python plugin captures on usage sites."""

from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import (
    Argument,
    Literal,
    LocalOrigin,
    SiteValue,
    SourceFile,
    UsageSite,
)


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


RSA = "rsa"
CATALOG: dict[str, Any] = {
    "library": "lib",
    "version": 3,
    "modules": {
        "hashlib": {
            "version": "1",
            "symbols": ["HASH", "HASH.update", "new", "sha256"],
            "types": {"HASH": []},
            "returns": {
                "new": [ref("hashlib", "HASH")],
                "sha256": [ref("hashlib", "HASH")],
            },
            "parameters": {"new": ["name", "data", "usedforsecurity"]},
        },
        "hmac": {
            "version": "1",
            "symbols": ["new"],
            "parameters": {"new": ["key", "msg", "digestmod"]},
        },
        "rsa": {
            "version": "1",
            "symbols": ["RSAPrivateKey", "RSAPrivateKey.sign", "generate_private_key"],
            "types": {"RSAPrivateKey": []},
            "returns": {"generate_private_key": [ref("rsa", "RSAPrivateKey")]},
            "parameters": {
                "generate_private_key": ["public_exponent", "key_size", "backend"],
                "RSAPrivateKey.sign": ["data", "padding", "algorithm"],
            },
        },
        "ciphers": {
            "version": "1",
            "symbols": [
                "AES",
                "AESGCM",
                "Cipher",
                "Cipher.encryptor",
                "CipherContext",
                "CipherContext.update",
                "GCM",
                "MODE_GCM",
                "new",
                "Gcm",
                "Gcm.encrypt",
            ],
            "types": {
                "AES": [],
                "AESGCM": [],
                "Cipher": [],
                "CipherContext": [],
                "GCM": [],
                "Gcm": [],
            },
            "returns": {"Cipher.encryptor": [ref("ciphers", "CipherContext")]},
            "fields": {"MODE_GCM": ref("ciphers", "Mode")},
            "parameters": {
                "AESGCM": ["key"],
                "Cipher": ["algorithm", "mode", "backend"],
            },
            "argument_returns": {
                "new": {
                    "argument": 2,
                    "strings": {"gcm": [ref("ciphers", "Gcm")]},
                    "constants": {"MODE_GCM": [ref("ciphers", "Gcm")]},
                }
            },
        },
    },
}
IMPORTS = "import ciphers\nimport hashlib\nimport hmac\nimport rsa\n"


def scan(tmp_path: Path, code: str) -> list[UsageSite]:
    source = tmp_path / "main.py"
    source.write_text(IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(CATALOG, "test")
    plugin = load_plugin("python")
    return plugin.scan_file(SourceFile(source, LocalOrigin()), catalog).sites


def arguments(
    tmp_path: Path, code: str
) -> list[tuple[str, tuple[Argument | None, ...]]]:
    return [(site.text, site.arguments) for site in scan(tmp_path, code)]


def lit(value: str | int) -> Literal:
    return Literal(value)


@pytest.mark.parametrize(
    "argument, value",
    [
        ('"md5"', lit("md5")),
        ("'sha' '256'", lit("sha256")),
        ('r"a\\x"', lit("a\\x")),
        ('u"x"', lit("x")),
        ('"\\x41\\u00e9\\101\\n"', lit("Aé" + "A\n")),
        ('"""md5"""', lit("md5")),
        ('f"x{y}"', None),
        ('"a" f"{y}"', None),
        ('b"x"', None),
        ('"\\N{DASH}"', None),
        (f'"{"x" * 300}"', None),
        ("2048", lit(2048)),
        ("0x800", lit(2048)),
        ("0o4000", lit(2048)),
        ("0b1", lit(1)),
        ("1_024", lit(1024)),
        ("-1", None),
        ("True", None),
        ("1.5", None),
        ("2j", None),
        ("(2048)", lit(2048)),
    ],
)
def test_literals(tmp_path: Path, argument: str, value: Literal | None) -> None:
    code = f"hashlib.new({argument})\n"
    expected = (value,) if value is not None else ()
    assert arguments(tmp_path, code) == [("hashlib.new", expected)]


def test_keyword_arguments_count_as_their_position(tmp_path: Path) -> None:
    code = (
        'hmac.new(k, digestmod="sha256")\n'
        "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "rsa.generate_private_key(key_size=1024, unknown=1)\n"
        'hashlib.new(*names, "x")\n'
        "rsa.generate_private_key(*a, key_size=2048)\n"
        "rsa.generate_private_key(**kw)\n"
    )
    assert arguments(tmp_path, code) == [
        ("hmac.new", (None, None, lit("sha256"))),
        ("rsa.generate_private_key", (lit(65537), lit(1024))),
        ("rsa.generate_private_key", (None, lit(1024))),
        ("hashlib.new", ()),
        ("rsa.generate_private_key", (None, lit(2048))),
        ("rsa.generate_private_key", ()),
    ]


def test_methods_and_constructions(tmp_path: Path) -> None:
    code = (
        "k = rsa.generate_private_key(65537, 2048)\n"
        "k.sign(d, padding=p, algorithm=hashlib.sha256())\n"
        "ciphers.AESGCM(key=b'k' * 16)\n"
        "ciphers.Cipher(mode=ciphers.GCM(iv), algorithm=ciphers.AES(key))\n"
    )
    sites = scan(tmp_path, code)
    assert [(s.text, s.arguments) for s in sites] == [
        ("rsa.generate_private_key", (lit(65537), lit(2048))),
        ("k.sign", (None, None, SiteValue(2))),
        ("hashlib.sha256", ()),
        ("ciphers.AESGCM", ()),
        ("ciphers.Cipher", (SiteValue(6), SiteValue(5))),
        ("ciphers.GCM", ()),
        ("ciphers.AES", ()),
    ]


def test_site_values(tmp_path: Path) -> None:
    code = (
        "hmac.new(k, m, hashlib.sha256)\n"
        "sha = hashlib.sha256\n"
        "hmac.new(k, m, sha)\n"
        "hmac.new(k, m, digestmod=hashlib.sha256())\n"
    )
    sites = scan(tmp_path, code)
    assert [s.text for s in sites] == [
        "hmac.new",
        "hashlib.sha256",
        "hashlib.sha256",
        "hmac.new",
        "sha",
        "hmac.new",
        "hashlib.sha256",
    ]
    assert [s.arguments for s in sites if s.text == "hmac.new"] == [
        (None, None, SiteValue(1)),
        (None, None, SiteValue(4)),
        (None, None, SiteValue(6)),
    ]


def test_receivers(tmp_path: Path) -> None:
    code = (
        "c = ciphers.Cipher(ciphers.AES(k), ciphers.GCM(iv))\n"
        "e = c.encryptor()\n"
        "e.update(d)\n"
        "ciphers.Cipher(a, b).encryptor().update(d)\n"
    )
    sites = scan(tmp_path, code)
    assert [(s.text, s.receiver) for s in sites] == [
        ("ciphers.Cipher", None),
        ("ciphers.AES", None),
        ("ciphers.GCM", None),
        ("c.encryptor", SiteValue(0)),
        ("e.update", SiteValue(3)),
        ("ciphers.Cipher", None),
        ("ciphers.Cipher(a, b).encryptor", SiteValue(5)),
        ("ciphers.Cipher(a, b).encryptor().update", SiteValue(6)),
    ]


def test_known_values_follow_control_flow(tmp_path: Path) -> None:
    code = (
        "BITS = 1024\n"
        "TWICE = 1\n"
        "TWICE = 2\n"
        "def f():\n"
        "    rsa.generate_private_key(65537, BITS)\n"
        "    rsa.generate_private_key(65537, TWICE)\n"
        "    b = 2048\n"
        "    if c:\n"
        "        b = 4096\n"
        "    rsa.generate_private_key(65537, b)\n"
        "    d = 2048\n"
        "    if c:\n"
        "        d = 2048\n"
        "    rsa.generate_private_key(65537, d)\n"
        "    l = 1024\n"
        "    for x in y:\n"
        "        rsa.generate_private_key(65537, l)\n"
        "        l = 2048\n"
        "    e = 1024\n"
        "    try:\n"
        "        e = 2048\n"
        "    except E:\n"
        "        rsa.generate_private_key(65537, e)\n"
        "    [rsa.generate_private_key(65537, e) for e in y]\n"
        "    e += 1\n"
        "    rsa.generate_private_key(65537, e)\n"
    )
    assert [a for _, a in arguments(tmp_path, code)] == [
        (lit(65537), lit(1024)),
        (lit(65537),),
        (lit(65537),),
        (lit(65537), lit(2048)),
        (lit(65537),),
        (lit(65537),),
        (lit(65537),),
        (lit(65537),),
    ]


def test_except_entry_sees_values_a_nested_try_bound(tmp_path: Path) -> None:
    code = (
        "size = 1024\n"
        "try:\n"
        "    try:\n"
        "        size = 4096\n"
        "    except ValueError:\n"
        "        pass\n"
        "    risky()\n"
        "except E:\n"
        "    rsa.generate_private_key(65537, size)\n"
    )
    assert [a for _, a in arguments(tmp_path, code)] == [(lit(65537),)]


def test_argument_values_select_result_types(tmp_path: Path) -> None:
    code = (
        'ciphers.new(k, "gcm").encrypt(d)\n'
        "ciphers.new(k, ciphers.MODE_GCM).encrypt(d)\n"
        "ciphers.new(k, mode=ciphers.MODE_GCM).encrypt(d)\n"
        'ciphers.new(k, "cbc").encrypt(d)\n'
    )
    assert [s.text for s in scan(tmp_path, code) if s.target.name == "Gcm.encrypt"] == [
        'ciphers.new(k, "gcm").encrypt',
        "ciphers.new(k, ciphers.MODE_GCM).encrypt",
    ]
