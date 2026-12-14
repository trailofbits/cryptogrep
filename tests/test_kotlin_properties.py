import copy
from pathlib import Path
from typing import Any

import pytest
from java_catalog import JCA, ref
from kotlin_catalog import JCA_IMPORTS, in_function, names, scanned_sites

from cryptogrep.languages.kotlin.properties import getter_names, property_name
from cryptogrep.model import Literal, SiteValue

GETTERS = [
    ("getIV", "iv"),
    ("getBlockSize", "blockSize"),
    ("getURL", "url"),
    ("getURLConnection", "urlConnection"),
    ("getX509Certificate", "x509Certificate"),
    ("getPublic", "public"),
    ("getA", "a"),
    ("isStrongBoxBacked", "isStrongBoxBacked"),
]


@pytest.mark.parametrize(("method", "name"), GETTERS)
def test_property_name(method: str, name: str) -> None:
    assert property_name(method) == name


@pytest.mark.parametrize("method", ["getaway", "get", "is", "island", "set", "size"])
def test_methods_that_are_not_getters(method: str) -> None:
    assert property_name(method) is None


@pytest.mark.parametrize(("method", "name"), GETTERS)
def test_getter_names_round_trip(method: str, name: str) -> None:
    assert method in getter_names(name)
    assert all(property_name(getter) == name for getter in getter_names(name))


def builder_catalog() -> dict[str, Any]:
    """The test catalog with a type `x.Builder` with getters and setters."""
    data = copy.deepcopy(JCA)
    data["modules"]["x"] = {
        "version": "1",
        "symbols": [
            "Builder",
            "Builder.getKeySize",
            "Builder.setKeySize",
            "Builder.setDigests",
            "Builder.isStrict",
            "Builder.setStrict",
            "Builder.p",
            "Builder.getP",
            "Builder.getUrl",
            "Builder.getURL",
        ],
        "types": {"Builder": []},
        "returns": {"Builder.getKeySize": [ref("java.lang", "int")]},
        "fields": {"Builder.p": ref("java.lang", "int")},
    }
    return data


def builder_sites(tmp_path: Path, body: str) -> list[tuple[str, str]]:
    code = in_function(f"val b: Builder = make()\n{body}", "import x.Builder")
    sites = scanned_sites(tmp_path, code, builder_catalog())
    return [(s.text, s.target.name) for s in sites[1:]]


def test_property_read_calls_getter(tmp_path: Path) -> None:
    body = 'val c = Cipher.getInstance("AES")\nc.iv\nc.blockSize'
    sites = scanned_sites(tmp_path, in_function(body))
    assert [(s.text, s.target.name, s.receiver, s.arguments) for s in sites] == [
        ("Cipher.getInstance", "Cipher.getInstance", None, (Literal("AES"),)),
        ("c.iv", "Cipher.getIV", SiteValue(0), ()),
        ("c.blockSize", "Cipher.getBlockSize", SiteValue(0), ()),
    ]


def test_property_chain(tmp_path: Path) -> None:
    body = 'KeyPairGenerator.getInstance("RSA").generateKeyPair().public.encoded'
    assert names(tmp_path, body) == [
        "KeyPairGenerator.getInstance",
        "KeyPairGenerator.generateKeyPair",
        "KeyPair.getPublic",
        "Key.getEncoded",
    ]


def test_soft_keyword_names(tmp_path: Path) -> None:
    body = "fun g(c: Cipher, kp: KeyPair) { c.init(1, k); kp.public }"
    assert names(tmp_path, body) == [
        "Cipher",
        "KeyPair",
        "Cipher.init",
        "KeyPair.getPublic",
    ]


def test_field_wins_over_getter(tmp_path: Path) -> None:
    assert builder_sites(tmp_path, "b.p") == [("b.p", "Builder.p")]


def test_ambiguous_getters_are_not_reported(tmp_path: Path) -> None:
    assert builder_sites(tmp_path, "b.url") == []


def test_boolean_getter(tmp_path: Path) -> None:
    assert builder_sites(tmp_path, "b.isStrict") == [("b.isStrict", "Builder.isStrict")]


def test_setter_assignment(tmp_path: Path) -> None:
    assert builder_sites(tmp_path, "b.keySize = 256\nb.isStrict = true") == [
        ("b.keySize", "Builder.setKeySize"),
        ("b.isStrict", "Builder.setStrict"),
    ]


def test_builder_setter_without_getter_is_not_a_property(tmp_path: Path) -> None:
    assert builder_sites(tmp_path, "b.digests = arrayOf()") == []


def test_getter_of_an_unknown_value_is_not_reported(tmp_path: Path) -> None:
    assert names(tmp_path, "o.iv\no.blockSize = 3") == []


def test_getter_in_a_subclass_of_a_catalog_class(tmp_path: Path) -> None:
    code = f"{JCA_IMPORTS}\nabstract class C : Key {{\n  fun f() = encoded\n}}\n"
    assert [s.target.name for s in scanned_sites(tmp_path, code)] == [
        "Key",
        "Key.getEncoded",
    ]
