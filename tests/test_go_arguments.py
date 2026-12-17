"""Argument values and receivers that the Go plugin captures on usage sites."""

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


CATALOG: dict[str, Any] = {
    "library": "crypto",
    "version": 3,
    "modules": {
        "crypto": {
            "version": "go1",
            "symbols": ["Hash", "Hash.New", "SHA1", "SHA256"],
            "types": {"Hash": []},
            "returns": {"Hash.New": [ref("hash", "Hash")]},
            "fields": {"SHA1": ref("crypto", "Hash"), "SHA256": ref("crypto", "Hash")},
        },
        "crypto/aes": {
            "version": "go1",
            "symbols": ["NewCipher"],
            "returns": {"NewCipher": [ref("crypto/cipher", "Block"), None]},
        },
        "crypto/des": {
            "version": "go1",
            "symbols": ["NewCipher"],
            "returns": {"NewCipher": [ref("crypto/cipher", "Block"), None]},
        },
        "crypto/cipher": {
            "version": "go1",
            "symbols": [
                "AEAD",
                "AEAD.Seal",
                "Block",
                "NewCBCEncrypter",
                "NewGCM",
            ],
            "types": {"AEAD": [], "Block": []},
            "returns": {"NewGCM": [ref("crypto/cipher", "AEAD"), None]},
        },
        "crypto/ecdsa": {
            "version": "go1",
            "symbols": [
                "GenerateKey",
                "PrivateKey",
                "PrivateKey.PublicKey",
                "SignASN1",
            ],
            "types": {"PrivateKey": []},
            "returns": {"GenerateKey": [ref("crypto/ecdsa", "PrivateKey"), None]},
            "fields": {"PrivateKey.PublicKey": ref("crypto/ecdsa", "PublicKey")},
        },
        "crypto/elliptic": {
            "version": "go1",
            "symbols": ["Curve", "P224"],
            "types": {"Curve": []},
            "returns": {"P224": [ref("crypto/elliptic", "Curve")]},
        },
        "crypto/hmac": {"version": "go1", "symbols": ["New"]},
        "crypto/rand": {
            "version": "go1",
            "symbols": ["Reader"],
            "fields": {"Reader": ref("io", "Reader")},
        },
        "crypto/rsa": {
            "version": "go1",
            "symbols": ["GenerateKey"],
        },
        "crypto/sha256": {
            "version": "go1",
            "symbols": ["New"],
            "returns": {"New": [ref("hash", "Hash")]},
        },
        "hash": {
            "version": "go1",
            "symbols": ["Hash", "Hash.Sum"],
            "types": {"Hash": []},
        },
    },
}
IMPORTS = (
    "package main\n"
    "import (\n"
    '  "crypto"\n  "crypto/aes"\n  "crypto/cipher"\n  "crypto/des"\n'
    '  "crypto/ecdsa"\n  "crypto/elliptic"\n  "crypto/hmac"\n  "crypto/rand"\n'
    '  "crypto/rsa"\n  "crypto/sha256"\n'
    ")\n"
)

Shown = tuple[str, tuple[object, ...], str | None]


def scan(tmp_path: Path, body: str, imports: str = IMPORTS) -> list[UsageSite]:
    source = tmp_path / "main.go"
    source.write_text(imports + body)
    catalog = Catalog()
    catalog.add_symbols(CATALOG, "test")
    file = SourceFile(source, LocalOrigin())
    return load_plugin("go").scan_file(file, catalog).sites


def show(sites: list[UsageSite]) -> list[Shown]:
    """Each site's text, its arguments and its receiver, sites shown as `@text`."""

    def value(argument: Argument | None) -> object:
        if isinstance(argument, SiteValue):
            return f"@{sites[argument.site].text}"
        return argument.value if isinstance(argument, Literal) else argument

    return [
        (
            site.text,
            tuple(map(value, site.arguments)),
            None if site.receiver is None else str(value(site.receiver)),
        )
        for site in sites
    ]


def arguments_of(tmp_path: Path, body: str, text: str) -> tuple[object, ...]:
    """The arguments of the last site whose text is `text`."""
    found = [shown for shown in show(scan(tmp_path, body)) if shown[0] == text]
    assert found, f"no site {text}"
    return found[-1][1]


def receiver_of(tmp_path: Path, body: str, text: str) -> str | None:
    found = [shown for shown in show(scan(tmp_path, body)) if shown[0] == text]
    assert found, f"no site {text}"
    return found[-1][2]


@pytest.mark.parametrize(
    ("literal", "value"),
    [
        ("2048 * 2", 4096),
        ('"a" + "b"', "ab"),
        ("1024", 1024),
        ("0x400", 1024),
        ("1_024", 1024),
        ("0o2000", 1024),
        ("02000", 1024),
        ("0b10000000000", 1024),
        ('"a\\x41"', "aA"),
        ('"\\u00e9\\t"', "é\t"),
        ('"\\101"', "A"),
        ("`raw\\n`", "raw\\n"),
    ],
)
def test_literals_are_captured(tmp_path: Path, literal: str, value: object) -> None:
    body = f"func f() {{ rsa.GenerateKey(rand.Reader, {literal}) }}\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ("@rand.Reader", value)


@pytest.mark.parametrize("expression", ["-1", '"' + "x" * 300 + '"', "1.5"])
def test_other_expressions_are_not_captured(tmp_path: Path, expression: str) -> None:
    body = f"func f() {{ rsa.GenerateKey(rand.Reader, {expression}) }}\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ("@rand.Reader",)


def test_a_string_of_the_maximum_length_is_captured(tmp_path: Path) -> None:
    text = "x" * 256
    body = f'func f() {{ rsa.GenerateKey(nil, "{text}") }}\n'
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == (None, text)


def test_package_constants_are_known_before_and_after_their_declaration(
    tmp_path: Path,
) -> None:
    body = (
        "func f() { rsa.GenerateKey(nil, bits) }\n"
        "const bits = 3072\n"
        "func g() { rsa.GenerateKey(nil, bits) }\n"
    )
    sites = show(scan(tmp_path, body))
    assert [s[1] for s in sites] == [(None, 3072), (None, 3072)]


def test_local_and_typed_constants_are_known(tmp_path: Path) -> None:
    body = (
        "func f() {\n"
        "  const bits int = 4096\n"
        "  rsa.GenerateKey(nil, bits)\n"
        "  const h = crypto.SHA256\n"
        "  rsa.GenerateKey(nil, h)\n"
        "}\n"
    )
    sites = show(scan(tmp_path, body))
    assert sites[0][1] == (None, 4096)
    assert sites[2][1] == (None, "@crypto.SHA256")


def test_iota_and_repeated_constants_are_not_known(tmp_path: Path) -> None:
    body = (
        "const (\n  a = iota\n  b\n)\n"
        "func f() { rsa.GenerateKey(nil, a); rsa.GenerateKey(nil, b) }\n"
    )
    assert [s[1] for s in show(scan(tmp_path, body))] == [(), ()]


def test_function_values_and_call_results_are_sites(tmp_path: Path) -> None:
    body = (
        "func f(k []byte) {\n"
        "  hmac.New(sha256.New, k)\n"
        "  ecdsa.GenerateKey(elliptic.P224(), rand.Reader)\n"
        "}\n"
    )
    assert arguments_of(tmp_path, body, "hmac.New") == ("@sha256.New",)
    assert arguments_of(tmp_path, body, "ecdsa.GenerateKey") == (
        "@elliptic.P224",
        "@rand.Reader",
    )


def test_dot_imported_calls(tmp_path: Path) -> None:
    imports = 'package main\nimport (\n  . "crypto/elliptic"\n  "crypto/ecdsa"\n)\n'
    sites = scan(tmp_path, "func f() { ecdsa.GenerateKey(P224(), nil) }\n", imports)
    assert show(sites)[0] == ("ecdsa.GenerateKey", ("@P224",), None)


def test_receivers_follow_locals_initialised_from_calls(tmp_path: Path) -> None:
    body = (
        "func f(k, n, m []byte) {\n"
        "  block, err := aes.NewCipher(k)\n"
        "  gcm, err := cipher.NewGCM(block)\n"
        "  gcm.Seal(nil, n, m, nil)\n"
        "  _ = err\n"
        "}\n"
    )
    assert arguments_of(tmp_path, body, "cipher.NewGCM") == ("@aes.NewCipher",)
    assert receiver_of(tmp_path, body, "gcm.Seal") == "@cipher.NewGCM"


def test_results_whose_type_is_unknown_are_not_bound(tmp_path: Path) -> None:
    body = (
        "func f(k []byte) {\n"
        "  block, err := aes.NewCipher(k)\n"
        "  rsa.GenerateKey(nil, err)\n"
        "  _ = block\n"
        "}\n"
    )
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ()


def test_receivers_through_chains(tmp_path: Path) -> None:
    body = "func f() {\n  crypto.SHA256.New()\n  sha256.New().Sum(nil)\n}\n"
    assert receiver_of(tmp_path, body, "crypto.SHA256.New") == "@crypto.SHA256"
    assert receiver_of(tmp_path, body, "sha256.New().Sum") == "@sha256.New"


def test_a_conversion_of_a_literal_to_a_catalog_type_is_its_site(
    tmp_path: Path,
) -> None:
    body = "func f() {\n  crypto.Hash(2).New()\n  h := crypto.Hash(5)\n  h.New()\n}\n"
    assert receiver_of(tmp_path, body, "crypto.Hash(2).New") == "@crypto.Hash"
    assert receiver_of(tmp_path, body, "h.New") == "@crypto.Hash"


def test_conversions_and_assertions_keep_the_value(tmp_path: Path) -> None:
    body = (
        "func f(k []byte, x interface{}) {\n"
        "  gcm, _ := cipher.NewGCM(nil)\n"
        "  cipher.AEAD(gcm).Seal(nil, nil, nil, nil)\n"
        "  a := cipher.AEAD(gcm)\n"
        "  a.Seal(nil, nil, nil, nil)\n"
        "  hmac.New(x.(func() hash.Hash), k)\n"
        "  priv, _ := ecdsa.GenerateKey(elliptic.P224(), nil)\n"
        "  hmac.New(&priv.PublicKey)\n"
        "}\n"
    )
    sites = show(scan(tmp_path, body))
    assert ("cipher.AEAD(gcm).Seal", (), "@cipher.NewGCM") in sites
    assert ("a.Seal", (), "@cipher.NewGCM") in sites
    assert ("hmac.New", ("@priv.PublicKey",), None) in sites


@pytest.mark.parametrize(
    "change",
    [
        "b = nil",
        "p := &b; _ = p",
        "func() { b = nil }()",
    ],
)
def test_indirect_changes_are_not_known(tmp_path: Path, change: str) -> None:
    body = (
        "func f(k []byte) {\n"
        "  b, _ := aes.NewCipher(k)\n"
        f"  {change}\n"
        "  cipher.NewCBCEncrypter(b, nil)\n"
        "}\n"
    )
    assert arguments_of(tmp_path, body, "cipher.NewCBCEncrypter") == ()


def test_incremented_locals_are_not_known(tmp_path: Path) -> None:
    body = "func f() {\n  n := 2048\n  n++\n  rsa.GenerateKey(nil, n)\n}\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ()


@pytest.mark.parametrize("change", ["(n)++", "(n)--", "p := &(n); *p = 5"])
def test_parenthesized_names_are_changed(tmp_path: Path, change: str) -> None:
    body = f"func f() {{\n  n := 2048\n  {change}\n  rsa.GenerateKey(nil, n)\n}}\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ()


def test_locals_initialised_once_carry_literals(tmp_path: Path) -> None:
    body = "func f() {\n  n := 2048\n  var m = 4096\n  rsa.GenerateKey(n, m)\n}\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == (2048, 4096)


def test_parameters_and_package_variables_are_not_known(tmp_path: Path) -> None:
    body = "var bits = 1024\nfunc f(n int) { rsa.GenerateKey(n, bits) }\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == ()


def test_shadowing_in_an_inner_block_does_not_leak(tmp_path: Path) -> None:
    body = (
        "func f(k []byte) {\n"
        "  b, _ := aes.NewCipher(k)\n"
        "  if true {\n"
        "    b, _ := des.NewCipher(k)\n"
        "    cipher.NewCBCEncrypter(b, nil)\n"
        "  }\n"
        "  cipher.NewCBCEncrypter(b, nil)\n"
        "}\n"
    )
    sites = show(scan(tmp_path, body))
    encrypters = [s[1] for s in sites if s[0] == "cipher.NewCBCEncrypter"]
    assert encrypters == [("@des.NewCipher",), ("@aes.NewCipher",)]


@pytest.mark.parametrize(
    "change", ["b, _ = des.NewCipher(k)", "b, x := des.NewCipher(k); _ = x"]
)
def test_direct_multiple_results(tmp_path: Path, change: str) -> None:
    body = (
        "func f(k []byte){ b,_:=aes.NewCipher(k);"
        + change
        + ";cipher.NewCBCEncrypter(b,nil) }\n"
    )
    assert arguments_of(tmp_path, body, "cipher.NewCBCEncrypter") == ("@des.NewCipher",)


@pytest.mark.parametrize("change", ["(n) = 5", "((n)) = 5"])
def test_parenthesized_assignment(tmp_path: Path, change: str) -> None:
    body = "func f(){ n:=2048;" + change + ";rsa.GenerateKey(nil,n) }\n"
    assert arguments_of(tmp_path, body, "rsa.GenerateKey") == (None, 5)
