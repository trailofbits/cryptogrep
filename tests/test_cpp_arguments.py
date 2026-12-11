"""Argument values and receivers that the C/C++ plugin captures on usage sites."""

from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import Literal, LocalOrigin, SiteValue, SourceFile, UsageSite

MODULE = "lib/a.h"


def ref(name: str) -> dict[str, str]:
    return {"module": MODULE, "name": name}


def catalog_of(symbols: list[str], **facts: object) -> Catalog:
    catalog = Catalog()
    entry = {"version": "1", "symbols": symbols, **facts}
    catalog.add_symbols(
        {"library": "test", "version": 3, "modules": {MODULE: entry}},
        "test",
        check_schema=False,
    )
    return catalog


C_CATALOG = catalog_of(
    [
        "EVP_get_cipherbyname",
        "EVP_sha1",
        "EVP_sha256",
        "EVP_md5",
        "EVP_DigestInit_ex",
        "EVP_DigestSignInit",
        "RSA_generate_key_ex",
        "NID_secp384r1",
    ]
)
CPP_CATALOG = catalog_of(
    [
        "Botan::HashFunction",
        "Botan::HashFunction::create",
        "Botan::HashFunction::update",
        "Botan::Cipher",
        "Botan::Cipher::f",
    ],
    types={"Botan::HashFunction": [], "Botan::Cipher": []},
    returns={"Botan::HashFunction::create": [ref("Botan::HashFunction")]},
)

Shown = tuple[str, tuple[object, ...], str | None]


def scan(
    tmp_path: Path, text: str, catalog: Catalog = C_CATALOG, suffix: str = "c"
) -> list[UsageSite]:
    source = tmp_path / f"m.{suffix}"
    source.write_text(f"#include <lib/a.h>\n{text}")
    file = SourceFile(source, LocalOrigin())
    return load_plugin("cpp").scan_file(file, catalog).sites


def show(sites: list[UsageSite]) -> list[Shown]:
    """Each site's text, its arguments and its receiver, sites shown as `@text`."""

    def value(argument: Literal | SiteValue | None) -> object:
        if isinstance(argument, SiteValue):
            return f"@{sites[argument.site].text}"
        return None if argument is None else argument.value

    return [
        (
            site.text,
            tuple(map(value, site.arguments)),
            None if site.receiver is None else str(value(site.receiver)),
        )
        for site in sites
    ]


def arguments_of(
    tmp_path: Path,
    text: str,
    name: str,
    catalog: Catalog = C_CATALOG,
    suffix: str = "c",
) -> tuple[object, ...]:
    """The arguments of the last site whose text is `name`."""
    found = [s for s in show(scan(tmp_path, text, catalog, suffix)) if s[0] == name]
    assert found, f"no site {name}"
    return found[-1][1]


def in_function(body: str) -> str:
    return (
        f"void f(RSA *r, BIGNUM *e, EVP_MD_CTX *ctx, const char *name) {{\n{body}\n}}\n"
    )


@pytest.mark.parametrize(
    ("literal", "value"),
    [
        ('"des-ede3-cbc"', "des-ede3-cbc"),
        ('"des" "-ede3-cbc"', "des-ede3-cbc"),
        ('u8"aes"', "aes"),
        ('"a\\x41\\101\\n"', "aAA\n"),
        ("1024", 1024),
        ("1024UL", 1024),
        ("0x400", 1024),
        ("02000", 1024),
        ("0b10000000000", 1024),
        ("-1", -1),
    ],
)
def test_literals_are_captured(tmp_path: Path, literal: str, value: object) -> None:
    text = in_function(f"EVP_get_cipherbyname({literal});")
    assert arguments_of(tmp_path, text, "EVP_get_cipherbyname") == (value,)


@pytest.mark.parametrize(
    "expression",
    ['L"x"', "'a'", '"a" PRIx64', "1.5", "name", "2048 * 2", '"' + "x" * 300 + '"'],
)
def test_other_expressions_are_not_captured(tmp_path: Path, expression: str) -> None:
    text = in_function(f"EVP_get_cipherbyname({expression});")
    assert arguments_of(tmp_path, text, "EVP_get_cipherbyname") == ()


def test_macro_constants(tmp_path: Path) -> None:
    text = (
        "#define BITS 2048\n"
        '#define NAME "aes-128-gcm"\n'
        "#define MD EVP_sha1()\n"
        + in_function(
            "RSA_generate_key_ex(r, BITS, e, NULL);\n"
            "EVP_get_cipherbyname(NAME);\n"
            "EVP_DigestSignInit(ctx, NULL, MD, NULL, NULL);"
        )
    )
    sites = show(scan(tmp_path, text))
    assert ("RSA_generate_key_ex", (None, 2048), None) in sites
    assert ("EVP_get_cipherbyname", ("aes-128-gcm",), None) in sites
    # The site of `EVP_sha1` is in the `#define`.
    assert ("EVP_DigestSignInit", (None, None, "@EVP_sha1"), None) in sites


def test_a_macro_defined_twice_is_not_known(tmp_path: Path) -> None:
    text = "#if A\n#define BITS 2048\n#else\n#define BITS 1024\n#endif\n" + in_function(
        "RSA_generate_key_ex(r, BITS, e, NULL);"
    )
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == ()


def test_an_undefined_macro_is_not_known(tmp_path: Path) -> None:
    text = "#define BITS 2048\n#undef BITS\n" + in_function(
        "RSA_generate_key_ex(r, BITS, e, NULL);"
    )
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == ()


def test_enumerators_and_const_objects(tmp_path: Path) -> None:
    text = (
        "enum { BITS = 4096, OTHER };\n"
        "static const int bits = 3072;\n"
        'static const char md_name[] = "sha256";\n'
        "static int mutable_bits = 1024;\n"
        + in_function(
            "RSA_generate_key_ex(r, BITS, e, NULL);\n"
            "RSA_generate_key_ex(r, bits, e, NULL);\n"
            "EVP_get_cipherbyname(md_name);\n"
            "RSA_generate_key_ex(r, mutable_bits, e, NULL);\n"
            "RSA_generate_key_ex(r, OTHER, e, NULL);"
        )
    )
    sites = show(scan(tmp_path, text))
    assert [s[1] for s in sites] == [
        (None, 4096),
        (None, 3072),
        ("sha256",),
        (),
        (),
    ]


def test_locals_initialised_once(tmp_path: Path) -> None:
    text = in_function(
        "const EVP_MD *md = EVP_sha256();\nEVP_DigestInit_ex(ctx, md, NULL);"
    )
    assert arguments_of(tmp_path, text, "EVP_DigestInit_ex") == (None, "@EVP_sha256")


@pytest.mark.parametrize("change", ["md = EVP_md5();", "g(&md);", "md += 1;", "md++;"])
def test_reassigned_locals_are_not_known(tmp_path: Path, change: str) -> None:
    text = in_function(
        f"const EVP_MD *md = EVP_sha256();\nEVP_DigestInit_ex(ctx, md, NULL);\n{change}"
    )
    assert arguments_of(tmp_path, text, "EVP_DigestInit_ex") == ()


def test_casts_keep_the_value(tmp_path: Path) -> None:
    text = in_function("EVP_DigestInit_ex(ctx, (const EVP_MD *)EVP_sha256(), NULL);")
    assert arguments_of(tmp_path, text, "EVP_DigestInit_ex") == (None, "@EVP_sha256")


def test_cpp_receivers_and_constructions(tmp_path: Path) -> None:
    text = (
        "void f(int x) {\n"
        '  auto h = Botan::HashFunction::create("SHA-256");\n'
        "  h->update(x);\n"
        "  std::unique_ptr<Botan::Cipher> p(new Botan::Cipher(16));\n"
        "  p->f();\n"
        "  Botan::Cipher c(32);\n"
        "  c.f();\n"
        "  static_cast<Botan::HashFunction*>(h)->update(x);\n"
        "}\n"
    )
    sites = show(scan(tmp_path, text, CPP_CATALOG, "cpp"))
    assert ("Botan::HashFunction::create", ("SHA-256",), None) in sites
    assert ("h->update", (), "@Botan::HashFunction::create") in sites
    assert ("p->f", (), "@Botan::Cipher") in sites
    assert ("Botan::Cipher", (16,), None) in sites
    assert ("Botan::Cipher", (32,), None) in sites
    assert ("c.f", (), "@Botan::Cipher") in sites
    assert (
        "static_cast<Botan::HashFunction*>(h)->update",
        (),
        "@Botan::HashFunction::create",
    ) in sites


def test_a_reference_to_a_local_makes_it_unknown(tmp_path: Path) -> None:
    text = (
        "void f(int x) {\n"
        '  auto h = Botan::HashFunction::create("SHA-256");\n'
        "  auto& r = h;\n"
        "  h->update(x);\n"
        "}\n"
    )
    sites = show(scan(tmp_path, text, CPP_CATALOG, "cpp"))
    assert ("h->update", (), None) in sites
