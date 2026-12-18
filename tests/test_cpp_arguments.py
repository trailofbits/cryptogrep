"""Argument values and receivers that the C/C++ plugin captures on usage sites."""

from pathlib import Path

import pytest

from cryptogrep.arguments import resolve
from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import (
    Argument,
    ArrayValue,
    Literal,
    LocalOrigin,
    SiteValue,
    SourceFile,
    UsageSite,
)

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
        ("2048 * 2", 4096),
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
        ('L"AES"', "AES"),
        ('u"AES"', "AES"),
        ('U"AES"', "AES"),
        ('L"A" L"ES"', "AES"),
        ('L"\\x263a"', "\u263a"),
    ],
)
def test_literals_are_captured(tmp_path: Path, literal: str, value: object) -> None:
    text = in_function(f"EVP_get_cipherbyname({literal});")
    assert arguments_of(tmp_path, text, "EVP_get_cipherbyname") == (value,)


@pytest.mark.parametrize(
    "expression",
    ["'a'", '"a" PRIx64', "1.5", "name", '"' + "x" * 300 + '"'],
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
def test_earlier_call_before_write(tmp_path: Path, change: str) -> None:
    text = in_function(
        f"const EVP_MD *md = EVP_sha256();\nEVP_DigestInit_ex(ctx, md, NULL);\n{change}"
    )
    assert arguments_of(tmp_path, text, "EVP_DigestInit_ex") == (
        () if change in ("g(&md);", "md++;") else (None, "@EVP_sha256")
    )


def test_casts_keep_the_value(tmp_path: Path) -> None:
    text = in_function("EVP_DigestInit_ex(ctx, (const EVP_MD *)EVP_sha256(), NULL);")
    assert arguments_of(tmp_path, text, "EVP_DigestInit_ex") == (None, "@EVP_sha256")


FLAGS_CATALOG = catalog_of(["gen", "FLAG_A", "FLAG_B", "FLAG_C"])


@pytest.mark.parametrize(
    ("expression", "items"),
    [
        ("FLAG_A | FLAG_B", ("@FLAG_A", "@FLAG_B")),
        ("FLAG_A | other", ("@FLAG_A", None)),
        ("(FLAG_A | FLAG_B) | (FLAG_C)", ("@FLAG_A", "@FLAG_B", "@FLAG_C")),
        ("(int)(FLAG_A | 4)", ("@FLAG_A", 4)),
    ],
)
def test_a_set_of_library_flags_is_an_array(
    tmp_path: Path, expression: str, items: tuple[object, ...]
) -> None:
    sites = scan(
        tmp_path, f"void f(int other) {{ gen({expression}); }}\n", FLAGS_CATALOG
    )
    [value] = next(s for s in sites if s.text == "gen").arguments
    assert isinstance(value, ArrayValue)
    assert (
        tuple(
            f"@{sites[i.site].text}"
            if isinstance(i, SiteValue)
            else (i.value if isinstance(i, Literal) else i)
            for i in value.items
        )
        == items
    )


@pytest.mark.parametrize(
    "expression",
    [
        "1 | 2",
        "other | 2",
        "FLAG_A + FLAG_B",
        "FLAG_A & FLAG_B",
        "FLAG_A | (other & 1)",
        "FLAG_A | FLAG_B << 1",
    ],
)
def test_other_operations_on_flags_are_not_known(
    tmp_path: Path, expression: str
) -> None:
    text = f"void f(int other) {{ gen({expression}); }}\n"
    assert arguments_of(tmp_path, text, "gen", FLAGS_CATALOG) == ()


def test_long_sets_of_flags_are_read_without_recursion(tmp_path: Path) -> None:
    # Generated code ORs thousands of operands, deeper than recursion allows.
    operands = [str(n) for n in range(2000)]
    operands[1000] = "FLAG_B"
    text = f"void f(void) {{ gen({' | '.join(operands)}); }}\n"
    found = show(scan(tmp_path, text, FLAGS_CATALOG))
    assert [t for t, _, _ in found] == ["gen", "FLAG_B"]
    # More operands than an array holds: the value is not known.
    assert found[0][1] == ()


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


@pytest.mark.parametrize(
    "change",
    [
        'strcpy(name, "aes-256-gcm");',
        "name[0] = 'x';",
        "char *p = name; p[0] = 'x';",
        "",
    ],
)
def test_arrays_that_are_not_const_are_not_known(tmp_path: Path, change: str) -> None:
    text = in_function(
        f'char name[] = "des-ede3-cbc";\n{change}\nEVP_get_cipherbyname(name);'
    )
    assert arguments_of(tmp_path, text, "EVP_get_cipherbyname") == ()


def test_const_arrays_are_known(tmp_path: Path) -> None:
    text = in_function(
        'const char name[] = "des-ede3-cbc";\nEVP_get_cipherbyname(name);'
    )
    assert arguments_of(tmp_path, text, "EVP_get_cipherbyname") == ("des-ede3-cbc",)


@pytest.mark.parametrize(
    "change",
    [
        "(bits) = 5;",
        "((bits)) = 5;",
        "(bits)++;",
        "--(bits);",
        "int *p = &(bits); *p = 5;",
        "SET(bits);",
        "g(ADDR(bits));",
        'asm("mov $5, %0" : "=r"(bits));',
        'asm volatile("" : "+r"((bits)));',
    ],
)
def test_hidden_changes_are_seen(tmp_path: Path, change: str) -> None:
    text = "#define SET(v) v = 5\n#define ADDR(v) &v\n" + in_function(
        f"int bits = 1024;\n{change}\nRSA_generate_key_ex(r, bits, e, NULL);"
    )
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == ()


def test_names_passed_to_other_calls_keep_their_value_in_c(tmp_path: Path) -> None:
    text = in_function(
        'int bits = 1024;\nprintf("%d", bits);\nRSA_generate_key_ex(r, bits, e, NULL);'
    )
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == (None, 1024)


@pytest.mark.parametrize(
    "cast", ["(unsigned char)1024", "(short)65536", "(int)1024", "(long)2048"]
)
def test_casts_drop_integer_literals(tmp_path: Path, cast: str) -> None:
    text = in_function(f"RSA_generate_key_ex(r, {cast}, e, NULL);")
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == ()


def test_casts_drop_integer_literals_of_locals(tmp_path: Path) -> None:
    text = in_function(
        "int bits = (unsigned char)1024;\nRSA_generate_key_ex(r, bits, e, NULL);"
    )
    assert arguments_of(tmp_path, text, "RSA_generate_key_ex") == ()


def test_a_macro_call_passed_as_an_argument_gives_its_facts(tmp_path: Path) -> None:
    # PSA names its algorithms with function-like macros: the MAC call takes
    # HMAC and, through the macro's own argument, SHA-256 from the macro
    # call, as EVP_DigestInit_ex(ctx, EVP_md5(), NULL) takes MD5 from a
    # function call. The call reads only the facts it selects by argument.
    catalog = catalog_of(["psa_mac_compute", "PSA_ALG_HMAC", "PSA_ALG_SHA_256"])
    selected = {"unknown": "selected-by-argument", "argument": 1}
    catalog.add_classification(
        {
            "library": "test",
            "version": 3,
            "modules": {
                MODULE: {
                    "version": "1",
                    "symbols": {
                        "psa_mac_compute": {
                            "primitive": "mac",
                            "operation": "authenticate",
                            "algorithm": {**selected, "argument": 2},
                            "hash": {**selected, "argument": 2},
                        },
                        "PSA_ALG_HMAC": {
                            "primitive": "mac",
                            "algorithm": "HMAC",
                            "hash": selected,
                        },
                        "PSA_ALG_SHA_256": {
                            "primitive": "hash",
                            "algorithm": "SHA-256",
                        },
                    },
                }
            },
        },
        "test",
    )
    text = "void f(int k) { psa_mac_compute(k, PSA_ALG_HMAC(PSA_ALG_SHA_256), 0); }"
    sites = scan(tmp_path, text, catalog)
    [mac] = [i for i, site in enumerate(sites) if site.text == "psa_mac_compute"]
    [found] = resolve(catalog, sites)[mac]
    assert (found.columns.algorithm, found.columns.operation) == (
        "HMAC-SHA-256",
        "authenticate",
    )


def test_library_constant_values_read_by_string_tables(tmp_path: Path) -> None:
    # One table reads both BCRYPT_ECDSA_P256_ALGORITHM and L"ECDSA_P256":
    # the catalog records the constant's value. A constants table that names
    # the constant wins.
    catalog = catalog_of(
        ["open", "BCRYPT_ECDSA_P256_ALGORITHM", "BCRYPT_AES_ALGORITHM"],
        values={
            "BCRYPT_ECDSA_P256_ALGORITHM": "ECDSA_P256",
            "BCRYPT_AES_ALGORITHM": "AES",
        },
    )
    names = {"note": "a name of an algorithm"}
    selected = {"unknown": "selected-by-argument", "argument": 2}
    catalog.add_classification(
        {
            "library": "test",
            "version": 3,
            "modules": {
                MODULE: {
                    "version": "1",
                    "symbols": {
                        "open": {
                            "primitive": ["signature", "block-cipher"],
                            "algorithm": selected,
                            "curve": selected,
                            "arguments": {"2": {"table": "algorithms"}},
                        },
                        "BCRYPT_ECDSA_P256_ALGORITHM": names,
                        "BCRYPT_AES_ALGORITHM": names,
                    },
                }
            },
            "tables": {
                "algorithms": {
                    "strings": {
                        "ECDSA_P256": {
                            "primitive": "signature",
                            "algorithm": "ECDSA",
                            "curve": "P-256",
                        },
                        "AES": {"primitive": "block-cipher", "algorithm": "DES"},
                    },
                    "constants": {
                        "BCRYPT_AES_ALGORITHM": {
                            "primitive": "block-cipher",
                            "algorithm": "AES",
                        }
                    },
                }
            },
        },
        "test",
    )
    text = (
        "void f(void *h) {\n"
        'open(&h, BCRYPT_ECDSA_P256_ALGORITHM);\nopen(&h, L"ECDSA_P256");\n'
        "open(&h, BCRYPT_AES_ALGORITHM);\n}\n"
    )
    sites = scan(tmp_path, text, catalog)
    found = [
        found.columns.algorithm
        for site, results in zip(sites, resolve(catalog, sites), strict=True)
        if site.text == "open"
        for found in results
    ]
    assert found == ["ECDSA-P-256", "ECDSA-P-256", "AES"]


CPP_C_CATALOG = catalog_of(
    ["RSA_generate_key_ex", "EVP_DigestInit_ex", "EVP_sha256"],
)


def in_cpp_function(body: str) -> str:
    return (
        "void set(int &b);\n"
        "void f(RSA *r, BIGNUM *e, EVP_MD_CTX *ctx, int o) {\n"
        f"{body}\n"
        "}\n"
    )


@pytest.mark.parametrize(
    "change",
    [
        "set(bits);",
        "(set)(bits);",
        "set((bits));",
        "std::swap(bits, o);",
        "std::cin >> bits;",
        "bits >> o;",
        "int &q{bits}; q = 5;",
        "int &q(bits); q = 5;",
        "auto g = [&] { set(bits); };",
        "static_cast<int &>(bits) = 5;",
        "(int &)bits = 5;",
    ],
)
def test_cpp_calls_and_references_change_locals(tmp_path: Path, change: str) -> None:
    text = in_cpp_function(
        f"int bits = 1024;\n{change}\nRSA_generate_key_ex(r, bits, e, NULL);"
    )
    found = arguments_of(tmp_path, text, "RSA_generate_key_ex", CPP_C_CATALOG, "cpp")
    assert found == ()


def test_cpp_catalog_calls_do_not_change_locals(tmp_path: Path) -> None:
    text = in_cpp_function(
        "const EVP_MD *md = EVP_sha256();\n"
        "int bits = 1024;\n"
        "EVP_DigestInit_ex(ctx, md, NULL);\n"
        "RSA_generate_key_ex(r, bits, e, NULL);\n"
        "EVP_DigestInit_ex(ctx, md, NULL);"
    )
    sites = show(scan(tmp_path, text, CPP_C_CATALOG, "cpp"))
    assert ("EVP_DigestInit_ex", (None, "@EVP_sha256"), None) in sites
    assert sites[-1] == ("EVP_DigestInit_ex", (None, "@EVP_sha256"), None)
    assert ("RSA_generate_key_ex", (None, 1024), None) in sites


def test_cpp_member_calls_change_their_object(tmp_path: Path) -> None:
    text = (
        "void f(int x) {\n"
        "  std::unique_ptr<Botan::HashFunction> h ="
        ' Botan::HashFunction::create("SHA-256");\n'
        "  h.reset(nullptr);\n"
        "  h->update(x);\n"
        "}\n"
    )
    sites = show(scan(tmp_path, text, CPP_CATALOG, "cpp"))
    assert ("h->update", (), None) in sites


def test_cpp_catalog_member_calls_keep_their_object(tmp_path: Path) -> None:
    text = (
        "void f(int x) {\n"
        '  auto h = Botan::HashFunction::create("SHA-256");\n'
        "  h->update(x);\n"
        "  Botan::Cipher c(32);\n"
        "  c.f();\n"
        "  c.f();\n"
        "  h->update(x);\n"
        "}\n"
    )
    sites = show(scan(tmp_path, text, CPP_CATALOG, "cpp"))
    assert sites.count(("h->update", (), "@Botan::HashFunction::create")) == 2
    assert sites.count(("c.f", (), "@Botan::Cipher")) == 2


@pytest.mark.parametrize(
    "body",
    [
        "int bits = 1024;\n"
        "for (int bits : {1, 2}) RSA_generate_key_ex(r, bits, e, NULL);",
        "int bits = 1024;\n"
        "for (auto bits : v) { RSA_generate_key_ex(r, bits, e, NULL); }",
        "try { g(); } catch (int bits) { RSA_generate_key_ex(r, bits, e, NULL); }",
        "for (auto [bits, o] : m) RSA_generate_key_ex(r, bits, e, NULL);",
    ],
)
def test_cpp_range_for_and_catch_bind_their_names(tmp_path: Path, body: str) -> None:
    text = "const int bits = 1024;\n" + in_cpp_function(body)
    found = arguments_of(tmp_path, text, "RSA_generate_key_ex", CPP_C_CATALOG, "cpp")
    assert found == ()


def test_cpp_smart_pointer_get_keeps_its_object(tmp_path: Path) -> None:
    text = (
        "void f(int x) {\n"
        "  std::unique_ptr<Botan::HashFunction> h ="
        ' Botan::HashFunction::create("SHA-256");\n'
        "  g(h.get());\n"
        "  h->update(x);\n"
        "}\n"
    )
    sites = show(scan(tmp_path, text, CPP_CATALOG, "cpp"))
    assert ("h->update", (), "@Botan::HashFunction::create") in sites


def test_cpp_constructions_are_marked(tmp_path: Path) -> None:
    text = (
        "void f(Botan::Cipher *q) {\n"
        "  Botan::Cipher a(32);\n"
        "  Botan::Cipher b;\n"
        "  auto p = new Botan::Cipher(16);\n"
        "  auto n = new Botan::Cipher;\n"
        "  Botan::Cipher(8);\n"
        "  Botan::Cipher e{1};\n"
        "  Botan::Cipher g(q, true, new Botan::HashFunction());\n"
        "}\n"
    )
    sites = scan(tmp_path, text, CPP_CATALOG, "cpp")
    assert [(s.text, s.location.start_line, s.construction) for s in sites] == [
        ("Botan::Cipher", 2, False),
        ("Botan::Cipher", 3, True),
        ("Botan::Cipher", 4, False),
        ("Botan::Cipher", 5, True),
        ("Botan::Cipher", 6, True),
        ("Botan::Cipher", 7, True),
        ("Botan::Cipher", 8, True),
        ("Botan::Cipher", 9, True),
        ("Botan::HashFunction", 9, True),
    ]


@pytest.mark.parametrize(("suffix", "null"), [("c", "NULL"), ("cpp", "nullptr")])
def test_explicit_null_arguments(tmp_path: Path, suffix: str, null: str) -> None:
    text = f'void f() {{ EVP_DigestSignInit(ctx, ({null}), "NULL", digest, {null}); }}'
    (site,) = scan(tmp_path, text, suffix=suffix)
    assert site.arguments == (None, None, Literal("NULL"))
    assert site.null_arguments == (2, 5)
    assert UsageSite.from_dict(site.to_dict(), site.location.file) == site


def test_zero_stays_an_integer_and_only_direct_nulls_are_recorded(
    tmp_path: Path,
) -> None:
    text = """
        void f(void *p) {
            const int z = 0;
            EVP_DigestSignInit(0, z, (void *)p, (int)0, (void *)(0));
        }
    """
    (site,) = scan(tmp_path, text)
    assert site.arguments == (Literal(0), Literal(0))
    assert site.null_arguments == (1, 5)


def test_branch_nulls_require_agreement(tmp_path: Path) -> None:
    text = """
        void f(void *p) {
            EVP_DigestSignInit(p, NULL,
        #ifdef A
                NULL
        #else
                p
        #endif
            );
        }
    """
    (site,) = scan(tmp_path, text)
    assert site.null_arguments == (2,)


def test_zero_selects_a_numeric_rule(tmp_path: Path) -> None:
    catalog = catalog_of(["cipher"])
    rule = {
        "algorithm": "AES",
        "primitive": "block-cipher",
        "operation": {"unknown": "selected-by-argument", "argument": 1},
        "arguments": {"1": {"integers": {"0": {"operation": "decrypt"}}}},
    }
    catalog.add_classification(
        {
            "library": "test",
            "version": 3,
            "modules": {MODULE: {"version": "1", "symbols": {"cipher": rule}}},
        },
        "test",
    )
    sites = scan(tmp_path, "void f() { cipher(0); }", catalog)
    [[found]] = resolve(catalog, sites)
    assert found.columns.operation == "decrypt"
