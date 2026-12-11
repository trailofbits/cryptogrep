"""The C/C++ walker: which references in a file are usage sites."""

from pathlib import Path

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile, UsageSite

MODULE = "lib/a.h"


def catalog_of(symbols: list[str], **facts: object) -> Catalog:
    """A catalog declaring `symbols` in `lib/a.h`, with type facts."""
    catalog = Catalog()
    entry = {"version": "1", "symbols": symbols, **facts}
    catalog.add_symbols(
        {"library": "test", "version": 3, "modules": {MODULE: entry}},
        "test",
        check_schema=False,
    )
    return catalog


def ref(name: str) -> dict[str, str]:
    return {"module": MODULE, "name": name}


CATALOG = catalog_of(
    ["lib_hash", "lib_free", "lib_new", "LIB_MACRO"],
)


def scan(
    tmp_path: Path, text: str, catalog: Catalog = CATALOG, suffix: str = "c"
) -> list[UsageSite]:
    source = tmp_path / f"m.{suffix}"
    source.write_text(f"#include <lib/a.h>\n{text}")
    return (
        load_plugin("cpp").scan_file(SourceFile(source, LocalOrigin()), catalog).sites
    )


def sites(
    tmp_path: Path, text: str, catalog: Catalog = CATALOG, suffix: str = "c"
) -> list[tuple[str, str]]:
    return [(s.text, s.target.name) for s in scan(tmp_path, text, catalog, suffix)]


def in_function(body: str) -> str:
    return f"void f(void) {{\n{body}\n}}\n"


def test_calls_and_function_values(tmp_path: Path) -> None:
    text = in_function("lib_hash(); g(lib_free); int (*p)(void) = lib_hash;")
    assert sites(tmp_path, text) == [
        ("lib_hash", "lib_hash"),
        ("lib_free", "lib_free"),
        ("lib_hash", "lib_hash"),
    ]


def test_undeclared_calls_are_not_sites(tmp_path: Path) -> None:
    text = in_function('printf("x"); lib_hash();')
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_locals_shadow_catalog_names_but_file_functions_do_not(
    tmp_path: Path,
) -> None:
    text = (
        "int lib_hash(void);\n"
        "void g(int lib_free) { lib_free; lib_hash(); "
        "{ int lib_hash = 0; lib_hash; } }\n"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_preprocessor_conditions_are_not_uses(tmp_path: Path) -> None:
    text = (
        "#ifdef LIB_MACRO\n#endif\n#ifndef lib_new\n#endif\n"
        "#if defined(lib_hash) && LIB_MACRO(1)\n#elif lib_free\n#endif\n"
    )
    assert sites(tmp_path, text) == []


def test_code_in_preprocessor_branches_is_walked(tmp_path: Path) -> None:
    text = in_function(
        "#ifdef X\n  lib_hash();\n#elif Y\n  lib_free();\n#else\n  lib_new();\n#endif"
    )
    assert sites(tmp_path, text) == [
        ("lib_hash", "lib_hash"),
        ("lib_free", "lib_free"),
        ("lib_new", "lib_new"),
    ]


def test_calls_inside_error_nodes_are_reported(tmp_path: Path) -> None:
    text = (
        "void f(int a, int b) {\n#ifdef X\n  if (a) {\n#else\n  if (b) {\n#endif\n"
        "    lib_hash();\n  }\n}\n"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_long_else_if_chains_and_operator_chains(tmp_path: Path) -> None:
    branches = " else ".join(f"if (x == {i}) ;" for i in range(3000))
    terms = " + ".join(["1"] * 5000)
    commas = ", ".join(["x"] * 5000)
    text = in_function(
        f"int x = 0;\n{branches}\nint s = {terms};\nx = ({commas});\nlib_hash();"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_sites_in_c_and_cpp_files_match(tmp_path: Path) -> None:
    text = in_function("lib_hash(); g(lib_free); { int lib_new = 1; lib_new; }")
    c = sites(tmp_path, text)
    assert c == sites(tmp_path, text, suffix="cpp")
    assert c == [("lib_hash", "lib_hash"), ("lib_free", "lib_free")]


def test_no_sites_without_includes(tmp_path: Path) -> None:
    source = tmp_path / "m.c"
    source.write_text(in_function("lib_hash();"))
    found = load_plugin("cpp").scan_file(SourceFile(source, LocalOrigin()), CATALOG)
    assert found.sites == []


def test_labels_fields_and_designators_are_not_uses(tmp_path: Path) -> None:
    text = in_function(
        "lib_hash: goto lib_hash; s.lib_free = 1; p->lib_new = 2;\n"
        "struct t v = { .lib_free = 0 };"
    )
    assert sites(tmp_path, text) == []


def test_condition_declarations_and_template_argument_expressions(
    tmp_path: Path,
) -> None:
    text = (
        "void f() {\n  if (auto c = lib_new()) { lib_free(c); }\n"
        "  auto n = static_cast<decltype(lib_hash())>(1);\n}\n"
    )
    assert sites(tmp_path, text, suffix="cpp") == [
        ("lib_new", "lib_new"),
        ("lib_free", "lib_free"),
        ("lib_hash", "lib_hash"),
    ]


def test_function_pointer_variables_are_values(tmp_path: Path) -> None:
    text = in_function("int (*lib_hash)(void) = 0; lib_hash();")
    assert sites(tmp_path, text) == []
