from pathlib import Path

from cryptogrep.languages import load_plugin
from cryptogrep.model import Definition, TypeRef

MODULE = "lib/a.h"


def definitions(tmp_path: Path, text: str, grammar: str = "c") -> list[Definition]:
    header = tmp_path / "include" / "lib" / "a.h"
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text(text)
    return load_plugin("cpp").definitions(header, tmp_path, grammar)


def names(found: list[Definition]) -> list[str]:
    return [d.name for d in found]


def test_functions_with_their_result_types(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "typedef struct ctx_st CTX;\nCTX *ctx_new(void);\nint ctx_free(CTX *c);\n",
    )
    assert found == [
        Definition(MODULE, "CTX", is_type=True),
        Definition(MODULE, "ctx_new", returns=(TypeRef("", "CTX"),)),
        Definition(MODULE, "ctx_free"),
    ]


def test_function_returning_a_function_pointer(tmp_path: Path) -> None:
    found = definitions(tmp_path, "int (*get_closer(const M *m))(U *);\n")
    assert names(found) == ["get_closer"]


def test_attributes_do_not_hide_declarations(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "__attribute__((deprecated)) int f(void);\n"
        "int g(const char *fmt, ...) __attribute__((__format__(__printf__, 1, 2)));\n",
    )
    assert names(found) == ["f", "g"]


def test_static_inline_functions(tmp_path: Path) -> None:
    found = definitions(tmp_path, "static inline int h(void) { return 0; }\n")
    assert found == [Definition(MODULE, "h")]


def test_declarations_in_conditionals_and_extern_c(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        "#ifndef NO_F\nint f(void);\n#else\nint g(void);\n#endif\n"
        "#ifdef __cplusplus\n}\n#endif\n",
    )
    assert names(found) == ["f", "g"]


def test_typedef_of_a_type_is_a_type_with_a_base(tmp_path: Path) -> None:
    found = definitions(tmp_path, "typedef struct a_st A;\ntypedef A B;\n")
    assert found == [
        Definition(MODULE, "A", is_type=True),
        Definition(MODULE, "B", is_type=True, bases=(TypeRef("", "A"),)),
    ]


def test_function_like_macros(tmp_path: Path) -> None:
    found = definitions(
        tmp_path, "#define CTX_create() ctx_new()\n#define F(a, b) g(a, b)\n"
    )
    assert found == [Definition(MODULE, "CTX_create"), Definition(MODULE, "F")]


def test_object_like_macros_naming_a_name_are_aliases(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "#define old_name new_name\n#define LIMIT 64\n#define GUARD_H\n"
        "#define X (1 << 2)\n",
    )
    assert found == [Definition(MODULE, "old_name", alias_of="new_name")]


def test_struct_fields_are_fields(tmp_path: Path) -> None:
    found = definitions(
        tmp_path, "typedef struct a_st A;\ntypedef struct { int rounds; A *a; } KEY;\n"
    )
    assert found == [
        Definition(MODULE, "A", is_type=True),
        Definition(MODULE, "KEY", is_type=True),
        Definition(MODULE, "KEY::rounds", is_field=True),
        Definition(MODULE, "KEY::a", is_field=True, value_type=TypeRef("", "A")),
    ]


def test_variables(tmp_path: Path) -> None:
    found = definitions(tmp_path, "typedef struct a_st A;\nextern A *default_a;\n")
    assert found[1] == Definition(MODULE, "default_a", value_type=TypeRef("", "A"))


def test_only_headers_have_definitions(tmp_path: Path) -> None:
    source = tmp_path / "a.c"
    source.write_text("int f(void) { return 0; }\n")
    assert load_plugin("cpp").definitions(source, tmp_path) == []
