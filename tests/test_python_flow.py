from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.scanner import create_scanner


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


HASH = ref("hashlib", "HASH")
CONTEXT = ref("ssl", "SSLContext")
FLOW: dict[str, Any] = {
    "library": "lib",
    "version": 3,
    "modules": {
        "hashlib": {
            "version": "1",
            "symbols": ["HASH", "HASH.update", "md5", "sha256"],
            "types": {"HASH": []},
            "returns": {"md5": [HASH], "sha256": [HASH]},
        },
        "ssl": {
            "version": "1",
            "symbols": ["SSLContext", "SSLContext.wrap_socket", "ctx"],
            "types": {"SSLContext": []},
            "returns": {"ctx": [CONTEXT]},
        },
        "Crypto.Hash.SHA256": {"version": "1", "symbols": ["new"]},
        "Cryptodome.Hash.SHA256": {"version": "1", "symbols": ["new"]},
    },
}
IMPORTS = "from hashlib import md5, sha256\nfrom ssl import ctx\n"


def sites(tmp_path: Path, code: str) -> list[str]:
    """The text and target of each site after the imports, in walk order."""
    source = tmp_path / "main.py"
    source.write_text(IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(FLOW, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [
        f"{site.text} {site.target.name}"
        for site in result.sites
        if site.target.name not in ("md5", "sha256", "ctx")
    ]


def test_if_branches_join(tmp_path: Path) -> None:
    code = (
        "if c:\n    h = md5()\nelif d:\n    h = sha256()\n"
        "else:\n    h = md5()\nh.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = "if c:\n    h = md5()\nelse:\n    h = ctx()\nh.update()\nh.wrap_socket()\n"
    assert sites(tmp_path, code) == []


def test_if_without_else(tmp_path: Path) -> None:
    code = "h = ctx()\nif c:\n    h = md5()\nh.update()\nh.wrap_socket()\n"
    assert sites(tmp_path, code) == []
    code = "h = md5()\nif c:\n    h.update()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"] * 2


def test_name_bound_on_one_path_only(tmp_path: Path) -> None:
    code = "if c:\n    h = md5()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_conditions_are_walked_before_the_branches(tmp_path: Path) -> None:
    code = "h = md5()\nif h.update():\n    h = ctx()\nelif h.wrap_socket():\n    pass\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_terminating_branch_is_left_out(tmp_path: Path) -> None:
    code = (
        "def f():\n"
        "    h = md5()\n"
        "    if c:\n"
        "        h = ctx()\n"
        "        return\n"
        "    elif d:\n"
        "        h = ctx()\n"
        "        raise E\n"
        "    h.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_dead_code_is_walked(tmp_path: Path) -> None:
    code = "def f():\n    h = md5()\n    return\n    h.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_loop_body_entry(tmp_path: Path) -> None:
    code = "h = md5()\nfor x in y:\n    h.update(x)\n    h = ctx()\n"
    assert sites(tmp_path, code) == []
    code = "h = md5()\nfor x in y:\n    h.update(x)\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"] * 2
    code = "h = md5()\nwhile c:\n    h.update(x)\n    h = md5()\n"
    assert sites(tmp_path, code) == []


def test_loop_targets_are_unknown(tmp_path: Path) -> None:
    code = "h = md5()\nfor h in y:\n    h.update()\nh.update()\n"
    assert sites(tmp_path, code) == []


def test_loop_exit_joins_zero_iterations_and_breaks(tmp_path: Path) -> None:
    code = "h = md5()\nfor x in y:\n    h = ctx()\nh.update()\n"
    assert sites(tmp_path, code) == []
    code = "for x in y:\n    h = md5()\n    break\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = (
        "h = md5()\nfor x in y:\n    if c:\n"
        "        h = ctx()\n        break\nh.update()\n"
    )
    assert sites(tmp_path, code) == []
    code = (
        "h = md5()\nfor x in y:\n    if c:\n"
        "        h = ctx()\n        continue\nh.update()\n"
    )
    assert sites(tmp_path, code) == []


def test_while_else(tmp_path: Path) -> None:
    code = "h = ctx()\nwhile c:\n    pass\nelse:\n    h = md5()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_for_else_break(tmp_path: Path) -> None:
    # A break skips the else clause; the loop's end joins both.
    code = (
        "for x in y:\n"
        "    if c:\n"
        "        g = md5()\n"
        "        break\n"
        "else:\n"
        "    g.update()\n"
        "    g = sha256()\n"
        "g.update()\n"
    )
    assert sites(tmp_path, code) == ["g.update HASH.update"]


def test_try_import_fallback(tmp_path: Path) -> None:
    code = (
        "try:\n"
        "    from Cryptodome.Hash import SHA256\n"
        "except ImportError:\n"
        "    from Crypto.Hash import SHA256\n"
        "SHA256.new()\n"
    )
    source = tmp_path / "main.py"
    source.write_text(code)
    catalog = Catalog()
    catalog.add_symbols(FLOW, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [
        (s.text, s.target.name, sorted(s.target.modules)) for s in result.sites
    ] == [("SHA256.new", "new", ["Crypto.Hash.SHA256", "Cryptodome.Hash.SHA256"])]


def test_none_fallback_keeps_the_import(tmp_path: Path) -> None:
    code = (
        "try:\n"
        "    from hashlib import HASH\n"
        "except ImportError:\n"
        "    HASH = None\n"
        "HASH.update\n"
        "h: HASH = None\n"
        "h.update()\n"
    )
    assert sites(tmp_path, code) == [
        "HASH HASH",
        "HASH.update HASH.update",
        "HASH HASH",
        "h.update HASH.update",
    ]


def test_except_entry_forgets_body_bindings(tmp_path: Path) -> None:
    code = (
        "h = md5()\n"
        "try:\n"
        "    h = ctx()\n"
        "    h = md5()\n"
        "except E as h2:\n"
        "    h.update()\n"
        "    h2.update()\n"
        "    h = md5()\n"
        "h.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = (
        "try:\n    h = md5()\nexcept E:\n    raise\nelse:\n    h.update()\nh.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"] * 2


def test_finally(tmp_path: Path) -> None:
    code = "h = ctx()\ntry:\n    h = md5()\nfinally:\n    h.update()\nh.update()\n"
    # In `finally`, `h` may still be the context (an exception in md5()).
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = "try:\n    pass\nfinally:\n    h = md5()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_with_as(tmp_path: Path) -> None:
    code = "with ctx() as c, open(p) as (f):\n    c.wrap_socket(s)\n    f.update()\n"
    assert sites(tmp_path, code) == ["c.wrap_socket SSLContext.wrap_socket"]


def test_match_cases_join(tmp_path: Path) -> None:
    code = (
        "h = md5()\n"
        "match x:\n"
        "    case 1:\n"
        "        h = sha256()\n"
        "    case [a, h2]:\n"
        "        h2.update()\n"
        "h.update()\n"
        "match x:\n"
        "    case 1:\n"
        "        h = ctx()\n"
        "h.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_closures_see_final_bindings(tmp_path: Path) -> None:
    code = "h = md5()\ndef f():\n    h.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = "h = md5()\ndef f():\n    h.update()\nh = ctx()\n"
    assert sites(tmp_path, code) == []
    code = "def f():\n    h.update()\nh = md5()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = "def f():\n    h = md5()\n    def g():\n        h.update()\n    return g\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_class_bodies_run_now(tmp_path: Path) -> None:
    code = "h = md5()\nclass A:\n    h.update()\n    h = ctx()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"] * 2


def test_function_locals_do_not_fall_through(tmp_path: Path) -> None:
    code = "h = md5()\ndef f():\n    h.update()\n    h = 1\n"
    assert sites(tmp_path, code) == []
    code = "h = md5()\ndef f(h):\n    h.update()\n"
    assert sites(tmp_path, code) == []


def test_global_statement_clears(tmp_path: Path) -> None:
    code = (
        "h = md5()\n"
        "h.update()\n"
        "def f():\n"
        "    global h\n"
        "    h = ctx()\n"
        "def g():\n"
        "    h.update()\n"
        "h.update()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]
    code = (
        "def f():\n"
        "    h = md5()\n"
        "    def g():\n"
        "        nonlocal h\n"
        "        h = ctx()\n"
        "    g()\n"
        "    h.update()\n"
        "    def k():\n"
        "        h.update()\n"
    )
    assert sites(tmp_path, code) == []


def test_lambda_and_comprehension_scopes(tmp_path: Path) -> None:
    code = (
        "[md5(x).update() for x in y]\n"
        "[h.update() for h in y]\n"
        "h = md5()\n"
        "{h.update(): h for x in y}\n"
        "[x for x in y]\n"
        "x.update()\n"
        "f = lambda: h.update()\n"
        "g = lambda h: h.update()\n"
        "[(k := md5()) for x in y]\n"
        "k.update()\n"
    )
    assert sites(tmp_path, code) == [
        "md5(x).update HASH.update",
        "h.update HASH.update",
        "k.update HASH.update",
        "h.update HASH.update",
    ]


def test_walrus(tmp_path: Path) -> None:
    code = "if (h := md5()):\n    h.update()\nh.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update"] * 2


def test_augmented_assignment_and_del_clear(tmp_path: Path) -> None:
    code = "h = md5()\nh += x\nh.update()\ng = md5()\ndel g\ng.update()\n"
    assert sites(tmp_path, code) == []


def test_tuple_targets_are_unknown(tmp_path: Path) -> None:
    code = "h = md5()\nh, g = md5(), md5()\nh.update()\n[h] = y\nh.update()\n"
    assert sites(tmp_path, code) == []


def test_chained_assignment(tmp_path: Path) -> None:
    code = "h = g = md5()\nh.update()\ng.update()\n"
    assert sites(tmp_path, code) == ["h.update HASH.update", "g.update HASH.update"]


def test_long_chains_do_not_recurse(tmp_path: Path) -> None:
    operands = " + ".join(['"x"'] * 5000)
    chain = "a" + ".b()" * 2000
    booleans = " and ".join(["c"] * 5000)
    code = f"x = {operands}\ny = {chain}\nz = {booleans}\nmd5().update()\n"
    assert sites(tmp_path, code) == ["md5().update HASH.update"]


KEYS: dict[str, Any] = {
    "library": "keys",
    "version": 3,
    "modules": {
        "keys": {
            "version": "1",
            "symbols": [
                "EllipticCurvePrivateKey",
                "EllipticCurvePrivateKey.sign",
                "RSAPrivateKey",
                "RSAPrivateKey.sign",
                "load",
            ],
            "types": {"EllipticCurvePrivateKey": [], "RSAPrivateKey": []},
        }
    },
}
KEY_IMPORTS = "from keys import EllipticCurvePrivateKey, RSAPrivateKey, load\n"


def signs(tmp_path: Path, code: str) -> list[str]:
    """The `sign` sites, each as its line (after the imports) and target type."""
    source = tmp_path / "main.py"
    source.write_text(KEY_IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(KEYS, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [
        f"{site.location.start_line - 1} {site.target.name.split('.')[0]}"
        for site in result.sites
        if site.target.name.endswith(".sign")
    ]


def test_isinstance_narrows_each_branch(tmp_path: Path) -> None:
    code = (
        "k = load()\n"
        "if isinstance(k, RSAPrivateKey):\n"
        "    k.sign()\n"
        "elif isinstance(k, EllipticCurvePrivateKey):\n"
        "    k.sign()\n"
        "else:\n"
        "    k.sign()\n"
        "k.sign()\n"
    )
    assert signs(tmp_path, code) == ["3 RSAPrivateKey", "5 EllipticCurvePrivateKey"]


def test_negated_isinstance_narrows_the_other_branch(tmp_path: Path) -> None:
    code = (
        "def f(k):\n"
        "    if not isinstance(k, RSAPrivateKey):\n"
        "        k.sign()\n"
        "        raise TypeError()\n"
        "    k.sign()\n"
        "def g(k, j):\n"
        "    if not isinstance(k, RSAPrivateKey) or not isinstance(j, RSAPrivateKey):\n"
        "        raise TypeError()\n"
        "    k.sign()\n"
        "    j.sign()\n"
    )
    assert signs(tmp_path, code) == [
        "5 RSAPrivateKey",
        "9 RSAPrivateKey",
        "10 RSAPrivateKey",
    ]


def test_assert_isinstance(tmp_path: Path) -> None:
    code = "k = load()\nassert isinstance(k, RSAPrivateKey), 'key'\nk.sign()\n"
    assert signs(tmp_path, code) == ["3 RSAPrivateKey"]


def test_isinstance_in_boolean_operators(tmp_path: Path) -> None:
    code = (
        "k = load()\n"
        "isinstance(k, RSAPrivateKey) and k.sign()\n"
        "k.sign()\n"
        "isinstance(k, RSAPrivateKey) or k.sign()\n"
        "not isinstance(k, RSAPrivateKey) or k.sign()\n"
        "if isinstance(k, RSAPrivateKey) and c:\n"
        "    k.sign()\n"
        "if isinstance(k, RSAPrivateKey) or c:\n"
        "    k.sign()\n"
        "if isinstance(k, RSAPrivateKey) and c or d:\n"
        "    k.sign()\n"
    )
    assert signs(tmp_path, code) == [
        "2 RSAPrivateKey",
        "5 RSAPrivateKey",
        "7 RSAPrivateKey",
    ]


def test_what_does_not_narrow(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def f(self, k):\n"
        "        if isinstance(self.k, RSAPrivateKey):\n"
        "            self.k.sign()\n"
        "        if isinstance(k, (RSAPrivateKey, EllipticCurvePrivateKey)):\n"
        "            k.sign()\n"
        "        if isinstance(k, load):\n"
        "            k.sign()\n"
    )
    assert signs(tmp_path, code) == []


def test_try_import_without_a_fallback_keeps_the_import(tmp_path: Path) -> None:
    code = (
        "try:\n"
        "    from hashlib import HASH\n"
        "    available = True\n"
        "except ImportError:\n"
        "    available = False\n"
        "def f(h: HASH):\n"
        "    h.update()\n"
        "if available:\n"
        "    class A:\n"
        "        def g(self, h: HASH):\n"
        "            h.update()\n"
    )
    assert sites(tmp_path, code) == [
        "HASH HASH",
        "HASH HASH",
        "h.update HASH.update",
        "h.update HASH.update",
    ]


def test_except_entry_joins_what_the_body_bound(tmp_path: Path) -> None:
    code = (
        "try:\n"
        "    h = md5()\n"
        "    risky()\n"
        "except E:\n"
        "    h.update()\n"
        "try:\n"
        "    g = md5()\n"
        "    g = ctx()\n"
        "except E:\n"
        "    g.update()\n"
        "    g.wrap_socket()\n"
    )
    assert sites(tmp_path, code) == ["h.update HASH.update"]


def test_except_entry_sees_what_a_nested_try_bound(tmp_path: Path) -> None:
    code = (
        "h = md5()\n"
        "try:\n"
        "    try:\n"
        "        h = ctx()\n"
        "    finally:\n"
        "        pass\n"
        "    risky()\n"
        "except E:\n"
        "    h.update()\n"
    )
    assert sites(tmp_path, code) == []


DEPTH = 3000
NESTED = {
    "lists": "d = " + "[" * DEPTH + "1" + "]" * DEPTH,
    "dictionaries": "d = " + '{"a": ' * DEPTH + "1" + "}" * DEPTH,
    "parentheses": "d = " + "(" * DEPTH + "1" + ")" * DEPTH,
    "conditional expressions": "d = " + "1 if c else " * DEPTH + "1",
    "conditions": "d = " + "(1 if c else " * DEPTH + "1" + ")" * DEPTH,
    "calls": "d = " + "f(" * DEPTH + "1" + ")" * DEPTH,
    "keyword arguments": "d = " + "f(x=" * DEPTH + "1" + ")" * DEPTH,
    "casts": "import typing\nd = " + "typing.cast(int, " * DEPTH + "1" + ")" * DEPTH,
    "getattr": "d = " + "getattr(" * DEPTH + "x" + ', "a")' * DEPTH,
    "isinstance": "d = " + "isinstance(" * DEPTH + "x" + ", int)" * DEPTH,
    "super": "d = " + "super(" * DEPTH + ")" * DEPTH,
    "__import__": "d = " + "__import__(" * DEPTH + '"x"' + ")" * DEPTH,
    "walrus": "d = " + "(a := " * DEPTH + "1" + ")" * DEPTH,
    "await": "async def g():\n    d = " + "await " * DEPTH + "x",
    "operators": "d = " + "1 + (" * DEPTH + "1" + ")" * DEPTH,
    "boolean operators": "d = " + "a and (" * DEPTH + "b" + ")" * DEPTH,
    "if conditions": "if " + "a and (" * DEPTH + "b" + ")" * DEPTH + ":\n    pass",
    "assertions": "assert " + "a and (" * DEPTH + "b" + ")" * DEPTH,
    "comprehensions": "d = " + "[" * DEPTH + "x" + " for x in y]" * DEPTH,
    "lambda defaults": "d = " + "lambda x=" * DEPTH + "1: 1" * DEPTH,
    "annotations": "d: " + "Optional[" * DEPTH + "int" + "]" * DEPTH,
    "string annotations": 'd: "' + "Optional[" * DEPTH + "int" + "]" * DEPTH + '"',
    "unions": "d: " + "Optional[int | " * DEPTH + "int" + "]" * DEPTH,
    "result annotations": "def g() -> "
    + "Optional[" * DEPTH
    + "int"
    + "]" * DEPTH
    + ":\n    pass",
    "defaults": "def g(x=" + "f(" * DEPTH + ")" * DEPTH + "):\n    pass",
    "decorators": "@" + "f(" * DEPTH + ")" * DEPTH + "\ndef g():\n    pass",
    "bases": "class C(" + "f(" * DEPTH + ")" * DEPTH + "):\n    pass",
    "if statements": "".join("    " * i + "if c:\n" for i in range(DEPTH))
    + "    " * DEPTH
    + "pass",
    "classes": "".join("    " * i + "class C:\n" for i in range(DEPTH))
    + "    " * DEPTH
    + "pass",
    "decorated classes": "".join(
        "    " * i + "@d\n" + "    " * i + "class C:\n" for i in range(DEPTH)
    )
    + "    " * DEPTH
    + "pass",
    "inferred results": "".join(
        f"def f{i}():\n    return f{i + 1}()\n" for i in range(DEPTH)
    )
    + f"def f{DEPTH}():\n    return md5()\ndef main():\n    f0().update()",
}


@pytest.mark.parametrize("code", NESTED.values(), ids=NESTED.keys())
def test_deeply_nested_code(tmp_path: Path, code: str) -> None:
    # Generated code and parser test data nest deeper than recursion allows.
    found = sites(tmp_path, f"{code}\nmd5().update()\n")
    assert "md5().update HASH.update" in found


def test_results_inferred_through_a_long_chain_of_functions(tmp_path: Path) -> None:
    code = NESTED["inferred results"]
    assert sites(tmp_path, code) == ["f0().update HASH.update"]


def test_a_deeply_nested_file_does_not_stop_the_scan(tmp_path: Path) -> None:
    (tmp_path / "deep.py").write_text(f"import hashlib\n{NESTED['conditions']}\n")
    (tmp_path / "main.py").write_text("import hashlib\nhashlib.md5()\n")
    findings = create_scanner(["python"]).scan([tmp_path]).findings
    assert [finding.text for finding in findings] == ["hashlib.md5"]
