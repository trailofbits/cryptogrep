import copy
from pathlib import Path

from javascript_catalog import GLOBAL, NODE, C, sites_of, targets

IMPORT = 'import { createHash, createCipheriv } from "crypto";\n'


def test_global_crypto(tmp_path: Path) -> None:
    code = (
        'crypto.subtle.digest("SHA-256", d);\n'
        "globalThis.crypto.getRandomValues(a);\n"
        "window.crypto.subtle.digest(a, d);\n"
        "self.crypto.getRandomValues(a);\n"
        "global.crypto.getRandomValues(a);\n"
    )
    assert sites_of(tmp_path, code) == [
        ("crypto.subtle.digest", "SubtleCrypto.digest", GLOBAL),
        ("globalThis.crypto.getRandomValues", "Crypto.getRandomValues", GLOBAL),
        ("window.crypto.subtle.digest", "SubtleCrypto.digest", GLOBAL),
        ("self.crypto.getRandomValues", "Crypto.getRandomValues", GLOBAL),
        ("global.crypto.getRandomValues", "Crypto.getRandomValues", GLOBAL),
    ]


def test_global_used_on_its_own_is_a_site(tmp_path: Path) -> None:
    code = "const s = crypto.subtle;\nf(crypto);\nconst c = window.crypto;\n"
    assert sites_of(tmp_path, code) == [
        ("crypto.subtle", "Crypto.subtle", GLOBAL),
        ("crypto", "crypto", GLOBAL),
        ("window.crypto", "crypto", GLOBAL),
    ]


def test_unknown_global_is_nothing(tmp_path: Path) -> None:
    code = "fetch(u);\nwindow.fetch(u);\nmissing.subtle.digest();\n"
    assert sites_of(tmp_path, code) == []


def test_bound_crypto_is_not_global(tmp_path: Path) -> None:
    code = (
        'const crypto = require("crypto");\ncrypto.subtle;\n'
        "function f(crypto) { crypto.subtle; }\n"
        "function g() { let crypto = {}; crypto.subtle; }\n"
        "const globalThis = {};\nglobalThis.crypto.subtle;\n"
    )
    assert sites_of(tmp_path, code, name="a.js") == [("crypto.subtle", "subtle", C)]


def test_global_type_reference(tmp_path: Path) -> None:
    code = "let k: CryptoKey;\nasync function f(): Promise<CryptoKey> {}\n"
    assert sites_of(tmp_path, code) == [
        ("CryptoKey", "CryptoKey", GLOBAL),
        ("CryptoKey", "CryptoKey", GLOBAL),
    ]


def test_type_parameters_hide_global_types(tmp_path: Path) -> None:
    code = (
        "function g<CryptoKey extends object>(k: CryptoKey): CryptoKey {\n"
        "  const x: CryptoKey = k;\n"
        "  return k;\n"
        "}\n"
        "const h = <CryptoKey,>(k: CryptoKey) => k;\n"
        "class C<CryptoKey> { m(k: CryptoKey) {} n<Crypto>(c: Crypto) {} }\n"
        "type A<CryptoKey> = { k: CryptoKey };\n"
        "interface I<CryptoKey> { k: CryptoKey; m<Crypto>(c: Crypto): void }\n"
        "type F = <CryptoKey>(k: CryptoKey) => void;\n"
        "let k: CryptoKey;\n"
    )
    assert sites_of(tmp_path, code) == [("CryptoKey", "CryptoKey", GLOBAL)]


def test_declare_binds_names(tmp_path: Path) -> None:
    code = (
        "export {};\n"
        "declare const crypto: { subtle: { digest(a: string): void } };\n"
        'crypto.subtle.digest("MD5");\n'
        "declare var window: { crypto: number };\n"
        "window.crypto;\n"
        "declare class CryptoKey {}\n"
        "let k: CryptoKey;\n"
        "function f() { crypto.subtle; }\n"
    )
    assert sites_of(tmp_path, code) == []


def test_let_rebinding_joins(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h = createHash("a");\nif (c) h = other();\nh.update(d);\n'
        'let g = createHash("a");\nif (c) { g = createHash("b"); }\ng.update(d);\n'
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "createHash",
        "Hash.update",
    ]


def test_var_hoisting_and_function_hoisting(tmp_path: Path) -> None:
    code = IMPORT + (
        "function outer() {\n"
        "  mk().update(d);\n"
        '  if (c) { var h = createHash("md5"); }\n'
        "  h.update(d);\n"
        "}\n"
        'function mk() { return createHash("md5"); }\n'
    )
    assert targets(tmp_path, code) == [
        "Hash.update",
        "createHash",
        "Hash.update",
        "createHash",
    ]


def test_block_scope_and_tdz(tmp_path: Path) -> None:
    code = IMPORT + (
        'const h = createHash("md5");\n{ h.update(d); const h = 1; }\nh.digest();\n'
    )
    assert targets(tmp_path, code) == ["createHash", "Hash.digest"]


def test_switch(tmp_path: Path) -> None:
    code = IMPORT + (
        "let h;\n"
        "switch (x) {\n"
        '  case 1: h = createHash("a");\n'
        '  case 2: h = createHash("b"); break;\n'
        "  default: return;\n"
        "}\n"
        "h.update(d);\n"
        "let g;\n"
        'switch (x) { case 1: g = createHash("a"); break; case 2: g = 2; }\n'
        "g.update(d);\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "Hash.update",
        "createHash",
    ]


def test_switch_fall_through_joins(tmp_path: Path) -> None:
    code = IMPORT + (
        "let h = other();\n"
        "switch (x) {\n"
        '  case 1: h = createHash("a");\n'
        "  case 2: h.update(d); break;\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["createHash"]


def test_try_catch_finally(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h = createHash("a");\n'
        'try { h = other(); h = createHash("b"); } catch (e) { h.update(d); }\n'
        "h.digest();\n"
        'let g = createHash("a");\n'
        "try { g = other(); } finally { g.update(d); }\n"
    )
    assert targets(tmp_path, code) == ["createHash", "createHash", "createHash"]


def test_try_with_catch_that_returns(tmp_path: Path) -> None:
    code = IMPORT + (
        "function f() {\n"
        "  let h;\n"
        '  try { h = createHash("a"); } catch (e) { return; }\n'
        "  h.update(d);\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["createHash", "Hash.update"]


def test_loops(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h = createHash("a");\n'
        "for (const x of xs) { h.update(x); h = other(); }\n"
        "h.digest();\n"
        'let g = createHash("a");\n'
        "while (c) { g.update(d); }\n"
        "g.digest();\n"
        'let k = createHash("a");\n'
        "do { k.update(d); k = other(); } while (c);\n"
        "k.digest();\n"
        "for (let i = 0; i < 2; i++) { g.update(d); }\n"
        "for (const name in o) { g.update(name); }\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "Hash.update",
        "Hash.digest",
        "createHash",
        "Hash.update",
        "Hash.update",
    ]


def test_break_and_continue(tmp_path: Path) -> None:
    code = IMPORT + (
        "let h;\n"
        'while (c) { h = createHash("a"); if (x) break; h = 1; }\n'
        "h.update(d);\n"
    )
    assert targets(tmp_path, code) == ["createHash"]


def test_return_ends_a_path(tmp_path: Path) -> None:
    code = IMPORT + (
        "function f() {\n"
        '  let h = createHash("a");\n'
        "  if (c) { h = 1; return; }\n"
        "  h.update(d);\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["createHash", "Hash.update"]


def test_closure_sees_history(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h;\nconst f = () => h.update(d);\nh = createHash("a");\n'
        'let g = createHash("a");\nfunction k() { g.update(d); }\ng = other();\n'
    )
    assert targets(tmp_path, code) == ["createHash", "createHash", "Hash.update"]


def test_logical_and_ternary_join(tmp_path: Path) -> None:
    code = IMPORT + (
        '(c ? createHash("a") : createHash("b")).update(d);\n'
        '(x ?? createHash("a")).update(d);\n'
        '(c ? createHash("a") : other()).update(d);\n'
        'const h = createHash("a");\n'
        "(h || h).update(d);\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "Hash.update",
        "createHash",
        "createHash",
        "createHash",
        "Hash.update",
    ]


def test_optional_chaining_and_non_null(tmp_path: Path) -> None:
    code = IMPORT + (
        'const h = createHash("a");\nh?.update(d);\nh!.digest();\n'
        "crypto?.subtle?.digest(a, d);\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "Hash.update",
        "Hash.digest",
        "SubtleCrypto.digest",
    ]


def test_assignment_expression_value(tmp_path: Path) -> None:
    code = IMPORT + 'let h;\n(h = createHash("a")).update(d);\nh.digest();\n'
    assert targets(tmp_path, code) == ["createHash", "Hash.update", "Hash.digest"]


def test_logical_assignment(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h = createHash("a");\nh ??= other();\nh.update(d);\n'
        'let g;\ng ||= createHash("a");\ng.update(d);\n'
    )
    assert targets(tmp_path, code) == ["createHash", "createHash", "Hash.update"]


def test_a_name_leading_to_an_unlisted_field_is_not_a_site(tmp_path: Path) -> None:
    data = copy.deepcopy(NODE)
    symbols = data["modules"]["globalThis"]["symbols"]
    symbols.remove("Crypto.subtle")
    code = 'crypto.subtle.digest("SHA-256", d);\nconst s = crypto.subtle;\n'
    assert sites_of(tmp_path, code, data) == [
        ("crypto.subtle.digest", "SubtleCrypto.digest", GLOBAL)
    ]


def test_nullish_path(tmp_path: Path) -> None:
    from javascript_catalog import scanned_sites

    for missing in ("null", "undefined"):
        for code in (
            f'let x="md5"; if(b) x={missing};',
            'let x; if(b) x="md5";',
            f'let x; if(b) x={missing}; else x="md5";',
            f'let x; if(b) x="md5"; else x={missing};',
        ):
            (call,) = scanned_sites(tmp_path, IMPORT + code + "createHash(x);")
            assert call.target.name == "createHash"
            assert call.arguments == ()
