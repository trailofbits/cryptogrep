from pathlib import Path

from javascript_catalog import sites_of, targets

IMPORT = 'import { createHash, KeyObject, Hash } from "crypto";\n'
JOSE = 'import { SignJWT } from "jose";\n'


def test_this_fields_from_constructor(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  constructor() { this.h = createHash("sha1"); }\n'
        "  f() { this.h.update(d); }\n"
        "}\n"
    )
    assert targets(tmp_path, code, name="a.js") == ["createHash", "Hash.update"]


def test_ts_field_annotations_and_parameter_properties(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        "  private h!: Hash;\n"
        "  constructor(private k: KeyObject, readonly n: number) {}\n"
        "  f() { this.h.digest(); this.k.export(); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == [
        "Hash",
        "KeyObject",
        "Hash.digest",
        "KeyObject.export",
    ]


def test_fields_joined_over_methods(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  a() { this.h = createHash("sha1"); }\n'
        "  b() { this.h = other(); }\n"
        "  c() { this.h.update(d); }\n"
        '  d() { this.g = createHash("md5"); }\n'
        "  e() { this.g.update(d); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "Hash.update",
    ]


def test_field_initialisers(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  #h = createHash("md5");\n'
        '  g = createHash("md5");\n'
        "  f() { this.#h.update(d); this.g.digest(); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "Hash.update",
        "Hash.digest",
    ]


def test_extends_catalog_class(tmp_path: Path) -> None:
    code = JOSE + (
        "class S extends SignJWT {\n"
        "  f() { this.sign(k); super.sign(k); this.setIssuer(i).sign(k); }\n"
        "}\n"
        "new S(c).sign(k);\n"
    )
    assert sites_of(tmp_path, code) == [
        ("SignJWT", "SignJWT", ["jose"]),
        ("new S(c).sign", "SignJWT.sign", ["jose"]),
        ("this.sign", "SignJWT.sign", ["jose"]),
        ("super.sign", "SignJWT.sign", ["jose"]),
        ("this.setIssuer", "SignJWT.setIssuer", ["jose"]),
        ("this.setIssuer(i).sign", "SignJWT.sign", ["jose"]),
    ]


def test_override_hides_catalog_method(tmp_path: Path) -> None:
    code = JOSE + (
        "class S extends SignJWT {\n"
        "  sign(k) { return 1; }\n"
        "  f() { this.sign(k); super.sign(k); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["SignJWT", "SignJWT.sign"]


def test_implements_is_a_type_reference(tmp_path: Path) -> None:
    code = IMPORT + "class A implements Hash { f() {} }\n"
    assert targets(tmp_path, code) == ["Hash"]


def test_static_members(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  static h = createHash("md5");\n'
        '  static mk(): Hash { return createHash("sha1"); }\n'
        "}\n"
        "A.h.update(d);\nA.mk().digest();\n"
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "Hash",
        "Hash.update",
        "Hash.digest",
        "createHash",
    ]


def test_class_expression(tmp_path: Path) -> None:
    code = IMPORT + (
        "const A = class {\n"
        '  constructor() { this.h = createHash("sha1"); }\n'
        "  f() { this.h.update(d); }\n"
        "};\n"
        "function g() { new A().h.digest(); }\n"
    )
    # The hoisted function's body is walked first.
    assert targets(tmp_path, code, name="a.js") == [
        "Hash.digest",
        "createHash",
        "Hash.update",
    ]


def test_object_literal_methods_are_closures(tmp_path: Path) -> None:
    code = IMPORT + (
        "let h;\n"
        "const o = { run() { h.update(d); }, arrow: () => h.digest() };\n"
        'h = createHash("md5");\n'
    )
    assert targets(tmp_path, code, name="a.js") == [
        "createHash",
        "Hash.update",
        "Hash.digest",
    ]


def test_private_names(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  #h = createHash("md5");\n'
        "  #make() { return this.#h; }\n"
        "  f() { this.#make().update(d); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["createHash", "Hash.update"]


def test_methods_see_fields_through_local_bases(tmp_path: Path) -> None:
    code = IMPORT + (
        'class A { constructor() { this.h = createHash("a"); } }\n'
        "class B extends A { f() { this.h.update(d); } }\n"
    )
    assert targets(tmp_path, code, name="a.js") == ["createHash", "Hash.update"]


def test_getter(tmp_path: Path) -> None:
    code = IMPORT + (
        "class A {\n"
        '  get h(): Hash { return createHash("a"); }\n'
        "  f() { this.h.update(d); }\n"
        "}\n"
    )
    assert targets(tmp_path, code) == ["Hash", "createHash", "Hash.update"]
