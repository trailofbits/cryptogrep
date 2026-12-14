import copy
from pathlib import Path

from javascript_catalog import CRYPTO, GLOBAL, NC, NODE, C, sites_of, targets


def test_namespace_import(tmp_path: Path) -> None:
    code = 'import * as c from "crypto";\nc.createHash("md5");\n'
    assert sites_of(tmp_path, code) == [("c.createHash", "createHash", C)]


def test_named_import_with_alias(tmp_path: Path) -> None:
    code = (
        'import { createHash as ch, createSign } from "node:crypto";\n'
        'ch("md5").update(d);\ncreateSign("sha256");\n'
    )
    assert sites_of(tmp_path, code) == [
        ("ch", "createHash", NC),
        ('ch("md5").update', "Hash.update", CRYPTO),
        ("createSign", "createSign", NC),
    ]


def test_default_import_is_namespace(tmp_path: Path) -> None:
    code = 'import crypto from "crypto";\ncrypto.createHash("md5");\n'
    assert sites_of(tmp_path, code) == [("crypto.createHash", "createHash", C)]


def test_default_import_with_catalog_default(tmp_path: Path) -> None:
    code = 'import jwt, { sign } from "jsonwebtoken";\njwt(k);\nsign(p, k);\n'
    assert sites_of(tmp_path, code) == [
        ("jwt", "default", ["jsonwebtoken"]),
        ("sign", "sign", ["jsonwebtoken"]),
    ]


def test_type_only_imports(tmp_path: Path) -> None:
    code = (
        'import type { Hash } from "crypto";\n'
        'import { type KeyObject } from "crypto";\n'
        "let h: Hash;\nlet k: KeyObject;\n"
    )
    assert sites_of(tmp_path, code) == [
        ("Hash", "Hash", C),
        ("KeyObject", "KeyObject", C),
    ]


def test_specifier_spellings(tmp_path: Path) -> None:
    code = (
        'import * as a from "crypto";\nimport * as b from "node:crypto";\n'
        'import * as c from "./crypto";\nimport * as d from "crypto-js";\n'
        "a.getHashes();\nb.getHashes();\nc.getHashes();\nd.getHashes();\n"
    )
    assert targets(tmp_path, code) == ["getHashes", "getHashes"]


def test_require_forms(tmp_path: Path) -> None:
    code = (
        'const c = require("crypto");\n'
        'const { createHash: ch, getHashes } = require("node:crypto");\n'
        'c.createHash("md5");\nch("md5");\ngetHashes();\n'
        'require("crypto").createHash("md5");\n'
        'const { webcrypto: { subtle } } = require("crypto");\n'
        'subtle.digest("SHA-256", d);\n'
    )
    assert sites_of(tmp_path, code, name="a.js") == [
        ("c.createHash", "createHash", C),
        ("ch", "createHash", NC),
        ("getHashes", "getHashes", NC),
        ('require("crypto").createHash', "createHash", C),
        ("subtle", "Crypto.subtle", GLOBAL),
        ("subtle.digest", "SubtleCrypto.digest", GLOBAL),
    ]


def test_destructured_require_records_each_name(tmp_path: Path) -> None:
    code = 'const { createHash, webcrypto } = require("crypto");\n'
    assert sites_of(tmp_path, code, name="a.js") == []


def test_shadowed_require(tmp_path: Path) -> None:
    code = (
        'function f(require) { require("crypto").createHash("md5"); }\n'
        'function require() {}\nrequire("crypto").getHashes();\n'
    )
    assert sites_of(tmp_path, code, name="a.js") == []


def test_computed_specifier_binds_nothing(tmp_path: Path) -> None:
    code = (
        "const a = require(name);\na.createHash();\n"
        "const b = await import(`${x}`);\nb.createHash();\n"
        'const c = require("cry" + "pto");\nc.createHash();\n'
    )
    assert sites_of(tmp_path, code) == []


def test_import_equals_require(tmp_path: Path) -> None:
    code = 'import c = require("crypto");\nc.createHash("md5");\n'
    assert sites_of(tmp_path, code) == [("c.createHash", "createHash", C)]


def test_import_alias(tmp_path: Path) -> None:
    code = 'import * as c from "crypto";\nimport H = c.Hash;\nlet h: H;\nh.digest();\n'
    assert sites_of(tmp_path, code) == [
        ("H", "Hash", C),
        ("h.digest", "Hash.digest", C),
    ]


def test_dynamic_import(tmp_path: Path) -> None:
    code = (
        'const c = await import("node:crypto");\nc.createHash("sha1");\n'
        'import("crypto").then(m => m.createHash("md5"));\n'
    )
    assert sites_of(tmp_path, code) == [("c.createHash", "createHash", NC)]


def test_named_reexport_is_a_site(tmp_path: Path) -> None:
    code = (
        'export { createSign, createHash as h, unknownName } from "crypto";\n'
        'export * from "crypto";\nexport * as c from "crypto";\n'
    )
    assert sites_of(tmp_path, code) == [
        ("createSign", "createSign", C),
        ("createHash", "createHash", C),
    ]


def test_imports_are_not_sites(tmp_path: Path) -> None:
    code = (
        'import crypto, { createHash, Hash } from "crypto";\n'
        'import * as tls from "tls";\nimport "crypto";\n'
        'const c = require("crypto");\n'
    )
    assert sites_of(tmp_path, code) == []


def test_import_binds_where_it_runs(tmp_path: Path) -> None:
    code = (
        'let c = require("./local");\n'
        'if (x) { c = require("crypto"); }\n'
        "c.createHash();\n"
        'let d;\nif (x) { d = require("crypto"); }\n'
        'else { d = require("node:crypto"); }\n'
        "d.createHash();\n"
    )
    assert sites_of(tmp_path, code, name="a.js") == [
        ("d.createHash", "createHash", CRYPTO)
    ]


def test_es_imports_are_hoisted(tmp_path: Path) -> None:
    code = 'createHash("md5");\nimport { createHash } from "crypto";\n'
    assert targets(tmp_path, code) == ["createHash"]


def test_unknown_package_member_is_nothing(tmp_path: Path) -> None:
    data = copy.deepcopy(NODE)
    code = 'import * as x from "other";\nx.createHash("md5");\n'
    assert sites_of(tmp_path, code, data) == []
