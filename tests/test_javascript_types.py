from pathlib import Path

from javascript_catalog import CRYPTO, GLOBAL, C, sites_of, targets

IMPORT = (
    'import * as crypto from "crypto";\n'
    'import { createHash, createCipheriv } from "crypto";\n'
)


def test_chain_from_returns(tmp_path: Path) -> None:
    code = IMPORT + 'createHash("sha256").update(x).digest("hex");\n'
    assert sites_of(tmp_path, code) == [
        ("createHash", "createHash", C),
        ('createHash("sha256").update', "Hash.update", CRYPTO),
        ('createHash("sha256").update(x).digest', "Hash.digest", CRYPTO),
    ]


def test_argument_dependent_result(tmp_path: Path) -> None:
    code = IMPORT + (
        'createCipheriv("aes-256-gcm", k, iv).getAuthTag();\n'
        "createCipheriv(alg, k, iv).getAuthTag();\n"
        'createCipheriv("aes-256-cbc", k, iv).getAuthTag();\n'
        'createCipheriv("aes-256-cbc", k, iv).final();\n'
    )
    assert targets(tmp_path, code) == [
        "createCipheriv",
        "CipherGCM.getAuthTag",
        "createCipheriv",
        "createCipheriv",
        "createCipheriv",
        "Cipheriv.final",
    ]


def test_await_is_transparent(tmp_path: Path) -> None:
    code = (
        "async function f() {\n"
        "  const k = await crypto.subtle.generateKey(a, true, u);\n"
        "  k.algorithm;\n"
        "  (await crypto.subtle.generateKey(a, true, u)).algorithm;\n"
        "}\n"
    )
    assert targets(tmp_path, code) == [
        "SubtleCrypto.generateKey",
        "CryptoKey.algorithm",
        "SubtleCrypto.generateKey",
        "CryptoKey.algorithm",
    ]


def test_annotations(tmp_path: Path) -> None:
    code = IMPORT + (
        "let h: crypto.Hash = make();\nh.update(d);\n"
        "function f(p: crypto.Hash): crypto.KeyObject { p.digest(); }\n"
        "f(x).export();\n"
        "(x as crypto.Hash).digest();\n"
        "(<crypto.Hash>x).digest();\n"
        "(x satisfies crypto.Hash).digest();\n"
    )
    # The annotations of a function declaration are walked where it is
    # hoisted to, the start of the module.
    assert sites_of(tmp_path, code) == [
        ("crypto.Hash", "Hash", C),
        ("crypto.KeyObject", "KeyObject", C),
        ("crypto.Hash", "Hash", C),
        ("h.update", "Hash.update", C),
        ("f(x).export", "KeyObject.export", C),
        ("crypto.Hash", "Hash", C),
        ("(x as crypto.Hash).digest", "Hash.digest", C),
        ("crypto.Hash", "Hash", C),
        ("(<crypto.Hash>x).digest", "Hash.digest", C),
        ("crypto.Hash", "Hash", C),
        ("(x satisfies crypto.Hash).digest", "Hash.digest", C),
        ("p.digest", "Hash.digest", C),
    ]


def test_annotation_wins_over_initialiser(tmp_path: Path) -> None:
    code = IMPORT + (
        'let h: crypto.KeyObject = createHash("md5");\nh.export();\nh.digest();\n'
    )
    assert targets(tmp_path, code) == ["KeyObject", "createHash", "KeyObject.export"]


def test_generic_annotations(tmp_path: Path) -> None:
    code = IMPORT + (
        "let m: Map<string, crypto.KeyObject>;\nm.export();\n"
        "let p: Promise<crypto.Hash>;\n(await p).digest();\n"
        "let o: crypto.Hash | undefined;\no.digest();\n"
        "let u: crypto.Hash | crypto.KeyObject;\nu.digest();\n"
        "let a: crypto.Hash[];\na.digest();\n"
    )
    assert targets(tmp_path, code) == [
        "KeyObject",
        "Hash",
        "Hash.digest",
        "Hash",
        "Hash.digest",
        "Hash",
        "KeyObject",
        "Hash",
    ]


def test_destructuring_from_value(tmp_path: Path) -> None:
    code = (
        "const { subtle } = crypto;\n"
        'subtle.digest("SHA-256", d);\n'
        "const { subtle: s = other } = crypto;\n"
        "s.digest(a, d);\n"
        "const { getRandomValues } = window.crypto;\n"
    )
    assert sites_of(tmp_path, code) == [
        ("subtle", "Crypto.subtle", GLOBAL),
        ("subtle.digest", "SubtleCrypto.digest", GLOBAL),
        ("subtle", "Crypto.subtle", GLOBAL),
        ("getRandomValues", "Crypto.getRandomValues", GLOBAL),
    ]


def test_constructions(tmp_path: Path) -> None:
    code = IMPORT + "const k = new crypto.KeyObject(1);\nk.export();\nnew Other();\n"
    sites = sites_of(tmp_path, code)
    assert sites == [
        ("crypto.KeyObject", "KeyObject", C),
        ("k.export", "KeyObject.export", C),
    ]


def test_construction_flag_and_arguments(tmp_path: Path) -> None:
    from javascript_catalog import scanned_sites

    from cryptogrep.model import Literal

    code = IMPORT + 'new crypto.KeyObject("x");\nlet k: crypto.KeyObject;\n'
    first, second = scanned_sites(tmp_path, code)
    assert (first.construction, first.arguments) == (True, (Literal("x"),))
    assert (second.construction, second.arguments) == (False, ())


def test_static_member_qualifier_is_not_a_site(tmp_path: Path) -> None:
    code = IMPORT + "crypto.KeyObject.from(k).export();\nconst K = crypto.KeyObject;\n"
    assert targets(tmp_path, code) == [
        "KeyObject.from",
        "KeyObject.export",
        "KeyObject",
    ]


def test_function_values(tmp_path: Path) -> None:
    code = (
        IMPORT
        + "util.promisify(crypto.generateKeyPair);\n"
        + 'const f = createHash;\nf("md5").digest();\n'
    )
    assert targets(tmp_path, code) == [
        "generateKeyPair",
        "createHash",
        "createHash",
        "Hash.digest",
    ]


def test_local_function_results(tmp_path: Path) -> None:
    code = IMPORT + (
        "function main() {\n"
        "  mk().update(d);\n"
        "  annotated().digest();\n"
        "  arrow().update(d);\n"
        "  twoWays().update(d);\n"
        "}\n"
        'function mk() { return createHash("md5"); }\n'
        "function annotated(): crypto.Hash { return other(); }\n"
        'const arrow = () => createHash("md5");\n'
        'function twoWays() { if (c) return createHash("a"); return other(); }\n'
    )
    assert targets(tmp_path, code) == [
        "Hash",
        "Hash.update",
        "Hash.digest",
        "Hash.update",
        "createHash",
        "createHash",
        "createHash",
    ]


def test_unknown_receiver_is_not_reported(tmp_path: Path) -> None:
    code = "x.update(d);\nx.digest();\nfoo().getAuthTag();\nthis.digest();\n"
    assert sites_of(tmp_path, code) == []


def test_string_key_member(tmp_path: Path) -> None:
    code = IMPORT + (
        'crypto["createHash"]("md5").digest();\ncrypto[name]("md5").digest();\n'
    )
    assert sites_of(tmp_path, code) == [
        ('crypto["createHash"]', "createHash", C),
        ('crypto["createHash"]("md5").digest', "Hash.digest", CRYPTO),
    ]


def test_sequence_and_comma(tmp_path: Path) -> None:
    code = IMPORT + '(0, createHash)("md5").digest();\n'
    assert targets(tmp_path, code) == ["createHash", "Hash.digest"]


def test_tagged_templates_and_operators_are_walked(tmp_path: Path) -> None:
    code = IMPORT + (
        'tag`${createHash("a")}`;\ntypeof createHash;\nvoid createHash("b");\n'
        'x + createHash("c").digest();\n'
    )
    assert targets(tmp_path, code) == [
        "createHash",
        "createHash",
        "createHash",
        "createHash",
        "Hash.digest",
    ]
