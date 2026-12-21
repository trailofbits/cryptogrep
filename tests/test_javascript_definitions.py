import json
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import Definition, TypeRef

PLUGIN = load_plugin("javascript")


def package(root: Path, data: dict[str, Any], files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(json.dumps(data), encoding="utf-8")
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def definitions(root: Path, name: str) -> dict[str, Definition]:
    found = PLUGIN.definitions(root / name, root)
    return {f"{d.module}:{d.name}": d for d in found}


NODE_TYPES = """\
declare module "node:crypto" {
    import * as stream from "node:stream";
    class Hash extends stream.Transform {
        private constructor();
        update(data: string): Hash;
        digest(): Buffer;
        #secret;
        private hidden(): void;
        protected kept(): Hash;
    }
    function createHash(algorithm: string, options?: HashOptions): Hash;
    interface HashOptions extends stream.TransformOptions { outputLength?: number }
    const subtle: webcrypto.SubtleCrypto;
    namespace webcrypto {
        interface SubtleCrypto {
            encrypt(algorithm: string, key: CryptoKey): Promise<ArrayBuffer>;
            generateKey(algorithm: string): Promise<CryptoKey>;
        }
        interface CryptoKey { readonly type: string }
    }
    type CipherGCMTypes = "aes-128-gcm" | "aes-256-gcm";
    interface Cipheriv { final(): Buffer }
    interface CipherGCM extends Cipheriv { getAuthTag(): Buffer }
    function createCipheriv(algorithm: CipherGCMTypes, key: string): CipherGCM;
    function createCipheriv(algorithm: "chacha20-poly1305", key: string): Cipheriv;
    function createCipheriv(algorithm: string, key: string): Cipheriv;
}
declare module "crypto" {
    export * from "node:crypto";
}
"""


def test_declare_module_blocks(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"crypto.d.ts": NODE_TYPES}
    )
    found = definitions(root, "crypto.d.ts")
    hash_type = found["node:crypto:Hash"]
    assert hash_type.is_type
    assert hash_type.bases == (TypeRef("node:stream", "Transform"),)
    assert found["node:crypto:Hash.update"].returns == (TypeRef("node:crypto", "Hash"),)
    assert found["node:crypto:createHash"].returns == (TypeRef("node:crypto", "Hash"),)
    assert found["node:crypto:subtle"].value_type == TypeRef(
        "node:crypto", "webcrypto.SubtleCrypto"
    )
    assert found["node:crypto:webcrypto"].is_type
    encrypt = found["node:crypto:webcrypto.SubtleCrypto.encrypt"]
    assert encrypt.returns == (TypeRef("globalThis", "ArrayBuffer"),)
    generate = found["node:crypto:webcrypto.SubtleCrypto.generateKey"]
    assert generate.returns == (TypeRef("node:crypto", "webcrypto.CryptoKey"),)
    assert found["node:crypto:webcrypto.CryptoKey.type"].is_field
    assert found["crypto:*"].reexport_of == TypeRef("node:crypto", "*")


def test_private_members_skipped(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"crypto.d.ts": NODE_TYPES}
    )
    found = definitions(root, "crypto.d.ts")
    assert "node:crypto:Hash.hidden" not in found
    assert "node:crypto:Hash.#secret" not in found
    assert "node:crypto:Hash.constructor" not in found
    assert "node:crypto:Hash.kept" in found


def test_literal_parameters(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"crypto.d.ts": NODE_TYPES}
    )
    overloads = [
        d.literal_parameters
        for d in PLUGIN.definitions(root / "crypto.d.ts", root)
        if d.name == "createCipheriv"
    ]
    gcm = TypeRef("node:crypto", "CipherGCM")
    cipher = TypeRef("node:crypto", "Cipheriv")
    assert overloads == [
        ((1, "aes-128-gcm", gcm), (1, "aes-256-gcm", gcm)),
        ((1, "chacha20-poly1305", cipher),),
        (),
    ]


def test_built_node_catalog(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"crypto.d.ts": NODE_TYPES}
    )
    modules = json.loads(build_catalog(PLUGIN, root, "Node.js", "1").catalog)["modules"]
    assert set(modules) == {"crypto"}
    crypto = modules["crypto"]
    assert crypto["paths"] == ["crypto", "node:crypto"]
    assert crypto["returns"]["createHash"] == [{"module": "crypto", "name": "Hash"}]
    assert crypto["returns"]["createCipheriv"] == [
        {"module": "crypto", "name": "Cipheriv"}
    ]
    assert crypto["argument_returns"]["createCipheriv"] == {
        "argument": 1,
        "strings": {
            "aes-128-gcm": [{"module": "crypto", "name": "CipherGCM"}],
            "aes-256-gcm": [{"module": "crypto", "name": "CipherGCM"}],
        },
    }
    assert crypto["parameter_types"]["createHash"] == {
        "2": {"module": "crypto", "name": "HashOptions"}
    }
    assert crypto["fields"]["subtle"] == {
        "module": "crypto",
        "name": "webcrypto.SubtleCrypto",
    }


def test_module_from_package_exports(tmp_path: Path) -> None:
    root = package(
        tmp_path / "jose",
        {
            "name": "jose",
            "types": "./dist/types/index.d.ts",
            "exports": {
                ".": {"types": "./dist/types/index.d.ts", "default": "./x.js"},
                "./jwk/thumbprint": {
                    "types": "./dist/types/jwk/thumbprint.d.ts",
                    "default": "./dist/webapi/jwk/thumbprint.js",
                },
                "./package.json": "./package.json",
            },
        },
        {
            "dist/types/index.d.ts": (
                "export { SignJWT } from './jwt/sign.js';\n"
                "export type { JWTHeaderParameters } from './types.d.ts';\n"
                "export * from './util/all.js';\n"
            ),
            "dist/types/jwk/thumbprint.d.ts": (
                "export declare function calculateJwkThumbprint(): Promise<string>;\n"
            ),
            "dist/types/jwt/sign.d.ts": (
                "import type * as types from '../types.d.ts';\n"
                "export declare class SignJWT implements types.ProduceJWT {\n"
                "    #private;\n"
                "    setIssuer(issuer: string): this;\n"
                "    setProtectedHeader(h: types.JWTHeaderParameters): this;\n"
                "    sign(key: types.CryptoKey | Uint8Array): Promise<string>;\n"
                "}\n"
            ),
            "dist/types/types.d.ts": (
                "export interface JWTHeaderParameters { alg: string }\n"
                "export interface ProduceJWT { setIssuer(issuer: string): this }\n"
                "export type CryptoKey = Extract<X, Y>;\n"
                "interface Hidden { a: string }\n"
            ),
            "dist/types/util/all.d.ts": "export declare const helper: number;\n",
        },
    )
    sign = definitions(root, "dist/types/jwt/sign.d.ts")
    assert sign["jose/dist/types/jwt/sign:SignJWT"].bases == (
        TypeRef("jose/dist/types/types", "ProduceJWT"),
    )
    # The file is not one the package exports: its names are private.
    assert sign["jose/dist/types/jwt/sign:SignJWT"].private
    assert sign["jose/dist/types/jwt/sign:SignJWT.setIssuer"].returns_this
    assert sign[
        "jose/dist/types/jwt/sign:SignJWT.setProtectedHeader"
    ].parameter_types == (
        frozenset({TypeRef("jose/dist/types/types", "JWTHeaderParameters")}),
    )
    thumbprint = definitions(root, "dist/types/jwk/thumbprint.d.ts")
    assert "jose/jwk/thumbprint:calculateJwkThumbprint" in thumbprint
    types = definitions(root, "dist/types/types.d.ts")
    assert types["jose/dist/types/types:Hidden"].private
    modules = json.loads(build_catalog(PLUGIN, root, "jose", "1").catalog)["modules"]
    jose = modules["jose"]
    # Fields are listed only when `--field` selects them.
    assert jose["symbols"] == [
        "JWTHeaderParameters",
        "SignJWT",
        "SignJWT.setIssuer",
        "SignJWT.setProtectedHeader",
        "SignJWT.sign",
        "helper",
    ]
    assert jose["returns"]["SignJWT.setProtectedHeader"] == [
        {"module": "jose", "name": "SignJWT"}
    ]
    assert jose["parameter_types"]["SignJWT.setProtectedHeader"] == {
        "1": {"module": "jose", "name": "JWTHeaderParameters"}
    }
    assert set(modules) == {"jose", "jose/jwk/thumbprint"}


def test_types_package_name(tmp_path: Path) -> None:
    for package_name, module in (
        ("@types/jsonwebtoken", "jsonwebtoken"),
        ("@types/a__b", "@a/b"),
    ):
        root = package(
            tmp_path / package_name,
            {"name": package_name, "types": "index.d.ts"},
            {"index.d.ts": "export declare function sign(p: string): string;\n"},
        )
        assert f"{module}:sign" in definitions(root, "index.d.ts")


def test_script_file_is_global(tmp_path: Path) -> None:
    root = package(
        tmp_path / "ts",
        {"name": "typescript"},
        {
            "lib.d.ts": (
                "interface Crypto { readonly subtle: SubtleCrypto; }\n"
                "interface SubtleCrypto { digest(a: string): Promise<ArrayBuffer>; }\n"
                "declare var crypto: Crypto;\n"
            )
        },
    )
    found = definitions(root, "lib.d.ts")
    assert found["globalThis:crypto"].value_type == TypeRef("globalThis", "Crypto")
    assert found["globalThis:Crypto.subtle"].value_type == TypeRef(
        "globalThis", "SubtleCrypto"
    )


def test_promise_and_this_results(tmp_path: Path) -> None:
    root = package(
        tmp_path / "p",
        {"name": "p", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "export interface K { a: string }\n"
                "export declare function load(): Promise<K>;\n"
                "export declare function maybe(): K | undefined;\n"
                "export declare function either(): K | string;\n"
                "export declare class B { chain(): this; }\n"
                "export declare function generic<T extends K>(x: T): T;\n"
                "export declare function result(): Result<K>;\n"
                "export interface Result<T> { value: T }\n"
            )
        },
    )
    found = definitions(root, "index.d.ts")
    k = TypeRef("p", "K")
    assert found["p:load"].returns == (k,)
    assert found["p:maybe"].returns == (k,)
    assert found["p:either"].returns == ()
    assert found["p:B.chain"].returns_this
    assert found["p:generic"].returns == ()
    assert found["p:result"].returns == (TypeRef("p", "Result"),)


def test_type_name_resolution_order(tmp_path: Path) -> None:
    root = package(
        tmp_path / "p",
        {"name": "p", "types": "index.d.ts"},
        {
            "index.d.ts": (
                'import { Imported } from "other";\n'
                "export interface Key { a: string }\n"
                "export declare namespace ns {\n"
                "    interface Key { b: string }\n"
                "    function inner(): Key;\n"
                "    function imported(): Imported;\n"
                "    function global(): CryptoKey;\n"
                "}\n"
                "export declare function outer(): Key;\n"
            )
        },
    )
    found = definitions(root, "index.d.ts")
    assert found["p:ns.inner"].returns == (TypeRef("p", "ns.Key"),)
    assert found["p:outer"].returns == (TypeRef("p", "Key"),)
    assert found["p:ns.imported"].returns == (TypeRef("other", "Imported"),)
    assert found["p:ns.global"].returns == (TypeRef("globalThis", "CryptoKey"),)


def test_export_equals_namespace(tmp_path: Path) -> None:
    root = package(
        tmp_path / "p",
        {"name": "p", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "declare namespace lib { function hash(): string; }\nexport = lib;\n"
            )
        },
    )
    modules = json.loads(build_catalog(PLUGIN, root, "p", "1").catalog)["modules"]
    assert "hash" in modules["p"]["symbols"]


def test_constructor_parameters(tmp_path: Path) -> None:
    root = package(
        tmp_path / "p",
        {"name": "p", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "export interface Options { a: string }\n"
                "export declare class Socket {\n"
                "    constructor(socket: string, options?: Options);\n"
                "    constructor(options: Options);\n"
                "}\n"
            )
        },
    )
    socket = definitions(root, "index.d.ts")["p:Socket"]
    options = frozenset({TypeRef("p", "Options")})
    assert socket.parameter_types == (options, options)


def test_parameter_types_per_overload(tmp_path: Path) -> None:
    root = package(
        tmp_path / "jwt",
        {"name": "@types/jsonwebtoken", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "export interface SignOptions { algorithm?: Algorithm }\n"
                'export type Algorithm = "HS256" | "none";\n'
                "export type Callback = (error: Error) => void;\n"
                "export declare function sign(\n"
                "    payload: string | Buffer | object,\n"
                "    key: null,\n"
                '    options?: SignOptions & { algorithm: "none" },\n'
                "): string;\n"
                "export declare function sign(\n"
                "    payload: string | object, key: string, callback: Callback,\n"
                "): void;\n"
                "export declare function any(\n"
                "    x: unknown, y: Record<string, string>,\n"
                "): void;\n"
            )
        },
    )
    found = PLUGIN.definitions(root / "index.d.ts", root)
    signs = [d.parameter_types for d in found if d.name == "sign"]
    options = frozenset({TypeRef("jsonwebtoken", "SignOptions")})
    assert signs == [(None, frozenset(), options), (None, frozenset(), frozenset())]
    [other] = [d.parameter_types for d in found if d.name == "any"]
    assert other == (None, None)


def test_module_files(tmp_path: Path) -> None:
    root = tmp_path / "types"
    package(
        root / "node",
        {"name": "@types/node"},
        {
            "stream.d.ts": 'declare module "node:stream" { class Transform {} }\n',
            "more/extra.d.mts": 'declare module "node:stream" {}\n',
            "more/extra.d.cts": 'declare module "node:stream" {}\n',
            "skip.d.xts": 'declare module "node:stream" {}\n',
            "extra.d.TS": 'declare module "node:stream" { class Extra {} }\n',
            "crypto.d.ts": 'declare module "node:crypto" {}\n',
        },
    )
    assert PLUGIN.module_files(root, "node:stream") == [
        root / "node/more/extra.d.cts",
        root / "node/more/extra.d.mts",
        root / "node/stream.d.ts",
    ]


def test_other_files_are_not_read(tmp_path: Path) -> None:
    root = package(
        tmp_path / "p",
        {"name": "p"},
        {"index.js": "export function f() {}\n", "a.ts": "export function g() {}\n"},
    )
    assert PLUGIN.definitions(root / "index.js", root) == []
    assert PLUGIN.definitions(root / "a.ts", root) == []


STREAM_TYPES = """\
declare module "node:stream" {
    import { EventEmitter } from "node:events";
    class Stream extends EventEmitter {
        pipe<T>(destination: T): T;
    }
    namespace Stream {
        class Readable extends Stream {
            read(): any;
        }
        class Writable extends Stream {
            write(chunk: any): boolean;
            end(): this;
        }
        class Duplex extends Stream {
            constructor();
        }
        interface Duplex extends Readable, Writable {}
        class Transform extends Duplex {}
        function finished(stream: Stream): void;
    }
    export = Stream;
}
declare module "stream" {
    import stream = require("node:stream");
    export = stream;
}
"""

EVENTS_TYPES = """\
declare module "node:events" {
    class EventEmitter {
        on(event: string): this;
    }
    export = EventEmitter;
}
"""


def test_export_equals_class_merged_with_namespace(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"stream.d.ts": STREAM_TYPES}
    )
    found = definitions(root, "stream.d.ts")
    assert found["node:stream:Transform"].reexport_of == TypeRef(
        "node:stream", "Stream.Transform"
    )
    assert found["node:stream:finished"].reexport_of == TypeRef(
        "node:stream", "Stream.finished"
    )
    # The class's own members are not names of the module.
    assert "node:stream:pipe" not in found


def test_import_require_and_export_equals_of_it(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node", {"name": "@types/node"}, {"stream.d.ts": STREAM_TYPES}
    )
    found = definitions(root, "stream.d.ts")
    assert found["stream:*"].reexport_of == TypeRef("node:stream", "*")


def test_import_require_names_a_module_in_types(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node",
        {"name": "@types/node"},
        {
            "crypto.d.ts": (
                'declare module "node:crypto" {\n'
                '    import stream = require("stream");\n'
                "    class Hash extends stream.Transform {}\n"
                "}\n"
            )
        },
    )
    found = definitions(root, "crypto.d.ts")
    assert found["node:crypto:Hash"].bases == (TypeRef("stream", "Transform"),)


def test_members_inherited_from_re_exported_type_sources(tmp_path: Path) -> None:
    types = package(
        tmp_path / "types",
        {"name": "@types/node"},
        {"stream.d.ts": STREAM_TYPES, "events.d.ts": EVENTS_TYPES},
    )
    library = package(
        tmp_path / "lib",
        {"name": "@types/node"},
        {
            "crypto.d.ts": (
                'declare module "node:crypto" {\n'
                '    import * as stream from "stream";\n'
                "    class Hash extends stream.Transform { digest(): string; }\n"
                "    class Sign extends stream.Writable { sign(): string; }\n"
                "}\n"
            )
        },
    )
    built = build_catalog(PLUGIN, library, "Node.js", "1", type_roots=[types])
    crypto = json.loads(built.catalog)["modules"]["node:crypto"]
    symbols = set(crypto["symbols"])
    assert {"Hash.write", "Hash.end", "Hash.pipe", "Hash.read", "Hash.on"} <= symbols
    assert {"Sign.write", "Sign.end", "Sign.pipe"} <= symbols
    assert "Sign.read" not in symbols
    assert crypto["returns"]["Hash.end"] == [{"module": "node:crypto", "name": "Hash"}]


def test_omit_has_the_members_of_its_type(tmp_path: Path) -> None:
    root = package(
        tmp_path / "node",
        {"name": "@types/node"},
        {
            "crypto.d.ts": (
                'declare module "node:crypto" {\n'
                "    class DiffieHellman {\n"
                "        generateKeys(): Buffer;\n"
                "        setPublicKey(key: Buffer): void;\n"
                "    }\n"
                "    const DiffieHellmanGroup: DiffieHellmanGroupConstructor;\n"
                "    interface DiffieHellmanGroupConstructor {\n"
                "        new (name: string): DiffieHellmanGroup;\n"
                "    }\n"
                '    type DiffieHellmanGroup = Omit<DiffieHellman, "setPublicKey">;\n'
                "    function getDiffieHellman(name: string): DiffieHellmanGroup;\n"
                "}\n"
            )
        },
    )
    found = definitions(root, "crypto.d.ts")
    assert found["node:crypto:DiffieHellmanGroup"].bases == (
        TypeRef("node:crypto", "DiffieHellman"),
    )
    crypto = json.loads(build_catalog(PLUGIN, root, "Node.js", "1").catalog)["modules"][
        "node:crypto"
    ]
    assert "DiffieHellmanGroup.generateKeys" in crypto["symbols"]
    assert crypto["returns"]["getDiffieHellman"] == [
        {"module": "node:crypto", "name": "DiffieHellmanGroup"}
    ]


def test_base_from_a_constructor_constant(tmp_path: Path) -> None:
    # jose declares its JWT builders on a base made by a constructor type.
    root = package(
        tmp_path / "jose",
        {"name": "jose", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "export interface ProduceJWT { setIssuer(issuer: string): this }\n"
                "declare const SignJWT_base: new (payload?: object) => ProduceJWT;\n"
                "export declare class SignJWT extends SignJWT_base {\n"
                "    sign(key: string): Promise<string>;\n"
                "}\n"
            )
        },
    )
    found = definitions(root, "index.d.ts")
    assert found["jose:SignJWT"].bases == (TypeRef("jose", "ProduceJWT"),)
    jose = json.loads(build_catalog(PLUGIN, root, "jose", "1").catalog)["modules"][
        "jose"
    ]
    assert "SignJWT.setIssuer" in jose["symbols"]
    assert jose["returns"]["SignJWT.setIssuer"] == [
        {"module": "jose", "name": "SignJWT"}
    ]


def test_type_aliases_of_object_and_conditional_types(tmp_path: Path) -> None:
    root = package(
        tmp_path / "jose",
        {"name": "jose", "types": "index.d.ts"},
        {
            "index.d.ts": (
                "export type JWK = { kty?: string; alg?: string };\n"
                "export type CryptoKey = typeof globalThis extends {\n"
                "    CryptoKey: infer T } ? T : never;\n"
                "export type KeyInput = CryptoKey | JWK;\n"
                "export type Secret<A extends string> =\n"
                "    A extends 'dir' ? JWK : CryptoKey;\n"
                "export declare function importJWK(jwk: JWK): Promise<CryptoKey>;\n"
            )
        },
    )
    found = definitions(root, "index.d.ts")
    assert found["jose:JWK"].is_type
    assert found["jose:JWK.alg"].is_field
    assert found["jose:CryptoKey"].is_type
    assert "jose:KeyInput" not in found
    # A generic conditional type depends on its type argument.
    assert "jose:Secret" not in found
    assert found["jose:importJWK"].returns == (TypeRef("jose", "CryptoKey"),)
