import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

posix_recipe = pytest.mark.skipif(
    os.name != "posix", reason="requires POSIX sh and tools"
)
COMMON = Path(__file__).parent.parent / "scripts" / "catalogs" / "common.sh"


def git(repository: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-C", str(repository), *arguments], check=True, capture_output=True
    )


def repository(src: Path) -> Path:
    path = src / "lib"
    path.mkdir()
    git(path, "init", "-q")
    return path


def commit(repository: Path, *tags: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    git(repository, *identity, "commit", "-q", "--allow-empty", "-m", "commit")
    for tag in tags:
        git(repository, "tag", tag)


def checkout(src: Path, tag: str) -> subprocess.CompletedProcess[str]:
    """Runs common.sh's `checkout` of the clone `src/lib` at `tag`."""
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout unused {tag} lib\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_checkout_accepts_any_tag_of_the_commit(tmp_path: Path) -> None:
    # Monorepos tag several modules on one commit.
    commit(repository(tmp_path), "a/v1.0.0", "b/v2.0.0")
    for tag in ("a/v1.0.0", "b/v2.0.0"):
        result = checkout(tmp_path, tag)
        assert result.returncode == 0, result.stderr


@posix_recipe
def test_checkout_rejects_another_commit(tmp_path: Path) -> None:
    lib = repository(tmp_path)
    commit(lib, "v1")
    commit(lib, "v2")
    assert checkout(tmp_path, "v2").returncode == 0
    assert checkout(tmp_path, "v1").returncode != 0


@posix_recipe
def test_checkouts_make_a_relative_src_absolute(tmp_path: Path) -> None:
    # Recipes link files of the checkout from elsewhere, so a relative SRC
    # would make broken links.
    lib = repository(tmp_path)
    commit(lib, "v1")
    sha = subprocess.run(
        ["git", "-C", str(lib), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    for call in ("checkout unused v1 lib", f"checkout_commit unused {sha} lib"):
        script = (
            "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
            f'. "{COMMON}"\n{call}\necho "$src"\n'
        )
        result = subprocess.run(
            ["sh", "-c", script],
            env={**os.environ, "SRC": "."},
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == str(tmp_path.resolve())


def test_recipes_replace_catalogs_only_after_a_build() -> None:
    # A recipe writes its catalogs to $tmp and moves them into place when
    # every build has succeeded, so a failed build leaves them as they were.
    for recipe in COMMON.parent.glob("*.sh"):
        text = recipe.read_text(encoding="utf-8")
        assert not re.search(r">\s*\"?src/", text), recipe.name
        assert "out=src/" not in text, recipe.name


def checkout_commit(src: Path, sha: str) -> subprocess.CompletedProcess[str]:
    """Runs common.sh's `checkout_commit` of the clone `src/lib` at `sha`."""
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout_commit unused {sha} lib\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_checkout_commit_rejects_another_commit(tmp_path: Path) -> None:
    lib = repository(tmp_path)
    commit(lib)
    first = subprocess.run(
        ["git", "-C", str(lib), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    commit(lib)
    assert checkout_commit(tmp_path, first).returncode != 0
    git(lib, "checkout", "-q", first)
    result = checkout_commit(tmp_path, first)
    assert result.returncode == 0, result.stderr


def maven_sources(src: Path, digest: str) -> subprocess.CompletedProcess[str]:
    """
    Runs common.sh's `maven_sources` of `lib-1.0-sources.jar` in `src`, and
    lists the unpacked files.
    """
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\nmaven_sources org.example lib 1.0 {digest} lib\n'
        'cd "$src/lib" && find . -type f | sort\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_maven_sources_checks_the_digest(tmp_path: Path) -> None:
    jar = tmp_path / "lib-1.0-sources.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("org/example/A.java", "class A {}\n")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    result = maven_sources(tmp_path, digest)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "./org/example/A.java\n"
    result = maven_sources(tmp_path, "0" * 64)
    assert result.returncode != 0
    assert result.stdout == ""


NAMES_H = """\
/*-
 * Symmetric ciphers
 * -----------------
 */
#define PROV_NAMES_AES_128_GCM "AES-128-GCM:id-aes128-GCM:2.16.840.1.101.3.4.1.6"
#define PROV_NAMES_DES_EDE3_CBC "DES-EDE3-CBC:DES3:1.2.840.113549.3.7"
#define PROV_NAMES_FOO "FOO-CBC"
/*-
 * Digests
 * -------
 */
#define PROV_NAMES_SHA2_256 "SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1"
"""


def test_openssl_names_drafts_tables(tmp_path: Path) -> None:
    files = {
        "providers/implementations/include/prov/names.h": NAMES_H,
        "include/openssl/obj_mac.h": (
            '#define SN_des_ede3_cbc "DES-EDE3-CBC"\n'
            '#define LN_des_ede3_cbc "des-ede3-cbc"\n'
        ),
        "crypto/evp/c_allc.c": 'EVP_add_cipher_alias(SN_des_ede3_cbc, "des3x");\n',
        "providers/common/capabilities.c": (
            'TLS_GROUP_ENTRY("secp256r1", "prime256v1", "EC", 22),\n'
            'TLS_GROUP_ENTRY("x25519", "X25519", "X25519", 28),\n'
        ),
        "include/openssl/tls1.h": (
            '#define TLS1_3_RFC_AES_128_GCM_SHA256 "TLS_AES_128_GCM_SHA256"\n'
        ),
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    script = Path(__file__).parent.parent / "scripts" / "catalogs" / "openssl_names.py"
    result = subprocess.run(
        [sys.executable, str(script), str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    tables = json.loads(result.stdout)["tables"]
    ciphers = tables["evp-ciphers"]
    assert ciphers["case"] == "insensitive"
    des3 = {
        "algorithm": "3DES",
        "key_bits": 168,
        "mode": "cbc",
        "primitive": "block-cipher",
        "note": "UNSURE: guessed from 'DES-EDE3-CBC'",
    }
    # The long name differs from the short one only in case.
    assert {k: v for k, v in ciphers["strings"].items() if v == des3} == {
        "1.2.840.113549.3.7": des3,
        "DES-EDE3-CBC": des3,
        "DES3": des3,
        "des3x": des3,
    }
    assert ciphers["strings"]["FOO-CBC"] == {
        "note": "UNSURE: no registry match for 'FOO-CBC'"
    }
    assert tables["evp-digests"]["strings"]["SHA2-256"] == {"algorithm": "SHA-256"}
    groups = tables["tls-groups"]
    assert groups["split"] == {"separator": ":", "join": "list"}
    assert groups["strings"] == {
        "secp256r1": [{"algorithm": "ECDH", "curve": "P-256"}],
        "x25519": [{"algorithm": "X25519"}],
    }
    assert list(tables["tls13-suites"]["strings"]) == ["TLS_AES_128_GCM_SHA256"]


SCRIPTS = COMMON.parent


def npm_package(src: Path, integrity: str) -> subprocess.CompletedProcess[str]:
    """
    Runs common.sh's `npm_package` of `@types/lib` 1.0 from the tarball in
    `src`, and lists the unpacked files.
    """
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\nnpm_package @types/lib 1.0 {integrity} lib\n'
        'cd "$src/lib" && find . -type f | sort\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_npm_package_checks_the_integrity(tmp_path: Path) -> None:
    import base64
    import tarfile

    content = tmp_path / "package"
    content.mkdir()
    (content / "index.d.ts").write_text("export declare const x: number;\n")
    tarball = tmp_path / "lib-1.0.tgz"
    with tarfile.open(tarball, "w:gz") as archive:
        archive.add(content, arcname="package")
    digest = hashlib.sha512(tarball.read_bytes()).digest()
    integrity = "sha512-" + base64.b64encode(digest).decode("ascii")
    result = npm_package(tmp_path, integrity)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "./index.d.ts\n"
    result = npm_package(tmp_path, "sha512-AAAA")
    assert result.returncode != 0
    assert result.stdout == ""


def nuget_package(src: Path, digest: str) -> subprocess.CompletedProcess[str]:
    """
    Runs common.sh's `nuget_package` of `Lib.Sdk` 1.0 from the package in
    `src`, unpacking only `c/Include/`, and lists the unpacked files.
    """
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f". \"{COMMON}\"\nnuget_package Lib.Sdk 1.0 {digest} sdk 'c/Include/*'\n"
        'cd "$src/sdk" && find . -type f | sort\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_nuget_package_checks_the_digest(tmp_path: Path) -> None:
    import base64

    package = tmp_path / "lib.sdk.1.0.nupkg"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("c/Include/1.0/um/a.h", "int a(void);\n")
        archive.writestr("c/bin/tool.exe", "")
    digest = base64.b64encode(hashlib.sha512(package.read_bytes()).digest())
    result = nuget_package(tmp_path, digest.decode("ascii"))
    assert result.returncode == 0, result.stderr
    assert result.stdout == "./c/Include/1.0/um/a.h\n"
    result = nuget_package(tmp_path, "AAAA")
    assert result.returncode != 0
    assert result.stdout == ""


def run_script(name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / name), *arguments],
        capture_output=True,
        text=True,
    )


LIB_DOM = """\
/** A comment. */
interface Algorithm { name: string; }
interface Crypto { readonly subtle: SubtleCrypto; }
declare var Crypto: { prototype: Crypto; new(): Crypto; };
interface Document { title: string; }
interface Crypto { getRandomValues<T>(array: T): T; }
type AlgorithmIdentifier = Algorithm | string;
declare var crypto: Crypto;
interface SubtleCrypto { digest(a: AlgorithmIdentifier): Promise<ArrayBuffer>; }
"""


def test_dts_select_keeps_the_named_declarations(tmp_path: Path) -> None:
    source = tmp_path / "lib.dom.d.ts"
    source.write_text(LIB_DOM)
    result = run_script(
        "dts_select.py", str(source), "crypto", "Crypto", "SubtleCrypto"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        "interface Crypto { readonly subtle: SubtleCrypto; }\n"
        "declare var Crypto: { prototype: Crypto; new(): Crypto; };\n"
        "interface Crypto { getRandomValues<T>(array: T): T; }\n"
        "declare var crypto: Crypto;\n"
        "interface SubtleCrypto "
        "{ digest(a: AlgorithmIdentifier): Promise<ArrayBuffer>; }\n"
    )
    result = run_script("dts_select.py", str(source), "Crypto", "Missing")
    assert result.returncode == 1
    assert "Missing" in result.stderr


def test_retarget_uses_the_types_of_another_module(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs"
    catalogs.mkdir()
    (catalogs / "web.json").write_text(
        json.dumps(
            {
                "library": "Web Crypto",
                "version": 3,
                "modules": {
                    "globalThis": {
                        "version": "1",
                        "symbols": ["Crypto", "SubtleCrypto", "SubtleCrypto.digest"],
                        "types": {"Crypto": [], "SubtleCrypto": []},
                    }
                },
            }
        )
    )
    ref = {"module": "crypto", "name": "webcrypto.SubtleCrypto"}
    node = {
        "library": "Node.js",
        "version": 3,
        "modules": {
            "crypto": {
                "version": "1",
                "symbols": [
                    "KeyObject",
                    "KeyObject.from",
                    "KeyObject.size",
                    "subtle",
                    "webcrypto",
                    "webcrypto.SubtleCrypto",
                    "webcrypto.SubtleCrypto.digest",
                ],
                "types": {
                    "KeyObject": [],
                    "webcrypto": [],
                    "webcrypto.SubtleCrypto": [],
                },
                "fields": {
                    "KeyObject.size": None,
                    "subtle": ref,
                    "webcrypto": {"module": "crypto", "name": "webcrypto.Crypto"},
                },
                "parameter_types": {
                    "KeyObject.from": {
                        "1": {"module": "crypto", "name": "webcrypto.CryptoKey"}
                    }
                },
            }
        },
    }
    source = tmp_path / "node.json"
    source.write_text(json.dumps(node))
    result = run_script(
        "retarget.py",
        str(source),
        "crypto",
        "webcrypto.",
        "globalThis",
        "--catalogs",
        str(catalogs),
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["modules"]["crypto"] == {
        "version": "1",
        "symbols": [
            "KeyObject",
            "KeyObject.from",
            "KeyObject.size",
            "subtle",
            "webcrypto",
        ],
        "types": {"KeyObject": []},
        "fields": {
            "KeyObject.size": None,
            "subtle": {"module": "globalThis", "name": "SubtleCrypto"},
            "webcrypto": {"module": "globalThis", "name": "Crypto"},
        },
    }
    assert result.stderr == "'globalThis' declares no type 'CryptoKey'\n"


def test_members_adds_and_removes_members(tmp_path: Path) -> None:
    def catalog(symbols: list[str], returns: dict[str, Any]) -> dict[str, Any]:
        return {
            "library": "Node.js",
            "version": 3,
            "modules": {
                "m": {
                    "version": "1",
                    "symbols": symbols,
                    "types": {"Hash": [], "Socket": []},
                    "returns": returns,
                }
            },
        }

    hash_type = {"module": "m", "name": "Hash"}
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            catalog(
                ["Hash", "Hash.update", "Socket", "Socket.on", "Socket.getCipher"],
                {"Hash.update": [hash_type], "Socket.on": [hash_type]},
            )
        )
    )
    full = tmp_path / "full.json"
    full.write_text(
        json.dumps(
            catalog(
                ["Hash", "Hash.update", "Hash.end", "Hash.destroy", "Socket"],
                {"Hash.update": [hash_type], "Hash.end": [hash_type]},
            )
        )
    )
    result = run_script(
        "members.py",
        str(base),
        "--from",
        str(full),
        "--module",
        "m",
        "--add",
        "end",
        "--remove",
        "on",
    )
    assert result.returncode == 0, result.stderr
    module = json.loads(result.stdout)["modules"]["m"]
    assert module["symbols"] == [
        "Hash",
        "Hash.end",
        "Hash.update",
        "Socket",
        "Socket.getCipher",
    ]
    assert module["returns"] == {"Hash.end": [hash_type], "Hash.update": [hash_type]}


def test_members_takes_names_of_one_type(tmp_path: Path) -> None:
    def catalog(symbols: list[str]) -> dict[str, Any]:
        return {
            "library": "Node.js",
            "version": 3,
            "modules": {
                "m": {
                    "version": "1",
                    "symbols": symbols,
                    "types": {"Hash": [], "Sign": []},
                }
            },
        }

    base = tmp_path / "base.json"
    base.write_text(json.dumps(catalog(["Hash", "Sign"])))
    full = tmp_path / "full.json"
    full.write_text(
        json.dumps(catalog(["Hash", "Hash.pipe", "Hash.write", "Sign", "Sign.pipe"]))
    )
    result = run_script(
        "members.py",
        str(base),
        "--from",
        str(full),
        "--module",
        "m",
        "--add",
        "pipe",
        "--add",
        "Hash.write",
        "--remove",
        "Sign.pipe",
    )
    assert result.returncode == 0, result.stderr
    module = json.loads(result.stdout)["modules"]["m"]
    assert module["symbols"] == ["Hash", "Hash.pipe", "Hash.write", "Sign"]


def apple_catalog() -> dict[str, Any]:
    key = {"module": "Security", "name": "SecKey"}
    code = {"module": "Security", "name": "SecCode"}
    return {
        "library": "Security",
        "version": 3,
        "modules": {
            "Security": {
                "version": "1",
                "symbols": [
                    "SecCode",
                    "SecCode.check",
                    "SecCodeCopyPath",
                    "SecKey",
                    "SecKeyCreateRandomKey",
                    "SecKeyFromCode",
                    "errSecSuccess",
                ],
                "types": {"SecCode": [], "SecKey": [code]},
                "returns": {
                    "SecCodeCopyPath": [code],
                    "SecKeyCreateRandomKey": [key],
                    "SecKeyFromCode": [key],
                },
                "fields": {"errSecSuccess": key},
                "parameters": {"SecKeyFromCode": ["_"]},
                "parameter_types": {"SecKeyFromCode": {"1": code}},
            }
        },
    }


def test_edit_drop_removes_names_and_their_members(tmp_path: Path) -> None:
    catalog = tmp_path / "security.json"
    data = apple_catalog()
    data["modules"]["Security"]["fields"]["SecKey.size"] = None
    catalog.write_text(json.dumps(data))
    result = run_script(
        "edit.py", "drop", str(catalog), "Security.SecCode*", "Security.errSec*"
    )
    assert result.returncode == 0, result.stderr
    module = json.loads(result.stdout)["modules"]["Security"]
    key = {"module": "Security", "name": "SecKey"}
    assert module == {
        "fields": {"SecKey.size": None},
        "version": "1",
        "symbols": ["SecKey", "SecKeyCreateRandomKey", "SecKeyFromCode"],
        "types": {"SecKey": []},
        "returns": {"SecKeyCreateRandomKey": [key], "SecKeyFromCode": [key]},
        "parameters": {"SecKeyFromCode": ["_"]},
    }


def test_edit_drop_leaves_out_a_module_without_names(tmp_path: Path) -> None:
    catalog = tmp_path / "lib.json"
    catalog.write_text(
        json.dumps(
            {
                "library": "L",
                "version": 3,
                "modules": {
                    "compat.h": {"version": "1", "symbols": ["old"]},
                    "new.h": {"version": "1", "symbols": ["new"]},
                },
            }
        )
    )
    result = run_script("edit.py", "drop", str(catalog), "compat.h.*")
    assert result.returncode == 0, result.stderr
    assert list(json.loads(result.stdout)["modules"]) == ["new.h"]


def test_edit_keep_leaves_out_the_other_modules(tmp_path: Path) -> None:
    handle = {"module": "bcrypt.h", "name": "HANDLE"}
    catalog = tmp_path / "windows.json"
    catalog.write_text(
        json.dumps(
            {
                "library": "W",
                "version": 3,
                "modules": {
                    "bcrypt.h": {
                        "version": "1",
                        "paths": ["Windows.h", "bcrypt.h", "wincrypt.h"],
                        "symbols": ["HANDLE", "open"],
                        "types": {"HANDLE": []},
                        "returns": {"open": [handle]},
                    },
                    "wincrypt.h": {
                        "version": "1",
                        "symbols": ["acquire"],
                        "returns": {"acquire": [handle]},
                    },
                },
            }
        )
    )
    result = run_script("edit.py", "keep", str(catalog), "wincrypt.h")
    assert result.returncode == 0, result.stderr
    # A reference to a type of a module left out becomes unknown.
    assert json.loads(result.stdout)["modules"] == {
        "wincrypt.h": {"version": "1", "symbols": ["acquire"]}
    }
    result = run_script("edit.py", "keep", str(catalog), "bcrypt.h")
    assert list(json.loads(result.stdout)["modules"]) == ["bcrypt.h"]
    assert json.loads(result.stdout)["modules"]["bcrypt.h"]["paths"] == [
        "Windows.h",
        "bcrypt.h",
        "wincrypt.h",
    ]


def test_edit_once_keeps_a_name_in_the_header_that_is_included(
    tmp_path: Path,
) -> None:
    # psa/crypto.h includes psa/crypto_struct.h, and both declare
    # psa_set_key_type (in different releases): one use gave two findings.
    catalog = tmp_path / "lib.json"
    catalog.write_text(
        json.dumps(
            {
                "library": "L",
                "version": 3,
                "modules": {
                    "psa/crypto.h": {
                        "version": "1",
                        "symbols": ["psa_import_key", "psa_set_key_type"],
                    },
                    "psa/crypto_struct.h": {
                        "version": "1",
                        "paths": ["psa/crypto.h", "psa/crypto_struct.h"],
                        "symbols": ["psa_set_key_type"],
                    },
                    "mbedtls/compat.h": {"version": "1", "symbols": ["sha"]},
                    "mbedtls/sha.h": {"version": "1", "symbols": ["sha"]},
                },
            }
        )
    )
    result = run_script("edit.py", "once", str(catalog))
    assert result.returncode == 0, result.stderr
    modules = json.loads(result.stdout)["modules"]
    assert modules["psa/crypto.h"]["symbols"] == ["psa_import_key"]
    assert modules["psa/crypto_struct.h"]["symbols"] == ["psa_set_key_type"]
    # Neither header includes the other: both keep the name.
    assert modules["mbedtls/compat.h"]["symbols"] == ["sha"]
    assert modules["mbedtls/sha.h"]["symbols"] == ["sha"]


def test_edit_paths_sets_the_paths_of_a_module(tmp_path: Path) -> None:
    catalog = tmp_path / "security.json"
    catalog.write_text(json.dumps(apple_catalog()))
    paths = tmp_path / "paths.txt"
    paths.write_text("Foundation\nSecurity\n\nUIKit\n")
    result = run_script("edit.py", "paths", str(catalog), "Security", str(paths))
    assert result.returncode == 0, result.stderr
    module = json.loads(result.stdout)["modules"]["Security"]
    assert module["paths"] == ["Foundation", "Security", "UIKit"]
    assert list(module)[:2] == ["version", "paths"]


def apple_graph(
    directory: Path, module: str, symbols: list[tuple[str, list[str], str]]
) -> None:
    directory.mkdir(parents=True)
    data = {
        "module": {"name": module},
        "symbols": [
            {
                "kind": {"identifier": kind},
                "identifier": {"precise": usr},
                "pathComponents": path,
            }
            for kind, path, usr in symbols
        ],
        "relationships": [],
    }
    (directory / f"{module}.symbols.json").write_text(json.dumps(data))


SECURITY_GRAPH = [
    ("swift.class", ["SecKey"], "c:@T@SecKeyRef"),
    ("swift.func", ["SecKeyCreateRandomKey(_:_:)"], "c:@F@SecKeyCreateRandomKey"),
    ("swift.struct", ["SecKeyAlgorithm"], "c:@T@SecKeyAlgorithm"),
    (
        "swift.type.property",
        ["SecKeyAlgorithm", "rsaSignatureRaw"],
        "c:@kSecKeyAlgorithmRSASignatureRaw",
    ),
    (
        "swift.enum.case",
        ["SecTrustResultType", "proceed"],
        "c:@E@SecTrustResultType@kSecTrustResultProceed",
    ),
    ("swift.init", ["SecKeyAlgorithm", "init(rawValue:)"], "s:So15SecKeyAlgorithmV"),
    ("swift.func", ["errSecSuccess"], "c:@Ea@errSecSuccess@errSecSuccess"),
]


def test_apple_c_names(tmp_path: Path) -> None:
    apple_graph(tmp_path / "graphs" / "Security" / "ios", "Security", SECURITY_GRAPH)
    result = run_script("apple_c.py", "names", str(tmp_path / "graphs"))
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "Security\tSecKey\tSecKeyRef",
        "Security\tSecKeyAlgorithm\tSecKeyAlgorithm",
        "Security\tSecKeyAlgorithm.rsaSignatureRaw\tkSecKeyAlgorithmRSASignatureRaw",
        "Security\tSecKeyCreateRandomKey\tSecKeyCreateRandomKey",
        "Security\tSecTrustResultType.proceed\tkSecTrustResultProceed",
        "Security\terrSecSuccess\terrSecSuccess",
    ]


def test_apple_c_catalog(tmp_path: Path) -> None:
    apple_graph(tmp_path / "graphs" / "Security" / "ios", "Security", SECURITY_GRAPH)
    swift = tmp_path / "security.json"
    swift.write_text(
        json.dumps(
            {
                "library": "Security",
                "version": 3,
                "modules": {
                    "Security": {
                        "version": "iOS 27.2 SDK",
                        "symbols": [
                            "SecKey",
                            "SecKeyAlgorithm",
                            "SecKeyAlgorithm.rsaSignatureRaw",
                            "SecKeyCreateRandomKey",
                        ],
                    }
                },
            }
        )
    )
    paths = tmp_path / "paths.txt"
    paths.write_text("Security/SecKey.h\nFoundation/Foundation.h\n")
    result = run_script(
        "apple_c.py",
        "catalog",
        str(tmp_path / "graphs"),
        str(swift),
        "Security/Security.h",
        str(paths),
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["modules"] == {
        "Security/Security.h": {
            "version": "iOS 27.2 SDK",
            "paths": [
                "Foundation/Foundation.h",
                "Security/SecKey.h",
                "Security/Security.h",
            ],
            "symbols": [
                "SecKeyAlgorithm",
                "SecKeyCreateRandomKey",
                "SecKeyRef",
                "kSecKeyAlgorithmRSASignatureRaw",
            ],
            "types": {"SecKeyAlgorithm": [], "SecKeyRef": []},
        }
    }


def test_apple_c_classification(tmp_path: Path) -> None:
    names = tmp_path / "names.tsv"
    names.write_text(
        "Security\tSecKeyAlgorithm.rsaSignatureRaw\tkSecKeyAlgorithmRSASignatureRaw\n"
        "Security\tSecKeyCreateRandomKey\tSecKeyCreateRandomKey\n"
        "Security\tSecRandomCopyBytes\tSecRandomCopyBytes\n"
    )
    rng = {"primitive": "rng", "operation": "generate-random"}
    raw = {"algorithm": "RSA", "padding": "none"}
    swift = tmp_path / "security.classification.json"
    swift.write_text(
        json.dumps(
            {
                "library": "Security",
                "version": 3,
                "tables": {
                    "t": {"constants": {"SecKeyAlgorithm.rsaSignatureRaw": raw}}
                },
                "modules": {
                    "Security": {
                        "version": "iOS 27.2 SDK",
                        "prefixes": {"SecKeyAlgorithm.": raw},
                        "symbols": {"SecRandomCopyBytes": rng},
                    }
                },
            }
        )
    )
    result = run_script(
        "apple_c.py", "classification", str(names), str(swift), "Security/Security.h"
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "library": "Security",
        "version": 3,
        "tables": {"t": {"constants": {"kSecKeyAlgorithmRSASignatureRaw": raw}}},
        "modules": {
            "Security/Security.h": {
                "version": "iOS 27.2 SDK",
                "symbols": {
                    "SecRandomCopyBytes": rng,
                    "kSecKeyAlgorithmRSASignatureRaw": raw,
                },
            }
        },
    }


def android_platform(sdk: Path, digest: str) -> subprocess.CompletedProcess[str]:
    """
    Runs common.sh's `android_platform` of platform 9 revision 2 in the SDK
    `sdk`, and lists the unpacked stubs.
    """
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\nandroid_platform 9 2 {"0" * 40} {digest}\n'
        'cd "$tmp/stubs-9" && find . -type f | sort\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "ANDROID_SDK": str(sdk)},
        capture_output=True,
        text=True,
    )


@posix_recipe
def test_android_platform_checks_the_digest_and_revision(tmp_path: Path) -> None:
    platform = tmp_path / "platforms" / "android-9"
    platform.mkdir(parents=True)
    jar = platform / "android-stubs-src.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("android/security/KeyChain.java", "class KeyChain {}\n")
    (platform / "source.properties").write_text("Pkg.Revision=2\n")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    result = android_platform(tmp_path, digest)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "./android/security/KeyChain.java\n"
    result = android_platform(tmp_path, "0" * 64)
    assert result.returncode != 0
    assert result.stdout == ""
    (platform / "source.properties").write_text("Pkg.Revision=1\n")
    result = android_platform(tmp_path, digest)
    assert result.returncode != 0
    assert result.stdout == ""


@posix_recipe
def test_google_maven_sources_checks_the_digest(tmp_path: Path) -> None:
    jar = tmp_path / "lib-1.0-sources.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("androidx/example/A.java", "class A {}\n")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    for checked, ok in ((digest, True), ("0" * 64, False)):
        script = (
            "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
            f'. "{COMMON}"\ngoogle_maven_sources androidx.example lib 1.0 '
            f"{checked} lib\n"
            'cd "$src/lib" && find . -type f | sort\n'
        )
        result = subprocess.run(
            ["sh", "-c", script],
            env={**os.environ, "SRC": str(tmp_path)},
            capture_output=True,
            text=True,
        )
        assert (result.returncode == 0) == ok, result.stderr
        assert result.stdout == ("./androidx/example/A.java\n" if ok else "")


def java_catalog() -> dict[str, Any]:
    prompt = {"module": "android.hardware.biometrics", "name": "BiometricPrompt"}
    return {
        "library": "Android",
        "version": 3,
        "modules": {
            "android.hardware.biometrics": {
                "version": "1",
                "symbols": [
                    "BiometricPrompt",
                    "BiometricPrompt.Builder",
                    "BiometricPrompt.Builder.BIOMETRIC",
                    "BiometricPrompt.Builder.build",
                    "BiometricPrompt.BIOMETRIC_ERROR",
                ],
                "types": {"BiometricPrompt": [], "BiometricPrompt.Builder": []},
                "returns": {"BiometricPrompt.Builder.build": [prompt]},
                "values": {
                    "BiometricPrompt.Builder.BIOMETRIC": 1,
                    "BiometricPrompt.BIOMETRIC_ERROR": 2,
                },
                "varargs": {"BiometricPrompt.Builder.build": 1},
            }
        },
    }


def test_edit_drop_removes_values_of_dropped_names(tmp_path: Path) -> None:
    catalog = tmp_path / "android.json"
    catalog.write_text(json.dumps(java_catalog()))
    result = run_script(
        "edit.py",
        "drop",
        str(catalog),
        "android.hardware.biometrics.BiometricPrompt.Builder",
    )
    assert result.returncode == 0, result.stderr
    module = json.loads(result.stdout)["modules"]["android.hardware.biometrics"]
    assert module == {
        "version": "1",
        "symbols": ["BiometricPrompt", "BiometricPrompt.BIOMETRIC_ERROR"],
        "types": {"BiometricPrompt": []},
        "values": {"BiometricPrompt.BIOMETRIC_ERROR": 2},
    }


def test_edit_prefix_paths_adds_a_renamed_path(tmp_path: Path) -> None:
    data = {
        "library": "Bouncy Castle",
        "version": 3,
        "modules": {
            "org.bouncycastle.crypto": {"version": "1", "symbols": ["Digest"]},
            "org.bouncycastle.crypto.engines": {
                "version": "1",
                "paths": ["org.bouncycastle.crypto.engines", "x.engines"],
                "symbols": ["AESEngine"],
                "values": {"AESEngine": "AES"},
            },
            "org.bouncycastlex": {"version": "1", "symbols": ["X"]},
        },
    }
    catalog = tmp_path / "bc.json"
    catalog.write_text(json.dumps(data))
    result = run_script(
        "edit.py",
        "prefix-paths",
        str(catalog),
        "org.bouncycastle",
        "org.spongycastle",
    )
    assert result.returncode == 0, result.stderr
    modules = json.loads(result.stdout)["modules"]
    assert modules["org.bouncycastle.crypto"]["paths"] == [
        "org.bouncycastle.crypto",
        "org.spongycastle.crypto",
    ]
    assert modules["org.bouncycastle.crypto.engines"]["paths"] == [
        "org.bouncycastle.crypto.engines",
        "org.spongycastle.crypto.engines",
        "x.engines",
    ]
    assert modules["org.bouncycastle.crypto.engines"]["values"] == {"AESEngine": "AES"}
    assert "paths" not in modules["org.bouncycastlex"]


def flatten(tmp_path: Path, *options: str) -> subprocess.CompletedProcess[str]:
    """Runs flatten_headers.py on a tree whose 'lib/config.h' stops with #error."""
    if os.name == "nt":
        try:
            probe = subprocess.run(
                ["cc", "-E", "-undef", "-nostdinc", "-dD", "-dI", "-std=c11", "-"],
                input=b"",
                capture_output=True,
            )
        except FileNotFoundError:
            pytest.skip("cc is not installed")
        if probe.returncode:
            pytest.skip(f"cc lacks the required preprocessor flags: {probe.stderr!r}")
    include = tmp_path / "include"
    (include / "lib").mkdir(parents=True, exist_ok=True)
    (include / "lib" / "a.h").write_text("int a(void);\n")
    (include / "lib" / "b.h").write_text("#include <lib/a.h>\nint b(void);\n")
    (include / "lib" / "config.h").write_text('#error "include lib/b.h"\n')
    (tmp_path / "stubs").mkdir(exist_ok=True)
    script = COMMON.parent / "flatten_headers.py"
    arguments = [str(include), "lib", str(tmp_path / "stubs"), str(tmp_path / "out")]
    return subprocess.run(
        [sys.executable, str(script), *arguments, *options, "--", "-std=c11"],
        capture_output=True,
        text=True,
    )


def test_flatten_headers_keeps_each_headers_own_declarations(tmp_path: Path) -> None:
    result = flatten(tmp_path, "--skip", "conf*.h")
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in (tmp_path / "out" / "lib").iterdir()) == [
        "a.h",
        "b.h",
    ]
    text = (tmp_path / "out" / "lib" / "b.h").read_text()
    assert "int b(void);" in text and "#include <lib/a.h>" in text
    assert "int a(void);" not in text


def test_flatten_headers_stops_at_a_header_that_fails(tmp_path: Path) -> None:
    result = flatten(tmp_path)
    assert result.returncode != 0
    assert "config.h" in result.stderr


def test_flatten_headers_only_the_named_headers(tmp_path: Path) -> None:
    result = flatten(tmp_path, "--only", "b.h", "--only", "a.h")
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in (tmp_path / "out" / "lib").iterdir()) == [
        "a.h",
        "b.h",
    ]


@posix_recipe
def test_checkout_submodules_checks_the_submodules(tmp_path: Path) -> None:
    # SRC holds 'lib', a release with the submodule 'sub' at the commit that
    # the release records; moving the submodule is refused.
    sub = tmp_path / "upstream-sub"
    sub.mkdir()
    git(sub, "init", "-q")
    commit(sub)
    src = tmp_path / "src"
    src.mkdir()
    lib = repository(src)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    # Git refuses submodules from local paths unless told to allow them.
    allow = ["-c", "protocol.file.allow=always"]
    git(lib, *allow, "submodule", "-q", "add", str(sub), "sub")
    git(lib, *identity, "commit", "-q", "-m", "release")
    git(lib, "tag", "v1")
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout_submodules unused v1 lib\n'
    )

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", "-c", script],
            env={**os.environ, "SRC": str(src)},
            capture_output=True,
            text=True,
        )

    result = run()
    assert result.returncode == 0, result.stderr
    commit(lib / "sub")
    result = run()
    assert result.returncode != 0
    assert "not at the commits" in result.stderr
