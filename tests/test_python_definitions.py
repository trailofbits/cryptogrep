import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def build(
    root: Path,
    files: dict[str, str],
    fields: Sequence[str] = (),
    private: Sequence[str] = (),
    type_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    result = build_catalog(
        load_plugin("python"),
        root,
        "lib",
        "1",
        fields=fields,
        private=private,
        type_roots=type_roots,
    )
    modules = json.loads(result.catalog)["modules"]
    for entry in modules.values():
        del entry["version"]
    return modules


def test_functions_classes_methods_and_results(tmp_path: Path) -> None:
    code = (
        "from __future__ import annotations\n"
        "from typing import Optional, Self\n"
        "from pkg.other import Key\n"
        "class Cipher:\n"
        "    def encryptor(self) -> 'Context': ...\n"
        "    def copy(self) -> Self: ...\n"
        "    def key(self) -> Optional[Key]: ...\n"
        "    def _hidden(self) -> None: ...\n"
        "    def __repr__(self) -> str: ...\n"
        "class Context:\n"
        "    def update(self, data: bytes) -> bytes: ...\n"
        "def new(key) -> Cipher | None: ...\n"
        "def _private() -> None: ...\n"
    )
    assert build(tmp_path, {"pkg/m.pyi": code, "pkg/other.pyi": "class Key: ..."}) == {
        "pkg.m": {
            "symbols": [
                "Cipher",
                "Cipher.copy",
                "Cipher.encryptor",
                "Cipher.key",
                "Context",
                "Context.update",
                "new",
            ],
            "types": {"Cipher": [], "Context": []},
            "returns": {
                "Cipher.copy": [ref("pkg.m", "Cipher")],
                "Cipher.encryptor": [ref("pkg.m", "Context")],
                "Cipher.key": [ref("pkg.other", "Key")],
                "new": [ref("pkg.m", "Cipher")],
            },
            "parameters": {"Context.update": ["data"], "new": ["key"]},
        },
        "pkg.other": {"symbols": ["Key"], "types": {"Key": []}},
    }


def test_stub_wins_over_source(tmp_path: Path) -> None:
    files = {
        "m.py": "def a(): pass\ndef b(): pass\n",
        "m.pyi": "def a() -> None: ...\n",
    }
    assert build(tmp_path, files) == {"m": {"symbols": ["a"]}}


def test_version_branches_and_type_checking_imports(tmp_path: Path) -> None:
    code = (
        "import sys\n"
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n"
        "    from m.a import A\n"
        "if sys.version_info >= (3, 12):\n"
        "    def f() -> A: ...\n"
        "else:\n"
        "    def f() -> A: ...\n"
        "try:\n"
        "    def g() -> A: ...\n"
        "except ImportError:\n"
        "    pass\n"
    )
    modules = build(tmp_path, {"m/__init__.pyi": code, "m/a.pyi": "class A: ...\n"})
    assert modules["m"]["returns"] == {"f": [ref("m.a", "A")], "g": [ref("m.a", "A")]}


def test_overloads(tmp_path: Path) -> None:
    code = (
        "from typing import overload\n"
        "class HASH: ...\n"
        "class HASHXOF(HASH): ...\n"
        "@overload\n"
        "def new(name: str, data: bytes = b'') -> HASH: ...\n"
        "@overload\n"
        "def new(name: str, *, data: bytes, length: int) -> HASHXOF: ...\n"
    )
    modules = build(tmp_path, {"h.pyi": code})
    assert modules["h"]["returns"] == {"new": [ref("h", "HASH")]}
    assert modules["h"]["parameters"] == {"new": ["name", "data", "length"]}


def test_enum_members_are_constants(tmp_path: Path) -> None:
    code = (
        "import enum\n"
        "from typing import Final\n"
        "class VerifyMode(enum.IntEnum):\n"
        "    CERT_NONE = 0\n"
        "    CERT_REQUIRED = 2\n"
        "    _ignored = 3\n"
        "class Base(enum.Enum):\n"
        "    pass\n"
        "class Strict(Base):\n"
        "    STRICT = 4\n"
        "CERT_NONE: Final = VerifyMode.CERT_NONE\n"
        "CERT_REQUIRED: VerifyMode\n"
    )
    assert build(tmp_path, {"ssl.pyi": code}) == {
        "ssl": {
            "symbols": [
                "Base",
                "CERT_NONE",
                "CERT_REQUIRED",
                "Strict",
                "Strict.STRICT",
                "VerifyMode",
                "VerifyMode.CERT_NONE",
                "VerifyMode.CERT_REQUIRED",
            ],
            "types": {
                "Base": [],
                "Strict": [ref("ssl", "Base")],
                "VerifyMode": [],
            },
            "fields": {
                "CERT_NONE": ref("ssl", "VerifyMode"),
                "CERT_REQUIRED": ref("ssl", "VerifyMode"),
                "Strict.STRICT": ref("ssl", "Strict"),
                "VerifyMode.CERT_NONE": ref("ssl", "VerifyMode"),
                "VerifyMode.CERT_REQUIRED": ref("ssl", "VerifyMode"),
            },
        }
    }


def test_enums_of_other_modules(tmp_path: Path) -> None:
    files = {
        "lib/utils.py": "import enum\nclass Enum(enum.Enum):\n    pass\n",
        "lib/serialization.py": (
            "from lib import utils\nclass Encoding(utils.Enum):\n    PEM = 'PEM'\n"
        ),
    }
    modules = build(tmp_path, files)
    assert modules["lib.serialization"]["symbols"] == ["Encoding", "Encoding.PEM"]
    assert modules["lib.serialization"]["types"] == {"Encoding": []}


def test_properties_and_attributes_are_fields(tmp_path: Path) -> None:
    code = (
        "import functools\n"
        "class VerifyMode: ...\n"
        "class SSLContext:\n"
        "    verify_mode: VerifyMode\n"
        "    check_hostname: bool\n"
        "    default = VerifyMode()\n"
        "    @property\n"
        "    def mode(self) -> VerifyMode: ...\n"
        "    @mode.setter\n"
        "    def mode(self, value: VerifyMode) -> None: ...\n"
        "    @functools.cached_property\n"
        "    def cached(self) -> VerifyMode: ...\n"
    )
    modules = build(tmp_path, {"ssl.pyi": code}, fields=["ssl.SSLContext.verify_*"])
    assert modules["ssl"]["symbols"] == [
        "SSLContext",
        "SSLContext.verify_mode",
        "VerifyMode",
    ]
    assert modules["ssl"]["fields"] == {
        "SSLContext.cached": ref("ssl", "VerifyMode"),
        "SSLContext.default": ref("ssl", "VerifyMode"),
        "SSLContext.mode": ref("ssl", "VerifyMode"),
        "SSLContext.verify_mode": ref("ssl", "VerifyMode"),
    }


def test_reexport_forms(tmp_path: Path) -> None:
    files = {
        "pkg/__init__.py": (
            "from pkg.base import Cipher as Cipher, helper\n"
            "from pkg.algos import AES, DES\n"
            "from pkg import sub\n"
            "import pkg.sub as sub2\n"
            "from . import rel\n"
            "__all__ = ['AES', 'sub', 'rel']\n"
            "Alias = DES\n"
            "Sha = pkg_hash\n"
        ),
        "pkg/base.py": (
            "class Cipher:\n    def encryptor(self): pass\ndef helper(): pass\n"
        ),
        "pkg/algos.py": "class AES: pass\nclass DES: pass\n",
        "pkg/sub.py": "def f(): pass\n",
        "pkg/rel.py": "def g(): pass\n",
    }
    modules = build(tmp_path, files)
    assert modules["pkg"] == {
        "paths": ["pkg", "pkg.algos", "pkg.base"],
        "symbols": ["AES", "Alias", "Cipher", "Cipher.encryptor"],
        "types": {"AES": [], "Alias": [], "Cipher": []},
    }
    # The others are listed where they are defined; `DES` is exported under
    # another name only.
    assert modules["pkg.algos"]["symbols"] == ["DES"]
    assert modules["pkg.base"]["symbols"] == ["helper"]


def test_assignment_reexports_through_a_from_imported_module(tmp_path: Path) -> None:
    files = {
        "lib/hazmat/primitives/hashes.py": (
            "from lib.hazmat.bindings._rust import openssl as rust_openssl\n"
            "Hash = rust_openssl.hashes.Hash\n"
        ),
        "lib/hazmat/bindings/_rust/openssl/hashes.pyi": (
            "class Hash:\n"
            "    def __init__(self, algorithm: object, backend: object = None)"
            " -> None: ...\n"
            "    def update(self, data: bytes) -> None: ...\n"
            "    def copy(self) -> Hash: ...\n"
        ),
    }
    assert build(tmp_path, files) == {
        "lib.hazmat.primitives.hashes": {
            "symbols": ["Hash", "Hash.copy", "Hash.update"],
            "types": {"Hash": []},
            "returns": {"Hash.copy": [ref("lib.hazmat.primitives.hashes", "Hash")]},
            "parameters": {"Hash": ["algorithm", "backend"], "Hash.update": ["data"]},
        }
    }


def test_private_modules_and_names(tmp_path: Path) -> None:
    files = {
        "hashlib.pyi": (
            "from _hashlib import HASH, openssl_sha256 as sha256\n"
            "__all__ = ('sha256',)\n"
        ),
        "_hashlib.pyi": (
            "class HASH:\n"
            "    def hexdigest(self) -> str: ...\n"
            "def openssl_sha256(data: bytes = b'') -> HASH: ...\n"
            "def openssl_md5() -> HASH: ...\n"
        ),
        "ssl.pyi": (
            "class SSLContext: ...\n"
            "def _create_unverified_context() -> SSLContext: ...\n"
            "def _other() -> None: ...\n"
        ),
    }
    plain = build(tmp_path, files)
    assert plain["hashlib"] == {
        "symbols": ["sha256"],
        "returns": {"sha256": [ref("_hashlib", "HASH")]},
        "parameters": {"sha256": ["data"]},
    }
    assert plain["_hashlib"]["symbols"] == ["HASH", "HASH.hexdigest"]
    assert plain["ssl"]["symbols"] == ["SSLContext"]
    selected = build(tmp_path, {}, private=["ssl._create_unverified_context"])
    assert selected["ssl"]["symbols"] == ["SSLContext", "_create_unverified_context"]


def test_parameters(tmp_path: Path) -> None:
    code = (
        "class C:\n"
        "    def __init__(self, a, b=1, *, c): ...\n"
        "    def method(self, x, /, y, *args, z, **kwargs): ...\n"
        "    @staticmethod\n"
        "    def static(x, y): ...\n"
        "    @classmethod\n"
        "    def make(cls, size: int): ...\n"
        "def f(a: int, *, key_size: int = 2048, **options): ...\n"
        "def g(*args): ...\n"
    )
    assert build(tmp_path, {"m.pyi": code})["m"]["parameters"] == {
        "C": ["a", "b", "c"],
        "C.make": ["size"],
        # Keyword-only parameters after `*args` have no position.
        "C.method": ["x", "y"],
        "C.static": ["x", "y"],
        "f": ["a", "key_size"],
    }


def test_module_files(tmp_path: Path) -> None:
    plugin = load_plugin("python")
    for relative in ("a/b.pyi", "a/b.py", "a/b/__init__.pyi", "c/__init__.py", "d.py"):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
    assert plugin.module_files(tmp_path, "a.b") == [tmp_path / "a" / "b.pyi"]
    assert plugin.module_files(tmp_path, "c") == [tmp_path / "c" / "__init__.py"]
    assert plugin.module_files(tmp_path, "d") == [tmp_path / "d.py"]
    assert plugin.module_files(tmp_path, "e") == []


def test_type_sources(tmp_path: Path) -> None:
    library = tmp_path / "lib"
    sources = tmp_path / "types"
    build(sources, {"random.pyi": "class Random:\n    def seed(self) -> None: ...\n"})
    modules = build(
        library,
        {
            "secrets.pyi": (
                "from random import Random\n"
                "class SystemRandom(Random):\n"
                "    def randbytes(self, n: int) -> bytes: ...\n"
            )
        },
        type_roots=[sources],
    )
    assert modules["secrets"]["symbols"] == [
        "SystemRandom",
        "SystemRandom.randbytes",
        "SystemRandom.seed",
    ]


def test_the_implementation_of_overloads_is_left_out(tmp_path: Path) -> None:
    code = (
        "import typing\n"
        "class Context: ...\n"
        "class AEADContext(Context): ...\n"
        "class Cipher:\n"
        "    @typing.overload\n"
        "    def encryptor(self: int) -> AEADContext: ...\n"
        "    @typing.overload\n"
        "    def encryptor(self) -> Context: ...\n"
        "    def encryptor(self):\n"
        "        return 1\n"
    )
    modules = build(tmp_path, {"m.py": code})
    assert modules["m"]["returns"] == {"Cipher.encryptor": [ref("m", "Context")]}


def test_class_variables_of_the_class_itself_are_constants(tmp_path: Path) -> None:
    code = (
        "import typing\n"
        "class Encoding:\n"
        "    PEM: typing.ClassVar[Encoding]\n"
        "    DER: typing.ClassVar['Encoding']\n"
        "    name: typing.ClassVar[str]\n"
        "    other: Encoding\n"
    )
    modules = build(tmp_path, {"m.pyi": code})
    # Also without `ClassVar` (cryptography's `hpke.KEM.X25519: KEM`).
    assert modules["m"]["symbols"] == [
        "Encoding",
        "Encoding.DER",
        "Encoding.PEM",
        "Encoding.other",
    ]
    assert modules["m"]["fields"] == {
        "Encoding.DER": ref("m", "Encoding"),
        "Encoding.PEM": ref("m", "Encoding"),
        "Encoding.other": ref("m", "Encoding"),
    }
