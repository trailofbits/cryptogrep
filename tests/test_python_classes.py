from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.python import walker
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.scopes import LocalType, Type


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


HASH = ref("hashlib", "HASH")
KEY = ref("rsa", "RSAPrivateKey")
CLASSES: dict[str, Any] = {
    "library": "lib",
    "version": 3,
    "modules": {
        "hashlib": {
            "version": "1",
            "symbols": ["HASH", "HASH.update", "sha256"],
            "types": {"HASH": []},
            "returns": {"sha256": [HASH]},
        },
        "ciphers": {
            "version": "1",
            "symbols": ["Cipher", "Cipher.encryptor"],
            "types": {"Cipher": []},
        },
        "rsa": {
            "version": "1",
            "symbols": [
                "PrivateKeyBase",
                "PrivateKeyBase.public_key",
                "RSAPrivateKey",
                "RSAPrivateKey.sign",
                "generate",
            ],
            "types": {
                "PrivateKeyBase": [],
                "RSAPrivateKey": [ref("rsa", "PrivateKeyBase")],
            },
            "returns": {"generate": [KEY]},
        },
    },
}
IMPORTS = "import functools\nimport hashlib\nfrom ciphers import Cipher\nimport rsa\n"


def sites(tmp_path: Path, code: str) -> list[str]:
    """Sites after the imports, other than constructions and calls of functions."""
    source = tmp_path / "main.py"
    source.write_text(IMPORTS + code)
    catalog = Catalog()
    catalog.add_symbols(CLASSES, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [
        f"{site.text} {site.target.name}"
        for site in result.sites
        if site.target.name not in ("Cipher", "sha256", "generate")
    ]


def test_self_fields_from_init(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def __init__(self, k):\n"
        "        self.c = Cipher(k)\n"
        "        self.c.encryptor()\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
        "        A().c.encryptor()\n"
    )
    assert sites(tmp_path, code) == [
        "self.c.encryptor Cipher.encryptor",
        "self.c.encryptor Cipher.encryptor",
        "A().c.encryptor Cipher.encryptor",
    ]


def test_self_field_assigned_in_two_methods_disagreeing(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def __init__(self, k):\n"
        "        self.c = Cipher(k)\n"
        "    def reset(self):\n"
        "        self.c = hashlib.sha256()\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
    )
    assert sites(tmp_path, code) == []


def test_self_field_assigned_in_a_nested_function(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def __init__(self, k):\n"
        "        self.c = Cipher(k)\n"
        "        def reset():\n"
        "            def clear():\n"
        "                self.c = hashlib.sha256()\n"
        "            clear()\n"
        "        reset()\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
    )
    assert sites(tmp_path, code) == []
    # A nested function's own `self` is another object.
    code = (
        "class A:\n"
        "    def __init__(self, k):\n"
        "        self.c = Cipher(k)\n"
        "        def reset(self):\n"
        "            self.c = hashlib.sha256()\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
    )
    assert sites(tmp_path, code) == ["self.c.encryptor Cipher.encryptor"]


def test_fields_join_with_bases_and_subclasses(tmp_path: Path) -> None:
    # A method of a base class can run on a subclass's object, and the
    # other way round; a sibling's assignments do not reach the class.
    code = (
        "class A:\n"
        "    def __init__(self, k):\n"
        "        self.c = Cipher(k)\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
        "class B(A):\n"
        "    def reset(self):\n"
        "        self.c = hashlib.sha256()\n"
        "    def go(self):\n"
        "        self.c.encryptor()\n"
        "class C(A):\n"
        "    def go(self):\n"
        "        self.c.encryptor()\n"
        "class D(C):\n"
        "    pass\n"
        "def use(d: D):\n"
        "    d.c.encryptor()\n"
    )
    assert sites(tmp_path, code) == [
        "self.c.encryptor Cipher.encryptor",
        "d.c.encryptor Cipher.encryptor",
    ]


def test_assignments_of_none_do_not_count(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    c = None\n"
        "    def __init__(self, k):\n"
        "        self.c = None\n"
        "        self.c = Cipher(k)\n"
        "    def close(self):\n"
        "        self.c = None\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
    )
    assert sites(tmp_path, code) == ["self.c.encryptor Cipher.encryptor"]


def test_self_field_used_before_the_assigning_method(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def run(self):\n"
        "        self.h.update()\n"
        "    def __init__(self):\n"
        "        self.h = hashlib.sha256()\n"
    )
    assert sites(tmp_path, code) == ["self.h.update HASH.update"]


def test_self_field_annotation_wins(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    c: Cipher\n"
        "    def __init__(self, f):\n"
        "        self.c = f()\n"
        "        self.k: rsa.RSAPrivateKey = f()\n"
        "        self.k = g()\n"
        "    def run(self):\n"
        "        self.c.encryptor()\n"
        "        self.k.sign()\n"
    )
    assert sites(tmp_path, code) == [
        "rsa.RSAPrivateKey RSAPrivateKey",
        "self.c.encryptor Cipher.encryptor",
        "self.k.sign RSAPrivateKey.sign",
    ]


def test_class_attribute(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    h = hashlib.sha256()\n"
        "    def run(self):\n"
        "        self.h.update()\n"
        "A.h.update()\n"
    )
    assert sites(tmp_path, code) == [
        "A.h.update HASH.update",
        "self.h.update HASH.update",
    ]


def test_subclass_of_catalog_type(tmp_path: Path) -> None:
    code = (
        "class K(rsa.RSAPrivateKey):\n"
        "    def f(self):\n"
        "        self.sign()\n"
        "        super().sign()\n"
        "        super(K, self).public_key()\n"
        "        self.missing()\n"
        "K().sign()\n"
    )
    assert sites(tmp_path, code) == [
        "rsa.RSAPrivateKey RSAPrivateKey",
        "K().sign RSAPrivateKey.sign",
        "self.sign RSAPrivateKey.sign",
        "super().sign RSAPrivateKey.sign",
        "super(K, self).public_key PrivateKeyBase.public_key",
    ]


def test_local_method_shadows_catalog_member(tmp_path: Path) -> None:
    code = (
        "class K(rsa.RSAPrivateKey):\n"
        "    def sign(self):\n"
        "        super().sign()\n"
        "        return 1\n"
        "K().sign()\n"
        "class L(K):\n"
        "    pass\n"
        "L().sign()\n"
        "L().public_key()\n"
    )
    assert sites(tmp_path, code) == [
        "rsa.RSAPrivateKey RSAPrivateKey",
        "L().public_key PrivateKeyBase.public_key",
        "super().sign RSAPrivateKey.sign",
    ]


def test_classmethod_cls_and_staticmethod(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    h = hashlib.sha256()\n"
        "    @classmethod\n"
        "    def make(cls):\n"
        "        cls.h.update()\n"
        "    @staticmethod\n"
        "    def key(self):\n"
        "        self.h.update()\n"
        "    def run(self) -> 'A':\n"
        "        self.make().h.update()\n"
    )
    assert sites(tmp_path, code) == [
        "cls.h.update HASH.update",
    ]


def test_property_type(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    @property\n"
        "    def key(self) -> rsa.RSAPrivateKey:\n"
        "        ...\n"
        "    @key.setter\n"
        "    def key(self, value: rsa.RSAPrivateKey) -> None:\n"
        "        ...\n"
        "    @functools.cached_property\n"
        "    def digest(self) -> hashlib.HASH:\n"
        "        ...\n"
        "    def run(self):\n"
        "        self.key.sign()\n"
        "        self.digest.update()\n"
    )
    assert sites(tmp_path, code) == [
        "rsa.RSAPrivateKey RSAPrivateKey",
        "rsa.RSAPrivateKey RSAPrivateKey",
        "hashlib.HASH HASH",
        "self.key.sign RSAPrivateKey.sign",
        "self.digest.update HASH.update",
    ]


def test_unknown_decorator_hides_function(tmp_path: Path) -> None:
    code = (
        "@my_decorator\n"
        "def mk() -> Cipher:\n"
        "    ...\n"
        "mk().encryptor()\n"
        "@functools.cache\n"
        "def mk2() -> Cipher:\n"
        "    ...\n"
        "mk2().encryptor()\n"
        "@functools.lru_cache(maxsize=2)\n"
        "def mk3() -> Cipher:\n"
        "    ...\n"
        "mk3().encryptor()\n"
    )
    assert sites(tmp_path, code) == [
        "mk2().encryptor Cipher.encryptor",
        "mk3().encryptor Cipher.encryptor",
    ]


def test_class_body_names_not_visible_in_methods(tmp_path: Path) -> None:
    code = (
        "h = 1\n"
        "class A:\n"
        "    h = hashlib.sha256()\n"
        "    def run(self):\n"
        "        h.update()\n"
    )
    assert sites(tmp_path, code) == []


def test_calls_of_local_classes(tmp_path: Path) -> None:
    code = (
        "class A:\n"
        "    def make(self) -> Cipher:\n"
        "        ...\n"
        "a = A()\n"
        "a.make().encryptor()\n"
        "A.make(a).encryptor()\n"
        "B = A\n"
        "B().make().encryptor()\n"
    )
    assert sites(tmp_path, code) == [
        "a.make().encryptor Cipher.encryptor",
        "A.make(a).encryptor Cipher.encryptor",
        "B().make().encryptor Cipher.encryptor",
    ]


def test_each_class_is_dry_run_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs: list[str] = []
    dry_run = walker.Walker.collect_fields

    def counted(
        self: walker.Walker,
        local: LocalType,
        methods: list[Callable[[], None]],
        annotations: dict[str, Type | None],
    ) -> None:
        runs.append("run")
        dry_run(self, local, methods, annotations)

    monkeypatch.setattr(walker.Walker, "collect_fields", counted)
    code = (
        "class A:\n"
        "    def f(self):\n"
        "        class B:\n"
        "            def g(self):\n"
        "                class C:\n"
        "                    def h(self):\n"
        "                        self.x = hashlib.sha256()\n"
        "                        self.x.update()\n"
    )
    assert sites(tmp_path, code) == ["self.x.update HASH.update"]
    assert runs == ["run"] * 3
