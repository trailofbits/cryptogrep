from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


BLOCK = ref("crypto/cipher", "Block")
AEAD = ref("crypto/cipher", "AEAD")
HASH = ref("hash", "Hash")
TYPED: dict[str, Any] = {
    "library": "crypto",
    "version": 3,
    "modules": {
        "crypto/aes": {
            "version": "go1",
            "symbols": ["NewCipher"],
            "returns": {"NewCipher": [BLOCK, None]},
        },
        "crypto/cipher": {
            "version": "go1",
            "symbols": [
                "AEAD",
                "AEAD.Open",
                "AEAD.Seal",
                "Block",
                "Block.Encrypt",
                "NewGCM",
            ],
            "types": {"AEAD": [], "Block": []},
            "returns": {"NewGCM": [AEAD, None]},
        },
        "crypto/sha256": {
            "version": "go1",
            "symbols": ["New"],
            "returns": {"New": [HASH]},
        },
        "hash": {
            "version": "go1",
            "symbols": ["Hash", "Hash.Sum", "Hash.Write"],
            "types": {"Hash": []},
        },
        "crypto/rsa": {
            "version": "go1",
            "symbols": ["PrivateKey", "PublicKey", "PublicKey.N"],
            "types": {"PrivateKey": [], "PublicKey": []},
            "fields": {
                "PrivateKey.PublicKey": ref("crypto/rsa", "PublicKey"),
                "PublicKey.N": ref("math/big", "Int"),
            },
        },
        "crypto/tls": {
            "version": "go1",
            "symbols": [
                "Certificate",
                "Certificate.PrivateKey",
                "Config",
                "Config.Certificates",
                "Config.InsecureSkipVerify",
                "VersionTLS10",
            ],
            "types": {"Certificate": [], "Config": []},
            "fields": {"Config.Rand": ref("io", "Reader")},
        },
    },
}
IMPORTS = (
    "package main\n"
    "import (\n"
    '  "crypto/aes"\n  "crypto/cipher"\n  "crypto/rsa"\n'
    '  "crypto/sha256"\n  "crypto/tls"\n  "hash"\n'
    ")\n"
)


def sites(tmp_path: Path, body: str) -> list[tuple[str, str]]:
    source = tmp_path / "main.go"
    source.write_text(IMPORTS + body)
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [(site.text, site.target.name) for site in result.sites]


def test_receiver_types_come_from_catalog_return_types(tmp_path: Path) -> None:
    body = (
        "func f(key []byte) {\n"
        "  block, err := aes.NewCipher(key)\n"
        "  aead, _ := cipher.NewGCM(block)\n"
        "  aead.Seal(nil, nil, nil, nil)\n"
        "  block.Encrypt(dst, src)\n"
        "  err.Error()\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("aes.NewCipher", "NewCipher"),
        ("cipher.NewGCM", "NewGCM"),
        ("aead.Seal", "AEAD.Seal"),
        ("block.Encrypt", "Block.Encrypt"),
    ]


def test_receiver_types_come_from_declarations(tmp_path: Path) -> None:
    body = (
        "var global cipher.AEAD\n"
        "func f(b cipher.Block, h *hash.Hash) {\n"
        "  var a cipher.AEAD\n"
        "  a.Open(nil, nil, nil, nil)\n"
        "  b.Encrypt(dst, src)\n"
        "  h.Sum(nil)\n"
        "  global.Seal(nil, nil, nil, nil)\n"
        "  h.Write(nil)\n"
        "  h.Reset()\n"
        "}\n"
    )
    # `Hash.Reset` is not in the catalog, so it is not reported.
    assert sites(tmp_path, body) == [
        ("a.Open", "AEAD.Open"),
        ("b.Encrypt", "Block.Encrypt"),
        ("h.Sum", "Hash.Sum"),
        ("global.Seal", "AEAD.Seal"),
        ("h.Write", "Hash.Write"),
    ]


def test_chained_calls_and_conversions(tmp_path: Path) -> None:
    body = "func f(x any) {\n  sha256.New().Sum(nil)\n  cipher.AEAD(x).Seal(nil)\n}\n"
    assert sites(tmp_path, body) == [
        ("sha256.New", "New"),
        ("sha256.New().Sum", "Hash.Sum"),
        ("cipher.AEAD", "AEAD"),
        ("cipher.AEAD(x).Seal", "AEAD.Seal"),
    ]


def test_struct_fields_local_functions_and_embedding(tmp_path: Path) -> None:
    body = (
        "type box struct {\n  aead cipher.AEAD\n  cipher.Block\n}\n"
        "func newAEAD() (cipher.AEAD, error) { return nil, nil }\n"
        "func (b *box) hasher() hash.Hash { return nil }\n"
        "func (b *box) f() {\n"
        "  b.aead.Seal(nil, nil, nil, nil)\n"
        "  b.Encrypt(dst, src)\n"
        "  b.Block.Encrypt(dst, src)\n"
        "  b.hasher().Sum(nil)\n"
        "  a, _ := newAEAD()\n"
        "  a.Open(nil, nil, nil, nil)\n"
        "  (&box{}).aead.Open(nil, nil, nil, nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("b.aead.Seal", "AEAD.Seal"),
        ("b.Encrypt", "Block.Encrypt"),
        ("b.Block.Encrypt", "Block.Encrypt"),
        ("b.hasher().Sum", "Hash.Sum"),
        ("a.Open", "AEAD.Open"),
        ("(&box{}).aead.Open", "AEAD.Open"),
    ]


def test_embedding_through_local_types(tmp_path: Path) -> None:
    body = (
        "type outer struct {\n  inner\n}\n"
        "type inner struct {\n  cipher.AEAD\n}\n"
        "type loop struct {\n  *loop\n}\n"
        "func f(o outer, l loop) {\n"
        "  o.Seal(nil, nil, nil, nil)\n"
        "  o.inner.Open(nil, nil, nil, nil)\n"
        "  l.Seal(nil, nil, nil, nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("o.Seal", "AEAD.Seal"),
        ("o.inner.Open", "AEAD.Open"),
    ]


def test_types_declared_in_functions(tmp_path: Path) -> None:
    body = (
        "func f() {\n"
        "  type box struct {\n    a cipher.AEAD\n  }\n"
        "  var b box\n"
        "  b.a.Seal(nil, nil, nil, nil)\n"
        "}\n"
        "func g(b box) {\n  b.a.Seal(nil, nil, nil, nil)\n}\n"
    )
    assert sites(tmp_path, body) == [("b.a.Seal", "AEAD.Seal")]


def test_nested_elided_literals(tmp_path: Path) -> None:
    body = (
        "func f(k any) {\n"
        "  _ = [][]tls.Certificate{{{PrivateKey: k}}}\n"
        '  _ = map[string][]*tls.Certificate{"a": {{PrivateKey: k}}}\n'
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("PrivateKey", "Certificate.PrivateKey"),
        ("PrivateKey", "Certificate.PrivateKey"),
    ]


def test_struct_literal_fields_and_field_writes(tmp_path: Path) -> None:
    body = (
        "func f(k any) *tls.Config {\n"
        "  c := &tls.Config{\n"
        "    InsecureSkipVerify: true,\n"
        "    MinVersion: tls.VersionTLS10,\n"
        "    Certificates: []tls.Certificate{{PrivateKey: k}},\n"
        "    Rand: nil,\n"
        "  }\n"
        "  c.InsecureSkipVerify = false\n"
        "  return c\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("InsecureSkipVerify", "Config.InsecureSkipVerify"),
        ("tls.VersionTLS10", "VersionTLS10"),
        ("Certificates", "Config.Certificates"),
        ("PrivateKey", "Certificate.PrivateKey"),
        ("c.InsecureSkipVerify", "Config.InsecureSkipVerify"),
    ]


def test_unreported_fields_still_type_chains(tmp_path: Path) -> None:
    body = "func f(k *rsa.PrivateKey) {\n  _ = k.PublicKey.N\n}\n"
    assert sites(tmp_path, body) == [("k.PublicKey.N", "PublicKey.N")]


def test_scopes_closures_and_type_switches(tmp_path: Path) -> None:
    body = (
        "func f(x any, b cipher.Block) {\n"
        "  if a, ok := x.(cipher.AEAD); ok {\n"
        "    go func() { a.Seal(nil, nil, nil, nil) }()\n"
        "  }\n"
        "  switch v := x.(type) {\n"
        "  case cipher.Block:\n"
        "    v.Encrypt(dst, src)\n"
        "  case cipher.AEAD, hash.Hash:\n"
        "    v.Seal(nil, nil, nil, nil)\n"
        "  }\n"
        "  {\n    b := unknown()\n    b.Encrypt(dst, src)\n  }\n"
        "  sha256.New().Sum(nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("a.Seal", "AEAD.Seal"),
        ("v.Encrypt", "Block.Encrypt"),
        ("sha256.New", "New"),
        ("sha256.New().Sum", "Hash.Sum"),
    ]


def test_locals_shadow_packages(tmp_path: Path) -> None:
    body = (
        "func f(sha256 cipher.Block) {\n"
        "  sha256.New()\n"
        "  for _, aes := range list {\n    aes.NewCipher(nil)\n  }\n"
        "  select {\n  case aes := <-ch:\n    aes.NewCipher(nil)\n  }\n"
        "}\n"
        "func g() (sha256 cipher.Block) {\n  sha256.New()\n  return\n}\n"
        "var h = func() (aes cipher.Block) {\n  aes.NewCipher(nil)\n  return\n}\n"
    )
    assert sites(tmp_path, body) == []


def test_named_results_are_typed(tmp_path: Path) -> None:
    body = "func f() (h hash.Hash, err error) {\n  h.Write(nil)\n  return\n}\n"
    assert sites(tmp_path, body) == [("h.Write", "Hash.Write")]


def test_dot_imported_values(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport (\n  "crypto/hmac"\n  . "crypto/sha256"\n)\n'
        "func f(k []byte) {\n  hmac.New(New, k)\n  _ = x{Rand: 1}\n}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [s.text for s in result.sites] == ["hmac.New", "New"]


def test_type_parameters_shadow_dot_imports(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport . "crypto/cipher"\n'
        "type box[Block any] struct {\n  b Block\n}\n"
        "func f[Block any](b Block) Block {\n  b.Encrypt(nil, nil)\n  return b\n}\n"
        "func (x *box[Block]) m(b Block) {\n  b.Encrypt(nil, nil)\n}\n"
        "func (x *box[T]) n() {\n  x.b.Encrypt(nil, nil)\n}\n"
        "func g(b Block) {\n  f[Block](b).Encrypt(nil, nil)\n  b.Encrypt(nil, nil)\n}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [s.text for s in result.sites] == ["b.Encrypt"]
