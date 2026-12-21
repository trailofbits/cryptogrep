import hashlib
from pathlib import Path

import pytest
from filesystem import symlink

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.go import default_package_name
from cryptogrep.model import LocalOrigin, Location, SourceFile


def local(path: Path) -> SourceFile:
    return SourceFile(path, LocalOrigin())


@pytest.mark.parametrize(
    "import_path, name",
    [
        ("crypto/sha512", "sha512"),
        ("crypto", "crypto"),
        ("github.com/tink-crypto/tink-go/v2", "tink"),
        ("github.com/tink-crypto/tink-go/v2/aead", "aead"),
        ("github.com/go-jose/go-jose/v4", "jose"),
        ("gopkg.in/yaml.v3", "yaml"),
        ("example.com/v2", "example"),
        ("v2", "v2"),
        ("example.com/héllo-world", "héllo"),
        ("example.com/go-x_1.v2", "x_1"),
    ],
)
def test_default_package_name(import_path: str, name: str) -> None:
    assert default_package_name(import_path) == name


def test_scan_file_resolves_imports(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        "package main\n"
        "import (\n"
        '  h "crypto/sha512"\n'
        '  . "crypto/md5"\n'
        '  _ "crypto/sha256"\n'
        '  "crypto/aes"\n'
        ")\n"
        "func main() {\n"
        "  h.New(); Sum(nil); aes.NewCipher(k); local.Call(); a.b.c()\n"
        "  sha256.Sum256(nil)\n"
        "}\n"
    )
    file = local(source)
    sites = load_plugin("go").scan_file(file, Catalog()).sites
    assert [(s.text, s.target.name, set(s.target.modules)) for s in sites] == [
        ("h.New", "New", {"crypto/sha512"}),
        ("Sum", "Sum", {"crypto/md5"}),
        ("aes.NewCipher", "NewCipher", {"crypto/aes"}),
    ]
    assert sites[0].location == Location(file, 9, 3, 9, 8)


def test_the_dependencies_are_the_digest_of_the_parsed_file(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text('package main\nimport "crypto/md5"\nfunc f() { md5.New() }\n')
    result = load_plugin("go").scan_file(local(source), Catalog())
    assert result.dependencies == {
        source: hashlib.sha256(source.read_bytes()).hexdigest()
    }


def test_generic_calls(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        "package main\n"
        'import (\n  "example.com/kdf"\n  . "example.com/util"\n)\n'
        "func main() { kdf.Derive[Key](x); kdf.Pair[A, B](y); Map[int](z) }\n"
    )
    sites = load_plugin("go").scan_file(local(source), Catalog()).sites
    assert [(s.text, s.target.name, set(s.target.modules)) for s in sites] == [
        ("kdf.Derive[Key]", "Derive", {"example.com/kdf"}),
        ("Key", "Key", {"example.com/util"}),
        ("kdf.Pair[A, B]", "Pair", {"example.com/kdf"}),
        ("A", "A", {"example.com/util"}),
        ("B", "B", {"example.com/util"}),
        ("Map[int]", "Map", {"example.com/util"}),
    ]


def test_columns_count_characters(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport "crypto/md5"\nfunc main() { _ = "é"; md5.Sum(nil) }\n',
        encoding="utf-8",
    )
    file = local(source)
    [site] = load_plugin("go").scan_file(file, Catalog()).sites
    # "é" is two bytes in UTF-8 but one character.
    assert site.location == Location(file, 3, 24, 3, 31)


def test_scan_file_keeps_the_given_path(tmp_path: Path) -> None:
    source = tmp_path / "real.go"
    source.write_text(
        'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    )
    link = tmp_path / "link.go"
    symlink(link, source)
    [site] = load_plugin("go").scan_file(local(link), Catalog()).sites
    assert site.location.path == link


def test_package_qualified_function_values(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        "package main\n"
        'import (\n  "crypto/hmac"\n  "crypto/sha256"\n  "example.com/kdf"\n)\n'
        "func main() {\n"
        "  hmac.New(sha256.New, key)\n"
        "  f := sha256.Sum256\n"
        "  g := kdf.Derive[Key]\n"
        "  local.Value; x.y.z\n"
        "}\n"
    )
    file = local(source)
    sites = load_plugin("go").scan_file(file, Catalog()).sites
    assert [(s.text, s.target.name, set(s.target.modules)) for s in sites] == [
        ("hmac.New", "New", {"crypto/hmac"}),
        ("sha256.New", "New", {"crypto/sha256"}),
        ("sha256.Sum256", "Sum256", {"crypto/sha256"}),
        ("kdf.Derive", "Derive", {"example.com/kdf"}),
    ]
    assert sites[1].location == Location(file, 8, 12, 8, 22)


def test_dot_imports_only_provide_exported_names(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        "package main\n"
        'import . "crypto/md5"\n'
        "func main() { Sum(nil); len(x); helper(); Énorme(); _x() }\n",
        encoding="utf-8",
    )
    sites = load_plugin("go").scan_file(local(source), Catalog()).sites
    assert [s.text for s in sites] == ["Sum", "Énorme"]


def test_columns_ignore_a_byte_order_mark(tmp_path: Path) -> None:
    text = 'package main; import "crypto/md5"; func main() { md5.Sum(nil) }\n'
    source = tmp_path / "main.go"
    source.write_bytes(b"\xef\xbb\xbf" + text.encode())
    file = local(source)
    [site] = load_plugin("go").scan_file(file, Catalog()).sites
    start = text.index("md5.Sum") + 1
    assert site.location == Location(file, 1, start, 1, start + len("md5.Sum"))


def test_columns_with_crlf_line_endings(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_bytes(
        b'package main\r\nimport "crypto/md5"\r\n'
        b"func main() {\r\n\tmd5.Sum(nil)\r\n}\r\n"
    )
    file = local(source)
    [site] = load_plugin("go").scan_file(file, Catalog()).sites
    assert site.location == Location(file, 4, 2, 4, 9)


def test_columns_count_each_invalid_byte_as_one_character(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    # "\xe9\xe9" is Latin-1 "éé", invalid as UTF-8: two columns, as a
    # Latin-1 editor shows them.
    source.write_bytes(
        b'package main\nimport "crypto/md5"\n'
        b'func main() { _ = "\xe9\xe9"; md5.Sum(nil) }\n'
    )
    file = local(source)
    [site] = load_plugin("go").scan_file(file, Catalog()).sites
    assert site.location == Location(file, 3, 25, 3, 32)


def test_long_operator_chains(tmp_path: Path) -> None:
    # Generated code chains thousands of operands, e.g. `"" + "..." + ...`.
    source = tmp_path / "main.go"
    chain = " + ".join(['"x"'] * 5000)
    source.write_text(
        f'package main\nimport "crypto/md5"\nconst s = {chain}\n'
        "func main() { md5.Sum(nil) }\n"
    )
    sites = load_plugin("go").scan_file(local(source), Catalog()).sites
    assert [s.text for s in sites] == ["md5.Sum"]


def deeply_nested(tmp_path: Path, expression: str) -> list[str]:
    source = tmp_path / "main.go"
    source.write_text(
        f'package main\nimport "crypto/md5"\nfunc main() {{\n  _ = {expression}\n}}\n'
    )
    return [s.text for s in load_plugin("go").scan_file(local(source), Catalog()).sites]


def test_long_method_chains(tmp_path: Path) -> None:
    # Generated builders chain hundreds of calls: `b.X().X()...`.
    chain = "b" + ".X(md5.Sum(nil))" * 300
    assert deeply_nested(tmp_path, chain) == ["md5.Sum"] * 300


def test_deeply_nested_parentheses_and_operators(tmp_path: Path) -> None:
    assert deeply_nested(tmp_path, "(" * 1500 + "md5.Sum(nil)" + ")" * 1500) == [
        "md5.Sum"
    ]
    assert deeply_nested(tmp_path, "-^" * 750 + "md5.Size") == ["md5.Size"]


def test_deeply_nested_calls(tmp_path: Path) -> None:
    # Generated code nests calls as arguments: `f(f(f(...)))`.
    assert deeply_nested(tmp_path, "f(" * 3000 + "md5.Sum(nil)" + ")" * 3000) == [
        "md5.Sum"
    ]
    assert deeply_nested(tmp_path, "f(&(" * 3000 + "md5.Size" + "))" * 3000) == [
        "md5.Size"
    ]
    nested = "md5.Sum(" * 3000 + "nil" + ")" * 3000
    assert deeply_nested(tmp_path, nested) == ["md5.Sum"] * 3000


def test_deeply_nested_composite_literals(tmp_path: Path) -> None:
    # Generated tables nest literals deeply.
    nested = "[]any{&t{" * 350 + "md5.Sum(nil)" + "}}" * 350
    assert deeply_nested(tmp_path, nested) == ["md5.Sum"]
    elided = "[]any{[][]any{" + "{" * 700 + "md5.Size" + "}" * 702
    assert deeply_nested(tmp_path, elided) == ["md5.Size"]
