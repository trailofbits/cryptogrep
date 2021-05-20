from cryptogrep.parser import GoParser, CppParser

from pathlib import Path
import tree_sitter


def get_test_dir() -> Path:
    return Path(__file__).parent


def get_utf8_from_node(data: bytes, node: tree_sitter.Node) -> str:
    return data[node.start_byte: node.end_byte].decode("utf-8")


def test_go_imports():
    parser = GoParser()
    source_file = get_test_dir() / "test_parser.go"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    package_names = [
        get_utf8_from_node(source_bytes, node) for
        node in parser.get_imported_modules(tree)
    ]
    assert package_names == [
        '"common"',
        '"crypto/aes"',
        '"crypto/rand"'
    ]


def test_go_calls():
    parser = GoParser()
    source_file = get_test_dir() / "test_parser.go"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    function_calls = [
        get_utf8_from_node(source_bytes, node) for
        node in parser.get_function_calls(tree)
    ]
    assert function_calls == [
        'rand.Read',
        'aes.NewCipher'
    ]

def test_cpp_includes():
    parser = CppParser()
    source_file = get_test_dir() / "test_parser.c"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    header_files = [
        get_utf8_from_node(source_bytes, node) for
        node in parser.get_imported_modules(tree)
    ]
    assert header_files == [
        '<stdlib.h>',
        '"openssl/evp.h"'
    ]
