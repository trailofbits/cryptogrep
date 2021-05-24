from cryptogrep.parser import GoParser, CppParser

from pathlib import Path
import tree_sitter


def get_test_dir() -> Path:
    return Path(__file__).parent


def get_utf8_from_node(data: bytes, node: tree_sitter.Node) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8")


def test_go_imports():
    parser = GoParser()
    source_file = get_test_dir() / "test_parser.go"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    imports = set(
        [
            get_utf8_from_node(source_bytes, node)
            for node in parser.get_imported_modules(tree)
        ]
    )
    assert imports == set(['"common"', '"crypto/aes"', '"crypto/rand"'])


def test_go_defines():
    parser = GoParser()
    source_file = get_test_dir() / "test_parser.go"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    defines = set(
        [
            get_utf8_from_node(source_bytes, node)
            for node in parser.get_function_definitions(tree)
        ]
    )
    assert defines == set(["NewHash", "main"])


def test_go_calls():
    parser = GoParser()
    source_file = get_test_dir() / "test_parser.go"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    calls = set(
        [
            get_utf8_from_node(source_bytes, node)
            for node in parser.get_function_calls(tree)
        ]
    )
    assert calls == set(["rand.Read", "aes.NewCipher"])


def test_cpp_imports():
    parser = CppParser()
    source_file = get_test_dir() / "test_parser.c"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    imports = set(
        [
            get_utf8_from_node(source_bytes, node)
            for node in parser.get_imported_modules(tree)
        ]
    )
    assert imports == set(["<stdlib.h>", '"openssl/evp.h"'])


def test_cpp_defines():
    parser = CppParser()
    source_file = get_test_dir() / "test_parser.c"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    defines = set(
        [
            get_utf8_from_node(source_bytes, node)
            for node in parser.get_function_definitions(tree)
        ]
    )
    assert defines == set(["HashFunction", "EncryptBlock", "main"])


def test_cpp_calls():
    parser = CppParser()
    source_file = get_test_dir() / "test_parser.c"
    source_bytes = source_file.read_bytes()
    tree = parser.parse_bytes(source_bytes)
    calls = set(
        get_utf8_from_node(source_bytes, node)
        for node in parser.get_function_calls(tree)
    )
    assert calls == set(["EncryptBlock", "EVP_EncryptInit"])
