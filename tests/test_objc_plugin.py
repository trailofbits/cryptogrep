"""Objective-C files (`.m`), which the C/C++ plugin reads like C."""

from pathlib import Path

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.scanner import create_scanner

CODE = """\
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
@import Security;

@interface Hasher : NSObject
- (NSData *)sha:(NSData *)d;
@end

@implementation Hasher
- (NSData *)sha:(NSData *)d {
    unsigned char out[32];
    SHA256(d.bytes, d.length, out);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
    CC_SHA256(d.bytes, (CC_LONG)d.length, out);
    dispatch_async(dispatch_get_main_queue(), ^{ SHA1(d.bytes, d.length, out); });
    SecRandomCopyBytes(kSecRandomDefault, 32, out);
    return [NSData dataWithBytes:out length:32];
}
@end
static void f(void) { [obj doWith:SHA512(a, b, c) other:EVP_sha256()]; }
"""


def catalog() -> Catalog:
    found = Catalog()
    modules = {
        "openssl/sha.h": ["SHA256", "SHA1", "SHA512"],
        "openssl/evp.h": ["EVP_sha1", "EVP_sha256", "EVP_DigestInit_ex"],
        "CommonCrypto/CommonCrypto.h": ["CC_SHA256"],
        "Security/Security.h": ["SecRandomCopyBytes", "kSecRandomDefault"],
    }
    paths = {
        "CommonCrypto/CommonCrypto.h": [
            "CommonCrypto/CommonCrypto.h",
            "CommonCrypto/CommonDigest.h",
        ],
        "Security/Security.h": ["Security/Security.h", "Foundation/Foundation.h"],
    }
    found.add_symbols(
        {
            "library": "test",
            "version": 3,
            "modules": {
                module: {"version": "1", "symbols": names}
                | ({"paths": paths[module]} if module in paths else {})
                for module, names in modules.items()
            },
        },
        "test",
    )
    return found


def scan(tmp_path: Path, code: str, name: str = "a.m") -> list[str]:
    source = tmp_path / name
    source.write_text(code)
    plugin = load_plugin("cpp")
    plugin.start_scan()
    scanned = plugin.scan_file(SourceFile(source, LocalOrigin()), catalog())
    return [site.target.name for site in scanned.sites]


def test_m_files_use_objc_grammar() -> None:
    plugin = load_plugin("cpp")
    assert plugin.grammar_of(Path("a.m")) == "objc"
    assert "m" in plugin.extensions


def test_calls_in_methods_blocks_and_messages(tmp_path: Path) -> None:
    assert scan(tmp_path, CODE) == [
        "SHA256",
        "EVP_DigestInit_ex",
        "EVP_sha1",
        "CC_SHA256",
        "SHA1",
        "SecRandomCopyBytes",
        "kSecRandomDefault",
        "SHA512",
        "EVP_sha256",
    ]


def test_import_and_module_import(tmp_path: Path) -> None:
    call = "void f(void) { CC_SHA256(a, b, c); SecRandomCopyBytes(r, 1, b); }\n"
    assert scan(tmp_path, call) == []
    assert scan(tmp_path, "#import <CommonCrypto/CommonDigest.h>\n" + call) == [
        "CC_SHA256"
    ]
    assert scan(tmp_path, "@import Security;\n" + call) == ["SecRandomCopyBytes"]
    assert scan(tmp_path, "@import Security.SecKey;\n" + call) == ["SecRandomCopyBytes"]


def test_mm_files_are_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "a.mm").write_text(CODE)
    (tmp_path / "b.m").write_text(CODE)
    scanner = create_scanner(["cpp"])
    assert [path.name for _, path, _ in scanner.walk([tmp_path])] == ["b.m"]


def test_imports_in_local_headers(tmp_path: Path) -> None:
    call = "void f(void) { CC_SHA256(a, b, c); SecRandomCopyBytes(r, 1, b); }\n"
    (tmp_path / "a.h").write_text(
        "#import <CommonCrypto/CommonDigest.h>\n@interface A : NSObject\n@end\n"
    )
    (tmp_path / "b.h").write_text('#import "a.h"\n@import Security;\n')
    assert scan(tmp_path, '#import "b.h"\n' + call) == [
        "CC_SHA256",
        "SecRandomCopyBytes",
    ]
