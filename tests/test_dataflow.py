"""Argument values and classifications using the shipped catalogs."""

import json
from pathlib import Path
from typing import Any

import pytest

from cryptogrep.model import Literal, LocalOrigin, SiteValue, SourceFile, UsageSite
from cryptogrep.policy import Checker, Status, load_policy
from cryptogrep.registry import default_registry
from cryptogrep.scanner import Scanner, create_scanner

CASES = json.loads((Path(__file__).parent / "data/dataflow.json").read_text())
MODULES = dict(
    cpp="openssl/evp.h",
    go="crypto/rsa",
    java="java.security",
    kotlin="java.security",
    javascript="node:crypto",
    swift="CommonCrypto",
    python="hashlib",
    rust="ring/digest",
)


@pytest.fixture(scope="module")
def scanner() -> Scanner:
    return create_scanner()


def sites(scanner: Scanner, path: Path) -> list[UsageSite]:
    plugin = scanner._by_extension[path.suffix[1:]]
    plugin.start_scan()
    assert not plugin.parse(path).tree.root_node.has_error
    return list(
        plugin.scan_file(
            SourceFile(path, LocalOrigin()), scanner._catalogs[plugin.name]
        ).sites
    )


def checker(path: Path, when: dict[str, object]) -> Checker:
    rule = {"id": "TEST", "message": "Test.", "when": when, "flag_unknown": True}
    path.write_text(
        json.dumps({"name": "test", "description": "Example", "rules": [rule]})
    )
    registry = default_registry()
    return Checker([load_policy(path, registry)], registry)


@pytest.mark.parametrize(
    "case", CASES, ids=[c["plugin"] + "-" + c["case"] for c in CASES]
)
def test_argument(scanner: Scanner, tmp_path: Path, case: dict[str, Any]) -> None:
    path = tmp_path / case["file"]
    source = case["source"]
    path.write_text(source)
    target = case["target"]
    calls = sites(scanner, path)
    (site,) = [s for s in calls if s.target.name == target]
    assert site.target.modules == {MODULES[case["plugin"]]}
    (line,) = [
        i
        for i, s in enumerate(source.splitlines(), 1)
        if target.split(".")[-1] + "(" in s
    ]
    assert site.location.path == path
    assert site.location.start_line == site.location.end_line == line
    index = case["argument_position"] - 1
    arg = site.arguments[index] if index < len(site.arguments) else None
    expected = case["expected"]
    if case["plugin"] == "rust" and expected:
        assert isinstance(arg, SiteValue)
        assert calls[arg.site].target.name == expected
    else:
        assert arg == (Literal(expected) if expected is not None else None)
    (hit,) = [h for h in scanner.scan([path]).findings if h.symbol == target]
    assert hit.location == site.location
    if case["plugin"] == "swift":
        assert hit.columns.algorithm == "OS-RNG"
        assert not hit.columns.bits
        return
    if case["plugin"] == "go":
        assert hit.columns.algorithm == ("RSA-2048" if expected else "RSA")
        policy = checker(
            tmp_path / "p.json", {"family": "RSA", "key_bits": {"lt": 3072}}
        )
    else:
        assert hit.columns.algorithm == ("SHA-256" if expected else "")
        policy = checker(tmp_path / "p.json", {"algorithm": "SHA-256"})
    assert policy.results(hit)[0].status == (
        Status.VIOLATION if expected else Status.UNKNOWN
    )


@pytest.mark.parametrize("suffix", ["java", "kt"])
def test_secret_key_spec(scanner: Scanner, tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"A.{suffix}"
    header = "import javax.crypto.spec.SecretKeySpec;\n"
    body = (
        'SecretKeySpec(k,"AES"); SecretKeySpec(k,0,16,"AES"); SecretKeySpec(k,0,16,s);'
    )
    if suffix == "java":
        body = (
            "class A {void f(byte[] k,String s){new "
            + body.replace("; Secret", "; new Secret")
            + "}}"
        )
    else:
        body = "fun f(k:ByteArray,s:String){" + body + "}\n"
    path.write_text(header + body)
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "SecretKeySpec"
    ] == ["AES", "AES", ""]


@pytest.mark.parametrize("suffix", ["c", "cpp"])
def test_constant_pointer(scanner: Scanner, tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"a.{suffix}"
    path.write_text(
        '#include <openssl/evp.h>\nstatic const char A[]="sha256";\n'
        'static const char *const B="sha256"; static const char *C="sha256";\n'
        "void f(){EVP_get_digestbyname(A);"
        " EVP_get_digestbyname(B); EVP_get_digestbyname(C);}"
    )
    assert [
        s.arguments
        for s in sites(scanner, path)
        if s.target.name == "EVP_get_digestbyname"
    ] == [(Literal("sha256"),)] * 2 + [()]


@pytest.mark.parametrize(
    "field,local,expression,bits,status",
    [
        ("", "", "2048", 2048, Status.VIOLATION),
        ("", "", "1024 * 2", 2048, Status.VIOLATION),
        ("", "", "(short)67584", 2048, Status.VIOLATION),
        ("", "short n=(short)67584;", "n", 2048, Status.VIOLATION),
        ("static final short N=(short)67584;", "", "N", 2048, Status.VIOLATION),
        ("", "", "3072", 3072, Status.OK),
        ("", "", "size", None, Status.UNKNOWN),
    ],
)
def test_rsa(
    scanner: Scanner,
    tmp_path: Path,
    *,
    field: str,
    local: str,
    expression: str,
    bits: int | None,
    status: Status,
) -> None:
    path = tmp_path / "A.java"
    path.write_text(
        "import java.security.*; class A {"
        + field
        + " void f(int size) throws Exception {"
        'KeyPairGenerator g=KeyPairGenerator.getInstance("RSA");'
        + local
        + "g.initialize("
        + expression
        + ");}}"
    )
    calls = sites(scanner, path)
    (init,) = [s for s in calls if s.target.name == "KeyPairGenerator.initialize"]
    assert init.receiver
    factory = calls[init.receiver.site]
    assert factory.target.name == "KeyPairGenerator.getInstance"
    assert factory.arguments == (Literal("RSA"),)
    assert init.arguments == (() if bits is None else (Literal(bits),))
    (hit,) = [h for h in scanner.scan([path]).findings if h.symbol == init.target.name]
    assert hit.columns.algorithm == ("RSA" if bits is None else f"RSA-{bits}")
    policy = checker(tmp_path / "p.json", {"family": "RSA", "key_bits": {"lt": 3072}})
    assert policy.results(hit)[0].status == status


@pytest.mark.parametrize("suffix", ["c", "cpp"])
@pytest.mark.parametrize("expression", ["1024", "(unsigned char)1024"])
def test_narrow_integer(
    scanner: Scanner, tmp_path: Path, suffix: str, expression: str
) -> None:
    path = tmp_path / f"a.{suffix}"
    path.write_text(
        "#include <openssl/rsa.h>\nvoid f(){unsigned char bits=" + expression + ";"
        "RSA_generate_key_ex(k,bits,e,cb);"
        "RSA_generate_key_ex(k,(unsigned char)1024,e,cb);}"
    )
    calls = [s for s in sites(scanner, path) if s.target.name == "RSA_generate_key_ex"]
    assert len(calls) == 2
    assert all(len(s.arguments) < 2 or s.arguments[1] is None for s in calls)


@pytest.mark.parametrize(
    "change,expected",
    [
        ("if(c) o=a; else o=b; o.name='AES-CBC';", ["", ""]),
        ("if(c) o=a; else o=a; o.name='AES-CBC';", ["AES-CBC", "AES-GCM"]),
        ("o=a; o={name:'AES-CBC'};", ["AES-GCM", "AES-GCM"]),
        ("o=a; o[key]='AES-CBC';", ["", "AES-GCM"]),
        ("o=a; mutate(o);", ["", "AES-GCM"]),
    ],
)
def test_alias(
    scanner: Scanner, tmp_path: Path, change: str, expected: list[str]
) -> None:
    path = tmp_path / "a.js"
    call = 'crypto.subtle.importKey("raw", key, a, false, ["encrypt"]);\n'
    path.write_text(
        'const a={name:"AES-GCM"}, b={name:"AES-GCM"};let o;\n'
        + call
        + change
        + "\n"
        + call
        + call.replace(", a,", ", b,")
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "SubtleCrypto.importKey"
    ] == ["AES-GCM", *expected]


@pytest.mark.parametrize("other", ["a", "b"])
@pytest.mark.parametrize("reverse", [False, True])
def test_tls_lines(scanner: Scanner, tmp_path: Path, other: str, reverse: bool) -> None:
    path = tmp_path / "a.js"
    left, right = (other, "a") if reverse else ("a", other)
    path.write_text(
        'import * as tls from "node:tls";\nconst a={minVersion:"TLSv1"};\n'
        'const b={host:"a",minVersion:"TLSv1"};\n'
        f"let o; if(c) o={left}; else o={right}; tls.connect(o);"
    )
    writes = [s for s in sites(scanner, path) if s.target.name.endswith(".minVersion")]
    assert sorted(s.location.start_line for s in writes) == (
        [2] if other == "a" else [2, 3]
    )
    assert all(s.arguments == (Literal("TLSv1"),) for s in writes)


def test_number_copy(scanner: Scanner, tmp_path: Path) -> None:
    path = tmp_path / "a.js"
    path.write_text(
        'import {generateKeyPairSync} from "node:crypto";\n'
        "let n=2048;const m=n;n=1024;"
        'generateKeyPairSync("rsa",{modulusLength:m});'
    )
    (hit,) = [
        h for h in scanner.scan([path]).findings if h.symbol == "generateKeyPairSync"
    ]
    assert hit.columns.algorithm == "RSA-2048"


@pytest.mark.parametrize(
    "code,expected",
    [
        ('CALL x="SHA-256";', ["MD5", "SHA-256"]),
        ('(x)="SHA-256";', ["SHA-256"]),
        ('{ x="SHA-256"; }', ["SHA-256"]),
        ('if(b)(x)="SHA-256";', [""]),
        ('boolean ok=b && (x="SHA-256")!=null;', [""]),
        ('boolean ok=b || (x="SHA-256")!=null;', [""]),
        ('String y=b?(x="SHA-256"):x;', [""]),
        ('try {x="SHA-256"; throw new Exception();}catch(Exception e){}', [""]),
        ('try {x="SHA-256";}finally{x="MD5";}', ["MD5"]),
        ('while(b){CALL x="SHA-256"; if(b)break;continue;}', ["", ""]),
        ('while(b){String y="SHA-256";}', ["MD5"]),
        ('for(;b;x="SHA-256"){CALL break;}', ["", ""]),
        ('for(;b;x="SHA-256"){CALL}', ["", ""]),
        ("x=unknown();", [""]),
    ],
)
def test_java_writes(
    scanner: Scanner, tmp_path: Path, code: str, expected: list[str]
) -> None:
    path = tmp_path / "Q.java"
    call = "MessageDigest.getInstance(x);"
    path.write_text(
        "import java.security.*; class Q {"
        'void f(boolean b)throws Exception{String x="MD5";'
        + code.replace("CALL", call)
        + call
        + "}}"
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "MessageDigest.getInstance"
    ] == expected


@pytest.mark.parametrize(
    "left,right",
    [
        ("md", "md"),
        ('"MD5"', '"SHA-256"'),
        ('"SHA-256"', '"MD5"'),
        ('"SHA-256"', '"SHA-256"'),
    ],
)
def test_java_source(scanner: Scanner, tmp_path: Path, left: str, right: str) -> None:
    path = tmp_path / "Q.java"

    def source(arg: str) -> str:
        return arg if arg == "md" else f"MessageDigest.getInstance({arg})"

    path.write_text(
        "import java.security.*; class Q {"
        "void f(boolean b)throws Exception{"
        'MessageDigest md=MessageDigest.getInstance("MD5");'
        "MessageDigest m;"
        f"if(b)m={source(left)};else m={source(right)};m.digest();}}}}"
    )
    calls = sites(scanner, path)
    (digest,) = [s for s in calls if s.target.name == "MessageDigest.digest"]
    if left == "md":
        assert digest.receiver and calls[digest.receiver.site].arguments == (
            Literal("MD5"),
        )
    else:
        assert digest.receiver is None


@pytest.mark.parametrize(
    "change",
    [
        "delete opts.name;",
        "const o=opts; delete o.name;",
        "function set(){opts.name='AES-CBC';} set();",
        "const o=opts;function set(){o.name='AES-CBC';} set();",
        "let a=opts;if(b)a=key;a.name='AES-CBC';",
        "let a=opts;if(b)a=key;mutate(a);",
        "let a=opts;if(b)a=null;a.name='AES-CBC';",
    ],
)
def test_possible_write(scanner: Scanner, tmp_path: Path, change: str) -> None:
    path = tmp_path / "a.js"
    path.write_text(
        'const opts={name:"AES-GCM"};'
        + change
        + 'crypto.subtle.importKey("raw",key,opts,false,["encrypt"]);'
    )
    (hit,) = [
        h for h in scanner.scan([path]).findings if h.symbol == "SubtleCrypto.importKey"
    ]
    assert hit.columns.algorithm == ""


def arguments_at(scanner: Scanner, path: Path, body: str) -> list[object]:
    """Substitute the body of a baseline function and inspect every target call."""
    case = next(
        c for c in CASES if c["file"].endswith(path.suffix) and c["case"] == "initial"
    )
    source = case["source"].splitlines()
    i = 4 if path.suffix == ".go" else 3
    path.write_text(
        "\n".join(
            [
                *source[: i - 1],
                body.replace("CALL", source[i].strip()),
                *source[i + 1 :],
            ]
        )
        + "\n"
    )
    pos = case["argument_position"] - 1
    return [
        s.arguments[pos] if pos < len(s.arguments) else None
        for s in sites(scanner, path)
        if s.target.name == case["target"]
    ]


@pytest.mark.parametrize(
    "body,expected",
    [
        ('var x="MD5";val set={x="SHA-256"};if(b){set()};CALL', None),
        ('var x="MD5";val set={var x="a";x="SHA-256"};if(b){set()};CALL', "MD5"),
        ('var x="MD5";if(b){var x="foo";x="SHA-256"};CALL', "MD5"),
        ('var x="MD5";while(b){CALL x="SHA-256";continue};CALL', None),
    ],
)
def test_kotlin_blocks(
    scanner: Scanner, tmp_path: Path, body: str, expected: str | None
) -> None:
    assert arguments_at(scanner, tmp_path / "f.kt", body) == [
        Literal(expected) if expected else None
    ] * body.count("CALL")


@pytest.mark.parametrize(
    "body,expected",
    [
        ("x:=1024; set:=func(){x=2048};if b {set()};CALL", [None]),
        ("x:=1024; set:=func(){x:=100;x=2048;_=x};if b {set()};CALL", [1024]),
        ("x:=1024; {x:=100;x=2048;_=x};CALL", [1024]),
        ("x:=1024; x,m:=2048,x;CALL x=m;CALL", [2048, 1024]),
        ("x:=1024;for ;b;x=2048 {CALL break};CALL", [None, None]),
        ("x:=1024;for b {CALL x=2048;continue};CALL", [None, None]),
        ("x:=1024;modify(&x);CALL", [None]),
    ],
)
def test_go_blocks(
    scanner: Scanner, tmp_path: Path, body: str, expected: list[int | None]
) -> None:
    assert arguments_at(scanner, tmp_path / "f.go", body) == [
        Literal(n) if n else None for n in expected
    ]


@pytest.mark.parametrize(
    "body,expected",
    [
        ("var x=32; if b { var x=10; x=20 }; CALL", [32]),
        ("var x=32; while b { CALL x=10;continue };CALL", [None, None]),
        ("var x=32; change(&x);CALL", [None]),
        ("var x=32; change { x=10 };CALL", [None]),
    ],
)
def test_swift_blocks(
    scanner: Scanner, tmp_path: Path, body: str, expected: list[int | None]
) -> None:
    assert arguments_at(scanner, tmp_path / "f.swift", body) == [
        Literal(n) if n else None for n in expected
    ]


@pytest.mark.parametrize("suffix", ["c", "cpp"])
@pytest.mark.parametrize(
    "target,expr,expected",
    [
        ("uint8_t", 1024, 0),
        ("uint16_t", 65537, 1),
        ("uint16_t", 2048, 2048),
        ("int8_t", 1024, None),
        ("unsigned char", 1024, None),
    ],
)
def test_c_assignment(
    scanner: Scanner,
    tmp_path: Path,
    *,
    suffix: str,
    target: str,
    expr: int,
    expected: int | None,
) -> None:
    path = tmp_path / f"a.{suffix}"
    call = "RSA_generate_key_ex(r,bits,e,cb);"
    path.write_text(
        "#include <stdint.h>\n#include <openssl/rsa.h>\nvoid f(){"
        + f"{target} bits={expr};{call} bits=1;{call} bits={expr};{call}}}"
    )
    args = [
        s.arguments
        for s in sites(scanner, path)
        if s.target.name == "RSA_generate_key_ex"
    ]
    value = () if expected is None else (None, Literal(expected))
    assert args == [value, (None, Literal(1)), value]


@pytest.mark.parametrize("suffix", ["c", "cpp"])
@pytest.mark.parametrize(
    "body,expected",
    [
        ('if(b){x="sha256";}else{x="sha256";}', ["SHA-256"]),
        ('{const char *x="foo";x="sha256";}', ["MD5"]),
        ('if(b){x="sha256";return;}', ["MD5"]),
        ('for(;b;x="sha256"){CALL break;}', ["", ""]),
        ('while(b){CALL x="sha256";continue;}', ["", ""]),
        ("modify(&x);", [""]),
    ],
)
def test_c_blocks(
    scanner: Scanner, tmp_path: Path, suffix: str, body: str, expected: list[str]
) -> None:
    path = tmp_path / f"a.{suffix}"
    call = "EVP_get_digestbyname(x);"
    path.write_text(
        '#include <openssl/evp.h>\nvoid f(int b){const char *x="md5";'
        + body.replace("CALL", call)
        + call
        + "}"
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "EVP_get_digestbyname"
    ] == expected


@pytest.mark.parametrize("suffix", ["c", "cpp"])
@pytest.mark.parametrize(
    "init,other,expected",
    [
        (True, "md5", ["MD5", "SHA-256"]),
        (True, "sha256", ["SHA-256"]),
        (False, "md5", [""]),
    ],
)
def test_c_preprocessor(
    scanner: Scanner,
    tmp_path: Path,
    *,
    suffix: str,
    init: bool,
    other: str,
    expected: list[str],
) -> None:
    from cryptogrep.cache import Cache

    path = tmp_path / f"a.{suffix}"
    first = 'const char *x =\n#if A\n"sha256"\n#else\n"' + other + '"\n#endif\n;'
    separate = 'const char *x;\n#if A\nx="sha256";\n#else\nx="md5";\n#endif\n'
    path.write_text(
        "#include <openssl/evp.h>\nvoid f(){\n"
        + (first if init else separate)
        + "\nEVP_get_digestbyname(x);\n}"
    )
    original = scanner.scan([path]).findings
    assert sorted(h.columns.algorithm for h in original) == expected
    assert all(h.location.start_line == 10 for h in original)
    plugin = scanner._by_extension[suffix]
    source = SourceFile(path, LocalOrigin())
    catalog = scanner._catalogs[plugin.name]
    plugin.start_scan()
    calls = list(plugin.scan_file(source, catalog).sites)
    for _ in range(2):
        with Cache(tmp_path / "cache.db") as cache:
            assert scanner.scan([path], cache).findings == original
            assert (
                cache.get(source, f"{plugin.fingerprint}:{catalog.fingerprint}")
                == calls
            )


def test_apply_when(scanner: Scanner, tmp_path: Path) -> None:
    path = tmp_path / "a.kt"
    path.write_text(
        "import javax.crypto.Cipher\n"
        "fun f(b:Boolean,key:Key)="
        'Cipher.getInstance("AES/GCM/NoPadding").apply {\n'
        "when(b){\n"
        "true -> init(Cipher.DECRYPT_MODE,key)\n"
        "else -> init(Cipher.ENCRYPT_MODE,key)\n}\n}\n"
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "Cipher.init"
    ] == ["AES-GCM", "AES-GCM"]


@pytest.mark.parametrize(
    "ext,body",
    [
        ("go", "x:=1024;f:=func(){CALL};x=2048;f()"),
        ("go", "for x:=1024;x<4096;x*=2 {CALL}"),
        ("go", "x:=1024; switch v {case 1:x=2048;break;default:CALL}"),
        ("java", 'String x="MD5";switch(v){case 1:x="SHA-256";break;default:CALL}'),
        ("java", 'for(String x="MD5";b;x="SHA-256"){CALL}'),
        ("kt", 'var x="MD5";val f={CALL};x="SHA-256";f()'),
        ("swift", "var x=32;let f={CALL};x=10;f()"),
        ("c", 'const char *x="md5";switch(v){case 1:x="sha256";break;default:CALL}'),
        ("c", 'for(const char *x="md5";b;x="sha256"){CALL}'),
    ],
)
def test_uncertain_read(scanner: Scanner, tmp_path: Path, ext: str, body: str) -> None:
    assert arguments_at(scanner, tmp_path / f"a.{ext}", body) == [None]


def test_cache_and_reports(scanner: Scanner, tmp_path: Path) -> None:
    from datetime import UTC, datetime
    from uuid import UUID

    from cryptogrep import cbom, sarif
    from cryptogrep.cache import Cache

    paths = []
    for case in CASES:
        path = tmp_path / case["file"]
        path.write_text(case["source"])
        paths.append(path)
    linked = tmp_path / "Linked.java"
    linked.write_text(
        "import java.security.*; class Linked {void f(){"
        'MessageDigest d=MessageDigest.getInstance("MD5");d.digest();}}'
    )
    paths.append(linked)
    baseline = scanner.scan(paths).findings
    policy = checker(tmp_path / "p.json", {"algorithm": "SHA-256"})
    registry = default_registry()

    def reports() -> tuple[object, ...]:
        return (
            [policy.results(h) for h in baseline],
            sarif.document(
                baseline,
                policy,
                frozenset(Status),
                tool_version="VERSION",
                working_directory=tmp_path,
            ),
            cbom.document(
                baseline,
                registry,
                tool_version="VERSION",
                serial=UUID(int=0),
                timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            ),
        )

    original = reports()
    expected = baseline
    for _ in range(2):
        with Cache(tmp_path / "cache.db") as cache:
            baseline = scanner.scan(paths, cache).findings
            assert baseline == expected
            assert reports() == original
            for path in paths:
                plugin = scanner._by_extension[path.suffix[1:]]
                source = SourceFile(path, LocalOrigin())
                catalog = scanner._catalogs[plugin.name]
                assert cache.get(
                    source, f"{plugin.fingerprint}:{catalog.fingerprint}"
                ) == sites(scanner, path)


EXPRESSIONS = {
    "java": "import java.security.*;class Q{void f(boolean b){"
    "MessageDigest.getInstance(EXPR);}}",
    "kt": "import java.security.MessageDigest\n"
    "fun f(b:Boolean){MessageDigest.getInstance(EXPR)}\n",
    "py": "import hashlib\nhashlib.new(EXPR)\n",
    "js": 'import {createHash} from "node:crypto";createHash(EXPR);',
    "go": 'package p\nimport "crypto/rsa"\nfunc f(){rsa.GenerateKey(nil,EXPR)}\n',
    "swift": "import CommonCrypto\nfunc f(){CCRandomGenerateBytes(p,EXPR)}\n",
    "c": "#include <openssl/evp.h>\nvoid f(){EVP_get_digestbyname(EXPR);}",
    "cpp": "#include <openssl/evp.h>\nvoid f(){EVP_get_digestbyname(EXPR);}",
}


def expression_at(scanner: Scanner, path: Path, expression: str) -> object:
    path.write_text(EXPRESSIONS[path.suffix[1:]].replace("EXPR", expression))
    case = next(
        c
        for c in CASES
        if c["file"].endswith(".c" if path.suffix == ".cpp" else path.suffix)
    )
    (call,) = [s for s in sites(scanner, path) if s.target.name == case["target"]]
    return call.arguments[-1] if call.arguments else None


@pytest.mark.parametrize("ext", EXPRESSIONS)
def test_numbers(scanner: Scanner, tmp_path: Path, ext: str) -> None:
    path = tmp_path / f"a.{ext}"
    assert expression_at(scanner, path, "1024 * 2") == Literal(2048)
    assert expression_at(scanner, path, "(1000 + 24) * 2") == Literal(2048)
    assert expression_at(scanner, path, "1024 / 0") is None
    assert expression_at(scanner, path, "unknown() * 2") is None
    assert expression_at(scanner, path, "2147483647 * 2") == (
        Literal(4294967294) if ext in ("py", "js") else None
    )


@pytest.mark.parametrize("ext", EXPRESSIONS)
def test_strings(scanner: Scanner, tmp_path: Path, ext: str) -> None:
    path = tmp_path / f"a.{ext}"
    plus = " " if ext in ("c", "cpp") else " + "
    assert expression_at(scanner, path, '"sha"' + plus + '"256"') == Literal("sha256")
    assert expression_at(scanner, path, '"sha" + unknown()') is None
    assert expression_at(scanner, path, '"' + ("a" * 256) + '"' + plus + '"b"') is None


@pytest.mark.parametrize(
    "ext,expr",
    [
        ("py", 'f"sha{256}"'),
        ("js", "`sha${256}`"),
        ("kt", '"sha${256}"'),
        ("swift", r'"sha\(256)"'),
        ("java", '"sha" + 256'),
        ("py", '"sha256" if b else "sha256"'),
        ("kt", 'if(b) "sha256" else "sha256"'),
        *((e, 'b ? "sha256" : "sha256"') for e in ("js", "java", "swift", "c", "cpp")),
    ],
)
def test_expressions(scanner: Scanner, tmp_path: Path, ext: str, expr: str) -> None:
    assert expression_at(scanner, tmp_path / f"a.{ext}", expr) == Literal("sha256")


@pytest.mark.parametrize(
    "ext,source,linked",
    [
        ("kt", 'private val field=Mac.getInstance("HmacSHA256")', True),
        ("kt", 'private var field=Mac.getInstance("HmacSHA256")', False),
        ("kt", 'private val field:Mac get()=Mac.getInstance("HmacSHA256")', False),
        (
            "kt",
            'private val field:Mac by lazy { Mac.getInstance("HmacSHA256") }',
            False,
        ),
        (
            "java",
            'private final MessageDigest field=MessageDigest.getInstance("SHA-256");',
            True,
        ),
        (
            "java",
            'private MessageDigest field=MessageDigest.getInstance("SHA-256");',
            False,
        ),
    ],
)
def test_fields(
    scanner: Scanner, tmp_path: Path, ext: str, source: str, linked: bool
) -> None:
    path = tmp_path / f"A.{ext}"
    if ext == "kt":
        path.write_text(
            "import javax.crypto.Mac\n"
            + source
            + '\nfun f(){\nval m=Mac.getInstance("HmacSHA256")\n'
            "m.doFinal()\nfield.doFinal()\n}\n"
        )
        method = "Mac.doFinal"
    else:
        path.write_text(
            "import java.security.*; class A{\n" + source + "\nvoid f(){\n"
            'MessageDigest m=MessageDigest.getInstance("SHA-256");\n'
            "m.digest();\nfield.digest();\n}}"
        )
        method = "MessageDigest.digest"
    calls = sites(scanner, path)
    local, field = [s for s in calls if s.target.name == method]
    assert local.receiver and calls[local.receiver.site].location.start_line == 4
    if linked:
        assert field.receiver and calls[field.receiver.site].location.start_line == 2
        a, b = [h for h in scanner.scan([path]).findings if h.symbol == method]
        assert (
            a.columns.algorithm
            == b.columns.algorithm
            == ("HMAC-SHA-256" if ext == "kt" else "SHA-256")
        )
    else:
        assert field.receiver is None


@pytest.mark.parametrize(
    "ext,body",
    [
        ("go", "x:=2048;set:=func(){x=1024;x:=2048;_=x};if b {set()};CALL"),
        (
            "kt",
            'var x="MD5";val set={x="SHA-256";var x="MD5";println(x)};'
            "if(b){set()};CALL",
        ),
        (
            "kt",
            'var x="MD5";try {if(b) throw Exception(); x="SHA-256"}'
            " catch(e:Exception){CALL}",
        ),
        ("kt", 'var x="MD5";try {if(b) throw Exception(); x="SHA-256"} finally {CALL}'),
    ],
)
def test_earlier_writes(scanner: Scanner, tmp_path: Path, ext: str, body: str) -> None:
    assert arguments_at(scanner, tmp_path / f"a.{ext}", body) == [None]


@pytest.mark.parametrize("suffix", ["c", "cpp"])
def test_c_signedness(scanner: Scanner, tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"a.{suffix}"
    path.write_text(
        "#include <openssl/rsa.h>\nvoid f(){unsigned x=5;int count=1024;"
        "RSA_generate_key_ex(r,x-10,e,cb);RSA_generate_key_ex(r,count*2,e,cb);}"
    )
    assert [
        s.arguments
        for s in sites(scanner, path)
        if s.target.name == "RSA_generate_key_ex"
    ] == [(), (None, Literal(2048))]


@pytest.mark.parametrize(
    "ext,definition,argument,linked",
    [
        ("kt", 'private fun make():Mac=Mac.getInstance("HmacSHA256")', "", True),
        (
            "kt",
            'private fun make():Mac {return Mac.getInstance("HmacSHA256")}',
            "",
            True,
        ),
        (
            "kt",
            'private fun make():Mac {val m=Mac.getInstance("HmacSHA256");'
            "if(flag)return m;return m}",
            "",
            True,
        ),
        ("kt", "private fun make():Mac=make()", "", False),
        ("kt", "private fun make(s:String):Mac=Mac.getInstance(s)", "input", False),
        (
            "kt",
            'private fun make():Mac {if(flag)return Mac.getInstance("HmacSHA256")}',
            "",
            False,
        ),
        (
            "kt",
            'private fun make():Mac {if(flag)return Mac.getInstance("HmacSHA256");'
            ' return Mac.getInstance("HmacSHA1")}',
            "",
            False,
        ),
        (
            "java",
            "private MessageDigest make(){"
            'return MessageDigest.getInstance("SHA-256");}',
            "",
            True,
        ),
        (
            "java",
            "private MessageDigest make(){"
            'MessageDigest d=MessageDigest.getInstance("SHA-256");'
            "if(flag)return d;return d;}",
            "",
            True,
        ),
        ("java", "private MessageDigest make(){return make();}", "", False),
        (
            "java",
            "private MessageDigest make(String s){"
            "return MessageDigest.getInstance(s);}",
            "input",
            False,
        ),
        (
            "java",
            "private MessageDigest make(int n){"
            'return MessageDigest.getInstance("MD5");}\n'
            "private MessageDigest make(String s){"
            'return MessageDigest.getInstance("SHA-256");}',
            "input",
            False,
        ),
    ],
)
def test_local_factory(
    scanner: Scanner,
    tmp_path: Path,
    *,
    ext: str,
    definition: str,
    argument: str,
    linked: bool,
) -> None:
    path = tmp_path / f"A.{ext}"
    if ext == "kt":
        path.write_text(
            f"import javax.crypto.Mac\n"
            f"fun f(input:String){{make({argument}).doFinal()}}\n{definition}\n"
        )
        method = "Mac.doFinal"
    else:
        path.write_text(
            f"import java.security.*; class A{{\n"
            f"void f(String input){{make({argument}).digest();}}\n{definition}\n}}"
        )
        method = "MessageDigest.digest"
    calls = sites(scanner, path)
    (consumer,) = [s for s in calls if s.target.name == method]
    assert consumer.location.start_line == 2
    assert sum(
        s.target.name.endswith(".getInstance") for s in calls
    ) == definition.count(".getInstance")
    (hit,) = [h for h in scanner.scan([path]).findings if h.symbol == method]
    if linked:
        assert (
            consumer.receiver and calls[consumer.receiver.site].location.start_line == 3
        )
        assert hit.columns.algorithm == ("HMAC-SHA-256" if ext == "kt" else "SHA-256")
    else:
        assert consumer.receiver is None
        assert not hit.columns.algorithm


@pytest.mark.parametrize(
    "ext,source,value",
    [
        (
            "go",
            'package p\nimport "crypto/rsa"\nfunc size() int {return VALUE}\n'
            "func f(){rsa.GenerateKey(nil,size())}\n",
            2048,
        ),
        (
            "swift",
            "import CommonCrypto\nprivate func size()->Int { return VALUE }\n"
            "func f(){CCRandomGenerateBytes(p,size())}\n",
            32,
        ),
        (
            "py",
            "import hashlib\ndef alg():\n    return VALUE\n"
            "def f():\n    hashlib.new(alg())\n",
            "sha256",
        ),
        (
            "js",
            'import {createHash} from "node:crypto";\n'
            "function alg(){return VALUE;} function f(){createHash(alg());}",
            "sha256",
        ),
        (
            "c",
            "#include <openssl/evp.h>\nstatic const char *alg(void){return VALUE;}\n"
            "void f(){EVP_get_digestbyname(alg());}",
            "sha256",
        ),
        (
            "cpp",
            "#include <openssl/evp.h>\nstatic const char *alg(){return VALUE;}\n"
            "void f(){EVP_get_digestbyname(alg());}",
            "sha256",
        ),
    ],
)
@pytest.mark.parametrize("known", [True, False])
def test_literal_helper(
    scanner: Scanner,
    tmp_path: Path,
    *,
    ext: str,
    source: str,
    value: str | int,
    known: bool,
) -> None:
    path = tmp_path / f"a.{ext}"
    path.write_text(
        source.replace("VALUE", json.dumps(value) if known else "external()")
    )
    case = next(
        c for c in CASES if c["file"].endswith(".c" if ext == "cpp" else path.suffix)
    )
    (call,) = [s for s in sites(scanner, path) if s.target.name == case["target"]]
    assert (call.arguments[-1] if call.arguments else None) == (
        Literal(value) if known else None
    )


@pytest.mark.parametrize(
    "ext,source",
    [
        (
            "cpp",
            "#include <openssl/rsa.h>\nstruct Count{Count(int);int operator*(int);};"
            "void f(){Count n=1024;RSA_generate_key_ex(r,n*2,e,cb);}",
        ),
        (
            "swift",
            "import CommonCrypto\nstruct Count:ExpressibleByIntegerLiteral {\n"
            "init(integerLiteral:Int){}\nstatic func *(a:Count,b:Int)->Int{1}\n}\n"
            "func f(){let n:Count=1024;CCRandomGenerateBytes(p,n*2)}\n",
        ),
    ],
)
def test_user_operator(scanner: Scanner, tmp_path: Path, ext: str, source: str) -> None:
    path = tmp_path / f"a.{ext}"
    path.write_text(source)
    (call,) = [
        s
        for s in sites(scanner, path)
        if s.target.name in ("RSA_generate_key_ex", "CCRandomGenerateBytes")
    ]
    assert not call.arguments


@pytest.mark.parametrize(
    "code",
    [
        "const alias=opts;while(b){CALL alias.name='AES-CBC';}",
        "const alias=opts;alias.change();CALL",
        "const alias=opts;function f(){mutate(alias);CALL} f();",
    ],
)
def test_alias_escape(scanner: Scanner, tmp_path: Path, code: str) -> None:
    path = tmp_path / "a.js"
    call = 'crypto.subtle.importKey("raw",key,opts,false,["encrypt"]);'
    path.write_text('const opts={name:"AES-GCM"};' + code.replace("CALL", call))
    (hit,) = [
        h for h in scanner.scan([path]).findings if h.symbol == "SubtleCrypto.importKey"
    ]
    assert hit.columns.algorithm == ""


@pytest.mark.parametrize(
    "change,argument,expected",
    [
        ("wrapper.o.name='AES-CBC';", "opts", "AES-CBC"),
        ("opts.name='AES-CBC';", "wrapper.o", "AES-CBC"),
        ("wrapper.o[key]='AES-CBC';", "opts", ""),
        ("wrapper[key].name='AES-CBC';", "opts", ""),
        ("mutate(wrapper);", "opts", ""),
        ("mutate(opts);", "wrapper.o", ""),
    ],
)
def test_nested_alias(
    scanner: Scanner, tmp_path: Path, change: str, argument: str, expected: str
) -> None:
    path = tmp_path / "a.js"
    call = f'crypto.subtle.importKey("raw",key,{argument},false,["encrypt"]);'
    path.write_text(
        'const opts={name:"AES-GCM"}; const wrapper={o:opts};' + call + change + call
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "SubtleCrypto.importKey"
    ] == ["AES-GCM", expected]


@pytest.mark.parametrize(
    "body, target",
    [
        ("let x; if (b) x = hash; x.digest();", "Hash.digest"),
        ("let x = hash; if (b) x = null; x.digest();", "Hash.digest"),
        ('let f; if (b) f = createHash; f("sha256");', "createHash"),
    ],
)
def test_optional_call_target(
    scanner: Scanner, tmp_path: Path, body: str, target: str
) -> None:
    path = tmp_path / "example.ts"
    path.write_text(
        'import {Hash, createHash} from "node:crypto";\n'
        f"function use(b: boolean, hash: Hash | null) {{ {body} }}\n"
    )
    assert any(
        s.target.name == target and s.text.endswith(("x.digest", "f"))
        for s in sites(scanner, path)
    )


def test_object_write_limits(scanner: Scanner, tmp_path: Path) -> None:
    from cryptogrep.model import MAX_PROPERTIES, ObjectValue

    path = tmp_path / "a.js"
    path.write_text(
        "const opts={name:'AES-GCM'};"
        + "".join(f"opts.k{i}=1;" for i in range(MAX_PROPERTIES + 1))
        + "crypto.subtle.digest(opts,data);"
    )
    (call,) = [
        s for s in sites(scanner, path) if s.target.name == "SubtleCrypto.digest"
    ]
    if call.arguments:
        obj = call.arguments[0]
        assert isinstance(obj, ObjectValue)
        assert len(obj.properties) <= MAX_PROPERTIES


def test_nested_write_limit(scanner: Scanner, tmp_path: Path) -> None:
    from cryptogrep.model import ObjectValue

    path = tmp_path / "a.js"
    path.write_text(
        "const opts={name:'AES-GCM'};"
        + "opts.child=opts;" * 12
        + "crypto.subtle.digest(opts,data);"
    )
    (call,) = [
        s for s in sites(scanner, path) if s.target.name == "SubtleCrypto.digest"
    ]
    obj = call.arguments[0] if call.arguments else None
    depth = 0
    while isinstance(obj, ObjectValue):
        depth += 1
        obj = dict(obj.properties).get("child")
    assert depth <= 8


@pytest.mark.parametrize(
    "ext,source,method",
    [
        (
            "kt",
            "import javax.crypto.Mac\nclass A {\ninit {field.doFinal()}\n"
            'private val field:Mac=Mac.getInstance("HmacSHA256")\n}\n',
            "Mac.doFinal",
        ),
        (
            "java",
            "import java.security.*; class A{byte[] early=this.field.digest();"
            'final MessageDigest field=MessageDigest.getInstance("SHA-256");}',
            "MessageDigest.digest",
        ),
    ],
)
def test_field_before_initialization(
    scanner: Scanner, tmp_path: Path, ext: str, source: str, method: str
) -> None:
    path = tmp_path / f"A.{ext}"
    path.write_text(source)
    (consumer,) = [s for s in sites(scanner, path) if s.target.name == method]
    assert consumer.receiver is None


@pytest.mark.parametrize("other", ["AES-GCM", "AES-CBC"])
def test_uncertain_nested_alias(scanner: Scanner, tmp_path: Path, other: str) -> None:
    path = tmp_path / "a.js"
    call = 'crypto.subtle.importKey("raw",key,opts,false,["encrypt"]);'
    path.write_text(
        f"const opts={{name:'AES-GCM'}}, other={{name:'{other}'}};"
        "let wrapper={o:opts};if(b) wrapper={o:other};wrapper.o.name='AES-CTR';"
        + call
        + call.replace("opts", "other")
    )
    assert [
        h.columns.algorithm
        for h in scanner.scan([path]).findings
        if h.symbol == "SubtleCrypto.importKey"
    ] == ["", ""]
