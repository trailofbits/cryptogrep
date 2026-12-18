"""Data flow through assignments, aliases and alternative paths."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from cryptogrep.model import (
    Evidence,
    Finding,
    Literal,
    LocalOrigin,
    SiteValue,
    SourceFile,
    UsageSite,
)
from cryptogrep.policy import Checker, Status, load_policy
from cryptogrep.registry import default_registry
from cryptogrep.scanner import Scanner, create_scanner

Scan = Callable[[str, str, str], list[str]]


@pytest.fixture(scope="module")
def scanner() -> Scanner:
    return create_scanner()


@pytest.fixture
def scan(scanner: Scanner, tmp_path: Path) -> Scan:
    registry = default_registry()
    policy = Path(__file__).parents[1] / "policies/legacy.json"
    checker = Checker([load_policy(policy, registry)], registry)
    rules = {"RSA-1024": "LOW-STRENGTH", "MD5": "BROKEN-HASH", "TLS 1.0": "OLD-TLS"}

    def algorithms(extension: str, source: str, symbol: str) -> list[str]:
        path = tmp_path / f"Sample.{extension}"
        path.write_text(source)
        assert not scanner._by_extension[extension].parse(path).tree.root_node.has_error
        found = []
        for hit in scanner.scan([path]).findings:
            if hit.symbol != symbol:
                continue
            algorithm = hit.columns.algorithm
            if algorithm in rules:
                (result,) = checker.results(hit)
                assert rules[algorithm] in {
                    r.rule.id for r in result.rules if not r.unknown
                }
            found.append(algorithm)
        return found

    return algorithms


RSA_JS = "import {generateKeyPairSync} from 'node:crypto';\n"


@pytest.mark.parametrize(
    "target", ["ref.modulusLength", "ref['modulusLength']", "ref[key]"]
)
def test_assignment_destination(scan: Scan, target: str) -> None:
    source = (
        RSA_JS
        + f"""
    const a = {{modulusLength: 1024}};
    const b = {{modulusLength: 1024}};
    let ref = a, key = 'modulusLength';
    {target} = (ref = b, key = 'other', 2048);
    generateKeyPairSync('rsa', a);
    generateKeyPairSync('rsa', b);
    generateKeyPairSync('rsa', ref);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == [
        "RSA-2048",
        "RSA-1024",
        "RSA-1024",
    ]


@pytest.mark.parametrize("extension", ["mjs", "ts"])
@pytest.mark.parametrize(
    "parameter, statement, argument, known",
    [
        ("", "", "opts", True),
        ("", "Object.freeze(opts);", "opts", True),
        ("", "", "Object.freeze(opts)", True),
        ("Object", "Object.freeze(opts);", "opts", False),
        ("", "const Object = other; Object.freeze(opts);", "opts", False),
        ("", "other.freeze(opts);", "opts", False),
        ("", "mutate(opts);", "opts", False),
    ],
)
def test_frozen_options(
    scan: Scan,
    extension: str,
    *,
    parameter: str,
    statement: str,
    argument: str,
    known: bool,
) -> None:
    cast = " as const" if extension == "ts" else ""
    source = f"""
    import * as tls from 'node:tls';
    export function connect({parameter}) {{
        const opts = {{port: 443, minVersion: 'TLSv1'{cast}}};
        {statement}
        return tls.connect({argument});
    }}
    """
    assert scan(extension, source, "connect") == ["TLS"]
    assert scan(extension, source, "ConnectionOptions.minVersion") == (
        ["TLS 1.0"] if known else []
    )


@pytest.mark.parametrize(
    "statement",
    [
        "configure([opts]);",
        "const pool = [opts]; configure(pool);",
        "configure({pool: [[opts]]});",
        "Reflect.set(opts, 'modulusLength', 1024);",
        "flag && (opts.modulusLength = 1024);",
    ],
)
def test_possible_mutation(scan: Scan, statement: str) -> None:
    source = (
        RSA_JS
        + f"""
    function configure([item]) {{ item.modulusLength = 1024; }}
    const opts = {{modulusLength: 1024}}, other = {{modulusLength: 2048}};
    opts.modulusLength = 2048;
    {statement}
    generateKeyPairSync('rsa', opts);
    generateKeyPairSync('rsa', other);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA", "RSA-2048"]


@pytest.mark.parametrize("wrapper", ["{}", "{placeholder: 0}"])
@pytest.mark.parametrize("write", ["", "opts.modulusLength = 3072;"])
def test_nested_alias(scan: Scan, wrapper: str, write: str) -> None:
    source = (
        RSA_JS
        + f"""
    const opts = {{modulusLength: 2048}};
    {write}
    const wrapper = {wrapper};
    wrapper.opts = opts;
    wrapper.opts.modulusLength = 1024;
    generateKeyPairSync('rsa', opts);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]


GO = """package sample
import "crypto/rand"
import "crypto/rsa"
"""


@pytest.mark.parametrize("left", ["_, _, n", "_, /* next */ _, n"])
@pytest.mark.parametrize("right", ["0, 4096, 1024", "0, /* max */ 2048, 1024"])
def test_parallel_assignment(scan: Scan, left: str, right: str) -> None:
    source = (
        GO
        + f"""
    func f() {{
        n := 3072
        {left} = {right}
        rsa.GenerateKey(rand.Reader, n)
    }}
    """
    )
    assert scan("go", source, "GenerateKey") == ["RSA-1024"]


@pytest.mark.parametrize(
    "declaration",
    [
        "_, h := 0, md5.New()",
        "_, h := 0, /* hash */ md5.New()",
        "_, /* hash */ h := 0, md5.New()",
        "var _, h = 0, /* hash */ md5.New()",
    ],
)
def test_hash_receiver(scan: Scan, declaration: str) -> None:
    source = f"""package sample
    import "crypto/md5"
    func f() []byte {{
        {declaration}
        return h.Sum(nil)
    }}
    """
    assert scan("go", source, "Hash.Sum") == ["MD5"]


@pytest.mark.parametrize(
    "before,after,expected",
    [
        ("if skip { goto use }; n = 2048", "", "RSA"),
        ("if skip { goto use }; n = 1024", "", "RSA-1024"),
        ("if skip { goto use }; n = 4096", "", "RSA"),
        ("if skip { n = 2048; goto use }; n = 1024", "", "RSA"),
        ("", "n = 2048; if skip { goto use }", "RSA"),
    ],
)
def test_go_jump(scan: Scan, before: str, after: str, expected: str) -> None:
    source = (
        GO
        + f"""
    func f(skip bool) {{
        n := 1024
        other := 3072
        {before}
    use:
        rsa.GenerateKey(rand.Reader, n)
        rsa.GenerateKey(rand.Reader, other)
        {after}
        n = 4096
        rsa.GenerateKey(rand.Reader, n)
    }}
    """
    )
    assert scan("go", source, "GenerateKey") == [expected, "RSA-3072", "RSA-4096"]


CPP = "#include <openssl/evp.h>\n"


@pytest.mark.parametrize("extension", ["c", "cpp"])
@pytest.mark.parametrize(
    "before,after,expected",
    [
        ('if (skip) goto use; alg = "sha256";', "", ""),
        ('if (skip) goto use; alg = "md5";', "", "MD5"),
        ('if (skip) { alg = "sha256"; goto use; } alg = "md5";', "", ""),
        ("", 'alg = "sha256"; if (skip) goto use;', ""),
    ],
)
def test_c_jump(
    scan: Scan, extension: str, before: str, after: str, expected: str
) -> None:
    source = (
        CPP
        + f"""
    void f(int skip) {{
        const char *alg = "md5", *other = "sha256";
        {before}
    use:
        EVP_get_digestbyname(alg);
        EVP_get_digestbyname(other);
        {after}
        alg = "md5";
        EVP_get_digestbyname(alg);
    }}
    """
    )
    assert scan(extension, source, "EVP_get_digestbyname") == [
        expected,
        "SHA-256",
        "MD5",
    ]


@pytest.mark.parametrize(
    "operation,first,second",
    [
        (
            "a.modulusLength = 3072; const pool = [a]; pool[0].modulusLength = 1024;",
            "RSA-1024",
            "RSA-2048",
        ),
        ("const many = [a,b]; const item = many[0];", "RSA-2048", "RSA-2048"),
        (
            "const many = []; many[0] = a; many[0].modulusLength = 1024;",
            "RSA-1024",
            "RSA-2048",
        ),
        (
            "const many = [a,b]; const item = many[0]; item.modulusLength = 1024;",
            "RSA-1024",
            "RSA-2048",
        ),
        (
            "const many = [a,b]; const alias = many; "
            "alias[0] = b; many[0].modulusLength = 1024;",
            "RSA-2048",
            "RSA-1024",
        ),
        ("const many = [a,b]; many[i].modulusLength = 1024;", "RSA", "RSA"),
        (
            "const many = [a,b]; many[0] = b; many[0].modulusLength = 1024;",
            "RSA-2048",
            "RSA-1024",
        ),
    ],
)
def test_array_alias(scan: Scan, operation: str, first: str, second: str) -> None:
    source = (
        RSA_JS
        + f"""
    const a = {{modulusLength: 2048}}, b = {{modulusLength: 2048}};
    {operation}
    generateKeyPairSync('rsa', a);
    generateKeyPairSync('rsa', b);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == [first, second]


JVM = "import java.security.MessageDigest\n"


@pytest.mark.parametrize(
    "body",
    [
        "= MessageDigest.getInstance(alg)",
        ": MessageDigest { return MessageDigest.getInstance(alg) }",
    ],
)
@pytest.mark.parametrize("write,expected", [("", "MD5"), ('alg = "SHA-256"', "")])
def test_local_capture(scan: Scan, body: str, write: str, expected: str) -> None:
    source = (
        JVM
        + f"""
    fun choose(): MessageDigest {{
        var alg = "MD5"
        fun get() {body}
        val digest = get()
        {write}
        return digest
    }}
    """
    )
    assert scan("kt", source, "MessageDigest.getInstance") == [expected]


@pytest.mark.parametrize(
    "write,expected", [("", "MD5"), ('d = MessageDigest.getInstance("SHA-256")', "")]
)
def test_captured_receiver(scan: Scan, write: str, expected: str) -> None:
    source = (
        JVM
        + f"""
    fun choose() {{
        var d = MessageDigest.getInstance("MD5")
        fun use() = d.digest()
        use()
        {write}
    }}
    """
    )
    assert scan("kt", source, "MessageDigest.digest") == [expected]


@pytest.mark.parametrize(
    "yes,no,expected",
    [
        ("", "", ["MD5", "MD5", "SHA-256"]),
        ('alg = "sha256";', "", ["SHA-256", "MD5", "SHA-256"]),
        ("", 'alg = "sha256";', ["MD5", "SHA-256", "SHA-256"]),
    ],
)
def test_if_initializer(scan: Scan, yes: str, no: str, expected: list[str]) -> None:
    source = (
        CPP
        + f"""
    void f(bool flag) {{
        const char *alg = "sha256";
        if (const char *alg = "md5"; flag) {{
            {yes}
            EVP_get_digestbyname(alg);
        }} else {{
            {no}
            EVP_get_digestbyname(alg);
        }}
        EVP_get_digestbyname(alg);
    }}
    """
    )
    assert scan("cpp", source, "EVP_get_digestbyname") == expected


@pytest.mark.parametrize(
    "statement,expected",
    [
        ('assert (alg = "SHA-256") != null;', ""),
        ('assert (alg = "MD5") != null;', "MD5"),
        ('assert skip : (alg = "SHA-256");', "MD5"),
        ('select: { if (skip) break select; alg = "SHA-256"; }', ""),
        ('select: { if (skip) break select; alg = "MD5"; }', "MD5"),
        ('select: { alg = "SHA-256"; if (skip) break select; }', "SHA-256"),
        ('select: { if (skip) { alg = "SHA-256"; break select; } return; }', "SHA-256"),
        ('outer: { inner: { if (skip) break outer; } alg = "SHA-256"; }', ""),
    ],
)
def test_optional_write(scan: Scan, statement: str, expected: str) -> None:
    source = (
        JVM.strip()
        + f""";
    class Sample {{
        void f(boolean skip) throws Exception {{
            String alg = "MD5", stable = "SHA-256";
            {statement}
            MessageDigest.getInstance(alg);
            MessageDigest.getInstance(stable);
        }}
    }}
    """
    )
    assert scan("java", source, "MessageDigest.getInstance") == [expected, "SHA-256"]


@pytest.mark.parametrize(
    "branches,expected",
    [
        ("#if FEATURE\nalgorithm = aes\n#endif", ""),
        ("#if FEATURE\nalgorithm = aes\n#else\nalgorithm = des\n#endif", ""),
        ("#if FEATURE\nalgorithm = des\n#else\nalgorithm = aes\n#endif", ""),
        (
            "#if A\nalgorithm = aes\n#elseif B\nalgorithm = des\n"
            "#else\nalgorithm = aes\n#endif",
            "",
        ),
        ("#if A\n#if B\nalgorithm = aes\n#endif\n#else\nalgorithm = aes\n#endif", ""),
        ("#if FEATURE\nalgorithm = aes\n#else\nalgorithm = aes\n#endif", "AES-192"),
        ("#if FEATURE\nalgorithm = aes\n#else\nreturn\n#endif", "AES-192"),
        ("algorithm = aes", "AES-192"),
    ],
)
def test_build_flags(scan: Scan, branches: str, expected: str) -> None:
    source = f"""import CommonCrypto
    func f() {{
        let des = CCAlgorithm(kCCAlgorithm3DES)
        let aes = CCAlgorithm(kCCAlgorithmAES)
        var algorithm = des
        {branches}
        _ = CCCrypt(CCOperation(kCCEncrypt), algorithm, CCOptions(0), key, 24, nil,
                    input, 16, out, 32, &count)
        _ = CCCrypt(CCOperation(kCCEncrypt), aes, CCOptions(0), key, 24, nil,
                    input, 16, out, 32, &count)
    }}
    """
    assert scan("swift", source, "CCCrypt") == [expected, "AES-192"]


@pytest.mark.parametrize(
    "expression,expected",
    [
        ('None if weak else (name := "sha256")', ""),
        ('(name := "sha256") if weak else None', ""),
        ('(name := "md5") if weak else (name := "sha256")', ""),
        ('(name := "sha256") if weak else (name := "sha256")', "SHA-256"),
        ('(name := "sha256") if weak else None if other else (name := "sha256")', ""),
        ('None if (name := "sha256") else None', "SHA-256"),
    ],
)
def test_conditional_assignment(scan: Scan, expression: str, expected: str) -> None:
    source = f"""import hashlib
def f(weak, other):
    name = "md5"
    {expression}
    return hashlib.new(name)
"""
    assert scan("py", source, "new") == [expected]


@pytest.mark.parametrize(
    "expression",
    [
        "(h := hashlib.md5()) if enabled else None",
        "None if enabled else (h := hashlib.md5())",
    ],
)
def test_conditional_receiver(scan: Scan, expression: str) -> None:
    source = f"""import hashlib
def f(enabled):
    h = None
    {expression}
    if h is not None:
        return h.hexdigest()
"""
    assert scan("py", source, "HASH.hexdigest") == ["MD5"]


@pytest.mark.parametrize(
    "elements,index,expected,second",
    [
        (",a", 1, "RSA-1024", "RSA-3072"),
        ("a, /* omitted */ , b", 2, "RSA-2048", "RSA-1024"),
        ("...[], a", 0, "RSA-1024", "RSA-3072"),
        ("...[0, 1], a", 2, "RSA-1024", "RSA-3072"),
        ("...prefix, a", 1, "RSA", "RSA-3072"),
        ("...prefix, a", 3, "RSA", "RSA-3072"),
    ],
)
def test_array_positions(
    scan: Scan, elements: str, index: int, expected: str, second: str
) -> None:
    source = (
        RSA_JS
        + f"""
    const a = {{modulusLength: 2048}}, b = {{modulusLength: 3072}};
    const many = [{elements}];
    many[{index}].modulusLength = 1024;
    generateKeyPairSync('rsa', a);
    generateKeyPairSync('rsa', b);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected, second]


@pytest.mark.parametrize(
    "operation",
    [
        "const alias = many[i];",
        "const alias = many[1];",
    ],
)
def test_array_read_after_spread(scan: Scan, operation: str) -> None:
    source = (
        RSA_JS
        + f"""
    const a = {{modulusLength: 2048}};
    const many = [...prefix, a];
    {operation}
    generateKeyPairSync('rsa', a);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-2048"]


def test_spread_argument_escape(scan: Scan) -> None:
    source = (
        RSA_JS
        + """
    const a = {modulusLength: 2048};
    configure(...[a]);
    generateKeyPairSync('rsa', a);
    """
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


def test_conditional_receiver_sources(scan: Scan) -> None:
    source = """import hashlib
def f(weak):
    h = hashlib.md5()
    None if weak else (h := hashlib.sha256())
    return h.hexdigest()
"""
    assert scan("py", source, "HASH.hexdigest") == [""]


@pytest.mark.parametrize(
    "statement",
    [
        'assert (d = MessageDigest.getInstance("SHA-256")) != null;',
        'select: { if (skip) break select; d = MessageDigest.getInstance("SHA-256"); }',
    ],
)
def test_java_optional_receiver(scan: Scan, statement: str) -> None:
    source = (
        JVM.strip()
        + f""";
    class Sample {{
        void f(boolean skip) throws Exception {{
            MessageDigest d = MessageDigest.getInstance("MD5");
            {statement}
            d.digest();
        }}
    }}
    """
    )
    assert scan("java", source, "MessageDigest.digest") == [""]


def test_if_initializer_with_nested_shadow(scan: Scan) -> None:
    source = (
        CPP
        + """
    void f(bool flag) {
        const char *alg = "sha256";
        if (const char *alg = "md5"; flag) {
            {
                const char *alg = "sha256";
                EVP_get_digestbyname(alg);
            }
        } else if (flag) {
            EVP_get_digestbyname(alg);
        } else {
            EVP_get_digestbyname(alg);
        }
        EVP_get_digestbyname(alg);
    }
    """
    )
    assert scan("cpp", source, "EVP_get_digestbyname") == [
        "SHA-256",
        "MD5",
        "MD5",
        "SHA-256",
    ]


def inspect_calls(
    scanner: Scanner, path: Path, source: str
) -> tuple[list[UsageSite], list[Finding]]:
    path.write_text(source)
    result = scanner.scan([path])
    assert not result.unreadable
    plugin = scanner._by_extension[path.suffix[1:]]
    plugin.start_scan()
    assert not plugin.parse(path).tree.root_node.has_error
    file = SourceFile(path, LocalOrigin())
    calls = list(plugin.scan_file(file, scanner._catalogs[plugin.name]).sites)
    return calls, list(result.findings)


def check_policy(hit: Finding, algorithm: str) -> None:
    registry = default_registry()
    legacy = Path(__file__).parents[1] / "policies/legacy.json"
    checker = Checker([load_policy(legacy, registry)], registry)
    assert hit.columns.algorithm == algorithm
    status, rules = {
        "MD5": (Status.VIOLATION, {"BROKEN-HASH"}),
        "RSA-1024": (Status.VIOLATION, {"LOW-STRENGTH"}),
        "": (Status.UNKNOWN, set()),
    }.get(algorithm, (Status.OK, set()))
    (result,) = checker.results(hit)
    assert result.status == status
    assert {r.rule.id for r in result.rules if not r.unknown} == rules


def check_rsa(hit: Finding, size: int | str | None) -> None:
    path = hit.location.path.with_name("size.json")
    rule = {
        "id": "RSA-SIZE",
        "message": "Test.",
        "flag_unknown": True,
        "when": {"family": "RSA", "key_bits": {"lt": 2048}},
    }
    path.write_text(
        json.dumps({"name": "size", "description": "Example", "rules": [rule]})
    )
    registry = default_registry()
    (result,) = Checker([load_policy(path, registry)], registry).results(hit)
    assert not isinstance(size, str)
    bits, status = {
        1024: ("80", Status.VIOLATION),
        2048: ("112", Status.OK),
        None: ("", Status.UNKNOWN),
    }[size]
    assert hit.columns.bits == bits
    assert result.status == status
    assert {r.rule.id for r in result.rules if not r.unknown} == (
        {"RSA-SIZE"} if size == 1024 else set()
    )
    check_policy(hit, f"RSA-{size}" if size else "RSA")


CheckCalls = Callable[[str, str, list[str | int | None]], None]
C_TARGET = ("openssl/evp.h", "EVP_get_digestbyname", 0)


@pytest.fixture
def check_calls(scanner: Scanner, tmp_path: Path) -> CheckCalls:
    def check(extension: str, source: str, values: list[str | int | None]) -> None:
        module, target, index = {
            "go": ("crypto/rsa", "GenerateKey", 1),
            "c": C_TARGET,
            "cpp": C_TARGET,
            "m": C_TARGET,
            "java": ("java.security", "MessageDigest.getInstance", 0),
            "swift": ("Security", "SecRandomCopyBytes", 1),
        }[extension]
        path = tmp_path / f"Sample.{extension}"
        calls, findings = inspect_calls(scanner, path, source)
        lines = [
            i
            for i, line in enumerate(source.splitlines(), 1)
            if target.split(".")[-1] + "(" in line
        ]
        sites = [s for s in calls if s.target.name == target]
        hits = [h for h in findings if h.symbol == target]
        assert [s.location.start_line for s in sites] == lines
        assert [h.location.start_line for h in hits] == lines
        for line, site, hit, expected in zip(lines, sites, hits, values, strict=True):
            assert site.target.modules == {module}
            assert hit.location == site.location
            assert site.location.path == path
            assert site.location.end_line == line
            arg = site.arguments[index] if index < len(site.arguments) else None
            assert arg == (None if expected is None else Literal(expected))
            if extension == "swift":
                assert not hit.columns.bits and not hit.evidence
                check_policy(hit, "OS-RNG")
                continue
            assert hit.evidence == (
                () if expected is None else (Evidence(index + 1, expected, None, None),)
            )
            if extension == "go":
                reader = site.arguments[0]
                assert isinstance(reader, SiteValue)
                assert calls[reader.site].target.name == "Reader"
                assert calls[reader.site].target.modules == {"crypto/rand"}
                check_rsa(hit, expected)
            else:
                assert not isinstance(expected, int)
                assert site.arguments == (
                    () if expected is None else (Literal(expected),)
                )
                check_policy(
                    hit,
                    {
                        "md5": "MD5",
                        "MD5": "MD5",
                        "SHA-256": "SHA-256",
                        "sha256": "SHA-256",
                        None: "",
                    }[expected],
                )

    return check


GO_CALL = "rsa.GenerateKey(rand.Reader, n)"
C_CALL = "EVP_get_digestbyname(n);"
C_FUNCTION = CPP + "void f(int a, int b) {\n"
GO_FUNCTION = GO + "func f(a, b bool) {\n"


@pytest.mark.parametrize("extension", ["go", "c", "cpp"])
@pytest.mark.parametrize(
    "go,c,expected",
    [
        (
            "if a { goto L }\nn = 2048\nreturn\nL: CALL",
            'if (a) goto L;\nn = "sha256";\nreturn;\nL: CALL',
            1024,
        ),
        (
            "if a { goto L }\nn = 2048\nL: CALL",
            'if (a) goto L;\nn = "sha256";\nL: CALL',
            None,
        ),
        (
            "if a { goto L }\nn = 1024\nL: CALL",
            'if (a) goto L;\nn = "md5";\nL: CALL',
            1024,
        ),
        (
            "if a { return }\nn = 2048\nCALL",
            'if (a) return;\nn = "sha256";\nCALL',
            2048,
        ),
        (
            "L: CALL\nreturn; n = 2048; goto L",
            'L: CALL\nreturn; n = "sha256"; goto L;',
            1024,
        ),
        (
            "if a { goto L }; return; n = 2048; goto L\nL: CALL",
            'if (a) goto L; return; n = "sha256"; goto L;\nL: CALL',
            1024,
        ),
        (
            "L: CALL\nif a { n := 0; n = 2048; _ = n; goto L }",
            'L: CALL\nif (a) { const char *n = ""; n = "sha256"; goto L; }',
            1024,
        ),
        (
            "L: CALL\nif a { n = 2048; goto L }",
            'L: CALL\nif (a) { n = "sha256"; goto L; }',
            None,
        ),
        (
            "goto B\nA: goto C\nB: goto A\nC: CALL",
            "goto B;\nA: goto C;\nB: goto A;\nC: CALL",
            1024,
        ),
    ],
)
def test_label_paths(
    check_calls: CheckCalls, extension: str, go: str, c: str, expected: int | None
) -> None:
    if extension == "go":
        check_calls(
            extension,
            GO_FUNCTION + "n := 1024\n" + go.replace("CALL", GO_CALL) + "\n}\n",
            [expected],
        )
    else:
        body = 'const char *n = "md5";\n' + c.replace("CALL", C_CALL)
        check_calls(
            extension,
            C_FUNCTION + body + "\n}",
            [{1024: "md5", 2048: "sha256", None: None}[expected]],
        )


@pytest.mark.parametrize("extension", ["go", "c", "cpp"])
@pytest.mark.parametrize("both_jump", [False, True])
def test_backward_routes(
    check_calls: CheckCalls, extension: str, both_jump: bool
) -> None:
    if extension == "go":
        branch = (
            "if a { goto A }; n = 1024; goto B"
            if both_jump
            else "if a { n = 1024; goto B }"
        )
        source = (
            GO_FUNCTION + f"n := 2048\n{branch}\nA: {GO_CALL}\nreturn\nB: goto A\n}}\n"
        )
    else:
        branch = (
            'if (a) goto A; n = "md5"; goto B;'
            if both_jump
            else 'if (a) { n = "md5"; goto B; }'
        )
        source = (
            C_FUNCTION + 'const char *n = "sha256";\n'
            f"{branch}\nA: {C_CALL}\nreturn;\nB: goto A;\n}}"
        )
    check_calls(extension, source, [None])


@pytest.mark.parametrize("extension", ["go", "c", "cpp"])
@pytest.mark.parametrize(
    "end",
    [
        "return; // done",
        "{ return; }",
        "if (b) { return; } else { return; }",
        "return;\nCALL",
    ],
)
def test_dead_fallthrough(check_calls: CheckCalls, extension: str, end: str) -> None:
    if extension == "go":
        source = (
            GO_FUNCTION
            + f"n := 1024\nif a {{ goto L }}\nn = 2048\n{end}\nL: CALL\n}}\n"
        )
        check_calls(
            extension,
            source.replace("CALL", GO_CALL),
            [2048, 1024] if "CALL" in end else [1024],
        )
    else:
        source = (
            C_FUNCTION + 'const char *n = "md5";\nif (a) goto L;\nn = "sha256";\n'
            f"{end}\nL: CALL\n}}"
        )
        check_calls(
            extension,
            source.replace("CALL", C_CALL),
            ["sha256", "md5"] if "CALL" in end else ["md5"],
        )


@pytest.mark.parametrize("extension", ["go", "c", "cpp"])
@pytest.mark.parametrize("adjacent", [False, True])
@pytest.mark.parametrize("equal", [False, True])
def test_two_jumps(
    check_calls: CheckCalls, extension: str, adjacent: bool, equal: bool
) -> None:
    dest, labels = ("M", "L:\nM:") if adjacent else ("L", "L:")
    if extension == "go":
        value = 1024 if equal else 2048
        source = (
            GO_FUNCTION + "n := 1024\nif a { goto L }\n"
            f"n = {value}; goto {dest}\n{labels} {GO_CALL}\n}}\n"
        )
        check_calls(extension, source, [1024 if equal else None])
    else:
        digest = "md5" if equal else "sha256"
        source = (
            C_FUNCTION + 'const char *n = "md5";\nif (a) goto L;\n'
            f'n = "{digest}"; goto {dest};\n{labels} {C_CALL}\n}}'
        )
        check_calls(extension, source, ["md5" if equal else None])


@pytest.mark.parametrize("extension", ["go", "c", "cpp"])
def test_label_owners(check_calls: CheckCalls, extension: str) -> None:
    if extension == "go":
        body = f"func f() {{ n := 1024; goto L\nL: {GO_CALL}\n}}\n"
        check_calls(
            extension,
            GO + body + body.replace("f()", "g()").replace("1024", "2048"),
            [1024, 2048],
        )
    else:
        body = f'void f() {{ const char *n = "md5"; goto L;\nL: {C_CALL}\n}}\n'
        check_calls(
            extension,
            CPP + body + body.replace("f()", "g()").replace("md5", "sha256"),
            ["md5", "sha256"],
        )


def test_one_python_binding(scan: Scan) -> None:
    source = (
        "import hashlib\ndef f(a):\n"
        '    (x := "md5") if a else None\n    return hashlib.new(x)\n'
    )
    assert scan("py", source, "new") == ["MD5"]


@pytest.mark.parametrize("second", ["md5", "sha256"])
@pytest.mark.parametrize("returns", [True, False])
def test_receiver_jump(
    scanner: Scanner, tmp_path: Path, second: str, returns: bool
) -> None:
    source = f"""package sample
import "crypto/md5"
import "crypto/sha256"
func f(a bool) []byte {{
    h := md5.New()
    if a {{ goto L }}
    h = {second}.New()
    return nil
L:  return h.Sum(nil)
}}
"""
    if second == "md5":
        source = source.replace('import "crypto/sha256"\n', "")
    if not returns:
        source = source.replace("    return nil\n", "")
    calls, findings = inspect_calls(scanner, tmp_path / "Sample.go", source)
    producers = [(i, s) for i, s in enumerate(calls) if s.target.name == "New"]
    start = 5 if second == "sha256" else 4
    assert [(s.location.start_line, s.target.modules) for _, s in producers] == [
        (start, {"crypto/md5"}),
        (start + 2, {"crypto/" + second}),
    ]
    assert [h.location.start_line for h in findings if h.symbol == "New"] == [
        start,
        start + 2,
    ]
    (site,) = [s for s in calls if s.target.name == "Hash.Sum"]
    (hit,) = [h for h in findings if h.symbol == "Hash.Sum"]
    assert hit.location == site.location
    assert (
        site.location.start_line == site.location.end_line == start + 3 + int(returns)
    )
    assert site.target.modules == {"hash"}
    assert not site.arguments
    i, producer = producers[0]
    assert site.receiver == (SiteValue(i) if returns else None)
    assert hit.evidence == (
        (Evidence(None, None, producer.location, "md5.New"),) if returns else ()
    )
    check_policy(hit, "MD5" if returns else "")


@pytest.mark.parametrize(
    "extension,branch",
    [
        (ext, stmt)
        for ext in ("c", "cpp")
        for stmt in ("while (a) { goto L; }", "switch (a) { case 1: goto L; }")
    ]
    + [
        ("cpp", "int items[] = {a}; for (int item : items) { if (item) goto L; }"),
        ("cpp", "try { if (a) throw 1; } catch (int) { goto L; }"),
    ],
)
@pytest.mark.parametrize("end", ["return;", ""])
def test_jump_from_block(
    check_calls: CheckCalls, extension: str, branch: str, end: str
) -> None:
    source = (
        C_FUNCTION
        + f'const char *n = "md5";\n{branch}\nn = "sha256";\n{end}\nL: {C_CALL}\n}}'
    )
    check_calls(extension, source, ["md5" if end else None])


@pytest.mark.parametrize("extension", ["c", "cpp"])
@pytest.mark.parametrize("then", [True, False])
def test_label_in_arm(check_calls: CheckCalls, extension: str, then: bool) -> None:
    source = (
        C_FUNCTION
        + f"""const char *n = "sha256";
if (a) goto L;
n = "md5";
if (b) {{ {"L:" if then else ""} {C_CALL} }}
else {{ {"" if then else "L:"} {C_CALL} }}
{C_CALL}
}}"""
    )
    check_calls(extension, source, [None, "md5", None] if then else ["md5", None, None])


@pytest.mark.parametrize("extension", ["c", "cpp"])
@pytest.mark.parametrize(
    "declaration,label,expected",
    [
        ('static const char *const x = "md5";', "", "md5"),
        ('static const char *x = "md5";', "", None),
        ("static const char *const x = pick();", "", None),
        ("const char *x;", 'x = "md5";', "md5"),
    ],
)
def test_skipped_initializer(
    check_calls: CheckCalls,
    extension: str,
    declaration: str,
    label: str,
    expected: str | None,
) -> None:
    source = (
        C_FUNCTION
        + f"if (a) goto L;\n{declaration}\nL: {label}\nEVP_get_digestbyname(x);\n}}"
    )
    check_calls(extension, source, [expected])


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            'const char *n = "md5"; { if (a) goto A; const char *n = "md5"; A: CALL }',
            None,
        ),
        ('{ const char *n = "md5"; A: CALL } if (a) goto A;', None),
        ('{ const char *n = "md5"; A: CALL if (a) goto A; }', "md5"),
        ('{ static const char *const n = "md5"; A: CALL } if (a) goto A;', "md5"),
    ],
)
def test_c_lifetime(check_calls: CheckCalls, body: str, expected: str | None) -> None:
    check_calls("c", C_FUNCTION + body.replace("CALL", C_CALL) + "\n}", [expected])


@pytest.mark.parametrize("extension", ["c", "cpp"])
@pytest.mark.parametrize("jump", [True, False])
def test_deep_branch(check_calls: CheckCalls, extension: str, jump: bool) -> None:
    body = 'const char *n = "md5";\n' + "if (a) " * 550
    body += "goto L;\nL: " if jump else 'n = "sha256";\n'
    check_calls(
        extension, C_FUNCTION + body + C_CALL + "\n}", ["md5" if jump else None]
    )


@pytest.mark.parametrize(
    "statement,expected",
    [
        ('L: { try { if (a) break L; } finally { n = "MD5"; } return; }', ["MD5"]),
        ('L: try { break L; } finally { n = "MD5"; }', ["MD5"]),
        ("L: try { break L; } finally { }", ["SHA-256"]),
        ('L: try { break L; } finally { if (b) n = "MD5"; }', [None]),
        (
            'L: try { try { break L; } finally { n = "SHA-256"; } }'
            ' finally { n = "MD5"; }',
            ["MD5"],
        ),
        (
            "L: try { if (a) break L; break L; }"
            ' finally { MessageDigest.getInstance("MD5"); n = "MD5"; }',
            ["MD5", "MD5"],
        ),
        (
            'L: { if (!a) break L; try { break L; } finally { n = "MD5"; return; } }',
            ["SHA-256"],
        ),
        (
            "L: { if (!a) break L; try { break L; }"
            ' finally { n = "MD5"; throw new Exception(); } }',
            ["SHA-256"],
        ),
        ('L: try { break L; } finally { n = "MD5"; break L; }', ["MD5"]),
        (
            "L: try { throw new Exception(); } catch (Exception e) { break L; }"
            ' finally { n = "MD5"; }',
            ["MD5"],
        ),
        (
            "L: try { break L; } catch (RuntimeException e) { return; }"
            ' finally { n = "MD5"; }',
            ["MD5"],
        ),
    ],
)
def test_finally_break(
    check_calls: CheckCalls, statement: str, expected: list[str | int | None]
) -> None:
    params = "boolean a, boolean b" if "(b)" in statement else "boolean a"
    source = f"""import java.security.MessageDigest;
class Sample {{
    void f({params}) throws Exception {{
        String n = "SHA-256";
        {statement}
        MessageDigest.getInstance(n);
    }}
}}
"""
    check_calls("java", source, expected)


@pytest.mark.parametrize(
    "branches,expected",
    [
        ("if a { return } else { return }\n#else\nn = 10", 10),
        ("return\n#else\nn = 10", 10),
        ("if a { return }\n#else\nn = 10", None),
        ("n = 10\n#else\nn = 10", 10),
        ("if a { return } else { return }", 20),
        ("#if B\nreturn\n#else\nreturn\n#endif\n#else\nn = 10", 10),
        (
            "if a { return } else { return }\n"
            "_ = SecRandomCopyBytes(kSecRandomDefault, n, out)\n#else\nn = 10",
            10,
        ),
    ],
)
def test_nested_build_exit(
    check_calls: CheckCalls, branches: str, expected: int | None
) -> None:
    source = f"""import Security
func f(_ a: Bool, _ out: UnsafeMutableRawPointer) {{
    var n = 20
    #if A
    {branches}
    #endif
    _ = SecRandomCopyBytes(kSecRandomDefault, n, out)
}}
"""
    check_calls(
        "swift", source, [20, expected] if "SecRandom" in branches else [expected]
    )


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "n := 2048\nif a { n, x := 1024, 1; _ = n; _ = x; goto B }\n"
            "A: CALL\nreturn\nB: goto A",
            2048,
        ),
        (
            "n := 2048\nn,x := 1024,1\n_ = x\n"
            "if a { goto B }\nn = 2048\nA: CALL\nreturn\nB: goto A",
            None,
        ),
        ("var n = 1024\nL: CALL\nif a { goto L }", 1024),
        ("n := 1024\nL: CALL\nif a { return }; n = 2048; goto L", None),
        ("n := 1024\nL: CALL\nfor a { break; n = 2048; goto L }", 1024),
        ("n := 1024\nL: CALL\nfor a { continue; n = 2048; goto L }", 1024),
        ("n := 1024\nL: CALL\nif a { n = 1024; goto L }", None),
        ("n := 1024\nL: CALL\nif a { use(&n); goto L }", None),
        ("n := 1024\nif a { goto L }; return\nL: { n = 2048 }\nCALL", 2048),
    ],
)
def test_go_definitions(
    check_calls: CheckCalls, body: str, expected: int | None
) -> None:
    check_calls("go", GO_FUNCTION + body.replace("CALL", GO_CALL) + "\n}\n", [expected])


@pytest.mark.parametrize(
    "body,expected",
    [
        ('L: CALL\nif (const char *n = ""; a) { n = "sha256"; goto L; }', "md5"),
        ('if (a) goto L; return; { L: n = "sha256"; }\nCALL', "sha256"),
        ('L: CALL\nwhile (a) { break; n = "sha256"; goto L; }', "md5"),
        ('L: CALL\nwhile (a) { continue; n = "sha256"; goto L; }', "md5"),
        ('L: CALL\nif (a) { n = "md5"; goto L; }', None),
        ("L: CALL\nif (a) { use(&n); goto L; }", None),
        (
            'try { throw 1; } catch (int) { goto L; }\nn = "sha256"; return;\nL: CALL',
            "md5",
        ),
        (
            "auto f = []{ goto L; L: return; }; if (a) goto L; "
            'n = "sha256"; return;\nL: CALL',
            "md5",
        ),
    ],
)
def test_cpp_definitions(
    check_calls: CheckCalls, body: str, expected: str | None
) -> None:
    source = (
        C_FUNCTION + 'const char *n = "md5";\n' + body.replace("CALL", C_CALL) + "\n}"
    )
    check_calls("cpp", source, [expected])


def test_catch_only_jump(check_calls: CheckCalls) -> None:
    source = (
        C_FUNCTION
        + f"""const char *n = "md5";
try {{ throw 1; }} catch (int) {{ goto L; }}
n = "sha256";
L: {C_CALL}
}}"""
    )
    check_calls("cpp", source, ["md5"])


@pytest.mark.parametrize(
    "nested",
    [
        "class C { void g() { L: { break L; } } }",
        "Runnable r = new Runnable(){ public void run(){ L: { break L; } } };",
    ],
)
def test_nested_java_labels(scanner: Scanner, tmp_path: Path, nested: str) -> None:
    paths = [tmp_path / "Outer.java", tmp_path / "Other.java"]
    for path, body in zip(paths, [f"L: {{ {nested} break L; }}", ""], strict=True):
        path.write_text(f"""import java.security.MessageDigest;
class {path.stem} {{ void f() throws Exception {{
    String n = "SHA-256";
    {body}
    MessageDigest.getInstance(n);
}} }}
""")
    result = scanner.scan(paths)
    assert not result.unreadable
    assert [h.columns.algorithm for h in result.findings] == ["SHA-256"] * 2


def test_conditional_cleanup_break(check_calls: CheckCalls) -> None:
    test_finally_break(
        check_calls, 'L: {try {n="MD5";break L;} finally {if(a)break L;} }', ["MD5"]
    )


@pytest.mark.parametrize("extension", ["c", "cpp", "m"])
@pytest.mark.parametrize(
    "directive,expected",
    [
        ("", None),
        ("return;", "sha256"),
        ("#if EARLY\nreturn;\n#endif", None),
        ("#if EARLY\nreturn;\n#else\nreturn;\n#endif", "sha256"),
        ("#ifdef EARLY\nreturn;\n#elif OTHER\nreturn;\n#endif", None),
        ("#if EARLY\ngoto Done;\n#endif", None),
        ('#if EARLY\nreturn;\n#else\nn="sha256";\n#endif', "sha256"),
    ],
)
def test_conditional_compilation_exit(
    check_calls: CheckCalls, extension: str, directive: str, expected: str | None
) -> None:
    body = 'const char *n="sha256";\nif(a){n="md5";\n' + directive + "\n}\n"
    check_calls(
        extension, C_FUNCTION + body + C_CALL + "\nDone: return;\n}", [expected]
    )


@pytest.mark.parametrize("extension", ["c", "cpp", "m"])
@pytest.mark.parametrize(
    "loop",
    [
        "while(a){L: break;}",
        "switch(a){case 2: L:break;}",
        "for(;;){L:break;}",
        "do {L:break;} while(0);",
    ],
)
@pytest.mark.parametrize("stop,expected", [("", None), ("return;", "md5")])
def test_jump_to_break(
    check_calls: CheckCalls, extension: str, loop: str, stop: str, expected: str | None
) -> None:
    body = 'const char *n="sha256"; if(a){n="md5";goto L;}' + stop + loop
    check_calls(extension, C_FUNCTION + body + C_CALL + "}", [expected])


@pytest.mark.parametrize("extension", ["c", "cpp", "m"])
@pytest.mark.parametrize(
    "body,expected",
    [
        ('if(a){n="md5";goto L;} return; while(b){L:goto B;} return; B:', "md5"),
        ('goto L; n="sha256"; while(a){L:n="md5";break;}', "md5"),
        ('if(a)goto L; n="md5"; while(a){L:break;}', None),
    ],
)
def test_jump_across_loop(
    check_calls: CheckCalls, extension: str, body: str, expected: str | None
) -> None:
    check_calls(
        extension,
        C_FUNCTION + 'const char *n="sha256";' + body + C_CALL + "}",
        [expected],
    )


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "ch=make(chan int,1); ch<-1024\nL: CALL\n"
            "select {case n = <-ch: goto L; default:return}",
            None,
        ),
        ("L: CALL\nselect {case n := <-ch: _=n; goto L; default:return}", 2048),
        (
            "L: CALL\nOuter: for a { for b { n=1024; break Outer }; return }; goto L",
            None,
        ),
        (
            "L: CALL\nOuter: for a { for b { n=1024; a=false; "
            "continue Outer }; return }; goto L",
            None,
        ),
        ("L: CALL\nfor a { for b { n=1024; break }; return }; goto L", 2048),
        ("switch CALL; any(a).(type) {case bool:return}", 2048),
        ("switch CALL; any(a).(type) {case bool:n=1024}", 2048),
        ("switch CALL; a {case true:return}", 2048),
    ],
)
def test_go_control_edges(
    check_calls: CheckCalls, body: str, expected: int | None
) -> None:
    source = (
        GO
        + "func f(a,b bool,ch chan int){\nn:=2048\n"
        + body.replace("CALL", GO_CALL)
        + "\n}\n"
    )
    check_calls("go", source, [expected])


@pytest.mark.parametrize("opening", ["{", "if a {"])
def test_deep_go_statements(scanner: Scanner, tmp_path: Path, opening: str) -> None:
    source = (
        'package p\n\nimport "crypto/rsa"\n\nfunc test(a bool) {\nn:=1024\n'
        + (opening + "\n") * 300
        + "rsa.GenerateKey(nil,n)\n"
        + "}\n" * 301
    )
    sites, hits = inspect_calls(scanner, tmp_path / "nesting.go", source)
    (site,) = sites
    (hit,) = hits
    assert site.location.start_line == 307
    assert site.arguments[1] == Literal(1024)
    check_rsa(hit, 1024)


def test_deep_java_cleanup(check_calls: CheckCalls) -> None:
    source = (
        "import java.security.MessageDigest; "
        "class Sample { void f() throws Exception {\n"
        + "try {\n" * 175
        + 'MessageDigest.getInstance("MD5");\n'
        + "} finally {}\n" * 175
        + "}}"
    )
    check_calls("java", source, ["MD5"])


@pytest.mark.parametrize(
    "statement",
    [
        "if(a){md5();return;}",
        "while(a){md5();break;}",
        "try{md5();}catch(...){}",
        "if(a)md5();",
        "if(a){Demo::md5();return;}",
    ],
)
def test_lexical_using_directive(tmp_path: Path, statement: str) -> None:
    scanner = create_scanner()
    catalog = scanner._catalogs["cpp"]
    name = "Demo::md5"
    catalog.add_symbols(
        {
            "library": "test",
            "version": 3,
            "modules": {"lib/a.h": {"version": "1", "symbols": [name]}},
        },
        "test",
    )
    catalog.add_classification(
        {
            "library": "test",
            "version": 3,
            "modules": {
                "lib/a.h": {
                    "symbols": {name: {"primitive": "hash", "algorithm": "MD5"}}
                }
            },
        },
        "test",
    )
    source = (
        "#include <lib/a.h>\nvoid f(bool a){ using namespace Demo; "
        + statement
        + " }\nvoid g(){md5();}\n"
    )
    sites, hits = inspect_calls(scanner, tmp_path / "test.cpp", source)
    assert [(s.target.name, s.location.start_line) for s in sites] == [(name, 2)]
    assert [h.columns.algorithm for h in hits] == ["MD5"]


@pytest.mark.parametrize("extension", ["js", "cjs"])
@pytest.mark.parametrize(
    "body,expected",
    [
        ("Object.freeze(o); o.modulusLength=2048;", "RSA-1024"),
        ("const b=Object.freeze(o); b.modulusLength=2048;", "RSA-1024"),
        ("Object.freeze(o); try{o.modulusLength=2048;}catch(e){}", "RSA-1024"),
        ("Object.freeze(o);", "RSA-1024"),
        ("o.modulusLength=2048;", "RSA-2048"),
        ("if(flag) Object.freeze(o); o.modulusLength=2048;", "RSA"),
        ("flag && Object.freeze(o); o.modulusLength=2048;", "RSA"),
        ("flag ? Object.freeze(o) : null; o.modulusLength=2048;", "RSA"),
        ("const d=o; Object.freeze(d); o.modulusLength=2048;", "RSA-1024"),
        ("Object.freeze({o}).o.modulusLength=2048;", "RSA-2048"),
    ],
)
def test_shallow_freeze(scan: Scan, extension: str, body: str, expected: str) -> None:
    source = (
        "const {generateKeyPairSync}=require('node:crypto');\n"
        "const o={modulusLength:1024};" + body + "\ngenerateKeyPairSync('rsa',o);"
    )
    assert scan(extension, source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "let x=[]; if(flag)x=flag; const y=[...x,a,b]; y[1]",
            ["RSA", "RSA", "RSA-2048"],
        ),
        (
            "let x=[]; if(flag)x=getItems(); const y=[...x,a,b]; y[1]",
            ["RSA", "RSA", "RSA-2048"],
        ),
        (
            "const x=[,]; const y=[...x]; y[0] ??= a; y[0]",
            ["RSA-1024", "RSA-2048", "RSA-2048"],
        ),
        ("const y=[...other,...flag,b]; y[0]", ["RSA-2048", "RSA", "RSA-2048"]),
        (
            "let x=other; if(flag)x=[a]; const y=[...x,b,c]; y[1]",
            ["RSA-2048", "RSA", "RSA"],
        ),
        (
            "let x=other; if(flag)x=[a]; const y=[...x,b,c]; y[0]",
            ["RSA", "RSA", "RSA-2048"],
        ),
        (
            "let x=other; if(flag)x=[a]; const y=[...x,b,c]; y[4]",
            ["RSA-2048", "RSA", "RSA"],
        ),
        (
            "let x=[]; if(flag)x=[a]; const y=[...x,b,c]; y[1]",
            ["RSA-2048", "RSA", "RSA"],
        ),
        ("const x=[]; const y=[...x,b,c]; y[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("const x=[a]; const y=[...x,b,c]; y[1]", ["RSA-2048", "RSA-1024", "RSA-2048"]),
        (
            "let x=[]; if(flag)x=[a]; const y=[...x,b,c]; y[0]",
            ["RSA", "RSA", "RSA-2048"],
        ),
        ("const x=[null]; x[0] ??= a; x[0]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
        ("const x=[]; x[2]=b; x[0] ??= a; x[0]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
        ("const x=[,]; x[0] ??= a; x[0]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
        ("const x=[b]; x[0] ||= a; x[0]", ["RSA-2048", "RSA-1024", "RSA-2048"]),
        ("const x=[b]; x[0] &&= a; x[0]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
        ("let x=[]; if(flag)x=[b]; x[0] ??= a; x[0]", ["RSA", "RSA", "RSA-2048"]),
        (
            "const x=Object.freeze([b]); x[0]=a; x[0]",
            ["RSA-2048", "RSA-1024", "RSA-2048"],
        ),
        (
            "const x=[a]; if(flag)Object.freeze(x); x[0]=b; x[0]",
            ["RSA", "RSA", "RSA-2048"],
        ),
        ("const x=[]; x[0] ??= a; x[0]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
        ("const x=[b]; x[0] ??= a; x[0]", ["RSA-2048", "RSA-1024", "RSA-2048"]),
    ],
)
def test_array_write_targets(scan: Scan, body: str, expected: list[str]) -> None:
    source = (
        RSA_JS
        + "export function f(flag, other){\n"
        + "".join(f"const {name}={{modulusLength:2048}};\n" for name in "abc")
        + body
        + ".modulusLength=1024;\n"
        + "".join(f"generateKeyPairSync('rsa',{name});\n" for name in "abc")
        + "}"
    )
    assert scan("mjs", source, "generateKeyPairSync") == expected


@pytest.mark.parametrize("extension", ["c", "cpp", "m"])
@pytest.mark.parametrize(
    "loop", ["do { BODY }while(b);", "while(b){ BODY }", "for(;b;){ BODY }"]
)
@pytest.mark.parametrize(
    "body", ["IN: continue;", "switch (a) {case 1: IN: continue;} return;"]
)
def test_continue_after_jump(
    check_calls: CheckCalls, extension: str, loop: str, body: str
) -> None:
    source = (
        C_FUNCTION
        + 'const char *n="sha256"; if(a){n="md5";goto IN;} return;\n'
        + C_CALL
        + "\n"
        + loop.replace("BODY", body)
        + "\n"
        + C_CALL
        + "}"
    )
    check_calls(extension, source, ["sha256", "md5"])


@pytest.mark.parametrize("exit_statement", ["return;", "throw new RuntimeException();"])
@pytest.mark.parametrize(
    "cleanup,expected",
    [
        ("CALL", [None, "SHA-256"]),
        ("if (b) break L;", [None]),
        ('if (b) { n="SHA-256"; break L; }', ["SHA-256"]),
        ('n="MD5";', ["MD5"]),
    ],
)
def test_cleanup_paths(
    check_calls: CheckCalls,
    exit_statement: str,
    cleanup: str,
    expected: list[str | int | None],
) -> None:
    source = f"""import java.security.MessageDigest;
class C {{void f(boolean a, boolean b) throws Exception {{
    String n="MD5";
    L: {{
        try {{ if(a) {exit_statement} n="SHA-256"; break L; }}
        finally {{ {cleanup} }}
    }}
    CALL
}}}}
"""
    check_calls(
        "java", source.replace("CALL", "MessageDigest.getInstance(n);"), expected
    )


@pytest.mark.parametrize(
    "earlier", ["other();", "if(a) return;", "if(a) throw new Exception();"]
)
def test_nested_cleanup(check_calls: CheckCalls, earlier: str) -> None:
    body = f"""L: {{
        try {{
            try {{ {earlier} n="MD5"; break L; }}
            finally {{ MessageDigest.getInstance(n); }}
        }} finally {{ MessageDigest.getInstance(n); }}
    }}"""
    test_finally_break(check_calls, body, [None, None, "MD5"])


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            'L:{try {if(a)break L;n="SHA-256";}finally{CALL} CALL} CALL',
            [None, "SHA-256", None],
        ),
        (
            'L:{try{n="SHA-256";break L;}finally{'
            'try {if(a)break L;}finally{n="MD5";}}} CALL',
            ["MD5"],
        ),
        ('L:{try{if(a)break L;n="SHA-256";}finally{if(b)n="SHA-256";}} CALL', [None]),
        ('L:{try{if(a)break L;n="SHA-256";}finally{if(b)return;}} CALL', [None]),
        ('L:{try{if(a)break L;n="SHA-256";}finally{n="MD5";}} CALL', ["MD5"]),
        ('L:{try{if(a)break L;}finally{n="SHA-256";} return;} CALL', ["SHA-256"]),
    ],
)
def test_cleanup_continuation(
    check_calls: CheckCalls, body: str, expected: list[str | int | None]
) -> None:
    source = (
        """import java.security.MessageDigest;
class C {void f(boolean a, boolean b) throws Exception {
    String n="MD5";
"""
        + body.replace("CALL", "\nMessageDigest.getInstance(n);\n")
        + "}}"
    )
    check_calls("java", source, expected)


@pytest.mark.parametrize("head", ["any(a).(type) {case bool:", "a {case true:"])
@pytest.mark.parametrize(
    "init,inside,after",
    [
        ("n=1024", 1024, 1024),
        ("n:=1024", 1024, 2048),
        ("CALL", 2048, 2048),
    ],
)
def test_switch_initializer(
    check_calls: CheckCalls, head: str, init: str, inside: int, after: int
) -> None:
    source = (
        GO_FUNCTION + "n:=2048\nswitch " + init + "; " + head + "\nCALL\n}\nCALL\n}\n"
    )
    expected: list[str | int | None] = [inside, after]
    if init == "CALL":
        expected.insert(0, 2048)
    check_calls("go", source.replace("CALL", GO_CALL), expected)


@pytest.mark.parametrize("head", ["any(a).(type) {case bool:", "a {case true:"])
@pytest.mark.parametrize(
    "body,expected",
    [
        ("goto L }; return\nL: CALL", 1024),
        ("n=2048 }; CALL", None),
        ("n=2048; break; default: CALL }", None),
    ],
)
def test_switch_case_writes(
    check_calls: CheckCalls, head: str, body: str, expected: int | None
) -> None:
    source = GO_FUNCTION + "n:=2048\nswitch n=1024; " + head + body + "\n}\n"
    check_calls("go", source.replace("CALL", GO_CALL), [expected])


@pytest.mark.parametrize("exit_statement", ["break;", "continue;", "continue Outer;"])
@pytest.mark.parametrize("inside", [True, False])
def test_loop_cleanup(
    check_calls: CheckCalls, exit_statement: str, *, inside: bool
) -> None:
    loop = "Outer: while(a)" if "Outer" in exit_statement else "while(a)"
    if inside:
        statement = (
            f'try {{ {loop} {{ n="MD5"; if (b) {exit_statement} }} '
            'n="SHA-256"; } finally { CALL }'
        )
    else:
        statement = (
            f'{loop} {{ try {{ n="MD5"; if (b) {exit_statement} '
            'n="SHA-256"; } finally { CALL } }'
        )
    source = (
        """import java.security.MessageDigest;
class C {void f(boolean a, boolean b) throws Exception {
    String n="SHA-256";
"""
        + statement
        + "\nCALL\n}}"
    )
    check_calls(
        "java",
        source.replace("CALL", "MessageDigest.getInstance(n);"),
        ["SHA-256", "SHA-256"] if inside else [None, None],
    )


@pytest.mark.parametrize("expression", ["1/(a?1:0)", "v[a?0:1]", "Integer.parseInt(s)"])
@pytest.mark.parametrize(
    "cleanup,expected",
    [
        ("CALL", [None, "SHA-256"]),
        ("if (b) break L;", [None]),
        ('n="MD5";', ["MD5"]),
    ],
)
def test_exception_in_try(
    check_calls: CheckCalls,
    expression: str,
    cleanup: str,
    expected: list[str | int | None],
) -> None:
    source = f"""import java.security.MessageDigest;
class C {{void f(boolean a, boolean b, String s) throws Exception {{
    String n="MD5";
    int[] v={{0}};
    L: try {{ int x={expression}; n="SHA-256"; }}
    finally {{ {cleanup} }}
    CALL
}}}}
"""
    check_calls(
        "java", source.replace("CALL", "MessageDigest.getInstance(n);"), expected
    )


@pytest.mark.parametrize("extension", ["c", "cpp", "m"])
@pytest.mark.parametrize("stop,expected", [("", None), ("return;", "md5")])
@pytest.mark.parametrize(
    "loop",
    [
        "for(;;){break; IN:continue;}",
        "for(;;){CALL break; IN:;}",
        "for(;;){CALL switch(b){case 1:IN: b=0;continue;} break;}",
        "while(b){CALL break; IN:continue;}",
        "do{CALL break; IN:continue;}while(b);",
        "while(b){goto OUT; IN:continue;} return; OUT:",
    ],
)
def test_loop_reentry(
    check_calls: CheckCalls, extension: str, stop: str, expected: str | None, loop: str
) -> None:
    body = 'const char *n="sha256"; if(a){n="md5";goto IN;} ' + stop + loop + "\nCALL"
    source = C_FUNCTION + body.replace("CALL", C_CALL) + "\n}"
    check_calls(extension, source, [expected] * body.count("CALL"))


def test_switch_dispatch_scope(check_calls: CheckCalls) -> None:
    source = (
        C_FUNCTION
        + """const char *n="sha256";
switch(const char *n="md5";a){
    case 1: EVP_get_digestbyname(n); break;
    default: EVP_get_digestbyname(n);
}
EVP_get_digestbyname(n);
}"""
    )
    check_calls("cpp", source, ["md5", "md5", "sha256"])


def test_cleanup_after_argument_assignment(check_calls: CheckCalls) -> None:
    source = """import java.security.MessageDigest;
class C {
    void use(String s) {}
    void f() throws Exception {
        String n="SHA-256";
        try { use(n="MD5"); n="SHA-256"; }
        finally { MessageDigest.getInstance(n); }
        MessageDigest.getInstance(n);
    }
}"""
    check_calls("java", source, [None, "SHA-256"])


@pytest.mark.parametrize("depth", [50, 100])
def test_cleanup_scope_work(
    check_calls: CheckCalls, monkeypatch: pytest.MonkeyPatch, depth: int
) -> None:
    from cryptogrep.scopes import Scope

    reads = 0
    original = Scope.__getattribute__

    def count_parent(scope: Scope, name: str) -> object:
        nonlocal reads
        if name == "parent":
            reads += 1
        return original(scope, name)

    monkeypatch.setattr(Scope, "__getattribute__", count_parent)
    source = (
        "import java.security.MessageDigest; class C {void f() throws Exception {\n"
        'String n="MD5";\n'
        + "try {\n" * depth
        + "MessageDigest.getInstance(n);\n"
        + '} finally { n="SHA-256"; }\n' * depth
        + "MessageDigest.getInstance(n);\n}}"
    )
    check_calls("java", source, ["MD5", "SHA-256"])
    # The scanner and the raw plugin each traverse the nested blocks. Each
    # cleanup may visit its ancestors, but must not restart at every parent.
    assert reads < 32 * depth**2


@pytest.mark.parametrize(
    "operation",
    [
        "int k=x;",
        "int k; k=x;",
        "if(flag){}",
        "if(flag==b){}",
        "if(a) {if((flag=null)) {}}",
        "if(a) {switch(x=null) {default: break;}}",
        "if(x==1){}",
        "boolean test=flag==b;",
        "synchronized(lock) {}",
        "synchronized((Object)null) {}",
        "switch(x) { default: break; }",
        "int k=a ? x : 1;",
        "int k=1/(a?0:1);",
        "assert a;",
        "assert (a=b);",
        "try(r) {}",
    ],
)
@pytest.mark.parametrize("override", [False, True])
def test_implicit_cleanup(
    check_calls: CheckCalls, operation: str, *, override: bool
) -> None:
    final = "if(b) break L;" if override else "MessageDigest.getInstance(n);"
    source = f"""import java.security.MessageDigest;
class Test {{ void f(boolean a, boolean b, AutoCloseable r) throws Exception {{
    Integer x=a?null:1;
    Boolean flag=a?null:true;
    Object lock=a?null:this;
    String n="MD5";
    L: try {{ {operation} n="SHA-256"; }}
    finally {{ {final} }}
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, [None] if override else [None, "SHA-256"])


@pytest.mark.parametrize(
    "body,expected",
    [
        ('assert a : (n="MD5");', [None, "SHA-256"]),
        ('assert a : (n="MD5"); n="SHA-256";', [None, "SHA-256"]),
        ('try(r) {n="MD5";} n="SHA-256";', [None, "SHA-256"]),
        ('try(r) {n="MD5";}', ["MD5", "MD5"]),
        ('K: {try(r) {if(a){n="MD5"; break K;}}} n="SHA-256";', [None, "SHA-256"]),
        ('n="M"+"D5";', ["MD5", "MD5"]),
        ('int k=1+2; n="MD5";', ["MD5", "MD5"]),
        ('boolean x=a==b; n="MD5";', ["MD5", "MD5"]),
        ('int i=1; if(i<2) {} n="MD5";', ["MD5", "MD5"]),
        ('synchronized(this) {} n="MD5";', ["MD5", "MD5"]),
        ('switch(a?1:0){case 1:n="MD5";break;} n="SHA-256";', ["SHA-256", "SHA-256"]),
        (
            'int j=switch(a?1:0){default -> {n="MD5"; yield 2;}}; n="SHA-256";',
            ["SHA-256", "SHA-256"],
        ),
        (
            'int j; j=switch(a?1:0){default -> {n="MD5"; yield 2;}}; n="SHA-256";',
            ["SHA-256", "SHA-256"],
        ),
    ],
)
def test_cleanup_operations(
    check_calls: CheckCalls, body: str, expected: list[str | int | None]
) -> None:
    source = f"""import java.security.MessageDigest;
class Test {{ void f(boolean a,boolean b, AutoCloseable r) throws Exception {{
    String n="SHA-256";
    try {{ {body} }}
    finally {{ MessageDigest.getInstance(n); }}
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, expected)


@pytest.mark.parametrize(
    "exit_statement",
    [
        "yield 1;",
        "try {yield 1;} finally {int k=1;}",
        "while(a) {yield 1;}",
        "switch(1){default: yield 1;}",
    ],
)
def test_yield_cleanup(check_calls: CheckCalls, exit_statement: str) -> None:
    source = f"""import java.security.MessageDigest;
class Test {{ void f(boolean a, boolean b) throws Exception {{
    String n="SHA-256";
    int j=switch(a?1:0){{default -> {{
        try {{n="MD5"; if(b) {{ {exit_statement} }} n="SHA-256";}}
        finally {{MessageDigest.getInstance(n);}}
        yield 2;
    }}}};
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, [None, None])


@pytest.mark.parametrize(
    "operation,expected",
    [
        ("y[1]=c; y[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("y[1]=c; c", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("const z=y; z[1]=c; y[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("y[1]=c; y[2]", ["RSA", "RSA", "RSA-2048"]),
        ("y[1]=c; y[0]", ["RSA", "RSA-2048", "RSA-2048"]),
        ("if(other)y[1]=c; y[1]", ["RSA", "RSA", "RSA"]),
        ("y[1]??=c; y[1]", ["RSA", "RSA", "RSA"]),
        ("y[1]=c; if(other)y[1]=a; y[1]", ["RSA", "RSA-2048", "RSA"]),
        ("y[1]=c; y[1]??=b; y[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("Object.freeze(y); y[1]=c; y[1]", ["RSA", "RSA", "RSA-2048"]),
        ("y[1]=c; y[1]=a; y[1]", ["RSA-1024", "RSA-2048", "RSA-2048"]),
    ],
)
def test_overwrite_after_spread(
    scan: Scan, operation: str, expected: list[str]
) -> None:
    body = "let x=[]; if(flag)x=flag; const y=[...x,a,b];" + operation
    test_array_write_targets(scan, body, expected)


@pytest.mark.parametrize("initializer", ["a+I", "I/a", "I"])
@pytest.mark.parametrize("size", [100, 400])
def test_flat_cleanup_work(
    check_calls: CheckCalls,
    monkeypatch: pytest.MonkeyPatch,
    initializer: str,
    size: int,
) -> None:
    from cryptogrep.scopes import Binding, Scope

    copied = 0
    original = Scope._writable

    def count_copies(scope: Scope) -> dict[str, Binding]:
        nonlocal copied
        if scope._shared:
            copied += len(scope._names)
        return original(scope)

    monkeypatch.setattr(Scope, "_writable", count_copies)
    declarations = "".join(
        f"int x{i}={initializer.replace('I', str(i))};\n" for i in range(1, size + 1)
    )
    source = f"""import java.security.MessageDigest;
class C {{void f(int a) throws Exception {{
    String n="MD5";
    try {{ {declarations} }}
    finally {{ MessageDigest.getInstance(n); }}
}}}}
"""
    check_calls("java", source, ["MD5"])
    assert copied < 4 * size


@pytest.mark.parametrize(
    "operation",
    [
        'q=null; n="MD5";',
        'q=(null); n="MD5";',
        'String empty=null; n="MD5";',
        "n=m;",
        "q=(m); n=q;",
        "String copy=m; n=copy;",
        'Boolean other=flag; other=null; n="MD5";',
    ],
)
def test_java_reference_copy(check_calls: CheckCalls, operation: str) -> None:
    source = f"""import java.security.MessageDigest;
class Test {{ void f(Boolean flag) throws Exception {{
    String n="SHA-256", m="MD5", q;
    try {{ {operation} }}
    finally {{ MessageDigest.getInstance(n); }}
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, ["MD5", "MD5"])


@pytest.mark.parametrize(
    "operation",
    [
        "int k; k=(x);",
        "boolean test; test=flag;",
        "if((flag=other)){}",
        "switch((x=k)){default:break;}",
        "synchronized((q=m)){}",
    ],
)
def test_java_copy_conversion(check_calls: CheckCalls, operation: str) -> None:
    source = f"""import java.security.MessageDigest;
class Test {{ void f(Boolean flag, Boolean other, Integer x, Integer k, String m)
        throws Exception {{
    String n="MD5", q;
    try {{ {operation} n="SHA-256"; }}
    finally {{ MessageDigest.getInstance(n); }}
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, [None, "SHA-256"])


@pytest.mark.parametrize("copy", ["{...y}", "[...y]"])
@pytest.mark.parametrize(
    "setup,operation,expected",
    [
        ("const y=[a,c];", "z[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("const y=[a,b]; y[1]=c;", "z[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("const y=[a,b];", "z[1]=c; y[1]", ["RSA-2048", "RSA-1024", "RSA-2048"]),
        ("const y=[a,b];", "y[1]=c; z[1]", ["RSA-2048", "RSA-1024", "RSA-2048"]),
        ("const y=[...x,a,b]; y[1]=c;", "z[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
        ("const y=[...x,a,b]; y[1]=c;", "z[2]", ["RSA", "RSA", "RSA-2048"]),
        ("const y=[...x,a,b]; y[1]=c;", "z[9]", ["RSA", "RSA", "RSA-2048"]),
        ("const y=[...x,a,b]; if(other)y[1]=c;", "z[1]", ["RSA", "RSA", "RSA"]),
        ("const y=[...x,a,b]; y[1]=c;", "z[other]", ["RSA", "RSA", "RSA"]),
    ],
)
def test_spread_copy(
    scan: Scan, copy: str, setup: str, operation: str, expected: list[str]
) -> None:
    body = "let x=[]; if(flag)x=flag;" + setup + f"const z={copy};" + operation
    test_array_write_targets(scan, body, expected)


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "const y=[a,b]; const z={...y,1:c};z[1]",
            ["RSA-2048", "RSA-2048", "RSA-1024"],
        ),
        (
            "const y=[a,b]; const z={1:c,...y};z[1]",
            ["RSA-2048", "RSA-1024", "RSA-2048"],
        ),
        (
            "const y=[a,b]; const z={...y,...other};z[1]",
            ["RSA-2048", "RSA", "RSA-2048"],
        ),
        ("const y={1:c};const z={...y};z[1]", ["RSA-2048", "RSA-2048", "RSA-1024"]),
    ],
)
def test_object_spread_order(scan: Scan, body: str, expected: list[str]) -> None:
    test_array_write_targets(scan, body, expected)


@pytest.mark.parametrize(
    "operation,expected",
    [
        ("const z={...y}; z[0].modulusLength=1024;", "RSA-1024"),
        ("const z=[...y]; z[0].modulusLength=1024;", "RSA-1024"),
        ("const {other,...z}=y; z[0].modulusLength=1024;", "RSA-1024"),
        ("y[0].modulusLength=1024;", "RSA-1024"),
        ("const z={...y};", "RSA-2048"),
        ("const z={...y}; z.extra=1; z[0].modulusLength=1024;", "RSA-1024"),
        ("const z={...y, extra:1}; z[0].modulusLength=1024;", "RSA-1024"),
        ("const {0:removed,...z}=y; z[0]={}; z[0].modulusLength=1024;", "RSA-2048"),
    ],
)
def test_copy_overwritten_slot(scan: Scan, operation: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(xs) {{
    const c={{modulusLength:2048}};
    const y=[...xs];
    y[0]=c;
    {operation}
    generateKeyPairSync('rsa',c);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "operation",
    [
        "const {other,...z}=y; z[1]",
        "const {0:first,...z}=y; z[1]",
        "const z={...{y}}; z.y[1]",
    ],
)
def test_copy_nested_slots(scan: Scan, operation: str) -> None:
    body = "const y=[...flag];y[1]=c;" + operation
    test_array_write_targets(scan, body, ["RSA-2048", "RSA-2048", "RSA-1024"])


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "let y=[];if(flag)y=[a,b];const z={1:c,...y};z[1]",
            ["RSA-2048", "RSA", "RSA"],
        ),
        ("const y=[a,c];const z={...y,[other]:b};z[1]", ["RSA-2048", "RSA", "RSA"]),
        (
            "const y=[a,c];const z={...y};const {1:m,...r}=z; m",
            ["RSA-2048", "RSA-2048", "RSA-1024"],
        ),
    ],
)
def test_copy_possible_overwrite(scan: Scan, body: str, expected: list[str]) -> None:
    test_array_write_targets(scan, body, expected)


def test_large_copied_index(scan: Scan) -> None:
    source = (
        RSA_JS
        + """
export function f(xs) {
    const a={modulusLength:2048};
    const y=[...xs,a];
    const z={...y};
    z[100].modulusLength=1024;
    generateKeyPairSync('rsa',a);
}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


def test_untracked_copy_loses_alias_precision(scan: Scan) -> None:
    from cryptogrep.model import MAX_PROPERTIES

    keys = "".join(f"k{i}:0," for i in range(MAX_PROPERTIES))
    source = (
        RSA_JS
        + f"""
export function f(xs) {{
    const c={{modulusLength:2048}};
    const y=[...xs];
    y[0]=c;
    const z={{...y,{keys}}};
    z[0].modulusLength=1024;
    generateKeyPairSync('rsa',c);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


@pytest.mark.parametrize(
    "setup",
    [
        "let y={}; if(flag)y={modulusLength:1024};",
        "const y={}; if(flag)y.modulusLength=1024;",
        "let y=xs; if(flag)y={};",
        "const y={...xs};",
        "const y={modulusLength:xs};",
        "const y={modulusLength:1024,...xs};",
        "const y={modulusLength:1024}; if(flag)y.modulusLength=2048;",
        "const y={modulusLength:1024,...{...xs}};",
        "const {other,...y}={other:1,...xs};",
        "const y={ [xs]:1024 };",
        "const y={get modulusLength(){return 1024;}};",
    ],
)
@pytest.mark.parametrize("reverse", [False, True])
def test_spread_override(scan: Scan, setup: str, *, reverse: bool) -> None:
    props = "...y,modulusLength:1024" if reverse else "modulusLength:2048,...y"
    source = (
        RSA_JS
        + f"""
export function f(xs,flag) {{
    {setup}
    const z={{{props}}};
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [
        "RSA-1024" if reverse else "RSA"
    ]


@pytest.mark.parametrize(
    "body,expected",
    [
        ("const z={modulusLength:2048,...y};", "RSA-1024"),
        ("const z={...y,modulusLength:2048};", "RSA-2048"),
        ("const z={...y};y.modulusLength=2048;", "RSA-1024"),
        ("const z={...y};z.modulusLength=2048;", "RSA-2048"),
        ("const {...z}=y;y.modulusLength=2048;", "RSA-1024"),
        ("const {modulusLength,...z}=y;", "RSA"),
        ("const z={...y,...xs};", "RSA"),
        ("const z={...xs,...y};", "RSA-1024"),
        ("const z={...y,get modulusLength(){return 2048;}};", "RSA"),
        ("const z={get modulusLength(){return 2048;},...y};", "RSA-1024"),
        ("const z={...y,get [xs](){return 2048;}};", "RSA"),
    ],
)
def test_copy_literal_option(scan: Scan, body: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(xs) {{
    const y={{modulusLength:1024}};
    {body}
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "body,target,expected",
    [
        ("const y={};const z={modulusLength:2048,...y};", "z", "RSA-2048"),
        ("const y={...xs};const z={opt:c,...y};z.opt.modulusLength=1024;", "c", "RSA"),
        ("const z={...{opt:c},x:(c.modulusLength=1024)};", "z.opt", "RSA-1024"),
        ("const z={x:(c.modulusLength=1024),...{opt:c}};", "z.opt", "RSA-1024"),
        ("const z={...{opt:c},x:flag&&(c.modulusLength=1024)};", "z.opt", "RSA"),
        ("const z={...{opt:c},x:delete c.modulusLength};", "z.opt", "RSA"),
        ("const z={...{opt:c},x:new xs(c)};", "z.opt", "RSA"),
        ("const z={...{opt:c},...{x:(c.modulusLength=1024)}};", "z.opt", "RSA-1024"),
        ("const {other=(c.modulusLength=1024),...z}={opt:c};", "z.opt", "RSA-1024"),
        (
            "const {d:{x=(c.modulusLength=1024)},...z}={opt:c,d:{}};",
            "z.opt",
            "RSA-1024",
        ),
        (
            "const {d:{x=(c.modulusLength=1024)}={},...z}={opt:c};",
            "z.opt",
            "RSA-1024",
        ),
        (
            "const {d:{x=(c.modulusLength=1024)},...z}={opt:c,d:{x:1}};",
            "z.opt",
            "RSA-2048",
        ),
        ("const {d:{x=(c.modulusLength=1024)},...z}={opt:c,d:xs};", "z.opt", "RSA"),
        ("let z;({d:c.modulusLength,...z}={opt:c,d:1024});", "z.opt", "RSA"),
        (
            "const {other=(c.modulusLength=1024),...z}={opt:c,other:1};",
            "z.opt",
            "RSA-2048",
        ),
        ("const {other=(c.modulusLength=1024),...z}={...xs,opt:c};", "z.opt", "RSA"),
        (
            "const x={opt:c};const {other=(x.opt=b),...z}=x;z.opt.modulusLength=1024;",
            "b",
            "RSA-1024",
        ),
        (
            "const x=[...xs];x[0]=c;const z={...x,key:(c.modulusLength=1024)};",
            "z[0]",
            "RSA-1024",
        ),
        (
            "const x=[...xs];x[0]=b;const y={...x};"
            "x[0]=c;const z={...x};z[0].modulusLength=1024;",
            "c",
            "RSA-1024",
        ),
    ],
)
def test_pending_copy(scan: Scan, body: str, target: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(xs,flag){{
    const c={{modulusLength:2048}},b={{modulusLength:2048}};
    {body}
    generateKeyPairSync('rsa',{target});
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize("override", [False, True])
@pytest.mark.parametrize(
    "operation,expected",
    [
        ("Integer q; int j=switch(a?1:0){case 1 -> q=null; default -> 2;};", None),
        (
            "Integer q; int j=switch(a?1:0){case 1 -> "
            "switch(b?1:0){default -> q=null;};"
            "default -> 2;};",
            None,
        ),
        (
            "Integer q; int j=switch(a?1:0){case 1 -> {yield switch(b?1:0)"
            "{default -> q=null;};} default -> 2;};",
            None,
        ),
        (
            "Integer q; int j=switch(a?1:0){case 1 -> {"
            "switch(b?1:0){default -> q=null;}"
            "yield 1;} default -> 2;};",
            "SHA-256",
        ),
        (
            "Integer q; int j=switch(a?1:0){case 1 -> {"
            "switch(b?1:0){default -> q=null;}"
            "yield q;} default -> 2;};",
            None,
        ),
        ("Integer q; int j=switch(a?1:0){case 1 -> q=k; default -> 2;};", None),
        (
            "Boolean q; boolean j=switch(a?1:0){case 1 -> q=flag; default -> true;};",
            None,
        ),
        ("Integer q; int j=switch(a?1:0){case 1 -> {yield q=k;} default -> 2;};", None),
        ("Integer q; switch(a?1:0){case 1 -> q=k; default -> q=null;}", "SHA-256"),
        ("Integer q; q=k;", "SHA-256"),
    ],
)
def test_switch_copy_result(
    check_calls: CheckCalls, operation: str, expected: str | None, *, override: bool
) -> None:
    final = "if(b) break L;" if override else "MessageDigest.getInstance(n);"
    source = f"""import java.security.MessageDigest;
class Test {{void f(boolean a,boolean b,Integer k,Boolean flag) throws Exception {{
    String n="MD5";
    L: try {{ {operation} n="SHA-256"; }}
    finally {{ {final} }}
    MessageDigest.getInstance(n);
}}}}
"""
    check_calls("java", source, [expected] if override else [expected, "SHA-256"])


@pytest.mark.parametrize(
    "name,properties,expected",
    [
        ("constructor", "", "RSA-1024"),
        ("toString", "", "RSA-1024"),
        ("enabled", "__proto__:{enabled:1},", "RSA-1024"),
        ("enabled", "__proto__:xs,", "RSA"),
        ("constructor", "__proto__:null,", "RSA-2048"),
        ("enabled", "", "RSA-2048"),
        ("enabled", "enabled:1,", "RSA-1024"),
    ],
)
def test_rest_inherited_default(
    scan: Scan, name: str, properties: str, expected: str
) -> None:
    source = (
        RSA_JS
        + f"""
export function f(xs) {{
    const c={{modulusLength:1024}};
    const {{{name}=(c.modulusLength=2048),...z}}={{{properties}opt:c}};
    generateKeyPairSync('rsa',z.opt);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "body,expected",
    [
        ("return () => generateKeyPairSync('rsa',z);", "RSA-1024"),
        ("return class {key = generateKeyPairSync('rsa',z)};", "RSA-1024"),
        (
            "try {z.modulusLength=2048; throw 1;} "
            "catch {generateKeyPairSync('rsa',z);}",
            "RSA",
        ),
    ],
)
def test_rest_history(scan: Scan, body: str, expected: str) -> None:
    source = RSA_JS + "function f(){const {...z}={modulusLength:1024};" + body + "}"
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "statement",
    ["({...y,x:(c.modulusLength=1024)});", "({x=(c.modulusLength=1024),...z}=y);"],
)
@pytest.mark.parametrize("count", [40, 80])
def test_repeated_pending_aliases(
    scan: Scan, monkeypatch: pytest.MonkeyPatch, statement: str, count: int
) -> None:
    from cryptogrep.languages.javascript.walker import Walker, _ObjectKey
    from cryptogrep.model import Argument, ObjectValue
    from cryptogrep.scopes import Binding, Scope

    pending = 0
    entries = 0
    lookup = Scope.lookup
    snapshot = Walker.snapshot

    def count_lookup(scope: Scope, name: str) -> Binding | None:
        nonlocal pending
        if name.startswith("#pending@"):
            pending += 1
        return lookup(scope, name)

    def count_entries(
        walker: Walker,
        properties: dict[str, Argument | None],
        keys: list[_ObjectKey],
        origins: frozenset[int],
    ) -> ObjectValue | None:
        nonlocal entries
        entries += len(keys) + len(origins)
        return snapshot(walker, properties, keys, origins)

    monkeypatch.setattr(Scope, "lookup", count_lookup)
    monkeypatch.setattr(Walker, "snapshot", count_entries)
    source = (
        RSA_JS
        + "function f(){const c={modulusLength:2048},y={opt:c};let x,z;"
        + statement * count
        + "generateKeyPairSync('rsa',c);}"
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]
    assert pending <= 2 * count
    assert entries <= 24 * count


def test_repeated_shifted_copy(scan: Scan, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptogrep.languages.javascript.walker import Walker
    from cryptogrep.model import Argument, ArrayValue, ObjectValue

    entries = 0
    original = Walker.copied_properties

    def count(
        walker: Walker,
        source: ArrayValue | ObjectValue,
        previous: dict[str, Argument | None],
    ) -> dict[str, Argument | None]:
        nonlocal entries
        copied = original(walker, source, previous)
        entries += len(copied)
        return copied

    monkeypatch.setattr(Walker, "copied_properties", count)
    setup = "const y=[...flag,a];" + "{const z={...y};}\n" * 100
    body = setup + "const z={...y};const w={...y};z[1]=b; y[1]=c;w[1]"
    test_array_write_targets(scan, body, ["RSA", "RSA-2048", "RSA-2048"])
    assert entries < 100


@pytest.mark.parametrize(
    "pattern,items,expected",
    [
        ("[X]", "[1]", "RSA-1024"),
        ("[X]", "[0]", "RSA-1024"),
        ("[X]", "[false]", "RSA-1024"),
        ("[X]", "[null]", "RSA-1024"),
        ("[X]", "[{}]", "RSA-1024"),
        ("[X]", "[]", "RSA-2048"),
        ("[X]", "[,]", "RSA-2048"),
        ("[X]", "[undefined]", "RSA-2048"),
        ("[X]", "xs", "RSA"),
        ("[X]", "[xs]", "RSA"),
        ("[X]", "[...xs,1]", "RSA"),
        ("[X]", "flag ? [1] : []", "RSA"),
        ("[X]", "flag ? [null] : [,]", "RSA"),
        ("[,X]", "[1]", "RSA-2048"),
        ("[,X]", "[,null]", "RSA-1024"),
        ("[[X]]", "[[1]]", "RSA-1024"),
        ("[[X]]", "[[]]", "RSA-2048"),
        ("[[X]]", "[[null]]", "RSA-1024"),
        ("[[X]]", "[xs]", "RSA"),
        ("[{X}]", "[{x:1}]", "RSA-1024"),
        ("[{X}]", "[{}]", "RSA-2048"),
        ("{k:[X]}", "{k:[1]}", "RSA-1024"),
        ("{k:[X]}", "{k:[]}", "RSA-2048"),
        ("[X]=[]", "[1]", "RSA-1024"),
        ("[X]=[1]", "[]", "RSA-2048"),
        ("{X}={}", "{x:1}", "RSA-1024"),
        ("[X]=[1]", "xs", "RSA"),
        ("[[X]=[1]]", "[]", "RSA-1024"),
        ("[[X]=[]]", "[[1]]", "RSA-1024"),
    ],
)
def test_array_pattern_default(
    scan: Scan, pattern: str, items: str, expected: str
) -> None:
    binding = pattern.replace("X", "x=(c.modulusLength=2048)")
    source = (
        RSA_JS
        + f"""
export function f(xs, flag) {{
    const c={{modulusLength:1024}};
    const {{d:{binding},...z}}={{opt:c,d:{items}}};
    generateKeyPairSync('rsa',z.opt);
    generateKeyPairSync('rsa',c);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected, expected]


@pytest.mark.parametrize("copy", ["const {...z}=y;", "const z={...y};"])
@pytest.mark.parametrize(
    "properties,expected",
    [
        (r"modulusLength:2048,modulusL\u0065ngth:1024", "RSA-1024"),
        (r"modulusL\u0065ngth:1024,modulusLength:2048", "RSA-2048"),
        (r"modulusLength:2048,modulusL\u{65}ngth:xs", "RSA"),
        (r'modulusLength:2048,"modulusL\u0065ngth":1024', "RSA-1024"),
    ],
)
def test_copy_escaped_key(
    scan: Scan, copy: str, properties: str, expected: str
) -> None:
    source = (
        RSA_JS
        + f"""
export function f(xs) {{
    const y={{{properties}}};
    {copy}
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


def test_shadowed_array_undefined(scan: Scan) -> None:
    source = (
        RSA_JS
        + """
export function f(undefined){
    const c={modulusLength:1024};
    const [x=(c.modulusLength=2048)]=[undefined];
    generateKeyPairSync('rsa',c);
}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


@pytest.mark.parametrize(
    "items,expected",
    [
        ("[c]", "RSA-1024"),
        ("[]", "RSA-2048"),
        ("flag ? [c] : []", "RSA"),
    ],
)
def test_array_default_reference(scan: Scan, items: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(flag) {{
    const c={{modulusLength:2048}};
    const [x={{}}]={items};
    x.modulusLength=1024;
    generateKeyPairSync('rsa',c);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "body,expected",
    [
        ("const [z]=[c,c.modulusLength=1024];", "RSA-1024"),
        ("const [,z]=[c.modulusLength=1024,c];", "RSA-1024"),
        ("const [z={}]=[c,c.modulusLength=1024];", "RSA-1024"),
        ("const a=[c,c.modulusLength=1024];const [z]=a;", "RSA-1024"),
        ("const a=[c,c.modulusLength=1024];const z=a[0];", "RSA-1024"),
        ("const {a:[z]}={a:[c,c.modulusLength=1024]};", "RSA-1024"),
        ("const [z]=[c,...[c.modulusLength=1024]];", "RSA-1024"),
        ("const [z]=[...[c],c.modulusLength=1024];", "RSA-1024"),
        ("const [z]=[c,flag&&(c.modulusLength=1024)];", "RSA"),
        ("const [z]=[c,b.modulusLength=1024];", "RSA-2048"),
        ("const [z,x=(c.modulusLength=1024)]=[c];", "RSA-1024"),
        ("const [x=(c.modulusLength=1024),z]=[,c];", "RSA-1024"),
        ("const [x=(c.modulusLength=1024),z]=[1,c];", "RSA-2048"),
        ("const [{opt:z=b}]=[c,c.opt={modulusLength:2048}];", "RSA-2048"),
        ("const [,,{opt:z}=c]=[c,c.opt=b];", "RSA-1024"),
    ],
)
def test_array_literal_writes(scan: Scan, body: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(flag) {{
    const c={{modulusLength:2048}},b={{modulusLength:1024}};
    {body}
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "declaration,write",
    [
        (r"modulusL\u0065ngth", "modulusLength"),
        ("modulusLength", r"modulusL\u0065ngth"),
        (r"modulusL\u0065ngth", r"modulusL\u{65}ngth"),
    ],
)
@pytest.mark.parametrize("read_declaration", [True, False])
def test_mixed_shorthand_spelling(
    scan: Scan, declaration: str, write: str, *, read_declaration: bool
) -> None:
    read = declaration if read_declaration else write
    source = (
        RSA_JS
        + f"""
export function f() {{
    let {declaration}=2048;
    {write}=1024;
    const z={{{read}}};
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            r"const modulusL\u0065ngth=1024;"
            r"const z={modulusLength:2048,modulusL\u0065ngth};",
            "RSA-1024",
        ),
        (
            r"const modulusLength=1024;"
            r"const z={modulusL\u0065ngth:2048,modulusLength};",
            "RSA-1024",
        ),
        (r"let o\u0070t=c; opt=b; const z={o\u0070t}.opt;", "RSA-1024"),
        (r"let opt=c; o\u0070t=b; const z={opt}.opt;", "RSA-1024"),
        (
            r"let opt=c; o\u0070t=b; const y={opt};"
            "y.opt.modulusLength=2048; const z=b;",
            "RSA-2048",
        ),
    ],
)
def test_shorthand_reference(scan: Scan, body: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const c={{modulusLength:2048}},b={{modulusLength:1024}};
    {body}
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


def test_unrelated_escaped_parameter(scan: Scan) -> None:
    source = (
        RSA_JS
        + r"""
function f() {
    const modulusLength=1024;
    generateKeyPairSync('rsa',{modulusLength});
}
function g(modulusL\u0065ngth) {}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            r"const modulusLength=1024; {let modulusL\u0065ngth=2048;} "
            "const z={modulusLength};",
            "RSA-1024",
        ),
        (
            r"const modulusL\u0065ngth=1024; {let modulusLength=2048;} "
            r"const z={modulusL\u0065ngth};",
            "RSA-1024",
        ),
        (
            r"const modulusLength=2048; {const modulusL\u0065ngth=1024;} "
            "const z={modulusLength};",
            "RSA-2048",
        ),
        (
            r"let z; const modulusLength=2048; "
            r"{const modulusL\u0065ngth=1024; z={modulusLength};}",
            "RSA-1024",
        ),
        (
            r"const modulusLength=1024; const a={modulusL\u0065ngth}; "
            "const z={modulusLength};",
            "RSA-1024",
        ),
        (
            r"let modulusL\u{65}ngth=2048; modulusL\u0065ngth=1024; "
            "const z={modulusLength};",
            "RSA-1024",
        ),
        (
            r"function other(modulusL\u0065ngth){modulusLength=2048;} "
            "const modulusLength=1024; const z={modulusLength};",
            "RSA-1024",
        ),
        (
            r"function other(x=(modulusL\u0065ngth=1024)){} "
            "let modulusLength=2048; other(); const z={modulusLength};",
            "RSA",
        ),
        (
            r"function other(){modulusL\u0065ngth=2048;} "
            "let modulusLength=1024; if(flag)other(); const z={modulusLength};",
            "RSA",
        ),
    ],
)
def test_escaped_binding_scope(scan: Scan, body: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(flag) {{
    {body}
    generateKeyPairSync('rsa',z);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


def test_escaped_closure_read(scan: Scan) -> None:
    source = (
        RSA_JS
        + r"""
function f() {
    const modulusL\u0065ngth=1024;
    return () => generateKeyPairSync('rsa',{modulusLength});
}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]


def test_unrelated_escaped_alias(scan: Scan) -> None:
    source = (
        RSA_JS
        + r"""
function f() {
    const z={modulusLength:1024};
    const opts=z;
    generateKeyPairSync('rsa',z);
}
function g(o\u0070ts) {return {o\u0070ts};}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA-1024"]


@pytest.mark.parametrize(
    "inner,expected",
    [
        (r"function g(o\u0070ts={}){o\u0070ts.modulusLength=2048;}", "RSA-1024"),
        (r"function g(o\u0070ts={}, x=(opts.modulusLength=2048)){}", "RSA-1024"),
        (r"function g(){const o\u0070ts={}; opts.modulusLength=2048;}", "RSA-1024"),
        (
            r"function g(x=(o\u0070ts.modulusLength=2048)){const opts={};}",
            "RSA",
        ),
        (r"function g(){o\u0070ts.modulusLength=2048;}", "RSA"),
    ],
)
def test_escaped_closure_mutation(scan: Scan, inner: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
function f(flag) {{
    const opts={{modulusLength:1024}};
    {inner}
    if(flag) g();
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "inner",
    [
        r"function g(o\u0070ts=alias){opts.modulusLength=1024;}",
        r"function g(){const opts=alias; o\u0070ts.modulusLength=1024;}",
        r"function g(opts={}){o\u0070ts=alias; opts.modulusLength=1024;}",
        r"function g(other=a\u006cias){other.modulusLength=1024;}",
        r"function g(){const other=o\u0070ts; other.modulusLength=1024;}",
    ],
)
def test_shadowed_object_can_alias_capture(scan: Scan, inner: str) -> None:
    source = (
        RSA_JS
        + f"""
function f(flag) {{
    const opts={{modulusLength:2048}}, alias=opts;
    {inner}
    if(flag) g();
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


@pytest.mark.parametrize(
    "parameter,write,expected",
    [
        ("opts", "holder.config=opts;", "RSA"),
        ("value", "holder.config=opts;", "RSA"),
        (r"o\u0070ts", "holder['config']=opts;", "RSA"),
        ("opts", "const alias=opts; holder.config=alias;", "RSA"),
        ("opts", "holder.config={};", "RSA-2048"),
        ("opts", "holder.other=opts;", "RSA-2048"),
    ],
)
def test_setter_argument(scan: Scan, parameter: str, write: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const opts={{modulusLength:2048}};
    const holder={{set config({parameter}){{{parameter}.modulusLength=1024;}}}};
    {write}
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "inner,expected",
    [
        ("const other=opts; {const other={}; other.k=1;}", "RSA-1024"),
        ("const other=opts; function h(other){other.k=1;} h({});", "RSA-1024"),
        ("const other=opts; {const other={};} other.modulusLength=2048;", "RSA"),
        ("const other=opts; {other.modulusLength=2048;}", "RSA"),
        ("const other=opts; function h(){other.modulusLength=2048;} h();", "RSA"),
    ],
)
def test_shadowed_closure_alias(scan: Scan, inner: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const opts={{modulusLength:1024,other:{{}}}};
    function g(){{ {inner} }} g();
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "inner",
    [
        "const other=(opts); other.modulusLength=1024;",
        "const a=opts; const other=a; other.modulusLength=1024;",
        "const a=flag?opts:{}; a.modulusLength=1024;",
    ],
)
def test_closure_alias_source(scan: Scan, inner: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f(flag) {{
    const opts={{modulusLength:2048}};
    function g(){{ {inner} }} g();
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


@pytest.mark.parametrize(
    "callback,expected",
    [
        ("(modulusLength)=>{modulusLength=2048;}", "RSA-1024"),
        (r"modulusL\u0065ngth=>{modulusLength=2048;}", "RSA-1024"),
        ("function(modulusLength){modulusLength=2048;}", "RSA-1024"),
        ("()=>{let modulusLength; modulusLength=2048;}", "RSA-1024"),
        ("()=>{modulusLength=2048;}", "RSA"),
    ],
)
def test_default_callback_scope(scan: Scan, callback: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    let modulusLength=1024;
    function g(cb={callback}){{cb();}} g();
    const opts={{modulusLength}};
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "holder",
    [
        "class C {set config(opts){opts.modulusLength=1024;}} const holder=new C();",
        "function g(opts){opts.modulusLength=1024;} "
        "const holder={set config(a){g(a)}};",
    ],
)
def test_indirect_setter_argument(scan: Scan, holder: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const opts={{modulusLength:2048}};
    {holder}
    holder.config=opts;
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == ["RSA"]


@pytest.mark.parametrize(
    "loop,expected",
    [
        ("const list=[opts]; for(const opts of list){opts.modulusLength=1024;}", "RSA"),
        (
            "const items=[opts]; for(const item of items){item.modulusLength=1024;}",
            "RSA",
        ),
        ("for(const item of [other,opts]){item.modulusLength=1024;}", "RSA"),
        ("for(const item of [other]){item.modulusLength=1024;}", "RSA-2048"),
        ("for(const item of [opts]){const n=item.modulusLength;}", "RSA-2048"),
        ("for(const key in [opts]){const n=key;}", "RSA-2048"),
    ],
)
def test_for_of_element_alias(scan: Scan, loop: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const opts={{modulusLength:2048}}, other={{}};
    {loop}
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]


@pytest.mark.parametrize(
    "argument,expected",
    [("opts", "RSA"), ("{}", "RSA-2048")],
)
def test_default_callback_argument(scan: Scan, argument: str, expected: str) -> None:
    source = (
        RSA_JS
        + f"""
export function f() {{
    const opts={{modulusLength:2048}};
    function g(cb=opts=>{{opts.modulusLength=1024;}}){{cb({argument});}} g();
    generateKeyPairSync('rsa',opts);
}}
"""
    )
    assert scan("mjs", source, "generateKeyPairSync") == [expected]
