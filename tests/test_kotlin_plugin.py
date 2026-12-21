from pathlib import Path

from click.testing import CliRunner
from java_catalog import CRYPTO, SECURITY
from kotlin_catalog import scan_kotlin, sites_of

from cryptogrep.cli import main
from cryptogrep.languages import available_languages, load_plugin
from cryptogrep.scanner import create_scanner


def test_languages_lists_kotlin() -> None:
    assert "kotlin" in available_languages()


def test_kotlin_reads_the_java_catalogs() -> None:
    assert load_plugin("kotlin").catalogs == ("java",)


def test_kotlin_files_are_found(tmp_path: Path) -> None:
    for name in ("a.kt", "b.kts", "c.java", "d.txt"):
        (tmp_path / name).write_text("")
    scanner = create_scanner(["kotlin"])
    assert sorted(path.name for _, path, _ in scanner.walk([tmp_path])) == [
        "a.kt",
        "b.kts",
    ]


def test_scripts_are_walked(tmp_path: Path) -> None:
    code = 'import java.security.MessageDigest\nMessageDigest.getInstance("MD5")\n'
    (tmp_path / "build.gradle.kts").write_text(code)
    findings = create_scanner(["kotlin"]).scan([tmp_path]).findings
    assert [f.symbol for f in findings] == ["MessageDigest.getInstance"]


def test_java_and_kotlin_share_one_catalog() -> None:
    catalogs = create_scanner(["java", "kotlin"])._catalogs
    assert catalogs["java"] is catalogs["kotlin"]


def test_build_rejects_kotlin(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        main,
        ["build", "-l", "kotlin", "-n", "lib", "--library-version", "1", str(tmp_path)],
    )
    assert result.exit_code == 2
    assert (
        "Error: kotlin cannot build catalogs; it reads the java catalogs, "
        "so build them with -l java" in result.stderr
    )


def test_deeply_nested_lambdas(tmp_path: Path) -> None:
    depth = 5000
    code = (
        "import java.security.MessageDigest\n"
        + "val x = "
        + "f { " * depth
        + 'MessageDigest.getInstance("MD5")'
        + " }" * depth
        + "\n"
    )
    assert sites_of(tmp_path, code) == [
        ("MessageDigest.getInstance", "MessageDigest.getInstance", [SECURITY])
    ]


def test_long_chains(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.Cipher\n"
        + "val x = a"
        + ".b()" * 5000
        + "\nval y = 1"
        + " + 1" * 5000
        + '\nval z = Cipher.getInstance("AES")\n'
    )
    assert sites_of(tmp_path, code) == [
        ("Cipher.getInstance", "Cipher.getInstance", [CRYPTO])
    ]


def test_files_with_syntax_errors_are_walked(tmp_path: Path) -> None:
    code = (
        "import javax.crypto.Cipher\n"
        "#if (${PACKAGE_NAME})package ${PACKAGE_NAME}#end\n"
        'fun f() { Cipher.getInstance("AES") }\n'
    )
    scan = scan_kotlin(tmp_path, code)
    assert [s.target.name for s in scan.sites] == ["Cipher.getInstance"]
    source = tmp_path / "A.kt"
    assert scan.dependencies == {
        source: load_plugin("kotlin").digest(source.read_bytes())
    }
