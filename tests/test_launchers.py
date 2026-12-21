"""Run both entry points with real argv and redirected byte streams."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

POLICY = Path(__file__).parents[1] / "policies" / "legacy.json"
WINDOWS = sys.platform == "win32"
SCRIPT = Path(sys.executable).with_name("cryptogrep.exe" if WINDOWS else "cryptogrep")
MODULE = [sys.executable, "-m", "cryptogrep"]
MD5_SOURCE = 'package main\nimport "crypto/md5"\nfunc f() { md5.Sum(nil) }\n'


@pytest.fixture(params=["default", "0"] if WINDOWS else ["default"])
def launcher_env(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    if WINDOWS:
        monkeypatch.delenv("PYTHONIOENCODING", raising=False)
        monkeypatch.delenv("PYTHONUTF8", raising=False)
        if request.param == "0":
            monkeypatch.setenv("PYTHONUTF8", "0")
    else:
        # On POSIX the caller chooses the encoding of redirected streams.
        monkeypatch.setenv("PYTHONIOENCODING", "utf-8")


@pytest.fixture(params=[[str(SCRIPT)], MODULE], ids=["script", "module"])
def launcher(request: pytest.FixtureRequest, launcher_env: None) -> list[str]:
    return request.param


def run(
    launcher: list[str], cwd: Path, *args: str, status: int = 0
) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run([*launcher, *args], cwd=cwd, capture_output=True)
    assert result.returncode == status, result.stderr
    return result


def test_redirected_help(launcher: list[str], tmp_path: Path) -> None:
    result = run(launcher, tmp_path, "--help")
    if launcher == MODULE:
        names = ["python -m cryptogrep"]
    elif WINDOWS:
        # Some Windows wrappers strip the .exe suffix from argv[0].
        names = ["cryptogrep", "cryptogrep.exe"]
    else:
        names = ["cryptogrep"]
    usage = result.stdout.decode().splitlines()[0]
    assert usage in [f"Usage: {name} [OPTIONS] COMMAND [ARGS]..." for name in names]
    assert b"\x1b[" not in result.stdout
    assert result.stderr == b""


def test_exclude_glob(launcher: list[str], tmp_path: Path) -> None:
    for name in ("a.go", "b.go"):
        (tmp_path / name).write_text(MD5_SOURCE, encoding="utf-8")
    result = run(launcher, tmp_path, "scan", "--no-cache", "--exclude", "*.go", ".")
    assert json.loads(result.stdout) == []


def test_only_windows_overrides_redirected_encoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    (tmp_path / "demo.go").write_text(
        "package demo\nfunc Énorme() {}\n", encoding="utf-8"
    )
    result = run(
        MODULE, tmp_path, "build", "-l", "go", "-n", "demo", "--library-version", "v1"
    )
    encoding = "utf-8" if WINDOWS else "cp1252"
    assert "Énorme" in result.stdout.decode(encoding)
    icon = "🚀".encode() if WINDOWS else rb"\U0001f680"
    assert icon in result.stderr


def test_operation_glob_and_flag(launcher: list[str], tmp_path: Path) -> None:
    # Click's Windows expansion would replace h* with hash.go.
    (tmp_path / "hash.go").write_text(MD5_SOURCE, encoding="utf-8")
    result = run(
        launcher,
        tmp_path,
        *("report", "operations", "--no-cache", "--operation", "h*"),
        "--policy",
        str(POLICY),
    )
    report = result.stdout.decode()
    assert "💥" in report and "MD5" in report
    assert "🚀" in result.stderr.decode()


@pytest.fixture
def demo_catalog(tmp_path: Path) -> Path:
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "demo.go").write_text(
        "package demo\nfunc Énorme() {}\ntype Options struct { Size int }\n",
        encoding="utf-8",
    )
    directory = tmp_path / "catalogs" / "go"
    directory.mkdir(parents=True)
    (tmp_path / "use.go").write_text(
        'package main\nimport "example.com/demo"\nfunc f() { demo.Énorme() }\n',
        encoding="utf-8",
    )
    return directory / "demo.json"


def test_build_filter_and_catalog_round_trip(
    launcher: list[str], tmp_path: Path, demo_catalog: Path
) -> None:
    (tmp_path / "other.Size").touch()
    build = run(
        launcher,
        tmp_path,
        *("build", "-l", "go", "-n", "demo", "--library-version", "v1"),
        *("--library-prefix", "example.com/demo", "--field", "*.Size", "lib"),
    )
    catalog = build.stdout.decode()
    assert "Énorme" in catalog
    module = json.loads(catalog)["modules"]["example.com/demo"]
    assert "Options.Size" in module["symbols"]
    demo_catalog.write_bytes(build.stdout)
    scan = run(
        launcher, tmp_path, "scan", "--no-cache", "--catalog", "catalogs", "use.go"
    )
    check_demo_scan(scan.stdout)


def check_demo_scan(stdout: bytes) -> None:
    output = stdout.decode()
    assert output.splitlines()[1] == "    {"
    [finding] = json.loads(output)
    assert (finding["module"], finding["symbol"]) == ("example.com/demo", "Énorme")


@pytest.mark.skipif(not WINDOWS, reason="native Windows shell redirection")
@pytest.mark.parametrize("shell", ["cmd.exe", "pwsh.exe", "powershell.exe"])
def test_shell_catalog_round_trip(
    shell: str, tmp_path: Path, demo_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", f"{SCRIPT.parent}{os.pathsep}{os.environ['PATH']}")
    build = (
        "cryptogrep.exe build -l go -n demo --library-version v1 "
        "--library-prefix example.com/demo lib > catalogs/go/demo.json"
    )
    scan = "cryptogrep.exe scan --no-cache --catalog catalogs use.go"
    if shell == "cmd.exe":
        command = [shell, "/d", "/c"]
        version = run(command, tmp_path, "ver").stdout.strip()
    else:
        command = [shell, "-NoProfile", "-NonInteractive", "-Command"]
        scan += "; exit $LASTEXITCODE"
        version = run(
            command, tmp_path, "$PSVersionTable.PSVersion.ToString()"
        ).stdout.strip()
        if shell == "powershell.exe":
            assert version.startswith(b"5.1.")
            # Windows PowerShell transcodes native stdout. Check the documented
            # workaround in this same shell after observing its default.
            run(command, tmp_path, f"{build}; exit $LASTEXITCODE")
            assert demo_catalog.read_bytes().startswith(b"\xff\xfe")
            run(command, tmp_path, scan, status=1)
            build = f"cmd.exe /d /c '{build}'"
        else:
            assert tuple(map(int, version.split(b".")[:2])) >= (7, 4)
        build += "; exit $LASTEXITCODE"
    print(shell, version)
    run(command, tmp_path, build)
    assert "Énorme" in demo_catalog.read_text(encoding="utf-8")
    check_demo_scan(run(command, tmp_path, scan).stdout)
