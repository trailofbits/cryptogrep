"""Run with uv run --locked python .github/console_probe.py after the Windows tests."""

from __future__ import annotations

import ctypes
import io
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.platform != "win32":
    raise SystemExit("Requires a native Windows console")

import msvcrt

kernel = ctypes.windll.kernel32
REMOTE = "https://github.com/probe/stall"
TMP = Path("tmp")


def console_pids() -> set[int]:
    pids = (ctypes.c_ulong * 64)()
    count = kernel.GetConsoleProcessList(pids, len(pids))
    if not 0 < count <= len(pids):
        raise RuntimeError(f"Cannot verify console membership ({count})")
    return set(pids[:count])


class JobProcesses(ctypes.Structure):
    _fields_ = [
        ("assigned", ctypes.c_uint32),
        ("count", ctypes.c_uint32),
        ("pids", ctypes.c_size_t * 64),
    ]


def job_pids(job: ctypes.c_void_p | None = None) -> set[int]:
    # JobObjectBasicProcessIdList. NULL queries the helper's immediate job.
    listing = JobProcesses()
    if not kernel.QueryInformationJobObject(
        job, 3, ctypes.byref(listing), ctypes.sizeof(listing), None
    ):
        raise ctypes.WinError()
    if listing.assigned != listing.count:
        raise RuntimeError("Incomplete job membership")
    return set(listing.pids[: listing.count])


def processes(pids: set[int]) -> dict[int, str]:
    ids = ",".join(map(str, sorted(pids)))
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$found = Get-Process -Id {ids} -ErrorAction SilentlyContinue; "
        'foreach ($p in $found) { "$($p.Id) $($p.ProcessName)" }; exit 0'
    )
    rows = subprocess.check_output(
        ["pwsh.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
        stdin=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=20,
        encoding="utf-8-sig",
    )
    found = {}
    for row in rows.splitlines():
        number, name = row.split(maxsplit=1)
        found[int(number)] = name.lower()
    print(f"Get-Process -Id {ids} returned {found}")
    return found


def interrupt(pid: int) -> set[int]:
    # The helper was alone in its job before launching this one scan.
    owned = job_pids()
    print(f"Scan {pid}, job {owned}, console {console_pids()}")
    names = processes(owned)
    git = {p for p, name in names.items() if name.startswith("git")}
    # Ignore Ctrl-C in this helper only, after starting the scan.
    if not kernel.SetConsoleCtrlHandler(None, True):
        raise ctypes.WinError()
    members = console_pids()
    if names.keys() != owned or not {os.getpid(), pid} <= members <= owned:
        raise RuntimeError("Unexpected console membership, refusing Ctrl-C")
    if not any(names[p] == "git" for p in members):
        raise RuntimeError("No console Git fetch")
    print(f"Sending Ctrl-C to console {members}, tracking Git PIDs {git}")
    if not kernel.GenerateConsoleCtrlEvent(signal.CTRL_C_EVENT, 0):
        raise ctypes.WinError()
    return git


def check_exits(git: set[int]) -> None:
    # Include a live control so a failed lookup cannot pass the test.
    if processes(git | {os.getpid()}).keys() != {os.getpid()}:
        raise RuntimeError("Git exit check failed")


def scan(cli: list[str], server: socket.socket) -> None:
    TMP.mkdir()
    temp = str(TMP.resolve())
    url = f"http://127.0.0.1:{server.getsockname()[1]}/stall"
    env = dict(
        os.environ,
        TEMP=temp,
        TMP=temp,
        TMPDIR=temp,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ALLOW_PROTOCOL="http",
        GIT_CONFIG_COUNT="1",
        GIT_CONFIG_KEY_0=f"url.{url}.insteadOf",
        GIT_CONFIG_VALUE_0=REMOTE,
        NO_PROXY="*",
    )
    log = Path("scan.log")
    with log.open("wb") as output:
        child = subprocess.Popen(
            [*cli, "scan", "--no-cache", "-l", "go", REMOTE],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            stalled_fetch(child, server)
        finally:
            # Closing the connection lets Git unwind even if pwsh failed.
            status = child.wait(timeout=5)
    data = log.read_bytes()
    if status != 1 or b"Aborted!" not in data or b"Traceback" in data:
        raise RuntimeError("Expected Click to handle Ctrl-C without a traceback")
    print("Click handled Ctrl-C, no traceback, temporary directory empty")


def stalled_fetch(child: subprocess.Popen[bytes], server: socket.socket) -> None:
    server.settimeout(30)
    connection, _ = server.accept()
    with connection:
        connection.settimeout(5)
        with connection.makefile("rb") as stream:
            request = stream.readline(512)
        print(f"Stalled request {request!r}, checkout {list(TMP.iterdir())}")
        if not request.startswith(b"GET /stall/info/refs?service=git-upload-pack "):
            raise RuntimeError("Expected Git discovery on loopback")
        if not any(TMP.glob("cryptogrep-*/checkout")):
            raise RuntimeError("Missing temporary checkout before Ctrl-C")
        git = interrupt(child.pid)
        start = time.monotonic()
        status = child.wait(timeout=10)
        print(f"Scan exited {status} in {time.monotonic() - start:.2f}s")
        check_exits(git)
        leftovers = list(TMP.iterdir())
        if leftovers:
            raise RuntimeError(f"Left after Ctrl-C: {leftovers}")


def colors(cli: list[str]) -> None:
    Path("use.go").write_text(
        'package p\nimport "crypto/md5"\nfunc f() { md5.Sum(nil) }\n', encoding="utf-8"
    )
    Path("skip.go").touch()
    report = ["report", "algorithms", "-l", "go", "--no-cache", "--exclude", "skip.go"]
    with io.FileIO("CONOUT$", "r+") as console:
        for args in (["--help"], report):
            subprocess.run(
                [*cli, *args],
                stdin=subprocess.DEVNULL,
                stdout=console,
                stderr=console,
                timeout=30,
                check=True,
            )
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(console.fileno()))
        text = ctypes.create_unicode_buffer(8192)
        attrs = (ctypes.c_ushort * len(text))()
        count = ctypes.c_ulong()
        for read, buffer in (
            (kernel.ReadConsoleOutputCharacterW, text),
            (kernel.ReadConsoleOutputAttribute, attrs),
        ):
            if not read(handle, buffer, len(text), 0, ctypes.byref(count)):
                raise ctypes.WinError()
        # Search UTF-16 units so emoji do not shift console cell indices.
        raw = bytes(text)
        expected = {"Usage": 6, "--help": 1, "MD5": 1, "Symbol": 6, "excluding": 1}
        failures = []
        for word, color in expected.items():
            index = raw.find(word.encode("utf-16le")) // 2
            if index < 0:
                failures.append(f"Missing console text {word!r}")
                continue
            print(f"{word} foreground {attrs[index] & 15}")
            if attrs[index] & 7 != color:
                failures.append(f"Unexpected console color for {word}")
        if failures:
            raise RuntimeError(", ".join(failures))
        print("Help, table and DEBUG colors passed")


def helper(python: str) -> None:
    if sys.stdin.buffer.read(1) != b"1" or console_pids() != {os.getpid()}:
        raise RuntimeError("Expected a dedicated console")
    if not kernel.SetConsoleCtrlHandler(None, False):
        raise ctypes.WinError()
    cli = [python, "-m", "cryptogrep"]
    try:
        colors(cli)
    finally:
        if console_pids() != {os.getpid()} or job_pids() != {os.getpid()}:
            raise RuntimeError("Expected an isolated helper before starting the scan")
        with socket.create_server(("127.0.0.1", 0)) as server:
            scan(cli, server)


def run(root: Path) -> None:
    sys.stdout.reconfigure(errors="backslashreplace")
    # Use only the project's already cached grammar, before isolating HOME.
    preflight = (
        "import tree_sitter_language_pack as t\n"
        "if 'go' not in t.downloaded_languages():\n"
        "    raise SystemExit('Go grammar missing')\n"
        "print(t.cache_dir())"
    )
    libs = subprocess.check_output(
        [sys.executable, "-c", preflight],
        stdin=subprocess.DEVNULL,
        text=True,
        timeout=15,
    ).strip()
    # Leave proxy, credential and Git settings out of the child environment.
    keys = (
        "SYSTEMROOT PATH PATHEXT COMSPEC WINDIR PSMODULEPATH PROGRAMFILES "
        "PROGRAMFILES(X86) PROGRAMW6432 PROGRAMDATA PROCESSOR_ARCHITECTURE "
        "SYSTEMDRIVE USERNAME COMPUTERNAME"
    ).split()
    env = {k: os.environ[k] for k in keys if k in os.environ}
    env.update(
        HOME=str(root),
        USERPROFILE=str(root),
        LOCALAPPDATA=str(root),
        APPDATA=str(root),
        POWERSHELL_TELEMETRY_OPTOUT="1",
        POWERSHELL_UPDATECHECK="Off",
        TEMP=str(root),
        TMP=str(root),
        TMPDIR=str(root),
        LOG_LEVEL="DEBUG",
        TREE_SITTER_LANGUAGE_PACK_LIBS_DIR=libs,
        TREE_SITTER_LANGUAGE_PACK_MANIFEST_URL="http://127.0.0.1:1/",
    )
    print(f"Python {sys.version.split()[0]}, probe directory '{root}'")
    # Start the base interpreter directly so the helper has no venv launcher.
    python = Path(sys.base_prefix, "python.exe")
    command = [python, "-u", Path(__file__).resolve(), "--helper", sys.executable]
    kernel.CreateJobObjectW.restype = ctypes.c_void_p
    job = ctypes.c_void_p(kernel.CreateJobObjectW(None, None))
    if not job:
        raise ctypes.WinError()
    process = None
    try:
        with (root / "helper.log").open("wb") as output:
            process = subprocess.Popen(
                command,
                cwd=root,
                env=env,
                creationflags=subprocess.CREATE_NEW_CONSOLE,
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
            # Gate the helper until the whole descendant tree can be cleaned up.
            handle = ctypes.c_void_p(process._handle)
            if not kernel.AssignProcessToJobObject(job, handle):
                error = ctypes.WinError()
                process.kill()
                raise error
            process.communicate(b"1", timeout=180)
            if process.returncode:
                raise SystemExit(f"Console probe failed ({process.returncode})")
    finally:
        try:
            if not kernel.TerminateJobObject(job, 1):
                raise ctypes.WinError()
            if process is not None:
                process.wait(timeout=5)
            deadline = time.monotonic() + 10
            while remaining := job_pids(job):
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Job did not empty: {remaining}")
                time.sleep(0.05)
        finally:
            kernel.CloseHandle(job)
            for log in root.glob("*.log"):
                print(log.read_text(encoding="utf-8", errors="replace"))


def cleanup(directory: tempfile.TemporaryDirectory[str]) -> None:
    # A Windows file handle may still be closing just after process exit.
    deadline = time.monotonic() + 5
    while True:
        try:
            directory.cleanup()
            return
        except PermissionError as error:
            if error.winerror != 32 or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--helper":
        helper(sys.argv[2])
    else:
        directory = tempfile.TemporaryDirectory()
        try:
            run(Path(directory.name))
        finally:
            cleanup(directory)
