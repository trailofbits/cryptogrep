import os
import subprocess
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from source_paths import ANCHOR, CHECKOUT

from cryptogrep.model import Location, SourceFile
from cryptogrep.remote import (
    CloneError,
    GitNotFoundError,
    GitOrigin,
    Host,
    InvalidRemoteError,
    Remote,
    UnknownHostError,
    clone,
    is_remote,
    parse_remote,
)
from cryptogrep.scanner import ScanRoot, create_scanner

# Not a real commit.
SHA = "0123456789abcdef0123456789abcdef01234567"


def origin(host: Host, web_url: str) -> GitOrigin:
    return GitOrigin(web_url, SHA, CHECKOUT, host)


@pytest.mark.parametrize(
    ("host", "web_url", "expected"),
    [
        (
            Host.GITHUB,
            "https://github.com/FiloSottile/age",
            f"https://github.com/FiloSottile/age/blob/{SHA}/cmd/age/age.go#L12-L14",
        ),
        (
            Host.GITLAB,
            "https://gitlab.com/group/sub/repo",
            f"https://gitlab.com/group/sub/repo/-/blob/{SHA}/cmd/age/age.go#L12-14",
        ),
        (
            Host.BITBUCKET,
            "https://bitbucket.org/owner/repo",
            f"https://bitbucket.org/owner/repo/src/{SHA}/cmd/age/age.go#lines-12:14",
        ),
        (
            Host.FORGEJO,
            "https://codeberg.org/owner/repo",
            f"https://codeberg.org/owner/repo/src/commit/{SHA}/cmd/age/age.go#L12-L14",
        ),
    ],
)
def test_uri_is_a_permalink_with_lines(host: Host, web_url: str, expected: str) -> None:
    assert origin(host, web_url).uri(CHECKOUT / "cmd/age/age.go", 12, 14) == expected


@pytest.mark.parametrize(
    ("host", "web_url", "base"),
    [
        (Host.GITHUB, "https://github.com/o/r", f"https://github.com/o/r/blob/{SHA}/"),
        (
            Host.GITLAB,
            "https://gitlab.com/g/s/r",
            f"https://gitlab.com/g/s/r/-/blob/{SHA}/",
        ),
        (
            Host.BITBUCKET,
            "https://bitbucket.org/o/r",
            f"https://bitbucket.org/o/r/src/{SHA}/",
        ),
        (
            Host.FORGEJO,
            "https://codeberg.org/o/r",
            f"https://codeberg.org/o/r/src/commit/{SHA}/",
        ),
    ],
)
def test_base_uri_is_the_permalink_before_the_path(
    host: Host, web_url: str, base: str
) -> None:
    git = origin(host, web_url)
    path = CHECKOUT / "my dir" / "a#b.go"
    assert git.base_uri == base
    assert git.relative_uri(path) == "my%20dir/a%23b.go"
    assert git.uri(path, 3, 4).startswith(git.base_uri + git.relative_uri(path) + "#")


@pytest.mark.parametrize(
    "path", [ANCHOR / "elsewhere/a.go", CHECKOUT, CHECKOUT / "a/../b.go"]
)
def test_relative_uri_rejects_paths_outside_the_checkout(path: Path) -> None:
    with pytest.raises(ValueError):
        origin(Host.GITHUB, "https://github.com/o/r").relative_uri(path)


@pytest.mark.parametrize(
    ("host", "fragment"),
    [
        (Host.GITHUB, "#L7"),
        (Host.GITLAB, "#L7"),
        (Host.BITBUCKET, "#lines-7"),
        (Host.FORGEJO, "#L7"),
    ],
)
def test_single_line_uri_names_the_line_once(host: Host, fragment: str) -> None:
    uri = origin(host, "https://example.org/o/r").uri(CHECKOUT / "a.go", 7, 7)
    assert uri.endswith(f"/a.go{fragment}")


def test_uri_quotes_each_path_segment() -> None:
    path = CHECKOUT / "my dir" / "a#b%c+d" / "pärm.go"
    uri = origin(Host.GITHUB, "https://github.com/o/r").uri(path, 1, 2)
    assert uri == (
        f"https://github.com/o/r/blob/{SHA}/my%20dir/a%23b%25c%2Bd/p%C3%A4rm.go#L1-L2"
    )


@pytest.mark.parametrize(
    "path",
    [
        ANCHOR / "elsewhere/a.go",
        CHECKOUT,
        CHECKOUT / "a/../../x.go",
        CHECKOUT / "a/../b.go",
    ],
)
def test_uri_rejects_paths_outside_the_checkout(path: Path) -> None:
    with pytest.raises(ValueError):
        origin(Host.GITHUB, "https://github.com/o/r").uri(path, 1, 1)


def test_location_uri_comes_from_the_git_origin() -> None:
    file = SourceFile(
        CHECKOUT / "main.go", origin(Host.GITHUB, "https://github.com/o/r")
    )
    location = Location(file, 3, 1, 4, 2)
    assert str(location) == f"https://github.com/o/r/blob/{SHA}/main.go#L3-L4"
    assert hash(location) == hash(Location(file, 3, 1, 4, 2))


def test_origin_rejects_a_commit_that_is_not_a_full_sha() -> None:
    with pytest.raises(ValueError):
        GitOrigin("https://github.com/o/r", "27282b6", CHECKOUT, Host.GITHUB)


@pytest.mark.parametrize(
    "web_url",
    ["https://github.com/o/r/", "http://github.com/o/r", "github.com/o/r", ""],
)
def test_origin_rejects_a_web_url_that_is_not_https_without_a_trailing_slash(
    web_url: str,
) -> None:
    with pytest.raises(ValueError):
        GitOrigin(web_url, SHA, CHECKOUT, Host.GITHUB)


def test_origin_rejects_a_relative_root() -> None:
    with pytest.raises(ValueError):
        GitOrigin("https://github.com/o/r", SHA, Path("checkout"), Host.GITHUB)


@pytest.mark.parametrize(
    ("spec", "clone_url", "ref"),
    [
        ("https://github.com/o/r", "https://github.com/o/r", None),
        ("https://github.com/o/r.git", "https://github.com/o/r.git", None),
        ("https://github.com/o/r@v1.2.0", "https://github.com/o/r", "v1.2.0"),
        ("https://github.com/o/r.git@main", "https://github.com/o/r.git", "main"),
        ("git@github.com:o/r", "git@github.com:o/r", None),
        ("git@github.com:o/r.git@27282b6", "git@github.com:o/r.git", "27282b6"),
        ("ssh://git@github.com/o/r", "ssh://git@github.com/o/r", None),
        ("ssh://github.com:22/o/r.git@a/b", "ssh://github.com:22/o/r.git", "a/b"),
        ("https://GitHub.com/o/r@release@2", "https://GitHub.com/o/r", "release@2"),
        ("my_user.n-1@github.com:o/r", "my_user.n-1@github.com:o/r", None),
        ("ssh://_u@github.com/o/r", "ssh://_u@github.com/o/r", None),
    ],
)
def test_parse_remote_splits_url_and_ref(
    spec: str, clone_url: str, ref: str | None
) -> None:
    remote = parse_remote(spec)
    assert remote == Remote(clone_url, "https://github.com/o/r", Host.GITHUB, ref)


@pytest.mark.parametrize(
    ("spec", "web_url", "host"),
    [
        ("https://gitlab.com/g/sub/r.git", "https://gitlab.com/g/sub/r", Host.GITLAB),
        ("git@bitbucket.org:o/r.git", "https://bitbucket.org/o/r", Host.BITBUCKET),
        ("ssh://git@codeberg.org/o/r", "https://codeberg.org/o/r", Host.FORGEJO),
        ("https://github.com/o/my.repo", "https://github.com/o/my.repo", Host.GITHUB),
        ("https://github.com/o/.github", "https://github.com/o/.github", Host.GITHUB),
    ],
)
def test_parse_remote_maps_hosts_and_web_urls(
    spec: str, web_url: str, host: Host
) -> None:
    remote = parse_remote(spec)
    assert (remote.web_url, remote.host) == (web_url, host)


@pytest.mark.parametrize(
    "spec",
    [
        "https://example.org/o/r",
        "git@example.org:o/r.git",
        "ssh://git@github.example.com/o/r",
    ],
)
def test_parse_remote_rejects_unknown_hosts(spec: str) -> None:
    with pytest.raises(UnknownHostError) as error:
        parse_remote(spec)
    assert error.value.host in spec.lower()


@pytest.mark.parametrize(
    "spec",
    [
        "https://github.com/o",
        "https://github.com/o/r/tree/main",
        "https://github.com/g/sub/r",
        "https://github.com/o/r/",
        "https://github.com/o/r@",
        "https://github.com/o/r@-x",
        "https://github.com/o/r@a:b",
        "https://github.com/o/r@a b",
        "https://github.com/o/..",
        "https://user:token@github.com/o/r",
        "https://github.com:8443/o/r",
        "http://github.com/o/r",
        "ftp://github.com/o/r",
        "github.com/o/r",
        "git@github.com:/o/r",
        "./src",
        "-oProxyCommand=touch${IFS}pwn@github.com:o/r",
        "ssh://-oProxyCommand=touch${IFS}pwn@github.com/o/r",
        "ssh://-oProxyCommand=touch pwn@github.com/o/r",
        ".git@github.com:o/r",
        "git@github.com:-o/r",
        "git@github.com:o/-r",
        "https://github.com/-o/r",
        "https://gitlab.com/g/-sub/r",
    ],
)
def test_parse_remote_rejects_other_specs(spec: str) -> None:
    with pytest.raises(InvalidRemoteError) as error:
        parse_remote(spec)
    assert error.value.spec == spec


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        ("https://github.com/o/r", True),
        ("ssh://git@host/o/r", True),
        ("git@github.com:o/r", True),
        ("https://example.org/anything", True),
        ("C://dev/a.go", os.name != "nt"),
        ("d://dev/a.go", os.name != "nt"),
        ("C:/dev/a.go", False),
        (r"C:\dev\a.go", False),
        (r"\\server\share\a.go", False),
        (".", False),
        ("src/main.go", False),
        ("/abs/path", False),
        ("dir:with:colons", False),
        ("a/b@c:d", False),
    ],
)
def test_is_remote_tells_specs_from_paths(argument: str, expected: bool) -> None:
    assert is_remote(argument) is expected


def git(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    """A repository with two commits on `main`, the second tagged `v1`."""
    repo = tmp_path / "upstream"
    repo.mkdir()
    git("init", "-q", "-b", "main", cwd=repo)
    (repo / "a.go").write_text("package a\n")
    git("add", "a.go", cwd=repo)
    git("commit", "-q", "-m", "one", cwd=repo)
    (repo / "b.go").write_text("package b\n")
    git("add", "b.go", cwd=repo)
    git("commit", "-q", "-m", "two", cwd=repo)
    git("tag", "-a", "v1", "-m", "v1", cwd=repo)
    return repo


def files(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize("ref", [None, "main", "v1"])
def test_clone_checks_out_the_ref(
    upstream: Path, tmp_path: Path, ref: str | None
) -> None:
    checkout = clone(upstream.as_uri(), ref, tmp_path / "work")
    assert checkout.commit == git("rev-parse", "HEAD", cwd=upstream)
    assert files(checkout.root) == ["a.go", "b.go"]
    assert checkout.root.is_relative_to(tmp_path / "work")


@pytest.mark.skipif(os.name != "nt", reason="Windows drive-relative paths")
def test_clone_into_drive_relative_directory(
    upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    checkout = clone(upstream.as_uri(), None, Path(f"{tmp_path.drive}work"))
    assert checkout.root == tmp_path / "work" / "checkout"
    assert files(checkout.root) == ["a.go", "b.go"]


def test_clone_accepts_a_path_and_a_full_commit(upstream: Path, tmp_path: Path) -> None:
    first = git("rev-parse", "HEAD~1", cwd=upstream)
    checkout = clone(str(upstream), first, tmp_path / "work")
    assert (checkout.commit, files(checkout.root)) == (first, ["a.go"])


def test_clone_resolves_an_abbreviated_commit(upstream: Path, tmp_path: Path) -> None:
    first = git("rev-parse", "HEAD~1", cwd=upstream)
    checkout = clone(upstream.as_uri(), first[:7], tmp_path / "work")
    assert (checkout.commit, files(checkout.root)) == (first, ["a.go"])


def test_clone_is_shallow(upstream: Path, tmp_path: Path) -> None:
    clone(upstream.as_uri(), "main", tmp_path / "work")
    git_dir = str(tmp_path / "work" / "git")
    count = git("--git-dir", git_dir, "rev-list", "--count", "FETCH_HEAD", cwd=tmp_path)
    assert count == "1"
    assert (
        git("--git-dir", git_dir, "rev-parse", "--is-shallow-repository", cwd=tmp_path)
        == "true"
    )


@pytest.mark.parametrize("ref", ["missing", "abcdef1"])
def test_clone_failure_carries_gits_stderr(
    upstream: Path, tmp_path: Path, ref: str
) -> None:
    with pytest.raises(CloneError) as error:
        clone(upstream.as_uri(), ref, tmp_path / "work")
    assert error.value.stderr


def test_clone_failure_for_a_missing_repository(tmp_path: Path) -> None:
    with pytest.raises(CloneError) as error:
        clone((tmp_path / "nope").as_uri(), None, tmp_path / "work")
    assert "nope" in error.value.stderr


def test_clone_passes_the_ref_after_the_options(upstream: Path, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    with pytest.raises(CloneError):
        clone(upstream.as_uri(), f"--upload-pack=touch {marker}", tmp_path / "work")
    assert not marker.exists()


def test_clone_into_a_directory_that_is_not_empty(
    upstream: Path, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "file").touch()
    with pytest.raises(ValueError):
        clone(upstream.as_uri(), None, work)


def test_clone_into_an_existing_empty_directory(upstream: Path, tmp_path: Path) -> None:
    (tmp_path / "work").mkdir()
    checkout = clone(upstream.as_uri(), None, tmp_path / "work")
    assert files(checkout.root) == ["a.go", "b.go"]


def test_clone_without_git(
    upstream: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(GitNotFoundError):
        clone(upstream.as_uri(), None, tmp_path / "work")


def test_a_cloned_checkout_scans_with_permalinks(tmp_path: Path) -> None:
    repo = tmp_path / "upstream"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "main.go").write_text(
        'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    )
    git("init", "-q", "-b", "main", cwd=repo)
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", "one", cwd=repo)
    remote = parse_remote("https://github.com/o/r@main")
    checkout = clone(repo.as_uri(), remote.ref, tmp_path / "work")
    origin = GitOrigin(remote.web_url, checkout.commit, checkout.root, remote.host)
    findings = create_scanner(["go"]).scan([ScanRoot(checkout.root, origin)]).findings
    md5 = [f for f in findings if f.text == "md5.Sum"]
    assert [(str(f.location), f.relative_path) for f in md5] == [
        (
            f"https://github.com/o/r/blob/{checkout.commit}/pkg/main.go#L3",
            Path("pkg/main.go"),
        )
    ]


def test_cloned_symlinks_do_not_reach_outside_the_checkout(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "md5.go").write_text(
        'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    )
    repo = tmp_path / "upstream"
    (repo / "sub" / "deep").mkdir(parents=True)
    links = {
        "evil.go": outside / "md5.go",
        "sub/deep/evil.go": outside / "md5.go",
        "dir": outside,
        "sub/deep/dir": Path("../../../outside"),
    }
    for name, target in links.items():
        (repo / name).symlink_to(target)
    git("init", "-q", "-b", "main", cwd=repo)
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", "one", cwd=repo)
    checkout = clone(repo.as_uri(), None, tmp_path / "work")
    for name, target in links.items():
        link = checkout.root / name
        assert link.is_file() and not link.is_symlink(), name
        assert link.read_text() == str(target)
    origin = GitOrigin(
        "https://github.com/o/r", checkout.commit, checkout.root, Host.GITHUB
    )
    result = create_scanner(["go"]).scan([ScanRoot(checkout.root, origin)])
    assert [f.text for f in result.findings if f.text == "md5.Sum"] == []


class AuthRequired(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="r"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def private_url() -> Iterator[str]:
    """The URL of a repository that needs credentials."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), AuthRequired)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/o/r"
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.mark.parametrize("askpass", [None, "GIT_ASKPASS", "SSH_ASKPASS"])
def test_clone_does_not_prompt_for_credentials(
    private_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    askpass: str | None,
) -> None:
    # No credential helper from the user's configuration answers instead.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.delenv("GIT_ASKPASS", raising=False)
    monkeypatch.delenv("SSH_ASKPASS", raising=False)
    # A graphical prompt, as IDE terminals and desktops configure, that
    # records being asked.
    asked = tmp_path / "asked"
    if askpass is not None:
        script = tmp_path / "askpass"
        script.write_text(f'#!/bin/sh\necho "$1" >> "{asked}"\necho secret\n')
        script.chmod(0o755)
        monkeypatch.setenv(askpass, str(script))
    start = time.monotonic()
    with pytest.raises(CloneError) as error:
        clone(private_url, None, tmp_path / "work")
    assert time.monotonic() - start < 10
    assert "terminal prompts disabled" in error.value.stderr
    assert not asked.exists()


@pytest.fixture
def no_ssh_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """
    Clears the user's ssh settings and returns the global git configuration
    file, which does not exist yet. `ssh` on the PATH records its arguments
    in `tmp_path / "bin" / "ssh-arguments"` instead of connecting.
    """
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)
    monkeypatch.delenv("GIT_SSH", raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    config = tmp_path / "gitconfig"
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    ssh, _ = recording_ssh(tmp_path / "bin", "ssh")
    monkeypatch.setenv("PATH", f"{ssh.parent}{os.pathsep}{os.environ['PATH']}")
    return config


def recording_ssh(directory: Path, name: str) -> tuple[Path, Path]:
    """
    Creates an ssh client called `name` in `directory` that records its
    arguments and fails. Returns the client and the file of arguments.
    """
    directory.mkdir(parents=True, exist_ok=True)
    arguments = directory / f"{name}-arguments"
    ssh = directory / name
    ssh.write_text(f'#!/bin/sh\necho "$@" > "{arguments}"\nexit 1\n')
    ssh.chmod(0o755)
    return ssh, arguments


def clone_over_ssh(tmp_path: Path) -> None:
    with pytest.raises(CloneError):
        clone("ssh://git@127.0.0.1/o/r", None, tmp_path / "work")


def test_clone_runs_ssh_in_batch_mode(tmp_path: Path, no_ssh_settings: Path) -> None:
    clone_over_ssh(tmp_path)
    arguments = tmp_path / "bin" / "ssh-arguments"
    assert arguments.read_text().startswith("-o BatchMode=yes ")


def test_clone_keeps_git_ssh_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_ssh_settings: Path
) -> None:
    ssh, arguments = recording_ssh(tmp_path, "ssh")
    other, other_arguments = recording_ssh(tmp_path / "other", "ssh")
    no_ssh_settings.write_text(f"[core]\n\tsshCommand = {other}\n")
    monkeypatch.setenv("GIT_SSH", str(other))
    monkeypatch.setenv("GIT_SSH_COMMAND", f"{ssh} -i key")
    clone_over_ssh(tmp_path)
    assert arguments.read_text().startswith("-i key -o BatchMode=yes ")
    assert not other_arguments.exists()


def test_clone_keeps_core_ssh_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_ssh_settings: Path
) -> None:
    ssh, arguments = recording_ssh(tmp_path, "ssh")
    other, other_arguments = recording_ssh(tmp_path / "other", "ssh")
    no_ssh_settings.write_text(f"[core]\n\tsshCommand = {ssh} -i key\n")
    monkeypatch.setenv("GIT_SSH", str(other))
    clone_over_ssh(tmp_path)
    assert arguments.read_text().startswith("-i key -o BatchMode=yes ")
    assert not other_arguments.exists()


def test_clone_keeps_git_ssh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_ssh_settings: Path
) -> None:
    # GIT_SSH is a program, not a command, so its path may contain spaces.
    ssh, arguments = recording_ssh(tmp_path / "a dir", "ssh")
    monkeypatch.setenv("GIT_SSH", str(ssh))
    clone_over_ssh(tmp_path)
    assert arguments.read_text().startswith("-o BatchMode=yes ")


def test_clone_passes_no_openssh_options_to_other_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_ssh_settings: Path
) -> None:
    plink, arguments = recording_ssh(tmp_path, "plink")
    monkeypatch.setenv("GIT_SSH_COMMAND", str(plink))
    clone_over_ssh(tmp_path)
    assert "BatchMode" not in arguments.read_text()


def test_clone_skips_git_lfs_downloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A stand-in for git-lfs's smudge filter that shows what it was told.
    config = tmp_path / "gitconfig"
    config.write_text('[filter "lfs"]\n\tsmudge = "echo skip=$GIT_LFS_SKIP_SMUDGE"\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    repo = tmp_path / "upstream"
    repo.mkdir()
    (repo / ".gitattributes").write_text("*.bin filter=lfs\n")
    (repo / "big.bin").write_text("pointer\n")
    git("init", "-q", "-b", "main", cwd=repo)
    git("-c", "filter.lfs.clean=cat", "add", ".", cwd=repo)
    git("commit", "-q", "-m", "one", cwd=repo)
    checkout = clone(repo.as_uri(), None, tmp_path / "work")
    assert (checkout.root / "big.bin").read_text() == "skip=1\n"
