"""Remote Git repositories: their origins, how they are named and cloned."""

from __future__ import annotations

import getopt
import os
import re
import shlex
import subprocess
import tempfile
import unicodedata
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import quote

from loguru import logger

from .model import lines

# A full commit ID: SHA-1, or SHA-256 in repositories that use it.
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")

# A repository's page: an https URL with a path but no trailing slash.
WEB_URL = re.compile(r"https://[^/\s]+(?:/[^/\s]+)+")
# The accepted forms of a remote, each followed by an optional `@<ref>`. The
# ref starts at the first `@` in the repository path, which is unambiguous
# because no supported host allows `@` in owner, group or repository names.
# A user may not start with `-`, so that ssh cannot read it as an option.
USER = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
REMOTE_FORMS = [
    re.compile(r"https://(?P<host>[^/@:]+)/(?P<path>.+)"),
    re.compile(rf"ssh://(?:{USER}@)?(?P<host>[^/@:]+)(?::[0-9]+)?/(?P<path>.+)"),
    # scp-like syntax, which needs a user so that it is not taken for a path.
    re.compile(rf"{USER}@(?P<host>[^/@:\s]+):(?P<path>[^/].*)"),
]
# What looks like a remote rather than a local path: a URL, or scp-like
# syntax with a user.
REMOTE_LIKE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://|[^/@:\s]+@[^/@:\s]+:")
# A branch, tag or commit: anything git might accept, except an option (a
# leading `-`), a refspec (`:`) and characters no ref name may contain.
REF = re.compile(r"[^-\s\x00-\x1f\x7f:~^?*\[\\][^\s\x00-\x1f\x7f:~^?*\[\\]*")
# An owner, group or repository name, which may not start with `-`.
SEGMENT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*")
# A ref that may be an abbreviated commit ID, which servers cannot fetch.
ABBREVIATED_COMMIT = re.compile(r"[0-9a-f]{4,39}")


class Host(Enum):
    """The kinds of Git hosting services, which format permalinks differently."""

    GITHUB = "github"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"
    # Forgejo and Gitea, e.g. Codeberg.
    FORGEJO = "forgejo"


HOSTS = {
    "github.com": Host.GITHUB,
    "gitlab.com": Host.GITLAB,
    "bitbucket.org": Host.BITBUCKET,
    "codeberg.org": Host.FORGEJO,
}


class InvalidRemoteError(Exception):
    """A remote spec is not in one of the accepted forms."""

    def __init__(self, spec: str) -> None:
        super().__init__(spec)
        self.spec = spec


class UnknownHostError(Exception):
    """A remote spec names a host whose permalink format is unknown."""

    def __init__(self, host: str) -> None:
        super().__init__(host)
        self.host = host


@dataclass(frozen=True)
class Remote:
    """
    A remote repository to scan. `clone_url` is what git clones, `web_url`
    the repository's page, and `ref` the branch, tag or commit to scan, or
    None for the default branch.
    """

    clone_url: str
    web_url: str
    host: Host
    ref: str | None


def is_remote(argument: str) -> bool:
    """Returns whether `argument` names a remote repository, not a path."""
    if os.name == "nt" and re.match(r"[A-Za-z]://", argument):
        return False
    return REMOTE_LIKE.match(argument) is not None


def parse_remote(spec: str) -> Remote:
    """
    Parses a remote spec: `https://<host>/<owner>/<repo>`,
    `ssh://[<user>@]<host>[:<port>]/<owner>/<repo>` or
    `<user>@<host>:<owner>/<repo>`, where the repository may end in `.git`
    and GitLab repositories may be in subgroups, each optionally followed by
    `@<ref>`. Raises `UnknownHostError` for a host not in `HOSTS` and
    `InvalidRemoteError` for anything else that is not such a spec.
    """
    for form in REMOTE_FORMS:
        match = form.fullmatch(spec)
        if match is not None:
            break
    else:
        raise InvalidRemoteError(spec)
    host_name = match["host"].lower()
    host = HOSTS.get(host_name)
    if host is None:
        raise UnknownHostError(host_name)
    path, has_ref, ref = match["path"].partition("@")
    if has_ref and not REF.fullmatch(ref):
        raise InvalidRemoteError(spec)
    segments = path.removesuffix(".git").split("/")
    nested = host is Host.GITLAB and len(segments) > 2
    if (len(segments) != 2 and not nested) or not all(
        SEGMENT.fullmatch(segment) and segment not in (".", "..")
        for segment in segments
    ):
        raise InvalidRemoteError(spec)
    clone_url = spec[: match.start("path")] + path
    web_url = f"https://{host_name}/{'/'.join(segments)}"
    return Remote(clone_url, web_url, host, ref if has_ref else None)


@dataclass(frozen=True)
class GitOrigin:
    """
    Files checked out from a remote Git repository. `web_url` is the
    repository's page (`https://github.com/owner/repo`), `commit` the full ID
    of the checked out commit, and `root` the checkout's directory. URIs are
    permalinks to the file at that commit, with lines formatted as `host`
    expects, e.g. `https://github.com/owner/repo/blob/<commit>/a.go#L3-L4`,
    and a single line once, `.../a.go#L7`.
    """

    web_url: str
    commit: str
    root: Path
    host: Host

    def __post_init__(self) -> None:
        if not WEB_URL.fullmatch(self.web_url):
            raise ValueError(f"'{self.web_url}': not an https URL of a repository")
        if not COMMIT.fullmatch(self.commit):
            raise ValueError(f"{self.commit!r}: not a full commit ID")
        if not self.root.is_absolute():
            raise ValueError(f"'{self.root}': not an absolute path")

    @property
    def base_uri(self) -> str:
        """
        The permalink of the commit's top directory, which a file's
        `relative_uri` completes: `https://github.com/owner/repo/blob/<commit>/`.
        """
        base, commit = self.web_url, self.commit
        match self.host:
            case Host.GITHUB:
                return f"{base}/blob/{commit}/"
            case Host.GITLAB:
                return f"{base}/-/blob/{commit}/"
            case Host.BITBUCKET:
                return f"{base}/src/{commit}/"
            case Host.FORGEJO:
                return f"{base}/src/commit/{commit}/"

    def relative_uri(self, path: Path) -> str:
        """
        The path of a file in the repository as a relative URI, each
        segment quoted: `my%20dir/a.go`. `path` must be a normalised path to
        a file under `root`; anything else, including a path with a `..`
        part, is a ValueError.
        """
        if ".." in path.parts:
            raise ValueError(f"'{path}' is not normalised")
        parts = path.relative_to(self.root).parts
        if not parts:
            raise ValueError(f"'{path}' is the checkout itself, not a file in it")
        return "/".join(quote(part, safe="") for part in parts)

    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        """`base_uri` and `relative_uri`, with the lines as `host` expects."""
        one = start_line == end_line
        match self.host:
            case Host.GITHUB | Host.FORGEJO:
                fragment = lines(start_line, end_line)
            case Host.GITLAB:
                fragment = f"L{start_line}" if one else f"L{start_line}-{end_line}"
            case Host.BITBUCKET:
                fragment = "lines-" + (
                    f"{start_line}" if one else f"{start_line}:{end_line}"
                )
        return f"{self.base_uri}{self.relative_uri(path)}#{fragment}"


class GitNotFoundError(Exception):
    """The `git` executable is not on the PATH."""


class CloneError(Exception):
    """A clone failure. Git's diagnostics are kept out of the CLI message."""

    def __init__(
        self, url: str, stderr: bytes = b"", *, conflict: tuple[str, str] | None = None
    ) -> None:
        message = f"cannot clone '{url}'"
        if conflict:
            first, second = conflict
            message += f": conflicting paths {first!r} and {second!r}"
        super().__init__(message)
        self.url = url
        self.stderr = stderr.decode("utf-8", errors="replace").strip()


def _check_paths(url: str, root: Path, tree: bytes) -> None:
    """Check tracked names even when git silently overwrote a file."""
    groups: dict[str, list[str]] = {}
    for entry in tree.removesuffix(b"\0").split(b"\0"):
        try:
            name = os.fsdecode(entry)
        except UnicodeDecodeError:
            raise CloneError(url) from None
        # Decompose before folding so combining marks are in canonical order.
        decomposed = unicodedata.normalize("NFD", name)
        key = unicodedata.normalize("NFD", decomposed.casefold())
        groups.setdefault(key, []).append(name)

    for names in groups.values():
        if len(names) > 1:
            _check_candidates(url, root, names)


def _check_candidates(url: str, root: Path, names: list[str]) -> None:
    # Path equality matters to the scanner even on case-sensitive NTFS.
    paths: dict[Path, str] = {}
    for name in names:
        path = Path(name)
        # Git may have rejected these names. Never stat outside the checkout.
        if path.anchor or ".." in path.parts:
            raise CloneError(url)
        if path in paths:
            raise CloneError(url, conflict=(paths[path], name))
        paths[path] = name

    files: dict[tuple[int, int], str] = {}
    for path, name in paths.items():
        try:
            info = (root / path).stat()
        except OSError:
            raise CloneError(url) from None
        identity = (info.st_dev, info.st_ino)
        if identity in files:
            raise CloneError(url, conflict=(files[identity], name))
        files[identity] = name


@dataclass(frozen=True)
class Checkout:
    """A checked out commit: its files are under `root`."""

    root: Path
    commit: str


def clone(url: str, ref: str | None, directory: Path) -> Checkout:
    """
    Checks out `ref` (default HEAD) from any URL or path accepted by git.
    `directory` must be empty or absent. The bare repository lives in
    `directory/git` and the files in `directory/checkout`. Only abbreviated
    commit IDs require a full fetch.

    Symlinks become plain files, LFS pointers stay pointers and submodules
    are not fetched. Git and OpenSSH prompts are disabled. Other configured
    ssh clients such as plink may still prompt.

    Raises `GitNotFoundError` if git is missing, `ValueError` for a nonempty
    directory and `CloneError` if git fails or tracked paths conflict.
    """
    directory = Path(os.path.abspath(directory))
    if directory.exists() and any(directory.iterdir()):
        raise ValueError(f"'{directory}' is not empty")
    git_dir = directory / "git"
    root = directory / "checkout"
    root.mkdir(parents=True)
    # git must fail rather than wait for input: no credential or host key
    # prompts (keys from an ssh agent still work), and no Git LFS downloads.
    environment = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        # Set but empty, it also keeps git from running `core.askPass` and
        # `SSH_ASKPASS`, e.g. an IDE's or desktop's credential dialog.
        "GIT_ASKPASS": "",
        # Git Credential Manager would otherwise open a window or browser.
        "GCM_INTERACTIVE": "never",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }

    # Check out links as plain files so they cannot point outside the checkout.
    git = ["git", "-c", "core.symlinks=false", "--git-dir", str(git_dir)]

    def run(*args: str) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(
                [*git, *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                env=environment,
            )
        except FileNotFoundError as e:
            raise GitNotFoundError() from e

    def check(result: subprocess.CompletedProcess[bytes]) -> bytes:
        if result.returncode != 0:
            raise CloneError(url, result.stderr)
        return result.stdout

    def ssh_config() -> str:
        result = run("config", "--null", "--get", "core.sshCommand")
        if result.returncode == 1:  # No value configured.
            return ""
        try:
            return check(result).removesuffix(b"\0").decode("utf-8")
        except UnicodeDecodeError:
            raise CloneError(url) from None

    check(run("init", "--quiet", "--bare", str(git_dir)))
    ssh = environment.get("GIT_SSH_COMMAND") or ssh_config()
    if not ssh and environment.get("GIT_SSH"):
        ssh = shlex.quote(environment["GIT_SSH"])
    ssh = ssh or "ssh"
    _configure_ssh(ssh, environment, git)
    commit = _fetch_commit(url, ref, run)
    tree = check(run("ls-tree", "-r", "-t", "-z", "--name-only", commit))
    checkout = run(
        "--work-tree", str(root), "checkout", "--quiet", "--force", commit, "--", "."
    )
    _check_paths(url, root, tree)
    check(checkout)
    return Checkout(root, commit)


def _fetch_commit(
    url: str, ref: str | None, run: Callable[..., subprocess.CompletedProcess[bytes]]
) -> str:
    """Fetch the requested revision and return its full commit ID."""
    # `--` keeps git from reading the URL or ref as an option.
    fetched = run("fetch", "--quiet", "--depth", "1", "--", url, ref or "HEAD")
    if fetched.returncode == 0:
        revision = "FETCH_HEAD^{commit}"
    elif ref is not None and ABBREVIATED_COMMIT.fullmatch(ref):
        logger.info(f"cannot fetch '{ref}' alone; fetching the whole repository")
        full = run(
            "fetch",
            "--quiet",
            "--",
            url,
            "+refs/heads/*:refs/heads/*",
            "+refs/tags/*:refs/tags/*",
        )
        if full.returncode != 0:
            raise CloneError(url, full.stderr)
        revision = f"{ref}^{{commit}}"
    else:
        raise CloneError(url, fetched.stderr)
    resolved = run("rev-parse", "--verify", "--quiet", "--end-of-options", revision)
    if resolved.returncode != 0:
        # Most likely an abbreviated commit that is not in the repository:
        # the first fetch says so better than rev-parse.
        raise CloneError(url, fetched.stderr)
    try:
        return resolved.stdout.decode("ascii").strip()
    except UnicodeDecodeError:
        raise CloneError(url) from None


def _configure_ssh(command: str, environment: dict[str, str], git: list[str]) -> None:
    """Keep the original command and enforce batch mode only for OpenSSH."""
    try:
        program, *args = shlex.split(command)
    except ValueError:
        return
    if os.path.basename(program) not in ("ssh", "ssh.exe"):
        return
    # In particular, an identity filename after -i can look like an -o option.
    flags = "46AaCfGgKkMNnqsTtVvXxYy"
    operands = "B:b:c:D:E:e:F:I:i:J:L:l:m:O:o:P:p:Q:R:S:W:w:"
    try:
        options, _ = getopt.getopt(args, flags + operands)
    except getopt.GetoptError:
        options = []
    for option, value in options:
        if option != "-o":
            continue
        setting = value.partition("#")[0].strip().lower()
        if not re.match(r"batchmode\b", setting):
            continue
        # OpenSSH uses the first setting. Appending yes cannot override it.
        if not re.fullmatch(
            r'batchmode(?:\s*=\s*|\s+)(yes|true|"yes"|"true")', setting
        ):
            _block_ssh(environment, git)
        return
    environment["GIT_SSH_COMMAND"] = f"{command} -o BatchMode=yes"


def _block_ssh(environment: dict[str, str], git: list[str]) -> None:
    # Let Git apply URL rewrites before deciding whether this fetch uses SSH.
    # GIT_ALLOW_PROTOCOL takes precedence over protocol.ssh.allow.
    if "GIT_ALLOW_PROTOCOL" in environment:
        allowed = environment["GIT_ALLOW_PROTOCOL"].split(":")
        environment["GIT_ALLOW_PROTOCOL"] = ":".join(p for p in allowed if p != "ssh")
    else:
        git.extend(["-c", "protocol.ssh.allow=never"])


@contextmanager
def check_out(remote: Remote) -> Generator[GitOrigin]:
    """
    Clones `remote` into a temporary directory and yields the origin of its
    files, which are under the origin's `root`. The directory is removed on
    leaving the context, also on errors. Raises like `clone`.
    """
    if remote.ref is None:
        logger.info(f"cloning '{remote.clone_url}'")
    else:
        logger.info(f"cloning '{remote.clone_url}' at '{remote.ref}'")
    with tempfile.TemporaryDirectory(prefix="cryptogrep-") as directory:
        checkout = clone(remote.clone_url, remote.ref, Path(directory))
        yield GitOrigin(remote.web_url, checkout.commit, checkout.root, remote.host)
