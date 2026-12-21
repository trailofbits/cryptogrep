"""Remote Git repositories: their origins, how they are named and cloned."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
from collections.abc import Generator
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
    """git could not clone a repository. `stderr` is what git printed."""

    def __init__(self, url: str, stderr: str) -> None:
        super().__init__(url, stderr)
        self.url = url
        self.stderr = stderr


@dataclass(frozen=True)
class Checkout:
    """A checked out commit: its files are under `root`."""

    root: Path
    commit: str


def clone(url: str, ref: str | None, directory: Path) -> Checkout:
    """
    Checks out `ref` (default: the remote's HEAD) of the repository at `url`
    into `directory`, which must not exist or be empty, e.g. a new
    temporary directory; anything else is a ValueError. Only that
    commit is fetched, without history. An abbreviated commit ID cannot be
    fetched on its own, so for one the whole repository is fetched instead.
    `url` is anything git accepts, including `file://` URLs and paths.

    The files are checked out to `directory/checkout`, which has no `.git`;
    the repository is in `directory/git`. Symlinks are checked out as plain
    files that contain the link's target. git never prompts: a repository
    that needs credentials, or an ssh host whose key is unknown, fails
    unless a credential helper or ssh agent answers. The user's ssh command
    (`GIT_SSH_COMMAND`, `core.sshCommand` or `GIT_SSH`) is kept; only
    OpenSSH is told not to prompt, so another client, such as plink, may
    still prompt. Git LFS files stay
    pointer files and submodules are not fetched. Raises `GitNotFoundError` if git
    is not installed and `CloneError` if git fails.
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

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                # Symlinks are checked out as plain files holding the link's
                # target, so that the repository cannot point the scan at
                # files outside the checkout.
                ["git", "-c", "core.symlinks=false", "--git-dir", str(git_dir), *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                env=environment,
            )
        except FileNotFoundError as e:
            raise GitNotFoundError() from e

    def check(result: subprocess.CompletedProcess[str]) -> str:
        if result.returncode != 0:
            raise CloneError(url, result.stderr.strip())
        return result.stdout.strip()

    def check_config(name: str) -> str:
        # The new repository has no configuration of its own, so this is the
        # user's and the system's.
        result = run("config", "--get", name)
        return result.stdout.strip() if result.returncode == 0 else ""

    check(run("init", "--quiet", "--bare", str(git_dir)))
    ssh = environment.get("GIT_SSH_COMMAND") or check_config("core.sshCommand")
    if not ssh and environment.get("GIT_SSH"):
        ssh = shlex.quote(environment["GIT_SSH"])
    ssh = ssh or "ssh"
    if _is_openssh(ssh):
        environment["GIT_SSH_COMMAND"] = f"{ssh} -o BatchMode=yes"
    # `--` keeps git from reading the URL or ref as an option.
    fetched = run("fetch", "--quiet", "--depth", "1", "--", url, ref or "HEAD")
    if fetched.returncode == 0:
        revision = "FETCH_HEAD^{commit}"
    elif ref is not None and ABBREVIATED_COMMIT.fullmatch(ref):
        logger.info(f"cannot fetch '{ref}' alone; fetching the whole repository")
        check(
            run(
                "fetch",
                "--quiet",
                "--",
                url,
                "+refs/heads/*:refs/heads/*",
                "+refs/tags/*:refs/tags/*",
            )
        )
        revision = f"{ref}^{{commit}}"
    else:
        raise CloneError(url, fetched.stderr.strip())
    resolved = run("rev-parse", "--verify", "--quiet", "--end-of-options", revision)
    if resolved.returncode != 0:
        # Most likely an abbreviated commit that is not in the repository:
        # the first fetch says so better than rev-parse.
        raise CloneError(url, fetched.stderr.strip())
    commit = resolved.stdout.strip()
    check(
        run(
            "--work-tree",
            str(root),
            "checkout",
            "--quiet",
            "--force",
            commit,
            "--",
            ".",
        )
    )
    return Checkout(root, commit)


def _is_openssh(command: str) -> bool:
    """
    Returns whether the ssh `command` runs OpenSSH, judging, like git, by
    the name of its program.
    """
    try:
        program = shlex.split(command)[0]
    except (ValueError, IndexError):
        return False
    return os.path.basename(program) in ("ssh", "ssh.exe")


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
