"""Remote Git repositories: their origins, how they are named and cloned."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import quote

# A full commit ID: SHA-1, or SHA-256 in repositories that use it.
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class Host(Enum):
    """The kinds of Git hosting services, which format permalinks differently."""

    GITHUB = "github"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"
    # Forgejo and Gitea, e.g. Codeberg.
    FORGEJO = "forgejo"


@dataclass(frozen=True)
class GitOrigin:
    """
    Files checked out from a remote Git repository. `web_url` is the
    repository's page (`https://github.com/owner/repo`), `commit` the full ID
    of the checked out commit, and `root` the checkout's directory. URIs are
    permalinks to the file at that commit, with lines formatted as `host`
    expects, e.g. `https://github.com/owner/repo/blob/<commit>/a.go#L3-L4`.
    """

    web_url: str
    commit: str
    root: Path
    host: Host

    def __post_init__(self) -> None:
        if not COMMIT.fullmatch(self.commit):
            raise ValueError(f"{self.commit!r}: not a full commit ID")
        if not self.root.is_absolute():
            raise ValueError(f"'{self.root}': not an absolute path")

    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        """`path` must be a file under `root`; anything else is a ValueError."""
        parts = path.relative_to(self.root).parts
        if not parts:
            raise ValueError(f"'{path}' is the checkout itself, not a file in it")
        quoted = "/".join(quote(part, safe="") for part in parts)
        base, commit = self.web_url, self.commit
        match self.host:
            case Host.GITHUB:
                return f"{base}/blob/{commit}/{quoted}#L{start_line}-L{end_line}"
            case Host.GITLAB:
                return f"{base}/-/blob/{commit}/{quoted}#L{start_line}-{end_line}"
            case Host.BITBUCKET:
                return f"{base}/src/{commit}/{quoted}#lines-{start_line}:{end_line}"
            case Host.FORGEJO:
                return f"{base}/src/commit/{commit}/{quoted}#L{start_line}-L{end_line}"
