import os
import subprocess
from pathlib import Path

COMMON = Path(__file__).parent.parent / "scripts" / "catalogs" / "common.sh"


def git(repository: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-C", str(repository), *arguments], check=True, capture_output=True
    )


def repository(src: Path) -> Path:
    path = src / "lib"
    path.mkdir()
    git(path, "init", "-q")
    return path


def commit(repository: Path, *tags: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    git(repository, *identity, "commit", "-q", "--allow-empty", "-m", "commit")
    for tag in tags:
        git(repository, "tag", tag)


def checkout(src: Path, tag: str) -> subprocess.CompletedProcess[str]:
    """Runs common.sh's `checkout` of the clone `src/lib` at `tag`."""
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout unused {tag} lib\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


def test_checkout_accepts_any_tag_of_the_commit(tmp_path: Path) -> None:
    # Monorepos tag several modules on one commit.
    commit(repository(tmp_path), "a/v1.0.0", "b/v2.0.0")
    for tag in ("a/v1.0.0", "b/v2.0.0"):
        result = checkout(tmp_path, tag)
        assert result.returncode == 0, result.stderr


def test_checkout_rejects_another_commit(tmp_path: Path) -> None:
    lib = repository(tmp_path)
    commit(lib, "v1")
    commit(lib, "v2")
    assert checkout(tmp_path, "v2").returncode == 0
    assert checkout(tmp_path, "v1").returncode != 0
