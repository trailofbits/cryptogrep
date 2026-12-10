from pathlib import Path

import pytest

from cryptogrep.model import Location, SourceFile
from cryptogrep.remote import GitOrigin, Host

SHA = "27282b6b0b5d6b8e1df1e2d3a1ad19ec5fc3cb30"
ROOT = Path("/tmp/checkout")


def origin(host: Host, web_url: str) -> GitOrigin:
    return GitOrigin(web_url, SHA, ROOT, host)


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
    assert origin(host, web_url).uri(ROOT / "cmd/age/age.go", 12, 14) == expected


@pytest.mark.parametrize(
    ("host", "fragment"),
    [
        (Host.GITHUB, "#L7-L7"),
        (Host.GITLAB, "#L7-7"),
        (Host.BITBUCKET, "#lines-7:7"),
        (Host.FORGEJO, "#L7-L7"),
    ],
)
def test_single_line_uri_repeats_the_line(host: Host, fragment: str) -> None:
    uri = origin(host, "https://example.org/o/r").uri(ROOT / "a.go", 7, 7)
    assert uri.endswith(f"/a.go{fragment}")


def test_uri_quotes_each_path_segment() -> None:
    path = ROOT / "my dir" / "a#b%c+d" / "pärm.go"
    uri = origin(Host.GITHUB, "https://github.com/o/r").uri(path, 1, 2)
    assert uri == (
        f"https://github.com/o/r/blob/{SHA}/my%20dir/a%23b%25c%2Bd/p%C3%A4rm.go#L1-L2"
    )


@pytest.mark.parametrize("path", [Path("/elsewhere/a.go"), ROOT])
def test_uri_rejects_paths_outside_the_checkout(path: Path) -> None:
    with pytest.raises(ValueError):
        origin(Host.GITHUB, "https://github.com/o/r").uri(path, 1, 1)


def test_location_uri_comes_from_the_git_origin() -> None:
    file = SourceFile(ROOT / "main.go", origin(Host.GITHUB, "https://github.com/o/r"))
    location = Location(file, 3, 1, 4, 2)
    assert str(location) == f"https://github.com/o/r/blob/{SHA}/main.go#L3-L4"
    assert hash(location) == hash(Location(file, 3, 1, 4, 2))


def test_origin_rejects_a_commit_that_is_not_a_full_sha() -> None:
    with pytest.raises(ValueError):
        GitOrigin("https://github.com/o/r", "27282b6", ROOT, Host.GITHUB)


def test_origin_rejects_a_relative_root() -> None:
    with pytest.raises(ValueError):
        GitOrigin("https://github.com/o/r", SHA, Path("checkout"), Host.GITHUB)
