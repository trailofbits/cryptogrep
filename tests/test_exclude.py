import warnings

import pytest

from cryptogrep.exclude import Excludes


@pytest.mark.parametrize(
    "pattern, path, is_dir, excluded",
    [
        # Without a slash, a pattern matches a name at any depth.
        ("testdata", "testdata", True, True),
        ("testdata", "a/b/testdata", True, True),
        ("testdata", "a/testdata.go", False, False),
        ("*_test.go", "main_test.go", False, True),
        ("*_test.go", "pkg/sub/main_test.go", False, True),
        ("*_test.go", "pkg/main.go", False, False),
        ("?.go", "pkg/a.go", False, True),
        ("[ab].go", "pkg/b.go", False, True),
        ("[!ab].go", "pkg/b.go", False, False),
        # A `]` right after `[` or `[!` is a literal member of the class.
        ("[!]]x", "ax", False, True),
        ("[!]]x", "]x", False, False),
        ("[]a]x", "]x", False, True),
        # A character class never matches a path separator, even if `/` is
        # one of its members.
        ("a[/]b", "a/b", False, False),
        # `\x` is a literal `x`, not the special character `x`.
        (r"\*.go", "*.go", False, True),
        (r"\*.go", "a.go", False, False),
        # With a slash, a pattern is anchored to the root.
        ("vendor/legacy", "vendor/legacy", True, True),
        ("vendor/legacy", "x/vendor/legacy", True, False),
        ("/vendor", "vendor", True, True),
        ("/vendor", "x/vendor", True, False),
        ("vendor/*.go", "vendor/a.go", False, True),
        ("vendor/*.go", "vendor/x/a.go", False, False),
        # `**` matches any number of directories.
        ("**/gen", "gen", True, True),
        ("**/gen", "a/b/gen", True, True),
        ("a/**/z.go", "a/z.go", False, True),
        ("a/**/z.go", "a/b/c/z.go", False, True),
        ("a/**", "a/b/c.go", False, True),
        ("a/**", "a", True, False),
        # A trailing slash matches directories only.
        ("build/", "build", True, True),
        ("build/", "x/build", True, True),
        ("build/", "build", False, False),
        # Regular expression characters are literal.
        ("a+b.go", "a+b.go", False, True),
        ("a+b.go", "aab.go", False, False),
    ],
)
def test_excludes(pattern: str, path: str, is_dir: bool, excluded: bool) -> None:
    assert Excludes([pattern]).match(path, is_dir) == excluded


def test_any_pattern_excludes() -> None:
    excludes = Excludes(["vendor", "*_test.go"])
    assert excludes.match("vendor", True)
    assert excludes.match("a_test.go", False)
    assert not excludes.match("a.go", False)


def test_no_patterns_exclude_nothing() -> None:
    assert not Excludes([]).match("a.go", False)


@pytest.mark.parametrize(
    "pattern, path, matches",
    [
        ("[[]x", "[x", True),
        ("[[]x", "ax", False),
    ],
)
def test_character_class_with_bracket_does_not_warn(
    pattern: str, path: str, matches: bool
) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert Excludes([pattern]).match(path, False) == matches
