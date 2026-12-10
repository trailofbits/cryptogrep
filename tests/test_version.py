from importlib.metadata import version

import cryptogrep


def test_version_matches_package_metadata():
    assert cryptogrep.__version__ == version("cryptogrep")
