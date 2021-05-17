from setuptools import setup, find_packages
from pathlib import Path


def get_root_dir():
    return Path(__file__) / "src" / "cryptogrep"


def get_package_data(data_dir: Path):
    package_data = []
    for path in data_dir.rglob("*"):
        if path.is_file():
            package_data.append(str(path))
    return package_data


packages = [
    "cryptogrep"
]


install_requires = [
    "click-help-colors",
    "click",
    "colorama",
    "loguru",
    "toml",
    "tree-sitter",
]


package_data = {
    "cryptogrep": (
        get_package_data(get_root_dir() / "data") +
        get_package_data(get_root_dir() / "tree_sitter")
    )
}


entry_points = """
    [console_scripts]
    cryptogrep=cryptogrep.__main__:cli
"""


setup(
    name="cryptogrep",
    version="0.1",
    description="Search for crypto API use in source code",
    author="Fredrik Dahlgren",
    author_email="fredrik.dahlgren@trailofbits.com",
    packages=["cryptogrep"],
    package_dir={"cryptogrep": "src/cryptogrep"},
    package_data = package_data,
    include_package_data=True,
    install_requires=install_requires,
    entry_points=entry_points,
    scripts=["src/cli.py"],
)
