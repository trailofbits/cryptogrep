"""Filesystem operations that need a privilege or a controlled failure."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest


def symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip("Creating symlinks requires a Windows privilege")
        raise


def deny_listing(monkeypatch: pytest.MonkeyPatch, *directories: Path) -> None:
    scandir = os.scandir

    def listing(path: str) -> Iterator[os.DirEntry[str]]:
        if Path(path) in directories:
            raise PermissionError(13, "Permission denied", str(path))
        return scandir(path)

    monkeypatch.setattr(os, "scandir", listing)


def deny_read(monkeypatch: pytest.MonkeyPatch, denied: Path) -> None:
    read_bytes = Path.read_bytes

    def read(path: Path) -> bytes:
        if path == denied:
            raise PermissionError(13, "Permission denied", str(path))
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", read)
