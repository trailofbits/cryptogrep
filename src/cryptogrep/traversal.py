"""Directory traversal shared by the scanner and catalog builds."""

import fnmatch
import os
import stat
import sys
from collections.abc import Callable, Iterator
from pathlib import Path


def prune_junctions(
    directory: str,
    dirnames: list[str],
    on_error: Callable[[Path, OSError], None] | None = None,
) -> None:
    """Keep os.walk from entering Windows junctions, including loops."""
    if sys.platform != "win32":
        return

    # os.walk skips directory symlinks, but can follow a junction. Only
    # inspect children so that an explicitly named root is still usable.
    kept = []
    for name in dirnames:
        child = Path(directory, name)
        try:
            tag = os.lstat(child).st_reparse_tag
        except OSError as error:
            if on_error is not None:
                on_error(child, error)
            continue
        if tag != stat.IO_REPARSE_TAG_MOUNT_POINT:
            kept.append(name)
    dirnames[:] = kept


def matching_files(root: Path, pattern: str) -> Iterator[Path]:
    """Find files by name below a build root, skipping unreadable directories."""
    for directory, dirnames, filenames in os.walk(root):
        prune_junctions(directory, dirnames)
        for name in fnmatch.filter(filenames, pattern):
            yield Path(directory, name)
