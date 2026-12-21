"""Absolute paths for synthetic source files. No files are created."""

from pathlib import Path

ANCHOR = Path(Path.cwd().anchor)
SRC = ANCHOR / "src"
SRC_URI = SRC.as_uri()
CHECKOUT = ANCHOR / "tmp" / "checkout"
