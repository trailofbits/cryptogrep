"""
Preprocesses each header INCLUDE_DIR/SUBDIR/*.h on its own and writes to
OUT/SUBDIR/<name>.h only what that header itself declares, defines and
includes, with every macro it uses expanded:

    flatten_headers.py INCLUDE_DIR SUBDIR STUBS OUT -- CPPFLAGS...

The headers are run through `cc -E -undef -nostdinc -dD -dI`, finding
system headers in STUBS, so that the output does not depend on the
platform. Lines that come from other headers (according to the line
markers) are dropped, so each declaration stays in the header that
declares it, and `#include` and `#define` lines are kept, so that `build`
sees the includes and macros. Exits with an error naming the header if the
preprocessor fails.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

LINE_MARKER = re.compile(r'# \d+ "((?:[^"\\]|\\.)*)"')
# clang marks the includes that -dI keeps; gcc does not.
DI_COMMENT = " /* clang -E -dI */"


def flatten(header: Path, stubs: Path, include: Path, flags: list[str]) -> str:
    command = ["cc", "-E", "-undef", "-nostdinc", "-dD", "-dI"]
    command += ["-I", str(stubs), "-I", str(include), *flags, str(header)]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"'{header}': the preprocessor failed:\n{result.stderr}")
    lines: list[str] = []
    own = False
    for line in result.stdout.splitlines():
        if marker := LINE_MARKER.match(line):
            own = Path(marker.group(1)).resolve() == header.resolve()
        elif own:
            # tree-sitter reads the line after a macro defined as nothing
            # but spaces as the macro's body.
            lines.append(line.removesuffix(DI_COMMENT).rstrip())
    return "\n".join(lines) + "\n"


def main(arguments: list[str]) -> None:
    if len(arguments) < 4 or (len(arguments) > 4 and arguments[4] != "--"):
        sys.exit(__doc__)
    include, subdir, stubs, out = (Path(a) for a in arguments[:4])
    flags = arguments[5:]
    (out / subdir).mkdir(parents=True, exist_ok=True)
    for header in sorted((include / subdir).glob("*.h")):
        text = flatten(header, stubs, include, flags)
        (out / subdir / header.name).write_text(text)


if __name__ == "__main__":
    main(sys.argv[1:])
