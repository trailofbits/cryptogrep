"""
Preprocesses each header INCLUDE_DIR/SUBDIR/*.h on its own and writes to
OUT/SUBDIR/<name>.h only what that header itself declares, defines and
includes, with every macro it uses expanded:

    flatten_headers.py INCLUDE_DIR SUBDIR STUBS OUT [OPTIONS] -- CPPFLAGS...

SUBDIR may be `.`. Options: `--skip GLOB` leaves out the headers whose
names match GLOB (configuration headers that stop with `#error` when
included on their own), `--only NAME` flattens only the named headers;
both may be repeated.

The headers are run through `cc -E -undef -nostdinc -dD -dI`, finding
system headers in STUBS, so that the output does not depend on the
platform. Lines that come from other headers (according to the line
markers) are dropped, so each declaration stays in the header that
declares it, and `#include` and `#define` lines are kept, so that `build`
sees the includes and macros. Exits with an error naming the header if the
preprocessor fails.
"""

from __future__ import annotations

import argparse
import fnmatch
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
    if "--" not in arguments:
        sys.exit(__doc__)
    split = arguments.index("--")
    parser = argparse.ArgumentParser(usage=__doc__)
    for name in ("include", "subdir", "stubs", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--skip", action="append", default=[])
    parser.add_argument("--only", action="append", default=[])
    options = parser.parse_args(arguments[:split])
    flags = arguments[split + 1 :]
    (options.out / options.subdir).mkdir(parents=True, exist_ok=True)
    for header in sorted((options.include / options.subdir).glob("*.h")):
        if any(fnmatch.fnmatchcase(header.name, glob) for glob in options.skip):
            continue
        if options.only and header.name not in options.only:
            continue
        text = flatten(header, options.stubs, options.include, flags)
        (options.out / options.subdir / header.name).write_text(text)


if __name__ == "__main__":
    main(sys.argv[1:])
