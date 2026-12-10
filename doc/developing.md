# Development

Read [`AGENTS.md`](../AGENTS.md) first. Its rules apply to everyone working
on cryptogrep, not only to AI agents.

## Setup

Install [uv](https://docs.astral.sh/uv/), then from the repository root:

```
uv sync
uv run prek install
uv run pytest
```

The project uses uv for environments and locking, ruff for linting and
formatting, ty for type checking, and prek for git hooks. All of them are dev
dependencies locked in `uv.lock`.

`uv run prek install` installs a git hook that runs the checks configured in
`prek.toml` on each commit: ruff (lint and format), ty, and TOML, YAML and
whitespace checks. To run them by hand:

```
uv run prek run --all-files   # everything
uv run ruff check --fix       # lint
uv run ruff format            # format
uv run ty check               # types
```

CI runs `prek run --all-files` and `pytest` on Linux and macOS with Python
3.11 and 3.13. pytest treats warnings as errors.

`tests/test_report_golden.py` checks that the reports render exactly as
cryptogrep 0.2's did, by running 0.2's report code from git history
(commit `2ff9205`). It needs a clone with full history.

## How it works

1. `Scanner` (`scanner.py`) walks the paths to scan and picks a language
   plugin by file extension. It owns path handling: each file becomes a
   `SourceFile`, with an absolute, normalised (not symlink-resolved) path and
   an `Origin` that turns locations into URIs.
2. The plugin (`languages/<name>/`) parses the file with tree-sitter and
   returns a `FileScan`: the file's `UsageSite`s, and the SHA-256 of every
   file it read to find them (the file itself and, say, included headers),
   with `None` for paths it looked up but could not read. Each site has a
   `Location` in the scanned file, its source text, and a target `Symbol`: a
   name, such as `New`, plus the modules that may export it, such as
   `{"crypto/sha512"}`.
3. `Catalog.lookup` (`catalog.py`) matches each site's symbol against the
   catalogs in `catalogs/<language>/` and the scanner turns each hit into a
   `Finding`.
4. `Cache` (`cache.py`) stores each file's usage sites in SQLite. An entry is
   valid while the plugin's fingerprint (its code, queries and configuration,
   the core modules that build sites, and the tree-sitter and grammar
   versions) is unchanged and the file and each dependency still have the
   digest the plugin read. Locations are stored without their file, and
   rebuilt with the `SourceFile` being scanned. Each distinct module set is
   stored once per entry. The cache uses write-ahead logging and commits
   each entry as it is written, so several scans can share it. A cache that
   fails, when it is opened or later, is logged and dropped rather than
   failing the scan; only a file that is not a cryptogrep cache is an error.
5. Remote repositories (`remote.py`): the CLI tells them from paths with
   `is_remote` and parses them with `parse_remote` into a `Remote` (clone
   URL, web URL, host, ref). `check_out` clones one into a temporary
   directory with `clone` and yields a `GitOrigin`, whose URIs are
   permalinks in the host's format; the CLI scans the checkout as a
   `ScanRoot(origin.root, origin)`. The scanner never caches files whose
   origin is not local: cache entries are keyed by absolute path, and a
   checkout's path is new each time. `clone` fetches the ref at depth 1
   into a bare repository and checks the commit out next to it. git runs
   without a shell and without prompts (`GIT_TERMINAL_PROMPT=0`, ssh in
   batch mode), with `core.symlinks=false` so that an untrusted repository
   cannot point the scan outside the checkout, and with
   `GIT_LFS_SKIP_SMUDGE=1`; submodules are not fetched. An abbreviated
   commit falls back to fetching every branch and tag with full history.
   Not handled yet: a server that refuses to fetch a full commit ID at
   depth 1 (all four supported hosts allow it) gets no fallback, and the
   abbreviated-commit fallback fetches every blob rather than making a
   partial clone (`--filter=blob:none`). Tests clone local repositories
   only, redirecting `https://github.com/` with git's `url.insteadOf`.
6. `scan` prints findings as JSON. The reports (`report.py`) render them as
   tables. `build` (`build.py`) asks a plugin for a library's definitions and
   classifies them with the keyword lists in `data/keywords.toml`.

## Adding a library

1. Generate a catalog with `cryptogrep build` and review it.
2. Save it as `src/cryptogrep/catalogs/<language>/<library>.toml`.
3. Add a fixture under `tests/fixtures/<language>/` that calls a few of the
   library's functions. End each line that should match with
   `// expect: <api type>, ...`. Lines without an annotation must not
   match.
4. Run `uv run pytest tests/test_fixtures.py`.

## Adding a language

1. Check that `tree-sitter-language-pack` has a grammar for it:
   `uv run python -c "import tree_sitter_language_pack as p; print(p.has_language('python'))"`.
2. Create `src/cryptogrep/languages/<name>/` with:
   - `language.toml`: `name` (the package name), `grammar`, `extensions` and
     optionally `library_excludes`, exclude patterns for paths that `build`
     skips because they are not part of a library's API.
   - `queries.scm`: tree-sitter queries. By convention, `@import.*` captures
     imports, `@call.*` or `@use.*` captures uses and `@def.name` captures
     definitions.
   - `__init__.py`: `class Plugin(LanguagePlugin)` implementing
     `scan_file(file: SourceFile) -> FileScan`. It reads `file.path`, turns
     import captures into a map from local names to module paths, and turns
     each use into a `UsageSite` whose target is a `Symbol`, located with
     `Location.from_node(file, data, node)`. It never rewrites the path. It
     records the digest (`self.digest(data)`) of every file it reads in the
     `FileScan`. A plugin that keeps state between files, e.g. the
     includes of headers it has read, clears it in `start_scan()`, which the
     scanner calls at the start of each scan.
     Implement `definitions(path, root)` to support `build`.
3. Add catalogs under `src/cryptogrep/catalogs/<name>/` and fixtures under
   `tests/fixtures/<name>/`.

Language knowledge belongs in the plugin and library knowledge in the
catalogs; the core knows about neither. The Go plugin
(`languages/go/__init__.py`) is the simplest example. The C/C++ plugin shows
include resolution and file dependencies.
