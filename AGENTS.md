# AGENTS.md

Instructions for AI coding agents (and humans) working on cryptogrep.

## No legacy support

**This is the most important rule in this repository.**

Never write code, configuration or documentation whose purpose is to keep an
older version of cryptogrep working. A breaking change never requires support
for the previous behavior. Change things directly instead.

This rules out, among other things:

- Deprecated aliases, shims, fallbacks or compatibility flags, e.g. keeping an
  old CLI option name next to a new one, or accepting an old spelling of a
  value.
- Reading or converting old formats at runtime: old catalog versions, old
  cache databases, old output schemas. When a format changes, change the
  format and regenerate or discard the data. Do not add migration code. An
  outdated cache file can simply be deleted.
- Version checks or branches for older cryptogrep versions.
- Keeping old code around "for reference", in a `legacy/` directory or as
  commented-out code. Delete it; git history is the reference.
- Choosing a name, default or behavior because an older version used it.
  Choose what is right for the tool as it is now.
- "Changes from version X" or migration guides in the README. Describe the
  tool as it is.

Scope: this rule is about cryptogrep's own interfaces (CLI, catalog format,
cache, output, Python API). Detecting several versions of a *library that
cryptogrep scans for* (for example both Tink v1 and v2 import paths) is
detection coverage, not legacy support, and is fine.

If a task seems to require compatibility code, stop and ask instead.

## User interface

Keep the terminal interface looking the way it does unless there is an
explicit reason to change it: colored help (`click-help-colors`, yellow
headings and blue options), log lines on stderr in loguru's format with level
icons and colors at the level set by `LOG_LEVEL` (default `INFO`), the report
tables and their colors, and JSON indented with four spaces. This is a product
requirement, not legacy support. When a change to the interface is needed,
say why in the commit message.

All new or changed user-visible text (help, log messages, warnings, errors,
summaries, report output) must be approved by the user before it is
committed; approved wording is recorded in .claude/plans/ui-strings.md
(local). Paths in user-visible text are quoted with single quotes.

## README

The README holds only high-level information: how to install and run the
tool; what is covered for each language (the libraries, and briefly which
language constructs are and are not supported); how to write policies and
what the included policies check; and an overview of how to add support for
another library. Formats, internals and other details belong in `doc/`.

Write the README and the docs in simple language, without invented
terminology: put the point first, use short sections and lists, and give
one concrete example instead of a long explanation.

## Tooling

The project uses uv, ruff, ty and prek. All are dev dependencies locked in
`uv.lock`.

```
uv sync                       # create or update the environment
uv run prek install           # install the git hooks (once per clone)
uv run pytest                 # tests
uv run prek run --all-files   # all checks: ruff, ty, TOML, YAML, whitespace
uv run ruff check --fix       # lint
uv run ruff format            # format
uv run ty check               # type check
```

Before considering any change done, `uv run pytest` and
`uv run prek run --all-files` must both pass. Do not add `# ty: ignore` or
`# noqa` comments to make checks pass unless there is no correct fix, and
explain why in a comment when you do.

## Conventions

- Python ≥ 3.11. Annotate all functions; ty checks `src/` and `tests/`.
- Language-specific knowledge belongs in the language plugin
  (`src/cryptogrep/languages/<name>/`), library knowledge in catalogs
  (`src/cryptogrep/catalogs/<language>/`). The core should not know about
  any specific language or library.
- Catalogs and classification files hold everything that is known before a
  scan. Do not derive at scan time what could have been written in them.
  When a classification lacks a fact that follows from the library itself,
  fix the classification and add a check that catches the gap; do not fill
  it in at run time. Example: some `RSASSA-PKCS1` classifications lacked
  `"primitive": "signature"`; the fix is to add it to those classifications,
  not to derive the primitive from the algorithm when a policy is checked.
  Only facts that depend on the scanned code, such as argument values and
  receiver types, are worked out during the scan.
  Facts of an algorithm, curve or group are read from the algorithm
  registry; facts of a use (its primitive, operation and algorithm) are
  written in the classification.
- Matching is exact: a usage site either names a catalog symbol under one of
  its candidate modules or it does not. Do not add fuzzy or heuristic
  matching.
- Every usage site has a `Location`: a `SourceFile` (path and `Origin`) plus
  start and end lines and columns, so every finding can be inspected later.
  `str(location)` is its URI, which names lines only and is built by the
  file's origin: `file:///path/to/file#L12-L14` for local files, and a
  permalink at the scanned commit for files from a remote Git repository.
  JSON output identifies a location by this URI alone; text reports show
  `relative/path#L12-L14`. A single line is `#L12` in both (each host's
  single-line form in permalinks). Columns are never shown to users.
- Every usage site targets a `Symbol`: a name relative to its module plus
  the modules that may export it. Do not add other kinds of targets.
- Method calls (planned) are resolved by the language plugin: it tracks the
  receiver's type, consulting the catalogs' type information (for example
  return types), and emits a plain symbol such as `Block.Encrypt` in
  `crypto/cipher`. When plugins read catalogs, their output depends on
  catalog contents, so any cache of plugin output must include a fingerprint
  of the catalog files in its key.
- Write tests first. New language or library support needs fixtures under
  `tests/fixtures/<language>/` with
  `// expect: <algorithm> | <type> | <operation> | <bits>` annotations.
