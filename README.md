# Cryptogrep

[![CI](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml/badge.svg)](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml)

Find and audit use of cryptographic APIs in your code base, without building it.

## Overview

Cryptogrep parses your code with tree-sitter and resolves each function call
through the file's imports or includes. It then looks the call up in catalogs
of known cryptographic libraries. It comes with catalogs for:

| Language | Libraries |
|---|---|
| C/C++ | Botan, GnuTLS, libgcrypt, libsodium, libtomcrypt, mbedtls, Monocypher, NaCl, Nettle, OpenSSL, Sweet B, tweetnacl, Windows Crypto API |
| Go | `crypto` (standard library), Tink |

Matching is exact: a call is reported only if its name, resolved through the
file's imports, is listed in a catalog. In C and C++, local includes
(`#include "..."`) are followed relative to the including file, so a call
counts if the header that declares it is included directly or through local
headers. System includes (`#include <...>`) are not followed.

Adding libraries and languages is easy (see below).

## Installing

Cryptogrep needs Python 3.11 or later.

```
uv tool install git+https://github.com/trailofbits/cryptogrep
# or
pipx install git+https://github.com/trailofbits/cryptogrep
```

Language grammars are downloaded the first time each language is scanned.

## Scanning a code base

All scanning commands take the files, directories or remote Git repositories
to scan as arguments (see [Remote repositories](#remote-repositories)), and
scan the current directory by default. Use `-l LANGUAGE` (repeatable) to
restrict languages. Run any command with `--help` for all options.

- `cryptogrep report libraries` lists the libraries used and the API types
  (algorithms, protocols) used from each. API types considered deprecated,
  such as MD5 and SHA-1, are highlighted.
- `cryptogrep report hotspots` lists, for each API type, the files that use it
  the most.
- `cryptogrep report api-type -t 'asymmetric/*'` lists every use of the API
  types matching a pattern, as `relative/path#L12-L14`. The pattern matches
  from the right, like Python's `PurePath.match`.
- `cryptogrep scan` prints all findings as JSON for further processing. Each
  finding has a `uri` that names the file and lines, such as
  `file:///src/main.go#L3-L3` or, for a remote repository, a permalink at
  the scanned commit, the matched `text`, and the `library`, `module` and
  `api_type`.

Other options:

- `--exclude PATTERN` (repeatable) skips files and directories matching a
  gitignore-like pattern, relative to each scanned directory. A pattern
  without a slash matches at any depth, so `--exclude vendor` skips every
  `vendor` directory. Excluded directories are never entered.
- `--ignore-api-types REGEX` drops API types matching a regular expression,
  e.g. `--ignore-api-types 'library|generic'`.
- `--catalog PATH` adds a directory of catalogs (see below).

Symlinked directories are not followed. If a file or directory cannot be
read, cryptogrep logs a warning, scans everything else, and exits with
status 1.

### Remote repositories

Instead of a local path, pass a repository on github.com, gitlab.com,
bitbucket.org or codeberg.org, optionally followed by `@` and a branch, tag
or commit (the default branch otherwise):

```
cryptogrep scan https://github.com/FiloSottile/age@27282b6
cryptogrep report libraries git@gitlab.com:group/subgroup/repo.git@v1.2.0
```

A repository is written `https://HOST/OWNER/REPO`,
`ssh://[USER@]HOST[:PORT]/OWNER/REPO` or `USER@HOST:OWNER/REPO`, where
`REPO` may end in `.git` and GitLab repositories may be in subgroups. Local
and remote paths can be mixed in one command.

Each repository is cloned with `git`, which must be installed, into a
temporary directory that is removed when the scan ends. Only the commit to
scan is fetched, without history. A server cannot fetch an abbreviated
commit ID on its own, so for one (like `@27282b6`) the whole repository is
fetched instead, which can take long for a large repository. There is no
size limit. Files from a remote repository are never cached. Their `uri` in
`scan` output is a permalink to the lines at the scanned commit, such as
`https://github.com/FiloSottile/age/blob/27282b6f4feedd127d810e21e119d1ca61fcbadb/x25519.go#L190-L190`,
and the reports show paths relative to the repository root.

git runs without prompting. A private repository can be cloned over SSH
with a key from your SSH agent, or over https with a credential helper;
credentials in the URL are not accepted. An SSH host whose key is not yet
known fails; connect to it once with `ssh` first. Symlinks in the
repository are checked out as plain files containing the link target, so
they are not followed. Git LFS files are not downloaded and submodules are
not fetched, so neither is scanned.

An unsupported host or a malformed repository is reported before anything
is cloned, with exit status 2. If a repository cannot be cloned, for
example because it or the ref does not exist, cryptogrep stops with
`cannot clone '<url>'` and exit status 1; run `git clone` on the URL to see
why. If git is missing, it stops with `failed to run git` and exit status 1.

### The cache

Results are cached per file in `./cryptogrep.db`. A file is parsed again when
it changes, when a header it includes changes or appears, or when cryptogrep
itself changes. Catalogs are not part of the cache, so catalog edits and
`--ignore-api-types` take effect immediately. Use `--cache-path PATH` (`-c`)
to move the cache, or `--no-cache` to disable it. Several scans can use one
cache at the same time. If the cache cannot be used when it is opened or
during a scan, for example because another program keeps it busy, cryptogrep
logs a warning and carries on without it. If cryptogrep says the file does not
seem to be a cryptogrep cache, delete it or pass `--no-cache`.

## Adding libraries

A catalog is a TOML file that lists a library's symbols by module (Go import
path or C/C++ header), with a list of API types for each:

```toml
library = "Example"
version = 2

[modules."example.com/crypto/aead"]
paths = ["example.com/crypto/aead", "example.com/crypto/v2/aead"]  # optional

[modules."example.com/crypto/aead".symbols]
"NewAESGCM" = ["algorithm/symmetric/block-cipher/AES"]
"Open" = ["library/Example"]
```

`paths` lists the import paths or header names under which the module can be
imported, if there are several (for example, a library's v1 and v2 import
paths, or an umbrella header that includes the module's header). C++ symbols
are listed by their full qualified name, e.g. `Botan::HashFunction::create`.

`cryptogrep build` generates a first version from the library's source code.
It lists the library's exported Go functions, or the functions declared in
its C/C++ headers, and classifies each using generic keyword lists. Functions
that match no keyword get the API type `library/<name>`:

```
cryptogrep build -l go -n Example path/to/library \
    --library-prefix example.com/crypto > example.toml
```

For Go, `--library-prefix` is the module path, which is joined to each
package directory with a slash. Code the go tool ignores (`testdata` and
`vendor` directories, and files and directories whose names start with `_` or
`.`) and `internal` packages are skipped. For
C/C++, the module is the header's path after an `include/` directory, or its
path relative to the library root.

Then review the result:

- C++ functions are recorded without their namespace or class, and methods
  are left out. Qualify the names by hand (`Lib::sha256_digest`, not
  `sha256_digest`) and add the methods you need.
- A library used through an umbrella header (such as `<sodium.h>`) needs
  `paths` on each module that lists the umbrella header, since the built
  catalog only names the header that declares each function.

To use a catalog without changing cryptogrep, put it
in `<dir>/<language>/` (`<dir>/go/example.toml`) and pass `--catalog <dir>`.
To ship it with cryptogrep, add it to `src/cryptogrep/catalogs/<language>/`,
with fixtures (see [`doc/developing.md`](doc/developing.md)).

## Supported languages

C/C++ and Go. See [`doc/developing.md`](doc/developing.md) for how to add a
language.

## Troubleshooting

Cryptogrep logs its progress to stderr. Set `LOG_LEVEL` to `TRACE`, `DEBUG`,
`INFO` (the default), `WARNING` or `ERROR` to see more or less, e.g.
`LOG_LEVEL=DEBUG cryptogrep scan`. At `DEBUG`, cryptogrep also logs each
excluded path.
