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

CI runs `prek run --all-files` on Linux with Python 3.15. It runs
`pytest -m "not slow" -ra` on Linux, macOS and Windows with Python 3.11
and 3.15. The ten catalog tests that run `sh` require POSIX. On Windows,
the three header tests run when `cc` supports the preprocessor flags used
by `flatten_headers.py`. The static recipe check and Python helpers run
on all three systems.

Run `uv run pytest` locally to include the timing tests. pytest treats
warnings as errors.

`tests/test_report_golden.py` checks redirected output against the four
files in `tests/snapshots/reports/` and checks the
[filter example](output.md#filters-and-exit-status) against the CLI.

## Windows checks

Use Windows x64, Git for Windows and a temporary directory on NTFS outside
any Git repository. Local scans do not require Git. Record the filesystem,
Python and shell versions with the results. Run the tests on Python 3.12,
3.13 and 3.14 as well when verifying the full range.

Run `uv run pytest -s tests/test_launchers.py` to see the shell versions.
The tests redirect a Go catalog with `>` in Command Prompt and PowerShell
7.4 or later. Windows PowerShell 5.1 normally writes UTF-16LE. The test
checks the byte order mark and that the scan fails, then runs the
[Command Prompt workaround](output.md#windows) from 5.1. Each UTF-8 catalog
must give one finding for `example.com/demo` and `Énorme`.

In a native console, check colored help, report tables and log levels with
both `cryptogrep` and `python -m cryptogrep`. Check the test results for
mixed-case extensions, junctions in all three searches, Git name conflicts
and non-ASCII SSH settings. Repeat the SSH tests with `$env:PYTHONUTF8 = '0'`
in a fresh PowerShell session.

### Ctrl-C during a fetch

Open two fresh PowerShell consoles. In the first, start a loopback listener
that accepts Git's connection and never replies. Note the port it prints.

```powershell
$server = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$server.Start()
$port = $server.LocalEndpoint.Port
$port
$client = $server.AcceptTcpClient()
```

In the second, from the repository root after `uv sync --locked`, enter
that port. The Git settings below apply only to this session. They rewrite
the URL to the listener and disallow HTTPS.

```powershell
$port = Read-Host 'Port'
$tempDir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid()))
$env:TEMP = $env:TMP = $env:TMPDIR = $tempDir.FullName
$env:GIT_CONFIG_NOSYSTEM = '1'
$env:GIT_CONFIG_GLOBAL = 'NUL'
$env:GIT_ALLOW_PROTOCOL = 'git'
$env:GIT_CONFIG_COUNT = '1'
$env:GIT_CONFIG_KEY_0 = "url.git://127.0.0.1:$port/.insteadOf"
$env:GIT_CONFIG_VALUE_0 = 'https://github.com/'
.\.venv\Scripts\cryptogrep.exe scan --no-cache https://github.com/o/r
```

In the first console, record the Git process ID before interrupting it.

```powershell
$connection = Get-NetTCPConnection -RemotePort $port -RemoteAddress 127.0.0.1 -State Established
$gitId = $connection.OwningProcess
Get-Process -Id $gitId
```

Press Ctrl-C in the second console. Expect a prompt return without a
traceback, `$LASTEXITCODE` of 1 when Python handles the interrupt, and no
entries from `Get-ChildItem -Force $tempDir`. In the first console, check
that `Get-Process -Id $gitId` can no longer find the process, then run
`$client.Dispose()` and `$server.Stop()`. Close both consoles. Forced
termination can leave temporary files behind.

## How it works

1. `Scanner` (`scanner.py`) walks the paths to scan and picks a language
   plugin by file extension. It owns path handling: each file becomes a
   `SourceFile`, with an absolute, normalised (not symlink-resolved) path and
   an `Origin` that turns locations into URIs.
   Scans and builds skip directory symlinks and Windows junctions found
   during traversal. This includes searches for Swift symbol graphs and
   TypeScript declarations under `--types-from`. You can still name a
   directory symlink or junction as the root.
2. The plugin (`languages/<name>/`) parses the file with tree-sitter and,
   given the language's catalog for its type information, returns a
   `FileScan`: the file's `UsageSite`s, and the SHA-256 of every
   file it read to find them (the file itself and, say, included headers),
   with `None` for paths it looked up but could not read. Each site has a
   `Location` in the scanned file, its source text, and a target `Symbol`: a
   name, such as `New`, plus the modules that may export it, such as
   `{"crypto/sha512"}`. The plugins [track types and values](#tracking-values-at-calls)
   as they read the file. They use the catalog's type information to
   resolve method calls and fields.
3. `Catalog.lookup` (`catalog.py`) matches each site's symbol against the
   catalogs in `catalogs/<language>/` and the scanner turns each hit into a
   `Finding`.
4. `Cache` (`cache.py`) stores each file's usage sites in SQLite. An entry is
   valid while the plugin's fingerprint (its code, queries and configuration,
   the core modules that build sites, and the tree-sitter and grammar
   versions) and the catalog's fingerprint (`Catalog.fingerprint`: the
   symbols, paths and type information plugins read, but not
   classification files) are unchanged and the file and each dependency still have the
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
   into a bare repository and checks the commit out next to it.
   Git can overwrite a file and still report success. Cryptogrep checks
   the file and directory names in the commit before scanning. For example,
   if A.go and a.go name the same file or compare equal in the scanner,
   the scan stops with exit code 1 and reports both names. On a system
   that keeps the names distinct, the scan includes both files.

   Git runs without a shell and without prompts
   (`GIT_TERMINAL_PROMPT=0`, an empty `GIT_ASKPASS`, which also disables
   `core.askPass` and `SSH_ASKPASS`,
   `GCM_INTERACTIVE=never`, and `-o BatchMode=yes` appended to the user's
   ssh command when that runs OpenSSH; other ssh clients may still
   prompt), with `core.symlinks=false` so that an untrusted repository
   cannot point the scan outside the checkout, and with
   `GIT_LFS_SKIP_SMUDGE=1`; submodules are not fetched. An abbreviated
   commit falls back to fetching every branch and tag with full history.

   Cryptogrep reads core.sshCommand as UTF-8 when GIT_SSH_COMMAND is
   unset. If it cannot decode the command, it stops before fetching.
   If the OpenSSH command sets BatchMode, its first value must be yes
   or true for SSH fetches. HTTPS and local fetches still work. Git diagnostics
   stay out of the error message because they can contain credentials.

   The CLI clones every remote, in an `ExitStack`, before scanning any of
   them, so all checkouts exist until the scan ends; a remote given again
   at the same ref is not cloned again, and a checkout of a commit already
   checked out is removed at once. On POSIX, `exiting_on_termination`
   turns SIGTERM and SIGHUP with default handlers into
   `SystemExit(128 + signum)` during a scan. This lets `subprocess.run`
   stop git and the CLI remove checkouts. On Windows, the CLI leaves
   Ctrl-C handling to Python and Click.
   Not handled yet: a server that refuses to fetch a full commit ID at
   depth 1 (all four supported hosts allow it) gets no fallback, and the
   abbreviated-commit fallback fetches every blob rather than making a
   partial clone (`--filter=blob:none`). Tests clone local repositories
   only, redirecting `https://github.com/` with git's `url.insteadOf`.
6. The catalog (`catalog.py`) loads each language's catalogs and then its
   classification files, validating them against the JSON Schemas in
   `data/` (`validate.py`) and checking them against the algorithm registry
   (`registry.py`, `data/algorithms.json`). The built-in catalogs skip the
   schema check, the slowest part of loading; the test suite validates
   them instead (`tests/test_classification_data.py`). A finding carries the
   classification and display values from `classification.py`. A
   symbol with several classifications gives one finding per
   classification at the same site.
7. `scan` prints findings as JSON, as a CycloneDX CBOM (`cbom.py`), or as
   SARIF (`sarif.py`). The reports (`report.py`) render them as tables.
   `build` (`build.py`) asks a plugin for a library's definitions and
   writes them as a catalog.

## Tracking values at calls

Each plugin works out what a variable holds when the code uses it.
Keep a value only when all paths that reach the call agree.

```java
String name = "MD5";
if (useSha256) {
    name = "SHA-256";
}
MessageDigest.getInstance(name);  // Unknown
```

The call could receive either string. If the branch returns immediately
after setting `name`, only the path with MD5 reaches the call. If an
`else` also sets `name` to `"SHA-256"`, both paths give SHA-256.

### What the plugins share

[`scopes.py`](../src/cryptogrep/scopes.py) stores a variable's type and its
current value separately in `Value.type` and `Value.known`. A plugin decides
which declaration a name refers to and which statements can run next.

1. Use `Scope.bind` for a declaration. Use `Scope.block()` for a nested
   block. A new declaration inside the block can hide an outer variable.
2. Evaluate the target and value in the order the language requires.
   For example, JavaScript selects the object and property before it
   evaluates the right side. `Scope.assign` updates the nearest local
   declaration. An unknown value clears the previous
   value. Keep the type if the language still guarantees it.
3. Use `Scope.fork()` to start each branch with the same values. A write
   in one branch leaves the other branch alone. For an `if` without an
   `else`, include the path that skips the body.
4. Pass the branches that reach the next statement to `Scope.join()`.
   By default, `join_bindings` keeps a common type even when the values
   differ. The JavaScript plugin also compares object properties one by one.

The plugin handles loops, exceptions and functions that run later. For
example, a loop may run zero times, or a later iteration may read a value
written by an earlier one. Use `Scope.invalidate` to clear values that
may have changed when the plugin cannot tell which assignment reaches a
read. Leave unrelated variables alone.

Go and C/C++ save a copy of the current path at each reachable forward
`goto`. A label also receives the preceding path if it can reach the label.
For example, after `if (a) goto L; n = 2; return;`, only the jump reaches
`L`. The assignment to `n` has no effect there.

Forks share bindings until one path changes them. For a backward jump,
the plugin can reuse the value at the label if every path back to it
preserves the visible locals. Otherwise it follows statement edges back
to the last writes to each local. It keeps a value when the writes agree.
If a jump skips an initializer or a needed write has yet to be visited, the value
is unknown. A static constant with a literal initializer keeps its value.
The plugin visits calls once, even on paths that have already returned.

### What a plugin records

[`UsageSite`](../src/cryptogrep/model.py) records what the plugin knows
at each use. Later assignments leave earlier calls unchanged.

- `syntax` distinguishes a reference, a call, a read, a getter, a write,
  a property assignment and a field supplied as an argument. Leave it
  unset without evidence. Empty arguments alone cannot distinguish
  `sha256.New` from `sha256.New()` or a call with unknown arguments.
- Set `construction` when the code constructs a value. For example,
  `algorithms.AES(key)` configures AES. Only the bare type
  `algorithms.AES` gets `Finding.type_reference`.
- `arguments` holds values in parameter order. Index 0 is argument 1.
  Use `None` for an unknown value and omit trailing unknowns.
- `null_arguments` records positions that can be null pointers, starting
  at 1. The C family plugin recognizes `NULL`, `nullptr`, literal zero
  and direct pointer casts such as `(void *)0`, even at the end of a
  call. It does not infer nulls from variables. Zero also stays in
  `arguments` as an integer for rules that read numbers.
- `Literal` holds a string or integer. A plugin can compute it from an
  expression such as `1024 * 2`. The plugin handles conversions and
  decides which operations are safe to evaluate in its language.
- `ObjectValue` and `ArrayValue` hold properties and elements. Some
  values can be known even when others are unknown.
- `SiteValue` points to another use in the same file, such as a library
  constant or a call that created an object. `receiver` holds this link
  for the object in a method call. `type_arguments` holds links for
  types such as `SHA256` in `HMAC<SHA256>`.

For example, two branches may each call `MessageDigest.getInstance`.
The Java plugin can still identify `md.digest()` from the type of `md`.
It leaves the receiver link empty if either call could have created
`md`, even when both calls use the same algorithm.

Java and Kotlin use `ReturnLinks` to connect a method call to the library
call that created its receiver. They can do this through a simple function
with no arguments when all its returns point to the same call. They resolve
the links after reading the file, so the function can appear below its caller.
The other plugins can read a literal returned by a simple function with
no arguments in the same file.

The plugin records values without reading classification rules.
[`arguments.py`](../src/cryptogrep/arguments.py) applies the
[catalog's rules](catalogs.md#argument-rules) to work out what those
values mean for each finding.

The scanner removes call operations from references. A field read
can retain `inspect`, and a getter can also retain `serialize`. Reading
an option that selects a signature does not sign anything. The report
label `reference` is separate from the operation policies check.

## What the plugins support

The README lists what each language plugin supports. This section gives the
details. [Known gaps](#known-gaps) lists what is missing.

In every language, a use is reported only if its name, resolved through the
file's imports or includes, is listed in a catalog.

### C/C++

- C files are parsed as C, and all other files as C++.
- Objective-C files (`.m`) are parsed with the Objective-C grammar, which
  has C's nodes, and read like C: calls of C functions are found, also in
  methods, blocks and message arguments. `@import Security;` counts as
  `#import <Security/Security.h>`. Messages (`[o m:]`) are not resolved,
  and `.mm` files are not scanned.
- Headers that an Objective-C file includes are read as Objective-C, so
  their `#import` and `@import` count.
- Local includes (`#include "..."`) are followed relative to the including
  file.
- A library header makes visible everything that the headers it includes
  declare. Example: `EVP_MD_CTX` counts in a file that includes
  `<openssl/evp.h>`.
- System includes (`#include <...>`) of the scanned project are not
  followed.
- Reported: calls, functions used as values, types named in declarations,
  parameters, casts and template arguments, and calls written inside
  `#define` bodies.
- Uses of a macro are not expanded.
- At file scope, both `static const char name[] = "sha256";` and
  `static const char *const name = "sha256";` give a known string.
  With `const char *name`, the pointer can change.
- The plugin uses the stated width for types such as `uint8_t`. When a
  conversion depends on the target machine's integer widths, the result
  stays unknown.
- Every branch of `#if` is scanned.
- In C++, a name declared in an `if` or `switch` initializer is visible
  in every branch and goes out of scope after the statement.
- A function that the file defines is the file's own, not the library's:
  in the whole file, or only in the `#if` branch that holds the
  definition. A prototype alone does not change this. In C++, only
  functions with C linkage (`extern "C"`) count.
- Each preprocessor branch can exit independently. Without an `#else`,
  the plugin also considers the path that skips the conditional.
  A jump into a loop or switch can leave it through a `break`.
  A `continue` inside a switch goes to the enclosing loop. After a jump
  into a loop, the plugin also considers exits on later iterations.
- In C++, names are resolved through namespaces, namespace aliases, `using`
  declarations and directives, and type aliases.
- In C++, the plugin tracks the types of values. So it reports method calls
  (`hash->update(...)`), constructions (`Botan::AES_128 aes;`, `new ...`),
  and members of the file's own classes and of smart pointers.
- A method of a value whose type is unknown is not reported.

### Go

The plugin tracks types. It reports these when they are a cryptographic
use:

- method calls (`gcm.Seal`)
- field reads and writes (`cfg.InsecureSkipVerify`)
- function parameters
- package variables and constants (`tls.VersionTLS10`)

The plugin follows direct assignments, including assignments to several
names at once. Taking a variable's address or writing to it from a nested
function can make its value unknown.

### Python

- Imports are resolved where they run. This includes `from` imports,
  aliases, `from m import *`, and `importlib.import_module` with a literal
  name.
- The plugin tracks the types of names through assignments, annotations,
  `with` statements, branches, loops and `try` statements.
- So it reports method calls (`key.sign(...)`), attributes
  (`ctx.verify_mode = ssl.CERT_NONE`), constructions
  (`Cipher(algorithms.AES(key), mode)`), functions used as values
  (`hmac.new(key, msg, hashlib.sha256)`), and types named in annotations and
  `isinstance` checks.
- A name keeps a type only if every path that reaches its use agrees on it.
  `isinstance` checks narrow it.
- A method of a value whose type is unknown is not reported. Example: a key
  returned by a function that can return several kinds of key. An
  annotation, `typing.cast` or an `isinstance` check gives it a type.

### Java

- The plugin resolves single-type, on-demand (`import javax.crypto.*;`) and
  static imports, and fully qualified names
  (`java.security.MessageDigest.getInstance(...)`).
- A class named by an on-demand import counts only if the file's own
  directory has no class of that name.
- The plugin tracks the declared types of variables, parameters and fields,
  and `var`.
- The plugin applies integer casts before using a value. For example,
  `"SHA-" + (byte) 256` gives `"SHA-0"`.
- The plugin considers assertions both enabled and disabled. A labeled
  `break` carries the current values to the end of the labeled statement.
  A `finally` block sees normal completion and any return, throw, break,
  continue or yield that leaves the protected block. Unboxing a nullable
  value, entering a lock, closing a resource or failing an assertion can
  also run `finally`. An assertion detail runs only on failure.
  The plugin keeps the names visible in `finally` and joins exits with
  the same destination. It keeps normal completion separate. An exception
  reaches the next statement only if it is handled or a transfer such as
  a break replaces it.
- A `final` field can link a method call to the object created in the
  field's initializer. The plugin checks that the field has been
  initialized before the read.
- So it reports method calls (`cipher.doFinal(...)`), constructions
  (`new SecretKeySpec(key, "AES")`, anonymous classes and `super(...)`
  calls), method references, casts, and `instanceof` and `switch` patterns.
- It also reports types named in declarations, `extends` and `implements`
  clauses, generic arguments, class literals and `catch` clauses.
- Members of the file's own classes, and those they inherit from library
  classes, are resolved.
- A method of a value whose type is unknown is not reported. Examples: an
  untyped lambda parameter, or an element of a collection.

### Kotlin

- Kotlin code calls Java libraries by their Java names, so the plugin
  reads the Java catalogs (`catalogs = ["java"]` in its `language.toml`).
  It reads `.kt` and `.kts` files and has no `build`.
- Names are looked up as Kotlin does: local and nested declarations, then
  explicit imports (an alias hides the original name), then the file's
  package (its own top-level declarations included), then star imports of
  packages or of a class's static members.
  Fully qualified names and `typealias` resolve too.
- The plugin follows declared and inferred types, nullable types
  (`?.`, `!!`), `as` and `as?`, smart casts after `is` (in `if`, `&&`, `||`, `when`, and
  after `if (x !is T) return`) and after a statement `x as T`, and the
  common type of `if`, `when`, `?:` and `try`.
- A Java getter read as a property is a call of the getter: `cipher.iv`
  is `Cipher.getIV`, named by the Kotlin compiler's rule. A setter is
  called only where the getter exists too (`builder.keySize = 256`). A
  field of the same name wins, and a name that two getters could have
  gives nothing.
- Constructor calls without `new`, SAM constructors, object expressions,
  supertypes (`: SecureRandom()` constructs the class), the file's
  classes, objects and companion objects, and its extension functions are
  followed; a member of a type wins over an extension of the same name.
- The standard library's `let`, `also`, `apply`, `run`, `with`, `use`,
  `takeIf`, `takeUnless` and `by lazy` are known, unless a function of
  the file or an import of that name hides them. A local variable,
  parameter or local function wins over a member of an implicit receiver;
  among receivers, the innermost wins.
- The plugin reads literals, templates and strings joined with `+`.
  It follows local `val` and `var` assignments. A local function can run
  before or after a captured variable changes, so its value is unknown
  inside the function. A `val` property can
  link a method call to its initializer if it cannot be overridden.
  A custom getter or a delegate such as `by lazy` prevents that link.
  The plugin uses the catalog value of a library constant when it builds
  a string with a template or `+`.
- The plugin matches a named argument to a parameter by name. It skips
  arguments with no matching name and arguments after a spread (`*a`).
  Values passed to a Java varargs parameter become one list.
- The walk is iterative, so deeply nested lambdas and long chains scan.

### JavaScript and TypeScript

- One plugin, `javascript`, reads `.js`, `.mjs`, `.cjs` and `.jsx` files with
  the JavaScript grammar, `.ts`, `.mts` and `.cts` with the TypeScript
  grammar, and `.tsx` with the TSX grammar. Declaration files (`.d.ts`) are
  not scanned.
- Imports are resolved where they run: `import`, `require("…")` and
  `import("…")` with a literal name, TypeScript's `import x = require("…")`,
  and named re-exports.
- A name that no scope declares is looked up as a global, so `crypto`,
  `window.crypto` and `globalThis.crypto` find the Web Crypto catalog.
- The plugin tracks types through assignments, TypeScript annotations, `as`
  and `satisfies`, `await`, destructuring, branches, `switch`, loops and
  `try`, and the file's own classes (fields set in methods and
  constructors, `extends` and `implements`).
- A catalog name that only leads to a member is not a finding of its own:
  `crypto.subtle.digest(...)` is one finding, `digest`.
- A name that a nested function assigns is unknown in the function that
  declares it, since the nested function may run at any time.
- If two names refer to the same object, a write through either name
  changes what the plugin sees through both. If the write could affect
  more than one object, the property becomes unknown on each possible
  object. Passing an object to an unknown function can also clear its
  known properties. A direct call to the built-in `Object.freeze(opts)`
  preserves the properties even after an attempted write through an
  alias. Nested objects can still change. A local declaration named
  `Object` hides the built-in.
- The plugin follows object references through array literals and known
  indices. A hole takes one position. If branches give an array different
  lengths, a spread places later elements at each possible offset.
  If a length is unknown, later elements can move to any position
  from their earliest possible index. A write through an uncertain
  index can affect several objects. A later write to a fixed index
  replaces that slot even if the spread left its old value uncertain.
- A shallow array copy, object spread or object rest binding keeps
  references to tracked nested objects. Replacing a slot affects only
  the copy. Writing through the slot can change the original object.
  Object spread and rest also copy known strings and integers from
  direct object literals with explicit keys. For example, spreading
  `{modulusLength: 1024}` over a default of 2048 gives 1024.
  A spread that might override an option makes its value unknown.
  An explicit option after the spread supplies its value. Computed keys
  and copies beyond the literal size limits can also cause the plugin
  to drop values.
- A destructuring default can change an object before the rest of the
  properties are copied. The plugin checks for inherited properties
  on ordinary object literals, including `constructor`. It also recognizes
  `__proto__: null` and direct literal values on an explicit prototype.
  When it cannot tell whether the default runs, it considers both paths.
- When both branches set the same option to the same value, the plugin
  keeps both source locations. For example, two separate `minVersion`
  settings can both appear in a scan of a call to `tls.connect`.

### Rust

- The Rust plugin scans `.rs` files without running Cargo. The bundled
  catalogs cover the fixed-output SHA-2, SHA-3 and Keccak types in `sha2`
  and `sha3`, and the digest API in `ring`. Rebuild them with
  `sh scripts/catalogs/rust-hashes.sh`.
- The plugin resolves paths, grouped imports, aliases and explicit
  re-exports. For example, after `use ring::digest::digest as hash;`,
  `hash(alg, data)` targets the same symbol as
  `ring::digest::digest(alg, data)`. A glob can supply a name when one
  catalog symbol matches. The plugin does not follow chains of globs.
- The plugin follows inline modules and declared children in `name.rs`
  or `name/mod.rs`. For `crate` and `super` paths it looks for a single
  `lib.rs` or `main.rs` that declares the scanned module, under the
  nearest `src` directory or alongside a standalone file. The cache
  tracks the files it reads and missing candidates. The plugin does not
  follow `#[path]` overrides, expand macros or evaluate `cfg` attributes.
- Method calls use a concrete type annotation or the catalog return type
  of a call. Local bindings carry an algorithm constant or a constructor
  through copies and assignments. When paths disagree about the source,
  the call still matches but its algorithm can be unknown. The plugin
  does not perform general trait resolution or infer Cargo dependency
  renames.
- To build a catalog, pass the crate's `src` directory to `build -l rust`
  and its import name to `--library-prefix`. Catalog module names use
  slashes, such as `ring/digest`. Associated items use `::`, such as
  `Context::new`. The builder reads public declarations, inherent
  methods and local re-exports. For `--types-from`, supply the directory
  containing the modules or crate directories named by imports.
  The hash recipe reads methods from `Digest`, `FixedOutput` and
  `FixedOutputReset`, and wrapper names from `impl_sha3!` invocations.

### Swift

- The plugin scans each arm of a conditional compilation block. Without
  an `#else`, it also considers the path that skips the block. The value
  after `#endif` must agree across the paths that reach it. An arm where
  both sides of a nested `if` return contributes no value after `#endif`.
- A name that the file does not bind is looked up in every module the file
  imports. Swift requires such a name to be unambiguous, so this is exact
  for code that compiles. Submodule (`import CommonCrypto.CommonDigest`)
  and declaration imports (`import struct CryptoKit.SHA256`) count as the
  module. Imports in every `#if` branch count.
- A catalog module lists the modules that make it visible as its `paths`:
  Security's include `Foundation`, so `import Foundation` makes
  `SecRandomCopyBytes` visible.
- The plugin tracks changes to local `var` values separately from their
  types. It follows types through annotations, initial values, `try`, `await`,
  optionals (`?`, `!`), `if let`, `guard let`, casts, `?:` and `??`, the
  file's own types, extensions and protocols, and generic parameters
  constrained to one library protocol (`<H: HashFunction>`, `some
  HashFunction`).
- An extension of a library type (`extension SymmetricKey { … }`) is
  walked with `self` of that type; its own members are not library
  members. A member that an imported module adds to another module's type
  (`AES._CBC` from `_CryptoExtras`) is found when that module is imported.
- Argument values: a labeled argument takes the position of the parameter
  it names (catalog `parameters`); implicit members (`.bits256`,
  `.init(...)`) are resolved against the parameter type, an annotation,
  the assigned name, the function's result type, the other side of `==`
  and the `switch` subject; a conversion with one unlabeled argument
  (`CCAlgorithm(kCCAlgorithmAES)`) carries that argument's value;
  `SHA256.self` and type arguments (`HMAC<SHA256>`) are type references
  whose sites are values (`UsageSite.type_arguments`), also in
  annotations and for later method calls on a value of the generic type
  (`h.update` on `HMAC<SHA256>(key: k)`); a dictionary
  literal keyed by library constants is an object value named by the
  constants; flag sets (`a | b`, `[.a, .b]`) are array values.
- The walk is iterative (each part is a generator run from a stack), so
  deeply nested closures and long chains scan.

## The cache

Cryptogrep caches results per file in `./cryptogrep.db`.

A file is parsed again when:

- it changes,
- a header it includes changes or appears,
- cryptogrep itself changes, or
- the catalogs change, because they give the types that cryptogrep
  follows.

The cache stores usage sites, including `syntax` and `construction`.
When adding site data, update both directions of serialization in
`model.py` and check the plugin fingerprint in `plugin.py`. Adding a
field to a catalog changes its fingerprint even if the field's type is
`null`. Classification files and `--ignore-algorithms` take effect
without parsing again.

Several scans can use one cache at the same time.

How the cache works inside is described under
[How it works](#how-it-works), step 4.

## Adding a library

1. Generate a catalog with `cryptogrep build` and review it. For a Go
   library, build it with the helpers in `scripts/catalogs/common.sh`:
   `checkout` fetches and verifies the library's release, and `go_types`
   gives a `--types-from` directory, the Go source without `crypto/` and
   `hash/`, so that types the library takes from the standard library's
   crypto packages keep them as bases and resolve through the `crypto`
   catalog instead of getting copies of their members. Only the `crypto`
   catalog itself is built from the full Go source (`go_source`). Use
   `scripts/catalogs/merge.py` when a library spans several Go modules, and
   select the security-relevant struct fields with `--field`. Members
   inherited from the library's own types are copied too, so that the
   classification can say what each does on each type (`hash.Hash32.Write`
   feeds a checksum, `hash.Hash.Write` a cryptographic hash). Record the
   command in `scripts/catalogs/` (see `go-crypto.sh` and `go-tink.sh`), so
   that the catalog can be rebuilt. C libraries whose headers are templates
   or declare functions through macros are generated and preprocessed before
   `build`, as `scripts/catalogs/cpp-openssl.sh` does with
   `scripts/catalogs/flatten_headers.py`. For Python, build from the
   library's source tree (or typeshed's stubs for the standard library, see
   `scripts/catalogs/python-stdlib.sh`); list security-relevant private
   names with `--private` and attributes with `--field`. For Java, build
   from the library's sources: a Maven Central `-sources.jar`
   (`maven_sources` in `scripts/catalogs/common.sh` fetches one and checks
   its SHA-256) or a source checkout. Exclude packages that are not the
   library's API (`--exclude`), and give `--types-from` only for base types
   that no shipped catalog describes: a base in another catalog (a Bouncy
   Castle class extending `java.security.Provider`) is resolved through
   that catalog at scan time. For Swift, build from symbol graphs, as
   `scripts/catalogs/swift-apple.sh` (Apple's SDKs) and
   `swift-cryptoextras.sh` (a Swift package) do.
2. Save it as `src/cryptogrep/catalogs/<language>/<library>.json`.
   Check the [field declarations](catalogs.md#types). `build` keeps
   listed fields with unknown types as `null`. The catalog scripts
   `edit.py`, `retarget.py` and `merge.py` preserve those entries for
   retained fields. Dropping a referenced type or retargeting it to a
   missing type also leaves the retained field's type `null`.
3. Write `<library>.classification.json` next to it. `scripts/classify.py`
   helps: `packet` writes the material for drafting it (the prompt in
   `scripts/classify_prompt.md`, the vocabulary, the registry and the
   library's symbols with hints), `check` reports load errors, unclassified
   symbols, symbol names that their rule does not reflect, and failed
   acceptance queries from `tests/acceptance/<language>/<library>.json`,
   and `review` renders a table of the rules for review. Run them as
   `uv run scripts/classify.py <command> <language> <library>`.
4. Once every symbol is classified, add the library to `COMPLETE` in
   `tests/test_classification_data.py` and write its snapshot with
   `uv run scripts/classify.py snapshot <language> <library> >
   tests/snapshots/<language>/<library>.tsv`.
5. Add a fixture under `tests/fixtures/<language>/` that calls a few of the
   library's functions. End each line that should match with
   `// expect: <algorithm> | <type> | <operation> | <bits>, ...`.
   These are classification values. The last value is security strength
   in bits. Leave unknown cells empty, as in `SHA-256 | hash | hash |`.
   Lines without an annotation must not match. The fixture test also
   compares the report's key size with JSON's `key_bits`.
6. Run `uv run pytest tests/test_fixtures.py`.

### Android catalogs

`scripts/catalogs/java-android.sh` builds the Android catalog from the
public API stubs of SDK platforms, and `java-androidx.sh` builds the
AndroidX catalogs from Google Maven sources jars.

- The stubs come from the platform package's `android-stubs-src.jar`.
  They hold only the public API and give constants their values. The
  recipe downloads the platform zip and checks its SHA-1 (from the SDK
  repository index) and the jar's SHA-256. With `ANDROID_SDK` set to an
  SDK root that has the platforms installed, it uses those instead; the
  revision and the SHA-256 are still checked.
- The build root has every package directory of the stubs, empty, plus
  the chosen files. So a fully qualified name such as
  `java.security.KeyStore.ProtectionParameter` splits at the right package.
- `FingerprintManager` is gone from API level 37 but apps still call it.
  It is built from the newest platform that has it (36.1) and merged in.
- `scripts/catalogs/edit.py drop` removes the user interface parts of the
  biometric APIs.

To update to a newer API level:

1. Pick the newest stable `platforms;android-NN` (`sdkmanager --list`;
   not a `-beta` or `-ext` package).
2. Put its revision, the zip's SHA-1 and the stubs jar's SHA-256 in
   `java-android.sh`, and set `--library-version NN-rREV`.
3. Run the recipe and review the diff of `android.json`.
4. Run `uv run scripts/classify.py check java Android`. Classify the new
   symbols, update the module versions in the classification file, and
   update the snapshot.
5. If a class that apps still call was removed, build it from the newest
   platform that still has it, as the recipe does for `FingerprintManager`.
6. For AndroidX, change the version and SHA-256 in `java-androidx.sh` and
   follow the same steps.

## Adding a language

1. Check that `tree-sitter-language-pack` has a grammar for it:
   `uv run python -c "import tree_sitter_language_pack as p; print(p.has_language('python'))"`.
2. Create `src/cryptogrep/languages/<name>/` with:
   - `language.toml`: `name` (the package name), `[grammars]` (each
     tree-sitter-language-pack grammar the plugin uses, with the file
     extensions it parses; the first one also parses files with other
     extensions), optionally `separator` (between a type and its members in
     catalog names, `.` by default), `library_excludes`, exclude patterns
     for paths that `build` skips because they are not part of a library's
     API, and `build_files`, patterns for the names of files that `build`
     reads with `definitions` and scans never read (Swift's
     `*.symbols.json`), and `catalogs`, the catalog directories the plugin
     reads (its own name by default). Kotlin calls Java libraries by their
     Java names, so it lists `catalogs = ["java"]`; plugins that list the
     same directories share one catalog. A plugin without `definitions`,
     like Kotlin, cannot build catalogs: `build -l kotlin` says to build
     them with `-l java`.
   - `queries/<grammar>.scm`: tree-sitter queries for each grammar. By
     convention, `@import.*` captures imports and `@def.name` captures
     definitions.
   - `__init__.py`: `class Plugin(LanguagePlugin)` implementing
     `scan_file(file: SourceFile, catalog: Catalog) -> FileScan`. It reads
     `file.path`, turns
     import captures into a map from local names to module paths, and turns
     each use into a `UsageSite` whose target is a `Symbol`, located with
     `Location.from_node(file, data, node)`. It never rewrites the path. It
     records the digest (`self.digest(data)`) of every file it reads in the
     `FileScan`. A plugin that keeps state between files, e.g. the
     includes of headers it has read, clears it in `start_scan()`, which the
     scanner calls at the start of each scan. Use the catalog to look up
     types, parameters and constants. The scanner includes
     `catalog.fingerprint` in the cache key. See
     [Tracking values at calls](#tracking-values-at-calls) for how to
     handle assignments and branches. The Python plugin shows how to use
     `closure` to read the history of names in enclosing scopes and
     `local_names` to keep a name local before its first assignment.
     Names that only the file system can resolve (a class of
     the file's own package in another file) are checked by path, and every
     path checked, found or not, is recorded in `FileScan.dependencies`, so
     the cache notices when it appears. For `build`, `Definition`
     can mark a re-export (`reexport_of`), a private definition (`private`)
     and parameter names (`parameters`). Set `is_field` for a field even
     when its `value_type` is unknown.
     Implement `definitions(path, root, grammar)` to support `build`,
     returning `Definition`s with their type facts, and `module_files(root,
     module)` to support `build --types-from`. A plugin can also implement
     `reexports` and `resolve_type`; the Go and C/C++ plugins show both.
3. Add catalogs under `src/cryptogrep/catalogs/<name>/` and fixtures under
   `tests/fixtures/<name>/`.
4. Add examples to [`tests/data/dataflow.json`](../tests/data/dataflow.json).
   Update [`tests/test_dataflow.py`](../tests/test_dataflow.py) to check
   the plugin's calls, argument values and policy results. Cover
   reassignment, copies, branches that agree or disagree, and early returns.
   Check that the call is still found when the argument is unknown.

Language knowledge belongs in the plugin and library knowledge in the
catalogs; the core knows about neither. The Go plugin
(`languages/go/__init__.py`) shows scopes and type tracking. The C/C++
plugin shows several grammars, include resolution with file dependencies,
C++ name lookup and re-parsing macro bodies.

## Known gaps

- The C/C++ plugin does not follow system includes (`#include <...>`) into
  the scanned project, so a project that includes its own headers that way
  (nginx) only matches uses in files that include the library's headers
  themselves.
- Windows header names are matched as the Windows SDK and lower case spell
  them (`<Windows.h>`, `<windows.h>`). Other spellings, such as
  `<WINDOWS.H>`, are not matched.
- A handle type declared in two Windows headers is found only through
  `<wincrypt.h>`.
- Mbed TLS 4's private headers (`mbedtls/private/aes.h`) are not covered.
- C handles do not carry their algorithm (`BCRYPT_KEY_HANDLE`,
  `mbedtls_cipher_context_t`). Calls on them show the algorithm as set
  elsewhere.
- When `#if` branches split a statement, each branch is parsed on its own,
  so constants and calls in every branch are found. A call whose argument
  differs between such branches is reported once per branch. A variable
  assigned in separate `#if` branches (`x = A;` in `#ifdef`, `x = B;` in
  `#else`) is unknown.
- C/C++ overloads share one name, and template arguments, operator
  overloading and argument-dependent lookup are not resolved. Element types
  of containers are not tracked (`for (auto &c : certs)`).
- Uses of a macro are not expanded: a call hidden in a macro defined in
  another file is not found.

- The registry gives no strength rule to X3DH, OPAQUE, SPAKE2,
  SPAKE2PLUS, J-PAKE, the MQV family (ECMQV has one), the GOST family
  without a variant, or HMAC. A policy that keys on `security_bits`
  (`LOW-STRENGTH`, `ECC-128`) cannot flag these even when they are short,
  e.g. an HMAC key below 112 bits (SP 800-131A Rev. 2, Table 9).
- The Go plugin does not track element types of slices, maps and channels
  (except in composite literals), the members of generic type parameters,
  method expressions such as `(*T).M`, or values, types and methods
  declared in another file of the package. Uses through them are missed,
  with one exception: since methods declared in another file of the
  package are not seen, a call of a method that overrides a promoted
  catalog method is reported as the catalog method.
- `build` lists only exported types, so the exported methods and fields
  that a type promotes from an embedded unexported type
  (`type T struct{ inner }`) are not in the catalog, and uses of them are
  missed.
- With a dot import, the Go plugin takes every unbound capitalised
  identifier to name a symbol of the dot-imported packages, including
  functions and types declared in another file of the package. Exact
  matching keeps this from misreporting, since a package cannot declare a
  name that a dot import already brings into a file.
- A library type that aliases or embeds a type of another catalog (x/crypto's
  `ed25519.PrivateKey` is the standard library's `ed25519.PrivateKey`)
  resolves its methods through that catalog, so the findings name the other
  library.
- The Python plugin does not track element types of containers, values
  returned as tuples, values that a decorator other than the common
  built-in ones wraps, `__getattr__` and monkey-patching, or names defined
  in another file of the project. A value that is one of several types
  (`load_pem_private_key`) has no type until an annotation, `typing.cast`
  or `isinstance` check gives one. A module of the scanned project with the
  same name as a library module (a local `secrets.py`) is taken for the
  library.
- Assignments to a field from outside its class (`obj.x = v`) do not change
  the field's type.
- JavaScript: names defined in another file of the project (barrels,
  globals of other scripts), bundler and `tsconfig.json` path aliases,
  prototype changes and `Object.assign` mixins, property names that
  cannot be resolved to a literal, JSX props, Vue and Svelte files, untyped callback
  parameters (`.then(k => k.export())`) and element types of arrays are
  not followed. `export = Class` typings of a class without a namespace
  are not followed. A function without a return type annotation can have
  its result type inferred when called inside another function.
- Swift: names seen through a bridging header or a framework's umbrella
  header (C functions used without an `import`) and names made visible by
  `@_exported import` in another file are not seen, and a project type
  with a library type's name, declared in another file, is reported as
  the library type; module selectors
  (`Crypto::SHA256`) are not parsed by the grammar; closure parameters
  without a type (`{ key in … }`, `$0`), elements of arrays and tuples,
  and the results of property wrappers and macros are not followed;
  overloads of a method are one symbol, so a result type is known only
  where they agree.
- Java: overloads of a method are one symbol, and their result types
  merge; generic types are not inferred beyond type-parameter bounds and
  `Class<T>` arguments; elements of arrays and collections, untyped lambda
  parameters, enum constructor arguments and values held in non-final
  fields are unknown; string arrays written in place (`new String[]
  {"TLSv1"}`) are not read; reflection (`Class.forName`), annotation
  processors and Lombok-generated members are not seen; Scala and Groovy
  files are not scanned.
- Kotlin: Kotlin libraries and their extension functions (`androidx.core`,
  `security-crypto-ktx` beyond the class names) are not catalogued, and
  catalogs cannot be built from `.kt` files. Declarations in other files
  of the package are not seen, so a project type with a library type's
  name, declared in another file, is reported as the library type.
  Overloads of a method are one symbol. A constructor call is matched
  by name only, so `Cipher()` takes a class of the file over an imported
  one. Untyped loop variables and elements of collections are not known.
  Smart casts from `require(x is T)` and `check(x is T)`, after a loop
  (`while (x !is T) {}`), and in the `else` of a `when` without a subject
  are not followed. Neither are the result types of an enum entry's
  functions (`E.A.f()`), nor the values of `this@label` and of a `?:`
  expression (`(Cipher.getInstance("RC4") ?: throw e).doFinal()` does not
  know the algorithm). Coroutines and `Flow` element types, destructuring,
  delegated properties other than `lazy`, generic types beyond bounds and
  `Class<T>` arguments, untyped lambda parameters of other functions,
  annotation processors (Hilt, Room) and compiler plugins (Compose,
  Parcelize), Android resources and the network security configuration
  XML are not followed. Boolean arguments
  (`setUserAuthenticationRequired(false)`), string arrays and flag sets
  (`PURPOSE_ENCRYPT or PURPOSE_DECRYPT`) are not read.
