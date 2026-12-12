# Cryptogrep

[![CI](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml/badge.svg)](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml)

Find and audit use of cryptographic APIs in your code base, without building it.

## Overview

Cryptogrep parses your code with tree-sitter and resolves each function call
through the file's imports or includes. It then looks the call up in catalogs
of known cryptographic libraries. It comes with catalogs for:

| Language | Libraries |
|---|---|
| C/C++ | GnuTLS, libgcrypt, libsodium, libtomcrypt, mbedtls, Monocypher, NaCl, Nettle, OpenSSL, Sweet B, tweetnacl, Windows Crypto API |
| Go | `crypto` (standard library), Tink, x/crypto |
| Java | Bouncy Castle, JDK (`java.security`, `javax.crypto`, `javax.net.ssl`) |
| Python | bcrypt, cryptography, `hashlib`, `hmac`, `secrets`, `ssl` (standard library) |

Each library's catalog lists its symbols, and a classification file says what
each symbol is and does: the algorithm, the operation and the security
strength in bits. OpenSSL, the Go catalogs, the Python catalogs and the
Java catalogs are classified completely. The
other libraries are classified only for a few symbols so far; their other uses
are reported as `unclassified`.

Matching is exact: a use is reported only if its name, resolved through the
file's imports or includes, is listed in a catalog. In C and C++, local
includes (`#include "..."`) are followed relative to the including file, and
a library header makes visible everything the headers it includes declare,
so `EVP_MD_CTX` counts in a file that includes `<openssl/evp.h>`. System
includes (`#include <...>`) of the scanned project are not followed. C files
are parsed as C and all other files as C++. Calls, functions used as values,
types named in declarations, parameters, casts and template arguments, and
calls written inside `#define` bodies are reported; uses of a macro are not
expanded. Every branch of `#if` is scanned. In C++, names are resolved
through namespaces, namespace aliases, `using` declarations and directives
and type aliases, and cryptogrep tracks the types of values, so method calls
(`hash->update(...)`), constructions (`Botan::AES_128 aes;`, `new ...`) and
members of the file's own classes and of smart pointers are reported. A
method of a value whose type is unknown is not reported. In Go,
cryptogrep also tracks types, so method calls (`gcm.Seal`), field reads and
writes (`cfg.InsecureSkipVerify`), function parameters, and package variables
and constants (`tls.VersionTLS10`) are all reported when they are recognized
as a cryptographic use.

In Python, imports are resolved where they run, including `from` imports,
aliases, `from m import *` and `importlib.import_module` with a literal
name. cryptogrep tracks the types of names through assignments,
annotations, `with` statements, branches, loops and `try` statements, so
method calls (`key.sign(...)`), attributes (`ctx.verify_mode =
ssl.CERT_NONE`), constructions (`Cipher(algorithms.AES(key), mode)`),
functions used as values (`hmac.new(key, msg, hashlib.sha256)`) and types
named in annotations and `isinstance` checks are all reported. A name keeps
a type only if every path that reaches its use agrees on it, and
`isinstance` checks narrow it. A method of a value whose type is unknown,
such as a key returned by a function that can return several kinds of key,
is not reported unless an annotation, `typing.cast` or an `isinstance` check
gives its type.

In Java, cryptogrep resolves single-type, on-demand (`import
javax.crypto.*;`) and static imports and fully qualified names
(`java.security.MessageDigest.getInstance(...)`). A class named by an
on-demand import counts only if the file's own directory has no class of
that name. cryptogrep tracks the declared types of variables, parameters and
fields, and `var`, so method calls (`cipher.doFinal(...)`), constructions
(`new SecretKeySpec(key, "AES")`, anonymous classes and `super(...)` calls),
method references, casts and `instanceof` and `switch` patterns are all
reported, as are types named in declarations, `extends` and `implements`
clauses, generic arguments, class literals and `catch` clauses. Members of
the file's own classes and those they inherit from library classes are
resolved. A method of a value whose type is unknown, such as an untyped
lambda parameter or an element of a collection, is not reported.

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

- `cryptogrep report libraries` lists the libraries used and, for each, the
  algorithms used with their types, operations and bits, and how often.
- `cryptogrep report hotspots` lists, for each algorithm, the files that use
  it the most.
- `cryptogrep report algorithm -a 'AES*'` lists every use of the algorithms
  matching a glob (default `*`, every finding), as `relative/path#L12-L14`,
  with its operation and bits.
- `cryptogrep report operation -o 'sign'` lists every use of the operations
  matching a glob (default `*`), as `relative/path#L12-L14`, with its
  algorithm and bits. Operations come in the order of the vocabulary, and
  uses whose operation is not known come last, under `unknown`. A use with
  several possible operations is listed under each, and uses without an
  operation are left out.
- `cryptogrep report policy --policy PATH` lists the findings that violate
  each rule of a policy, and those the policy cannot decide (see
  [Policies](#policies)).
- `cryptogrep scan` prints all findings as JSON for further processing (see
  [JSON output](#json-output)).

Reports show each finding in four columns:

- **Algorithm**: the algorithm, curve or protocol, when known. An algorithm
  is its registry ID with the parameters the call fixes, in the order key
  length, mode, curve or group, hash: `AES-256-GCM`, `RSA-2048`,
  `ECDSA-P-256-SHA-256`, `HMAC-SHA-256`. Several possible algorithms read
  `ECDSA or RSA`. Keys and domain parameters show their algorithm, or else
  their curve or group (`P-256`); certificates show the algorithm that signs
  them; protocols show their name and version (`TLS 1.2`). The cell is empty
  when none is known.
- **Type**: what kind of thing the call uses: the primitive of an algorithm
  (`AEAD`, `block cipher`, `hash`, `signature`), the kind of related
  material (`private key`, `domain parameters`, `IV`), or `certificate`,
  `protocol`, `key storage`, `encoding` or `utility`. Several possible
  values read `KDF or password hash`. A call that is not a cryptographic
  asset (initialisation, a KMS client) shows `library`, and a symbol that no
  classification file covers shows `unclassified`. `report hotspots` and
  `report algorithm` title a use by its algorithm, or by its type when the
  algorithm is not known, and list uses with neither under `unknown`.
- **Operation**: what the call does (`encrypt`, `sign or verify`,
  `generate-key`), or empty when it is not known or does not apply.
- **Bits**: the security strength in bits, from NIST where NIST gives one
  (SP 800-57, SP 800-186). It is empty when it depends on a value
  cryptogrep does not know, such as a key length chosen at run time or an
  algorithm passed as an argument, and for things without a security
  strength, such as hash functions.

Other options:

- `--exclude PATTERN` (repeatable) skips files and directories matching a
  gitignore-like pattern, relative to each scanned directory. A pattern
  without a slash matches at any depth, so `--exclude vendor` skips every
  `vendor` directory. Excluded directories are never entered.
- `--ignore-algorithms REGEX` drops findings whose Algorithm cell matches a
  regular expression (case-insensitive), e.g.
  `--ignore-algorithms '^(MD5|SHA-1)$'`.
- `--catalog PATH` adds a directory of catalogs (see below).

Symlinked directories are not followed. If a file or directory cannot be
read, cryptogrep logs a warning, scans everything else, and exits with
status 1.

### Unknown values

A call often does not fix everything about the cryptography it uses. A fact
that applies to a finding but cannot be read from the code is *unknown*, for
one of seven reasons:

| Reason | Example |
|---|---|
| `selected-by-argument` | `cipher.NewGCM(block)` uses whatever block cipher `block` is. cryptogrep reads the argument when it is a literal, a constant, or a value that a library call in the same function returned and that is not reassigned; otherwise the fact stays unknown, with the argument's position. |
| `selected-by-receiver` | A method such as `gcm.Seal` uses the algorithm that `gcm` was created with. cryptogrep follows `gcm` back to the call that created it when that call is in the same function and `gcm` is not reassigned. |
| `set-elsewhere` | `ecdsa.Sign` uses a key whose curve was chosen when the key was made, and a Tink keyset holds keys whose algorithms were chosen when the keyset was made. |
| `runtime-value` | `aes.NewCipher(key)` is AES-128, AES-192 or AES-256 depending on the length of `key`. |
| `selected-by-type-argument` | A generic function or template uses the algorithm given as a type argument. |
| `library-default` | The library chooses a default, such as a mode or padding, when the caller does not name one. |
| `negotiated` | The TLS version of a `crypto/tls` connection is agreed in the handshake. |

Arguments decide many facts: `rsa.GenerateKey(rand.Reader, 1024)` makes a
1024-bit key, `EVP_get_cipherbyname("des-ede3-cbc")` selects three-key
Triple DES in CBC mode, and `ecdsa.GenerateKey(elliptic.P224(),
rand.Reader)` uses the curve P-224. cryptogrep reads string and integer
literals, constants (also `const` and `#define` constants of the scanned
file), and values returned by library calls, and fills in the facts that a
library's classification says the argument selects. A value fills a fact
only if the classification lists it exactly (names that the library compares
without regard to case, such as OpenSSL's algorithm names and the JDK's
`getInstance` names, are compared that way), or if it is the result of a library call or a library constant whose
own facts give it. Values do not flow through struct fields, function
parameters, other files or objects that a call configures: after
`EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), ...)`, `EVP_EncryptUpdate(ctx,
...)` still uses a cipher set elsewhere. In Python, keyword arguments count
as the argument they name (`rsa.generate_private_key(public_exponent=65537,
key_size=2048)`), and a name bound to a literal or a library value carries
it only where every path to its use agrees. In Java, `static final` fields
and other `final` fields initialised with a literal, and strings joined from
such values with `+`, count as known values:
`Cipher.getInstance(TRANSFORMATION)` reads `TRANSFORMATION`'s value.
`Cipher.getInstance("AES")` is AES in ECB mode, as the JDK's providers make
it.

Reports show an unknown value as an empty cell, just like a fact that does
not apply: `cipher.NewGCM` reads an empty Algorithm cell with the type
`AEAD` and empty Operation and Bits cells, and `aes.NewCipher(key)` reads
`AES` with an empty Bits cell. `scan` keeps
the two apart: it leaves out facts that do not apply and gives an unknown
fact with its reason (see [JSON output](#json-output)).

Policies flag findings only on evidence: a primitive is assumed to be used
securely unless cryptogrep knows otherwise. A key length, curve, group,
mode, padding or hash that is unknown never makes a rule hold, so
`aes.NewCipher(key)` passes a rule against keys below 112 bits of security
and `ecdsa.Sign` passes `policies/ecc-128.json`. An unknown algorithm leaves
the rules that ask about it undecided, so `cipher.NewGCM`'s status under
`policies/legacy.json` is unknown (see [Policies](#policies)). A key length,
curve, hash or protocol version written in the code, such as the `1024` in
`rsa.GenerateKey(rand.Reader, 1024)`, is evidence.

### Policies

A policy is a JSON file of rules that flag findings, such as uses of
algorithms or key sizes your organisation no longer allows. Check findings
against one or more policies with `--policy PATH` (repeatable), which every
scanning command takes. The `policies/` directory of this repository has
three:

- `policies/legacy.json` (`legacy`): what NIST SP 800-131A Rev. 2 and FIPS
  186-5 disallow or keep only for legacy use (less than 112 bits of security,
  Triple DES, SKIPJACK, DSA, RSA signatures with ANSI X9.31 padding, SHA-1
  signatures, RSA with PKCS #1 v1.5 encryption), broken algorithms NIST
  never approved (MD2, MD4 and MD5, also as the hash of a signature, MAC or
  KDF; DES, RC2, RC4, A5/1, A5/2, CMEA), 64-bit block ciphers (Sweet32), and
  TLS 1.1 and earlier.
- `policies/ecc-128.json` (`ecc-128`): elliptic-curve and pairing-based
  cryptography with at most 128 bits of security (NIST SP 800-186, SP 800-57).
- `policies/quantum-vulnerable.json` (`quantum-vulnerable`): public-key
  algorithms that are not post-quantum (NIST IR 8547).

```
cryptogrep report libraries --policy policies/legacy.json src/
cryptogrep scan --policy policies/quantum-vulnerable.json --fail-on violations src/
```

A policy has a `name`, which labels it in reports and JSON (two policies on
one command line cannot share it), a `description`, an optional `source`,
and a list of `rules`. Each rule has an `id`, a `message`, an optional
`source`, and `when`, an object of conditions that must all hold:

```json
{
    "name": "cnsa-like",
    "description": "Shaped like CNSA 2.0",
    "rules": [
        {
            "id": "QUANTUM-VULNERABLE",
            "message": "Use ML-KEM-1024 or ML-DSA-87.",
            "when": {"quantum_safe": false}
        },
        {
            "id": "RSA-3072",
            "message": "RSA keys must be at least 3072 bits.",
            "when": {"basis": "integer-factorization", "key_bits": {"lt": 3072}}
        },
        {
            "id": "AES-256",
            "message": "Use AES-256.",
            "when": {
                "basis": "symmetric",
                "primitive": ["block-cipher", "aead"],
                "security_bits": {"lt": 256}
            }
        },
        {
            "id": "SHA-384",
            "message": "Use SHA-384 or SHA-512.",
            "when": {"algorithm": ["SHA-1", "SHA-224", "SHA-256"]}
        }
    ]
}
```

Conditions name facts of a finding:

- Text facts: `asset_type`, `primitive`, `algorithm`, `family`,
  `operation`, `mode`, `padding`, `curve`, `group`, `hash`, `basis`,
  `protocol`, `version`, `related_material`, `material_format`, `library`,
  `module` and `symbol`. A condition is a value, a list of values (any of
  them), or `{"not": value or list}`. Values are the registry's IDs and the
  vocabulary's names, which are checked when the policy is loaded: `family`
  takes family IDs (`SHA-2`, not `SHA-256`), and `curve` takes curve IDs, not
  aliases (`Curve25519`, not `X25519`).
- Number facts: `key_bits` and `security_bits`. A condition is a number, a
  list of numbers, or an object of `lt`, `le`, `gt`, `ge` and `not`, all of
  which must hold.
- `quantum_safe`: `true` or `false`.
- `any`: a list of two or more condition objects, at least one of which must
  hold.

The facts are the finding's classification (as `scan` prints it), its
library, module and symbol, and the facts cryptogrep derives through its
algorithm registry: `family`, `basis`, `security_bits` and `quantum_safe`.
Parameters an algorithm fixes count as facts: X25519 has curve
`Curve25519`, and `RSAES-PKCS1` has padding `pkcs1v15`. Keys and other
related material that name their algorithm count as uses of it, so a key
parsed with `x509.ParsePKCS1PrivateKey` is an RSA use; on a classical curve
or group they are not quantum-safe. A use whose algorithm is unknown but
whose primitives are all among `hash`, `xof`, `kdf`, `mac`, `rng` and
`password-hash` is symmetric and quantum-safe, since every algorithm with
those primitives is.

Facts may be unknown, so a condition is true, false or unknown:

| The fact is | `"family": "3DES"`, `"security_bits": {"lt": 112}` | `{"not": …}`, or only `not` for a number |
|---|---|---|
| a value | whether it matches | whether it does not match |
| one of several values (`ECDSA or RSA`) | true if all match, false if none does, else unknown | the same for "does not match" |
| unknown | unknown | unknown |
| absent (does not apply) | false | true |

Findings are flagged only on evidence: a condition on a parameter
(`key_bits`, `security_bits`, `curve`, `group`, `mode`, `padding` or `hash`)
is false where the table says unknown, so it holds only when the value is
known to match. `aes.NewCipher(key)`, whose key length is chosen at run
time, does not have less than 112 bits of security; a key that is too
small is flagged when its length is known. A parameter with several
possible values is false unless all of them match: an RSA signature whose
hash is SHA-1 or SHA-256 is not a SHA-1 signature. An unknown algorithm, family,
primitive, basis or `quantum_safe` stays unknown.

A rule holds if all its conditions are true, does not hold if one is
false, and is unknown otherwise; `any` is true if one branch is true. A
finding *violates* a policy if one of its rules holds; otherwise the
policy's status is *unknown* if a rule is unknown, and *ok* if not. An
unclassified finding is unknown under every rule. A type that is only named,
in a declaration, a parameter or a composite literal, is never undecided: it
can violate a rule through what is known about it, but an unknown fact of a
named type does not make it undecided. Set `"flag_unknown":
true` on a policy, or on a rule (where it overrides the policy's), to flag
findings that are unknown under it like violations.

Reports highlight flagged findings in red with 💥: the rows of `report
libraries`, the titles of `report hotspots`, and the titles and rows of
`report algorithm` and `report operation`. `report policy` shows one table
per violated rule, titled by the policy and rule, and one table per policy
of the findings it cannot decide, titled `<policy> (Unknown)`. `scan` adds
each finding's results to the JSON (see [JSON output](#json-output)).

- `--only violations` or `--only unknown` (repeatable) keeps only the
  findings with that status under some policy. `report policy` then shows
  only the violation tables or only the Unknown tables.
- `--fail-on violations` or `--fail-on unknown` (repeatable) makes
  cryptogrep exit with status 3 when some finding has that status, counting
  every finding of the scan, also those `--only` leaves out. It prints how
  many, after the summary of unreadable paths. Status 3 wins over status 1.

### JSON output

`cryptogrep scan` prints a list of findings, indented with four spaces:

```json
{
    "uri": "file:///src/main.go#L15",
    "text": "cipher.NewGCM",
    "library": "crypto",
    "module": "crypto/cipher",
    "symbol": "NewGCM",
    "classification": {
        "asset_type": "algorithm",
        "primitive": "aead",
        "algorithm": "AES",
        "family": "AES",
        "mode": "gcm",
        "security_bits": {"unknown": "runtime-value"},
        "basis": "symmetric",
        "quantum_safe": true
    },
    "arguments": [
        {"position": 1, "uri": "file:///src/main.go#L14", "text": "aes.NewCipher"}
    ]
}
```

`uri` names the file and lines, or for a remote repository gives a permalink
at the scanned commit. `text` is the matched source text, and `symbol` the
catalog symbol in `module` of `library`. `classification` holds the facts
from the classification file and those derived from cryptogrep's algorithm
registry (`family`, `security_bits`, `basis`, `quantum_safe`). Facts that do
not apply are left out. A fact that applies but is not known is
`{"unknown": "<reason>"}`, with one of the reasons under [Unknown
values](#unknown-values). For `selected-by-argument` and
`selected-by-type-argument` it also has `"argument"`, the 1-based position
of the argument or type argument that selects the fact. `classification` is
`{}` for a call that is not a cryptographic asset, and left out for an
unclassified one.

`arguments` lists the arguments whose values cryptogrep read for the
finding: `position` (1-based, not counting a method's receiver), and either
`value`, the literal or constant's value as written, or `uri` and `text`,
the library call or constant it came from. A literal that the classification
does not list is included too, so you can see what was passed. `receiver`
gives the `uri` and `text` of the call that created a method's receiver,
when a fact came from it. Both are left out when empty.

With `--policy`, each finding also has `policies`, one result per policy in
the order given. For a `cipher.NewGCM(block)` whose `block` is a parameter,
with `--policy policies/ecc-128.json --policy
policies/quantum-vulnerable.json`:

```json
"policies": [
    {"policy": "ecc-128", "status": "ok"},
    {
        "policy": "quantum-vulnerable",
        "status": "unknown",
        "rules": [
            {
                "id": "QUANTUM-VULNERABLE",
                "unknown": {"quantum_safe": {"unknown": "selected-by-argument", "argument": 1}}
            }
        ]
    }
]
```

`status` is `violation`, `unknown` or `ok`. A violation lists the rules
that hold, with their messages; an unknown status lists the undecided rules
with the facts they could not decide, where a fact with several possible
values is the list of the values (`"basis": ["elliptic-curve",
"integer-factorization"]`) and an unclassified finding's facts are
`{"unknown": "unclassified"}`; `ok` lists no rules.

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
temporary directory that is removed when the scan ends, also when it is
stopped (see below). All the repositories are cloned before scanning
starts, so they take up their combined size on disk until the scan ends.
The same commit of a repository is scanned only once, even if it is given
more than once. Only the commit to scan is fetched, without history. A
server cannot fetch an abbreviated commit ID on its own, so for one (like
`@27282b6`) the whole repository is fetched instead, which can take long for
a large repository. There is no size limit. Files from a remote repository
are never cached. Their `uri` in `scan` output is a permalink to the lines
at the scanned commit, such as
`https://github.com/FiloSottile/age/blob/27282b6f4feedd127d810e21e119d1ca61fcbadb/x25519.go#L190`,
and the reports show paths relative to the repository root.

git runs without prompting: it does not ask for credentials in the
terminal, through an askpass program (such as an IDE's) or through Git
Credential Manager. A private repository can be cloned over SSH with a key
from your SSH agent, or over https with a credential helper that answers
without asking; credentials in the URL are not accepted. Your SSH command
(`GIT_SSH_COMMAND`, `core.sshCommand` or `GIT_SSH`) is used, and OpenSSH
runs in batch mode, so an SSH host whose key is not yet known fails;
connect to it once with `ssh` first. Another SSH client, such as PuTTY's
`plink`, is not told to run without prompts. Symlinks in the
repository are checked out as plain files containing the link target, so
they are not followed. Git LFS files are not downloaded and submodules are
not fetched, so neither is scanned.

An unsupported host or a malformed repository is reported before anything
is cloned, with exit status 2. If a repository cannot be cloned, for
example because it or the ref does not exist, cryptogrep stops with
`cannot clone '<url>'` and exit status 1; run `git clone` on the URL to see
why. If git is missing, it stops with `failed to run git` and exit status 1.

A scan stopped with Ctrl-C exits with status 1. One stopped with SIGTERM or
SIGHUP, for example by `kill` or by closing the terminal, exits silently
with status 128 plus the signal number (143 or 129). In each case git is
stopped and the temporary directories are removed first.

### The cache

Results are cached per file in `./cryptogrep.db`. A file is parsed again when
it changes, when a header it includes changes or appears, when cryptogrep
itself changes, or when the catalogs change, since they give the types that
cryptogrep follows. Classification files and `--ignore-algorithms` are not
part of the cache, so editing them takes effect without parsing again. Use
`--cache-path PATH` (`-c`) to move the cache, or `--no-cache` to disable it.
Several scans can use one cache at the same time. If the cache cannot be used
when it is opened or during a scan, for example because another program keeps
it busy, cryptogrep logs a warning and carries on without it. If cryptogrep
says the file does not seem to be a cryptogrep cache, delete it or pass
`--no-cache`.

## Adding libraries

A library is described by two JSON files in `<dir>/<language>/`: a catalog,
`<library>.json`, that lists its symbols, and a classification file,
`<library>.classification.json`, that says what they are and do.

The catalog lists the symbols by module (Go import path or C/C++ header):

```json
{
    "library": "Example",
    "version": 3,
    "modules": {
        "example.com/crypto/aead": {
            "version": "v2.1.0",
            "commit": "4c3f9a2e8b1d7f60a5e2c9b8d4f1a3e7c6b5d2f0",
            "paths": ["example.com/crypto/aead", "example.com/crypto/v2/aead"],
            "symbols": ["NewAESGCM", "Open", "Seal"]
        }
    }
}
```

`version` is the version of the library that the module was taken from, and
`commit` the commit of the library's Git checkout, if it was built from one.
`paths` is optional and lists the import paths or header names under which
the module's symbols can be used (e.g. a library's v1 and v2 import paths, or
the headers that include the module's header). C++ symbols are listed by their full qualified name, e.g.
`Botan::HashFunction::create`.

A module can also say what types its symbols have, so that cryptogrep can
follow values through method calls and fields: `types` lists each type with
its base types (in Go, the interfaces it embeds), `returns` gives the result
types of functions and methods by position (`null` where the type is not one
a catalog describes), and `fields` the types of fields, variables and
constants. A type is written `{"module": "crypto/cipher", "name": "AEAD"}`.
Members of a type are named `Type.member` (`AEAD.Seal`), and in C++
`Type::member` (`Botan::HashFunction::update`). A field that has a type in
`fields` but is not one of the module's `symbols` is followed, as in
`cert.PublicKey.N`, but reading or setting it is not reported.
`parameters` gives the parameter names of functions, methods and types (for
their constructors) in the order of their positions, so that keyword
arguments can be matched to positions, e.g. `"new": ["key", "msg",
"digestmod"]`.
`argument_returns` gives result types that depend on an argument's value:
for a function, the argument's position and, per string, integer or constant
value, the result types. With `"named_type": true` instead of values, the
result is of the type that the argument names, as in Java's
`kf.getKeySpec(key, RSAPublicKeySpec.class)`; `build` writes it for generic
Java methods that return the type of a `Class<T>` parameter.

```json
"crypto/cipher": {
    "version": "go1.27.5",
    "symbols": ["AEAD", "AEAD.Seal", "NewGCM"],
    "types": {"AEAD": []},
    "returns": {"NewGCM": [{"module": "crypto/cipher", "name": "AEAD"}, null]}
}
```

`cryptogrep build` generates the catalog from the library's source code. It
lists the library's exported Go functions, types, methods, variables and
constants with their types, or the functions, types, function-like macros and
macro aliases (`#define OLD_NAME new_name`) declared in its C/C++ headers,
C++ classes with their public members and bases, all with fully qualified
names (`Botan::HashFunction::create`). A header's module also lists, in
`paths`, every header of the library that includes it.
Struct fields are listed only if they match a `--field` pattern
(`<module>.<type>.<field>`, e.g. `'crypto/tls.Config.InsecureSkipVerify'`), so
that a catalog lists only the fields whose use matters. Methods that the
library's types inherit from other code, such as `Write` from Go's `io.Writer`
in `hash.Hash`, are copied onto those types when that code is given with
`--types-from` (for Go, the standard library's `src` directory). The commands
that build the catalogs shipped with cryptogrep are in `scripts/catalogs/`.

```
cryptogrep build -l go -n Example --library-version v2.1.0 path/to/library \
    --library-prefix example.com/crypto --types-from path/to/go/src \
    --field 'example.com/crypto/aead.Config.*' > example.json
```

Every module records `--library-version`, and the commit checked out in the
Git repository that contains the library's path, if there is one.

For Go, `--library-prefix` is the module path, which is joined to each
package directory with a slash. Code the go tool ignores (`testdata` and
`vendor` directories, and files and directories whose names start with `_` or
`.`) and `internal` packages are skipped.

For C/C++, the module is the header's path after an `include/` directory, or
its path relative to the library root. Headers are parsed with the C++
grammar unless `--grammar c` says they are C. Object-like macros that are
constants (`#define SHA256_DIGEST_LENGTH 32`) are listed only if they match
a `--constant` pattern; `scripts/catalogs/cpp-openssl.sh` selects the
protocol versions, the identifiers of hashes, curves, groups, key types and
signature schemes, padding and direction selectors, and cipher modes.
Headers generated at build time or that declare functions through macros
should be generated and preprocessed first;
`scripts/catalogs/cpp-openssl.sh` shows how (it needs perl, make and a C
compiler).

For Python, the module is the file's dotted path relative to the library
root (`cryptography/hazmat/primitives/hashes.py` is
`cryptography.hazmat.primitives.hashes`), and a stub (`.pyi`) is read
instead of the source next to it. Names a module re-exports (`from m import
n as n`, names in `__all__`, `X = m.n`) are listed once, in the module with
the shortest path, whose `paths` then include the other modules. Private
names and modules (starting with `_`) are not listed, unless a public module
re-exports them, a listed function returns them or they match a `--private`
pattern (`'ssl._create_unverified_context'`); members of private base
classes are copied onto the public classes. Where overloads or version
branches give different result types, the result is their nearest common
base class, or unknown. The commands in `scripts/catalogs/python-*.sh` build
the shipped catalogs from typeshed's stubs and the libraries' source.

For Java, the module is the package that the file declares, and public and
protected classes, interfaces, enums and records, including nested ones
(`KeyStore.PrivateKeyEntry`), are listed with their public and protected
methods, static fields and enum constants. Instance fields are listed only
if they match a `--field` pattern. Type arguments are left out of type
names, and a generic method that returns the type of its `Class<T>`
parameter is recorded with `named_type`. `META-INF` directories (copies of
classes for other Java versions in multi-release sources jars),
`module-info.java` and `package-info.java` are skipped. The commands in
`scripts/catalogs/java-*.sh` build the shipped catalogs from the OpenJDK
sources and Maven Central sources jars.

The classification file is written by hand. For each module, it gives a
`default` classification, classifications by symbol prefix, and
classifications of single symbols. A symbol gets its own entry if it has
one, else the entry of the longest prefix it starts with, else the default;
entries are not merged. A module's `version` is the catalog version of the
module that its classifications were reviewed against. A symbol's own entry
can also be a list of two or more classifications: each use of the symbol is
then a use of each of them, with one finding per classification. A TLS cipher
suite constant such as `TLS_RSA_WITH_RC4_128_SHA` is classified this way, as
an RSA, an RC4 and an HMAC-SHA-1 use.

```json
{
    "library": "Example",
    "version": 3,
    "modules": {
        "example.com/crypto/aead": {
            "version": "v2.1.0",
            "default": {"note": "buffer helpers"},
            "prefixes": {
                "New": {
                    "primitive": "aead",
                    "algorithm": {"unknown": "selected-by-argument", "argument": 1}
                }
            },
            "symbols": {
                "NewAESGCM": {"algorithm": "AES-GCM", "key_bits": 256},
                "Seal": {"primitive": "aead", "algorithm": {"unknown": "set-elsewhere"}, "operation": "encrypt"}
            }
        }
    }
}
```

A classification is an object of facts: `asset_type` (`algorithm` when an
algorithm fact is given), `primitive`, `algorithm` (an ID from cryptogrep's
registry in `src/cryptogrep/data/algorithms.json`), `operation`, `mode`,
`padding`, `key_bits`, `curve`, `group`, `hash`, `protocol`, `version`,
`related_material` and `material_format`, plus a free-text `note`.
`primitive`, `algorithm` and `operation` can be a list of two or more
values. Leave out facts that do not apply; give a fact that applies but is
not fixed by the symbol as unknown with one of the reasons listed under
[Unknown values](#unknown-values), adding `"argument"` (1-based) for
`selected-by-argument` and `selected-by-type-argument`. `{}` means the
symbol is not a cryptographic asset. The JSON Schemas in
`src/cryptogrep/data/` describe both files, and cryptogrep rejects files
that do not follow them or that name unknown algorithms, curves, groups,
modules or symbols.

A classification can say how argument values fill the facts it marks
`selected-by-argument`: `"arguments": {"2": {"integer": "key_bits"}}` reads
an integer literal as the key length (`{"fact": "key_bits", "unit":
"bytes"}` for lengths in bytes); `"strings"`, `"integers"` and `"constants"`
map a string literal, an integer literal or a constant of the same library
to the facts it selects, or to a list of classifications when the value
names several algorithms that are each used; `"case": "insensitive"`
compares strings without regard to case, and `"split": {"separator": ":",
"join": "list"}` reads a list such as `"X25519:P-256"` part by part
(`"join": "merge"` combines the parts' facts, as in `"AES/GCM/NoPadding"`).
`"whole"` lists names that are looked up as a whole before the string is
split, for names whose parts do not add up to their meaning: in the JDK,
`"AES"` alone means ECB mode, and `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`
is RSA-OAEP, not RSA in ECB mode.
A file's `"tables"` hold value tables that several rules use with `{"table":
"<name>"}`. An argument that is a library call or constant fills a fact from
that call's or constant's own facts without a rule; a hash function argument
(`crypto.SHA256`, `sha256.New`) fills `hash`.

To use a library without changing cryptogrep, put its files in
`<dir>/<language>/` (`<dir>/go/example.json` and
`<dir>/go/example.classification.json`) and pass `--catalog <dir>`.
Classification files are read after every catalog, so a classification file
in `<dir>` can cover a built-in library's symbols, and the built-in
classification files cover symbols that a catalog in `<dir>` adds to their
modules. Each rule may be classified by only one file. To ship a library
with cryptogrep, add its files to `src/cryptogrep/catalogs/<language>/`,
with fixtures (see [`doc/developing.md`](doc/developing.md)).

## Supported languages

C/C++, Go, Java and Python. See [`doc/developing.md`](doc/developing.md) for how
to add a language.

## Troubleshooting

Cryptogrep logs its progress to stderr. Set `LOG_LEVEL` to `TRACE`, `DEBUG`,
`INFO` (the default), `WARNING` or `ERROR` to see more or less, e.g.
`LOG_LEVEL=DEBUG cryptogrep scan`. At `DEBUG`, cryptogrep also logs each
excluded path.
