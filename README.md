# Cryptogrep

[![CI](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml/badge.svg)](https://github.com/trailofbits/cryptogrep/actions/workflows/ci.yaml)

Find and audit use of cryptographic APIs in your code base, without building it.

Cryptogrep reads your source code and finds the calls into known
cryptographic libraries. For each call, it tells you the algorithm, what the
call does, and how strong it is. It does not need to build or run your code.

## Install and run

### Installing

Cryptogrep needs Python 3.11 or later.

```
uv tool install git+https://github.com/trailofbits/cryptogrep
# or
pipx install git+https://github.com/trailofbits/cryptogrep
```

Language grammars are downloaded the first time each language is scanned.

### Scanning a code base

Run a report on a directory:

```
cryptogrep report libraries src/
```

Every command scans the current directory if you give it no paths. You can
give files, directories or remote Git repositories. Run any command with
`--help` to see all its options.

The commands:

- `cryptogrep report libraries`: the libraries used, and for each library
  the algorithms it is used for and how often.
- `cryptogrep report hotspots`: for each algorithm, the files that use it
  the most.
- `cryptogrep report algorithms -a 'AES*'`: every use of the algorithms that
  match a glob. The default glob is `*`, which shows every finding.
- `cryptogrep report operations -o 'sign'`: every use of the operations that
  match a glob. A use with several possible operations is listed under each
  one. Uses whose operation is not known come last, under `unknown`. Uses
  without an operation are left out.
- `cryptogrep report policies --policy PATH`: the findings that break each rule
  of a policy (see [Policies](#policies)).
- `cryptogrep scan`: all findings as JSON, for other tools (see
  [`doc/output.md`](doc/output.md)).

Reports show each use as `relative/path#L12-L14`.

### Reading a report

Each finding has four columns:

| Column | What it shows | Example |
|---|---|---|
| Algorithm | The algorithm, curve or protocol | `AES-256-GCM`, `P-256`, `TLS 1.2` |
| Type | What kind of thing the call uses | `AEAD`, `private key`, `certificate` |
| Operation | What the call does | `encrypt`, `sign or verify` |
| Bits | The security strength in bits, from NIST | `128` |

A few values have a special meaning:

- `library` in the Type column: the call is not a cryptographic asset, for
  example a call that sets up the library.
- `unclassified` in the Type column: cryptogrep knows the symbol but not yet
  what it does.
- `ECDSA or RSA`: the call can use either one.
- An empty cell: the fact does not apply, or cryptogrep cannot tell it from
  the code. For example, `aes.NewCipher(key)` has an empty Bits cell,
  because the key length is only known at run time.

[`doc/output.md`](doc/output.md) explains each column in detail, and why a
value can be unknown.

### Scanning a remote repository

Give a repository URL instead of a path:

```
cryptogrep scan https://github.com/FiloSottile/age@27282b6
cryptogrep report libraries git@gitlab.com:group/subgroup/repo.git@v1.2.0
```

What you can give:

- Hosts: github.com, gitlab.com, bitbucket.org and codeberg.org.
- URL forms: `https://HOST/OWNER/REPO`,
  `ssh://[USER@]HOST[:PORT]/OWNER/REPO` or `USER@HOST:OWNER/REPO`. `REPO`
  may end in `.git`. GitLab repositories may be in subgroups.
- A branch, tag or commit after `@`. Without one, cryptogrep scans the
  default branch.
- Local and remote paths together, in one command.

How it works:

- Cryptogrep clones each repository with `git`, so git must be installed.
- It clones all repositories before it starts scanning. They use their
  combined size on disk until the scan ends.
- The clones are in temporary directories. Cryptogrep removes them when the
  scan ends, also when you stop it.
- It fetches only the commit to scan, without history. An abbreviated
  commit, like `@27282b6`, is an exception: cryptogrep then fetches the whole
  repository, which can take long. There is no size limit.
- It scans each commit only once, even if you give it twice.
- Files from a remote repository are never cached.
- Reports show paths relative to the repository root. In `scan` output, the
  `uri` is a permalink to the lines at the scanned commit, such as
  `https://github.com/FiloSottile/age/blob/27282b6f4feedd127d810e21e119d1ca61fcbadb/x25519.go#L190`.
- Symlinks in the repository are checked out as plain files, so they are
  not followed.
- Git LFS files and submodules are not fetched, so they are not scanned.

Private repositories:

- git never asks for credentials: not in the terminal, not through an
  askpass program (such as an IDE's), and not through Git Credential
  Manager.
- Over SSH, use a key from your SSH agent.
- Over https, use a credential helper that answers without asking.
- Credentials in the URL are not accepted.
- Cryptogrep uses your SSH command (`GIT_SSH_COMMAND`, `core.sshCommand` or
  `GIT_SSH`). OpenSSH runs in batch mode, so it fails for a host whose key
  it does not know yet. Connect to the host once with `ssh` first.
- Other SSH clients, such as PuTTY's `plink`, are not told to run without
  prompts.

When something goes wrong:

- An unsupported host or a malformed URL stops cryptogrep before it clones
  anything, with exit status 2.
- If a repository cannot be cloned, cryptogrep stops with
  `cannot clone '<url>'` and exit status 1. For example, the repository or
  the ref may not exist. Run `git clone` on the URL to see why.
- If git is missing, cryptogrep stops with `failed to run git` and exit
  status 1.
- Ctrl-C stops the scan with exit status 1.
- SIGTERM and SIGHUP (from `kill`, or from closing the terminal) stop the
  scan silently, with exit status 128 plus the signal number (143 or 129).
- In each case, cryptogrep stops git and removes the temporary directories
  first.

### Main options

- `-l LANGUAGE` scans only one language. Repeat it for several, e.g.
  `-l go -l python`.
- `--exclude PATTERN` skips files and directories that match a
  gitignore-like pattern. The pattern is relative to each scanned directory.
  A pattern without a slash matches at any depth: `--exclude vendor` skips
  every `vendor` directory. Repeat it for several patterns.

  Cryptogrep scans installed dependencies too. To scan only your own
  code, leave out `node_modules`:

  ```
  cryptogrep scan --exclude node_modules/ .
  ```

  Cryptogrep scans dependencies that are checked out in the project
  too. To scan only your own code, leave them out:

  ```
  cryptogrep scan --exclude Pods/ --exclude Carthage/ --exclude .build/ .
  ```

- `--ignore-algorithms REGEX` drops findings whose Algorithm cell matches a
  regular expression. Case does not matter. Example:
  `--ignore-algorithms '^(MD5|SHA-1)$'`.
- `--policy PATH`, `--only` and `--fail-on` check findings against a policy
  (see [Policies](#policies)).
- `--catalog PATH` adds your own library descriptions (see
  [Adding a library](#adding-a-library)).
- `--cache-path PATH` (`-c`) moves the cache. Cryptogrep caches results per
  file in `./cryptogrep.db` by default.
- `--no-cache` turns the cache off.

Other behavior:

- Symlinked directories are not followed.
- If a file or directory cannot be read, cryptogrep logs a warning, scans
  everything else, and exits with status 1.

## What's covered

Cryptogrep knows these libraries:

| Language | Libraries |
|---|---|
| C/C++ | CommonCrypto, GnuTLS, libgcrypt, libsodium, libtomcrypt, mbedtls, Monocypher, NaCl, Nettle, OpenSSL, Security, Sweet B, tweetnacl, Windows Crypto API |
| Go | `crypto` (standard library), Tink, x/crypto |
| Java | Android (Keystore, biometrics, TLS), AndroidX Biometric, AndroidX Security, Bouncy Castle, JDK (`java.security`, `javax.crypto`, `javax.net.ssl`) |
| JavaScript/TypeScript | jose, jsonwebtoken, Node.js (`crypto`, `tls`), Web Crypto (`crypto.subtle`) |
| Python | bcrypt, cryptography, `hashlib`, `hmac`, `secrets`, `ssl` (standard library) |
| Swift | CommonCrypto, CryptoKit (also swift-crypto's `Crypto`), CryptoExtras, Security |

For most libraries, cryptogrep knows what every function does:

- Fully described: OpenSSL, CommonCrypto, Security, and all the Go,
  Java, JavaScript, Python and Swift libraries.
- Partly described: the other C/C++ libraries. Cryptogrep finds their uses,
  but most show `unclassified` in the Type column.

Matching is exact. A use is reported only if its name, found through the
file's imports or includes, is a known library symbol.

Cryptogrep also reads argument values when they are written in the code. For
example, `rsa.GenerateKey(rand.Reader, 1024)` is reported as a 1024-bit RSA
key. It reads literals, constants, and values returned by library calls.

The lists below say what each language supports. The full details and the
known gaps are in [`doc/developing.md`](doc/developing.md).

### C/C++

C files are parsed as C. Headers that an Objective-C file includes are
read as Objective-C, so their `#import` and `@import` count. All other
files are parsed as C++.

Objective-C files (`.m`) are read like C: calls of C functions, such as
CommonCrypto's and the Security framework's, are found; Objective-C
messages (`[object method]`) and `.mm` files are not. `@{…}` dictionary
literals and prefix headers (`.pch`) are not read.

Supported:

- Calls, and functions used as values.
- Types in declarations, parameters, casts and template arguments.
- Local includes (`#include "..."`), relative to the including file.
- Everything a library header includes. Example: `EVP_MD_CTX` counts in a
  file that includes `<openssl/evp.h>`.
- Calls inside `#define` bodies.
- Every branch of `#if`.
- In C++: namespaces, namespace aliases, `using` and type aliases.
- In C++: method calls on values of a known type, such as
  `hash->update(...)`. This includes constructions (`Botan::AES_128 aes;`),
  members of the file's own classes, and smart pointers.

Not supported:

- System includes (`#include <...>`) of the scanned project.
- Uses of a macro. Macros are not expanded.
- Method calls on values whose type is unknown.
- Overloads. All overloads of a function share one name.
- Operator overloading and argument-dependent lookup.
- Element types of containers, as in `for (auto &c : certs)`.

### Go

Supported:

- Imports.
- Method calls, such as `gcm.Seal`.
- Field reads and writes, such as `cfg.InsecureSkipVerify`.
- Function parameters.
- Package variables and constants, such as `tls.VersionTLS10`.

Not supported:

- Element types of slices, maps and channels, except in composite literals.
- Members of generic type parameters.
- Method expressions, such as `(*T).M`.
- Values, types and methods declared in another file of the package.

### Java

Supported:

- Imports: single-type, on-demand (`import javax.crypto.*;`) and static.
- Fully qualified names, such as
  `java.security.MessageDigest.getInstance(...)`.
- Method calls on variables, parameters and fields with a declared type,
  and on `var`. Example: `cipher.doFinal(...)`.
- Constructions, such as `new SecretKeySpec(key, "AES")`.
- Method references, casts, `instanceof` and `switch` patterns.
- Types in declarations, `extends`, `implements`, generic arguments, class
  literals and `catch` clauses.
- Members that the file's own classes inherit from library classes.
- `final` fields set to a literal, as argument values. Example:
  `Cipher.getInstance(TRANSFORMATION)` reads `TRANSFORMATION`.
- Android's crypto APIs: the Android Keystore
  (`KeyGenParameterSpec`, `KeyProperties`), biometric `CryptoObject`s,
  `EncryptedSharedPreferences`, and Android's TLS helpers.
- Library constants joined into a string. Example:
  `KeyProperties.KEY_ALGORITHM_AES + "/" + KeyProperties.BLOCK_MODE_GCM + "/NoPadding"`
  is read as `AES/GCM/NoPadding`.

Not supported:

- Values whose type is unknown, such as untyped lambda parameters and
  elements of arrays and collections.
- Values held in fields that are not `final`.
- Overloads. All overloads of a method are one symbol.
- Reflection (`Class.forName`), annotation processors and code generated by
  Lombok.
- Kotlin, Scala and Groovy files.

### JavaScript and TypeScript

Supported:

- Imports of every kind: `import`, `require("...")`, `import("...")`
  with a literal name, and TypeScript's `import x = require("...")`.
- The global `crypto` object, also as `window.crypto` and
  `globalThis.crypto`.
- Method calls on values of a known type, such as `hash.update(...)`.
  Cryptogrep follows types through assignments, TypeScript
  annotations, `await`, branches, loops and `try`.
- Constructions and the file's own classes.
- Options written as objects, such as
  `subtle.encrypt({ name: "AES-GCM", iv }, key, data)` or
  `tls.connect({ minVersion: "TLSv1.2" })`.
- Types in annotations, `extends`, `implements` and `as`.

Not supported:

- Values whose type is unknown, such as untyped callback parameters
  (`.then(key => ...)`) and elements of arrays.
- Names computed at run time: `require(name)`, `crypto[name]`.
- Names defined in another file of the project, and bundler or
  `tsconfig.json` path aliases.
- Prototype changes and `Object.assign` mixins.
- Vue and Svelte files.

### Python

Supported:

- Imports where they run: `import`, `from` imports, aliases,
  `from m import *`, and `importlib.import_module` with a literal name.
- Method calls on values of a known type, such as `key.sign(...)`.
  Cryptogrep follows types through assignments, annotations, `with`,
  branches, loops and `try`.
- Attributes, such as `ctx.verify_mode = ssl.CERT_NONE`.
- Constructions, such as `Cipher(algorithms.AES(key), mode)`.
- Functions used as values, such as `hashlib.sha256` in
  `hmac.new(key, msg, hashlib.sha256)`.
- Types in annotations and `isinstance` checks.
- Keyword arguments.

Not supported:

- A value that can have several types, such as the key that
  `load_pem_private_key` returns. An annotation, `typing.cast` or an
  `isinstance` check fixes this.
- Element types of containers.
- Values returned as tuples.
- `__getattr__` and monkey-patching.
- Names defined in another file of the project.

### Swift

Supported:

- Imports, also of frameworks that bring in others: `import Foundation`
  or `import UIKit` makes the Security functions visible, as in Swift.
- Method calls on values of a known type, such as `AES.GCM.seal(...)` or
  `hash.update(data:)`. Cryptogrep follows types through declarations,
  `try`, `await`, optionals, `if let`, `guard let` and casts.
- The file's own types and extensions, and generic code such as
  `func f<H: HashFunction>(...)`.
- Values that choose an algorithm: labeled arguments, members such as
  `.bits256` or `.ecdsaSignatureMessageX962SHA256`, type arguments such as
  `HMAC<SHA256>`, and dictionaries of Security attributes such as
  `[kSecAttrKeyType: kSecAttrKeyTypeRSA]`.

Not supported:

- C functions made visible by a bridging header or a framework's umbrella
  header instead of an `import`.
- Names defined in another file of the project, including a project type
  with the same name as a library type.
- Modules that another module re-exports (`@_exported import`).
- Values whose type is unknown, such as closure parameters without a type
  (`{ key in ... }`, `$0`) and array elements.
- Other Swift libraries, such as CryptoSwift.

## Policies

A policy is a JSON file of rules. Each rule flags findings, such as
algorithms or key sizes your organisation no longer allows.

```
cryptogrep report libraries --policy policies/legacy.json src/
```

Every scanning command takes `--policy PATH`. Repeat it to check several
policies.

### Included policies

The `policies/` directory has three policies:

- `policies/legacy.json` flags what NIST no longer allows or allows only for
  legacy use (SP 800-131A Rev. 2, FIPS 186-5):
  - less than 112 bits of security
  - Triple DES and SKIPJACK
  - DSA, RSA signatures with ANSI X9.31 padding, and SHA-1 signatures
  - RSA encryption with PKCS #1 v1.5 padding
  - broken algorithms NIST never approved: MD2, MD4 and MD5 (also inside a
    signature, MAC or KDF), DES, RC2, RC4, A5/1, A5/2 and CMEA
  - 64-bit block ciphers (Sweet32)
  - TLS 1.1 and earlier
  - JSON Web Tokens with the algorithm `none`, which have no signature
- `policies/ecc-128.json` flags elliptic-curve and pairing-based
  cryptography with 128 bits of security or less (NIST SP 800-186,
  SP 800-57).
- `policies/quantum-vulnerable.json` flags public-key algorithms that are not
  post-quantum (NIST IR 8547).

### Writing a policy

A policy names its rules. Each rule says when it applies, in `when`:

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

The policy:

- `name`: shown in reports and JSON. Two policies in one command cannot
  have the same name.
- `description`, and an optional `source`.
- `rules`: the list of rules.

Each rule:

- `id` and `message`: shown when the rule flags a finding.
- `source`: optional.
- `when`: conditions on the finding. All of them must hold.
- `flag_unknown`: optional, see [Unknown results](#unknown-results).

### Conditions

Each condition names a fact of the finding:

- Text facts: `asset_type`, `primitive`, `algorithm`, `family`,
  `operation`, `mode`, `padding`, `curve`, `group`, `hash`, `basis`,
  `protocol`, `version`, `related_material`, `material_format`, `library`,
  `module` and `symbol`.
  - Give a value: `"algorithm": "SHA-1"`.
  - Or a list, where any value matches: `"algorithm": ["SHA-1", "MD5"]`.
  - Or `not`: `"mode": {"not": "gcm"}`.
- Number facts: `key_bits` and `security_bits`.
  - Give a number, a list of numbers, or limits:
    `"key_bits": {"lt": 2048}`.
  - The limits are `lt`, `le`, `gt`, `ge` and `not`. All of them must hold.
- `quantum_safe`: `true` or `false`.
- `any`: a list of two or more sets of conditions. At least one set must
  hold.

Values are checked when the policy is loaded. Use the names that
cryptogrep's algorithm list uses:

- `family` takes family names: `SHA-2`, not `SHA-256`.
- `curve` takes curve names, not other names for them: `Curve25519`, not
  `X25519`.

Where the facts come from:

- The finding's classification, as `scan` prints it.
- The finding's `library`, `module` and `symbol`.
- Facts that cryptogrep adds from the algorithm: `family`, `basis`,
  `security_bits` and `quantum_safe`.
- Parameters that an algorithm fixes. Example: X25519 has curve
  `Curve25519`.
- Keys name their algorithm. Example: a key read with
  `x509.ParsePKCS1PrivateKey` counts as an RSA use. Keys on a classical
  curve or group are not quantum-safe.
- Hashes, MACs, KDFs, random number generators and password hashes are
  always quantum-safe, even when the algorithm is not known.

[`doc/output.md`](doc/output.md) has the details.

### Unknown results

Cryptogrep cannot always tell a fact from the code. A rule can then be
unknown for a finding. Each finding gets one status per policy:

- violation: a rule holds.
- unknown: no rule holds, but a rule could not be decided.
- ok: no rule holds, and every rule was decided.

Cryptogrep flags a finding only on evidence:

- An unknown key length, curve, group, mode, padding or hash never makes a
  rule hold. Example: `aes.NewCipher(key)` passes a rule against keys below
  112 bits, because the key length is only known at run time.
- A parameter with several possible values makes a rule hold only if all
  values match. Example: an RSA signature whose hash is SHA-1 or SHA-256 is
  not a SHA-1 signature.
- An unknown algorithm, family, primitive, basis or `quantum_safe` leaves
  the rule unknown. Example: `cipher.NewGCM(block)` is unknown under
  `quantum-vulnerable` when `block` is a parameter.
- An unclassified finding is unknown under every rule.
- A type that is only named, in a declaration, a parameter or a composite
  literal, is never unknown. It can still break a rule through what is
  known about it.

To flag unknown findings like violations, set `"flag_unknown": true` on the
policy, or on a rule. A rule's setting overrides the policy's.

The exact rules for unknown facts are in [`doc/output.md`](doc/output.md).

### Policy results

Reports mark flagged findings in red with 💥.

`report policies` shows:

- one table per broken rule, titled by the policy and the rule.
- one table per policy for the findings it cannot decide, titled
  `<policy> (Unknown)`.

`scan` adds each finding's policy results to the JSON (see
[`doc/output.md`](doc/output.md)).

Two options act on the results:

- `--only violations` or `--only unknown` keeps only findings with that
  status under some policy. `report policies` then shows only the violation
  tables, or only the Unknown tables. You can repeat it.
- `--fail-on violations` or `--fail-on unknown` makes cryptogrep exit with
  status 3 when a finding has that status. It counts every finding, also
  those that `--only` hides. It prints how many, after the list of paths it
  could not read. You can repeat it. Status 3 wins over status 1.

```
cryptogrep scan --policy policies/quantum-vulnerable.json --fail-on violations src/
```

## Adding a library

Cryptogrep describes each library with two JSON files:

- A catalog, `<library>.json`. It lists the library's functions, types and
  constants.
- A classification file, `<library>.classification.json`. It says what each
  of them is and does: the algorithm, the operation and the strength.

The steps:

1. Build the catalog from the library's source code with `cryptogrep
   build`. Review it.

   ```
   cryptogrep build -l go -n Example --library-version v2.1.0 path/to/library \
       --library-prefix example.com/crypto > example.json
   ```

   The commands for the libraries that ship with cryptogrep are in
   `scripts/catalogs/`.
2. Write the classification file by hand. `scripts/classify.py` helps you
   draft and check it.
3. Add a test file under `tests/fixtures/<language>/` that calls a few of
   the library's functions. Mark each line with the findings it should
   give.

To use the library, put both files in `<dir>/<language>/` and pass
`--catalog <dir>`:

```
cryptogrep report libraries --catalog my-catalogs src/
```

Here `my-catalogs/go/example.json` and
`my-catalogs/go/example.classification.json` describe a Go library.

To ship the library with cryptogrep, add its files to
`src/cryptogrep/catalogs/<language>/`.

More detail:

- [`doc/catalogs.md`](doc/catalogs.md): the file formats, and `build` for
  each language.
- [`doc/developing.md`](doc/developing.md): each step in detail, and how to
  add a language.

## Troubleshooting

Cryptogrep logs its progress to stderr. To see more or less, set `LOG_LEVEL`
to `TRACE`, `DEBUG`, `INFO` (the default), `WARNING` or `ERROR`:

```
LOG_LEVEL=DEBUG cryptogrep scan
```

At `DEBUG`, cryptogrep also logs each excluded path.

Cache problems:

- If the cache cannot be used, for example because another program keeps
  it busy, cryptogrep logs a warning and scans without it.
- If cryptogrep says the file does not seem to be a cryptogrep cache, delete
  it or pass `--no-cache`.
