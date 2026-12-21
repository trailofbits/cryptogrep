# Catalogs and classifications

Cryptogrep describes each library with two JSON files in
`<dir>/<language>/`:

- a catalog, `<library>.json`, which lists the library's symbols.
- a classification file, `<library>.classification.json`, which says what
  each symbol is and does.

`cryptogrep build` writes the catalog. You write the classification file by
hand. The JSON Schemas in `src/cryptogrep/data/` describe both files.
Cryptogrep rejects files that do not follow them, or that name unknown
algorithms, curves, groups, modules or symbols.

## The catalog

The catalog lists the symbols by module. A module is a Go import path, a
C/C++ header, a Python module or a Java package.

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

Each module has:

- `version`: the version of the library that the module was taken from.
- `commit`: the commit of the library's Git checkout, if it was built from
  one.
- `paths` (optional): the import paths or header names under which the
  module's symbols can be used. Examples: a library's v1 and v2 import
  paths, or the headers that include the module's header.
- `symbols`: the names. C++ symbols use their fully qualified name, such as
  `Botan::HashFunction::create`.

### Types

A module can also give the types of its symbols. Cryptogrep uses them to
follow values through method calls and fields.

```json
"crypto/cipher": {
    "version": "go1.27.5",
    "symbols": ["AEAD", "AEAD.Seal", "NewGCM"],
    "types": {"AEAD": []},
    "returns": {"NewGCM": [{"module": "crypto/cipher", "name": "AEAD"}, null]}
}
```

- A type is written `{"module": "crypto/cipher", "name": "AEAD"}`.
- Members of a type are named `Type.member` (`AEAD.Seal`), and in C++
  `Type::member` (`Botan::HashFunction::update`).
- `types`: each type with its base types. In Go, the bases are the
  interfaces it embeds.
- `returns`: the result types of functions and methods, by position. `null`
  is a type that no catalog describes.
- `fields`: the types of fields, variables and constants. In Go's
  `crypto/tls` module, `"Config.MinVersion": null` identifies a field
  even though the catalog has no type for its value. This lets the plugin
  distinguish a field read from a method reference. A typed field outside
  `symbols` can help resolve a chain such as `cert.PublicKey.N`, but reading
  or setting that field produces no finding of its own.
- `parameters`: the parameter names of functions, methods and types (for
  their constructors), in order. Cryptogrep uses them to match keyword
  arguments to positions. Example: `"new": ["key", "msg", "digestmod"]`.
  A parameter that is given by position only, such as Swift's unlabeled
  parameters, is named `_`: `"AES.GCM.seal": ["_", "using", "nonce"]`.
  Where overloads list different names at one position, the list ends
  there; `_` never counts as different.
- `argument_returns`: result types that depend on an argument's value. For a
  function, it gives the argument's position and, for each string, integer
  or constant value, the result types.
  - With `"named_type": true` instead of values, the result has the type
    that the argument names, as in Java's
    `kf.getKeySpec(key, RSAPublicKeySpec.class)`.
  - `build` writes this for generic Java methods that return the type of a
    `Class<T>` parameter.
  - For JavaScript, `build` writes it for overloads that take fixed strings:
    `createCipheriv("aes-256-gcm", key, iv)` returns a `CipherGCM`.
  - These strings always match in any case. Example: Node.js passes cipher
    names to OpenSSL, so `createCipheriv("AES-256-GCM", ...)` also returns a
    `CipherGCM`. `build` stops with an error if two of a function's strings
    differ only in case and give different results.
- `parameter_types`: for a function, method or type (its constructor), the
  one type that an object passed at a position has, by position. Example:
  `"connect": {"1": {"module": "node:tls", "name": "ConnectionOptions"}}`.
  The keys of an object literal passed there are read as fields of that
  type: `tls.connect({ minVersion: "TLSv1" })` sets
  `ConnectionOptions.minVersion`.
- `values`: the literal value of a constant, a string or an integer.
  Example: `"KeyProperties.KEY_ALGORITHM_AES": "AES"`. Cryptogrep uses a
  value only where the code joins constants into a string, as in
  `KeyProperties.KEY_ALGORITHM_AES + "/GCM/NoPadding"`. A constant passed on
  its own is reported as itself.
- `varargs`: the position (1-based) of a method's variable-length
  parameter. Example: `"KeyGenParameterSpec.Builder.setDigests": 1` for
  `setDigests(String... digests)`. The values passed there are read as one
  list, so a rule with `"items"` reads each of them:
  `setDigests(DIGEST_SHA256, DIGEST_SHA512)` gives SHA-256 and SHA-512.

## Building a catalog

`cryptogrep build` generates the catalog from the library's source code:

```
cryptogrep build -l go -n Example --library-version v2.1.0 path/to/library \
    --library-prefix example.com/crypto --types-from path/to/go/src \
    --field 'example.com/crypto/aead.Config.*' > example.json
```

The commands that build the catalogs shipped with cryptogrep are in
`scripts/catalogs/`.

What `build` lists:

- Go: exported functions, types, methods, variables and constants, with
  their types.
- C/C++: functions, types, function-like macros and macro aliases
  (`#define OLD_NAME new_name`) declared in the headers. C++ classes are
  listed with their public members and bases. All names are fully
  qualified (`Botan::HashFunction::create`).
- Swift: the public names of symbol graphs, with their types.

Options for every language:

- `--library-version`: recorded in every module. `build` also records the
  commit checked out in the Git repository that contains the library's
  path, if there is one.
- `--field`: struct fields are listed only if they match a `--field`
  pattern (`<module>.<type>.<field>`), such as
  `'crypto/tls.Config.InsecureSkipVerify'`. So a catalog lists only the
  fields whose use matters.
- `--types-from`: methods that the library's types inherit from other code
  are copied onto those types when that code is given here. Example: Go's
  `hash.Hash` inherits `Write` from `io.Writer`. For Go, give the standard
  library's `src` directory.

### Go

- `--library-prefix` is the module path. It is joined to each package
  directory with a slash.
- Code the go tool ignores is skipped: `testdata` and `vendor` directories,
  and files and directories whose names start with `_` or `.`.
- `internal` packages are skipped.

### C/C++

- The module is the header's path after an `include/` directory, or its
  path relative to the library root.
- A header's module also lists, in `paths`, every header of the library
  that includes it.
- Headers are parsed as C++ unless `--grammar c` says they are C.
- Object-like macros that are constants (`#define SHA256_DIGEST_LENGTH 32`)
  are listed only if they match a `--constant` pattern.
  `scripts/catalogs/cpp-openssl.sh` selects the protocol versions, the
  identifiers of hashes, curves, groups, key types and signature schemes,
  padding and direction selectors, and cipher modes.
- Enum values (`MBEDTLS_MD_SHA256`) count as constants, like object-like
  macros: `build` lists them only if they match a `--constant` pattern.
- A macro is a constant also when its value is a cast literal
  (`((psa_algorithm_t) 0x02000009)`), a wide string (`L"AES"`), or an
  expression of other constants of the library
  (`(ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5)`).
- String and integer constants keep their value in the catalog
  (`"values": {"BCRYPT_AES_ALGORITHM": "AES"}`), so a rule that reads
  strings also reads the constant.
- A macro that names another listed constant has that constant's value
  (`NCRYPT_SHA1_ALGORITHM` is `SHA1`).
- Headers generated at build time, or that declare functions through
  macros, must be generated and preprocessed first.
  `scripts/catalogs/cpp-openssl.sh` shows how. It needs perl, make and a C
  compiler.
- `scripts/catalogs/cpp-libsodium.sh` builds the libsodium catalog. It
  needs git and a C compiler.
- `scripts/catalogs/cpp-windows.sh` builds the Windows CryptoAPI and CNG
  catalogs from the Windows SDK headers of the NuGet package
  `Microsoft.Windows.SDK.CPP`, whose SHA-512 it checks. To use an
  installed SDK of the same version instead, set `WINDOWS_SDK` to its
  directory. It needs curl, unzip, jq, openssl, uv and a C compiler, and
  runs on any system.
- `scripts/catalogs/cpp-mbedtls.sh` builds one Mbed TLS catalog from three
  releases: 4.3.0 (with TF-PSA-Crypto 1.3.0), 3.6.8 and 2.28.10. Mbed TLS 4
  made the classic API private (`mbedtls_aes_crypt_ecb`), and 3.0 removed
  ARC4, Blowfish, MD2, MD4 and XTEA; code still calls all of them.
- `scripts/catalogs/merge.py --union` joins several releases of one
  library: a header in several releases gets every name they declare, and
  its `version` lists the releases, newest first (`4.3.0, 3.6.8, 2.28.10`).

### Python

- The module is the file's dotted path relative to the library root.
  Example: `cryptography/hazmat/primitives/hashes.py` is
  `cryptography.hazmat.primitives.hashes`.
- A stub (`.pyi`) is read instead of the source next to it.
- A name that several modules export (`from m import n as n`, names in
  `__all__`, `X = m.n`) is listed once, in the module with the shortest
  path. That module's `paths` then include the other modules.
- Private names and modules (starting with `_`) are not listed, unless:
  - a public module re-exports them,
  - a listed function returns them, or
  - they match a `--private` pattern, such as
    `'ssl._create_unverified_context'`.
- Members of private base classes are copied onto the public classes.
- Where overloads or version branches give different result types, the
  result is their nearest common base class, or unknown.
- The commands in `scripts/catalogs/python-*.sh` build the shipped catalogs
  from typeshed's stubs and the libraries' source.

### Java

- The module is the package that the file declares.
- `build` lists public and protected classes, interfaces, enums and
  records, including nested ones (`KeyStore.PrivateKeyEntry`). It lists
  their public and protected methods, static fields and enum constants.
- Instance fields are listed only if they match a `--field` pattern.
- Type arguments are left out of type names.
- A generic method that returns the type of its `Class<T>` parameter is
  recorded with `named_type`.
- A `static final` field (or an interface field) of type `String` or an
  integer type, set to a string or integer literal, is recorded in
  `values`: `public static final String KEY_ALGORITHM_AES = "AES";`.
- A method whose last parameter takes any number of values
  (`String... digests`) is recorded in `varargs`.
- `build` skips `META-INF` directories (copies of classes for other Java
  versions in multi-release sources jars), `module-info.java` and
  `package-info.java`.
- The commands in `scripts/catalogs/java-*.sh` build the shipped catalogs
  from the OpenJDK sources and Maven Central sources jars.

### JavaScript and TypeScript

- `build` reads TypeScript declaration files (`.d.ts`, `.d.mts`, `.d.cts`).
  It reads no other files.
- The module of a declaration:
  - a `declare module "node:crypto" { … }` block declares `node:crypto`;
  - another file with imports or exports declares the module that the
    package's `package.json` maps it to (`exports`, `types`). Example: jose's
    `dist/types/jwt/sign.d.ts` is `jose/jwt/sign`. `@types/a__b` declares
    `@a/b`;
  - a file that nothing maps is private: its names are listed where a public
    module re-exports them;
  - a file without imports or exports declares global names. Catalogs list
    them under the module `globalThis`. Example: `crypto` and `CryptoKey`.
- `export * from "m"` lists every name of `m`, once, under the module with
  the shortest path.
- Namespaces are types, and their declarations members: `webcrypto.Crypto`.
- `Promise<T>` results are recorded as `T`, and `T | undefined` as `T`. A
  method that returns `this` returns the type it is called on, also when a
  subtype inherits it.
- The commands in `scripts/catalogs/javascript-*.sh` build the catalogs
  from npm packages, each checked against the registry's integrity hash.

### Swift

- `build -l swift` reads symbol graphs (`*.symbols.json`), not Swift
  source. A symbol graph is the compiler's own list of a module's API.
  Apple ships no source for its frameworks, and the graphs also give the
  Swift names of C declarations (`SecKeyAlgorithm.rsaSignatureRaw` for
  `kSecKeyAlgorithmRSASignatureRaw`).
- Make the graphs with `swift-symbolgraph-extract` (Apple SDKs, built
  modules) or `swift build -Xswiftc -emit-symbol-graph`.
- The module is the graph's module. A graph named `A@B.symbols.json` holds
  module `A`'s extensions of module `B`'s types (`AES._CBC` in
  CryptoExtras): they are `A`'s names, and references to `B`'s types keep
  module `B`.
- Names are symbol paths without labels: `AES.GCM.seal` for
  `seal(_:using:nonce:)`. The labels are the `parameters`, `_` for an
  unlabeled one. All overloads of a name share the labels of the longest
  overload, since Swift passes arguments by label: `outputByteCount` is
  argument 4 of every `HKDF.deriveKey`. An `init` is not a name: its
  labels and parameter types are its type's.
- Instance properties are fields, listed with `--field`. Type properties,
  global variables and enum cases are listed, with their type.
- Left out: members that a type gets from another module's protocol (the
  standard library's `map`), operators, subscripts, symbols that are not
  `public` or `open`, unavailable symbols, and type aliases of types
  outside the library (`CCAlgorithm = UInt32`). Deprecated symbols stay.
- `scripts/catalogs/swift-apple.sh` builds the CryptoKit, Security and
  CommonCrypto catalogs from the iOS and macOS SDKs of the selected Xcode.
  Each module's `version` names the SDKs (`iOS 27.2 SDK (24B8118), macOS 27.2 SDK (26B118)`).
  Another Xcode gives the catalogs of its SDKs, and the diff shows the API
  change.
  - It leaves out parts of Security: the CDSA APIs (deprecated), code
    signing, authorization, ASN.1 templates and error codes
    (`scripts/catalogs/edit.py drop`).
  - Swift code sees Security through every SDK module whose import makes
    it visible (`import Foundation` does, and so does the developer
    framework `XCTest`). `scripts/catalogs/apple_modules.sh` finds them by
    type-checking a small file per module; they are the module's `paths`
    (`scripts/catalogs/edit.py paths`).
  - The build needs macOS with Xcode: it calls `xcrun` and reads the SDKs'
    symbol graphs.
- `scripts/catalogs/swift-cryptoextras.sh` builds CryptoExtras from
  swift-crypto on macOS.
- The C catalogs `cpp/security.json` and `cpp/commoncrypto.json` (for C and
  Objective-C) come from the same graphs, by the C name of each Swift name
  (`scripts/catalogs/apple_c.py`, which also writes the table
  `scripts/catalogs/apple-c-names.tsv`). Their classifications are the
  Swift ones under the C names, made by the same script; a test keeps
  them equal. Names only C has (`SSLSetEnableCertVerify`,
  `kSecPaddingNone`) come from the hand-written list
  `scripts/catalogs/apple-c-only.json`.

## The classification file

The classification file says what each symbol is and does.
See [Choosing a primitive and an operation](classification.md) for examples.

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
                "NewAESGCM": {"primitive": "aead", "algorithm": "AES-GCM", "key_bits": 256},
                "Seal": {"primitive": "aead", "algorithm": {"unknown": "set-elsewhere"}, "operation": "encrypt"}
            }
        }
    }
}
```

For each module, it gives:

- `version`: the catalog version of the module that its classifications
  were reviewed against.
- `default`: the classification of symbols without another entry.
- `prefixes`: classifications by symbol prefix.
- `symbols`: classifications of single symbols.

Which entry a symbol gets:

1. Its own entry, if it has one.
2. Otherwise, the entry of the longest prefix it starts with.
3. Otherwise, the default.

Entries are not merged.

A symbol's own entry can also be a list of two or more classifications.
Each use of the symbol is then a use of each of them, with one finding per
classification. Example: the TLS cipher suite constant
`TLS_RSA_WITH_RC4_128_SHA` is an RSA, an RC4 and an HMAC-SHA-1 use.

### Facts

A classification is an object of facts:

- `asset_type`: the kind of asset, such as `algorithm`, `certificate`
  or `related-crypto-material`.
- `primitive`
- `algorithm`: a name from cryptogrep's algorithm list in
  `src/cryptogrep/data/algorithms.json`.
- `operation`
- `mode`, `padding`, `key_bits`, `curve`, `group`, `hash`
- `basis`: only `symmetric`, for a use whose algorithm is unknown but
  whose library uses only symmetric algorithms for it.
- `protocol`, `version`
- `related_material`, `material_format`
- `note`: free text.

Rules for facts:

- `primitive`, `algorithm` and `operation` can be a list of two or more
  values.
- An algorithm use gives its `primitive`, or a list when the library
  allows several uses
  (`["public-key-encryption", "signature"]` for an RSA key generator).
- Leave out facts that do not apply.
- A fact that applies but that the symbol does not fix is unknown. Give it
  as `{"unknown": "<reason>"}`, with one of the reasons in
  [`output.md`](output.md#unknown-values).
- For `selected-by-argument` and `selected-by-type-argument`, add
  `"argument"`: the 1-based position, or a list of positions when
  overloads pass the value at different ones (`keySize:` and
  `unsafeKeySize:`).
- `{}` means the symbol is not a cryptographic asset.

### Key lengths

In the algorithm registry, `key_bits` is a fixed length in bits or a list
of distinct permitted lengths. AES allows `[128, 192, 256]`. DES allows
`[40, 56]` and has `default_key_bits` set to 56. The default applies when
the selection is omitted. A selection with an unresolved value stays
unknown. A bound such as Blowfish's `max_key_bits` of 448 gives no default.

In a classification, give one size or its unknown reason when the use
selects a length. Leave fixed sizes to the algorithm, variant, curve or
group that determines them. A component's size cannot establish the
length of a hybrid key.

### Argument rules

A classification can say how argument values fill the facts it marks
`selected-by-argument`. Rules go in `"arguments"`, by position:

```json
"arguments": {"2": {"integer": "key_bits"}}
```

This reads the second argument as the key length. The language plugin
[works out the value at the call](developing.md#tracking-values-at-calls).
The same rule reads `2048`, `1024 * 2` and a variable known to hold
`2048`.

When overloads take the same value in different positions, list those
positions in the fact and give each one a rule. For example, the JDK
catalog reads the algorithm from argument 2 in `SecretKeySpec(key, "AES")`
and argument 4 in `SecretKeySpec(key, 0, 16, "AES")`. Java and Kotlin
share this entry. These are the relevant fields.

```json
{
    "algorithm": {"unknown": "selected-by-argument", "argument": [2, 4]},
    "arguments": {
        "2": {"table": "jca-secret-key-algorithms"},
        "4": {"table": "jca-secret-key-algorithms"}
    }
}
```

The rules:

- `"integer"`: read an integer as a fact. For lengths in bytes, use
  `{"fact": "key_bits", "unit": "bytes"}`.
- Use `{"if_null": "library"}` alone on a direct argument when an explicit
  null leaves only a library match. For example, `PKCS12_create` takes
  the private key in argument 3. Its algorithm, size and curve come from
  that key. With `NULL` there, the call exports no private key. A supplied
  key whose algorithm cannot be resolved appears under `Unknown`.
  Arguments 6 and 7 select the container encryption.
- `"algorithms"`: map the algorithm of a direct argument to facts of
  the call. Use registry IDs on both sides. Only that argument may select
  the algorithm. This mapping must be the only rule in its table.
  An ambiguous or unlisted source leaves the algorithm unresolved.
- `"strings"`, `"integers"` and `"constants"`: map a string, an
  integer, or a constant of the same library to the facts it
  selects. If the value names several algorithms that are each used, map it
  to a list of classifications. A list replaces the classification: a later
  argument fills only the facts that the listed uses select.
- `"case": "insensitive"`: compare strings without regard to case.
- `"split"`: read a string part by part.
  - `{"separator": ":", "join": "list"}` reads a list such as
    `"X25519:P-256"`.
  - `"join": "merge"` combines the parts' facts, as in
    `"AES/GCM/NoPadding"`.
- `"whole"`: names that are looked up as a whole before the string is
  split. Use it for names whose parts do not add up to their meaning.
  Examples from the JDK: `"AES"` alone means ECB mode, and
  `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` is RSA-OAEP, not RSA in ECB
  mode.
- A file's `"tables"` hold value tables that several rules share. A rule
  uses one with `{"table": "<name>"}`.
- `"properties"`: read an object argument. Each listed property's value is
  looked up with its own rule, and the results together fill the facts. A
  property's rule may name the table it is in, since Web Crypto accepts
  `"SHA-256"` and `{ name: "SHA-256" }` alike:

  ```json
  "webcrypto-hash": {
      "strings": {"SHA-256": {"hash": "SHA-256"}},
      "properties": {"name": {"table": "webcrypto-hash"}}
  }
  ```

  If two properties give a fact different values, the fact stays unknown.
- `"items"`: read an array argument. Each element is looked up with the
  rule, and each one found is a use of its own. Example:
  `jwt.verify(t, k, { algorithms: ["HS256", "RS256"] })` gives two
  findings.
- `"flags"`: read a set of flags, such as `a | b` or `[.a, .b]` in Swift.
  Each flag is looked up with the rule, and the results together fill the
  facts. A single flag works the same way. Flags the rule does not list
  are ignored. Example:
  `CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode)` with

  ```json
  "flags": {"constants": {"kCCOptionECBMode": {"mode": "ecb"},
                          "kCCOptionPKCS7Padding": {"padding": "pkcs7"}}}
  ```

  gives mode ECB and padding PKCS #7. `"flags"` stands alone: it cannot
  be combined with another value key.

A field that code writes carries the written value as its argument 1. So
does a key of an object literal whose type the catalog knows. Example: in
`tls.connect({ minVersion: "TLSv1" })` and
`tls.DEFAULT_MIN_VERSION = "TLSv1"`, a rule for argument 1 of the field reads
`"TLSv1"`. A field that is only read has no argument.

Some arguments need no rule:

- An argument that is a library call or constant fills a fact from that
  call's or constant's own facts.
- A hash function argument (`crypto.SHA256`, `sha256.New`) fills `hash`.
- A type argument fills the facts marked `selected-by-type-argument` the
  same way. Example: `HMAC<SHA256>` fills `hash` from `SHA256`.

For a method, `selected-by-receiver` can carry a parameter from the call
that created the object. In Go, `m := hmac.New(sha256.New, key)` and
`m.Sum(nil)` both use HMAC-SHA-256. A plain SHA-256 receiver has no
separate hash parameter.

### Signing a certificate

In the Python cryptography catalog, `CertificateBuilder.sign` uses
`asset_type` of `certificate`, `primitive` of `signature` and `operation`
of `sign`. Argument 1 selects the signing algorithm through
`{"table": "signing-keys"}`. Here are two entries from that table.

```json
{
    "algorithms": {
        "EC": {"algorithm": "ECDSA"},
        "RSA": {"algorithm": "RSA"}
    }
}
```

The call takes the curve or key length from the signing key and a
separate hash from argument 2 when needed. For RSA, argument 4 can
select padding. An RSA key alone cannot tell which padding was used.
`CertificateBuilder.public_key` configures the subject's public key.
It supplies no evidence about the issuer's signing algorithm.

## Using your own catalogs

To use a library without changing cryptogrep, put its files in
`<dir>/<language>/` and pass `--catalog <dir>`. Example:
`<dir>/go/example.json` and `<dir>/go/example.classification.json`.

A language reads the catalog directories its plugin's `language.toml`
lists under `catalogs`, by default its own. Kotlin lists `["java"]`: it
reads `<dir>/java/`, and a library added there for Java is also found in
Kotlin code.

- Classification files are read after every catalog.
- So a classification file in `<dir>` can cover a built-in library's
  symbols.
- And the built-in classification files cover symbols that a catalog in
  `<dir>` adds to their modules.
- Each entry (a module's default, a prefix or a symbol) may come from only
  one file.

To ship a library with cryptogrep, add its files to
`src/cryptogrep/catalogs/<language>/`, with fixtures (see
[`developing.md`](developing.md#adding-a-library)).
