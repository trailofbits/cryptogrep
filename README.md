# Cryptogrep

Find and audit use of cryptographic APIs in your code base, without building it.

<p align="center">
  <img src="assets/chacha20.png" width="1000"
       alt="Using Cryptogrep to find ChaCha20 usage in WireGuard" />
</p>

Cryptogrep reads your source code and finds calls and constants matching known
cryptographic library exports. For each use of cryptography, it tells you the
algorithm, what the operation is, and its bit-level security.

Cryptogrep also allows you to write and enforce policies on your code base, such
as _"no 256-bit elliptic curves"_, or _"no non-post-quantum algorithms"_.

<p align="center">
  <img src="assets/x25519.png" width="1000"
       alt="Using Cryptogrep to find use of non-post-quantum algorithms in WireGuard" />
</p>

## Install and run

### Installing

Cryptogrep needs Python 3.11 or later. To install, run:

```
# using uv:
uv tool install git+https://github.com/trailofbits/cryptogrep
# using pipx:
pipx install git+https://github.com/trailofbits/cryptogrep
```

Language grammars are downloaded when the tool is run for the first time.

### Scanning a code base

To create a report of the cryptographic algorithms used by your code base, run:

```
cryptogrep report algorithms .
```

If no path is provided, the tool scans the current directory. You can specify
single files, directories or remote Git repositories. Run any command with
`--help` to see all its options.

The tool defines the following commands:

- `cryptogrep report algorithms -a 'AES*'`: every use of the algorithms that
  match a glob. (The default is `*`, which shows all algorithms).
- `cryptogrep report operations -o 'sign'`: every use of the operations that
  match a glob. (The default is `*`, which shows all operations).
- `cryptogrep report policy --policy PATH`: the findings that break the given
  policy. Use `--only` and `--fail-on` to act on the results.
- `cryptogrep report libraries`: the libraries used, and for each library
  the corresponding algorithms used, and how often.
- `cryptogrep scan`: lists all findings as JSON, SARIF, or CycloneDX, for use in
  CI, or with downstream tools and agents. (If used together with `--policy`, the
  SARIF findings include policy violations and unknowns.)

### Main options

- `-l LANGUAGE` scans only one language. (Repeat it to scan more than one language.)
- `--exclude PATTERN` skips files and directories that match a
  gitignore-like pattern. The pattern is relative to each scanned directory.
  E.g. `--exclude vendor --exclude test` skips every `vendor` and `test` directory.
- `--ignore-algorithms REGEX` drops findings whose algorithm matches a
  regular expression.
- `--policy PATH`, `--only` and `--fail-on` check findings against a policy
  (see [Policies](#policies)).
- `--format FORMAT` can be used to specify the output format used for the `scan`
  command. Supported formats are `sarif` (SARIF 2.1.0), `cbom` (CycloneDX 1.7),
  and `json` (default).
- `--catalog PATH` adds your own library descriptions (see
  [Adding a library](#adding-a-library)).
- `--cache-path PATH` (`-c`) moves the cache. (Cryptogrep caches results per
  file in `./cryptogrep.db` by default.)
- `--no-cache` turns caching off.

Symlinked directories are not followed. If a file or directory cannot be read,
cryptogrep logs a warning and exits with status 1.

## Supported languages and libraries

Cryptogrep detects uses of cryptography by matching calls and constants against
known library exports. It ships with support for the following languages and
libraries:

| Language              | Supported libraries                                                                                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C/C++                 | MacOS/iOS CommonCrypto, libsodium, Mbed TLS (including PSA Crypto), OpenSSL, Security, Windows CNG, Windows CryptoAPI                                                       |
| Go                    | standard library (`crypto`), Tink, x/crypto                                                                                                                                 |
| Java/Kotlin           | Android (Keystore, biometrics, TLS), AndroidX Biometric, AndroidX Security, Bouncy Castle (including Spongy Castle), JDK (`java.security`, `javax.crypto`, `javax.net.ssl`) |
| JavaScript/TypeScript | jose, jsonwebtoken, Node.js (`crypto`, `tls`), Web Crypto (`crypto.subtle`)                                                                                                 |
| Python                | standard library (`hashlib`, `hmac`, `secrets`, `ssl`), cryptography, bcrypt                                                                                                |
| Swift                 | CommonCrypto, CryptoKit (also swift-crypto's `Crypto`), CryptoExtras, Security                                                                                              |

More libraries and languages are being added. If there is a particular library
that you want to see support for, please file an issue. If you want to add
support for a new library yourself, please see [Adding a
library](#adding-a-library).

## Policies

A policy is a JSON file of rules. Each rule flags findings, such as
algorithms or key sizes your organisation no longer allows. To report policy
violations, use the `report policy` command.

```
cryptogrep report policy --policy policies/legacy.json .
```

This command shows one table per broken rule (titled by the policy and rule),
and one table per policy for the findings it cannot decide (titled `<policy>
(Unknown)`).

Running `scan` with a policy set adds each finding's policy results to the JSON
output. Two options allow other tools or agents to act on the results:

- `--only violations` or `--only unknown` keeps only findings with that
  status under the given policy. (`report policy` then shows only the violation
  tables, or only the Unknown tables.)
- `--fail-on violations` or `--fail-on unknown` makes cryptogrep exit with
  status 3 when a finding has the given status.

### Included policies

The tool comes with three pre-defined policies in the `policies/` directory:

- `policies/legacy.json` flags algorithms that NIST no longer allows (or allows only for
  legacy use), based on SP 800-131A Rev. 2 and FIPS 186-5.
- `policies/ecc-128.json` flags elliptic-curve and pairing-based
  cryptography with 128 bits of security or less.
- `policies/quantum-vulnerable.json` flags public-key algorithms that are not
  post-quantum secure.

### Writing a policy

A policy is given by a list of rules, and each rule specifies when it applies, in `when`:

```json
{
  "name": "cnsa-like",
  "description": "Shaped like CNSA 2.0",
  "rules": [
    {
      "id": "QUANTUM-VULNERABLE",
      "message": "Use ML-KEM-1024 or ML-DSA-87.",
      "when": { "quantum_safe": false }
    },
    {
      "id": "RSA-3072",
      "message": "RSA keys must be at least 3072 bits.",
      "when": { "basis": "integer-factorization", "key_bits": { "lt": 3072 } }
    },
    {
      "id": "AES-256",
      "message": "Use AES-256.",
      "when": {
        "basis": "symmetric",
        "primitive": ["block-cipher", "aead"],
        "security_bits": { "lt": 256 }
      }
    },
    {
      "id": "SHA-384",
      "message": "Use SHA-384 or SHA-512.",
      "when": { "algorithm": ["SHA-1", "SHA-224", "SHA-256"] }
    }
  ]
}
```

The top-level policy has four fields:

- `name`: a unique policy name.
- `description`: describes the policy.
- `source`: optional field used for source references.
- `rules`: the list of rules.

Each rule has five fields:

- `id`: shown when the rule flags a finding.
- `message`: describes the flagged issue.
- `source`: optional field used for source references.
- `when`: conditions on the finding (evaluated as a conjunction).
- `flag_unknown`: optional field to flag unknown findings as violations.

To flag unknown findings like violations, set `"flag_unknown": true` on the
policy, or on a rule. (A rule's setting overrides the top-level policy setting.)

### Conditions

Each condition names a fact of the finding:

- Text facts: facts like `primitive`, `algorithm`, `operation`, `mode`, `protocol`, `library` or `symbol`.
  - Give a fixed value: E.g. `"algorithm": "SHA-1"`.
  - Or a list, where any value matches: E.g. `"algorithm": ["SHA-1", "MD5"]`.
  - Or use `not`: E.g. `"mode": {"not": "gcm"}`.
- Number facts: facts like `key_bits` and `security_bits`.
  - Give a number, a list of numbers, or limits: E.g. `"key_bits": {"lt": 2048}`.
  - The supported limits are `lt`, `le`, `gt`, `ge` and `not`. All of them must hold.
- Boolean facts: facts like `quantum_safe`.
  - Give a boolean value: E.g. `quantum_safe`: `false`.
- `any`: a list of two or more sets of conditions. At least one set must hold.

Note that the condition `"key_bits": {"lt": 2048}` evaluates to false if
`key_bits` can be either 1024 or 2048 for a particular finding. The same is true if
`key_bits` is unknown. To include unknown findings, set `"flag_unknown": true`
on the policy or rule.

## Adding a library

Cryptogrep describes each library using two JSON files:

- A catalog, `<library>.json`. It lists the library's functions, types and
  constants.
- A classification file, `<library>.classification.json`. It says what each
  of them is and what it does (i.e. metadata like algorithm operation and bit-level strength).

To add support for a new library, follow these steps:

1. Build the catalog from the library's source code with `cryptogrep
build`. Review it.

   ```
   cryptogrep build --language go --name ExampleLibrary --library-version v2.1.0 path/to/library \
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
the option `--catalog <dir>` to the tool when scanning your code base:

```
cryptogrep report libraries --catalog my-catalogs src/
```

## Troubleshooting

Cryptogrep logs its progress to stderr. To see more or less, set `LOG_LEVEL`
to `TRACE`, `DEBUG`, `INFO` (the default), `WARNING` or `ERROR`:

```
LOG_LEVEL=DEBUG cryptogrep scan
```
