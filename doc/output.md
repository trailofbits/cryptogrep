# Output

This page explains what cryptogrep prints: the report columns, unknown
values, how policies treat them, the JSON that `cryptogrep scan` prints,
the CycloneDX CBOM it prints with `--format cbom`, and the SARIF it prints
with `--format sarif`.

## Report columns

Reports show each finding in four columns.

### Algorithm

The algorithm, curve or protocol, when it is known.

- An algorithm is written as its name in cryptogrep's algorithm list, plus
  the parameters that the call fixes. The order is: key length, mode, curve
  or group, hash. Examples: `AES-256-GCM`, `RSA-2048`,
  `ECDSA-P-256-SHA-256`, `HMAC-SHA-256`.
- Several possible algorithms read `ECDSA or RSA`.
- Keys and domain parameters show their algorithm. If that is not known,
  they show their curve or group, such as `P-256`.
- Certificates show the algorithm that signs them.
- Protocols show their name and version, such as `TLS 1.2`.
- The cell is empty when none is known.

### Type

What kind of thing the call uses.

- For an algorithm: its primitive, such as `AEAD`, `block cipher`, `hash`
  or `signature`.
- For related material: its kind, such as `private key`,
  `domain parameters` or `IV`.
- Otherwise: `certificate`, `protocol`, `key storage`, `encoding` or
  `utility`.
- The cell is empty when several values are possible, such as a cipher
  object that could be `AEAD` or `block cipher`.
- `library`: the call is not a cryptographic asset, such as initialisation
  or a KMS client.

`report hotspots` and `report algorithms` title each use by its algorithm. If
the algorithm is not known, they use its type. Uses with neither are listed
under `unknown`.

### Operation

What the call does, such as `encrypt`, `sign or verify` or `generate-key`.
The cell is empty when the operation is not known or does not apply.

`report operations` lists operations in the order of cryptogrep's
vocabulary.

### Bits

The security strength in bits. It comes from NIST where NIST gives one
(SP 800-57, SP 800-186). A secret key that names no algorithm, such as
CryptoKit's `SymmetricKey(size: .bits256)`, has its length: `256`.
An AES-SIV key is two AES keys of equal length, so a 512-bit key shows
as `AES-256-SIV` with `256` (RFC 5297, section 2.2).
So is an AES-XTS key: a 512-bit key shows as `AES-256-XTS` with `256`
(SP 800-38E).

The cell is empty:

- when the strength depends on a value cryptogrep does not know, such as a
  key length chosen at run time, or an algorithm passed as an argument.
- for things without a security strength, such as hash functions.

## Unknown values

A call often does not fix everything about the cryptography it uses. A fact
that applies to a finding, but cannot be read from the code, is *unknown*.
Each unknown fact has one of eight reasons:

| Reason | Example |
|---|---|
| `selected-by-argument` | `cipher.NewGCM(block)` uses whatever block cipher `block` is. |
| `selected-by-receiver` | `gcm.Seal` uses the algorithm that `gcm` was created with. |
| `set-elsewhere` | `ecdsa.Sign` uses a key whose curve was chosen when the key was made. |
| `runtime-value` | `aes.NewCipher(key)` is AES-128, AES-192 or AES-256, depending on the length of `key`. |
| `selected-by-type-argument` | A generic function or template uses the algorithm given as a type argument. |
| `library-default` | The library picks a default, such as a mode or padding, when the caller names none. |
| `negotiated` | The TLS version of a `crypto/tls` connection is agreed in the handshake. |
| `not-stated` | An RSA signature whose classification does not name its hash. |

For `selected-by-argument`, the JSON output gives the position of the
argument that would determine the fact. For `selected-by-receiver`,
cryptogrep needs to know which call created the object. For example,
`gcm` is the receiver in `gcm.Seal`. If two different calls could have
created it, cryptogrep can report `Seal` from its type and leave the
algorithm unknown.

Cryptogrep adds `not-stated` when it builds a finding. Catalogs do not
use this reason.

### Settings that are not stated

A mode, padding, key length, curve, group or hash that a finding does not
state is unknown (`not-stated`) when both are true:

- The algorithm takes it. Example: RSA takes a hash, AES does not.
- The use needs it. A mode, padding or hash is needed only to encrypt,
  sign, compute a MAC, derive a key and similar operations, not to
  generate, read or write a key. A key length, curve or group is part of
  the key, so every use needs it. A finding with no operation (a key, or an
  algorithm only named) needs no mode, padding or hash.

Otherwise it does not apply. Examples:

- An RSA signature without a hash: the hash is unknown.
- RSA key generation without a hash: the hash does not apply.
- AES with mode GCM: the padding does not apply, because GCM has none.
- A known curve or group: the key length does not apply.
- An unknown algorithm (without `flag_unknown`): no setting applies,
  because cryptogrep cannot tell what the algorithm takes.

### Argument values

Cryptogrep reads the value of an argument at the call. A later assignment
does not change what an earlier call received.

```java
String name = "MD5";
MessageDigest.getInstance(name);  // MD5
name = "SHA-256";
MessageDigest.getInstance(name);  // SHA-256
```

If the code assigns `"SHA-256"` only when a condition holds, the second
call could receive either name. Cryptogrep reports the call with an
unknown algorithm. If both branches assign `"SHA-256"`, it reports SHA-256.

The [classification rules](catalogs.md#argument-rules) say how to use
the value. For example, an argument can give a key length, a cipher name
or a curve.

- `rsa.GenerateKey(rand.Reader, 1024)` makes a 1024-bit key.
- `EVP_get_cipherbyname("des-ede3-cbc")` selects three-key Triple DES in CBC
  mode.
- `ecdsa.GenerateKey(elliptic.P224(), rand.Reader)` uses the curve P-224.

Cryptogrep can read strings, integers, constants and the results of
library calls. It can also work out simple expressions such as
`1024 * 2`. For names that a library compares without regard to case,
such as OpenSSL algorithm names, cryptogrep does the same.

Some details depend on the language.

- Python matches keyword arguments by name. In
  `rsa.generate_private_key(public_exponent=65537, key_size=2048)`,
  the key size is 2048 bits.
- Java and Kotlin use the same JDK catalog. Both `SecretKeySpec(k, "AES")`
  and `SecretKeySpec(k, 0, 16, "AES")` select AES. The catalog reads the
  algorithm from argument 2 or 4. For `Cipher.getInstance("AES")`, the
  JDK catalog also supplies ECB mode.
- JavaScript and TypeScript track properties separately. Suppose two
  branches set `name: "AES-GCM"` but give different values for `length`.
  For `crypto.subtle.generateKey`, cryptogrep reports AES-GCM with an
  unknown key length. A spread such as `...options` can replace properties
  written before it.

In Java and Kotlin, cryptogrep can trace an object back to the call
that created it in the same file. It can follow a Java `final` field,
a Kotlin `val` property or a simple function with no arguments.

Cryptogrep does not infer a parameter's value from callers or trace
assignments across files. It also does not track the settings of a C
context across calls. After
`EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), ...)`, the cipher used by
`EVP_EncryptUpdate(ctx, ...)` is still `set-elsewhere`.

See [Tracking values at calls](developing.md#tracking-values-at-calls)
for how the plugins handle assignments and branches.

### Unknown values in reports

Reports show an unknown value as an empty cell, the same as a fact that does
not apply. Examples:

- `cipher.NewGCM` has an empty Algorithm cell, the type `AEAD`, and empty
  Operation and Bits cells.
- `aes.NewCipher(key)` shows `AES` with an empty Bits cell.

`scan` keeps the two apart. It leaves out facts that do not apply. It gives
each unknown fact with its reason (see [JSON output](#json-output)).

## How policies treat unknown facts

Policies flag findings only on evidence. Cryptogrep assumes a primitive is
used securely unless it knows otherwise.

- An unknown key length, curve, group, mode, padding or hash never makes a
  rule hold. Examples: `aes.NewCipher(key)` passes a rule against keys below
  112 bits of security, and `ecdsa.Sign` passes `policies/ecc-128.json`.
  With `flag_unknown`, they make the rule unknown instead (see
  [Conditions with unknown facts](#conditions-with-unknown-facts)).
- An unknown algorithm leaves the rules that ask about it undecided.
  Example: `cipher.NewGCM`'s status under `policies/legacy.json` is unknown.
  Android's key settings, such as `setBlockModes(GCM)`, name no algorithm,
  so a policy shows them as unknown.
- A value written in the code is evidence. Example: the `1024` in
  `rsa.GenerateKey(rand.Reader, 1024)`.

### Policy facts

A policy condition can name these facts of a finding:

- The facts of its classification, as `scan` prints it.
- Its `library`, `module` and `symbol`.
- Facts that cryptogrep derives from its algorithm list: `family`, `basis`,
  `security_bits` and `quantum_safe`.

Some facts are implied:

- Parameters that an algorithm fixes count as facts. Examples: X25519 has
  curve `Curve25519`, and `RSAES-PKCS1` has padding `pkcs1v15`.
- Keys and other related material that name their algorithm count as uses
  of it. Example: a key parsed with `x509.ParsePKCS1PrivateKey` is an RSA
  use. On a classical curve or group, they are not quantum-safe.
- A use whose algorithm is unknown is symmetric and quantum-safe when its
  classification says `"basis": "symmetric"`, because its library uses only
  symmetric algorithms for it. Example: OpenSSL's `RAND_bytes`.

### Conditions with unknown facts

A condition is true, false or unknown:

| The fact is | `"family": "3DES"`, `"security_bits": {"lt": 112}` | `{"not": …}`, or only `not` for a number |
|---|---|---|
| a value | whether it matches | whether it does not match |
| one of several values (`ECDSA or RSA`) | true if all match, false if none does, else unknown | the same for "does not match" |
| unknown | unknown | unknown |
| absent (does not apply) | false | true |

Unless the rule has `flag_unknown`, two changes to this table:

- A condition on a parameter (`key_bits`, `security_bits`, `curve`, `group`,
  `mode`, `padding` or `hash`) is false where the table says unknown. So it
  holds only when the value is known to match. Example:
  `aes.NewCipher(key)` does not count as having less than 112 bits of
  security. A key that is too small is flagged when its length is known.
- A parameter with several possible values is false unless all of them
  match. Example: an RSA signature whose hash is SHA-1 or SHA-256 is not a
  SHA-1 signature.

These two changes apply only to parameters: a condition on an unknown
algorithm, family, primitive, basis or `quantum_safe` stays unknown.

With `"flag_unknown": true` on the rule or its policy, the table holds as
it is. Examples:

- `"key_bits": {"lt": 2048}` is unknown for a key of 1024 or 2048 bits.
- `{"family": "RSA", "padding": {"not": "oaep"}}` is unknown for an RSA
  encryption whose padding is not stated. It holds for RSA key generation,
  because no padding applies there.

With `flag_unknown`, a rule for a finding with an unknown algorithm and a
known primitive is checked with every algorithm that has the primitive
(and the basis, if the classification states one). If there is none, the
rule stays unknown. It is false if it is false for all of them, true if it
is true for all of them, and unknown otherwise. Examples:

- `ecc-128` with `"flag_unknown": true` does not flag a block cipher chosen
  at run time, because no block cipher uses an elliptic curve.
- `{"family": "AES", "mode": "ecb"}` is unknown for a block cipher chosen at
  run time, because it may be AES in ECB mode.

### Rules and status

- A rule holds if all its conditions are true. It does not hold if one is
  false. Otherwise it is unknown.
- `any` is true if one of its branches is true.
- A finding *violates* a policy if one of the policy's rules holds.
- Otherwise its status is *unknown* if a rule is unknown, and *ok* if not.
- An unclassified finding is unknown under every rule.
- A type that is only named, in a declaration, a parameter or a composite
  literal, is never undecided. It can violate a rule through what is known
  about it. An unknown fact of a named type does not make it undecided.
- `"flag_unknown": true`, on a policy or a rule, flags findings that are
  unknown under it like violations. A rule's setting overrides the
  policy's.

### Flagged findings in reports

Reports highlight flagged findings in red with 💥. These parts are
highlighted:

- the rows of `report libraries`
- the titles of `report hotspots`
- the titles and rows of `report algorithms` and `report operations`

## JSON output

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
        "algorithm": "AES-GCM",
        "family": "AES",
        "mode": "gcm",
        "key_bits": {"unknown": "not-stated"},
        "security_bits": {"unknown": "not-stated"},
        "basis": "symmetric",
        "quantum_safe": true
    },
    "arguments": [
        {"position": 1, "uri": "file:///src/main.go#L14", "text": "aes.NewCipher"}
    ]
}
```

### Fields

- `uri`: the file and lines. For a remote repository, a permalink at the
  scanned commit.
- `text`: the matched source text.
- `library`, `module` and `symbol`: the catalog symbol that matched.
- `classification`: the facts from the classification file, plus those
  from cryptogrep's algorithm list: `family`, `security_bits`, `basis`,
  `quantum_safe`, the parameters the algorithm fixes, and the settings
  that are [not stated](#settings-that-are-not-stated).
  - Facts that do not apply are left out.
  - A fact that applies but is not known is `{"unknown": "<reason>"}`, with
    one of the reasons under [Unknown values](#unknown-values).
  - For `selected-by-argument` and `selected-by-type-argument`, it also has
    `"argument"`: the 1-based position of the argument or type argument
    that selects the fact, or a list of them.
  - `classification` is `{}` for a call that is not a cryptographic asset.
    It is left out for an unclassified one.
- `arguments`: the arguments whose values cryptogrep read for the finding.
  Each has `position` (1-based, not counting a method's receiver),
  `type_argument: true` when the value is a type argument, such as
  `SHA256` in `HMAC<SHA256>` (then `position` counts type arguments),
  `property` when the value was a property of an object argument (with dots
  for nested objects: `hash.name`), and either:
  - `value`: the string or integer passed to the call, such as `2048`
    for `1024 * 2`, or
  - `uri` and `text`: the library call or constant it came from.

  A literal that the classification does not list is included too, so you
  can see what was passed.
- `receiver`: the `uri` and `text` of the call that created a method's
  receiver, when a fact came from it.

`arguments` and `receiver` are left out when empty.

### Policy results

With `--policy`, each finding also has `policies`: one result per policy, in
the order given.

Example: a `cipher.NewGCM(block)` whose `block` is a parameter, with
`--policy policies/ecc-128.json --policy policies/quantum-vulnerable.json`:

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

`status` is `violation`, `unknown` or `ok`:

- `violation` lists the rules that hold, with their messages.
- `unknown` lists the undecided rules, with the facts they could not
  decide.
  - A fact with several possible values is the list of the values, such as
    `"basis": ["elliptic-curve", "integer-factorization"]`.
  - An unclassified finding's facts are `{"unknown": "unclassified"}`.
- `ok` lists no rules.

## CycloneDX CBOM

`cryptogrep scan --format cbom` prints a CycloneDX 1.7 CBOM
(Cryptography Bill of Materials) instead of the list of findings.

- Each algorithm, key or other material, certificate and protocol that
  the scan finds is one component. Every place that uses it is listed
  under `evidence.occurrences`, with the same URI as `uri` in the JSON
  output.
- Each library is a component too. It `provides` the components that
  were found through it.
- A component is named like the Algorithm column of the reports, such as
  `AES-256-GCM`. Keys and other material add their kind: `RSA private
  key`.
- A use with several possible algorithms, such as `ECDSA or RSA`, is
  listed under each of them.
- A fact that is not known is `unknown` where CycloneDX has that value,
  such as `"mode": "unknown"`, and left out otherwise. The reason is
  only in the JSON output.
- Left out: calls that are not cryptographic assets, key storage,
  encodings and utilities, and policy results.

Example: `cipher.NewGCM(block)`, where `block` comes from
`aes.NewCipher(key)`:

```json
{
    "type": "cryptographic-asset",
    "bom-ref": "algorithm/AES-GCM@54233db7",
    "name": "AES-GCM",
    "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
            "primitive": "ae",
            "algorithmFamily": "AES",
            "mode": "gcm"
        }
    },
    "evidence": {
        "occurrences": [
            {
                "location": "file:///src/main.go#L15",
                "line": 15,
                "symbol": "crypto/cipher.NewGCM",
                "additionalContext": "cipher.NewGCM"
            }
        ]
    }
}
```

## SARIF

`cryptogrep scan --format sarif` prints a SARIF 2.1.0 log, the format
that GitHub code scanning, VS Code's SARIF viewers and many other tools
read.

What becomes a result:

- With `--policy`: each violation and each unknown status. A finding
  that is ok under a policy gives no result for it.
  - A violation is one result per rule that holds, under the rule ID
    `<policy>/<rule>`, such as `legacy/TDEA`, at level `error`.
  - An unknown status is one result per policy, under `<policy>/unknown`,
    at level `note`. It is `warning` when an undecided rule has
    `flag_unknown`. The message names the facts that are not known.
  - `--only` works as for JSON: `--only violations` leaves out the
    unknown results.
- Without `--policy`: every finding, under the rule `crypto-use`, at
  level `note`.

Example: `des.NewTripleDESCipher(key)` with `--policy
policies/legacy.json`:

```json
{
    "ruleId": "legacy/TDEA",
    "ruleIndex": 1,
    "level": "error",
    "message": {
        "text": "3DES: Triple DES (TDEA) is disallowed for encryption and allowed only to decrypt legacy data."
    },
    "locations": [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "file:///src/main.go"},
                "region": {"startLine": 28, "startColumn": 2, "endLine": 28, "endColumn": 24}
            }
        }
    ]
}
```

Locations:

- A local file is its absolute `file://` URI. GitHub turns it into a path
  in the repository.
- A file of a remote repository is its path in the repository, relative
  to a base (`REPO1`) that is the permalink of the scanned commit. Viewers
  combine the two into the file's permalink.
- Columns count characters, like an editor.
- Where an argument or receiver came from another call, that call is a
  related location, such as `argument 1`.

Uploading to GitHub code scanning in a workflow:

```yaml
- run: cryptogrep scan --format sarif --policy policies/legacy.json . > cryptogrep.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: cryptogrep.sarif
    category: cryptogrep
```

- `if: always()` uploads also when `--fail-on` made the scan exit with
  status 3.
- The upload action adds the fingerprints that GitHub uses to recognize
  an alert in later scans. Uploads through the REST API without them may
  show duplicate alerts.
- GitHub accepts at most 25,000 results per file. A large project without
  `--policy` can exceed that; scan with a policy.
