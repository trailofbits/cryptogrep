You classify the symbols of the library below for cryptogrep. Write
`<library>.classification.json` in the format described (version 3).

- Classify by what calling the symbol *does*, from its name and your
  knowledge of the library's documentation. Use the old API types only as
  hints; they have known errors.
- Prefer a module `default`, then `prefixes`, then exact `symbols` entries.
  Use a prefix only when every symbol it matches gets the same
  classification, including symbols added later.
- When a fact applies but is not fixed by the symbol, give it as unknown
  with a reason:
  - `selected-by-argument` with the 1-based `argument`;
  - `selected-by-receiver` (a method on an object created elsewhere);
  - `set-elsewhere` (configured on a context or key);
  - `runtime-value` (a size taken from a buffer length);
  - `selected-by-type-argument` with the 1-based `argument` (a generic type
    parameter, e.g. `Hmac<D>`);
  - `library-default` (the library picks it when the caller does not);
  - `negotiated` (decided by a protocol handshake).

  Never guess a value.
- Omit a fact only when it cannot apply; otherwise write it as unknown.
  Policies read an omitted fact as "does not apply": a PKCS #8 parser
  without `algorithm` would pass every policy, so it gets
  `"algorithm": {"unknown": "runtime-value"}`.
- Leave out facts that do not apply. An empty object `{}` means "not a
  cryptographic asset" (memory, errors, initialisation, encoding helpers,
  KMS clients). Always add a `note` to `{}` saying what the symbols are.
- Constant-time comparison and zeroization helpers are
  `{"asset_type": "utility"}` with the operation `compare` or `zeroize`.
- Functions that return or construct a named curve or Diffie-Hellman group
  (`elliptic.P256`, `EC_GROUP_new_by_curve_name`, `DH_get_2048_256`) are
  `{"asset_type": "related-crypto-material", "related_material":
  "domain-parameters", "curve": "<curve ID>"}` (or `"group"`); give the
  curve as `selected-by-argument` when an argument chooses it.
- Keys and other related material that always belong to one algorithm, or
  to one of a few, name it: `x509.ParsePKCS1PrivateKey` is
  `{"asset_type": "related-crypto-material", "related_material":
  "private-key", "algorithm": "RSA", "material_format": "pkcs1"}`. Add
  `key_bits`, `curve` or `group` when the API fixes them.
- Certificates, certificate signing requests and revocation lists record
  the `algorithm` of the key that signs them or that they hold, usually
  `{"unknown": "runtime-value"}` (`x509.ParseCertificate`).
- Use the operations `serialize` (PEM/DER writers), `validate` (certificate
  path or key checks), `wrap-key`/`unwrap-key`, `compare` and `zeroize`
  where they fit, and `material_format` for key and certificate encodings.
- Types, methods, fields, variables and constants are symbols too. Each
  symbol's notes say what it is (`type`, `member of <T>`, `field`, `value`,
  `returns ...`). Members are named `Type.member`; a prefix for all of a
  type's members ends with the separator (`"AEAD."`), never `"AEAD"`,
  which would also cover `AEADFunc`.
  - Interfaces whose implementation picks the algorithm (`cipher.AEAD`,
    `cipher.Block`, `hash.Hash`, `crypto.Signer`) and their methods get the
    primitive with `"algorithm": {"unknown": "selected-by-receiver"}`, and
    each method its operation: `Seal`/`Encrypt`/`XORKeyStream` encrypt,
    `Open`/`Decrypt` decrypt, `Sum`/`Write`/`Reset` on hashes hash, `Sign`
    sign, `NonceSize`/`Overhead`/`BlockSize`/`Size` inspect.
  - Key types are related material with their algorithm. Their methods
    get operations (`Sign` sign, `Decrypt` decrypt, `Public`/`Bytes`
    serialize or inspect, `Equal` compare), and their fields are the same
    material with `inspect`.
  - Constants that name an algorithm, curve, group or protocol version get
    that fact without an operation (`crypto.SHA256` is SHA-256,
    `tls.VersionTLS10` is protocol `tls` with `version` `1.0`).
  - Configuration fields (`tls.Config.MinVersion`) get the protocol with
    the operation `configure`.
  - `String`, `Equal` and other accessors on things that are not
    cryptographic assets are `{}` with a note.
- Use only registry IDs and vocabulary values. If an algorithm is missing,
  add it to `registry-additions.json` with a primary source (an RFC, a NIST
  publication or the library's documentation). Variants go under their
  family.
- Add a `note` to every entry you are not sure about, starting with
  `UNSURE:`.
- Run `uv run scripts/classify.py check <language> <library> --file
  <draft>` and fix every problem before you finish.

## Python

- A class's classification is what constructing it means
  (`hashes.SHA256()`, `Cipher(alg, mode)`); a member is `Type.member`.
  Positions follow the catalog's `parameters`, so keyword arguments count.
- Hash constructors (`hashlib.sha256`) hash with their algorithm; algorithm
  objects (`hashes.SHA256`, `algorithms.AES`, `modes.GCM`) name an
  algorithm without an operation; objects made by another call
  (`hashlib.HASH`, `CipherContext`) take the algorithm from the receiver.
- Functions that take an algorithm by name (`hashlib.new`, `hmac.new`)
  mark it `selected-by-argument` and map names with a table; key sizes in
  bits use `{"integer": "key_bits"}`; library objects passed as arguments
  transfer their facts without a rule.
- Bit masks (`ssl.OP_NO_TLSv1`) are `{}`; the field or call that sets them
  is `configure`. `copy()` is `{}`.

## Java

- A type's classification is what constructing it means (`new
  SecretKeySpec(key, "AES")`, an anonymous `new X509TrustManager() {...}`,
  `super(...)` in a subclass) and also what naming it means (`Cipher c`,
  `implements X509TrustManager`): classify a type by what it is. Members
  are `Type.member`, nested types `Outer.Inner`.
- Overloads share one symbol: put an argument rule on a position only
  where the common overloads agree (`new SecretKeySpec(key, alg)` reads
  argument 2; the `(key, offset, len, alg)` form then matches nothing).
- `getInstance` factories name an algorithm without an operation: the
  engine's primitive set, and algorithm (with mode, padding, key bits,
  hash or curve where the name carries them) `selected-by-argument` 1,
  read through a table with `"case": "insensitive"` (every JCA name is
  compared without case). The provider argument selects nothing.
- Engine methods (`Cipher.update`/`doFinal`, `Mac.doFinal`,
  `MessageDigest.digest`, `Signature.sign`/`verify`,
  `KeyAgreement.generateSecret`) take the algorithm `selected-by-receiver`
  and their operation; `Cipher.update`/`doFinal` have the operation
  `set-elsewhere` (`Cipher.init` picks it, with a constants rule for
  `Cipher.ENCRYPT_MODE` …); the mode constants themselves are `{}`.
- `Cipher.getInstance` transformations split at `/` and merge their
  parts; list names whose parts do not add up under `whole` (`"AES"` alone
  is ECB with PKCS5 padding, `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` is
  RSAES-OAEP with SHA-256).
- Spec and key classes are related material (`SecretKeySpec` secret key
  with the algorithm by argument 2, `GCMParameterSpec` nonce,
  `IvParameterSpec` initialization vector, `PBEKeySpec` password with
  `key_bits` by argument 4, `ECGenParameterSpec` domain parameters with the
  curve by argument 1).
- JSSE: `SSLContext.getInstance` is protocol `tls` with the version by
  argument 1 (`"TLS"`/`"SSL"`: `negotiated`); trust managers, hostname
  verifiers and the calls that install them are `tls` with `validate` or
  `configure`.
- `Provider`, `Security.addProvider` and similar plumbing are `{}` with a
  note.
