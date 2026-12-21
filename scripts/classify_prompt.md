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
  - `selected-by-argument` with the 1-based `argument` (a list of
    positions when overloads pass it at different ones);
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
- Computing the matching public key from an existing private key is
  `derive-key` on `related-crypto-material` with `related_material`
  `public-key`. This includes a computation whose result is cached.
  Reading an existing public key is `inspect`, encoding it is `serialize`,
  and generating a pair, even from a seed, is `generate-key`.
  Computing a shared secret with a peer is `key-agreement` with
  `derive-key`. Generic point arithmetic alone gives no key operation.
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

## Android

- `KeyProperties` constants that name an algorithm, mode, padding or
  digest carry that fact without an operation (`KEY_ALGORITHM_AES` is AES,
  `BLOCK_MODE_GCM` mode `gcm`, `DIGEST_SHA256` SHA-256). Purposes,
  origins, security levels and authenticator types are `{}` with a note.
- `KeyGenParameterSpec`, `KeyProtection` and their builders are
  `key-storage` with `configure`, their getters `inspect`. The setters
  that choose cryptography are algorithms with `configure` and the
  algorithm `set-elsewhere` (`KeyGenerator.getInstance` names it). They
  read each value they are given with `"items"`, one finding per value:
  `setBlockModes` the mode, `setEncryptionPaddings` and
  `setSignaturePaddings` the padding, `setDigests` the hash.
  `setAlgorithmParameterSpec` takes the curve or key size of its spec.
- The key store names `AndroidKeyStore` and `AndroidCAStore` are rows of
  the JDK's `jca-keystores` table. The provider argument
  `"AndroidKeyStore"` of `getInstance` selects nothing.
- `BiometricPrompt.CryptoObject` and `FingerprintManager.CryptoObject`
  take the facts of argument 1 (`selected-by-argument`); their getters
  are `selected-by-receiver`, like the JDK object they return.
  `authenticate` is `{}` with a note. Prompt builders, texts and callbacks
  are left out of the catalogs.
- TLS helpers are protocol `tls`: `SslErrorHandler.proceed` and
  `X509TrustManagerExtensions.checkServerTrusted` `validate`,
  `SSLCertificateSocketFactory.getInsecure` `configure` with a note.
- AndroidX Security names its fixed schemes: `MasterKey` is an AES-256-GCM
  secret key, `EncryptedSharedPreferences.create` two uses (AES-SIV for
  names, AES-256-GCM for values) with `encrypt`, and `EncryptedFile`
  streaming AES-256-GCM.

## JavaScript and TypeScript

- A type's classification is what constructing it means (`new
  SignJWT(c)`) and also what naming it means (`let k: CryptoKey`,
  `implements`, `extends`). Members are `Type.member`, namespace members
  `ns.Name`. Option interfaces are `{}` with a note: their fields carry
  the facts.
- Names that only hold the API are `{}` with a note: `crypto` (Web
  Crypto), `Crypto.subtle`, Node's `webcrypto`, `subtle` and `constants`.
  They are findings only when used on their own (`const s =
  crypto.subtle`).
- Node factories that take an algorithm name (`createHash`, `createHmac`,
  `createCipheriv`, `createSign`, `getDiffieHellman`, `pbkdf2`, `hkdf`,
  …) give the engine's primitives and the algorithm (mode, key bits,
  hash, curve as they apply) `selected-by-argument` at the name's
  position, through tables copied from OpenSSL's classification (Node
  passes the names to OpenSSL; a test keeps the copies equal).
- Engine methods (`Hash.update`/`digest`, `Cipheriv.update`/`final`,
  `Sign.sign`, `ECDH.computeSecret`, …) take the algorithm
  `selected-by-receiver` and their operation. The stream methods
  `write`, `end` and `pipe` are classified like `update` and `final`;
  AEAD subtypes (`CipherGCM`) keep their fixed mode.
- `generateKeyPair(Sync)` and `generateKey(Sync)` are `generate-key`,
  with the algorithm by argument 1 (`"rsa"`, `"ec"`, `"ed25519"`) and key
  bits and curve by argument 2's properties (`modulusLength`,
  `namedCurve`, `length`). A key type that serves several primitives
  (RSA) lists them.
- `publicEncrypt`/`privateDecrypt` read the padding from argument 1's
  `padding` and `oaepHash`; `privateEncrypt`/`publicDecrypt` are
  signatures with `sign`/`verify`.
- Web Crypto `SubtleCrypto.*`: the operation by method, the algorithm by
  argument 1 through one table per kind of operation (ciphers for
  `encrypt`/`decrypt`, signatures for `sign`/`verify`, digests,
  derivations, wrapping), because a property means different things in
  each (`length` is a key size in `generateKey`, a counter size in AES-CTR
  encryption). A table reads a name or an object (`properties`: `name`,
  `length`, `hash`, `namedCurve`, …). `deriveKey` and `importKey` also
  read argument 3, `unwrapKey` arguments 4 and 5. `importKey` is the
  algorithm with `parse`.
- TLS: `connect`, `createServer` and `TLSSocket` are protocol `tls` with
  no operation; `createSecureContext` and option fields are `configure`.
  `minVersion`/`maxVersion` take the version (`"TLSv1"` is TLS 1.0),
  `secureProtocol` its method name, `ciphers` TLS 1.3 suite lists,
  `ecdhCurve` groups.
- JWT (jsonwebtoken, jose): signing a token is `sign` and checking it
  `verify`, for MACs and signatures alike; builders and verify calls name
  no primitive. An algorithm name (`HS256`, `RS256`, `ES256`, `EdDSA`,
  `none`) gives the full algorithm with its hash and curve; a combined
  JWE name (`ECDH-ES+A256KW`) gives one finding per algorithm. Header
  keys (`alg`, `enc`) are `configure`; a list of accepted algorithms
  takes the call's operation. Reading a token without checking it
  (`decode`, `decodeJwt`) is `{}` with a note.

## Swift and Apple frameworks

- A type's classification is what constructing it means (`SHA256()`,
  `SymmetricKey(size: .bits256)`, `P256.Signing.PrivateKey()`) and also
  what naming it means (`let k: SymmetricKey`). Members are
  `Type.member`, nested types `AES.GCM.SealedBox`. Arguments are numbered
  by the catalog's `parameters`: a labeled argument takes its parameter's
  position, and `_` is an unlabeled one.
- CryptoKit types name their algorithm: `SHA256`, `SHA384`, `SHA512`,
  `Insecure.MD5`, `Insecure.SHA1`, `SHA3_256` are hashes, and their
  `hash`, `update`, `finalize` hash; digest types (`SHA256Digest`,
  `SHA256.Digest`) are related material `digest` with the hash as their
  algorithm.
- `AES.GCM.seal`/`open` are AES-GCM `encrypt`/`decrypt` with `key_bits`
  selected by argument 2 (the `using:` key: a `SymmetricKey(size:)` site
  carries its size); `ChaChaPoly` is ChaCha20-Poly1305; `AES.KeyWrap` is
  AES-KW `wrap-key`/`unwrap-key`; sealed boxes are `ciphertext`, nonces
  `nonce`. `HPKE.Sender`/`Recipient` are HPKE with the ciphersuite by
  argument (`HPKE.Ciphersuite.P256_SHA256_AES_GCM_256`).
- `HMAC<H>`, `HKDF<H>` and `HashedAuthenticationCode<H>` take the hash
  `selected-by-type-argument` 1. `SharedSecret.hkdfDerivedSymmetricKey`
  and `x963DerivedSymmetricKey` take the hash from argument 1 (a metatype
  such as `SHA256.self`, which carries its facts) and the key length from
  `outputByteCount` (`{"integer": {"fact": "key_bits", "unit":
  "bytes"}}`).
- Curve namespaces: `P256.Signing.PrivateKey` is related material
  `private-key` with algorithm ECDSA and curve P-256; `signature(for:)`
  signs, `PublicKey.isValidSignature` verifies; `P256.KeyAgreement.*` is
  ECDH; `Curve25519.Signing` is Ed25519 and `Curve25519.KeyAgreement`
  X25519; `MLKEM768`/`MLKEM1024` ML-KEM, `MLDSA65`/`MLDSA87` ML-DSA,
  `XWingMLKEM768X25519` X-Wing. `SecureEnclave.*` keys have the same
  algorithms, with a note that the key is in the Secure Enclave.
- `SymmetricKey(size:)` is `generate-key` of a `secret-key`, with
  `key_bits` by argument 1 through `SymmetricKeySize.bits128/192/256`;
  `SymmetricKey(data:)` is `parse` with `key_bits` `runtime-value`.
- CommonCrypto: `CC_MD5`, `CC_SHA1_Init`, … hash with their algorithm;
  `CCCrypt` and `CCCryptorCreate(WithMode)` take the operation, algorithm,
  options (mode ECB, padding PKCS #7: a `flags` rule) and key size by
  argument; a call without `kCCOptionECBMode` records no mode, since only
  the library's default would make it CBC. `CCHmac` is HMAC with the hash
  by argument 1 (`kCCHmacAlgSHA256`), `CCKeyDerivationPBKDF` PBKDF2 with
  the hash by argument 6, `CCRandomGenerateBytes` rng, `CCSymmetricKeyWrap`
  AES-KW. Constants are classified by what they name (`kCCAlgorithmDES`
  is DES); size constants (`CC_SHA256_DIGEST_LENGTH`) are `{}` with a
  note.
- Security keys: `SecKeyCreateRandomKey` is `generate-key`, with the
  algorithm from argument 1's property `kSecAttrKeyType` and `key_bits`
  from `kSecAttrKeySizeInBits` (an integer); for EC keys a size of 256,
  384 or 521 selects the curve P-256, P-384 or P-521.
  `SecKeyCreateWithData` is `parse` with the same rule.
  `SecKeyCreateSignature`/`SecKeyVerifySignature` sign/verify with the
  algorithm, padding and hash by argument 2 (a `SecKeyAlgorithm`
  constant: `.rsaSignatureMessagePSSSHA256` is RSASSA-PSS with SHA-256,
  `.ecdsaSignatureMessageX962SHA256` ECDSA with SHA-256,
  `.rsaSignatureRaw` RSA without padding); `SecKeyCreateEncryptedData`/
  `DecryptedData` encrypt/decrypt (RSAES-OAEP, RSAES-PKCS1, ECIES) and
  `SecKeyCopyKeyExchangeResult` is ECDH, both by argument 2.
  `SecKeyAlgorithm.*` constants and `kSecAttrKeyType*` name their
  algorithm; `SecRandomCopyBytes` is rng.
- Keychain items (`SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate`,
  `SecItemDelete`, `kSecClass*`) are related material `credential` with
  no algorithm and no operation; protection classes
  (`kSecAttrAccessible*`) are `{}` with a note naming them.
- Trust and TLS: `SecTrustEvaluateWithError`, `SecTrustEvaluate` and
  `SecPolicyCreateSSL` are `validate`, with protocol `tls` for SSL
  policies; `SecCertificate*` is certificate material. Network's
  `sec_protocol_options_set_min_tls_protocol_version` and SecureTransport's
  `SSLSetProtocolVersionMin` are protocol `tls` with the version by
  argument 2 (`tls_protocol_version_t.TLSv10` is TLS 1.0); cipher-suite
  constants are a use of each algorithm of the suite.
- swift-crypto's blind protocols use the operations of their steps: an
  OPRF (`P384._VOPRF`) is `blind` (client), `evaluate` (server) and
  `finalize` (client); ARC credentials (`P256._ARCV1`) are `blind` (the
  credential request), `issue`, `finalize`, `present` and `verify`; RSA
  blind signatures (`_RSA.BlindSigning`) are `blind` (Prepare and Blind),
  `sign` (the server's BlindSign) and `finalize`. Values passed between
  the steps are related material `token`.
- Integer and string type aliases, helper types and sizes are `{}` with a
  note.

## C libraries: libsodium

- A function is classified by what calling it does; the generic APIs take
  the algorithm their `*_PRIMITIVE` names (`crypto_box_*` is
  `curve25519xsalsa20poly1305`, `crypto_auth` HMAC-SHA-512-256,
  `crypto_kem_*` X-Wing, `crypto_hash` SHA-512, `crypto_stream` XSalsa20).
- `crypto_box_*` is `NaCl-box` (`encrypt`, `decrypt`, `generate-key`);
  `crypto_box_beforenm` is `derive-key` (the X25519 shared key), and the
  `*_afternm` functions are `XSalsa20-Poly1305` AEAD with a note, as Go's
  `box.SealAfterPrecomputation`. `crypto_box_curve25519xchacha20poly1305_*`
  is the variant `curve25519xchacha20poly1305`.
- `crypto_secretbox_*` is `XSalsa20-Poly1305`; `crypto_aead_*` and
  `crypto_secretstream_*` are their AEAD (`crypto_aead_aes256gcm_*` is
  `AES-GCM` with `key_bits` 256); the original
  `crypto_aead_chacha20poly1305_*` (64-bit nonce) is `ChaCha20-Poly1305`
  with a note.
- `crypto_sign_*` is `Ed25519`; `crypto_sign_init`/`update`/`final_*` and
  `crypto_sign_ed25519ph_*` are Ed25519 with a note (Ed25519ph).
- `crypto_scalarmult` is X25519 `key-agreement` with `derive-key`.
  `crypto_scalarmult_base` and `crypto_scalarmult_curve25519_base` are
  X25519 `public-key` with `derive-key`. The edwards25519 and ristretto255
  point multiplications, including their base point variants, are
  `domain-parameters` with their `curve` and no operation.
- `crypto_kx_*_session_keys` are two uses: X25519 `derive-key` and BLAKE2b
  hashing the shared secret into the session keys.
- `crypto_generichash*` is BLAKE2b with the primitives `hash` and `mac`,
  as Go's `blake2b.New`; `crypto_kdf_*` is BLAKE2b `mac` with `derive-key`;
  `crypto_kdf_hkdf_sha256_*` is HKDF with the hash SHA-256.
- `crypto_pwhash` is a `kdf` with the algorithm by argument 8 through the
  table `pwhash-algorithms` (`crypto_pwhash_ALG_ARGON2I13` is Argon2i,
  `crypto_pwhash_ALG_DEFAULT` Argon2id; the values 1 and 2 too).
  `crypto_pwhash_str` is a
  `password-hash` `hash` (Argon2id), `crypto_pwhash_str_verify` `verify`;
  `crypto_pwhash_scryptsalsa208sha256*` is scrypt.
- HSalsa20 and HChaCha20 (`crypto_core_hsalsa20`) are XSalsa20 and
  XChaCha20 with `derive-key`, as Go's `salsa.HSalsa20`.
- Size helpers name their algorithm with `inspect`:
  `crypto_secretbox_noncebytes()` is XSalsa20-Poly1305, `*_primitive()`
  too. Key generation (`*_keygen`, `*_keypair`, `*_seed_keypair`) is
  `generate-key`; state types (`crypto_generichash_state`) name the
  algorithm with no operation.
- `randombytes_buf` is `rng` `generate-random` with the algorithm
  `set-elsewhere` (`randombytes_set_implementation`);
  `randombytes_sysrandom_implementation` is `OS-RNG`.
- `sodium_memzero`, `sodium_free` and `sodium_munlock` (which zero the
  memory first) are `utility` `zeroize`, `sodium_memcmp` and
  `crypto_verify_32` `utility` `compare`. `sodium_init`, `sodium_malloc`,
  `sodium_bin2hex`, `sodium_pad` and the CPU checks are `{}` with a note.

## C libraries: Windows CryptoAPI and CNG

- Calls on a handle (`HCRYPTKEY`, `BCRYPT_KEY_HANDLE`, `NCRYPT_KEY_HANDLE`)
  take the algorithm `set-elsewhere`; the algorithm shows where the handle
  is opened (`CryptGenKey`, `BCryptOpenAlgorithmProvider`). Hash handles
  and hash calls are `hash` and `mac` (the same object computes HMAC).
- CryptoAPI's `ALG_ID`s are read through `constants` tables: `CALG_MD5` is
  MD5, `CALG_AES_256` AES-256 (no mode), `CALG_RSA_KEYX` RSA encryption
  without a padding; `CryptCreateHash` keeps the operation `hash`, also
  for HMAC. `CryptGenKey`'s key size comes only from named constants
  (`RSA1024BIT_KEY`). `CryptAcquireContext` and `NCryptOpenStorageProvider`
  are `key-storage` with no algorithm; provider names and types are `{}`
  naming the provider.
- `CryptProtectData` is `aead` `encrypt` with the algorithm
  `library-default`. `CryptGenRandom` and `BCryptGenRandom` are `rng`
  `generate-random` with the algorithm `set-elsewhere`.
- CNG's algorithm names are read through one `strings` table, exact case,
  which also reads the `BCRYPT_*_ALGORITHM` constants by their values:
  `"ECDSA_P256"` is ECDSA on P-256, `"3DES_112"` 3DES-2KEY, `"RSA"` both
  RSA primitives. Chaining modes, key derivations and paddings have tables
  of their own; mode constants carry their mode, padding constants are `{}`.
- Certificates, stores and contexts are certificate material with the
  algorithm `runtime-value`; `CryptMsg*` is the protocol `cms`;
  `WinVerifyTrust` verifies a signature (Authenticode).
- Schannel credentials and their fields are `tls` `configure`; `SP_PROT_*`
  name their versions, one use per version (`SP_PROT_TLS1_1PLUS`: 1.1, 1.2,
  1.3); the flags that turn certificate checks off are `tls` `validate`
  with a note.

## C libraries: Mbed TLS

- Contexts name their algorithm with no operation (`mbedtls_aes_context`
  is AES); generic contexts (`mbedtls_cipher_context_t`,
  `mbedtls_md_context_t`, `mbedtls_pk_context`) and the calls on them take
  the algorithm `set-elsewhere`, which shows where it is chosen
  (`mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_GCM)`, through
  the `mbedtls-ciphers` table: one row per enum value, as the registry's
  variant with mode and key bits).
- Direct functions name their algorithm and read what their arguments
  select: key bits (`mbedtls_aes_setkey_enc(ctx, key, 128)`), the block
  cipher of GCM and CCM (`MBEDTLS_CIPHER_ID_AES`), the direction
  (`MBEDTLS_AES_ENCRYPT`, 1 or 0), the curve (`MBEDTLS_ECP_DP_*`), the
  hash (`MBEDTLS_MD_*`), RSA's padding (`MBEDTLS_RSA_PKCS_V21`); the
  selector constants themselves are `{}`.
- Setup and init calls are `{}`; free calls that clear memory with
  `mbedtls_platform_zeroize` (directly or through another call) are
  `utility` `zeroize`, the others `{}`.
- PSA calls take the algorithm from the constant or function-like macro
  they are given (`PSA_ALG_HMAC(PSA_ALG_SHA_256)`); a mode constant alone
  (`PSA_ALG_GCM`) names no block cipher; key types name their algorithm
  and every use of it; key attributes, lifetimes and usage flags are
  `key-storage`.
- TLS: version setters read `MBEDTLS_SSL_VERSION_*` and the minor
  version (Decision 7: minor 1 is TLS 1.0, minor 0 SSL 3.0);
  `mbedtls_ssl_conf_authmode` reads `MBEDTLS_SSL_VERIFY_*`
  (`VERIFY_NONE` is `validate` with a note that checks are off); TLS I/O
  and the handshake have no operation; certificates are certificate
  material with the algorithm `runtime-value`.
- Random generators the library or build picks (entropy pool,
  `psa_generate_random`) are `rng` with the algorithm `library-default`.
