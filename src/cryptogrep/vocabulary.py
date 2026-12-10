"""
cryptogrep's names for the values of classification facts, as decided with
the user. CBOM output maps them to CycloneDX's names, which can differ
(`aead` is CycloneDX `ae`). The JSON Schemas in `data/` repeat these lists,
and tests keep them equal.

Every dimension can also be unknown. cryptogrep has no `other`: a fact that
is not known is given as unknown with one of `UNKNOWN_REASONS`.
"""

# What a cryptographic asset is. The last three are not CBOM assets.
ASSET_TYPES = (
    "algorithm",
    "certificate",
    "protocol",
    "related-crypto-material",
    "key-storage",
    "encoding",
    "utility",
)

PRIMITIVES = (
    "rng",
    "hash",
    "xof",
    "mac",
    "block-cipher",
    "stream-cipher",
    "aead",
    "public-key-encryption",
    "signature",
    "key-agreement",
    "kem",
    "kdf",
    "password-hash",
    "key-wrap",
    "combiner",
    "non-cryptographic-hash",
)

# What a use does.
OPERATIONS = (
    "generate-random",
    "generate-key",
    "encrypt",
    "decrypt",
    "hash",
    "authenticate",
    "derive-key",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
    "inspect",
    "parse",
    "configure",
    "serialize",
    "wrap-key",
    "unwrap-key",
    "validate",
    "compare",
    "zeroize",
)

MODES = (
    "cbc",
    "ecb",
    "ccm",
    "gcm",
    "cfb",
    "ofb",
    "ctr",
    "xts",
    "cbc-cts",
    "ocb",
    "eax",
    "siv",
    "gcm-siv",
    "kw",
    "kwp",
)
PADDINGS = (
    "pkcs5",
    "pkcs7",
    "pkcs1v15",
    "oaep",
    "raw",
    "pss",
    "none",
    "iso10126",
    "ansi-x923",
    "iso7816-4",
    "zero",
)
PROTOCOLS = (
    "tls",
    "ssh",
    "ipsec",
    "ike",
    "sstp",
    "wpa",
    "dtls",
    "quic",
    "eap-aka",
    "eap-aka-prime",
    "prins",
    "5g-aka",
    "openpgp",
    "cms",
    "jose",
    "ocsp",
    "acme",
)

# The versions cryptogrep writes for the protocols that have them.
PROTOCOL_VERSIONS = {
    "tls": ("ssl2", "ssl3", "1.0", "1.1", "1.2", "1.3"),
    "dtls": ("1.0", "1.2", "1.3"),
    "ssh": ("1", "2"),
    "ike": ("1", "2"),
    "openpgp": ("4", "6"),
}

RELATED_MATERIALS = (
    "private-key",
    "public-key",
    "secret-key",
    "key",
    "ciphertext",
    "signature",
    "digest",
    "initialization-vector",
    "nonce",
    "seed",
    "salt",
    "shared-secret",
    "tag",
    "additional-data",
    "password",
    "credential",
    "token",
    "certificate-signing-request",
    "certificate-revocation-list",
    "key-pair",
    "domain-parameters",
)

# How keys and certificates are encoded.
MATERIAL_FORMATS = (
    "pem",
    "der",
    "pkcs1",
    "pkcs8",
    "spki",
    "sec1",
    "x509",
    "pkcs12",
    "jks",
    "jwk",
    "openssh",
    "raw",
)

# The mathematical basis of an algorithm, curve or group, so that policies
# can name it instead of listing families.
BASES = (
    "elliptic-curve",
    "finite-field",
    "integer-factorization",
    "pairing",
    "lattice",
    "hash-based",
    "code-based",
    "isogeny",
    "symmetric",
)

# Why a fact is unknown. `not-captured-yet` is cryptogrep's own limit
# (argument values are read from phase 8 on), so classification files do not
# use it: they say `selected-by-argument`, and findings report
# `not-captured-yet` until cryptogrep reads the argument.
UNKNOWN_REASONS = (
    "selected-by-argument",
    "selected-by-receiver",
    "set-elsewhere",
    "runtime-value",
    "not-captured-yet",
    "selected-by-type-argument",
    "library-default",
    "negotiated",
)
