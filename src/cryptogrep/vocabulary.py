"""
cryptogrep's names for the values of classification facts, as decided with
the user. CBOM output maps them to CycloneDX's names, which can differ
(`aead` is CycloneDX `ae`). The JSON Schemas in `data/` repeat these lists,
and tests keep them equal.

Every dimension can also be unknown. cryptogrep has no `other`: a fact that
is not known is given as unknown with one of `UNKNOWN_REASONS`.
"""

# What a cryptographic asset is.
ASSET_TYPES = ("algorithm", "certificate", "protocol", "related-crypto-material")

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
)

MODES = ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr")
PADDINGS = ("pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw")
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
)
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
)
