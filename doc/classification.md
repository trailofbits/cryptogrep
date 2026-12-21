# Choosing a primitive and an operation

Classify what a call does with its inputs. Check the API documentation and,
if the name is ambiguous, the implementation.

- `algorithm` names the construction, such as `X25519`.
- `primitive` says what kind of cryptography the call uses, such as
  `key-agreement`. For a key itself, set `asset_type` to
  `related-crypto-material` and give its kind in `related_material`.
- `operation` says what the call does. A type or constant can identify an
  algorithm without performing an operation.

## Public keys and shared secrets

[RFC 7748, section 6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)
uses X25519 twice. The second input determines what the result means.

| Inputs | Result | Classification |
| --- | --- | --- |
| Private scalar and the standard base point | Matching public key | `public-key`, `derive-key` |
| Private scalar and a peer's public key | Shared secret | `key-agreement`, `derive-key` |

For a function dedicated to computing the matching public key, write
the following facts.

```json
{
    "asset_type": "related-crypto-material",
    "related_material": "public-key",
    "algorithm": "X25519",
    "operation": "derive-key"
}
```

For the agreement call, use `"primitive": "key-agreement"` with the same
algorithm and operation. If the function accepts any peer point, its name
alone cannot tell you that the caller supplied the base point.

The same rule applies to signing keys. Computing the
[Ed25519 public key](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
or the [LMS tree root](https://www.rfc-editor.org/rfc/rfc8554.html#section-5.3)
from private material is `derive-key`, even when the function caches the result.

## Other operations on keys

| What the call does | Operation |
| --- | --- |
| Creates a new key or key pair, even [from a seed][pair] | `generate-key` |
| Returns a stored public key or copies it out of a secret key | `inspect` |
| Reads a public key from DER bytes | `parse` |
| Writes a public key as DER bytes | `serialize` |
| Checks that a public key is valid | `validate` |

A point can have many uses. Multiplying a group generator by a scalar
alone does not establish that the result is a key. For generic group
arithmetic, set `related_material` to `domain-parameters`, give the
`curve` and omit the operation.

## Common primitives

| Example | Primitive | Operation |
| --- | --- | --- |
| Read random bytes | `rng` | `generate-random` |
| Compute a SHA-256 digest | `hash` | `hash` |
| Compute or check an [HMAC][mac] tag | `mac` | `authenticate` or `verify` |
| Encrypt or decrypt with [AES-GCM][aead] | `aead` | `encrypt` or `decrypt` |
| Sign or verify with Ed25519 | `signature` | `sign` or `verify` |
| Derive a key with [HKDF][hkdf] | `kdf` | `derive-key` |
| Derive a key from a password with [PBKDF2][pbkdf] | `password-hash` | `derive-key` |
| Make or check a stored password hash | `password-hash` | `hash` or `verify` |
| Establish a secret with [ML-KEM][kem] | `kem` | `encapsulate` or `decapsulate` |
| Protect or recover a key with [AES-KW][kw] | `key-wrap` | `wrap-key` or `unwrap-key` |

See [classification facts](catalogs.md#facts) for how to record unknown values.

[pair]: https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1.3
[mac]: https://www.rfc-editor.org/rfc/rfc2104.html#section-2
[aead]: https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1
[hkdf]: https://www.rfc-editor.org/rfc/rfc5869.html#section-2
[pbkdf]: https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2
[kem]: https://csrc.nist.gov/pubs/fips/203/final
[kw]: https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2
