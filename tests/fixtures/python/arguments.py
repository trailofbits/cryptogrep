# Argument values fill in what a call's arguments select.
import hashlib
import hmac
import ssl

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY_SIZE = 1024


def values(key: bytes, msg: bytes) -> None:
    hashlib.new("md5")  # expect: MD5 | hash | hash |
    hashlib.new("sha1", usedforsecurity=False)  # expect: SHA-1 | hash | hash |
    hmac.new(key, msg, "sha1")  # expect: HMAC-SHA-1 | MAC | authenticate |
    hmac.new(key, msg, digestmod=hashlib.md5)  # expect: HMAC-MD5 | MAC | authenticate |, MD5 | hash | hash |
    rsa.generate_private_key(65537, 1024)  # expect: RSA-1024 | KEM or public-key encryption or signature | generate-key | 80
    rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)  # expect: RSA-1024 | KEM or public-key encryption or signature | generate-key | 80
    ec.generate_private_key(ec.SECP256R1())  # expect: EC-P-256 | key agreement or signature | generate-key | 128, P-256 | domain parameters | | 128
    Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # expect: AES-ECB | block cipher | |, AES-ECB | block cipher | encrypt |, AES | block cipher | |, | block cipher | |
    ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: TLS 1.0 | protocol | configure |, TLS 1.0 | protocol | |


def flow(key: bytes, strong: bool) -> None:
    size = 2048
    if strong:
        size = 4096
    rsa.generate_private_key(65537, size)  # expect: RSA | KEM or public-key encryption or signature | generate-key |
    name = "sha256"
    h = hashlib.new(name)  # expect: SHA-256 | hash | hash |
    h.update(key)  # expect: SHA-256 | hash | hash |
    digest = hashes.Hash(hashes.SHA1())  # expect: SHA-1 | hash | hash |, SHA-1 | hash | |
    digest.update(key)  # expect: SHA-1 | hash | hash |
