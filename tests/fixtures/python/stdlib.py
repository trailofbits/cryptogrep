import hashlib
import hmac
import secrets
import ssl
from hashlib import md5 as weak


def digests(data: bytes, key: bytes) -> bytes:
    h = hashlib.sha256(data)  # expect: SHA-256 | hash | hash |
    h.update(data)  # expect: SHA-256 | hash | hash |
    weak(data).hexdigest()  # expect: MD5 | hash | hash |, MD5 | hash | hash |
    hashlib.new("md5", data)  # expect: MD5 | hash | hash |
    hashlib.new("SHA-512")  # expect: SHA-512 | hash | hash |
    mac = hmac.new(key, data, hashlib.sha256)  # expect: HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash | hash |
    hmac.new(key, digestmod="sha1")  # expect: HMAC-SHA-1 | MAC | authenticate |
    if hmac.compare_digest(mac.digest(), data):  # expect: | utility | compare |, HMAC-SHA-256 | MAC | authenticate |
        return secrets.token_bytes(32)  # expect: OS-RNG | RNG | generate-random |
    hashlib.pbkdf2_hmac("sha256", key, data, 600000)  # expect: PBKDF2-SHA-256 | KDF or password hash | derive-key |
    return h.digest()  # expect: SHA-256 | hash | hash |


def insecure_client() -> ssl.SSLContext:  # expect: TLS | protocol | configure |
    ctx = ssl.create_default_context()  # expect: TLS | protocol | configure |
    ctx.check_hostname = False  # expect: TLS | protocol | configure |
    ctx.verify_mode = ssl.CERT_NONE  # expect: TLS | protocol | configure |, TLS | protocol | configure |
    ctx.minimum_version = ssl.TLSVersion.TLSv1  # expect: TLS | protocol | configure |, | library | |, TLS 1.0 | protocol | |
    old = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: TLS 1.0 | protocol | configure |, TLS 1.0 | protocol | |
    old.set_ciphers("RC4-SHA")  # expect: TLS | protocol | configure |
    with ssl.create_default_context() as c:  # expect: TLS | protocol | configure |
        c.wrap_socket(sock)  # expect: TLS | protocol | |
    return ssl._create_unverified_context()  # expect: TLS | protocol | configure |


try:
    LEGACY = hashlib.md5  # expect: MD5 | hash | hash |
except AttributeError:
    LEGACY = None


def legacy(data: bytes) -> str:
    return LEGACY(data).hexdigest()  # expect: MD5 | hash | hash |, MD5 | hash | hash |
