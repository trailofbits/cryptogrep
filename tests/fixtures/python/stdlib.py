import hashlib
import hmac
import secrets
import ssl
from hashlib import md5 as weak


def digests(data: bytes, key: bytes) -> bytes:
    h = hashlib.sha256(data)  # expect: SHA-256 | hash |
    h.update(data)  # expect: SHA-256 | hash |
    weak(data).hexdigest()  # expect: MD5 | hash |, MD5 | hash |
    hashlib.new("md5", data)  # expect: MD5 | hash |
    hashlib.new("SHA-512")  # expect: SHA-512 | hash |
    mac = hmac.new(key, data, hashlib.sha256)  # expect: HMAC-SHA-256 | authenticate |, SHA-256 | hash |
    hmac.new(key, digestmod="sha1")  # expect: HMAC-SHA-1 | authenticate |
    if hmac.compare_digest(mac.digest(), data):  # expect: utility | compare |, HMAC-SHA-256 | authenticate |
        return secrets.token_bytes(32)  # expect: OS-RNG | generate-random |
    hashlib.pbkdf2_hmac("sha256", key, data, 600000)  # expect: PBKDF2-SHA-256 | derive-key |
    return h.digest()  # expect: SHA-256 | hash |


def insecure_client() -> ssl.SSLContext:  # expect: TLS | configure |
    ctx = ssl.create_default_context()  # expect: TLS | configure |
    ctx.check_hostname = False  # expect: TLS | configure |
    ctx.verify_mode = ssl.CERT_NONE  # expect: TLS | configure |, TLS | configure |
    ctx.minimum_version = ssl.TLSVersion.TLSv1  # expect: TLS | configure |, library | |, TLS 1.0 | |
    old = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: TLS 1.0 | configure |, TLS 1.0 | |
    old.set_ciphers("RC4-SHA")  # expect: TLS | configure |
    with ssl.create_default_context() as c:  # expect: TLS | configure |
        c.wrap_socket(sock)  # expect: TLS | |
    return ssl._create_unverified_context()  # expect: TLS | configure |


try:
    LEGACY = hashlib.md5  # expect: MD5 | hash |
except AttributeError:
    LEGACY = None


def legacy(data: bytes) -> str:
    return LEGACY(data).hexdigest()  # expect: MD5 | hash |, MD5 | hash |
