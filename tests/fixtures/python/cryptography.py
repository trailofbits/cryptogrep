from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from cryptography.x509.oid import SignatureAlgorithmOID

try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    PBKDF2HMAC = None


def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # expect: AES-ECB | |, AES-ECB | encrypt |, AES | |, block-cipher | |
    out = enc.update(data)  # expect: AES-ECB | encrypt |
    return out + AESGCM(key).encrypt(iv, data, None)  # expect: AES-GCM | |, AES-GCM | encrypt |


def sign(key: rsa.RSAPrivateKey, data: bytes) -> bytes:  # expect: private key (RSA) | |
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # expect: RSASSA-PKCS1-SHA-256 | sign |, RSAES-PKCS1 or RSASSA-PKCS1 | |, SHA-256 | |


def load(pem: bytes, data: bytes) -> bytes:
    k = load_pem_private_key(pem, None)  # expect: private key | parse |
    k.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA-SHA-256 | |, SHA-256 | |
    if isinstance(k, ec.EllipticCurvePrivateKey):  # expect: private key (EC) | |
        k.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA-SHA-256 | sign |, ECDSA-SHA-256 | |, SHA-256 | |
    PBKDF2HMAC(hashes.SHA1(), 32, b"salt", 1000)  # expect: PBKDF2-SHA-1 | derive-key |, SHA-1 | |
    return Fernet(Fernet.generate_key()).encrypt(data)  # expect: AES-128-CBC-HMAC-SHA-256 | | 128, AES-128-CBC-HMAC-SHA-256 | encrypt | 128, AES-128-CBC-HMAC-SHA-256 | generate-key | 128


def certificate(pem: bytes) -> x509.Certificate:  # expect: certificate | |
    cert = x509.load_pem_x509_certificate(pem)  # expect: certificate | parse |
    cert.public_key()  # expect: public key | inspect |
    return cert


def export(key: ec.EllipticCurvePrivateKey) -> bytes:  # expect: private key (EC) | |
    return key.private_bytes(  # expect: private key (EC) | serialize |
        serialization.Encoding.PEM,  # expect: library | |, library | |
        serialization.PrivateFormat.PKCS8,  # expect: library | |, library | |
        serialization.NoEncryption(),  # expect: library | |
    )


def weak_signature(cert: x509.Certificate) -> bool:  # expect: certificate | |
    return cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA1  # expect: library | |, RSASSA-PKCS1-SHA-1 | |


def one_time_password(key: bytes, now: int) -> bytes:
    return TOTP(key, 6, hashes.SHA1(), 30).generate(now)  # expect: TOTP-SHA-1 | authenticate |, TOTP-SHA-1 | authenticate |, SHA-1 | |


def seal(public_key: object, data: bytes) -> bytes:
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)  # expect: HPKE | |, kem | |, DHKEM-X25519 | | 128, kdf | |, HKDF-SHA-256 | |, aead | |, AES-128-GCM | | 128
    return suite.encrypt(data, public_key)  # expect: HPKE | encrypt |
