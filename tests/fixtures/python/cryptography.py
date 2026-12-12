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
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # expect: AES-ECB | block cipher | |, AES-ECB | block cipher | encrypt |, AES | block cipher | |, | block cipher | |
    out = enc.update(data)  # expect: AES-ECB | block cipher | encrypt |
    return out + AESGCM(key).encrypt(iv, data, None)  # expect: AES-GCM | AEAD | |, AES-GCM | AEAD | encrypt |


def sign(key: rsa.RSAPrivateKey, data: bytes) -> bytes:  # expect: RSA | private key | |
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # expect: RSASSA-PKCS1-SHA-256 | signature | sign |, RSAES-PKCS1 or RSASSA-PKCS1 | public-key encryption or signature | |, SHA-256 | hash | |


def load(pem: bytes, data: bytes) -> bytes:
    k = load_pem_private_key(pem, None)  # expect: | private key | parse |
    k.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA-SHA-256 | signature | |, SHA-256 | hash | |
    if isinstance(k, ec.EllipticCurvePrivateKey):  # expect: EC | private key | |
        k.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA-SHA-256 | signature | sign |, ECDSA-SHA-256 | signature | |, SHA-256 | hash | |
    PBKDF2HMAC(hashes.SHA1(), 32, b"salt", 1000)  # expect: PBKDF2-SHA-1 | KDF | derive-key |, SHA-1 | hash | |
    return Fernet(Fernet.generate_key()).encrypt(data)  # expect: AES-128-CBC-HMAC-SHA-256 | AEAD | | 128, AES-128-CBC-HMAC-SHA-256 | AEAD | encrypt | 128, AES-128-CBC-HMAC-SHA-256 | AEAD | generate-key | 128


def certificate(pem: bytes) -> x509.Certificate:  # expect: | certificate | |
    cert = x509.load_pem_x509_certificate(pem)  # expect: | certificate | parse |
    cert.public_key()  # expect: | public key | inspect |
    return cert


def export(key: ec.EllipticCurvePrivateKey) -> bytes:  # expect: EC | private key | |
    return key.private_bytes(  # expect: EC | private key | serialize |
        serialization.Encoding.PEM,  # expect: | library | |, | library | |
        serialization.PrivateFormat.PKCS8,  # expect: | library | |, | library | |
        serialization.NoEncryption(),  # expect: | library | |
    )


def weak_signature(cert: x509.Certificate) -> bool:  # expect: | certificate | |
    return cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA1  # expect: | library | |, RSASSA-PKCS1-SHA-1 | signature | |


def one_time_password(key: bytes, now: int) -> bytes:
    return TOTP(key, 6, hashes.SHA1(), 30).generate(now)  # expect: TOTP-SHA-1 | MAC | authenticate |, TOTP-SHA-1 | MAC | authenticate |, SHA-1 | hash | |


def seal(public_key: object, data: bytes) -> bytes:
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)  # expect: HPKE | public-key encryption | |, | KEM | |, DHKEM-X25519 | KEM | | 128, | KDF | |, HKDF-SHA-256 | KDF | |, | AEAD | |, AES-128-GCM | AEAD | | 128
    return suite.encrypt(data, public_key)  # expect: HPKE | public-key encryption | encrypt |
