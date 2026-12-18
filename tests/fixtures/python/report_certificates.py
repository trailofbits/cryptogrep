from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def self_signed(encoding, fmt, encryption):
    key = ec.generate_private_key(ec.SECP256R1())  # expect: P-256 | | generate-key | 128, P-256 | domain parameters | | 128
    certificate = (
        x509.CertificateBuilder()  # expect: | library | |, P-256 | public key | configure | 128, ECDSA-P-256-SHA-256 | certificate | sign | 128
        .public_key(key.public_key())  # expect: P-256 | public key | inspect | 128
        .sign(key, hashes.SHA256())  # expect: SHA-256 | hash | |
    )
    return certificate, key.private_bytes(encoding, fmt, encryption)  # expect: P-256 | private key | serialize | 128


def rsa_issuer():
    subject = ec.generate_private_key(ec.SECP256R1())  # expect: P-256 | | generate-key | 128, P-256 | domain parameters | | 128
    issuer = rsa.generate_private_key(65537, 2048)  # expect: RSA-2048 | | generate-key | 112
    builder = x509.CertificateBuilder()  # expect: | library | |
    builder = builder.public_key(subject.public_key())  # expect: P-256 | public key | configure | 128, P-256 | public key | inspect | 128
    builder.sign(issuer, hashes.SHA1())  # expect: RSA-2048-SHA-1 | certificate | sign | 112, SHA-1 | hash | |
    builder.sign(issuer, hashes.SHA256())  # expect: RSA-2048-SHA-256 | certificate | sign | 112, SHA-256 | hash | |
