import CryptoKit
import Foundation

func digest(_ data: Data) -> String {
    let d = Insecure.MD5.hash(data: data)  // expect: MD5 | hash | hash |
    var hasher = SHA384()  // expect: SHA-384 | hash |  |
    hasher.update(data: data)  // expect: SHA-384 | hash | hash |
    _ = hasher.finalize()  // expect: SHA-384 | hash | hash |
    return d.description  // expect: MD5 | digest | inspect |
}
func seal(_ message: Data) throws -> Data? {
    let key = SymmetricKey(size: .bits128)  // expect:  | secret key | generate-key | 128,  | library |  |
    let box = try AES.GCM.seal(message, using: key)  // expect: AES-128-GCM | AEAD | encrypt | 128
    _ = try ChaChaPoly.seal(message, using: SymmetricKey(size: .bits256))  // expect: ChaCha20-Poly1305 | AEAD | encrypt | 256,  | secret key | generate-key | 256,  | library |  |
    _ = try AES.KeyWrap.wrap(key, using: SymmetricKey(data: message))  // expect: AES-KW | key wrap | wrap-key |,  | secret key |  |
    return box.combined  // expect: AES-GCM | ciphertext | inspect |
}
func authenticate(_ data: Data, key: SymmetricKey) -> Bool {  // expect:  | secret key |  |
    let mac = HMAC<SHA256>.authenticationCode(for: data, using: key)  // expect: HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash |  |
    return HMAC<Insecure.SHA1>.isValidAuthenticationCode(mac, authenticating: data, using: key)  // expect: HMAC-SHA-1 | MAC | verify |, SHA-1 | hash |  |
}
func sign(_ data: Data) throws -> Data {
    let pk = P256.Signing.PrivateKey()  // expect: ECDSA-P-256 | private key |  | 128
    let signature = try pk.signature(for: SHA256.hash(data: data))  // expect: ECDSA-P-256-SHA-256 | signature | sign | 128, SHA-256 | hash | hash |
    _ = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation  // expect: Ed25519 | private key |  | 128, Ed25519 | public key | inspect | 128, Ed25519 | public key | serialize | 128
    return signature.derRepresentation  // expect: ECDSA-P-256 | signature value | serialize | 128
}
func agree(_ peer: P384.KeyAgreement.PublicKey) throws -> SymmetricKey {  // expect: ECDH-P-384 | public key |  | 192,  | secret key |  |
    let secret = try P384.KeyAgreement.PrivateKey().sharedSecretFromKeyAgreement(with: peer)  // expect: ECDH-P-384 | key agreement | derive-key | 192, ECDH-P-384 | private key |  | 192
    return secret.hkdfDerivedSymmetricKey(using: SHA384.self, salt: Data(), sharedInfo: Data(), outputByteCount: 32)  // expect: HKDF-SHA-384 | KDF | derive-key |, SHA-384 | hash |  |
}
func hpke(_ recipient: Curve25519.KeyAgreement.PublicKey, _ m: Data) throws -> Data {  // expect: X25519 | public key |  | 128
    var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: .Curve25519_SHA256_ChachaPoly, info: Data())  // expect: HPKE-Curve25519-SHA-256 | public-key encryption | encapsulate | 128, HPKE-Curve25519-SHA-256 | public-key encryption |  | 128
    _ = try MLKEM768.PrivateKey.generate().publicKey.encapsulate()  // expect: ML-KEM-768 | public key | inspect | 192, ML-KEM-768 | KEM | encapsulate | 192, ML-KEM-768 | private key | generate-key | 192
    _ = try SecureEnclave.P256.Signing.PrivateKey()  // expect: ECDSA-P-256 | private key |  | 128
    return try sender.seal(m)  // expect: HPKE-Curve25519-SHA-256 | public-key encryption | encrypt | 128
}
func streaming(_ data: Data, key: SymmetricKey) -> Bool {  // expect:  | secret key |  |
    var h = HMAC<SHA384>(key: key)  // expect: HMAC-SHA-384 | MAC | authenticate |, SHA-384 | hash |  |
    h.update(data: data)  // expect: HMAC-SHA-384 | MAC | authenticate |
    let tag: HMAC<SHA384>.MAC = h.finalize()  // expect: HMAC-SHA-384 | tag |  |, SHA-384 | hash |  |, HMAC-SHA-384 | MAC | authenticate |
    return tag.byteCount == 48  // expect: HMAC-SHA-384 | tag | inspect |
}

// A key made from a digest's or a MAC's bytes: the hash and the MAC are
// no facts of the key, nor of a signature over their bytes.
func keys(_ data: Data, key: SymmetricKey, signer: P256.Signing.PrivateKey) throws {  // expect:  | secret key |  |, ECDSA-P-256 | private key |  | 128
    _ = SymmetricKey(data: SHA256.hash(data: data))  // expect:  | secret key |  |, SHA-256 | hash | hash |
    _ = SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: data, using: key)))  // expect:  | secret key |  |, HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash |  |
    _ = try signer.signature(for: Data(SHA256.hash(data: data)))  // expect: ECDSA-P-256 | signature | sign | 128, SHA-256 | hash | hash |
}
