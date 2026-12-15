import _CryptoExtras
import Crypto
import Foundation

func rsaSign(_ message: Data) throws -> Bool {
    let key = try _RSA.Signing.PrivateKey(keySize: _RSA.Signing.KeySize.bits2048)  // expect: RSA-2048 | private key |  | 112, RSA-2048 | signature |  | 112
    let weak = try _RSA.Signing.PrivateKey(unsafeKeySize: _RSA.Signing.KeySize(bitCount: 1024))  // expect: RSA-1024 | private key |  | 80, RSA-1024 | signature |  | 80
    let pss = try key.signature(for: message, padding: .PSS)  // expect: RSASSA-PSS-2048 | signature | sign | 112, RSASSA-PSS | signature |  |
    let old = try weak.signature(for: message, padding: .insecurePKCS1v1_5)  // expect: RSASSA-PKCS1-1024 | signature | sign | 80, RSASSA-PKCS1 | signature |  |
    _ = key.pemRepresentation  // expect: RSA-2048 | private key | serialize | 112
    return key.publicKey.isValidSignature(pss, for: message, padding: .PSS) && old.rawRepresentation.count > 0  // expect: RSA-2048 | public key | inspect | 112, RSASSA-PSS-2048 | signature | verify | 112, RSASSA-PSS | signature |  |, RSA | signature value | serialize |
}

func rsaEncrypt(_ pem: String, _ message: Data) throws -> Data {
    let pub = try _RSA.Encryption.PublicKey(pemRepresentation: pem)  // expect: RSA | public key |  |
    let a = try pub.encrypt(message, padding: .PKCS1_OAEP_SHA256)  // expect: RSAES-OAEP-SHA-256 | public-key encryption | encrypt |, RSAES-OAEP-SHA-256 | public-key encryption |  |
    let b = try pub.encrypt(message, padding: ._WEAK_AND_INSECURE_PKCS_V1_5)  // expect: RSAES-PKCS1 | public-key encryption | encrypt |, RSAES-PKCS1 | public-key encryption |  |
    return a + b
}

func aes(_ message: Data, _ key: SymmetricKey) throws -> Data {  // expect:  | secret key |  |
    let cbc = try AES._CBC.encrypt(message, using: key, iv: AES._CBC.IV())  // expect: AES-CBC | block cipher | encrypt |, AES-CBC | IV |  |
    let ctr = try AES._CTR.encrypt(message, using: key, nonce: AES._CTR.Nonce())  // expect: AES-CTR | block cipher | encrypt |, AES-CTR | nonce |  |
    let siv = try AES.GCM._SIV.seal(message, using: key)  // expect: AES-GCM-SIV | AEAD | encrypt |
    var mac = try AES.CMAC(key: key)  // expect: AES-CMAC | MAC | authenticate |
    mac.update(data: message)  // expect: AES-CMAC | MAC | authenticate |
    _ = mac.finalize()  // expect: AES-CMAC | MAC | authenticate |
    return cbc + ctr + siv.combined  // expect: AES-GCM-SIV | ciphertext | serialize |
}

func derive(_ password: Data, _ salt: Data) throws -> [SymmetricKey] {  // expect:  | secret key |  |
    let a = try KDF.Insecure.PBKDF2.deriveKey(from: password, salt: salt, using: .insecureSHA1, outputByteCount: 16, unsafeUncheckedRounds: 1000)  // expect: PBKDF2-SHA-1 | password hash | derive-key |, PBKDF2-SHA-1 | password hash |  |
    let b = try KDF.Scrypt.deriveKey(from: password, salt: salt, outputByteCount: 32, rounds: 16384, blockSize: 8, parallelism: 1)  // expect: scrypt | password hash | derive-key |
    return [a, b]
}

func misc(_ message: Data, _ key: SymmetricKey) throws -> Data {  // expect:  | secret key |  |
    let blind = try _RSA.BlindSigning.PrivateKey(keySize: _RSA.Signing.KeySize.bits4096, parameters: .RSABSSA_SHA384_PSS_Randomized)  // expect: RSABSSA-4096-SHA-384 | private key |  | 128, RSA-4096 | signature |  | 128, RSABSSA-SHA-384 | signature |  |
    let voprf = P384._VOPRF.PrivateKey()  // expect: VOPRF-P-384-SHA-384 | private key |  | 192
    let stream = try Insecure.ChaCha20CTR.encrypt(message, using: key, nonce: Insecure.ChaCha20CTR.Nonce())  // expect: ChaCha20 | stream cipher | encrypt | 256, ChaCha20 | nonce |  | 256
    var sha = SHA512256()  // expect: SHA-512-256 | hash |  |
    sha.update(data: message)  // expect: SHA-512-256 | hash | hash |
    _ = sha.finalize()  // expect: SHA-512-256 | hash | hash |
    return stream + blind.publicKey.derRepresentation + voprf.publicKey.oprfRepresentation  // expect: RSABSSA-4096-SHA-384 | public key | inspect | 128, RSABSSA-4096-SHA-384 | public key | serialize | 128, VOPRF-P-384-SHA-384 | public key | inspect | 192, VOPRF-P-384-SHA-384 | public key | serialize | 192
}
func blindProtocols(_ input: Data, _ request: P256._ARCV1.CredentialRequest) throws -> Data {  // expect: ARC-P-256 | token |  | 128
    let server = P384._VOPRF.PrivateKey()  // expect: VOPRF-P-384-SHA-384 | private key |  | 192
    let client = server.publicKey  // expect: VOPRF-P-384-SHA-384 | public key | inspect | 192
    let blinded = try client.blind(input)  // expect: VOPRF-P-384-SHA-384 | OPRF | blind | 192
    let evaluation = try server.evaluate(blinded.blindedElement)  // expect: VOPRF-P-384-SHA-384 | OPRF | evaluate | 192, VOPRF-P-384-SHA-384 | token | inspect | 192
    let output = try client.finalize(blinded, using: evaluation)  // expect: VOPRF-P-384-SHA-384 | OPRF | finalize | 192
    let issuer = P256._ARCV1.PrivateKey()  // expect: ARC-P-256 | private key |  | 128
    _ = try issuer.issue(request)  // expect: ARC-P-256 | anonymous credential | issue | 128
    let signer = try _RSA.BlindSigning.PrivateKey(keySize: .bits2048)  // expect: RSABSSA-2048-SHA-384 | private key |  | 112, RSA-2048 | signature |  | 112
    let prepared = signer.publicKey.prepare(input)  // expect: RSABSSA-2048-SHA-384 | public key | inspect | 112, RSABSSA-2048-SHA-384 | signature | blind | 112
    let blinding = try signer.publicKey.blind(prepared)  // expect: RSABSSA-2048-SHA-384 | public key | inspect | 112, RSABSSA-2048-SHA-384 | signature | blind | 112
    _ = try signer.blindSignature(for: blinding.blindedMessage)  // expect: RSABSSA-2048-SHA-384 | signature | sign | 112, RSABSSA-SHA-384 | token |  |
    return output
}
