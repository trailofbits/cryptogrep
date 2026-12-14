import Foundation
import Security

func makeKey() -> SecKey? {  // expect:  | key |  |
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,  // expect:  | library |  |, RSA | key |  |
        kSecAttrKeySizeInBits as String: 1024,  // expect:  | library |  |
    ]
    var error: Unmanaged<CFError>?
    return SecKeyCreateRandomKey(attributes as CFDictionary, &error)  // expect: RSA-1024 |  | generate-key | 80
}

func makeECKey() -> SecKey? {  // expect:  | key |  |
    let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]  // expect:  | library |  |, EC | key |  |,  | library |  |
    return SecKeyCreateRandomKey(attributes as CFDictionary, nil)  // expect: EC-P-256 |  | generate-key | 128
}

func sign(_ key: SecKey, _ data: Data) -> CFData? {  // expect:  | key |  |
    SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA1, data as CFData, nil)  // expect: RSASSA-PKCS1-SHA-1 | signature | sign |, RSASSA-PKCS1-SHA-1 | signature |  |
}

func seal(_ key: SecKey, _ data: Data) -> CFData? {  // expect:  | key |  |
    SecKeyCreateEncryptedData(key, .eciesEncryptionStandardVariableIVX963SHA256AESGCM, data as CFData, nil)  // expect: ECIES-SHA-256 | public-key encryption | encrypt |, ECIES-SHA-256 | public-key encryption |  |, AES-GCM | AEAD |  |
}

func agree(_ mine: SecKey, _ theirs: SecKey) -> CFData? {  // expect:  | key |  |,  | key |  |
    SecKeyCopyKeyExchangeResult(mine, .ecdhKeyExchangeStandardX963SHA256, theirs, [:] as CFDictionary, nil)  // expect: ECDH | key agreement | derive-key |, ANSI-KDF-SHA-256 | KDF | derive-key |, ECDH | key agreement |  |, ANSI-KDF-SHA-256 | KDF |  |
}

func store(_ password: Data) -> OSStatus {
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccessible as String: kSecAttrAccessibleAlways, kSecValueData as String: password]  // expect:  | library |  |,  | credential |  |,  | library |  |,  | library |  |,  | library |  |
    return SecItemAdd(query as CFDictionary, nil)  // expect:  | credential |  |
}

func random() {
    var bytes = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)  // expect: OS-RNG | RNG | generate-random |,  | library |  |
}

// SecKeyRawSign takes the scheme from the key: ECDSA for an EC key, RSASSA-PKCS1 for an RSA key, either for an unknown one.
func rawSign(_ digest: [UInt8], _ unknown: SecKey) {  // expect:  | key |  |
    let ec = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256] as CFDictionary, nil)!  // expect: EC-P-256 |  | generate-key | 128,  | library |  |, EC | key |  |,  | library |  |
    let rsa = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil)!  // expect: RSA-2048 |  | generate-key | 112,  | library |  |, RSA | key |  |,  | library |  |
    var signature = [UInt8](repeating: 0, count: 512)
    var length = signature.count
    _ = SecKeyRawSign(ec, .PKCS1SHA256, digest, digest.count, &signature, &length)  // expect: ECDSA-P-256-SHA-256 | signature | sign | 128, ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature |  |
    _ = SecKeyRawSign(rsa, .PKCS1SHA256, digest, digest.count, &signature, &length)  // expect: RSASSA-PKCS1-2048-SHA-256 | signature | sign | 112, ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature |  |
    _ = SecKeyRawVerify(unknown, .PKCS1SHA256, digest, digest.count, signature, length)  // expect: ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature | verify |, ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature |  |
}
