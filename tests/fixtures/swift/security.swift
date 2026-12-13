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
    SecKeyCopyKeyExchangeResult(mine, .ecdhKeyExchangeStandardX963SHA256, theirs, [:] as CFDictionary, nil)  // expect: ECDH-SHA-256 | key agreement | derive-key |, ECDH-SHA-256 | key agreement |  |
}

func store(_ password: Data) -> OSStatus {
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccessible as String: kSecAttrAccessibleAlways, kSecValueData as String: password]  // expect:  | library |  |,  | credential |  |,  | library |  |,  | library |  |,  | library |  |
    return SecItemAdd(query as CFDictionary, nil)  // expect:  | credential |  |
}

func random() {
    var bytes = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)  // expect: OS-RNG | RNG | generate-random |,  | library |  |
}
