import CommonCrypto
import Foundation

func encryptAES(key: [UInt8], iv: [UInt8], data: [UInt8], out: inout [UInt8]) -> CCCryptorStatus {
    var moved = 0
    return CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), key, kCCKeySizeAES256, iv, data, data.count, &out, out.count, &moved)  // expect: AES-256 | block cipher | encrypt | 256,  | library |  |, AES | block cipher |  |,  | library |  |,  | library |  |
}

func decryptDES(key: [UInt8], data: [UInt8], out: inout [UInt8]) -> CCCryptorStatus {
    var moved = 0
    return CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode), key, kCCKeySizeDES, nil, data, data.count, &out, out.count, &moved)  // expect: DES-ECB | block cipher | decrypt | 56,  | library |  |, DES | block cipher |  | 56,  | library |  |,  | library |  |,  | library |  |
}

func streamCTR(key: [UInt8], iv: [UInt8], data: [UInt8], out: inout [UInt8]) {
    var cryptor: CCCryptorRef?
    CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding), iv, key, 16, nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptor)  // expect: AES-128-CTR | block cipher | encrypt | 128,  | library |  |,  | library |  |, AES | block cipher |  |,  | library |  |,  | library |  |
    var moved = 0
    CCCryptorUpdate(cryptor, data, data.count, &out, out.count, &moved)  // expect:  |  |  |
    CCCryptorRelease(cryptor)  // expect:  | library |  |
}

func digests(_ data: [UInt8]) -> [UInt8] {
    var md5 = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))  // expect:  | library |  |
    CC_MD5(data, CC_LONG(data.count), &md5)  // expect: MD5 | hash | hash |
    var ctx = CC_SHA1_CTX()  // expect: SHA-1 | hash |  |
    CC_SHA1_Init(&ctx)  // expect: SHA-1 | hash | hash |
    return md5
}

func macAndKeys(key: [UInt8], password: String, salt: [UInt8], data: [UInt8]) {
    var mac = [UInt8](repeating: 0, count: 32)
    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count, data, data.count, &mac)  // expect: HMAC-SHA-256 | MAC | authenticate |, HMAC-SHA-256 | MAC |  |
    var derived = [UInt8](repeating: 0, count: 32)
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count, salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1000, &derived, derived.count)  // expect: PBKDF2-SHA-1 | password hash | derive-key |, PBKDF2 | password hash |  |, HMAC-SHA-1 | MAC |  |
    var random = [UInt8](repeating: 0, count: 16)
    CCRandomGenerateBytes(&random, random.count)  // expect: OS-RNG | RNG | generate-random |
    var wrapped = [UInt8](repeating: 0, count: 40)
    var wrappedLength = wrapped.count
    CCSymmetricKeyWrap(CCWrappingAlgorithm(kCCWRAPAES), CCrfc3394_iv, CCrfc3394_ivLen, key, kCCKeySizeAES128, derived, derived.count, &wrapped, &wrappedLength)  // expect: AES-128-KW | key wrap | wrap-key | 128, AES-KW | key wrap |  |, AES-KW | IV |  |,  | library |  |,  | library |  |
}
