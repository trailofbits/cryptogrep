#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

@interface Legacy : NSObject
@end

@implementation Legacy
- (NSData *)sha1:(NSData *)data {
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];  // expect:  | library |  |
    CC_SHA1(data.bytes, (CC_LONG)data.length, digest);  // expect: SHA-1 | hash | hash |
    return [NSData dataWithBytes:digest length:sizeof(digest)];
}

- (NSData *)encrypt:(NSData *)data key:(NSData *)key {
    size_t moved = 0;
    NSMutableData *out = [NSMutableData dataWithLength:data.length + kCCBlockSize3DES];  // expect:  | library |  |
    CCCrypt(kCCEncrypt, kCCAlgorithm3DES, kCCOptionPKCS7Padding | kCCOptionECBMode,  // expect: 3DES-3KEY-ECB | block cipher | encrypt | 112,  | library |  |, 3DES-3KEY | block cipher |  | 112,  | library |  |,  | library |  |
            key.bytes, kCCKeySize3DES, NULL, data.bytes, data.length,  // expect:  | library |  |
            out.mutableBytes, out.length, &moved);
    return out;
}

- (SecKeyRef)makeKey {  // expect:  | key |  |
    NSDictionary *attributes = @{
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA,  // expect:  | library |  |, RSA | key |  |
        (id)kSecAttrKeySizeInBits: @1024,  // expect:  | library |  |
    };
    return SecKeyCreateRandomKey((__bridge CFDictionaryRef)attributes, NULL);  // expect:  |  | generate-key |
}

// The key's algorithm is not known here, so the padding leaves ECDSA or RSASSA-PKCS1.
- (OSStatus)sign:(SecKeyRef)key digest:(const uint8_t *)digest into:(uint8_t *)out length:(size_t *)length {  // expect:  | key |  |
    return SecKeyRawSign(key, kSecPaddingPKCS1SHA256, digest, 32, out, length);  // expect: ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature | sign |, ECDSA-SHA-256 or RSASSA-PKCS1-SHA-256 | signature |  |
}

- (void)random:(uint8_t *)bytes {
    SecRandomCopyBytes(kSecRandomDefault, 16, bytes);  // expect: OS-RNG | RNG | generate-random |,  | library |  |
}
@end
