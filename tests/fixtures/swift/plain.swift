// Code that names nothing of a library: no line here has a finding.
import CryptoKit
import Foundation

// A project function with a library function's name.
func sha256(_ data: Data) -> Data {
    return data
}

struct AES {
    static func seal(_ data: Data) -> Data { data }
}

func run(hasher: Hasher, data: Data) {
    // An unknown receiver's method with a library method's name.
    var h = hasher
    h.update(data: data)
    // A project type with a library type's name.
    _ = AES.seal(data)
    _ = sha256(data)
}

func legacy(_ bytes: [UInt8]) {
    // CommonCrypto is not imported, so CC_MD5 is not CommonCrypto's.
    var digest = [UInt8](repeating: 0, count: 16)
    CC_MD5(bytes, 16, &digest)
}
