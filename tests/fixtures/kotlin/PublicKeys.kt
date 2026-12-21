import org.bouncycastle.crypto.params.X25519PrivateKeyParameters

fun publicKey(key: X25519PrivateKeyParameters) {  // expect: X25519 | private key | | 128
    key.generatePublicKey()  // expect: X25519 | public key | derive-key | 128
}
