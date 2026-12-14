import java.security.Security
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.GCMModeCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider

class BouncyCastle {
    fun provider() {
        Security.addProvider(BouncyCastleProvider())  // expect:  | library |  |,  | library |  |
    }

    fun mac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())  // expect: HMAC-SHA-256 | MAC |  |, SHA-256 | hash |  |
        mac.init(KeyParameter(key))  // expect: HMAC-SHA-256 | MAC | configure |,  | secret key |  |
        val out = ByteArray(mac.macSize)  // expect: HMAC-SHA-256 | MAC | inspect |
        mac.doFinal(out, 0)  // expect: HMAC-SHA-256 | MAC | authenticate |
        return out
    }

    fun gcm(): GCMModeCipher = GCMBlockCipher.newInstance(AESEngine.newInstance())  // expect:  | AEAD |  |, AES-GCM | AEAD |  |, AES | block cipher |  |
}
