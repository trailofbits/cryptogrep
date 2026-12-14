import org.spongycastle.crypto.digests.SHA256Digest
import org.spongycastle.crypto.engines.AESEngine
import org.spongycastle.jce.provider.BouncyCastleProvider

fun spongyCastle() {
    SHA256Digest()  // expect: SHA-256 | hash |  |
    AESEngine.newInstance()  // expect: AES | block cipher |  |
    java.security.Security.addProvider(BouncyCastleProvider())  // expect:  | library |  |,  | library |  |
}
