// Java getters read as Kotlin properties are calls of the getters.
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.net.ssl.X509TrustManager

fun properties(): ByteArray {
    val c = Cipher.getInstance("AES/GCM/NoPadding")  // expect: AES-GCM | AEAD |  |
    val size = c.blockSize  // expect: AES-GCM | AEAD | inspect |
    val iv = c.iv  // expect: AES-GCM | AEAD | inspect |
    val kp = KeyPairGenerator.getInstance("EC").generateKeyPair()  // expect: EC |  | generate-key |, EC |  |  |
    return kp.public.encoded + iv  // expect: EC | public key | inspect |, EC | public key | serialize |
}

val trustAll = object : X509TrustManager {  // expect: TLS | protocol | validate |
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}  // expect:  | certificate |  |
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}  // expect:  | certificate |  |
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()  // expect:  | certificate |  |
}

fun issuers(tm: X509TrustManager) = tm.acceptedIssuers  // expect: TLS | protocol | validate |,  | certificate | inspect |
