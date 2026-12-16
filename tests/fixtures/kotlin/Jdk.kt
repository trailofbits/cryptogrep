import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class Jdk {
    fun encrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val c = Cipher.getInstance(TRANSFORMATION)  // expect: AES-GCM | AEAD |  |
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))  // expect: AES-GCM | AEAD | encrypt |,  | library |  |, AES | secret key |  |,  | nonce |  |
        return c.doFinal(data)  // expect: AES-GCM | AEAD |  |
    }

    fun legacy(key: ByteArray, data: ByteArray): ByteArray {
        val ecb = Cipher.getInstance("AES")  // expect: AES-ECB | block cipher |  |
        ecb.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))  // expect: AES-ECB | block cipher | decrypt |,  | library |  |, AES | secret key |  |
        MessageDigest.getInstance("md5").digest(data)  // expect: MD5 | hash | hash |, MD5 | hash |  |
        return java.security.MessageDigest.getInstance("SHA-256").digest(ecb.doFinal(data))  // expect: SHA-256 | hash | hash |, SHA-256 | hash |  |, AES-ECB | block cipher |  |
    }

    fun keys(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()  // expect:  | key pair |  |, RSA |  | generate-key |, RSA |  |  |, RSA-1024 |  | configure | 80

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
