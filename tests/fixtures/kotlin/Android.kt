import android.hardware.biometrics.BiometricPrompt
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

private const val TRANSFORMATION = KeyProperties.KEY_ALGORITHM_AES + "/" +  // expect: AES |  |  |
    KeyProperties.BLOCK_MODE_CBC + "/" + KeyProperties.ENCRYPTION_PADDING_PKCS7  // expect:  | block cipher |  |,  | block cipher |  |

private const val ALG = KeyProperties.KEY_ALGORITHM_AES  // expect: AES |  |  |
private const val GCM = "$ALG/GCM/NoPadding"

class Android {
    fun generate(alias: String) {
        val ks: KeyStore = KeyStore.getInstance("AndroidKeyStore")  // expect:  | key |  |,  | key storage |  |
        val g: KeyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")  // expect:  |  |  |, AES |  |  |, AES |  |  |
        g.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).apply {  // expect: AES |  | configure |,  | key storage | configure |,  | key storage | configure |,  | library |  |,  | library |  |
            setBlockModes(KeyProperties.BLOCK_MODE_GCM)  // expect:  | AEAD | configure |,  | AEAD |  |
            setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)  // expect:  |  | configure |,  |  |  |
            setKeySize(256)  // expect:  |  | configure |
        }.build())
        val c: Cipher = Cipher.getInstance(TRANSFORMATION)  // expect:  |  |  |, AES-CBC | block cipher |  |
        BiometricPrompt.CryptoObject(c)  // expect: AES-CBC | block cipher |  |
    }

    fun sign(alias: String) {
        val kpg: KeyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")  // expect:  |  |  |, EC |  |  |, EC |  |  |
        kpg.initialize(  // expect: EC |  | configure |
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)  // expect:  | key storage | configure |,  | key storage | configure |,  |  | configure |,  |  | configure |,  |  | configure |,  | key storage | configure |,  | library |  |
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))  // expect: EC-P-256 | domain parameters |  | 128
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)  // expect: SHA-256 | hash |  |, SHA-512 | hash |  |
                .setUserAuthenticationRequired(true)
                .build()
        )
        kpg.generateKeyPair()  // expect: EC |  | generate-key |
    }

    fun mac() {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").generateKey()  // expect: HMAC-SHA-256 | MAC | generate-key |, HMAC-SHA-256 | MAC |  |, HMAC-SHA-256 | MAC |  |
    }

    fun legacy() {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_3DES)  // expect: 3DES | block cipher |  |, 3DES |  |  |
        KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_MD5)  // expect:  | key storage | configure |,  |  | configure |,  | library |  |, MD5 | hash |  |
        Cipher.getInstance("RSA/ECB/" + KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)  // expect: RSAES-PKCS1 | public-key encryption |  |, RSAES-PKCS1 | public-key encryption |  |
    }

    fun copied() {
        Cipher.getInstance(ALG + "/" + KeyProperties.BLOCK_MODE_ECB + "/PKCS5Padding")  // expect: AES-ECB | block cipher |  |,  | block cipher |  |
        Cipher.getInstance(GCM)  // expect: AES-GCM | AEAD |  |
        Cipher.getInstance(ALG)  // expect: AES |  |  |
        Cipher.getInstance("${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_ECB}/PKCS5Padding")  // expect: AES-ECB | block cipher |  |, AES |  |  |,  | block cipher |  |
    }

    fun digests() {
        KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_MD5)  // expect:  | key storage | configure |,  |  | configure |,  |  | configure |,  | library |  |, SHA-256 | hash |  |, MD5 | hash |  |
    }

    fun factory() {
        javax.crypto.SecretKeyFactory.getInstance("AES", "AndroidKeyStore")  // expect: AES |  |  |
    }

    fun aesKey() {
        val k: KeyGenerator = KeyGenerator.getInstance("AES")  // expect:  |  |  |, AES |  |  |
        k.init(256)  // expect: AES-256 |  | configure | 256
        k.generateKey()  // expect: AES |  | generate-key |
    }

    fun settings(info: android.security.keystore.KeyInfo) {  // expect:  | key storage | inspect |
        android.security.keystore.KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).build()  // expect:  | key storage | configure |,  | key storage | configure |,  | AEAD | configure |,  | library |  |,  | AEAD |  |
        KeyGenParameterSpec.Builder("r", KeyProperties.PURPOSE_SIGN).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS)  // expect:  | key storage | configure |,  | signature | configure |,  | library |  |, RSASSA-PSS | signature |  |
        KeyGenParameterSpec.Builder("o", KeyProperties.PURPOSE_DECRYPT).setMgf1Digests(KeyProperties.DIGEST_SHA1)  // expect:  | key storage | configure |, RSAES-OAEP-SHA-1 | public-key encryption | configure |,  | library |  |, SHA-1 | hash |  |
        val manager: android.security.keystore.KeyStoreManager? = null  // expect:  | key storage |  |
        manager!!.getGrantedKeyFromId(1L)  // expect:  | key |  |
        val obj: android.hardware.fingerprint.FingerprintManager.CryptoObject? = null  // expect:  |  |  |
        obj?.mac  // expect:  | MAC |  |
        android.net.http.SslCertificate.restoreState(null)  // expect:  | certificate | parse |
        android.security.NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted  // expect: TLS | protocol | inspect |, TLS | protocol | inspect |
        val request: android.webkit.ClientCertRequest? = null  // expect: TLS | protocol |  |
        request?.proceed(null, null)  // expect: TLS | protocol |  |
    }
}
