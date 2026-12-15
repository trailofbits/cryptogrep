import android.hardware.biometrics.BiometricPrompt;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

class Android {
    private static final String TRANSFORMATION = KeyProperties.KEY_ALGORITHM_AES + "/" + KeyProperties.BLOCK_MODE_CBC  // expect: AES |  |  |,  | block cipher |  |
            + "/" + KeyProperties.ENCRYPTION_PADDING_PKCS7;  // expect:  | block cipher |  |

    void generate(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");  // expect:  | key |  |,  | key storage |  |
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");  // expect:  |  |  |, AES |  |  |, AES |  |  |
        g.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)  // expect: AES |  | configure |,  | key storage | configure |,  | AEAD | configure |,  |  | configure |,  |  | configure |,  | key storage | configure |,  | library |  |,  | library |  |
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)  // expect:  | AEAD |  |
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)  // expect:  |  |  |
                .setKeySize(256)
                .build());
        Cipher c = Cipher.getInstance(TRANSFORMATION);  // expect:  |  |  |, AES-CBC | block cipher |  |
        new BiometricPrompt.CryptoObject(c);  // expect: AES-CBC | block cipher |  |
    }

    void sign(String alias) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");  // expect:  |  |  |, EC |  |  |, EC |  |  |
        kpg.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)  // expect: EC |  | configure |,  | key storage | configure |,  |  | configure |,  |  | configure |,  |  | configure |,  | key storage | configure |,  | key storage | configure |,  | library |  |
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))  // expect: EC-P-256 | domain parameters |  | 128
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)  // expect: SHA-256 | hash |  |, SHA-512 | hash |  |
                .setUserAuthenticationRequired(true)
                .build());
        kpg.generateKeyPair();  // expect: EC |  | generate-key |
    }

    void mac() throws Exception {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").generateKey();  // expect: HMAC-SHA-256 | MAC | generate-key |, HMAC-SHA-256 | MAC |  |, HMAC-SHA-256 | MAC |  |
    }

    void legacy() throws Exception {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_3DES);  // expect: 3DES | block cipher |  |, 3DES |  |  |
        new KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_MD5);  // expect:  |  | configure |,  | key storage | configure |,  | library |  |, MD5 | hash |  |
        Cipher.getInstance("RSA/ECB/" + KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1);  // expect: RSAES-PKCS1 | public-key encryption |  |, RSAES-PKCS1 | public-key encryption |  |
    }

    private static final String ALG = KeyProperties.KEY_ALGORITHM_AES;  // expect: AES |  |  |
    private static final String GCM = ALG + "/GCM/NoPadding";

    void copied() throws Exception {
        Cipher.getInstance(ALG + "/" + KeyProperties.BLOCK_MODE_ECB + "/PKCS5Padding");  // expect: AES-ECB | block cipher |  |,  | block cipher |  |
        Cipher.getInstance(GCM);  // expect: AES-GCM | AEAD |  |
        Cipher.getInstance(ALG);  // expect: AES |  |  |
        Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + '/' + KeyProperties.BLOCK_MODE_ECB + '/' + "PKCS5Padding");  // expect: AES-ECB | block cipher |  |, AES |  |  |,  | block cipher |  |
    }

    void digests() throws Exception {
        new KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_SIGN).setDigests(new String[] {KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_MD5});  // expect:  |  | configure |,  |  | configure |,  | key storage | configure |,  | library |  |, SHA-256 | hash |  |, MD5 | hash |  |
    }

    void factory() throws Exception {
        javax.crypto.SecretKeyFactory.getInstance("AES", "AndroidKeyStore");  // expect: AES |  |  |
    }

    void aesKey() throws Exception {
        KeyGenerator k = KeyGenerator.getInstance("AES");  // expect:  |  |  |, AES |  |  |
        k.init(256);  // expect: AES-256 |  | configure | 256
        k.generateKey();  // expect: AES |  | generate-key |
    }

    void settings(android.security.keystore.KeyInfo info) throws Exception {  // expect:  | key storage | inspect |
        new android.security.keystore.KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).build();  // expect:  | AEAD |  |,  | AEAD | configure |,  | key storage | configure |,  | key storage | configure |,  | library |  |
        new KeyGenParameterSpec.Builder("r", KeyProperties.PURPOSE_SIGN).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS);  // expect:  | key storage | configure |,  | library |  |,  | signature | configure |, RSASSA-PSS | signature |  |
        new KeyGenParameterSpec.Builder("o", KeyProperties.PURPOSE_DECRYPT).setMgf1Digests(KeyProperties.DIGEST_SHA1);  // expect:  | key storage | configure |,  | library |  |, RSAES-OAEP-SHA-1 | public-key encryption | configure |, SHA-1 | hash |  |
        android.security.keystore.KeyStoreManager manager = null;  // expect:  | key storage |  |
        manager.getGrantedKeyFromId(1L);  // expect:  | key |  |
        android.hardware.fingerprint.FingerprintManager.CryptoObject object = null;  // expect:  |  |  |
        object.getMac();  // expect:  | MAC |  |
        android.net.http.SslCertificate.restoreState(null);  // expect:  | certificate | parse |
        android.security.NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted();  // expect: TLS | protocol | inspect |, TLS | protocol | inspect |
        android.webkit.ClientCertRequest request = null;  // expect: TLS | protocol |  |
        request.proceed(null, null);  // expect: TLS | protocol |  |
    }
}
