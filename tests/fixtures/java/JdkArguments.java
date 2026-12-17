import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

class JdkArguments {
    private static final String MODE = "CBC";
    private static final String DESEDE = "DESede/" + MODE + "/PKCS5Padding";

    void names(char[] pw, byte[] salt, java.security.Key k) throws Exception {  // expect:  | key |  |
        String name = "AES/GCM/NoPadding";
        name = "AES";
        Cipher.getInstance(name);  // expect: AES-ECB | block cipher |  |
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");  // expect: RSAES-OAEP-SHA-256 | public-key encryption |  |
        Cipher.getInstance("AES_256/GCM/NoPadding");  // expect: AES-256-GCM | AEAD |  | 256
        Cipher.getInstance(DESEDE);  // expect: 3DES-CBC | block cipher |  |
        Cipher.getInstance("AES/CBC");  // expect:  |  |  |
        Signature.getInstance("SHA1withRSA");  // expect: RSASSA-PKCS1-SHA-1 | signature |  |
        Mac.getInstance("HmacSHA256");  // expect: HMAC-SHA-256 | MAC |  |
        KeyGenerator.getInstance("AES").init(128);  // expect: AES | |  |, AES-128 | | configure | 128
        KeyGenerator.getInstance("HmacSHA256").generateKey();  // expect: HMAC-SHA-256 | MAC |  |, HMAC-SHA-256 | MAC | generate-key |
        SecretKeyFactory.getInstance("HmacSHA256");  // expect: HMAC-SHA-256 | MAC |  |
        KeyPairGenerator.getInstance("EC").initialize(new ECGenParameterSpec("secp256r1"));  // expect: EC | |  |, EC-P-256 | | configure | 128, EC-P-256 | domain parameters |  | 128
        new PBEKeySpec(pw, salt, 1000, 256);  // expect:  | password |  |
        KeyFactory.getInstance("RSA").getKeySpec(k, RSAPublicKeySpec.class).getModulus();  // expect: RSA | |  |, RSA | key | serialize |, RSA | public key | inspect |, RSA | public key |  |
        SecureRandom.getInstance("SHA1PRNG");  // expect: SHA1PRNG | RNG |  |
        KeyStore.getInstance("JKS");  // expect:  | key |  |
    }
}
