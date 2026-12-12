import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

class Jdk {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    byte[] encrypt(byte[] key, byte[] iv, byte[] data) throws Exception {
        var c = Cipher.getInstance(TRANSFORMATION);  // expect: AES-GCM | AEAD |  |
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));  // expect: AES-GCM | AEAD | encrypt |,  | library |  |, AES | secret key |  |,  | nonce |  |
        return c.doFinal(data);  // expect: AES-GCM | AEAD |  |
    }

    byte[] legacy(byte[] key, byte[] data) throws Exception {
        var ecb = Cipher.getInstance("AES");  // expect: AES-ECB | block cipher |  |
        ecb.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));  // expect: AES-ECB | block cipher | decrypt |,  | library |  |, AES | secret key |  |
        MessageDigest.getInstance("md5").digest(data);  // expect: MD5 | hash | hash |, MD5 | hash |  |
        return java.security.MessageDigest.getInstance("SHA-256").digest(ecb.doFinal(data));  // expect: SHA-256 | hash | hash |, SHA-256 | hash |  |, AES-ECB | block cipher |  |
    }

    KeyPair keys() throws Exception {  // expect:  | key pair |  |
        var g = KeyPairGenerator.getInstance("RSA");  // expect: RSA | KEM or public-key encryption or signature |  |
        g.initialize(1024);  // expect: RSA-1024 | KEM or public-key encryption or signature | configure | 80
        return g.generateKeyPair();  // expect: RSA | KEM or public-key encryption or signature | generate-key |
    }
}
