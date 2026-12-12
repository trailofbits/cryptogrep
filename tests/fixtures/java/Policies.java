import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;
import org.bouncycastle.crypto.prng.X931SecureRandomBuilder;
import org.bouncycastle.crypto.prng.drbg.DualECSP800DRBG;

class Policies {
    void f(String name) throws Exception {
        MessageDigest.getInstance("MD5");  // expect: MD5 | hash |  |
        SSLContext.getInstance("TLSv1");  // expect: TLS 1.0 | protocol |  |
        Cipher.getInstance("RSA");  // expect: RSAES-PKCS1 | public-key encryption |  |
        Cipher.getInstance("DESede/CBC/PKCS5Padding");  // expect: 3DES-CBC | block cipher |  |
        Cipher.getInstance(name);  // expect:  |  |  |
        Cipher.getInstance("AES/GCM/NoPadding");  // expect: AES-GCM | AEAD |  |
        Cipher.getInstance("AES");  // expect: AES-ECB | block cipher |  |
        SSLContext.getInstance("SSL");  // expect: TLS | protocol |  |
    }

    void rng() {
        new DualECSP800DRBG(null, 128, null, null, null);  // expect: Dual_EC_DRBG | RNG |  |
        new X931SecureRandomBuilder();  // expect: ANSI-X9.31-RNG | RNG | configure |
    }
}
