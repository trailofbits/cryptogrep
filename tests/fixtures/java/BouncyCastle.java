import java.security.Security;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

class BouncyCastle {
    void provider() {
        Security.addProvider(new BouncyCastleProvider());  // expect:  | library |  |,  | library |  |
    }

    byte[] mac(byte[] key, byte[] data) {
        var mac = new HMac(new SHA256Digest());  // expect: HMAC-SHA-256 | MAC |  |, SHA-256 | hash |  |
        mac.init(new KeyParameter(key));  // expect: HMAC-SHA-256 | MAC | configure |,  | secret key |  |
        byte[] out = new byte[mac.getMacSize()];  // expect: HMAC-SHA-256 | MAC | inspect |
        mac.doFinal(out, 0);  // expect: HMAC-SHA-256 | MAC | authenticate |
        return out;
    }

    GCMModeCipher gcm() {  // expect:  | AEAD |  |
        return GCMBlockCipher.newInstance(AESEngine.newInstance());  // expect: AES-GCM | AEAD |  |, AES | block cipher |  |
    }

    ECDSASigner signer() {  // expect: ECDSA | signature |  |
        return new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));  // expect: ECDSA | signature |  |,  | nonce |  |, SHA-256 | hash |  |
    }

    void lms() {
        var tree = LMSigParameters.lms_sha256_n24_h5;  // expect: LMS-SHA-256-192 | signature |  |
        var ots = LMOtsParameters.sha256_n24_w8;  // expect: LMS-SHA-256-192 | signature |  |
        var full = LMSigParameters.lms_sha256_n32_h5;  // expect: LMS-SHA-256 | signature |  |
    }

    byte[] fixed(byte[] seed) {
        var random = new FixedSecureRandom(seed);  // expect: fixed-output RNG | RNG |  |
        byte[] out = new byte[16];
        random.nextBytes(out);  // expect: fixed-output RNG | RNG | generate-random |
        return out;
    }

    void aeadModes() throws Exception {
        javax.crypto.Cipher.getInstance("Twofish/GCM/NoPadding", "BC");  // expect: Twofish-GCM | AEAD |  |
        javax.crypto.Cipher.getInstance("Serpent/CCM/NoPadding", "BC");  // expect: Serpent-CCM | AEAD |  |
        javax.crypto.Cipher.getInstance("CAST6/EAX/NoPadding", "BC");  // expect: CAST6-EAX | AEAD |  |
        javax.crypto.Cipher.getInstance("RC6/OCB/NoPadding", "BC");  // expect: RC6-OCB | AEAD |  |
        javax.crypto.Cipher.getInstance("Twofish/CBC/PKCS5Padding", "BC");  // expect: Twofish-CBC | block cipher |  |
    }

    void argon2(int type) {
        new org.bouncycastle.crypto.params.Argon2Parameters.Builder(type).withIterations(3);  // expect: Argon2d or Argon2i or Argon2id | password hash |  |, Argon2d or Argon2i or Argon2id | password hash | configure |
        new org.bouncycastle.crypto.params.Argon2Parameters.Builder(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_id).withIterations(3);  // expect: Argon2id | password hash |  |, Argon2id | password hash | configure |, Argon2id | password hash |  |
    }
}
