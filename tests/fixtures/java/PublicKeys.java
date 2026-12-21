import java.math.BigInteger;
import org.bouncycastle.crypto.bls.BLS12_381BasicScheme;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.HSSPrivateKeyParameters;
import org.bouncycastle.crypto.params.LMSPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;

class PublicKeys {
    void agreement(
        X25519PrivateKeyParameters x,  // expect: X25519 | private key | | 128
        X448PrivateKeyParameters y,  // expect: X448 | private key | | 224
        X25519PublicKeyParameters peer,  // expect: X25519 | public key | | 128
        byte[] out) {
        x.generatePublicKey();  // expect: X25519 | public key | derive-key | 128
        y.generatePublicKey();  // expect: X448 | public key | derive-key | 224
        x.generateSecret(peer, out, 0);  // expect: X25519 | key agreement | derive-key | 128
        peer.getEncoded();  // expect: X25519 | public key | serialize | 128
    }

    void signing(
        Ed25519PrivateKeyParameters ed,  // expect: Ed25519 | private key | | 128
        Ed448PrivateKeyParameters ed448,  // expect: Ed448 | private key | | 224
        LMSPrivateKeyParameters lms,  // expect: LMS | private key | |
        HSSPrivateKeyParameters hss,  // expect: LMS | private key | |
        BigInteger sk) {
        ed.generatePublicKey();  // expect: Ed25519 | public key | derive-key | 128
        ed448.generatePublicKey();  // expect: Ed448 | public key | derive-key | 224
        lms.getPublicKey();  // expect: LMS | public key | derive-key |
        hss.getPublicKey();  // expect: LMS | public key | derive-key |
        BLS12_381BasicScheme.skToPk(sk);  // expect: BLS-BLS12-381 | public key | derive-key | 112
    }

    void stored(MLKEMPrivateKeyParameters key) {  // expect: ML-KEM | private key | |
        key.getPublicKeyParameters();  // expect: ML-KEM | public key | inspect |
    }
}
