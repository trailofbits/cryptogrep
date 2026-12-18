import java.io.Reader;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

class Pkix {
    Object certificate(PrivateKey key, X500Name name, Date from, Date to,  // expect:  | private key |  |
            org.bouncycastle.asn1.x509.SubjectPublicKeyInfo info) throws Exception {
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(key);  // expect: RSASSA-PKCS1-SHA-256 | signature | configure |, RSASSA-PKCS1-SHA-256 | signature |  |
        var builder = new X509v3CertificateBuilder(name, BigInteger.ONE, from, to, name, info);  // expect:  | library |  |
        X509CertificateHolder holder = builder.build(signer);  // expect:  | certificate |  |, RSASSA-PKCS1-SHA-256 | certificate | sign |
        return new JcaX509CertificateConverter().getCertificate(holder);  // expect:  | certificate | parse |,  | library |  |
    }

    KeyPair load(Reader reader) throws Exception {  // expect:  | key pair |  |
        var pem = (PEMKeyPair) new PEMParser(reader).readObject();  // expect:  | key pair |  |,  |  | parse |,  |  |  |
        return new JcaPEMKeyConverter().getKeyPair(pem);  // expect:  | key pair | parse |,  | library |  |
    }
}
