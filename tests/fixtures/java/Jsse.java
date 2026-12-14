import java.io.InputStream;
import java.net.Socket;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

class Jsse {
    static class TrustAll implements X509TrustManager {  // expect: TLS | protocol | validate |
        public void checkClientTrusted(X509Certificate[] chain, String type) {}  // expect:  | certificate |  |

        public void checkServerTrusted(X509Certificate[] chain, String type) {}  // expect:  | certificate |  |

        public X509Certificate[] getAcceptedIssuers() {  // expect:  | certificate |  |
            return new X509Certificate[0];  // expect:  | certificate |  |
        }
    }

    Socket connect(InputStream in) throws Exception {
        var old = SSLContext.getInstance("TLSv1");  // expect: TLS 1.0 | protocol |  |
        var ctx = SSLContext.getInstance("TLS");  // expect: TLS | protocol |  |
        ctx.init(null, new TrustManager[] {new TrustAll()}, null);  // expect: TLS | protocol | configure |, TLS | protocol | validate |
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);  // expect: TLS | protocol | configure |
        HostnameVerifier anything = new HostnameVerifier() {  // expect: TLS | protocol | validate |, TLS | protocol | validate |
            public boolean verify(String host, SSLSession session) {  // expect: TLS | protocol | inspect |
                return true;
            }
        };
        var cert = CertificateFactory.getInstance("X.509").generateCertificate(in);  // expect:  | certificate | parse |,  | certificate |  |
        SSLSocketFactory sf = ctx.getSocketFactory();  // expect: TLS | protocol | configure |, TLS | protocol | configure |
        return sf.createSocket("example.com", 443);  // expect: TLS | protocol |  |
    }
}
