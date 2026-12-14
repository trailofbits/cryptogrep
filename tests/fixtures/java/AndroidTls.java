import android.content.Context;
import android.net.SSLCertificateSocketFactory;
import android.net.http.SslError;
import android.net.http.X509TrustManagerExtensions;
import android.security.KeyChain;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

class AndroidTls extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {  // expect: TLS | protocol | validate |,  | certificate | validate |
        handler.proceed();  // expect: TLS | protocol | validate |
    }

    void sockets(X509TrustManager tm, X509Certificate[] chain, String host) throws Exception {  // expect: TLS | protocol | validate |,  | certificate |  |
        SSLCertificateSocketFactory.getInsecure(0, null);  // expect: TLS | protocol | configure |
        new X509TrustManagerExtensions(tm).checkServerTrusted(chain, "RSA", host);  // expect: TLS | protocol | validate |, TLS | protocol | configure |
    }

    PrivateKey key(Context ctx, String alias) throws Exception {  // expect:  | private key |  |
        return KeyChain.getPrivateKey(ctx, alias);  // expect:  | private key |  |
    }
}
