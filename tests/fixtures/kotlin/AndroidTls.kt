import android.content.Context
import android.net.SSLCertificateSocketFactory
import android.net.http.SslError
import android.net.http.X509TrustManagerExtensions
import android.security.KeyChain
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

class AndroidTls : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {  // expect: TLS | protocol | validate |,  | certificate | validate |
        handler.proceed()  // expect: TLS | protocol | validate |
    }

    fun sockets(tm: X509TrustManager, chain: Array<X509Certificate>, host: String) {  // expect: TLS | protocol | validate |,  | certificate |  |
        SSLCertificateSocketFactory.getInsecure(0, null)  // expect: TLS | protocol | configure |
        X509TrustManagerExtensions(tm).checkServerTrusted(chain, "RSA", host)  // expect: TLS | protocol | configure |, TLS | protocol | validate |
    }

    fun key(ctx: Context, alias: String): PrivateKey? = KeyChain.getPrivateKey(ctx, alias)  // expect:  | private key |  |,  | private key |  |
}
