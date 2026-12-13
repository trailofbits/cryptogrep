import Foundation
import Network
import Security

func options(_ o: sec_protocol_options_t) {  // expect: TLS | protocol |  |
    sec_protocol_options_set_min_tls_protocol_version(o, .TLSv10)  // expect: TLS 1.0 | protocol | configure |, TLS 1.0 | protocol |  |
    sec_protocol_options_set_max_tls_protocol_version(o, .TLSv13)  // expect: TLS 1.3 | protocol | configure |, TLS 1.3 | protocol |  |
    sec_protocol_options_append_tls_ciphersuite(o, .RSA_WITH_3DES_EDE_CBC_SHA)  // expect: TLS | protocol | configure |, RSAES-PKCS1 | public-key encryption |  |, 3DES-3KEY-CBC | block cipher |  | 112, HMAC-SHA-1 | MAC |  |
}

func legacy() -> SSLContext? {  // expect: TLS | protocol |  |
    let ctx = SSLCreateContext(nil, .clientSide, .datagramType)  // expect: DTLS | protocol | configure |,  | library |  |,  | library |  |
    SSLSetProtocolVersionMin(ctx!, .tlsProtocol1)  // expect: TLS 1.0 | protocol | configure |, TLS 1.0 | protocol |  |
    SSLSetSessionConfig(ctx!, kSSLSessionConfig_RC4_fallback)  // expect: TLS | protocol | configure |, TLS 1.0 | protocol |  |, RC4 | stream cipher |  |, 3DES-3KEY-CBC | block cipher |  | 112
    var suites = [SSLCipherSuite(TLS_RSA_WITH_RC4_128_SHA)]  // expect: RSAES-PKCS1 | public-key encryption |  |, RC4 | stream cipher |  |, HMAC-SHA-1 | MAC |  |
    SSLSetEnabledCiphers(ctx!, &suites, suites.count)  // expect: TLS | protocol | configure |
    return ctx
}

func check(_ der: Data, host: String) -> Bool {
    guard let cert = SecCertificateCreateWithData(nil, der as CFData) else { return false }  // expect:  | certificate | parse |
    let policy = SecPolicyCreateSSL(true, host as CFString)  // expect: TLS | protocol | validate |
    var trust: SecTrust?  // expect:  | certificate |  |
    SecTrustCreateWithCertificates(cert, policy, &trust)  // expect:  | certificate | configure |
    return SecTrustEvaluateWithError(trust!, nil)  // expect:  | certificate | validate |
}
