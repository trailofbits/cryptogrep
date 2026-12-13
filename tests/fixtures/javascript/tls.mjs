import tls from "node:tls";

tls.DEFAULT_MIN_VERSION = "TLSv1";  // expect: TLS 1.0 | protocol | configure |
const socket = tls.connect({ host: "example.com", port: 443, minVersion: "TLSv1.1", rejectUnauthorized: false });  // expect: TLS | protocol |  |, TLS 1.1 | protocol | configure |, TLS | protocol | validate |
socket.getCipher();  // expect: TLS | protocol | inspect |
