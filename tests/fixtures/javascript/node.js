const crypto = require("crypto");
const { createHash } = require("node:crypto");

function digest(data) {
    return createHash("md5").update(data).digest("hex");  // expect: MD5 | hash | hash |, MD5 | hash | hash |, MD5 | hash |  |
}

function seal(key, iv, data) {
    const c = crypto.createCipheriv("aes-256-gcm", key, iv);  // expect: AES-256-GCM | AEAD |  | 256
    const out = Buffer.concat([c.update(data), c.final()]);  // expect: AES-256-GCM | AEAD | encrypt | 256, AES-256-GCM | AEAD | encrypt | 256
    return [out, c.getAuthTag()];  // expect: AES-256-GCM | AEAD | encrypt | 256
}

const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });  // expect: RSA-1024 |  | generate-key | 80
crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, data);  // expect: RSAES-PKCS1 | public-key encryption | encrypt |,  | library |  |

function streamed(data, key) {
    const h = crypto.createHash("sha256");  // expect: SHA-256 | hash |  |
    h.write(data);  // expect: SHA-256 | hash | hash |
    h.end();  // expect: SHA-256 | hash | hash |
    const s = crypto.createSign("RSA-SHA256");  // expect:  | signature | configure |
    s.write(data);  // expect:  | signature | sign |
    s.end();  // expect:  | signature | sign |
    return s.sign(key);  // expect:  | signature | sign |
}

const dh = crypto.getDiffieHellman("modp14");  // expect: FFDH-modp2048 | key agreement |  | 112
dh.generateKeys();  // expect: FFDH-modp2048 | key agreement | generate-key | 112
