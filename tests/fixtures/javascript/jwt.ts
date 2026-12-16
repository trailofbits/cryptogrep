import jwt from "jsonwebtoken";
import { SignJWT, jwtVerify, CompactEncrypt, compactDecrypt, generateKeyPair, UnsecuredJWT, decodeJwt } from "jose";

export const token = jwt.sign({ sub: "1" }, secret, { algorithm: "HS256" });  // expect:  |  | sign |, HMAC-SHA-256 | MAC | sign |
jwt.verify(token, secret, { algorithms: ["HS256", "RS256"] });  // expect: HMAC-SHA-256 | MAC | verify |, RSASSA-PKCS1-SHA-256 | signature | verify |
jwt.verify(token, secret, { algorithms: ["none"] });  // expect: none |  | verify |
export const claims = jwt.decode(token);  // expect:  | library |  |

export const jws = await new SignJWT({ sub: "1" }).setProtectedHeader({ alg: "ES256" }).sign(key);  // expect: ECDSA-P-256-SHA-256 | signature | configure | 128,  |  | sign |,  |  |  |, ECDSA-P-256-SHA-256 | signature | configure | 128
export const mac = await new SignJWT({ sub: "1" }).setIssuedAt().setProtectedHeader({ alg: "HS256" }).sign(secret);  // expect:  |  |  |,  | library |  |, HMAC-SHA-256 | MAC | configure |, HMAC-SHA-256 | MAC | configure |,  |  | sign |
await jwtVerify(jws, key, { algorithms: ["ES256"] });  // expect:  |  | verify |, ECDSA-P-256-SHA-256 | signature | verify | 128
export const unverified = decodeJwt(jws);  // expect:  | library |  |
export const unsigned = new UnsecuredJWT({ sub: "1" }).encode();  // expect: none |  | sign |, none |  |  |

export const jwe = await new CompactEncrypt(data).setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM" }).encrypt(publicKey);  // expect:  | AEAD | encrypt |, AES-256-GCM | AEAD | configure | 256,  | AEAD |  |, ECDH | key agreement | configure |, SP800-56C-SHA-256 | KDF | configure |, AES-256-KW | key wrap | configure | 256, AES-256-GCM | AEAD | configure | 256
await compactDecrypt(jwe, privateKey, { keyManagementAlgorithms: ["RSA-OAEP"] });  // expect:  | AEAD | decrypt |, RSAES-OAEP-SHA-1 | public-key encryption | decrypt |
export const pair = await generateKeyPair("PS256", { modulusLength: 3072 });  // expect: RSASSA-PSS-3072-SHA-256 | signature | generate-key | 128,  | key pair | configure |
const signOptions = { algorithm: "none", header: { alg: "none" } };  // expect: none |  | sign |, none |  | configure |
jwt.sign({ sub: "2" }, secret, signOptions);  // expect:  |  | sign |
const verifyOptions = { algorithms: ["HS512"] };  // expect: HMAC-SHA-512 | MAC | verify |
await jwtVerify(jws, secret, verifyOptions);  // expect:  |  | verify |
await compactDecrypt(jwe, privateKey, { keyManagementAlgorithms: ["ECDH-ES"] });  // expect:  | AEAD | decrypt |, ECDH | key agreement | decrypt |, SP800-56C-SHA-256 | KDF | decrypt |
