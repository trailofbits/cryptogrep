export async function wrap(data: Uint8Array): Promise<ArrayBuffer> {
    const key: CryptoKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt"]);  // expect: AES-128-GCM | AEAD | generate-key | 128,  | key |  |
    const iv = crypto.getRandomValues(new Uint8Array(12));  // expect:  | RNG | generate-random |
    return crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);  // expect: AES-128-GCM | AEAD | encrypt | 128
}
export const hmacKey = (raw: ArrayBuffer) =>
    window.crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);  // expect: HMAC-SHA-1 | MAC | parse |
export const digest = (data: Uint8Array) => crypto.subtle.digest("SHA-256", data);  // expect: SHA-256 | hash | hash |
export async function signed(data: Uint8Array): Promise<ArrayBuffer> {
    const pair = await crypto.subtle.generateKey({ name: "RSA-PSS", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["sign"]);  // expect: RSASSA-PSS-1024-SHA-256 | signature | generate-key | 80
    const subtle = crypto.subtle;  // expect:  | library |  |
    return subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pair.privateKey, data);  // expect: RSASSA-PSS | signature | sign |
}
