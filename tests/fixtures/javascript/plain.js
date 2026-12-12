// Code that names no library symbol: no line gives a finding.
import { createHash } from "./crypto.js";
import * as local from "../lib/crypto";

function update(hash, data) {
    // An unknown receiver: nothing is known about `hash`.
    return hash.update(data);
}

export function digest(data) {
    // `createHash` is the project's own function.
    return createHash("md5").update(data).digest("hex");
}

const crypto = { subtle: { digest: (name, data) => data } };
crypto.subtle.digest("SHA-256", new Uint8Array(4));

class Hasher {
    constructor(algorithm) {
        this.algorithm = algorithm;
    }

    hash(data) {
        return local.hash(this.algorithm, data);
    }
}

const require = (name) => ({ createHash: () => name });
require("crypto").createHash("sha1");

export default new Hasher("sha256").hash(update(null, "x"));
