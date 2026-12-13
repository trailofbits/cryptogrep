#!/bin/sh
# Builds src/cryptogrep/catalogs/javascript/node.json (node:crypto and
# node:tls) from @types/node. The Web Crypto catalog must be built first:
# Node's webcrypto namespace uses its types.
# Run from the repository root: sh scripts/catalogs/javascript-node.sh
# Set SRC to a directory holding node-26.6.12.tgz to use it instead of
# downloading it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
npm_package @types/node 26.6.12 'sha512-h66s0eBOU3ft10iH445vz5xkINr7pxStqYUwrKDsTPlSFX8cpr95NvPL7//EXRZSWHAS5lhQMp+sRWO5a3teXg==' node
# The library is crypto.d.ts and tls.d.ts. Their bases from other Node
# modules (streams, sockets) are kept as bases; their methods move bytes,
# not cryptography, and only those added below are copied.
mkdir "$tmp/lib"
cp "$src/node/package.json" "$src/node/crypto.d.ts" "$src/node/tls.d.ts" "$tmp/lib/"
# Options fields that select algorithms, key sizes, curves, protocol
# versions, cipher suites or certificate checks. The scrypt and TLS options
# are listed by name: the others (addresses, ports, sockets, timeouts,
# OpenSSL engines, scrypt's memory limit) do not concern cryptography.
set -- \
    --field 'crypto.*KeyPairOptions.*' \
    --field 'crypto.*KeyExportOptions.*' \
    --field 'crypto.*KeyInput.*' \
    --field 'crypto.CipherInfoOptions.*' \
    --field 'crypto.KeyObject.asymmetricKey*' \
    --field 'crypto.KeyObject.symmetricKeySize'
for name in N blockSize cost p parallelization r; do
    set -- "$@" --field "crypto.ScryptOptions.$name"
done
secure='ALPNCallback allowPartialTrustChain ca cert ciphers crl dhparam
    ecdhCurve honorCipherOrder key maxVersion minVersion passphrase pfx
    privateKeyIdentifier secureOptions secureProtocol sessionIdContext
    sessionTimeout sigalgs ticketKeys'
common='ALPNProtocols SNICallback enableTrace rejectUnauthorized requestCert
    requestOCSP secureContext'
for name in $secure; do
    set -- "$@" --field "node:tls.SecureContextOptions.$name"
done
for name in $common; do
    set -- "$@" --field "node:tls.CommonConnectionOptions.$name"
done
for name in $secure $common checkServerIdentity minDHSize pskCallback servername session; do
    set -- "$@" --field "node:tls.ConnectionOptions.$name"
done
for name in $secure $common pskCallback pskIdentityHint; do
    set -- "$@" --field "node:tls.TlsOptions.$name"
done
# Node passes cipher names to OpenSSL, which ignores their case.
set -- "$@" --any-case 'crypto.createCipheriv' --any-case 'crypto.createDecipheriv'
uv run cryptogrep build -l javascript -n Node.js --library-version 26.6.12 \
    "$@" "$tmp/lib" > "$tmp/built.json"
# The same with the members the types inherit from the rest of Node.
uv run cryptogrep build -l javascript -n Node.js --library-version 26.6.12 \
    "$@" --types-from "$src/node" "$tmp/lib" > "$tmp/full.json"
# Hashes, HMACs, ciphers and deciphers are transform streams, signers and
# verifiers writable streams: data written to them is hashed, encrypted or
# signed. Of the stream methods, only those that pass data on are listed.
# DiffieHellmanGroup is DiffieHellman without its two setters.
uv run scripts/catalogs/members.py "$tmp/built.json" --from "$tmp/full.json" \
    --module crypto --add write --add end --add pipe \
    --remove Sign.pipe --remove Verify.pipe \
    --remove DiffieHellmanGroup.setPublicKey \
    --remove DiffieHellmanGroup.setPrivateKey > "$tmp/streams.json"
# TLS sockets and servers declare their event methods themselves; they
# handle connections, not cryptography.
uv run scripts/catalogs/members.py "$tmp/streams.json" --module node:tls \
    --remove addListener --remove emit --remove on --remove once \
    --remove prependListener --remove prependOnceListener > "$tmp/pruned.json"
# Node's webcrypto namespace is the Web Crypto API: its types are the Web
# Crypto catalog's, so node:crypto's 'webcrypto' and 'subtle' have them.
uv run scripts/catalogs/retarget.py "$tmp/pruned.json" \
    crypto 'webcrypto.' globalThis > "$tmp/node.json"
mv "$tmp/node.json" src/cryptogrep/catalogs/javascript/node.json
