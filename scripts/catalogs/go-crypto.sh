#!/bin/sh
# Builds src/cryptogrep/catalogs/go/crypto.json from the Go source release.
# Run from the repository root: sh scripts/catalogs/go-crypto.sh
# Set GO_SRC to the 'src' directory of an unpacked go1.27.5 source release to
# use it instead of downloading one.
set -eu
GO=go1.27.5
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${GO_SRC:-}" ]; then
    src=$GO_SRC
else
    curl -sSfL "https://go.dev/dl/$GO.src.tar.gz" | tar -xz -C "$tmp" go/VERSION go/src
    src=$tmp/go/src
fi
if [ "$(head -n 1 "$src/../VERSION")" != "$GO" ]; then
    echo "'$src' is not the source of $GO" >&2
    exit 1
fi
mkdir "$tmp/lib"
cp -R "$src/crypto" "$src/hash" "$tmp/lib/"
# Checksums, not cryptography.
rm -rf "$tmp/lib/hash/adler32" "$tmp/lib/hash/crc32" "$tmp/lib/hash/crc64" \
    "$tmp/lib/hash/fnv" "$tmp/lib/hash/maphash"
uv run cryptogrep build -l go -n crypto --library-version "$GO" \
    --exclude mlkemtest/ \
    --types-from "$src" \
    --field 'crypto/tls.Config.InsecureSkipVerify' \
    --field 'crypto/tls.Config.MinVersion' \
    --field 'crypto/tls.Config.MaxVersion' \
    --field 'crypto/tls.Config.CipherSuites' \
    --field 'crypto/tls.Config.CurvePreferences' \
    --field 'crypto/tls.Config.PreferServerCipherSuites' \
    --field 'crypto/tls.Config.ClientAuth' \
    --field 'crypto/tls.Config.ClientCAs' \
    --field 'crypto/tls.Config.RootCAs' \
    --field 'crypto/tls.Config.Certificates' \
    --field 'crypto/tls.Config.GetCertificate' \
    --field 'crypto/tls.Config.GetClientCertificate' \
    --field 'crypto/tls.Config.GetConfigForClient' \
    --field 'crypto/tls.Config.VerifyPeerCertificate' \
    --field 'crypto/tls.Config.VerifyConnection' \
    --field 'crypto/tls.Config.Renegotiation' \
    --field 'crypto/tls.Config.SessionTicketsDisabled' \
    --field 'crypto/tls.Config.SessionTicketKey' \
    --field 'crypto/tls.Config.KeyLogWriter' \
    --field 'crypto/tls.Config.Rand' \
    --field 'crypto/tls.Config.EncryptedClientHelloConfigList' \
    --field 'crypto/tls.Config.EncryptedClientHelloKeys' \
    --field 'crypto/tls.Certificate.PrivateKey' \
    --field 'crypto/rsa.PrivateKey.D' \
    --field 'crypto/rsa.PrivateKey.Primes' \
    --field 'crypto/rsa.PublicKey.N' \
    --field 'crypto/rsa.PublicKey.E' \
    --field 'crypto/rsa.PSSOptions.*' \
    --field 'crypto/rsa.OAEPOptions.*' \
    --field 'crypto/ecdsa.PrivateKey.D' \
    --field 'crypto/x509.Certificate.SignatureAlgorithm' \
    --field 'crypto/x509.Certificate.PublicKeyAlgorithm' \
    --field 'crypto/x509.Certificate.PublicKey' \
    --field 'crypto/x509.Certificate.KeyUsage' \
    --field 'crypto/x509.Certificate.IsCA' \
    --field 'crypto/x509.CertificateRequest.SignatureAlgorithm' \
    --field 'crypto/x509.VerifyOptions.*' \
    "$tmp/lib" > src/cryptogrep/catalogs/go/crypto.json
