#!/bin/sh
# Builds src/cryptogrep/catalogs/go/x-crypto.json from golang.org/x/crypto.
# Run from the repository root: sh scripts/catalogs/go-x-crypto.sh
# Set SRC to a directory with a checkout 'crypto' at the tag below, and
# GO_SRC as for go-crypto.sh, to use them instead of downloading them.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
go_types
checkout https://go.googlesource.com/crypto v0.61.0 crypto
# The repository holds two Go modules: x509roots/fallback has its own go.mod
# and no tags, so it is built with the pseudo-version of the same commit.
uv run cryptogrep build -l go -n x/crypto --library-version v0.61.0 \
    --library-prefix golang.org/x/crypto/ \
    --exclude x509roots/fallback/ \
    --types-from "$types" \
    --field 'golang.org/x/crypto/ssh.Config.KeyExchanges' \
    --field 'golang.org/x/crypto/ssh.Config.Ciphers' \
    --field 'golang.org/x/crypto/ssh.Config.MACs' \
    --field 'golang.org/x/crypto/ssh.Config.Rand' \
    --field 'golang.org/x/crypto/ssh.ClientConfig.HostKeyCallback' \
    --field 'golang.org/x/crypto/ssh.ClientConfig.HostKeyAlgorithms' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.PublicKeyAuthAlgorithms' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.NoClientAuth' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.NoClientAuthCallback' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.PasswordCallback' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.PublicKeyCallback' \
    --field 'golang.org/x/crypto/ssh.ServerConfig.KeyboardInteractiveCallback' \
    --field 'golang.org/x/crypto/ssh.CertChecker.IsUserAuthority' \
    --field 'golang.org/x/crypto/ssh.CertChecker.IsHostAuthority' \
    --field 'golang.org/x/crypto/ssh.CertChecker.IsRevoked' \
    --field 'golang.org/x/crypto/ssh.Certificate.Key' \
    --field 'golang.org/x/crypto/ssh.Certificate.SignatureKey' \
    --field 'golang.org/x/crypto/ssh/agent.AddedKey.PrivateKey' \
    --field 'golang.org/x/crypto/acme.Client.Key' \
    --field 'golang.org/x/crypto/acme/autocert.Manager.Prompt' \
    --field 'golang.org/x/crypto/acme/autocert.Manager.HostPolicy' \
    --field 'golang.org/x/crypto/acme/autocert.Manager.ForceRSA' \
    --field 'golang.org/x/crypto/acme/autocert.Manager.Cache' \
    --field 'golang.org/x/crypto/ocsp.RequestOptions.Hash' \
    --field 'golang.org/x/crypto/ocsp.Request.HashAlgorithm' \
    --field 'golang.org/x/crypto/ocsp.Response.SignatureAlgorithm' \
    "$src/crypto" > "$tmp/x-crypto.json"
uv run cryptogrep build -l go -n x/crypto \
    --library-version v0.0.0-20261209163907-f33c338f61b1 \
    --library-prefix golang.org/x/crypto/x509roots/fallback/ \
    --types-from "$types" \
    "$src/crypto/x509roots/fallback" > "$tmp/fallback.json"
uv run scripts/catalogs/merge.py x/crypto "$tmp/x-crypto.json" "$tmp/fallback.json" \
    > "$tmp/catalog.json"
mv "$tmp/catalog.json" src/cryptogrep/catalogs/go/x-crypto.json
