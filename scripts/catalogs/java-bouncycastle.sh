#!/bin/sh
# Builds src/cryptogrep/catalogs/java/bouncycastle.json from the Bouncy
# Castle sources jars on Maven Central (bcprov and bcpkix, jdk18on), with
# Spongy Castle's package names as paths.
# Run from the repository root: sh scripts/catalogs/java-bouncycastle.sh
# Set SRC to a directory holding the two sources jars to use them instead of
# downloading them; their SHA-256 is checked either way.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
VERSION=1.87
maven_sources org.bouncycastle bcprov-jdk18on $VERSION \
    80f01e81d834fef90f50d1c63d5f5cb9b0fc9d5a71b6e8b105e47c88349a15db bc
maven_sources org.bouncycastle bcpkix-jdk18on $VERSION \
    7fc110673a24b6b43565d723bc42f5b03a31049555493158e8a308b632a69477 bc
# Both jars unpack into one tree, so that bcpkix's references to bcprov
# types resolve within the library. The library is the lightweight API
# (crypto), the provider and its spec classes (jce, jcajce.spec), the
# provider's digests (jcajce.provider.digest), and bcpkix's certificate,
# signer, PEM and PKCS builders (cert, operator, openssl, pkcs). The rest
# (ASN.1, math, post-quantum, CMS, timestamps, ...) is left for later.
# Exceptions say nothing about the cryptography used.
root=$src/bc
bc=org/bouncycastle
set --
for dir in "$root/$bc"/*/; do
    package=${dir#"$root"/}
    case $package in
        $bc/crypto/ | $bc/jce/ | $bc/jcajce/ | $bc/cert/ | $bc/operator/ | \
            $bc/openssl/ | $bc/pkcs/) ;;
        *) set -- "$@" --exclude "$package" ;;
    esac
done
for dir in "$root/$bc"/jcajce/*/ "$root/$bc"/jcajce/provider/*/; do
    package=${dir#"$root"/}
    case $package in
        $bc/jcajce/spec/ | $bc/jcajce/provider/ | $bc/jcajce/provider/digest/) ;;
        *) set -- "$@" --exclude "$package" ;;
    esac
done
uv run cryptogrep build -l java -n "Bouncy Castle" --library-version $VERSION \
    "$@" --exclude "$bc/*.java" --exclude "$bc/jcajce/*.java" \
    --exclude "$bc/jcajce/provider/*.java" --exclude "$bc/crypto/constraints/" \
    --exclude '*Exception.java' \
    "$root" > "$tmp/built.json"
# Spongy Castle is Bouncy Castle with its packages renamed to
# org.spongycastle, for old Android versions: the same classes under a
# second package name.
uv run scripts/catalogs/edit.py prefix-paths "$tmp/built.json" \
    org.bouncycastle org.spongycastle > "$tmp/bouncycastle.json"
mv "$tmp/bouncycastle.json" src/cryptogrep/catalogs/java/bouncycastle.json
