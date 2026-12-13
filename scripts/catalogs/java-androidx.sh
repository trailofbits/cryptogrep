#!/bin/sh
# Builds src/cryptogrep/catalogs/java/androidx-security.json and
# androidx-biometric.json from the AndroidX sources jars on Google's Maven
# repository. Run from the repository root: sh scripts/catalogs/java-androidx.sh
# Set SRC to a directory holding the two sources jars to use them instead of
# downloading them; their SHA-256 is checked either way.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
SECURITY=1.1.0
BIOMETRIC=1.4.0
google_maven_sources androidx.security security-crypto $SECURITY \
    2c0084bd86c3eefbdb02c0b5abb77d14e12b93482377a0c881a21722b4926941 security
google_maven_sources androidx.biometric biometric $BIOMETRIC \
    35b7a02d5ca7aa2e10c98c85e9be5a512d525803bc06caf34778d06d73807caa biometric
uv run cryptogrep build -l java -n "AndroidX Security" --library-version $SECURITY \
    "$src/security" > "$tmp/androidx-security.json"
# Only BiometricPrompt's crypto parts: the crypto objects, authenticate and
# the result's crypto object. BiometricManager, the Kotlin files, the
# prompt's settings and status codes and the authentication callback are
# user interface. Members marked @RestrictTo(LIBRARY) are not API.
mkdir -p "$tmp/biometric/androidx/biometric"
cp "$src/biometric/androidx/biometric/BiometricPrompt.java" "$tmp/biometric/androidx/biometric/"
uv run cryptogrep build -l java -n "AndroidX Biometric" --library-version $BIOMETRIC \
    "$tmp/biometric" > "$tmp/biometric.json"
bio=androidx.biometric.BiometricPrompt
uv run scripts/catalogs/edit.py drop "$tmp/biometric.json" \
    "$bio.PromptInfo" "$bio.AuthenticationCallback" "$bio.ERROR_*" \
    "$bio.AUTHENTICATION_RESULT_TYPE_*" "$bio.cancelAuthentication" \
    "$bio.AuthenticationResult.getAuthenticationType" \
    "$bio.LifecycleContainer" "$bio.destroy" "$bio.getViewModel" \
    "$bio.CryptoObject.getOperationHandleCryptoObject" \
    > "$tmp/androidx-biometric.json"
mv "$tmp/androidx-security.json" "$tmp/androidx-biometric.json" src/cryptogrep/catalogs/java/
