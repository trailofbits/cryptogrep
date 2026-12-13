#!/bin/sh
# Builds src/cryptogrep/catalogs/java/android.json from the public API stubs
# (android-stubs-src.jar) of Android SDK platforms. Run from the repository
# root: sh scripts/catalogs/java-android.sh
# Set ANDROID_SDK to an SDK root that has the platforms below installed to
# use them instead of downloading them; the stubs' SHA-256 is checked either
# way.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
# The newest stable platform.
android_platform 37.2 2 d52b3062af96f7c4dfdca5a479cd1db33ae83762 \
    f93451599ef975536a552b0cd8a98fe4f31afdec0a61ec4028281a7d90be4273
# The newest platform that still has android.hardware.fingerprint, which
# API level 37 removed but apps still call.
android_platform 36.1 1 f87dc23b7ddba6934908da6cfb58fd5b258077ce \
    db5290e2acb550d84fa4c77f38482862e19305abbd3cd8b1706a466c8496212f

# stage STUBS DIR FILE...: a build root in DIR with every package directory
# of the stubs STUBS, empty, so that a fully qualified name such as
# java.security.KeyStore.ProtectionParameter splits at the right package,
# and only the given files.
stage() {
    stubs=$1 dir=$2
    shift 2
    (cd "$stubs" && find . -type d) | while read -r d; do mkdir -p "$dir/$d"; done
    for f in "$@"; do cp "$stubs/$f" "$dir/$f"; done
}

# The library is the Android Keystore, KeyChain, the biometric crypto
# objects and the TLS helpers. Left out: exceptions, which say nothing about
# the cryptography used, and android.security.identity, ConfirmationPrompt,
# FileIntegrityManager and IPsec, which are not general cryptography APIs.
stubs=$tmp/stubs-37.2
keystore=$(cd "$stubs" && ls android/security/keystore/*.java | grep -v 'Exception\.java$')
stage "$stubs" "$tmp/lib" $keystore \
    android/security/KeyChain.java android/security/KeyChainManager.java \
    android/security/KeyPairGeneratorSpec.java android/security/KeyStoreParameter.java \
    android/security/AttestedKeyPair.java android/security/NetworkSecurityPolicy.java \
    android/security/net/config/NetworkSecurityConfig.java \
    android/security/net/config/Domain.java \
    android/hardware/biometrics/BiometricPrompt.java \
    android/net/http/X509TrustManagerExtensions.java android/net/http/SslCertificate.java \
    android/net/http/SslError.java android/net/SSLCertificateSocketFactory.java \
    android/net/SSLSessionCache.java android/webkit/SslErrorHandler.java \
    android/webkit/ClientCertRequest.java
stage "$tmp/stubs-36.1" "$tmp/fingerprint" \
    android/hardware/fingerprint/FingerprintManager.java
uv run cryptogrep build -l java -n Android --library-version 37.2-r2 \
    "$tmp/lib" > "$tmp/android.json"
uv run cryptogrep build -l java -n Android --library-version 36.1-r1 \
    "$tmp/fingerprint" > "$tmp/fingerprint.json"
uv run scripts/catalogs/merge.py Android "$tmp/android.json" "$tmp/fingerprint.json" \
    > "$tmp/merged.json"
# Only the crypto parts of the biometric APIs: the crypto objects,
# authenticate and the result's crypto object. The prompt's builder,
# getters and status codes and the authentication callbacks are user
# interface.
bio=android.hardware.biometrics.BiometricPrompt
fp=android.hardware.fingerprint.FingerprintManager
uv run scripts/catalogs/edit.py drop "$tmp/merged.json" \
    "$bio.Builder" "$bio.AuthenticationCallback" "$bio.BIOMETRIC_*" \
    "$bio.AUTHENTICATION_RESULT_TYPE_*" "$bio.get*" "$bio.isConfirmationRequired" \
    "$bio.AuthenticationResult.getAuthenticationType" \
    "$fp.AuthenticationCallback" "$fp.FINGERPRINT_*" "$fp.hasEnrolledFingerprints" \
    "$fp.isHardwareDetected" \
    > "$tmp/final.json"
mv "$tmp/final.json" src/cryptogrep/catalogs/java/android.json
