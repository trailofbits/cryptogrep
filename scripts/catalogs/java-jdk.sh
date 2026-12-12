#!/bin/sh
# Builds src/cryptogrep/catalogs/java/jdk.json from the OpenJDK 25 sources.
# Run from the repository root: sh scripts/catalogs/java-jdk.sh
# Set SRC to a directory with a 'jdk25u' checkout at the tag below to use it
# instead of cloning it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
checkout https://github.com/openjdk/jdk25u jdk-25.0.1-ga jdk25u
classes=$src/jdk25u/src/java.base/share/classes
# The library is java.security, javax.crypto, javax.net.ssl and
# javax.security.cert. The root stays at share/classes, so that the other
# java.base packages that library files import (java.util.*) are found, and
# every other package directory is excluded.
set --
for dir in "$classes"/*/*/; do
    package=${dir#"$classes"/}
    case $package in
        java/security/ | javax/crypto/ | javax/net/ | javax/security/) ;;
        *) set -- "$@" --exclude "$package" ;;
    esac
done
# Exceptions say nothing about the cryptography used, and the permission
# and sandbox classes of java.security are not cryptography.
for name in AccessControlContext AccessController AllPermission BasicPermission \
        CodeSource DomainCombiner Guard GuardedObject Permission \
        PermissionCollection Permissions Policy PolicySpi PrivilegedAction \
        PrivilegedExceptionAction ProtectionDomain SecureClassLoader \
        SecurityPermission UnresolvedPermission URIParameter; do
    set -- "$@" --exclude "java/security/$name.java"
done
# Types inherited from outside the library: javax.net's socket factories and
# javax.security.auth's Destroyable.
types=$tmp/types
mkdir -p "$types/javax/security/auth"
ln -s "$classes/javax/net" "$types/javax/net"
ln -s "$classes/javax/security/auth/Destroyable.java" "$types/javax/security/auth/"
uv run cryptogrep build -l java -n JDK --library-version 25.0.1 \
    --types-from "$types" "$@" \
    --exclude '*Exception.java' --exclude 'javax/net/*.java' \
    --exclude javax/security/auth/ \
    "$classes" > "$tmp/jdk.json"
mv "$tmp/jdk.json" src/cryptogrep/catalogs/java/jdk.json
