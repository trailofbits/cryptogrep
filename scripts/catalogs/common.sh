# Shared steps of the catalog builds. Source it from a build script after
# `set -eu`, `tmp=$(mktemp -d)` and `trap 'rm -rf "$tmp"' EXIT`. A build
# writes its catalogs to $tmp and moves them into place at the end, so a
# failed build leaves the shipped catalogs as they were.
GO=go1.27.5

# Sets gosrc to the 'src' directory of the Go source release, downloading it
# unless GO_SRC names an unpacked copy.
go_source() {
    if [ -n "${GO_SRC:-}" ]; then
        gosrc=$GO_SRC
    else
        curl -sSfL "https://go.dev/dl/$GO.src.tar.gz" | tar -xz -C "$tmp" go/VERSION go/src
        gosrc=$tmp/go/src
    fi
    if [ "$(head -n 1 "$gosrc/../VERSION")" != "$GO" ]; then
        echo "'$gosrc' is not the source of $GO" >&2
        exit 1
    fi
}

# Sets types to a directory with the Go packages that no shipped catalog
# describes: everything but crypto/ and hash/. Library types that embed or
# alias a standard library crypto type then keep it as a base, which the
# crypto catalog resolves, instead of copies of its members.
go_types() {
    go_source
    types=$tmp/types
    mkdir "$types"
    for entry in "$gosrc"/*; do
        case ${entry##*/} in
            crypto | hash) ;;
            *) ln -s "$entry" "$types/" ;;
        esac
    done
}

# checkout URL TAG DIR: a shallow clone of URL at TAG in $src/DIR, unless SRC
# names a directory that already holds DIR at that tag's commit.
checkout() {
    if [ -n "${SRC:-}" ]; then
        src=$(cd "$SRC" && pwd -P)
    else
        src=$tmp/src
        mkdir -p "$src"
        git clone -q --depth 1 --branch "$2" "$1" "$src/$3"
    fi
    if [ "$(git -C "$src/$3" rev-parse HEAD)" != "$(git -C "$src/$3" rev-parse "$2^{commit}")" ]; then
        echo "'$src/$3' is not at $2" >&2
        exit 1
    fi
}

# checkout_commit URL COMMIT DIR: a shallow fetch of COMMIT from URL in
# $src/DIR, for repositories without release tags (typeshed), unless SRC
# names a directory that already holds DIR at that commit.
checkout_commit() {
    if [ -n "${SRC:-}" ]; then
        src=$(cd "$SRC" && pwd -P)
    else
        src=$tmp/src
        mkdir -p "$src/$3"
        git -C "$src/$3" init -q
        git -C "$src/$3" fetch -q --depth 1 "$1" "$2"
        git -C "$src/$3" checkout -q FETCH_HEAD
    fi
    if [ "$(git -C "$src/$3" rev-parse HEAD)" != "$2" ]; then
        echo "'$src/$3' is not at $2" >&2
        exit 1
    fi
}

# maven_sources GROUP ARTIFACT VERSION SHA256 DIR: the sources jar of a Maven
# Central artifact unpacked in $src/DIR, with src a temporary directory. The
# jar is downloaded, or taken from SRC if SRC names a directory that holds
# it, and its SHA-256 is checked either way: sources jars have no commit to
# pin them.
maven_sources() {
    jar=$2-$3-sources.jar
    if [ -n "${SRC:-}" ]; then
        cp "$SRC/$jar" "$tmp/$jar"
    else
        group=$(echo "$1" | tr . /)
        curl -sSfL "https://repo1.maven.org/maven2/$group/$2/$3/$jar" -o "$tmp/$jar"
    fi
    echo "$4  $tmp/$jar" | shasum -a 256 -c - >&2
    src=$tmp/src
    mkdir -p "$src/$5"
    (cd "$src/$5" && unzip -q -o "$tmp/$jar")
}

# npm_package NAME VERSION INTEGRITY DIR: the npm package NAME@VERSION
# unpacked in $src/DIR, with src a temporary directory. The tarball is
# downloaded from the npm registry, or taken from SRC if SRC names a
# directory that holds it, and its integrity (the registry's sha512) is
# checked either way: npm tarballs have no commit to pin them.
npm_package() {
    tarball=${1##*/}-$2.tgz
    if [ -n "${SRC:-}" ]; then
        cp "$SRC/$tarball" "$tmp/$tarball"
    else
        curl -sSfL "https://registry.npmjs.org/$1/-/$tarball" -o "$tmp/$tarball"
    fi
    actual=sha512-$(openssl dgst -sha512 -binary "$tmp/$tarball" | openssl base64 -A)
    if [ "$actual" != "$3" ]; then
        echo "'$tmp/$tarball' does not have integrity $3" >&2
        exit 1
    fi
    src=$tmp/src
    mkdir -p "$src/$4"
    tar -xzf "$tmp/$tarball" -C "$src/$4" --strip-components 1
}
