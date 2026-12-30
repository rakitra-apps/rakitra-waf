#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Usage: check-release.sh <folder> <version>
# Checks that a downloaded release has every file, nothing else, and that none was changed.
# The workflow "release" checked the signature of SHA256SUMS right after it was made.
set -eu
cd "$1"
version=$2

expected=$(
    echo SHA256SUMS
    echo SHA256SUMS.sigstore.json
    for arch in amd64 arm64; do
        echo "rakitra-waf_$version-1_$arch.deb"
    done
    for arch in x86_64 aarch64; do
        echo "rakitra-waf-$version-1.$arch.rpm"
        echo "rakitra-waf-$version-r0.$arch.apk"
        for end in tar.gz cdx.json web.cdx.json; do
            echo "rakitra-waf-$version-linux-$arch-musl.$end"
        done
    done
)
status=0
for file in $expected; do
    [ -s "$file" ] || { echo "::error::$file is missing or empty"; status=1; }
done
for file in *; do
    printf '%s\n' "$expected" | grep -Fqx -- "$file" || { echo "::error::$file is not expected"; status=1; }
    case "$file" in SHA256SUMS*) continue ;; esac
    grep -Fq -- "  $file" SHA256SUMS || { echo "::error::$file is not in SHA256SUMS"; status=1; }
done
sha256sum --check --quiet SHA256SUMS || status=1
[ "$status" = 0 ] && echo "The release $version is complete"
exit "$status"
