#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Downloads tools for the Dockerfile and checks them, because building them takes minutes.
# For a newer version, change the version and the sums together. GitHub shows the sums at each file.
set -eu

about=0.9.3
cyclonedx=0.5.10
machine=$(uname -m)
case "$machine" in
    x86_64)
        about_sum=3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4
        cyclonedx_sum=2e4ef64a53c0a38d4b7d805c593b5f47ecd29821e98d81e484d03abaa0edb95f
        ;;
    aarch64)
        about_sum=eb4d9ff6ebd2518152a8308729431a04b3836e71d2bd5ead7aea69f91a71162e
        cyclonedx_sum=6931b234914fa9be8686f46bd1ce71358b4be6d4cd3ce6b7082bec2313e59a8e
        ;;
    *) echo "There are no tools for $machine" >&2; exit 1 ;;
esac

work=$(mktemp -d)
# Arguments: address, checksum, name of the program.
get() {
    curl -fsSL --retry 3 -o "$work/archive" "$1"
    echo "$2  $work/archive" | sha256sum --check --quiet
    mkdir "$work/$3"
    tar -xf "$work/archive" -C "$work/$3"
    install -m 755 "$(find "$work/$3" -type f -name "$3")" /usr/local/cargo/bin/
}
github=https://github.com
get "$github/EmbarkStudios/cargo-about/releases/download/$about/cargo-about-$about-$machine-unknown-linux-musl.tar.gz" \
    "$about_sum" cargo-about
get "$github/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-$cyclonedx/cargo-cyclonedx-$machine-unknown-linux-gnu.tar.xz" \
    "$cyclonedx_sum" cargo-cyclonedx
rm -r "$work"
