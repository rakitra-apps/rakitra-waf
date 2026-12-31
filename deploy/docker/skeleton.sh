#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copies the workspace without its code, only with what decides which libraries are built. The
# Dockerfile builds them from this copy, so that a change of our own code does not build them again.
# Our version is always 0.0.0 in it, because a release changes nothing else in most cases.
#   sh deploy/docker/skeleton.sh <output folder>
set -eu

out=$1
for manifest in Cargo.toml Cargo.lock rust-toolchain.toml crates/*/Cargo.toml xtask/Cargo.toml; do
    mkdir -p "$out/$(dirname "$manifest")"
    cp "$manifest" "$out/$manifest"
done
sed 's/^version = ".*"$/version = "0.0.0"/' Cargo.toml >"$out/Cargo.toml"
for manifest in crates/*/Cargo.toml xtask/Cargo.toml; do
    name=$(basename "$(dirname "$manifest")")
    sed "/^name = \"$name\"\$/{n;s/^version = .*/version = \"0.0.0\"/;}" "$out/Cargo.lock" >"$out/lock"
    mv "$out/lock" "$out/Cargo.lock"
done
for file in crates/*/src/main.rs crates/*/src/lib.rs crates/*/build.rs xtask/src/main.rs \
    tests/integration/main.rs; do
    [ -e "$file" ] || continue
    mkdir -p "$out/$(dirname "$file")"
    case "$file" in
        */lib.rs) : >"$out/$file" ;;
        *) echo 'fn main() {}' >"$out/$file" ;;
    esac
done
