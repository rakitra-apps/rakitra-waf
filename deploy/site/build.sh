#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Makes the installer and the package repositories of apt, dnf, and apk, from the files of a release.
# They go beside the pages of website/, which the workflow "publish" puts into the output folder first.
#   sh deploy/site/build.sh <folder with the files of a release> <output folder>
#
# Needs apt-utils, createrepo-c, gnupg, openssl, and Docker. Reads two private keys from the
# environment: REPOSITORY_KEY (GPG, armored) signs the lists of apt and dnf, and APK_KEY (RSA, PEM)
# signs the list of apk. How to make them: docs/development/releasing.md.
set -eu
cd "$(dirname "$0")/../.."

files=$(cd "$1" && pwd)
mkdir -p "$2"
site=$(cd "$2" && pwd)
alpine=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

work=$(mktemp -d)
GNUPGHOME=$work/gnupg
export GNUPGHOME
trap 'gpgconf --kill gpg-agent || true; rm -rf "$work"' EXIT
install -d -m 0700 "$GNUPGHOME"
printf '%s\n' "$REPOSITORY_KEY" | gpg --batch --quiet --import
sign() {
    gpg --batch --yes --pinentry-mode loopback --digest-algo SHA256 "$@"
}

mkdir -p "$site/keys"
gpg --armor --export >"$site/keys/rakitra-waf.asc"
gpg --export >"$site/keys/rakitra-waf.gpg"
(umask 077 && printf '%s\n' "$APK_KEY" >"$work/rakitra-waf.rsa")
openssl rsa -in "$work/rakitra-waf.rsa" -pubout -out "$site/keys/rakitra-waf.rsa.pub" 2>/dev/null

# apt
mkdir -p "$site/apt/pool"
cp "$files"/*.deb "$site/apt/pool/"
(
    cd "$site/apt"
    for arch in amd64 arm64; do
        list=dists/stable/main/binary-$arch
        mkdir -p "$list"
        apt-ftparchive --arch "$arch" packages pool >"$list/Packages"
        gzip -9 -n -k "$list/Packages"
    done
    apt-ftparchive -o APT::FTPArchive::Release::Origin="Rakitra WAF" \
        -o APT::FTPArchive::Release::Label="Rakitra WAF" \
        -o APT::FTPArchive::Release::Suite=stable \
        -o APT::FTPArchive::Release::Codename=stable \
        -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
        -o APT::FTPArchive::Release::Components=main \
        release dists/stable >"$work/Release"
    mv "$work/Release" dists/stable/Release
    sign --clearsign --output dists/stable/InRelease dists/stable/Release
    sign --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
)

for arch in x86_64 aarch64; do
    # dnf
    for file in "$files"/*."$arch".rpm; do
        [ -e "$file" ] || continue
        mkdir -p "$site/rpm/$arch"
        cp "$file" "$site/rpm/$arch/"
        createrepo_c --quiet "$site/rpm/$arch"
        sign --armor --detach-sign "$site/rpm/$arch/repodata/repomd.xml"
    done

    # apk looks for a name without the processor.
    for file in "$files"/*."$arch".apk; do
        [ -e "$file" ] || continue
        mkdir -p "$site/apk/$arch"
        cp "$file" "$site/apk/$arch/$(basename "$file" ".$arch.apk").apk"
    done

    # Any other Linux. A fixed name, so that the installer does not have to know the version.
    for file in "$files"/rakitra-waf-*-linux-"$arch"-musl.tar.gz; do
        [ -e "$file" ] || continue
        mkdir -p "$site/static"
        cp "$file" "$site/static/rakitra-waf-linux-$arch.tar.gz"
    done
done
(cd "$site/static" && sha256sum -- *.tar.gz >SHA256SUMS)

docker run --rm -v "$site/apk:/apk" -v "$work/rakitra-waf.rsa:/rakitra-waf.rsa:ro" "$alpine" \
    sh -euc "
        apk add --quiet --no-cache abuild
        for folder in /apk/*/; do
            cd \"\$folder\"
            apk index --allow-untrusted --quiet --output APKINDEX.tar.gz ./*.apk
            abuild-sign -k /rakitra-waf.rsa -p rakitra-waf.rsa.pub APKINDEX.tar.gz
        done
        chown -R $(id -u):$(id -g) /apk"

cp deploy/site/install.sh "$site/"
