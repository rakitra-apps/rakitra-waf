#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Installs Rakitra WAF, or upgrades it:
#   curl -fsSL https://waf.rakitra.app/install.sh | sudo sh
#
# Adds the package repository of Rakitra WAF on Debian, Ubuntu, Fedora, and Alpine, so that later
# versions come with the updates of the system. Everywhere else it installs the static program.
set -eu

url=${RAKITRA_WAF_URL:-https://waf.rakitra.app}

fail() {
    echo "Failed: $1" >&2
    exit 1
}

has() {
    command -v "$1" >/dev/null 2>&1
}

# fetch <path on the site> <file>
fetch() {
    if has curl; then
        curl -fsSL --retry 3 -o "$2" "$url/$1"
    else
        wget -q -O "$2" "$url/$1"
    fi || fail "$url/$1 could not be downloaded"
}

# The .deb and .rpm packages need glibc 2.36 or newer.
new_glibc() {
    version=$(getconf GNU_LIBC_VERSION 2>/dev/null | cut -d ' ' -f 2)
    major=${version%%.*}
    minor=${version#*.}
    minor=${minor%%.*}
    [ -n "$version" ] && { [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 36 ]; }; }
}

with_apt() {
    install -d -m 0755 /etc/apt/keyrings
    fetch keys/rakitra-waf.gpg "$tmp/key"
    install -m 0644 "$tmp/key" /etc/apt/keyrings/rakitra-waf.gpg
    echo "deb [signed-by=/etc/apt/keyrings/rakitra-waf.gpg] $url/apt stable main" \
        >/etc/apt/sources.list.d/rakitra-waf.list
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y rakitra-waf
}

with_dnf() {
    # The signature of the list covers the checksum of every package.
    cat >/etc/yum.repos.d/rakitra-waf.repo <<EOF
[rakitra-waf]
name=Rakitra WAF
baseurl=$url/rpm/\$basearch
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=$url/keys/rakitra-waf.asc
EOF
    if rpm -q rakitra-waf >/dev/null 2>&1; then
        dnf upgrade -y --refresh rakitra-waf
    else
        dnf install -y rakitra-waf
    fi
}

with_apk() {
    fetch keys/rakitra-waf.rsa.pub "$tmp/key"
    install -m 0644 "$tmp/key" /etc/apk/keys/rakitra-waf.rsa.pub
    grep -qxF "$url/apk" /etc/apk/repositories || echo "$url/apk" >>/etc/apk/repositories
    apk add --update-cache --upgrade rakitra-waf
}

with_archive() {
    has systemctl || echo "There is no systemd here, so you have to start the program yourself."
    file="rakitra-waf-linux-$arch.tar.gz"
    fetch "static/$file" "$tmp/$file"
    fetch static/SHA256SUMS "$tmp/SHA256SUMS"
    (cd "$tmp" && grep " $file\$" SHA256SUMS | sha256sum -c - >/dev/null) ||
        fail "the checksum of $file is wrong"
    tar -xzf "$tmp/$file" -C "$tmp"
    sh "$tmp"/rakitra-waf-*-musl/install.sh
}

# The whole script is read before anything runs, also when the download stops halfway.
main() {
    [ "$(uname -s)" = Linux ] || fail "Rakitra WAF needs Linux. For other systems, use Docker"
    [ "$(id -u)" = 0 ] || fail "run this as root, for example with sudo"
    arch=$(uname -m)
    case "$arch" in
        x86_64 | aarch64) ;;
        arm64) arch=aarch64 ;;
        *) fail "there is no program for a $arch processor" ;;
    esac
    has curl || has wget || fail "install curl first"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    if has apk; then
        with_apk
    elif has apt-get && new_glibc; then
        with_apt
    elif has dnf && new_glibc; then
        with_dnf
    else
        with_archive
    fi

    if has rc-service && ! has systemctl; then
        start="sudo rc-update add rakitra-waf && sudo rc-service rakitra-waf start"
    else
        start="sudo systemctl enable --now rakitra-waf"
    fi
    cat <<EOF

$(rakitra-waf --version) is installed. What to do next:

1. Make sure that nothing else uses ports 80 and 443, then start it:
   $start
2. Create your account:
   sudo rakitra-waf init
3. Open the panel on your own domain, or protect your first application:
   https://waf.rakitra.app/docs/installation/first-setup/
EOF
}

main
