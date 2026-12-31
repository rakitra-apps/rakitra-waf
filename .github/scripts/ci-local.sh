#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Usage: ci-local.sh [--packages]
# Runs the checks of .github/workflows/ci.yml on this computer, before a push. See CONTRIBUTING.md.
set -u
cd "$(dirname "$0")/../.." || exit 1

logs=$(mktemp -d)
left_out="eBPF (Linux only)"

# Keeps going after a failure, so that one run shows everything that is wrong.
check() {
    name=$1
    shift
    if "$@" >"$logs/$name.log" 2>&1; then
        echo "ok      $name"
    else
        echo "FAILED  $name, see $logs/$name.log"
        echo "$name" >>"$logs/failed"
    fi
}

commits() {
    status=0
    sh .github/scripts/check-branch.sh "$(git branch --show-current)" || status=1
    for commit in $(git rev-list --no-merges origin/develop..HEAD); do
        git log -1 --format=%B "$commit" >"$logs/message.txt"
        sh .githooks/commit-msg "$logs/message.txt" || status=1
    done
    return "$status"
}

web() {
    (
        cd web &&
            pnpm install --frozen-lockfile &&
            cp src/lib/api/schema.d.ts "$logs/schema.d.ts" &&
            pnpm api &&
            cmp src/lib/api/schema.d.ts "$logs/schema.d.ts" &&
            pnpm check && pnpm test && pnpm build
    )
}

website() {
    (cd website && pnpm install --frozen-lockfile && pnpm check && pnpm build)
}

packages() {
    docker build -f deploy/docker/Dockerfile --target packages --output dist . &&
        docker build -f deploy/docker/Dockerfile -t rakitra-waf . &&
        sh deploy/docker/test.sh docker || return 1
    for image in debian:bookworm-slim ubuntu:24.04 fedora:latest; do
        docker run --rm -v "$PWD/dist:/dist:ro" -v "$PWD/deploy/package:/test:ro" \
            "$image" sh /test/test.sh || return 1
    done
    docker build -f deploy/docker/Dockerfile --target offline --output dist/offline . &&
        docker run --rm --network none -v "$PWD/dist/offline:/dist:ro" \
            -v "$PWD/deploy/package:/test:ro" almalinux:9 sh /test/test.sh offline
}

set -- "${1:-}"
with_packages=$1
set --
if [ -z "${RAKITRA_WAF_TEST_REDIS:-}" ]; then
    set -- "$@" --skip two_servers_count_one_limit_together
    left_out="$left_out, shared limits (no RAKITRA_WAF_TEST_REDIS)"
fi
if [ -z "${RAKITRA_WAF_TEST_PEBBLE:-}" ]; then
    set -- "$@" --skip obtains_and_keeps_a_certificate --skip proves_domains_with_dns \
        --skip leaves_no_proof_after_a_failure
    left_out="$left_out, Let's Encrypt (no RAKITRA_WAF_TEST_PEBBLE)"
fi

check gitflow commits
check format cargo fmt --all --check
check dependencies cargo deny check &
check web web &
check website website &
check clippy cargo clippy --workspace --all-targets --locked -- -D warnings
wait
# Alone: some tests are about time, and fail on a busy computer.
check test sh .github/scripts/test.sh "$@"
# Uses the panel and the program that were built above.
if [ -n "${CHROME:-}" ] || [ -e /usr/bin/google-chrome ] || [ -e "/Applications/Google Chrome.app" ]; then
    check pages node web/scripts/check-pages.js target/debug/rakitra-waf ${CHROME:+"$CHROME"}
else
    left_out="$left_out, pages of the panel in a browser (no Chrome, or its path in CHROME)"
fi
check release-check cargo xtask release-check
if [ "$with_packages" = --packages ]; then
    check packages packages
else
    left_out="$left_out, packages (add --packages)"
fi

echo "Left out: $left_out"
[ ! -e "$logs/failed" ] || {
    echo "Failed: $(tr '\n' ' ' <"$logs/failed")"
    exit 1
}
