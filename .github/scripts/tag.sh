#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Usage: tag.sh
# Makes the tag of a new version on the newest commit of main, and starts the workflow "release"
# from it. Does nothing when the version in Cargo.toml has a tag already.
# The workflow "tag" uses it. Needs gh, and the merge commit with both parents.
set -eu
cd "$(dirname "$0")/../.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo "::error::Cargo.toml has no version"; exit 1; }
tag=v$version
if [ -n "$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$tag" \
    --jq ".[] | select(.ref == \"refs/tags/$tag\") | .ref")" ]; then
    echo "$tag exists already, so there is nothing to release"
    exit 0
fi

# Only what CI has tested: the merge has to be the same as the end of the release branch.
by_hand="See \"Make a release\" in docs/development/releasing.md to make the tag by hand."
commit=$(git rev-parse HEAD)
tested=$(git rev-parse --verify --quiet HEAD^2) || {
    echo "::error::This is not the merge of a pull request. $by_hand"
    exit 1
}
git diff --quiet "$tested" "$commit" || {
    echo "::error::main has changes that the release branch did not have. $by_hand"
    exit 1
}
passed=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow ci.yml --commit "$tested" \
    --event pull_request --status success --json databaseId --jq length)
[ "$passed" -gt 0 ] || {
    echo "::error::CI has not passed for $tested. Run this again when it has."
    exit 1
}

object=$(gh api "repos/$GITHUB_REPOSITORY/git/tags" -f tag="$tag" -f message="$tag" \
    -f object="$commit" -f type=commit --jq .sha)
gh api "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/tags/$tag" -f sha="$object" --silent
echo "Made $tag on $commit"

# GitHub does not start a workflow for a tag that another workflow made. Starting it from the tag
# keeps the signer that people check: release.yml@refs/tags/v...
start() { gh workflow run release.yml --repo "$GITHUB_REPOSITORY" --ref "$tag"; }
start || { sleep "${RETRY_AFTER:-10}" && start; } || {
    echo "::error::$tag was made, but the release did not start: gh workflow run release.yml --ref $tag"
    exit 1
}
