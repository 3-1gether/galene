#!/bin/sh
# Publishes every crate of the workspace to crates.io, dependencies first.
# CI runs it for a tag vX.Y.Z (.github/workflows/release.yml), or again by hand with
#   gh workflow run release.yml -f tag=vX.Y.Z
# Try it first with
#   scripts/release.sh v0.1.0 --dry-run
set -eu
tag=${1:?usage: scripts/release.sh vX.Y.Z [cargo publish options]}
shift
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
if [ "$tag" != "v$version" ]; then
    echo "The tag $tag doesn't match the version in Cargo.toml ($version)." >&2
    exit 1
fi
# What's published must be exactly what was tagged (a run by hand checks out main).
if ! git diff --quiet "$tag" HEAD -- crates Cargo.toml Cargo.lock; then
    echo "The crates differ from $tag: publish a new version instead." >&2
    exit 1
fi
# A crate whose version is already on crates.io is skipped, so a release that stopped halfway (crates.io
# limits how many new crates may be published in a short time) can simply run again.
skip='' left=0
for name in $(cargo metadata --no-deps --format-version 1 | python3 -c 'import json, sys; print(*(p["name"] for p in json.load(sys.stdin)["packages"]))'); do
    path=$(printf %s "$name" | cut -c1-2)/$(printf %s "$name" | cut -c3-4)/$name
    if curl -sf "https://index.crates.io/$path" | grep -q "\"vers\":\"$version\""; then
        echo "$name $version is already on crates.io: skipped"
        skip="$skip --exclude $name"
    else
        left=$((left + 1))
    fi
done
if [ "$left" -eq 0 ]; then
    echo "Every crate of $version is already on crates.io."
    exit 0
fi
# shellcheck disable=SC2086 # one word per --exclude and crate name
cargo publish --workspace --locked $skip "$@"
