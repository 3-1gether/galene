#!/bin/sh
# Publishes every crate of the workspace to crates.io, dependencies first.
# CI runs it for a tag vX.Y.Z (.github/workflows/release.yml); try it first with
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
cargo publish --workspace --locked "$@"
