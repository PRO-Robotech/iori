#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077

# Run from the Iori source checkout. Only this dependency comes from the offline proxy.
module=github.com/PRO-Robotech/kaname
version=v0.0.0-20261215183205-f564026b1a97
commit=f564026b1a9776b19a08a781a6ddbbd8fe239764
inputs=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../inputs" && pwd -P)
archive="$inputs/kaname-f564026b-source.tar"
printf '%s  %s\n' 2f3f299c09f3d490ab3a4d0bd97db3e8f18b30a50bce993cc3e20d8de9abe2a9 "$archive" | sha256sum --check -
awk -v mod="$module" -v pin="$version" '$1 == mod && $2 == pin { found = 1 } END { exit !found }' go.mod
grep -Fqx "$module $version h1:PNjX4PvGGj2DraT+y/cZLwUfZNmGVWMiG2/uPI3Jvgc=" go.sum
grep -Fqx "$module $version/go.mod h1:ZgZz3kuzGzHE2mT6iHUvWfJ14b6X+14OCEXV8ztml8U=" go.sum

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar --no-same-owner -xf "$archive" -C "$work"
repo="$work/kaname-f564026b.git"
git -C "$repo" fsck --full --strict
test "$(git -C "$repo" rev-parse HEAD)" = "$commit"
test "$(git -C "$repo" rev-parse 'HEAD^{tree}')" = f6baf357ee3dae4374c8ae697e26a124e0d37cb7

proxy="$work/proxy"
dir="$proxy/github.com/!p!r!o-!robotech/kaname/@v"
mkdir -p "$dir"
git -C "$repo" show "$commit:go.mod" > "$dir/$version.mod"
printf '{"Version":"%s","Time":"2026-12-15T18:32:05Z"}\n' "$version" > "$dir/$version.info"
git -C "$repo" archive --format=zip --prefix="$module@$version/" -o "$dir/$version.zip" "$commit"
# Go module sums include every ZIP entry. Git also writes directory entries.
zip -q -d "$dir/$version.zip" '*/'
GOWORK=off GOPROXY="file://$proxy" GONOPROXY=none go mod download "$module@$version"
