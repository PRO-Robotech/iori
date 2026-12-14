#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 OUTPUT_DESCRIPTOR_SET" >&2
    exit 2
fi

output=$1
if [[ $output != /* ]]; then
    output="$PWD/$output"
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
kaname_repo=https://github.com/PRO-Robotech/kaname.git
kaname_commit=c6a9a0d513bb9957e395435aa65e965127b4b161
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

git -C "$scratch" init --quiet
GIT_TERMINAL_PROMPT=0 git -C "$scratch" fetch --quiet --depth=1 "$kaname_repo" "$kaname_commit"
if [[ $(git -C "$scratch" rev-parse FETCH_HEAD) != "$kaname_commit" ]]; then
    echo "Kaname fetch did not resolve to the pinned commit" >&2
    exit 1
fi
git -C "$scratch" archive "$kaname_commit" proto/kaname | tar -x -C "$scratch"

cd "$repo"
GOWORK=off go run -mod=readonly ./internal/cmd/protocontract proto "$scratch/proto" "$output"
