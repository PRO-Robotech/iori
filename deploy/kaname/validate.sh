#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [KANAME_GIT_REPOSITORY]" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
kaname_repo=$(cd -- "${1:-"$repo/../kaname"}" && pwd)
kaname_pin=979a77fc8f713938e019e0b34ee5e5b16e853ab3
export GOWORK=off

if [[ $(git -C "$kaname_repo" rev-parse --verify "$kaname_pin^{commit}") != "$kaname_pin" ]]; then
    echo "The local Kaname Git repository must contain $kaname_pin" >&2
    exit 1
fi

cd "$repo"
if [[ $(go list -mod=readonly -m -f '{{if not .Replace}}{{.Version}}{{end}}' github.com/PRO-Robotech/kaname) != *-${kaname_pin:0:12} ]] ||
   [[ $(go list -mod=readonly -m -f '{{if not .Replace}}{{.Version}}{{end}}' github.com/PRO-Robotech/corelib) != v1.16.1 ]]; then
    echo "The Iori Go module pins differ from the reviewed Kaname/corelib revisions" >&2
    exit 1
fi
go test -mod=readonly -count=1 -v ./internal/cmd/protocontract -run '^TestKanamePolicyDescriptors$'

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git -C "$kaname_repo" archive "$kaname_pin" | tar -x -C "$scratch"
mkdir "$scratch/iori-catalog-validator"
cp "$repo/deploy/kaname/publication_test.go.source" "$scratch/iori-catalog-validator/publication_test.go"
cd "$scratch"
IORI_REPO="$repo" go test -mod=readonly -count=1 -v ./iori-catalog-validator -run '^TestIoriPublication$'
