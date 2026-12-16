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
kaname_source_pin=f564026b1a9776b19a08a781a6ddbbd8fe239764
export GOWORK=off

if [[ $(git -C "$kaname_repo" rev-parse --verify "$kaname_source_pin^{commit}") != "$kaname_source_pin" ]]; then
    echo "The local Kaname Git repository must contain $kaname_source_pin" >&2
    exit 1
fi
kaname_timestamp=$(TZ=UTC git -C "$kaname_repo" show -s --date=format-local:%Y%m%d%H%M%S --format=%cd "$kaname_source_pin")
kaname_version="v0.0.0-$kaname_timestamp-${kaname_source_pin:0:12}"

cd "$repo"
if [[ $(go list -mod=readonly -m -f '{{if not .Replace}}{{.Version}}{{end}}' github.com/PRO-Robotech/kaname) != "$kaname_version" ]] ||
   [[ $(go list -mod=readonly -m -f '{{if not .Replace}}{{.Version}}{{end}}' github.com/PRO-Robotech/corelib) != v1.16.3 ]]; then
    echo "The Iori Go module pins differ from the reviewed Kaname/corelib revisions" >&2
    exit 1
fi
go test -mod=readonly -count=1 -v ./internal/cmd/protocontract -run '^TestKanamePolicyDescriptors$'

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git -C "$kaname_repo" archive "$kaname_source_pin" | tar -x -C "$scratch"
mkdir "$scratch/iori-catalog-validator"
cp "$repo/deploy/kaname/publication_test.go.source" "$scratch/iori-catalog-validator/publication_test.go"
cd "$scratch"
IORI_REPO="$repo" go test -mod=readonly -count=1 -v ./iori-catalog-validator -run '^TestIoriPublication$'
