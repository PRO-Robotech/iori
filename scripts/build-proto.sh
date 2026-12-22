#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 OUTPUT_DESCRIPTOR_SET [KANAME_REGISTRATION_DESCRIPTOR_SET]" >&2
    exit 2
fi

outputs=()
for output in "$@"; do
    if [[ $output != /* ]]; then
        output="$PWD/$output"
    fi
    outputs+=("$output")
done

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

cd "$repo"
export GOWORK=off
kaname_module=github.com/PRO-Robotech/kaname
version=$(go list -m -mod=readonly -f '{{if not .Replace}}{{.Version}}{{end}}' "$kaname_module")
if [[ -z $version ]] || ! awk -v module="$kaname_module" -v version="$version" '
    $1 == module && $3 ~ /^h1:/ {
        if ($2 == version) archive = 1
        if ($2 == version "/go.mod") metadata = 1
    }
    END { exit !(archive && metadata) }
' go.sum; then
    echo "The selected Kaname module must be pinned in go.sum and must not be replaced" >&2
    exit 1
fi

# Seed from the regular module cache, downloading using the application's Go settings if needed.
go mod download "$kaname_module@$version"
proxy=$(python3 -c 'from pathlib import Path; import sys; print((Path(sys.argv[1]) / "cache/download").as_uri())' "$(go env GOMODCACHE)")
# Verify the actual ZIP against go.sum with a fresh cache, independent of the
# ordinary cache's stored zip hash. This pass reads only from the local proxy.
# Reuse the toolchain selected above. Running the original go shim with a new
# GOMODCACHE can unpack a second, read-only toolchain into the disposable cache.
selected_go="$(go env GOROOT)/bin/go"
if ! download=$(GOTOOLCHAIN=local GOMODCACHE="$scratch/cache" GOPROXY="$proxy" GONOPROXY=none GOSUMDB=off \
    "$selected_go" mod download -modcacherw -json "$kaname_module@$version"); then
    printf '%s\n' "$download" >&2
    exit 1
fi
zip=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["Zip"])' <<< "$download")

go run -mod=readonly ./internal/cmd/protocontract proto "$zip" "$kaname_module@$version/proto" "${outputs[@]}"
