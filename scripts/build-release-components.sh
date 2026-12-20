#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 022

if [[ $# -ne 2 || ! ${1:-} =~ ^[0-9a-f]{40}$ || -z ${2:-} ]]; then
    echo "Usage: $0 EXACT_COMMIT_SHA NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi

revision=$1
output_argument=$2
while [[ $output_argument != / && $output_argument == */ ]]; do
    output_argument=${output_argument%/}
done
parent=$(cd -- "$(dirname -- "$output_argument")" && pwd -P)
name=$(basename -- "$output_argument")
if [[ $name == . || $name == .. || $name == / ]]; then
    echo "Choose a new output directory" >&2
    exit 2
fi
output="$parent/$name"
if [[ -e $output || -L $output ]]; then
    echo "Output already exists" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
if [[ $(git --no-replace-objects -C "$repo" cat-file -t "$revision") != commit ]]; then
    echo "The requested revision must be a local commit object" >&2
    exit 2
fi
source_epoch=$(git --no-replace-objects -C "$repo" show --no-patch --format=%ct "$revision")
if [[ ! $source_epoch =~ ^[0-9]+$ ]]; then
    echo "The source commit has an invalid timestamp" >&2
    exit 2
fi

export GOWORK=off GOTOOLCHAIN=local GOENV=off GOFLAGS= GOEXPERIMENT= GOFIPS140=off CGO_ENABLED=0
export SOURCE_DATE_EPOCH="$source_epoch" LC_ALL=C TZ=UTC
unset GOOS GOARCH GOAMD64 TAR_OPTIONS
go_version=$(go env GOVERSION)
if [[ $go_version != go1.26.12 ]]; then
    echo "Go 1.26.12 is required to build release components" >&2
    exit 2
fi

stage=$(mktemp -d "$parent/.iori-release.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
source_dir="$stage/source"
bundle="$stage/bundle"
binaries="$stage/binaries"
mkdir -p -- "$source_dir" "$binaries" "$bundle/contracts" "$bundle/evidence" "$stage/tmp"
export TMPDIR="$stage/tmp"
# Read pinned objects without the checkout's local archive attributes.
objects=$(git --no-replace-objects -C "$repo" rev-parse --path-format=absolute --git-path objects)
git init --quiet --bare --template= --object-format=sha1 "$stage/archive.git"
GIT_ATTR_NOSYSTEM=1 GIT_OBJECT_DIRECTORY="$objects" git --no-replace-objects \
    --git-dir="$stage/archive.git" -c core.attributesFile=/dev/null archive --format=tar "$revision" |
    tar -x --no-same-owner -f - -C "$source_dir"
if ! cmp -s -- "${BASH_SOURCE[0]}" "$source_dir/scripts/build-release-components.sh"; then
    echo "Use the build-release-components.sh committed at the requested revision" >&2
    exit 2
fi

(
    cd -- "$source_dir"
    for component in iori iori-launch iori-portal iori-wal-owner \
        iori-vault-role-owner iori-workload-readback iori-workload-plan-owner \
        iori-workload-effect-owner iori-job-effect-owner iori-api iori-placement-owner iori-retired-route-owner \
        iori-route-effect-owner iori-runtime-guard iori-adapter \
        iori-vault-projection-owner iori-workload-profile-owner iori-controller; do
        linker_flags=-buildid=
        if [[ $component == iori ]]; then
            linker_flags+=" -X main.clientRevision=$revision"
        fi
        GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -buildvcs=false -mod=readonly -trimpath -ldflags="$linker_flags" \
            -o "$binaries/$component" "./cmd/$component"
        go version -m "$binaries/$component" | sed '1d' > "$bundle/evidence/$component.go-version-m.txt"
    done
    # Build the sample in its own module, with the same pinned toolchain and
    # reproducible Linux target. It has no dependencies on the Iori CLI.
    GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -C examples/config-secret-postgres \
        -buildvcs=false -mod=readonly -trimpath -ldflags=-buildid= -o "$binaries/iori-notes" .
    go version -m "$binaries/iori-notes" | sed '1d' > "$bundle/evidence/iori-notes.go-version-m.txt"
    bash ./scripts/build-proto.sh "$bundle/contracts/iori.pb" "$bundle/contracts/kaname-registration.pb"
    cmp -- "$bundle/contracts/kaname-registration.pb" deploy/iori/files/kind/kaname-registration.pb
)

python3 "$source_dir/scripts/build-release-oci.py" "$source_dir" "$binaries" "$bundle" "$revision" "$source_epoch" "$go_version"
mv -T --no-clobber -- "$bundle" "$output"
if [[ -d $bundle ]]; then
    echo "Output appeared during the build and was left untouched" >&2
    exit 2
fi
printf '%s\n' "$output"
