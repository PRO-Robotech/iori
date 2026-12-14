#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
unset CDPATH

fail() {
    local code=$1
    shift
    printf '%s\n' "$*" >&2
    exit "$code"
}

if [[ $# -ne 5 || ! ${2:-} =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ || -z ${4:-} || -z ${5:-} ]]; then
    fail 2 "Usage: $0 BUILD_DIRECTORY EXACT_COMMIT_SHA IMAGE_TAG SIGNING_KEY_REF PUBLIC_KEY_FILE"
fi

build=$(cd -- "$1" && pwd -P) || fail 2 "Choose an existing build output directory"
revision=$2
image=$3
signing_key=$4
public_key=$5
if [[ $build == *:* || ! -f $build/image.oci.tar || ! -f $build/receipt.json || ! -r $public_key || ! -f $public_key ]]; then
    fail 2 "An OCI archive, its build receipt, and a local verification key are required"
fi

for tool in python3 skopeo cosign sha256sum; do
    command -v "$tool" >/dev/null || fail 2 "$tool is required to publish a signed image"
done

sign_options=()
verify_options=()
signing_config=${IORI_IMAGE_SIGNING_CONFIG:-}
trusted_root=${IORI_IMAGE_TRUSTED_ROOT:-}
if [[ -n $signing_config || -n $trusted_root ]]; then
    if [[ ! -f $signing_config || ! -r $signing_config || ! -f $trusted_root || ! -r $trusted_root ]]; then
        fail 2 "Set both IORI_IMAGE_SIGNING_CONFIG and IORI_IMAGE_TRUSTED_ROOT to readable files"
    fi
    sign_options+=(--signing-config "$signing_config" --trusted-root "$trusted_root")
    verify_options+=(--trusted-root "$trusted_root")
fi

if ! digest=$(python3 - "$build/receipt.json" "$revision" "$image" <<'PY'
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

receipt_path, revision, image = sys.argv[1:]
repository, separator, tag = image.rpartition(":")
registry, slash, repository_path = repository.partition("/")
host = urlsplit("//" + registry)
if (not separator or not slash or not host.hostname or host.username is not None or host.password is not None
        or host.path or host.query or host.fragment or "@" in repository
        or (host.hostname != "localhost" and "." not in host.hostname and ":" not in registry)
        or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", repository_path)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag)):
    sys.exit("Use an explicitly tagged OCI image with a registry hostname")

try:
    receipt = json.loads(Path(receipt_path).read_text())
    if (receipt["revision"], receipt["image"], receipt["platform"], receipt["archive"]) != (
        revision, image, "linux/amd64", "image.oci.tar",
    ) or not re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["digest"]):
        sys.exit("Build receipt does not match the requested commit, image, or platform")
    print(receipt["digest"])
except (OSError, ValueError, KeyError, TypeError):
    sys.exit("Could not read a valid build receipt")
PY
); then
    fail 2 "Image publication refused before copying"
fi

archive="oci-archive:$build/image.oci.tar"
skopeo_platform=(skopeo --override-os linux --override-arch amd64)
if ! archive_hash=$("${skopeo_platform[@]}" inspect --raw "$archive" | sha256sum); then
    fail 3 "Could not read the OCI manifest from the build archive"
fi
if [[ $digest != "sha256:${archive_hash%% *}" ]]; then
    fail 3 "OCI archive digest differs from the build receipt"
fi

copied_digest=$(mktemp)
trap 'rm -f -- "$copied_digest"' EXIT
if ! "${skopeo_platform[@]}" copy --preserve-digests --digestfile "$copied_digest" "$archive" "docker://$image" >&2; then
    fail 4 "Could not publish the OCI image"
fi
if [[ $(cat -- "$copied_digest") != "$digest" ]]; then
    fail 4 "Published OCI digest differs from the build receipt"
fi

subject="${image%:*}@$digest"
# Admission resolves signature referrers in the subject's own repository.
unset COSIGN_REPOSITORY
if ! cosign sign --yes --key "$signing_key" "${sign_options[@]}" "$subject" >&2; then
    fail 5 "Could not sign the published OCI image"
fi
if ! cosign verify --key "$public_key" "${verify_options[@]}" "$subject" >/dev/null; then
    fail 6 "Could not verify the published OCI image signature"
fi

printf '%s\n' "$subject"
