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

check_oras_registry_tls() {
    local help
    if ! help=$(oras "$@" --help 2>/dev/null) ||
        [[ $help != *--ca-file* || $help != *--cert-file* || $help != *--key-file* ]]; then
        fail 2 "ORAS $* must support --ca-file, --cert-file, and --key-file for trusted-build with registry mTLS"
    fi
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

registry_tls_authority=${IORI_BUILD_REGISTRY_AUTHORITY:-}
skopeo_registry_options=()
cosign_registry_options=()
oras_registry_options=()
if [[ -v IORI_BUILD_REGISTRY_TLS_DIR || -v IORI_BUILD_REGISTRY_AUTHORITY ]]; then
    registry_tls_dir=${IORI_BUILD_REGISTRY_TLS_DIR:-}
    if [[ -z $registry_tls_dir || -z $registry_tls_authority ]]; then
        fail 2 "Set both IORI_BUILD_REGISTRY_TLS_DIR and IORI_BUILD_REGISTRY_AUTHORITY for registry mTLS"
    fi
    if [[ ! -d $registry_tls_dir || ! -r $registry_tls_dir || ! -x $registry_tls_dir ]] ||
        ! registry_tls_dir=$(cd -- "$registry_tls_dir" 2>/dev/null && pwd -P); then
        fail 2 "IORI_BUILD_REGISTRY_TLS_DIR must be a readable, searchable directory"
    fi
    ca_file="$registry_tls_dir/ca.crt"
    cert_file="$registry_tls_dir/client.cert"
    key_file="$registry_tls_dir/client.key"
    for file in "$ca_file" "$cert_file" "$key_file"; do
        if [[ ! -f $file || ! -r $file || ! -s $file ]]; then
            fail 2 "IORI_BUILD_REGISTRY_TLS_DIR requires readable, nonempty ca.crt, client.cert, and client.key files"
        fi
    done
    skopeo_registry_options=(--dest-tls-verify=true --dest-cert-dir "$registry_tls_dir")
    cosign_registry_options=(--registry-cacert "$ca_file" --registry-client-cert "$cert_file" --registry-client-key "$key_file")
    oras_registry_options=(--ca-file "$ca_file" --cert-file "$cert_file" --key-file "$key_file")
fi

profile=${IORI_IMAGE_ADMISSION_PROFILE-base}
statement=${IORI_IMAGE_BUILD_STATEMENT:-}
build_policy=${IORI_IMAGE_BUILD_POLICY:-}
case "$profile" in
    base) ;;
    trusted-build)
        command -v oras >/dev/null || fail 2 "ORAS is required for trusted-build"
        if [[ ! -f $statement || ! -r $statement || ! -f $build_policy || ! -r $build_policy ]]; then
            fail 2 "Set IORI_IMAGE_BUILD_STATEMENT and IORI_IMAGE_BUILD_POLICY to readable files"
        fi
        ;;
    *) fail 2 "IORI_IMAGE_ADMISSION_PROFILE must be base or trusted-build" ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
signing_config=${IORI_IMAGE_SIGNING_CONFIG:-}
trusted_root=${IORI_IMAGE_TRUSTED_ROOT:-}
if [[ -n $signing_config || -n $trusted_root ]] &&
    [[ ! -f $signing_config || ! -r $signing_config || ! -f $trusted_root || ! -r $trusted_root ]]; then
    fail 2 "Set both IORI_IMAGE_SIGNING_CONFIG and IORI_IMAGE_TRUSTED_ROOT to readable files"
fi

if ! digest=$(python3 - "$build/receipt.json" "$revision" "$image" "$registry_tls_authority" \
    "$profile" "$statement" "$build_policy" "$work" <<'PY'
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

receipt_path, revision, image, tls_authority, profile, statement_path, policy_path, work = sys.argv[1:]
repository, separator, tag = image.rpartition(":")
registry, slash, repository_path = repository.partition("/")
host = urlsplit("//" + registry)
if (not separator or not slash or not host.hostname or host.username is not None or host.password is not None
        or host.path or host.query or host.fragment or "@" in repository
        or (host.hostname != "localhost" and "." not in host.hostname and ":" not in registry)
        or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", repository_path)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag)):
    sys.exit("Use an explicitly tagged OCI image with a registry hostname")
if tls_authority:
    if tls_authority != registry:
        sys.exit("IORI_BUILD_REGISTRY_AUTHORITY must exactly match the destination registry host and port")
    # The OCI clients rewrite these aliases to different registry hosts.
    if (registry in ("docker.io", "index.docker.io")
            or not re.fullmatch(r"(?:[a-zA-Z0-9][a-zA-Z0-9.-]*|\[[a-fA-F0-9:.]+\])(?::[0-9]{1,5})?", registry)):
        sys.exit("Registry mTLS requires a direct destination registry authority")
    try:
        if host.port == 0:
            raise ValueError("zero port")
    except ValueError:
        sys.exit("Registry mTLS requires a valid destination registry port")

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def invalid_constant(_value):
    raise ValueError("invalid JSON number")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read_limited(filename, limit):
    with Path(filename).open("rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("evidence size")
    return content


def stage_statement(digest):
    policy_raw = read_limited(policy_path, 64 << 10)
    raw = read_limited(statement_path, 512 << 10)
    policy = json.loads(policy_raw.decode("utf-8"), object_pairs_hook=unique_object,
                        parse_constant=invalid_constant)
    statement = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                           parse_constant=invalid_constant)
    if (type(policy["version"]) is not int or policy["version"] != 1
            or not isinstance(policy["externalParameters"], dict)
            or not all(isinstance(policy[key], str) and policy[key].strip() == policy[key] and policy[key]
                       for key in ("sourceUri", "builderId", "buildType"))):
        raise ValueError("build policy")
    if (statement["_type"] != "https://in-toto.io/Statement/v1"
            or statement["predicateType"] != "https://slsa.dev/provenance/v1"
            or statement["subject"] != [{"name": repository, "digest": {"sha256": digest[7:]}}]
            or not revision.strip("0")):
        raise ValueError("build subject")
    predicate = statement["predicate"]
    definition = predicate["buildDefinition"]
    if (predicate["runDetails"]["builder"]["id"] != policy["builderId"]
            or definition["buildType"] != policy["buildType"]
            or canonical(definition["externalParameters"]) != canonical(policy["externalParameters"])):
        raise ValueError("builder or build parameters")
    dependencies = definition["resolvedDependencies"]
    if (not isinstance(dependencies, list)
            or [entry.get("digest") for entry in dependencies if entry.get("uri") == policy["sourceUri"]]
                != [{"gitCommit": revision}]):
        raise ValueError("source revision or dependency")
    (Path(work) / "statement.json").write_bytes(raw)


try:
    receipt = json.loads(Path(receipt_path).read_text())
    if (receipt["revision"], receipt["image"], receipt["platform"], receipt["archive"]) != (
        revision, image, "linux/amd64", "image.oci.tar",
    ) or not re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["digest"]):
        sys.exit("Build receipt does not match the requested commit, image, or platform")
    digest = receipt["digest"]
except (OSError, ValueError, KeyError, TypeError):
    sys.exit("Could not read a valid build receipt")
if profile == "trusted-build":
    try:
        stage_statement(digest)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        sys.exit("Build statement does not match the requested image, source commit, or approved build policy")
print(digest)
PY
); then
    fail 2 "Image publication refused before copying"
fi

# Admission resolves signature referrers in the subject's own repository.
unset COSIGN_REPOSITORY

if [[ $profile == trusted-build && -n $registry_tls_authority ]]; then
    check_oras_registry_tls attach
    check_oras_registry_tls discover
    check_oras_registry_tls manifest fetch
    check_oras_registry_tls blob fetch
fi

archive="oci-archive:$build/image.oci.tar"
skopeo_platform=(skopeo --override-os linux --override-arch amd64)
if ! "${skopeo_platform[@]}" inspect --raw "$archive" > "$work/image-manifest.json"; then
    fail 3 "Could not read the OCI manifest from the build archive"
fi
archive_hash=$(sha256sum < "$work/image-manifest.json")
if [[ $digest != "sha256:${archive_hash%% *}" ]]; then
    fail 3 "OCI archive digest differs from the build receipt"
fi

verify_options=()
if [[ -z $signing_config ]]; then
    signing_config="$work/signing-config.json"
    trusted_root="$work/trusted-root.json"
    if ! cosign signing-config create --out "$signing_config" >&2 ||
        ! cosign trusted-root create --out "$trusted_root" >&2; then
        fail 2 "Could not create key-only Cosign signing and verification materials"
    fi
    verify_options+=(--insecure-ignore-tlog=true --insecure-ignore-sct=true)
elif [[ $profile == trusted-build ]]; then
    if ! cp -- "$signing_config" "$work/signing-config.json" ||
        ! cp -- "$trusted_root" "$work/trusted-root.json"; then
        fail 2 "Could not stage trusted-build signing and verification materials"
    fi
    signing_config="$work/signing-config.json"
    trusted_root="$work/trusted-root.json"
fi
if [[ $profile == trusted-build ]]; then
    if ! cp -- "$public_key" "$work/build.pub"; then
        fail 2 "Could not stage the trusted-build verification key"
    fi
    public_key="$work/build.pub"
fi
sign_options=(--signing-config "$signing_config" --trusted-root "$trusted_root")
verify_options=(--trusted-root "$trusted_root" "${verify_options[@]}")

copied_digest="$work/copied-digest"
if ! "${skopeo_platform[@]}" copy --preserve-digests --digestfile "$copied_digest" \
    "${skopeo_registry_options[@]}" "$archive" "docker://$image" >&2; then
    fail 4 "Could not publish the OCI image"
fi
if [[ $(cat -- "$copied_digest") != "$digest" ]]; then
    fail 4 "Published OCI digest differs from the build receipt"
fi

subject="${image%:*}@$digest"
if ! cosign sign --yes --key "$signing_key" "${sign_options[@]}" "${cosign_registry_options[@]}" "$subject" >&2; then
    fail 5 "Could not sign the published OCI image"
fi
if ! cosign verify --key "$public_key" "${verify_options[@]}" "${cosign_registry_options[@]}" "$subject" >/dev/null; then
    fail 6 "Could not verify the published OCI image signature"
fi

if [[ $profile == trusted-build ]]; then
    bundle_media_type=application/vnd.dev.sigstore.bundle.v0.3+json
    provenance_type=https://slsa.dev/provenance/v1
    bundle="$work/provenance.bundle.json"
    verify_statement=(cosign verify-blob-attestation --type slsaprovenance1
        --key "$public_key" "${verify_options[@]}")
    if ! cosign attest-blob --yes --key "$signing_key" "${sign_options[@]}" \
        --statement "$work/statement.json" --bundle "$bundle" "$work/image-manifest.json" >&2; then
        fail 5 "Could not sign the trusted build statement"
    fi
    if ! "${verify_statement[@]}" --bundle "$bundle" "$work/image-manifest.json" >/dev/null; then
        fail 6 "Could not verify the signed build statement"
    fi

    if ! (
        cd -- "$work"
        oras attach --distribution-spec v1.1-referrers-api --artifact-type "$bundle_media_type" \
            "${oras_registry_options[@]}" \
            --annotation dev.sigstore.bundle.content=dsse-envelope \
            --annotation "dev.sigstore.bundle.predicateType=$provenance_type" \
            --export-manifest referrer.json "$subject" "provenance.bundle.json:$bundle_media_type"
    ) >&2; then
        fail 5 "Could not attach the signed build statement to the image"
    fi

    referrer_hash=$(sha256sum < "$work/referrer.json")
    referrer_digest="sha256:${referrer_hash%% *}"
    bundle_hash=$(sha256sum < "$bundle")
    bundle_digest="sha256:${bundle_hash%% *}"
    repository=${subject%@*}
    if ! oras discover --distribution-spec v1.1-referrers-api --artifact-type "$bundle_media_type" \
            "${oras_registry_options[@]}" --format json --depth 1 "$subject" > "$work/referrers.json" ||
        ! oras manifest fetch "${oras_registry_options[@]}" \
            --output "$work/remote-referrer.json" "$repository@$referrer_digest" >&2 ||
        ! cmp -s -- "$work/referrer.json" "$work/remote-referrer.json"; then
        fail 6 "Could not read back the published provenance referrer"
    fi
    if ! python3 - "$work" "$digest" "$referrer_digest" "$bundle_digest" "$bundle_media_type" <<'PY'
import json
from pathlib import Path
import sys

path, subject, referrer, bundle, media_type = sys.argv[1:]
work = Path(path)
try:
    manifest = json.loads((work / "remote-referrer.json").read_text())
    listing = json.loads((work / "referrers.json").read_text())
    layers = manifest["layers"]
    if (listing["digest"] != subject
            or [row["artifactType"] for row in listing["referrers"] if row["digest"] == referrer] != [media_type]
            or manifest["artifactType"] != media_type or manifest["subject"]["digest"] != subject
            or len(layers) != 1 or layers[0]["digest"] != bundle or layers[0]["mediaType"] != media_type):
        raise ValueError("provenance referrer")
except (OSError, ValueError, KeyError, TypeError):
    sys.exit("Published provenance referrer differs from the expected subject or bundle")
PY
    then
        fail 6 "Could not verify the published provenance link"
    fi
    if ! oras blob fetch "${oras_registry_options[@]}" \
            --output "$work/remote-provenance.bundle.json" "$repository@$bundle_digest" >&2 ||
        ! cmp -s -- "$bundle" "$work/remote-provenance.bundle.json" ||
        ! "${verify_statement[@]}" --bundle "$work/remote-provenance.bundle.json" "$work/image-manifest.json" >/dev/null; then
        fail 6 "Could not verify the published provenance bundle"
    fi
fi

printf '%s\n' "$subject"
