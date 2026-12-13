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

if [[ $# -ne 4 || ! ${2:-} =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ || -z ${3:-} || -z ${4:-} ]]; then
    fail 2 "Usage: $0 LOCAL_GIT_CHECKOUT EXACT_COMMIT_SHA IMAGE_TAG NEW_OUTPUT_DIRECTORY"
fi

repo=$(cd -- "$1" && pwd -P) || fail 2 "Choose an existing local Git checkout"
revision=$2
image=$3
output_argument=$4
while [[ $output_argument != / && $output_argument == */ ]]; do
    output_argument=${output_argument%/}
done
parent=$(cd -- "$(dirname -- "$output_argument")" && pwd -P) || fail 2 "The output parent directory must exist"
name=$(basename -- "$output_argument")
if [[ $name == . || $name == .. || $name == / ]]; then
    fail 2 "Choose a new output directory"
fi
output="$parent/$name"
if [[ -e $output || -L $output ]]; then
    fail 2 "Output already exists"
fi

# Pin the repository to the argument even when invoked from a Git hook.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_ATTR_SOURCE
export GIT_NO_LAZY_FETCH=1
source_git=(git --no-replace-objects -C "$repo")
object_format=$("${source_git[@]}" rev-parse --show-object-format 2>/dev/null) || fail 2 "Choose a local Git checkout"
case "$object_format" in
    sha1) revision_length=40 ;;
    sha256) revision_length=64 ;;
    *) fail 2 "Unsupported Git object format" ;;
esac
if [[ ${#revision} -ne $revision_length || $("${source_git[@]}" rev-parse --verify "$revision^{commit}" 2>/dev/null) != "$revision" ]]; then
    fail 2 "The requested revision must be a local commit object"
fi
objects=$("${source_git[@]}" rev-parse --path-format=absolute --git-path objects)
source_modes=$("${source_git[@]}" ls-tree --full-tree -r --format='%(objectmode)' "$revision")
if [[ $'\n'"$source_modes"$'\n' == *$'\n160000\n'* ]]; then
    fail 2 "The requested commit contains Git submodules"
fi
dockerfile_name=Dockerfile
dockerfile_mode=$("${source_git[@]}" ls-tree --full-tree --format='%(objectmode)' "$revision" -- "$dockerfile_name")
if [[ -z $dockerfile_mode ]]; then
    dockerfile_name=dockerfile
    dockerfile_mode=$("${source_git[@]}" ls-tree --full-tree --format='%(objectmode)' "$revision" -- "$dockerfile_name")
fi
case "$dockerfile_mode" in
    100644|100755|120000) method=dockerfile ;;
    '') method=railpack ;;
    *) fail 2 "The root $dockerfile_name must be a regular file" ;;
esac

stage=$(mktemp -d "$parent/.iori-project.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
source_dir="$stage/source"
bundle="$stage/bundle"
mkdir -- "$source_dir" "$bundle"
unset TAR_OPTIONS
# Give the isolated archive repository priority over export rules in the source tree.
git init --quiet --bare --template= --object-format="$object_format" "$stage/archive.git"
mkdir -p -- "$stage/archive.git/info"
printf '* -export-ignore -export-subst\n' > "$stage/archive.git/info/attributes"
if ! GIT_ATTR_NOSYSTEM=1 GIT_OBJECT_DIRECTORY="$objects" git --no-replace-objects \
    --git-dir="$stage/archive.git" -c core.attributesFile=/dev/null -c tar.umask=0022 \
    archive --format=tar "$revision" |
    tar -x --no-same-owner --same-permissions -f - -C "$source_dir"; then
    fail 2 "Could not materialize the requested Git commit"
fi

command -v python3 >/dev/null || fail 2 "Python 3 is required to verify the OCI export"
docker buildx version >/dev/null || fail 2 "Docker Buildx with an OCI-capable builder is required"
platform=linux/amd64
railpack_version=
railpack_frontend=
node_version=
if [[ $method == dockerfile ]]; then
    recipe=$(realpath -e -- "$source_dir/$dockerfile_name") || fail 2 "The root $dockerfile_name cannot be read"
    if [[ $recipe != "$source_dir/"* || ! -f $recipe ]]; then
        fail 2 "The root $dockerfile_name must resolve to a regular file inside the commit"
    fi
    build_definition=(--file "$source_dir/$dockerfile_name")
else
    railpack_version=0.46.1
    railpack_frontend=ghcr.io/railwayapp/railpack-frontend@sha256:b496b103f716c43992c61bb525411f505942136811c336b30329421a038a59ef
    command -v railpack >/dev/null || fail 2 "Railpack $railpack_version is required when the commit has neither Dockerfile nor dockerfile at its root"
    if [[ $(railpack --version) != "railpack version $railpack_version" ]]; then
        fail 2 "Install Railpack $railpack_version for the pinned BuildKit frontend"
    fi
    prepare_args=(--error-missing-start --plan-out "$stage/railpack-plan.json" --info-out "$stage/railpack-info.json")
    if [[ -v IORI_RAILPACK_NODE_VERSION ]]; then
        node_version=$IORI_RAILPACK_NODE_VERSION
        if [[ ! $node_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            fail 2 "IORI_RAILPACK_NODE_VERSION must be an exact Node.js version (X.Y.Z)"
        fi
        prepare_args+=(--env "RAILPACK_NODE_VERSION=$node_version")
    fi
    mkdir -- "$stage/railpack-config" "$stage/railpack-cache" "$stage/railpack-data"
    # The local planner must not read through source symlinks into the host.
    if ! find "$source_dir" -type l -print0 | while IFS= read -r -d '' link; do
        IFS= read -r -d '' target < <(realpath -mz -- "$link") || exit 1
        if [[ $target != "$source_dir" && $target != "$source_dir/"* ]]; then
            exit 1
        fi
    done; then
        fail 2 "The source contains a symlink pointing outside the commit"
    fi
    if ! env -i PATH="$PATH" HOME="${HOME:-}" XDG_CONFIG_HOME="$stage/railpack-config" \
        XDG_CACHE_HOME="$stage/railpack-cache" XDG_DATA_HOME="$stage/railpack-data" \
        railpack prepare "${prepare_args[@]}" "$source_dir" >&2; then
        fail 3 "Railpack could not prepare a build plan with a start command"
    fi
    build_definition=(--build-arg "BUILDKIT_SYNTAX=$railpack_frontend" --file "$stage/railpack-plan.json")
    if [[ -n $node_version ]]; then
        export RAILPACK_NODE_VERSION="$node_version"
        build_definition+=(--secret id=RAILPACK_NODE_VERSION,env=RAILPACK_NODE_VERSION)
    fi
fi

if ! (
    cd -- "$bundle"
    docker buildx build --platform "$platform" --tag "$image" --provenance=false --sbom=false \
        --label "org.opencontainers.image.revision=$revision" \
        --annotation "manifest:org.opencontainers.image.revision=$revision" \
        --metadata-file "$stage/buildx-metadata.json" --output type=oci,dest=image.oci.tar \
        "${build_definition[@]}" "$source_dir" >&2
); then
    fail 4 "Buildx failed to build the $method source or export the OCI image"
fi

if ! python3 - "$bundle" "$stage" "$revision" "$method" "$image" "$platform" \
    "$railpack_version" "$railpack_frontend" "$node_version" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

bundle, stage = map(Path, sys.argv[1:3])
revision, method, image, platform, railpack_version, frontend, expected_node = sys.argv[3:]
metadata = json.loads((stage / "buildx-metadata.json").read_text())
digest = metadata["containerimage.digest"]
os_name, architecture = platform.split("/")


def sha256(content):
    return "sha256:" + hashlib.sha256(content).hexdigest()


def load_blob(archive, descriptor, *, metadata=True):
    digest, size = descriptor["digest"], descriptor["size"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Invalid OCI descriptor digest")
    member = archive.getmember("blobs/sha256/" + digest.removeprefix("sha256:"))
    if not member.isfile() or type(size) is not int or member.size != size:
        raise ValueError("OCI blob size or type does not match its descriptor")
    with archive.extractfile(member) as entry:
        if hashlib.file_digest(entry, "sha256").hexdigest() != digest.removeprefix("sha256:"):
            raise ValueError("OCI blob hash does not match its descriptor")
        if metadata:
            entry.seek(0)
            return json.load(entry)


with tarfile.open(bundle / "image.oci.tar", "r:") as archive:
    with archive.extractfile("index.json") as entry:
        root_index = entry.read()
    index = json.loads(root_index)
    if sha256(root_index) == digest:
        descriptor = index
    else:
        matching = [entry for entry in index["manifests"] if entry["digest"] == digest]
        if len(matching) != 1:
            raise ValueError("Buildx digest does not identify exactly one OCI index entry")
        descriptor = load_blob(archive, matching[0])
    if "manifests" in descriptor:
        candidates = [
            entry for entry in descriptor["manifests"]
            if not entry.get("platform")
            or (entry["platform"].get("os"), entry["platform"].get("architecture")) == (os_name, architecture)
        ]
        if len(candidates) != 1:
            raise ValueError("OCI index does not select exactly one image for " + platform)
        descriptor = load_blob(archive, candidates[0])
    config = load_blob(archive, descriptor["config"])
    if (config["os"], config["architecture"]) != (os_name, architecture):
        raise ValueError("OCI image configuration does not match the requested platform")
    if descriptor.get("annotations", {}).get("org.opencontainers.image.revision") != revision:
        raise ValueError("OCI image manifest does not identify the source commit")
    for layer in descriptor["layers"]:
        load_blob(archive, layer, metadata=False)

receipt = {
    "revision": revision,
    "method": method,
    "image": image,
    "platform": platform,
    "digest": digest,
    "archive": "image.oci.tar",
}
if method == "railpack":
    info = json.loads((stage / "railpack-info.json").read_text())
    receipt["railpackVersion"] = railpack_version
    receipt["railpackFrontend"] = frontend
    receipt["detectedProviders"] = info.get("detectedProviders") or []
    node = info.get("resolvedPackages", {}).get("node")
    if expected_node and "node" in receipt["detectedProviders"] and not node:
        raise ValueError("Railpack did not report the resolved Node.js version")
    if node:
        if expected_node and node["resolvedVersion"] != expected_node:
            raise ValueError("Railpack resolved a different Node.js version than requested")
        receipt["nodeVersion"] = {"requested": node["requestedVersion"], "resolved": node["resolvedVersion"]}
(bundle / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
PY
then
    fail 5 "Could not verify the OCI image export"
fi

mv -T --no-clobber -- "$bundle" "$output"
if [[ -d $bundle ]]; then
    fail 2 "Output appeared during the build and was left untouched"
fi
printf '%s\n' "$output"
