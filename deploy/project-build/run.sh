#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077

if [[ $# -ne 5 ]]; then
    printf '%s\n' 'Usage: run.sh BUILD_SCRIPT LOCAL_GIT_CHECKOUT OUTPUT TLS_DIRECTORY SCRATCH_PARENT' >&2
    exit 2
fi

: "${IORI_PROJECT_REVISION:?Set the exact source revision}"
: "${IORI_PROJECT_IMAGE:?Set the OCI image tag}"
: "${IORI_BUILDKIT_ENDPOINT:?Set the remote BuildKit TCP endpoint}"
: "${IORI_BUILDKIT_SERVER_NAME:?Set the BuildKit TLS server name}"

if [[ ! $IORI_BUILDKIT_ENDPOINT =~ ^tcp://[a-zA-Z0-9.-]+:[0-9]+$ ||
      ! $IORI_BUILDKIT_SERVER_NAME =~ ^[a-zA-Z0-9.-]+$ ]]; then
    printf '%s\n' 'Use a TCP BuildKit host and port with an explicit TLS server name' >&2
    exit 2
fi
tls_directory=$(cd -- "$4" && pwd -P)
if [[ $tls_directory == *,* ]]; then
    printf '%s\n' 'The Buildx TLS directory must not contain commas' >&2
    exit 2
fi
for file in ca.crt tls.crt tls.key; do
    if [[ ! -r $tls_directory/$file || ! -s $tls_directory/$file ]]; then
        printf 'Required BuildKit TLS material is missing: %s\n' "$file" >&2
        exit 2
    fi
done

state=$(mktemp -d -- "$5/iori-buildx.XXXXXXXX")
export DOCKER_CONFIG="$state/docker" BUILDX_CONFIG="$state/buildx" TMPDIR="$5"
mkdir -- "$DOCKER_CONFIG" "$BUILDX_CONFIG"
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_AUTH_CONFIG BUILDKIT_HOST BUILDX_BUILDER
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL='' GIT_TERMINAL_PROMPT=0

builder=iori-project-remote
docker buildx create --name "$builder" --driver remote \
    --driver-opt "cacert=$tls_directory/ca.crt,cert=$tls_directory/tls.crt,key=$tls_directory/tls.key,servername=$IORI_BUILDKIT_SERVER_NAME" \
    "$IORI_BUILDKIT_ENDPOINT" >/dev/null

export BUILDX_BUILDER=$builder
exec /bin/bash "$1" "$2" "$IORI_PROJECT_REVISION" "$IORI_PROJECT_IMAGE" "$3"
