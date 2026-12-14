#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -gt 1 || ($# -eq 1 && $1 != --check) ]]; then
    echo "Usage: $0 [--check]" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
api_path=kacho/cloud/iori/v1
export GOWORK=off GOTOOLCHAIN=go1.26.12

"$repo/scripts/build-proto.sh" "$scratch/contracts.binpb"

cat > "$scratch/buf.gen.yaml" <<'EOF'
version: v2
plugins:
  - local: [go, run, google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11]
    out: api
    opt: paths=source_relative
  - local: [go, run, google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2]
    out: api
    opt: paths=source_relative
  - local: [go, run, github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-grpc-gateway@v2.30.0]
    out: api
    opt:
      - paths=source_relative
      - generate_unbound_methods=false
EOF

cd "$scratch"
go run github.com/bufbuild/buf/cmd/buf@v1.72.0 generate contracts.binpb \
    --template buf.gen.yaml \
    --path "$api_path/iori_service.proto" \
    --path "$api_path/resources.proto"

if [[ $# -eq 1 ]]; then
    diff -ru "$repo/pkg/api" "$scratch/api"
else
    mkdir -p -- "$repo/pkg/api/$api_path"
    cp -- "$scratch/api/$api_path/"*.go "$repo/pkg/api/$api_path/"
fi
