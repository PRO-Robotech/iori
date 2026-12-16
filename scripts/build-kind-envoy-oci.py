#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Build a pinned local linux/amd64 Envoy Gateway OCI layout for Kind.

Requires native Go 1.27.5, a populated local Go module cache, GNU patch,
and the pinned Alpine OCI-format Docker archive used for the Kaname image.
The module zip and the repository's HMAC patch are verified before use.
"""

import argparse
import datetime
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zipfile

SCRIPTS = Path(__file__).resolve().parent
OCI = runpy.run_path(str(SCRIPTS / "build-kind-kaname-oci.py"))
PATCH = SCRIPTS.parent / "deploy/kind-mvp/prerequisites/envoy/patches/oidc-hmac-from-openbao-agent.patch"
PATCH_DIGEST = "sha256:d21a613d4323197386c709ba1d12bf0b531584ac3952b7864b0e65818a0732dd"
SOURCE_DIGEST = "sha256:08a35f38d247f2d0b16f36590cbb5ca5a650a2c951bbedac44a421472cc73c7a"
MODULE = "github.com/envoyproxy/gateway"
UPSTREAM_VERSION = "v1.10.1"
VERSION = f"{UPSTREAM_VERSION}-iori.1"
REVISION = "e2c83b25ec870dfaec99f116ef971ddc08c8b075"
CREATED = "2026-12-10T01:46:17Z"
EPOCH = int(datetime.datetime.fromisoformat(CREATED).timestamp())
GO_VERSION = "go1.27.5"
BINARY = "envoy-gateway"
GO_FLAGS = ("-mod=readonly", "-trimpath", "-buildvcs=false")
TESTS = {
    "./internal/oidchmac": ("TestReadFileAcceptsExactly32RawBytes", "TestReadFileFailsWithoutRegularFile"),
    "./internal/provider/kubernetes": (
        "TestMissingOIDCHMACAbortsGatewayClassReconciliation",
        "TestProjectedOIDCHMACIsTheOnlyValueUnderTheReservedName",
    ),
    "./internal/gatewayapi/runner": ("TestLoadTLSConfig_HostMode",),
}


def pinned_bytes(path, digest):
    contents = path.read_bytes()
    actual = OCI["sha256"](io.BytesIO(contents))
    if actual != digest:
        raise ValueError(f"Unexpected digest for {path.name}: expected {digest}, got {actual}")
    return contents


def prepare_source(module_zip, scratch):
    patch = pinned_bytes(PATCH, PATCH_DIGEST)
    source_zip = pinned_bytes(module_zip, SOURCE_DIGEST)
    module_directory = f"{MODULE}@{UPSTREAM_VERSION}"
    with zipfile.ZipFile(io.BytesIO(source_zip)) as archive:
        if any(not name.startswith(module_directory + "/") for name in archive.namelist()):
            raise ValueError(f"Expected the {module_directory} Go module zip")
        archive.extractall(scratch)
    source = scratch / module_directory
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], input=patch, cwd=source, check=True)
    return source


def build_binary(source, go, scratch):
    # Leave the caller's GOMODCACHE, GOPATH, and GOCACHE available for offline use.
    go_env = {
        **os.environ,
        "CGO_ENABLED": "0",
        "GOAMD64": "v1",
        "GOARCH": "amd64",
        "GOCACHEPROG": "",
        "GOENV": "off",
        "GOEXPERIMENT": "",
        "GOFIPS140": "off",
        "GOFLAGS": "",
        "GONOPROXY": "none",
        "GOOS": "linux",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTELEMETRYDIR": str(scratch / "telemetry"),
        "GOTOOLCHAIN": "local",
        "GOVCS": "*:off",
        "GOWORK": "off",
        "SOURCE_DATE_EPOCH": str(EPOCH),
    }
    go_env.pop("GOROOT", None)
    go = str(go)
    version = subprocess.check_output([go, "version"], cwd=source, env=go_env, text=True).strip()
    if version != f"go version {GO_VERSION} linux/amd64":
        raise ValueError(f"Expected native {GO_VERSION} linux/amd64 to run the unit checks, got {version}")

    for package, tests in TESTS.items():
        pattern = "^(" + "|".join(tests) + ")$"
        subprocess.run([go, "test", *GO_FLAGS, "-count=1", "-v", "-run", pattern, package],
                       cwd=source, env=go_env, check=True)

    version_package = f"{MODULE}/internal/cmd/version"
    ldflags = (f"-s -w -buildid= -linkmode=internal -X {version_package}.envoyGatewayVersion={VERSION}"
               f" -X {version_package}.gitCommitID={REVISION}")
    binary = scratch / BINARY
    subprocess.run([go, "build", *GO_FLAGS, "-ldflags", ldflags, "-o", str(binary), "./cmd/envoy-gateway"],
                   cwd=source, env=go_env, check=True)
    reported = json.loads(subprocess.check_output([str(binary), "version", "--output=json"], cwd=source, env=go_env))
    expected = {"envoyGatewayVersion": VERSION, "gitCommitID": REVISION, "golangVersion": GO_VERSION}
    if any(reported.get(key) != value for key, value in expected.items()):
        raise ValueError("The built Envoy Gateway did not report the pinned version, revision, and Go version")
    return binary


def envoy_layer(destination, binary, license_file):
    with tarfile.open(destination, "w", format=tarfile.USTAR_FORMAT) as layer:
        for source, path, mode in (
            (binary, f"usr/local/bin/{BINARY}", 0o755),
            (license_file, "usr/share/licenses/envoy-gateway/LICENSE", 0o644),
        ):
            header = tarfile.TarInfo(path)
            header.mtime = EPOCH
            header.mode = mode
            header.size = source.stat().st_size
            with source.open("rb") as data:
                layer.addfile(header, data)


def assemble(layout, base, app):
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    layers = [OCI["put_blob"](blobs, layer, OCI["LAYER_TYPE"]) for layer in (base, app)]
    labels = {
        "org.opencontainers.image.base.digest": OCI["ALPINE_MANIFEST_DIGEST"],
        "org.opencontainers.image.base.name": "docker.io/library/alpine:3",
        "org.opencontainers.image.revision": REVISION,
        "org.opencontainers.image.source": f"https://{MODULE}",
        "org.opencontainers.image.title": BINARY,
        "org.opencontainers.image.version": VERSION,
        "io.iori.envoy-gateway.source.digest": SOURCE_DIGEST,
        "io.iori.envoy-gateway.patch.digest": PATCH_DIGEST,
    }
    config = OCI["put_json_blob"](layout, blobs, OCI["CONFIG_TYPE"], {
        **OCI["PLATFORM"],
        "created": CREATED,
        "config": {
            "Entrypoint": [f"/usr/local/bin/{BINARY}"],
            "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "Labels": labels,
            "User": "65532:65532",
        },
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"] for layer in layers]},
    })
    manifest = OCI["put_json_blob"](layout, blobs, OCI["MANIFEST_TYPE"], {
        "schemaVersion": 2,
        "mediaType": OCI["MANIFEST_TYPE"],
        "config": config,
        "layers": layers,
        "annotations": labels,
    })
    OCI["write_json"](layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
    OCI["write_json"](layout / "index.json", {
        "schemaVersion": 2,
        "mediaType": OCI["INDEX_TYPE"],
        "manifests": [{
            **manifest,
            "platform": OCI["PLATFORM"],
            "annotations": {"org.opencontainers.image.ref.name": BINARY},
        }],
    })
    return manifest["digest"]


def build(module_zip, alpine_archive, go, output):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"OCI output already exists: {output}")
    with tempfile.TemporaryDirectory(prefix="envoy-oci-", dir=output.parent) as directory:
        scratch = Path(directory)
        source = prepare_source(module_zip, scratch)
        base = scratch / "alpine.tar"
        OCI["extract_alpine_layer"](alpine_archive, base)
        binary = build_binary(source, go, scratch)
        app = scratch / "envoy.tar"
        envoy_layer(app, binary, source / "LICENSE")
        layout = scratch / "oci"
        digest = assemble(layout, base, app)
        layout.rename(output)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module_zip", type=Path, help="local pinned Envoy Gateway v1.10.1 Go module zip")
    parser.add_argument("output_directory", type=Path, help="new path for the Envoy Gateway OCI layout")
    parser.add_argument("--go", required=True, type=Path, help="path to the local Go 1.27.5 executable")
    parser.add_argument("--alpine-archive", required=True, type=Path, help="OCI-format Docker archive of the pinned Alpine")
    args = parser.parse_args()
    output = args.output_directory.parent.resolve() / args.output_directory.name
    try:
        digest = build(args.module_zip.resolve(), args.alpine_archive.resolve(), args.go.resolve(), output)
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"{digest}  {output}")


if __name__ == "__main__":
    main()
