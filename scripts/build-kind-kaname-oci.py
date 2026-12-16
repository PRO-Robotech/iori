#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Build the pinned Kaname Kind image as a local linux/amd64 OCI layout.

Use a local Go 1.26.12 toolchain and prepopulated Go module cache.
Supply an OCI archive from `docker image save alpine:3` containing the
pinned Alpine index and its linux/amd64 image. This tool validates the
archive and checks the uncompressed root filesystem layer.
"""

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

REVISION = "f564026b1a9776b19a08a781a6ddbbd8fe239764"
GO_VERSION = "go1.26.12"
ALPINE_REPO_DIGEST = "sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6"
ALPINE_MANIFEST_DIGEST = "sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395"
ALPINE_DIFF_ID = "sha256:74d97c428c51a828f9051a7a40a53ff1fc99e54fc30323ce36760701b0b7f711"
ALPINE_RELEASE = b"3.24.2\n"
PLATFORM = {"os": "linux", "architecture": "amd64"}
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar"
BINARIES = {"kaname": "./cmd/kaname", "kaname-migrator": "./cmd/migrator"}


def sha256(source):
    return "sha256:" + hashlib.file_digest(source, "sha256").hexdigest()


def archive_file(archive, name):
    member = archive.getmember(name)
    if not member.isfile():
        raise ValueError(f"Expected a regular archive member: {name}")
    return archive.extractfile(member)


def read_archive_blob(archive, digest):
    with archive_file(archive, "blobs/sha256/" + digest.removeprefix("sha256:")) as source:
        contents = source.read()
    if sha256(io.BytesIO(contents)) != digest:
        raise ValueError(f"Unexpected Docker archive blob digest for {digest}")
    return contents


def extract_alpine_layer(docker_archive, destination):
    with tarfile.open(docker_archive, "r:") as archived_image:
        index = json.loads(read_archive_blob(archived_image, ALPINE_REPO_DIGEST))
        if not any(entry["platform"] == PLATFORM and entry["digest"] == ALPINE_MANIFEST_DIGEST
                   for entry in index["manifests"]):
            raise ValueError("Missing the pinned linux/amd64 manifest in the Alpine index")
        image = json.loads(read_archive_blob(archived_image, ALPINE_MANIFEST_DIGEST))
        config = json.loads(read_archive_blob(archived_image, image["config"]["digest"]))
        if any(config.get(key) != value for key, value in PLATFORM.items()):
            raise ValueError("Expected a linux/amd64 Alpine image")
        if config["rootfs"] != {"type": "layers", "diff_ids": [ALPINE_DIFF_ID]}:
            raise ValueError("Unexpected Alpine root filesystem DiffID")
        layer, = image["layers"]
        if layer["mediaType"] != LAYER_TYPE + "+gzip":
            raise ValueError("Expected the pinned gzip-compressed Alpine layer")
        contents = gzip.decompress(read_archive_blob(archived_image, layer["digest"]))

    digest = sha256(io.BytesIO(contents))
    if digest != ALPINE_DIFF_ID:
        raise ValueError(f"Unexpected Alpine layer digest: {digest}")

    with tarfile.open(fileobj=io.BytesIO(contents), mode="r:") as layer:
        with archive_file(layer, "etc/alpine-release") as source:
            if source.read() != ALPINE_RELEASE:
                raise ValueError("Unexpected Alpine release")
        busybox = layer.getmember("bin/busybox")
        if not busybox.isfile() or not busybox.mode & 0o111:
            raise ValueError("Expected the Alpine BusyBox executable")
        for name in ("bin/sh", "bin/sleep"):
            applet = layer.getmember(name)
            if not applet.issym() or applet.linkname not in ("busybox", "/bin/busybox"):
                raise ValueError(f"Expected a BusyBox applet: {name}")
        with archive_file(layer, "etc/ssl/certs/ca-certificates.crt") as source:
            certificates = source.read()
        if b"-----BEGIN CERTIFICATE-----" not in certificates or b"-----END CERTIFICATE-----" not in certificates:
            raise ValueError("Missing Alpine CA bundle")
    destination.write_bytes(contents)


def build_binaries(repository, go, scratch):
    git = ["git", "-C", str(repository)]
    git_env = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}
    epoch = int(subprocess.check_output(git + ["show", "-s", "--format=%ct", REVISION], env=git_env))
    source = scratch / "source"
    source.mkdir()
    archive = scratch / "source.tar"
    with archive.open("wb") as output:
        subprocess.run(git + ["archive", "--format=tar", REVISION], stdout=output, env=git_env, check=True)
    with tarfile.open(archive, "r:") as snapshot:
        snapshot.extractall(source, filter="data")
    archive.unlink()

    go_env = {
        **os.environ,
        "CGO_ENABLED": "0",
        "GOAMD64": "v1",
        "GOARCH": PLATFORM["architecture"],
        "GOENV": "off",
        "GOEXPERIMENT": "",
        "GOFLAGS": "",
        "GONOPROXY": "none",
        "GOOS": PLATFORM["os"],
        "GOPROXY": "off",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
    }
    go_env.pop("GOROOT", None)
    go = str(go)
    version = subprocess.check_output([go, "version"], cwd=source, env=go_env, text=True).strip()
    if not version.startswith(f"go version {GO_VERSION} "):
        raise ValueError(f"Expected {GO_VERSION}, got {version}")

    for name, package in BINARIES.items():
        ldflags = "-s -w -buildid="
        if name == "kaname":
            ldflags += f" -X main.buildVersion={REVISION[:8]} -X main.buildRevision={REVISION}"
        subprocess.run(
            [go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", ldflags,
             "-o", str(scratch / name), package],
            cwd=source, env=go_env, check=True,
        )
    return epoch


def kaname_layer(destination, binaries, epoch):
    with tarfile.open(destination, "w", format=tarfile.USTAR_FORMAT) as layer:
        directory = tarfile.TarInfo("etc/kacho")
        directory.type = tarfile.DIRTYPE
        directory.mtime = epoch
        directory.mode = 0o755
        layer.addfile(directory)

        revision = (REVISION + "\n").encode("ascii")
        marker = tarfile.TarInfo("etc/kacho/image-revision")
        marker.size = len(revision)
        marker.mtime = epoch
        marker.mode = 0o644
        layer.addfile(marker, io.BytesIO(revision))

        for name in BINARIES:
            binary = binaries / name
            header = tarfile.TarInfo(f"usr/local/bin/{name}")
            header.mtime = epoch
            header.mode = 0o755
            header.size = binary.stat().st_size
            with binary.open("rb") as file:
                layer.addfile(header, file)


def write_json(path, value):
    path.write_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def put_blob(blobs, source, media_type):
    with source.open("rb") as file:
        digest = sha256(file)
    size = source.stat().st_size
    source.rename(blobs / digest.removeprefix("sha256:"))
    return {"mediaType": media_type, "digest": digest, "size": size}


def put_json_blob(layout, blobs, media_type, value):
    temporary = layout / ".blob.json"
    write_json(temporary, value)
    return put_blob(blobs, temporary, media_type)


def assemble(layout, base, app, epoch):
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    layers = [put_blob(blobs, layer, LAYER_TYPE) for layer in (base, app)]
    labels = {
        "org.opencontainers.image.base.digest": ALPINE_MANIFEST_DIGEST,
        "org.opencontainers.image.base.name": "docker.io/library/alpine:3",
        "org.opencontainers.image.revision": REVISION,
        "org.opencontainers.image.title": "kaname",
        "org.opencontainers.image.version": REVISION[:8],
    }
    created = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    config = put_json_blob(layout, blobs, CONFIG_TYPE, {
        **PLATFORM,
        "created": created,
        "config": {
            "Entrypoint": ["/usr/local/bin/kaname"],
            "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "Labels": labels,
            "User": "65532:65532",
        },
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"] for layer in layers]},
    })
    manifest = put_json_blob(layout, blobs, MANIFEST_TYPE, {
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": config,
        "layers": layers,
        "annotations": labels,
    })
    write_json(layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
    write_json(layout / "index.json", {
        "schemaVersion": 2,
        "mediaType": INDEX_TYPE,
        "manifests": [{
            **manifest,
            "platform": PLATFORM,
            "annotations": {"org.opencontainers.image.ref.name": "kaname"},
        }],
    })
    return manifest["digest"]


def build(repository, docker_archive, go, output):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"OCI output already exists: {output}")
    with tempfile.TemporaryDirectory(prefix="kaname-oci-", dir=output.parent) as directory:
        scratch = Path(directory)
        base = scratch / "alpine.tar"
        extract_alpine_layer(docker_archive, base)
        epoch = build_binaries(repository, go, scratch)
        app = scratch / "kaname.tar"
        kaname_layer(app, scratch, epoch)
        layout = scratch / "oci"
        digest = assemble(layout, base, app, epoch)
        layout.rename(output)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kaname_repository", type=Path, help="local Git repository that contains the pinned commit")
    parser.add_argument("output_directory", type=Path, help="new path for the kaname OCI layout")
    parser.add_argument("--alpine-archive", required=True, type=Path, help="OCI-format docker image save archive")
    parser.add_argument("--go", required=True, type=Path, help="path to the local Go 1.26.12 executable")
    args = parser.parse_args()
    output = args.output_directory.parent.resolve() / args.output_directory.name
    try:
        digest = build(args.kaname_repository.resolve(), args.alpine_archive.resolve(), args.go.resolve(), output)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"{digest}  {output}")


if __name__ == "__main__":
    main()
