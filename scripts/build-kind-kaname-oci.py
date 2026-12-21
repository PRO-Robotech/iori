#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Build the pinned Kaname Kind image as a local linux/amd64 OCI layout.

Use a local Kaname Git repository, Go 1.26.12 toolchain, and prepopulated
Go module cache. The pinned Kaname source receives a verified Iori patch.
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
import re
import subprocess
import tarfile
import tempfile

REVISION = "f564026b1a9776b19a08a781a6ddbbd8fe239764"
PATCH = Path(__file__).resolve().parent.parent / (
    "deploy/kind-mvp/prerequisites/kaname-runtime/patches/openbao-private-material.patch"
)
PATCH_DIGEST = "sha256:9187d75a08ff28dbe7dad97d7d8c9e3de2c8561cce2f22ad9876de08fd76d68f"
PATCH_LABEL = "io.iori.kaname.patch.digest"
NATIVE_RUNTIME = PATCH.parent.parent / "native-runtime.json"
NATIVE_LABEL = "io.iori.kaname.native-runtime.digest"
NATIVE_MODEL_MIGRATION = b"internal/migrations/20261220130000_model_installation_receipt.sql"
NATIVE_PATCH_PATHS = {
    "native-wrapping-key-files.patch": {
        *(f"cmd/kaname/{name}.go".encode() for name in (
            "loginlane", "sa_key_issuance_warning_reach_test", "signing", "signing_key_command",
            "signing_key_agent_test", "signing_key_command_integration_test", "signing_key_command_test",
            "signing_wrapping_key_refusal_test",
        )),
        b"internal/baokeys/store.go",
        *(f"internal/apps/kaname/config/{name}.go".encode() for name in (
            "authn", "config", "defaults", "load", "validate", "wrapping_key_files",
            "wrapping_key_file_linux", "wrapping_key_file_linux_test", "wrapping_key_file_other",
        )),
    },
    "native-model-publication.patch": {
        *(f"cmd/migrator/{name}.go".encode() for name in (
            "main", "model", "model_database", "model_input", "model_install", "model_startup",
            "model_test", "module_roles_gen1", "module_seed_approval",
        )),
        NATIVE_MODEL_MIGRATION,
        b"internal/repo/kaname/pg/metadata_user_readiness.go",
        b"internal/apps/kaname/api/access_binding/permanent_project_trigger_graph_integration_test.go",
        b"internal/testsupport/authoritycallbacks/footprint.go",
    },
}
TOTP_MIGRATION = b"internal/migrations/20261216120000_totp_seed_generations_in_bao.sql"
MAIL_MIGRATION = b"internal/migrations/20261217120000_mail_code_references.sql"
OPERATION_MIGRATION = b"internal/migrations/20261217130000_operation_key_delivery.sql"
TICKET_MIGRATION = b"internal/migrations/20261217140000_authority_ticket_receipts.sql"
GRANT_MIGRATION = b"internal/migrations/20261217150000_iori_database_grant_read.sql"
WITHDRAWAL_MIGRATION = b"internal/migrations/20261220050000_iori_environment_withdrawal.sql"
PATCH_MIGRATIONS = (TOTP_MIGRATION, MAIL_MIGRATION, OPERATION_MIGRATION, TICKET_MIGRATION, GRANT_MIGRATION,
                    WITHDRAWAL_MIGRATION)
# Iori's database read and environment withdrawal share the versioned child
# registration RPC, generated REST surface and initial authorization catalog.
CHILD_REGISTRATION_CONTRACT = {
    b"internal/apps/kaname/seed/embedded/permission_catalog.json": (
        "b790e7df5177c0a517c028afd337076956f592d320d18c3bb2a533b289ef9dfc",
        "4d6d8b2a39e233ead607c6d3257b3bf2995f531af8c47de3d73e814934a259cf",
    ),
    b"pkg/api/kaname/cloud/iam/v1/child_registration_service.pb.go": (
        "2af18130f9d5b25a14721d8130a77fc1f4a682f5917f9dbcf1d66d4b3c529cfd",
        "661c5fb02bf11bf7094a1b91416f55774cfb3a786f2731ea23bb2e8906e8da4f",
    ),
    b"pkg/api/kaname/cloud/iam/v1/child_registration_service.pb.gw.go": (
        "6086e0f75f6d2ca234925cb8c34404da29430100380ffd4bfcbc0f01ed2f7ac9",
        "c45f11317af0a05534e4c7eca6c9d893faca9b4c654031b92223d520eb416284",
    ),
    b"pkg/api/kaname/cloud/iam/v1/child_registration_service_grpc.pb.go": (
        "15cbc032dc9df8cf082e6988efb20074298989f0d2da504ebe0c84b3061f00e7",
        "623483e0d2839ada7d4b1c2b9ed2a47cefaa782490e09bddd898609b4c146091",
    ),
    b"proto/kaname/cloud/iam/v1/child_registration_service.proto": (
        "88969fc05c93c64e8d228668d6f24f07083f36e621c89a50a7b3c7366959a51f",
        "058b0884ab05d43a83b077ed8f96600dcffe376b53dfc407cd8287c6f7c83a90",
    ),
}
ENVIRONMENT_WITHDRAWAL_FILES = frozenset({
    WITHDRAWAL_MIGRATION,
    b"cmd/kaname/iori_environment_withdrawal.go",
    b"internal/apps/kaname/api/child_registration/iori_withdrawal.go",
    b"internal/repo/kaname/pg/iori_environment_withdrawal.go",
    b"internal/ioriwithdrawal/certificates.go",
    b"internal/ioriwithdrawal/config.go",
    b"internal/ioriwithdrawal/proof.go",
})
# Only the measured replacement of the temporary upgrade table is allowed
# in the historical project migration. Its version and function bodies stay fixed.
PROJECT_MIGRATION = b"internal/migrations/20261215123000_project_scoped_child_registration.sql"
PROJECT_ORIGINAL = "d6396cf8100e202adcf711a1a94138329ed16dd7f217336d0e9a7569bad84565"
PROJECT_RESULT = "18c1db10e84840d05b5f7d95f0183047989fca6bd23dd11106b9a5b14d2d9e56"
# The pinned tree already contains the interactive client test. Only permit
# adding its missing entry to the test roster, never changing the chart here.
DEPLOY_ROSTER = b"deploy/delivery_roster_test.go"
ROSTER_ORIGINAL = "ee65d24995709116e41f23b731984b2f4759daa03deef46749719fd837e5fb04"
ROSTER_RESULT = "0c0256489947e8311304f18b9f35719ec106dff4ca5f61dd429e4969388679e8"
PATCH_TARGET = re.compile(
    rb"(?:cmd/kaname|internal)/(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.go"
)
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


def git_environment(home):
    return {
        "PATH": os.defpath,
        "LC_ALL": "C",
        "HOME": str(home),
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }


def export_source(repository, scratch):
    git_env = git_environment(scratch)
    objects = subprocess.check_output(
        ["git", "-C", str(repository), "rev-parse", "--path-format=absolute", "--git-path", "objects"], env=git_env,
    )
    # Use only the object store from Kaname. In particular, git archive would
    # also read info/attributes from the checkout's Git directory.
    archive_repository = scratch / "archive.git"
    subprocess.run(["git", "init", "--bare", "--quiet", "--object-format=sha1", "--template=", str(archive_repository)],
                   env=git_env, check=True)
    git_env["GIT_OBJECT_DIRECTORY"] = os.fsdecode(objects.removesuffix(b"\n"))
    # The published source object can be obtained with a single-commit fetch.
    # Git must not try to follow its parents in this temporary bare view.
    (archive_repository / "shallow").write_text(REVISION + "\n", encoding="ascii")
    git = ["git", f"--git-dir={archive_repository}", "-c", "tar.umask=0000"]
    epoch = int(subprocess.check_output(git + ["show", "-s", "--format=%ct", REVISION], env=git_env))
    source = scratch / "source"
    source.mkdir()
    archive = scratch / "source.tar"
    with archive.open("wb") as output:
        subprocess.run(git + ["archive", "--format=tar", REVISION], stdout=output, env=git_env, check=True)
    with tarfile.open(archive, "r:") as snapshot:
        members = snapshot.getmembers()
        if any(".git" in Path(member.name.lower()).parts for member in members):
            raise ValueError("Git metadata in the Kaname source archive")
        snapshot.extractall(source, members, filter="data")
    archive.unlink()
    return source, epoch


def apply_source_patch(source, patch, *, expected_paths=None, migrations=PATCH_MIGRATIONS):
    # An explicit absent Git directory prevents discovery of a parent checkout.
    git_env = {**git_environment(source.parent), "GIT_DIR": str(source.parent / "absent.git")}
    git = ["git", "apply", "-p1", "--no-unsafe-paths", "--no-ignore-whitespace", "--whitespace=nowarn"]
    stats = subprocess.check_output(git + ["--numstat", "-z", "--summary", "-"],
                                    cwd=source, env=git_env, input=patch)
    records, separator, summary = stats.rpartition(b"\0")
    paths = [record.split(b"\t", 2)[-1] for record in records.split(b"\0")]
    if expected_paths is not None:
        if not separator or len(paths) != len(expected_paths) or set(paths) != expected_paths:
            raise ValueError("The native Kaname patch does not match its exact regular-file scope")
    elif not separator or any(path not in PATCH_MIGRATIONS and path not in (PROJECT_MIGRATION, DEPLOY_ROSTER)
                              and path not in CHILD_REGISTRATION_CONTRACT and not PATCH_TARGET.fullmatch(path) for path in paths):
        raise ValueError("The Kaname patch may only touch Go files under cmd/kaname/ and internal/ or change pinned migrations, the Iori grant contract and the exact test roster")
    for migration in migrations:
        if migration in paths and (paths.count(migration) != 1 or
                                    b" create mode 100644 " + migration not in summary.splitlines()):
            raise ValueError("Each pinned Kaname migration may only be added once")
    permitted = {b" " + action + b" mode 100644 " + path
                 for action in (b"create", b"delete") for path in paths}
    if any(line not in permitted for line in summary.splitlines()):
        raise ValueError("The Kaname patch may only change regular files in place, create them, or delete them")
    for path in paths:
        target = source
        for component in path.split(b"/"):
            target /= os.fsdecode(component)
            if target.is_symlink():
                raise ValueError(f"Symbolic link in Kaname patch path: {target.relative_to(source)}")

    contract_paths = CHILD_REGISTRATION_CONTRACT.keys() & set(paths)
    withdrawal_paths = ENVIRONMENT_WITHDRAWAL_FILES & set(paths)
    if withdrawal_paths and (withdrawal_paths != ENVIRONMENT_WITHDRAWAL_FILES or
                             contract_paths != CHILD_REGISTRATION_CONTRACT.keys() or GRANT_MIGRATION not in paths):
        raise ValueError("incomplete Kaname Iori environment withdrawal contract")
    if contract_paths or GRANT_MIGRATION in paths:
        if contract_paths != CHILD_REGISTRATION_CONTRACT.keys() or GRANT_MIGRATION not in paths:
            raise ValueError("incomplete Kaname Iori grant contract")
        for path, (original, _) in CHILD_REGISTRATION_CONTRACT.items():
            target = source / os.fsdecode(path)
            if (paths.count(path) != 1 or path in summary or not target.is_file() or
                    hashlib.sha256(target.read_bytes()).hexdigest() != original):
                raise ValueError("unexpected source for the Kaname Iori grant contract")

    roster = source / os.fsdecode(DEPLOY_ROSTER)
    if DEPLOY_ROSTER in paths:
        if (paths.count(DEPLOY_ROSTER) != 1 or DEPLOY_ROSTER in summary or not roster.is_file()
                or hashlib.sha256(roster.read_bytes()).hexdigest() != ROSTER_ORIGINAL):
            raise ValueError("unexpected source for the pinned Kaname deployment test roster")
    historical = source / os.fsdecode(PROJECT_MIGRATION)
    if PROJECT_MIGRATION in paths:
        if (paths.count(PROJECT_MIGRATION) != 1 or PROJECT_MIGRATION in summary or not historical.is_file()
                or hashlib.sha256(historical.read_bytes()).hexdigest() != PROJECT_ORIGINAL):
            raise ValueError("unexpected source for the pinned historical migration")

    # Git requires the complete context by default but can still relocate a
    # hunk. Accept only the exact paths and diagnostics for unshifted hunks.
    check = subprocess.run(git + ["--verbose", "--check", "-"], cwd=source, env=git_env,
                           input=patch, capture_output=True)
    expected = b"".join(b"Checking patch " + path + b"...\n" for path in paths)
    if check.returncode or check.stdout or check.stderr != expected:
        details = check.stderr.decode("ascii", errors="backslashreplace").strip()
        raise ValueError(f"The Kaname patch does not apply exactly to the pinned source:\n{details}")
    subprocess.run(git + ["-"], cwd=source, env=git_env, input=patch, check=True)
    for path in contract_paths:
        if hashlib.sha256((source / os.fsdecode(path)).read_bytes()).hexdigest() != CHILD_REGISTRATION_CONTRACT[path][1]:
            raise ValueError("unexpected result for the Kaname Iori grant contract")
    if DEPLOY_ROSTER in paths and hashlib.sha256(roster.read_bytes()).hexdigest() != ROSTER_RESULT:
        raise ValueError("unexpected result for the pinned Kaname deployment test roster")
    if PROJECT_MIGRATION in paths and hashlib.sha256(historical.read_bytes()).hexdigest() != PROJECT_RESULT:
        raise ValueError("unexpected result for the pinned historical migration")


def native_runtime_patches():
    raw = NATIVE_RUNTIME.read_bytes()
    pins = json.loads(raw)
    model_head = int(NATIVE_MODEL_MIGRATION.split(b"/")[-1].split(b"_", 1)[0])
    if (pins["upstream"] != REVISION or pins["migrationHead"] != model_head
            or not re.fullmatch(r"[0-9a-f]{40}", pins["nativeSource"])
            or [entry["file"] for entry in pins["patches"]] != list(NATIVE_PATCH_PATHS)):
        raise ValueError("The native Kaname runtime lock differs from the approved patch sequence")
    patches = []
    for entry in pins["patches"]:
        name = entry["file"]
        path = PATCH.with_name(name)
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link for {name}")
        patch = path.read_bytes()
        if sha256(io.BytesIO(patch)) != "sha256:" + entry["sha256"]:
            raise ValueError(f"Unexpected digest for {name}")
        patches.append((name, patch, entry["sha256"]))
    return raw, patches


def prepare_source(repository, scratch, *, native_publication=False):
    patch = PATCH.read_bytes()
    actual = sha256(io.BytesIO(patch))
    if actual != PATCH_DIGEST:
        raise ValueError(f"Unexpected digest for {PATCH.name}: expected {PATCH_DIGEST}, got {actual}")
    source, epoch = export_source(repository, scratch)
    apply_source_patch(source, patch)
    if native_publication:
        _, patches = native_runtime_patches()
        for name, contents, _ in patches:
            apply_source_patch(source, contents, expected_paths=NATIVE_PATCH_PATHS[name],
                               migrations=(NATIVE_MODEL_MIGRATION,))
    return source, epoch


def build_binaries(repository, go, scratch, *, native_publication=False):
    source, epoch = prepare_source(repository, scratch, native_publication=native_publication)

    # Keep the caller's local cache locations available for the offline build.
    go_env = {
        **{name: os.environ[name] for name in ("HOME", "GOMODCACHE", "GOPATH", "GOCACHE", "GOMAXPROCS", "XDG_CACHE_HOME")
           if name in os.environ},
        "PATH": os.defpath,
        "LC_ALL": "C",
        "TMPDIR": str(scratch),
        "CGO_ENABLED": "0",
        "GOAMD64": "v1",
        "GOARCH": PLATFORM["architecture"],
        "GOCACHEPROG": "",
        "GOENV": "off",
        "GOEXPERIMENT": "",
        "GOFIPS140": "off",
        "GOFLAGS": "",
        "GONOPROXY": "none",
        "GOOS": PLATFORM["os"],
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTELEMETRYDIR": str(scratch / "telemetry"),
        "GOTOOLCHAIN": "local",
        "GOVCS": "*:off",
        "GOWORK": "off",
        "SOURCE_DATE_EPOCH": str(epoch),
    }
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


def assemble(layout, base, app, epoch, *, native_publication=False):
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    layers = [put_blob(blobs, layer, LAYER_TYPE) for layer in (base, app)]
    labels = {
        "org.opencontainers.image.base.digest": ALPINE_MANIFEST_DIGEST,
        "org.opencontainers.image.base.name": "docker.io/library/alpine:3",
        "org.opencontainers.image.revision": REVISION,
        "org.opencontainers.image.title": "kaname",
        "org.opencontainers.image.version": REVISION[:8],
        PATCH_LABEL: PATCH_DIGEST,
    }
    if native_publication:
        raw, _ = native_runtime_patches()
        labels[NATIVE_LABEL] = sha256(io.BytesIO(raw))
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


def build(repository, docker_archive, go, output, *, native_publication=False):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"OCI output already exists: {output}")
    with tempfile.TemporaryDirectory(prefix="kaname-oci-", dir=output.parent) as directory:
        scratch = Path(directory)
        base = scratch / "alpine.tar"
        extract_alpine_layer(docker_archive, base)
        if native_publication:
            epoch = build_binaries(repository, go, scratch, native_publication=True)
        else:
            epoch = build_binaries(repository, go, scratch)
        app = scratch / "kaname.tar"
        kaname_layer(app, scratch, epoch)
        layout = scratch / "oci"
        digest = assemble(layout, base, app, epoch, native_publication=native_publication)
        layout.rename(output)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kaname_repository", type=Path, help="local Git repository that contains the pinned commit")
    parser.add_argument("output_directory", type=Path, help="new path for the kaname OCI layout")
    parser.add_argument("--alpine-archive", required=True, type=Path, help="OCI-format docker image save archive")
    parser.add_argument("--go", required=True, type=Path, help="path to the local Go 1.26.12 executable")
    parser.add_argument("--native-publication", action="store_true", help="apply the pinned native identity startup patches")
    args = parser.parse_args()
    output = args.output_directory.parent.resolve() / args.output_directory.name
    try:
        digest = build(args.kaname_repository.resolve(), args.alpine_archive.resolve(), args.go.resolve(), output,
                       native_publication=args.native_publication)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"{digest}  {output}")


if __name__ == "__main__":
    main()
