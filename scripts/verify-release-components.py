#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify a component bundle before importing its images or using its CLI."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import runpy
import stat
import sys
import tarfile

HELM_INVENTORY = runpy.run_path(str(Path(__file__).resolve().with_name("release_helm_assets.py")))
helm_assets_for_version = HELM_INVENTORY["helm_assets_for_version"]
HELM_EXECUTABLES = HELM_INVENTORY["HELM_EXECUTABLES"]
HELM_SITE_DIRECTORIES = HELM_INVENTORY["HELM_SITE_DIRECTORIES"]
V38_HELM_EXECUTABLES = set(HELM_INVENTORY.get("V38_HELM_EXECUTABLES", ()))
V38_HELM_SITE_DIRECTORIES = HELM_INVENTORY.get("V38_HELM_SITE_DIRECTORIES", ())


SHA256 = r"[0-9a-f]{64}"
IMAGE_INDEX = "application/vnd.oci.image.index.v1+json"
IMAGE_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
IMAGE_CONFIG = "application/vnd.oci.image.config.v1+json"
IMAGE_LAYER = "application/vnd.oci.image.layer.v1.tar"
PLATFORM = {"os": "linux", "architecture": "amd64"}
NOTES = "iori-notes"
NOTES_LAYER_DIRECTORY = "usr/share/iori/examples/notes"
MAX_NOTES_METADATA = 16 << 10
MAX_NOTES_LAYER = 64 << 20
LAUNCH_INIT = "iori-launch-init"
LAUNCH_ADMISSION = "iori-launch-admission"
WORKLOAD_PLAN_OWNER = "iori-workload-plan-owner"
WORKLOAD_PROFILE_OWNER = "iori-workload-profile-owner"
WAL_OWNER = "iori-wal-owner"
KANAME_HISTORY_OWNER = "iori-kaname-history-owner"
CONTROLLER = "iori-controller"
WORKLOAD_EFFECT_OWNER = "iori-workload-effect-owner"
JOB_EFFECT_OWNER = "iori-job-effect-owner"
API_COMPONENT = "iori-api"
ADAPTER = "iori-adapter"
PLACEMENT_OWNER = "iori-placement-owner"
RETIRED_ROUTE_OWNER = "iori-retired-route-owner"
ROUTE_EFFECT_OWNER = "iori-route-effect-owner"
VAULT_ROUTE = "iori-vault-route"
VAULT_PROJECTION_OWNER = "iori-vault-projection-owner"
WORKLOAD_DELIVERY_OWNER = "iori-workload-delivery-owner"
V5_IMAGES = (
    "iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", "iori-vault-role-owner", "iori-workload-readback",
)
V9_IMAGES = (*V5_IMAGES, LAUNCH_INIT, LAUNCH_ADMISSION)
V10_IMAGES = (*V9_IMAGES, WORKLOAD_PLAN_OWNER)
V11_IMAGES = (*V10_IMAGES, WORKLOAD_EFFECT_OWNER)
V12_IMAGES = (*V11_IMAGES, JOB_EFFECT_OWNER)
V13_IMAGES = (*V12_IMAGES, API_COMPONENT)
V14_IMAGES = (*V13_IMAGES, PLACEMENT_OWNER)
V15_IMAGES = (*V14_IMAGES, RETIRED_ROUTE_OWNER)
V16_IMAGES = (*V15_IMAGES, ROUTE_EFFECT_OWNER)
V19_IMAGES = (*V16_IMAGES, VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER)
V21_IMAGES = (*V19_IMAGES, VAULT_PROJECTION_OWNER)
V23_IMAGES = (*V21_IMAGES, WORKLOAD_PROFILE_OWNER, KANAME_HISTORY_OWNER)
V25_IMAGES = (*V23_IMAGES, CONTROLLER)
V29_IMAGES = tuple(name for name in V25_IMAGES if name != "iori-migrate")
V30_IMAGES = (ADAPTER, *(
    name for name in V29_IMAGES if name not in {"iori-registry-owner", VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER}
))
V31_IMAGES = tuple(name for name in V30_IMAGES if name != KANAME_HISTORY_OWNER)
V32_IMAGES = tuple(name for name in V31_IMAGES if name != LAUNCH_ADMISSION)
IMAGES = {
    1: ("iori-portal", "iori-migrate"),
    2: ("iori-portal", "iori-migrate", "iori-registry-owner"),
    3: ("iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner"),
    4: ("iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", "iori-vault-role-owner"),
    5: V5_IMAGES,
    6: V5_IMAGES,
    7: V5_IMAGES,
    8: (*V5_IMAGES, LAUNCH_INIT),
    9: V9_IMAGES,
    10: V10_IMAGES,
    11: V11_IMAGES,
    12: V12_IMAGES,
    13: V13_IMAGES,
    14: V14_IMAGES,
    15: V15_IMAGES,
    16: V16_IMAGES,
    17: V16_IMAGES,
    18: (*V16_IMAGES, VAULT_ROUTE),
    19: V19_IMAGES,
    20: V19_IMAGES,
    21: V21_IMAGES,
    22: (*V21_IMAGES, WORKLOAD_PROFILE_OWNER),
    23: V23_IMAGES,
    24: V23_IMAGES,
    25: V25_IMAGES,
    26: V25_IMAGES,
    27: V25_IMAGES,
    28: V25_IMAGES,
    29: V29_IMAGES,
    30: V30_IMAGES,
    31: V31_IMAGES,
    32: V32_IMAGES,
    33: V32_IMAGES,
    34: V32_IMAGES,
    35: V32_IMAGES,
    36: V32_IMAGES,
    37: V32_IMAGES,
    38: V32_IMAGES,
    39: V32_IMAGES,
    40: V32_IMAGES,
    41: (*V32_IMAGES, "iori-admin"),
    42: (*V32_IMAGES, "iori-admin"),
    43: (*V32_IMAGES, "iori-admin"),
    44: (*V32_IMAGES, "iori-admin"),
    45: (*V32_IMAGES, "iori-admin"),
    46: (*V32_IMAGES, "iori-admin"),
    47: (*V32_IMAGES, "iori-admin"),
    48: (*V32_IMAGES, "iori-admin"),
    49: (*V32_IMAGES, "iori-admin"),
    50: (*V32_IMAGES, "iori-admin"),
    51: (*V32_IMAGES, "iori-admin"),
    52: (*V32_IMAGES, "iori-admin"),
    53: (*V32_IMAGES, "iori-admin"),
    54: (*V32_IMAGES, "iori-admin"),
    55: (*V32_IMAGES, "iori-admin"),
    56: (*V32_IMAGES, "iori-admin"),
    57: (*V32_IMAGES, "iori-admin"),
    58: (*V32_IMAGES, "iori-admin"),
    59: (*V32_IMAGES, "iori-admin"),
    60: (*V32_IMAGES, "iori-admin"),
    61: (*V32_IMAGES, "iori-admin"),
    62: (*V32_IMAGES, "iori-admin"),
    63: (*V32_IMAGES, "iori-admin"),
    64: (*V32_IMAGES, "iori-admin"),
    65: (*V32_IMAGES, "iori-admin"),
    66: (*V32_IMAGES, "iori-admin"),
    67: (*V32_IMAGES, "iori-admin"),
    68: (*V32_IMAGES, "iori-admin"),
    69: (*V32_IMAGES, "iori-admin"),
    70: (*V32_IMAGES, "iori-admin"),
    71: (*V32_IMAGES, "iori-admin"),
    72: (*V32_IMAGES, "iori-admin"),
    73: (*V32_IMAGES, "iori-admin"),
    74: (*V32_IMAGES, "iori-admin"),
    75: (*V32_IMAGES, "iori-admin"),
    76: (*V32_IMAGES, "iori-admin"),
    77: (*V32_IMAGES, "iori-admin"),
    78: (*(image for image in V32_IMAGES if image != "iori-vault-role-owner"), "iori-admin", NOTES),
    **dict.fromkeys(range(79, 89), (*(image for image in V32_IMAGES
                                   if image not in {"iori-vault-role-owner", WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER}),
                                 "iori-admin", NOTES)),
}
V7_NATIVE_COMPONENTS = ("iori", "iori-admin", "iori-launch")
V17_NATIVE_COMPONENTS = (*V7_NATIVE_COMPONENTS, "iori-runtime-guard")
NATIVE_COMPONENTS = {
    6: ("iori", "iori-admin"), 7: V7_NATIVE_COMPONENTS, 8: V7_NATIVE_COMPONENTS, 9: V7_NATIVE_COMPONENTS,
    10: V7_NATIVE_COMPONENTS, 11: V7_NATIVE_COMPONENTS, 12: V7_NATIVE_COMPONENTS, 13: V7_NATIVE_COMPONENTS,
    14: V7_NATIVE_COMPONENTS, 15: V7_NATIVE_COMPONENTS, 16: V7_NATIVE_COMPONENTS,
    17: V17_NATIVE_COMPONENTS, 18: V17_NATIVE_COMPONENTS, 19: V17_NATIVE_COMPONENTS,
    20: V17_NATIVE_COMPONENTS, 21: V17_NATIVE_COMPONENTS, 22: V17_NATIVE_COMPONENTS,
    23: V17_NATIVE_COMPONENTS, 24: V17_NATIVE_COMPONENTS, 25: V17_NATIVE_COMPONENTS, 26: V17_NATIVE_COMPONENTS,
    27: V17_NATIVE_COMPONENTS,
    28: V17_NATIVE_COMPONENTS,
    29: ("iori", "iori-launch", "iori-runtime-guard"),
    30: ("iori", "iori-launch", "iori-runtime-guard"),
    31: ("iori", "iori-launch", "iori-runtime-guard"),
    32: ("iori", "iori-launch", "iori-runtime-guard"),
    33: ("iori", "iori-launch", "iori-runtime-guard"),
    34: ("iori", "iori-launch", "iori-runtime-guard"),
    35: ("iori", "iori-launch", "iori-runtime-guard"),
    36: ("iori", "iori-launch", "iori-runtime-guard"),
    37: ("iori", "iori-launch", "iori-runtime-guard"),
    38: ("iori", "iori-launch", "iori-runtime-guard"),
    39: ("iori", "iori-launch", "iori-runtime-guard"),
    40: ("iori", "iori-launch", "iori-runtime-guard"),
    41: ("iori", "iori-launch", "iori-runtime-guard"),
    42: ("iori", "iori-launch", "iori-runtime-guard"),
    43: ("iori", "iori-launch", "iori-runtime-guard"),
    44: ("iori", "iori-launch", "iori-runtime-guard"),
    45: ("iori", "iori-launch", "iori-runtime-guard"),
    46: ("iori", "iori-launch", "iori-runtime-guard"),
    47: ("iori", "iori-launch", "iori-runtime-guard"),
    48: ("iori", "iori-launch", "iori-runtime-guard"),
    49: ("iori", "iori-launch", "iori-runtime-guard"),
    50: ("iori", "iori-launch", "iori-runtime-guard"),
    51: ("iori", "iori-launch", "iori-runtime-guard"),
    52: ("iori", "iori-launch", "iori-runtime-guard"),
    53: ("iori", "iori-launch", "iori-runtime-guard"),
    54: ("iori", "iori-launch", "iori-runtime-guard"),
    55: ("iori", "iori-launch", "iori-runtime-guard"),
    56: ("iori", "iori-launch", "iori-runtime-guard"),
    57: ("iori", "iori-launch", "iori-runtime-guard"),
    58: ("iori", "iori-launch", "iori-runtime-guard"),
    59: ("iori", "iori-launch", "iori-runtime-guard"),
    60: ("iori", "iori-launch", "iori-runtime-guard"),
    61: ("iori", "iori-launch", "iori-runtime-guard"),
    62: ("iori", "iori-launch", "iori-runtime-guard"),
    63: ("iori", "iori-launch", "iori-runtime-guard"),
    64: ("iori", "iori-launch", "iori-runtime-guard"),
    65: ("iori", "iori-launch", "iori-runtime-guard"),
    66: ("iori", "iori-launch", "iori-runtime-guard"),
    67: ("iori", "iori-launch", "iori-runtime-guard"),
    68: ("iori", "iori-launch", "iori-runtime-guard"),
    69: ("iori", "iori-launch", "iori-runtime-guard"),
    70: ("iori", "iori-launch", "iori-runtime-guard"),
    71: ("iori", "iori-launch", "iori-runtime-guard"),
    72: ("iori", "iori-launch", "iori-runtime-guard"),
    73: ("iori", "iori-launch", "iori-runtime-guard"),
    74: ("iori", "iori-launch", "iori-runtime-guard"),
    75: ("iori", "iori-launch", "iori-runtime-guard"),
    76: ("iori", "iori-launch", "iori-runtime-guard"),
    77: ("iori", "iori-launch", "iori-runtime-guard"),
    78: ("iori", "iori-launch", "iori-runtime-guard"),
    79: ("iori", "iori-launch", "iori-runtime-guard"),
    80: ("iori", "iori-launch", "iori-runtime-guard"),
    81: ("iori", "iori-launch", "iori-runtime-guard"),
    82: ("iori", "iori-launch", "iori-runtime-guard"),
    83: ("iori", "iori-launch", "iori-runtime-guard"),
    84: ("iori", "iori-launch", "iori-runtime-guard"),
    85: ("iori", "iori-launch", "iori-runtime-guard"),
    86: ("iori", "iori-launch", "iori-runtime-guard"),
    87: ("iori", "iori-launch", "iori-runtime-guard"),
    88: ("iori", "iori-launch", "iori-runtime-guard"),
}
KANAME_CONTRACTS = {
    "kanameCatalog": "contracts/kaname-catalog.iam.yaml",
    "kanameInstallation": "contracts/kaname-installation.iam.yaml",
}
KANAME_REGISTRATION_CONTRACT = "contracts/kaname-registration.pb"
API_CONTRACTS = {"protobuf": "contracts/iori.pb", "openapi": "contracts/openapi-v1.yaml"}
IMAGE_IMPORT_OPENAPI = "contracts/image-import-openapi.yaml"
WORKLOAD_CONTRACT = "contracts/workload-readback.sql"
WORKLOAD_PLANS_CONTRACT = "contracts/workload-plans.sql"
WORKLOAD_FENCE_CONTRACT = "contracts/workload-fence.sql"
JOB_CONTRACTS = {"jobLedger": "contracts/job-ledger.sql", "jobOutcomes": "contracts/job-outcomes.sql"}
JOB_PLANS_CONTRACT = "contracts/job-plans.sql"
JOB_ISSUANCE_CONTRACT = "contracts/job-issuance.sql"
JOB_FENCE_DISPATCH_CONTRACT = "contracts/job-fence-dispatch.sql"
JOB_POD_ATTEMPTS_CONTRACT = "contracts/job-pod-attempts.sql"
PLACEMENT_BINDINGS_CONTRACT = "contracts/placement-bindings.sql"
ROUTE_LEDGER_CONTRACT = "contracts/route-ledger.sql"
VAULT_ROUTE_ATTEMPTS_CONTRACT = "contracts/vault-route-attempts.sql"
VAULT_PROJECTION_JOURNAL_CONTRACT = "contracts/vault-projection-journal.sql"
MIGRATION = r"([0-9]{14})_[a-z0-9_]+\.sql"
CLI_LOGIN_MIGRATION = ("20261215020000_cli_login_sessions.sql", "20261215020000")
NATIVE_REGISTRATION_MIGRATION = ("20261215060000_native_registration_confirmations.sql", "20261215060000")
WORKLOAD_ENROLLMENT_MIGRATION = ("20261216010000_workload_enrollments.sql", "20261216010000")
WORKLOAD_ENROLLMENT_HISTORY_MIGRATION = ("20261216020000_workload_enrollment_history.sql", "20261216020000")
VAULT_REGISTRATION_MIGRATION = ("20261216040000_vault_registration_receipts.sql", "20261216040000")
VAULT_HUMAN_PROJECTION_MIGRATION = ("20261216050000_vault_human_projection.sql", "20261216050000")
# Keep the site asset paths and executable modes in sync with build-release-oci.py.
V24_SITE_ASSETS = {
    "deploy/database-example/Chart.yaml",
    "deploy/database-example/README.md",
    "deploy/database-example/publisher/Dockerfile",
    "deploy/database-example/publisher/main.go",
    "deploy/database-example/templates/_helpers.tpl",
    "deploy/database-example/templates/postgresql.yaml",
    "deploy/database-example/templates/publisher.yaml",
    "deploy/database-example/values.schema.json",
    "deploy/database-example/values.yaml",
    "deploy/envoy-gateway/Chart.yaml",
    "deploy/envoy-gateway/README.md",
    "deploy/envoy-gateway/templates/gateway.yaml",
    "deploy/envoy-gateway/templates/routes.yaml",
    "deploy/envoy-gateway/values.example.yaml",
    "deploy/envoy-gateway/values.schema.json",
    "deploy/envoy-gateway/values.yaml",
    "docs/deployment/project-file.md",
}
V28_OBSERVABILITY_ASSETS = {
    "deploy/observability/Chart.yaml",
    "deploy/observability/README.md",
    "deploy/observability/config/edge.vrl",
    "deploy/observability/render-envoy.py",
    "deploy/observability/smoke/fixture.py",
    "deploy/observability/smoke/run.py",
    "deploy/observability/templates/_helpers.tpl",
    "deploy/observability/templates/backends.yaml",
    "deploy/observability/templates/edge-admission.yaml",
    "deploy/observability/templates/network-policy.yaml",
    "deploy/observability/templates/query-config.yaml",
    "deploy/observability/templates/query.yaml",
    "deploy/observability/templates/vector-config.yaml",
    "deploy/observability/templates/vector.yaml",
    "deploy/observability/tests/verify.py",
    "deploy/observability/values.example.yaml",
    "deploy/observability/values.query-proxy.example.yaml",
    "deploy/observability/values.schema.json",
    "deploy/observability/values.yaml",
    "docs/product/production/ingress-logs.md",
}
V28_SITE_EXECUTABLES = {
    "deploy/observability/render-envoy.py",
    "deploy/observability/smoke/run.py",
    "deploy/observability/tests/verify.py",
}
V29_SITE_EXECUTABLES = {"scripts/build-project-image.sh", "scripts/publish-project-image.sh"}
V29_ADMISSION_ASSETS = {"deploy/kyverno-admission/README.md", "deploy/kyverno-admission/policy.yaml"} | V29_SITE_EXECUTABLES
V32_DEPLOYMENT_ASSETS = {"docs/deployment/kubernetes-readback.md", "docs/deployment/launcher-admission.md"}
V33_PROJECT_BUILD_EXECUTABLES = {"deploy/project-build/run.sh"}
V33_PROJECT_BUILD_ASSETS = {
    "deploy/project-build/README.md", "deploy/project-build/install.yaml", "deploy/project-build/job.yaml",
} | V33_PROJECT_BUILD_EXECUTABLES
V34_DEPLOYMENT_EXECUTABLES = {"scripts/render-release-components.py"}
V35_ADMISSION_EXECUTABLES = {"deploy/kyverno-admission/post-renderer/harden-rbac.py"}
V35_ADMISSION_ASSETS = {"deploy/kyverno-admission/post-renderer/plugin.yaml"} | V35_ADMISSION_EXECUTABLES
V36_OBSERVABILITY_ASSETS = {"deploy/observability/config/workload.vrl"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def read_json(path):
    def unique_object(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), f"duplicate JSON member: {path.name}")
        return result

    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


def verify_checksums(root):
    actual = set()
    for path in root.rglob("*"):
        mode = path.lstat().st_mode
        require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), f"unexpected file type: {path.name}")
        if stat.S_ISREG(mode):
            actual.add(path.relative_to(root).as_posix())
    require("SHA256SUMS" in actual, "missing SHA256SUMS")

    checksums = {}
    for line in (root / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(rf"({SHA256})  (?:\./)?([a-zA-Z0-9_.+/-]+)", line)
        require(match is not None, "invalid SHA256SUMS entry")
        digest, name = match.groups()
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name,
                f"invalid bundle path: {name}")
        require(name not in checksums, f"duplicate checksum: {name}")
        checksums[name] = digest
    require(set(checksums) == actual - {"SHA256SUMS"}, "checksum inventory does not match bundle files")
    for name, digest in checksums.items():
        require(sha256(root / name) == digest, f"checksum mismatch: {name}")
    return checksums


def verify_embedded_notes(archive, layout, files, epoch):
    stream = archive.fileobj
    stream.seek(archive.offset)
    for path in files:
        member = tarfile.TarInfo(f"{NOTES_LAYER_DIRECTORY}/{path.relative_to(layout).as_posix()}")
        member.size = path.stat().st_size
        member.mode = 0o444
        member.uid = member.gid = 0
        member.mtime = epoch
        # Compare canonical headers without parsing untrusted tar extensions.
        require(stream.read(tarfile.BLOCKSIZE) == member.tobuf(tarfile.USTAR_FORMAT),
                f"invalid adapter Notes layout header: {member.name}")
        with path.open("rb") as standalone:
            for chunk in iter(lambda: standalone.read(1 << 20), b""):
                require(stream.read(len(chunk)) == chunk, f"adapter Notes layout bytes mismatch: {member.name}")
        padding = -member.size % tarfile.BLOCKSIZE
        require(stream.read(padding) == bytes(padding), f"invalid adapter Notes layout padding: {member.name}")

    # Require the complete USTAR end padding, including the end of the file.
    padding = 2 * tarfile.BLOCKSIZE
    padding += (-(stream.tell() + padding)) % tarfile.RECORDSIZE
    require(stream.read(padding + 1) == bytes(padding), "unexpected data after the adapter Notes layout")


def verify_image(root, name, component, revision, checksums, version, notes_files=()):
    help_command = name in (
        API_COMPONENT,
        PLACEMENT_OWNER, RETIRED_ROUTE_OWNER, ROUTE_EFFECT_OWNER, VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER,
        VAULT_PROJECTION_OWNER, WORKLOAD_PROFILE_OWNER, KANAME_HISTORY_OWNER, CONTROLLER, ADAPTER,
    )
    admin = name == "iori-admin"
    strict_image = admin or help_command or name == NOTES or name in (
        LAUNCH_INIT, LAUNCH_ADMISSION, WORKLOAD_PLAN_OWNER, WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER,
    ) or (name == WAL_OWNER and version >= 31)
    if strict_image:
        require(isinstance(component, dict) and set(component) == {"path", "digest", "buildInfo"} and
                isinstance(component["buildInfo"], dict) and set(component["buildInfo"]) == {"path", "sha256"},
                f"invalid OCI component metadata: {name}")
    relative = f"oci/{name}"
    require(component["path"] == relative, f"invalid layout path: {name}")
    layout = root / relative
    layout_version, layout_index = layout / "oci-layout", layout / "index.json"
    if name == NOTES:
        for metadata in (layout_version, layout_index):
            require(0 < metadata.stat().st_size <= MAX_NOTES_METADATA, f"invalid Notes OCI metadata size: {metadata.name}")
    require(read_json(layout_version)["imageLayoutVersion"] == "1.0.0",
            f"invalid OCI layout: {name}")

    def blob(descriptor, media_type):
        digest = descriptor["digest"]
        require(descriptor["mediaType"] == media_type and re.fullmatch(rf"sha256:{SHA256}", digest),
                f"invalid OCI descriptor: {name}")
        hex_digest = digest.removeprefix("sha256:")
        path = f"{relative}/blobs/sha256/{hex_digest}"
        require(checksums.get(path) == hex_digest, f"OCI blob digest mismatch: {name}")
        result = root / path
        require(result.stat().st_size == descriptor["size"], f"OCI blob size mismatch: {name}")
        if name == NOTES:
            limit = MAX_NOTES_LAYER if media_type == IMAGE_LAYER else MAX_NOTES_METADATA
            require(type(descriptor["size"]) is int and 0 < descriptor["size"] <= limit, "invalid Notes OCI blob size")
        return result

    index = read_json(layout_index)
    require(index["schemaVersion"] == 2 and len(index["manifests"]) == 1, f"invalid OCI index: {name}")
    if name == NOTES:
        require(index.get("mediaType") == IMAGE_INDEX, "invalid Notes OCI index media type")
    descriptor, = index["manifests"]
    require(descriptor["digest"] == component["digest"] and descriptor["platform"] == PLATFORM and
            descriptor["annotations"]["org.opencontainers.image.ref.name"] == name,
            f"OCI index does not match release: {name}")
    manifest_path = blob(descriptor, IMAGE_MANIFEST)
    manifest = read_json(manifest_path)
    require(manifest["schemaVersion"] == 2 and len(manifest["layers"]) == 1, f"invalid OCI manifest: {name}")
    if name == NOTES:
        require(manifest.get("mediaType") == IMAGE_MANIFEST, "invalid Notes OCI manifest media type")
    config_path = blob(manifest["config"], IMAGE_CONFIG)
    config = read_json(config_path)
    require(all(config[key] == value for key, value in PLATFORM.items()), f"invalid OCI platform: {name}")
    runtime = config["config"]
    launcher_init = name == LAUNCH_INIT
    filename = "iori-launch" if launcher_init else "iori" if admin else name
    entrypoint = [f"/{filename}"]
    if launcher_init:
        entrypoint.append("--install")
    if admin:
        entrypoint += ["admin", "pod"]
    require(runtime["User"] == "65532:65532" and runtime["Entrypoint"] == entrypoint and
            runtime["Labels"]["org.opencontainers.image.revision"] == revision, f"invalid OCI runtime: {name}")
    if strict_image:
        runtime_fields = {"User", "Entrypoint", "Labels"}
        if help_command:
            runtime_fields.add("Cmd")
            require(runtime.get("Cmd") == ["--help"], f"invalid OCI default command: {name}")
        require(set(runtime) == runtime_fields and
                runtime["Labels"]["org.opencontainers.image.title"] == name, f"invalid OCI runtime: {name}")

    layer = blob(manifest["layers"][0], IMAGE_LAYER)
    diff_id = manifest["layers"][0]["digest"]
    require(config["rootfs"] == {"type": "layers", "diff_ids": [diff_id]}, f"invalid root filesystem: {name}")
    with tarfile.open(layer, "r:") as archive:
        executable = archive.next()
        require(executable is not None and executable.isfile() and executable.name.removeprefix("./") == filename and
                executable.mode == 0o755 and executable.uid == executable.gid == 0,
                f"invalid image executable: {name}")
        if strict_image:
            require(executable.name == filename, f"invalid image executable: {name}")
        if launcher_init or admin:
            with archive.extractfile(executable) as stream:
                mismatch = "launcher image executable does not match native launcher" if launcher_init else (
                    "admin image executable does not match native iori CLI"
                )
                require(hashlib.file_digest(stream, "sha256").hexdigest() == checksums[f"bin/{filename}"],
                        mismatch)
        if name == ADAPTER and version >= 78:
            require(notes_files, "missing verified Notes layout for the adapter")
            require(executable.type == tarfile.REGTYPE and executable.offset == 0 and
                    executable.offset_data == tarfile.BLOCKSIZE and not executable.pax_headers,
                    "invalid adapter executable tar header")
            verify_embedded_notes(archive, root / "oci" / NOTES, notes_files, executable.mtime)
        else:
            require(archive.next() is None, f"invalid image executable: {name}")

    if name == NOTES:
        require({path.name for path in layout.iterdir()} == {"oci-layout", "index.json", "blobs"} and
                {path.name for path in (layout / "blobs").iterdir()} == {"sha256"} and
                set((layout / "blobs/sha256").iterdir()) == {manifest_path, config_path, layer},
                "unexpected file in the standalone Notes OCI layout")
        return layout_version, layout_index, *sorted((manifest_path, config_path, layer))


def verify_evidence(entry, name, checksums):
    require(entry["path"] == name and name in checksums and entry["sha256"] == checksums[name],
            f"release evidence does not match bundle: {name}")


def verify_kind_test_charts(root, checksums, version):
    # Check both pins before opening either archive. No file is extracted to disk.
    pins = HELM_INVENTORY["kind_chart_pins"](version)
    for path, expected_digest in pins.items():
        require(checksums.get(path) == expected_digest, f"unexpected Kind chart digest: {path}")

    if version >= 78:
        # No derived standalone test archives. Parent archives are pinned
        # separately, including their narrowed upstream dependencies.
        return

    def members(path):
        files = {}
        with tarfile.open(root / path, "r:gz") as chart:
            for member in chart:
                require(member.isfile() and member.name not in files, f"invalid chart member: {path}")
                files[member.name] = (member.mode, hashlib.sha256(chart.extractfile(member).read()).digest())
        return files

    changed = set()
    for path in pins:
        if "/acceptance/" not in path:
            continue
        before, after = members(path.replace("/acceptance/", "/")), members(path)
        require(before.keys() == after.keys(), f"unexpected Kind chart inventory: {path}")
        changed.update(name for name in before if before[name] != after[name])
    require(changed == {"openbao/templates/tests/server-test.yaml", "zot/templates/tests/test-connection.yaml",
                        "zot/templates/tests/test-connection-fails.yaml"}, "expected only the three Kind test Pods")


def verify_site_assets(root, assets, checksums, version):
    helm_directories = HELM_SITE_DIRECTORIES
    expected = V24_SITE_ASSETS | V28_OBSERVABILITY_ASSETS if version >= 28 else V24_SITE_ASSETS
    if version >= 29:
        expected |= V29_ADMISSION_ASSETS
    if version >= 32:
        expected |= V32_DEPLOYMENT_ASSETS
    if version >= 33:
        expected |= V33_PROJECT_BUILD_ASSETS
    if version >= 34:
        expected |= V34_DEPLOYMENT_EXECUTABLES
    if version >= 35:
        expected |= V35_ADMISSION_ASSETS
    if version >= 36:
        expected |= V36_OBSERVABILITY_ASSETS
    executables = (V28_SITE_EXECUTABLES | V29_SITE_EXECUTABLES | V33_PROJECT_BUILD_EXECUTABLES
                   | V34_DEPLOYMENT_EXECUTABLES | V35_ADMISSION_EXECUTABLES)
    mode_checked = (V28_OBSERVABILITY_ASSETS | V29_ADMISSION_ASSETS | V32_DEPLOYMENT_ASSETS
                    | V33_PROJECT_BUILD_ASSETS | V35_ADMISSION_ASSETS | V36_OBSERVABILITY_ASSETS | executables)
    if version >= 37:
        helm_assets = set(helm_assets_for_version(version))
        expected |= helm_assets
        executables |= set(HELM_EXECUTABLES)
        mode_checked |= helm_assets
    if version >= 78:
        helm_directories = (*helm_directories, "examples/config-secret-postgres")
    if version >= 38:
        executables |= V38_HELM_EXECUTABLES
        helm_directories = (*helm_directories, *V38_HELM_SITE_DIRECTORIES)
    if version >= 60:
        helm_directories = (*helm_directories, HELM_INVENTORY["V60_PLATFORM"])
        for path, digest in HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][version].items():
            require(checksums.get(path) == digest, f"unexpected namespace chart digest: {path}")
        installations = HELM_INVENTORY["PLATFORM_INSTALLATIONS"]
        require(checksums.get(installations) == HELM_INVENTORY["PLATFORM_INSTALLATIONS_SHA256"][version],
                "unexpected namespace installation plan")
        helper = "deploy/platform/kyverno/registry-helper.yaml"
        expected_helper = HELM_INVENTORY["V78_HELPER_SHA256" if version >= 78 else "V60_HELPER_SHA256"]
        require(checksums.get(helper) == expected_helper, f"unexpected Kyverno registry helper values: {helper}")
    require(isinstance(assets, dict) and set(assets) == expected, "unexpected release site asset inventory")
    if version >= 62:
        HELM_INVENTORY["verify_database_order_sql"](root, version)
    if version >= 44:
        chart = HELM_INVENTORY["kaname_installation_for_version"](version)
        require(checksums.get(chart) == HELM_INVENTORY["KANAME_INSTALLATION_SHA256"][chart],
                "release requires the pinned Kaname installation chart")
    if version >= 58:
        verify_kind_test_charts(root, checksums, version)
    if version >= 59:
        for path, expected_digest in HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][version].items():
            require(checksums.get(path) == expected_digest, f"unexpected Kind build registry input digest: {path}")
    for name, entry in assets.items():
        require(isinstance(entry, dict) and set(entry) == {"path", "sha256"},
                f"unexpected release site asset metadata: {name}")
        verify_evidence(entry, name, checksums)
        if name in mode_checked:
            mode = 0o755 if name in executables else 0o644
            require(stat.S_IMODE((root / name).stat().st_mode) == mode, f"invalid site asset mode: {name}")
    if version >= 54:
        HELM_INVENTORY["verify_kaname_runtime_patch"](
            root / HELM_INVENTORY["KANAME_RUNTIME_BUILDER"], checksums[HELM_INVENTORY["KANAME_RUNTIME_PATCH"]],
        )
    if version >= 78:
        HELM_INVENTORY["verify_native_kaname"](root, version)

    files = {root / name for name in expected}
    directories = {parent for path in files for parent in path.parents}
    for path in (
        "deploy/database-example", "deploy/envoy-gateway", "deploy/observability", "deploy/kyverno-admission",
        "deploy/project-build", *helm_directories,
    ):
        directory = root / path
        require(not directory.exists() or (
            directory in directories and all(path in files or path in directories for path in directory.rglob("*"))
        ), f"unexpected release site asset inventory: {path}")


def verify_kaname_contracts(contracts, checksums, version):
    declared = KANAME_CONTRACTS.keys() & contracts.keys()
    present = checksums.keys() & KANAME_CONTRACTS.values()
    # Previously published bundles may omit both Kaname contracts.
    if version < 4 and not (declared or present):
        return
    require(version >= 3 and declared == KANAME_CONTRACTS.keys(),
            "Kaname installation and catalog contracts must be present together in a v3 or v4 bundle")
    for key, path in KANAME_CONTRACTS.items():
        verify_evidence(contracts[key], path, checksums)


def verify_contracts(contracts, checksums, version):
    if version >= 5:
        expected = {**API_CONTRACTS, **KANAME_CONTRACTS, "workloadReadback": WORKLOAD_CONTRACT}
        if version >= 10:
            expected["workloadPlans"] = WORKLOAD_PLANS_CONTRACT
        if version >= 11:
            expected["workloadFence"] = WORKLOAD_FENCE_CONTRACT
        if version >= 12:
            expected.update(JOB_CONTRACTS)
        if version >= 14:
            expected["placementBindings"] = PLACEMENT_BINDINGS_CONTRACT
        if version >= 15:
            expected["routeLedger"] = ROUTE_LEDGER_CONTRACT
        if version >= 18:
            expected["vaultRouteAttempts"] = VAULT_ROUTE_ATTEMPTS_CONTRACT
        if version >= 20:
            expected["jobPlans"] = JOB_PLANS_CONTRACT
        if version >= 21:
            expected["vaultProjectionJournal"] = VAULT_PROJECTION_JOURNAL_CONTRACT
        if version >= 25:
            expected["jobIssuance"] = JOB_ISSUANCE_CONTRACT
        if version >= 26:
            expected["jobFenceDispatch"] = JOB_FENCE_DISPATCH_CONTRACT
        if version >= 27:
            expected["jobPodAttempts"] = JOB_POD_ATTEMPTS_CONTRACT
        if version >= 38:
            expected["kanameRegistration"] = KANAME_REGISTRATION_CONTRACT
        if version >= 53:
            expected["imageImportOpenapi"] = IMAGE_IMPORT_OPENAPI
        actual = {name for name in checksums if name.startswith("contracts/")}
        require(isinstance(contracts, dict) and set(contracts) == set(expected) and actual == set(expected.values()),
                "unexpected release contract inventory")
        for key, path in expected.items():
            entry = contracts[key]
            require(isinstance(entry, dict) and set(entry) == {"path", "sha256"}, f"unexpected release contract metadata: {key}")
            verify_evidence(entry, path, checksums)
        journal_pin = HELM_INVENTORY["VAULT_PROJECTION_JOURNAL_SHA256"].get(version)
        if journal_pin is not None:
            require(checksums[VAULT_PROJECTION_JOURNAL_CONTRACT] == journal_pin,
                    "unexpected Vault projection journal digest")
        return

    require("kanameRegistration" not in contracts and KANAME_REGISTRATION_CONTRACT not in checksums
            and "imageImportOpenapi" not in contracts and IMAGE_IMPORT_OPENAPI not in checksums
            and "workloadReadback" not in contracts and WORKLOAD_CONTRACT not in checksums
            and "workloadPlans" not in contracts and WORKLOAD_PLANS_CONTRACT not in checksums
            and "workloadFence" not in contracts and WORKLOAD_FENCE_CONTRACT not in checksums
            and "placementBindings" not in contracts and PLACEMENT_BINDINGS_CONTRACT not in checksums
            and "routeLedger" not in contracts and ROUTE_LEDGER_CONTRACT not in checksums
            and "vaultRouteAttempts" not in contracts and VAULT_ROUTE_ATTEMPTS_CONTRACT not in checksums
            and "jobPlans" not in contracts and JOB_PLANS_CONTRACT not in checksums
            and "jobIssuance" not in contracts and JOB_ISSUANCE_CONTRACT not in checksums
            and "jobFenceDispatch" not in contracts and JOB_FENCE_DISPATCH_CONTRACT not in checksums
            and "jobPodAttempts" not in contracts and JOB_POD_ATTEMPTS_CONTRACT not in checksums
            and "vaultProjectionJournal" not in contracts and VAULT_PROJECTION_JOURNAL_CONTRACT not in checksums
            and not (contracts.keys() & JOB_CONTRACTS.keys() or checksums.keys() & JOB_CONTRACTS.values()),
            "unexpected release contract inventory")
    for key, path in API_CONTRACTS.items():
        verify_evidence(contracts[key], path, checksums)
    verify_kaname_contracts(contracts, checksums, version)


def verify_migrations(root, migrations, checksums, version):
    registry = "evidence/store-migrate.go"
    verify_evidence(migrations["registry"], registry, checksums)
    source = (root / registry).read_text(encoding="utf-8")
    expected = sorted(re.findall(rf"^//go:embed migrations/({MIGRATION})$", source, re.MULTILINE))
    require(expected and len(expected) == len({version for _, version in expected}),
            "invalid embedded schema migration inventory")
    if version >= 42:
        require(CLI_LOGIN_MIGRATION in expected, "release requires the durable CLI login migration")
    if version >= 44:
        require(NATIVE_REGISTRATION_MIGRATION in expected, "release requires the native registration confirmation migration")
    if version >= 47:
        require(WORKLOAD_ENROLLMENT_MIGRATION in expected, "release requires the workload enrollment migration")
    if version >= 48:
        require(WORKLOAD_ENROLLMENT_HISTORY_MIGRATION in expected,
                "release requires the workload enrollment history migration")
    if version >= 51:
        require(VAULT_REGISTRATION_MIGRATION in expected, "release requires the Vault registration receipt migration")
    if version >= 52:
        require(VAULT_HUMAN_PROJECTION_MIGRATION in expected, "release requires the Vault human projection migration")
    if version >= 62:
        names = [name for name, _ in expected]
        HELM_INVENTORY["verify_release_migration_tail"](
            names, lambda name: checksums.get(f"migrations/{name}"), version,
        )
        migration_paths = {f"migrations/{filename}" for filename, _ in expected}
        require(migration_paths == {path for path in checksums if path.startswith("migrations/")},
                "unexpected release migration inventory")
    files = migrations["files"]
    require(len(files) == len(expected) and migrations["latestVersion"] == expected[-1][1],
            "release schema version does not match the migration inventory")
    for entry, (filename, version) in zip(files, expected, strict=True):
        require(entry["version"] == version, f"unexpected migration version: {filename}")
        verify_evidence(entry, f"migrations/{filename}", checksums)


def verify_kind_runbook_links(root, instructions, checksums):
    """Resolve installation links against the packaged files before publication."""
    guide = PurePosixPath(HELM_INVENTORY["KIND_RUNBOOK"])
    anchors = {}
    for link in re.findall(r"\]\(([^)]+)\)", instructions):
        if link.startswith(("https://", "http://")):
            continue
        target, _, anchor = link.partition("#")
        name = posixpath.normpath(guide.parent / target if target else guide)
        require(name in checksums, f"missing packaged Kind instruction target: {link}")
        if anchor and name.endswith(".md"):
            if name not in anchors:
                content = (root / name).read_text(encoding="utf-8")
                headings = re.findall(r"^#{1,6} (.+)$", content, re.MULTILINE)
                anchors[name] = {re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-") for text in headings}
            require(anchor in anchors[name], f"missing packaged Kind instruction heading: {link}")


def verify(root, revision):
    require(root.is_dir() and not root.is_symlink(), "bundle must be a directory")
    checksums = verify_checksums(root)
    release = read_json(root / "release.json")
    version = release["version"]
    require(type(version) is int and version in IMAGES and release["artifact"] == "iori-release-components" and
            release["sourceRevision"] == revision and release["goVersion"] == "go1.26.12" and
            release["platform"] == PLATFORM, "release metadata does not match requested component profile")
    components = release["components"]
    images = IMAGES[version]
    executables = NATIVE_COMPONENTS.get(version, ("iori",))
    require(isinstance(components, dict) and set(components) == {*executables, *images}, "unexpected release components")
    if version >= 6:
        require({path.name for path in (root / "bin").iterdir()} == set(executables), "unexpected native binary inventory")
    require({path.name for path in (root / "oci").iterdir()} == set(images), "unexpected OCI layout inventory")
    build_info_files = {path.name for path in (root / "evidence").glob("*.go-version-m.txt")}
    require(build_info_files == {f"{name}.go-version-m.txt" for name in components},
            "unexpected Go build information inventory")
    for name in executables:
        component = components[name]
        if version >= 6:
            require(isinstance(component, dict) and set(component) == {"path", "sha256", "buildInfo"} and
                    isinstance(component["buildInfo"], dict) and set(component["buildInfo"]) == {"path", "sha256"},
                    f"invalid native component metadata: {name}")
        path = f"bin/{name}"
        verify_evidence(component, path, checksums)
        require(stat.S_IMODE((root / path).stat().st_mode) == 0o755, f"invalid CLI mode: {name}")
    for name, component in components.items():
        verify_evidence(component["buildInfo"], f"evidence/{name}.go-version-m.txt", checksums)
    if LAUNCH_INIT in images:
        carrier = components[LAUNCH_INIT]
        require(carrier["buildInfo"]["sha256"] == components["iori-launch"]["buildInfo"]["sha256"],
                "launcher image build information does not match native launcher")
    notes_files = verify_image(root, NOTES, components[NOTES], revision, checksums, version) if NOTES in images else ()
    for name in images:
        if name != NOTES:
            verify_image(root, name, components[name], revision, checksums, version, notes_files)
    verify_contracts(release["contracts"], checksums, version)
    verify_evidence(release["dependencies"]["goMod"], "evidence/go.mod", checksums)
    verify_evidence(release["dependencies"]["goSum"], "evidence/go.sum", checksums)
    verify_migrations(root, release["migrations"], checksums, version)
    if version >= 24:
        verify_site_assets(root, release.get("siteAssets"), checksums, version)
    if version >= 52:
        profile = HELM_INVENTORY["kubelet_provider_config"](components[LAUNCH_INIT]["digest"])
        expected = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode("utf-8")
        require((root / HELM_INVENTORY["KIND_KUBELET_CONFIG"]).read_bytes() == expected,
                "kubelet must use the exact release carrier and workload ServiceAccount audience")
    if version >= 53:
        instructions = (root / HELM_INVENTORY["KIND_RUNBOOK"]).read_bytes()
        expected = HELM_INVENTORY["kind_runbook"](instructions.decode("utf-8"), revision, components, version)
        require(instructions == expected.encode("utf-8"), "Kind instructions must match the release revision and images")
        if version >= 83:
            acceptance = (root / "deploy/iori/tests/accept_openbao_kind.py").read_bytes()
            require((b"def verify_platform_images(" in acceptance) == (b" --scenario platform-images\n" in instructions),
                    "Kind image preflight must match the packaged acceptance program")
        if version >= 59:
            HELM_INVENTORY["verify_kind_provider_images"](root, instructions.decode("utf-8"), version)
        if version >= 61:
            verify_kind_runbook_links(root, instructions.decode("utf-8"), checksums)
    return components


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--revision", required=True, help="expected full source commit from a trusted channel")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"[0-9a-f]{40}", args.revision), "expected a complete lowercase Git commit ID")
        components = verify(args.bundle, args.revision)
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, EOFError) as error:
        parser.exit(1, f"verification failed: {error}\n")
    print(f"Verified Iori component bundle for {args.revision}")
    for name, component in components.items():
        print(f"{name} {component.get('digest') or 'sha256:' + component['sha256']}")


if __name__ == "__main__":
    main()
