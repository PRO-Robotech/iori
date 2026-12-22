# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Assemble the staged Iori component bundle and OCI image layouts."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sys
import tarfile

HELM_INVENTORY = runpy.run_path(str(Path(__file__).resolve().with_name("release_helm_assets.py")))
PLATFORM_CHARTS = runpy.run_path(str(Path(__file__).resolve().with_name("release_namespace_charts.py")))
RELEASE_VERSION = PLATFORM_CHARTS["CURRENT_RELEASE_VERSION"]
HELM_ASSETS = HELM_INVENTORY["helm_assets_for_version"](RELEASE_VERSION)
HELM_EXECUTABLES = (*HELM_INVENTORY["HELM_EXECUTABLES"], *HELM_INVENTORY.get("V38_HELM_EXECUTABLES", ()))


PLATFORM = {"os": "linux", "architecture": "amd64"}
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar"
NATIVE_COMPONENTS = ("iori", "iori-launch", "iori-runtime-guard")
LAUNCH_INIT = "iori-launch-init"
API_COMPONENT = "iori-api"
PLACEMENT_OWNER = "iori-placement-owner"
RETIRED_ROUTE_OWNER = "iori-retired-route-owner"
ROUTE_EFFECT_OWNER = "iori-route-effect-owner"
ADAPTER = "iori-adapter"
NOTES = "iori-notes"
NOTES_LAYER_DIRECTORY = "usr/share/iori/examples/notes"
MAX_NOTES_LAYER = 64 << 20
VAULT_PROJECTION_OWNER = "iori-vault-projection-owner"
WORKLOAD_PROFILE_OWNER = "iori-workload-profile-owner"
CONTROLLER = "iori-controller"
ADMIN = "iori-admin"
IMAGE_COMPONENTS = (
    "iori-portal", "iori-wal-owner", "iori-workload-readback",
    "iori-workload-plan-owner", NOTES,
)
# Keep the site asset paths and executable modes in sync with verify-release-components.py.
SITE_ASSETS = (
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
    "docs/deployment/kubernetes-readback.md",
    "docs/deployment/launcher-admission.md",
    "deploy/observability/Chart.yaml",
    "deploy/observability/README.md",
    "deploy/observability/config/edge.vrl",
    "deploy/observability/config/workload.vrl",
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
    "deploy/kyverno-admission/README.md",
    "deploy/kyverno-admission/policy.yaml",
    "deploy/kyverno-admission/post-renderer/harden-rbac.py",
    "deploy/kyverno-admission/post-renderer/plugin.yaml",
    "deploy/project-build/README.md",
    "deploy/project-build/install.yaml",
    "deploy/project-build/job.yaml",
    "deploy/project-build/run.sh",
    "scripts/build-project-image.sh",
    "scripts/publish-project-image.sh",
    "scripts/render-release-components.py",
    *HELM_ASSETS,
)
SITE_EXECUTABLES = (
    "deploy/kyverno-admission/post-renderer/harden-rbac.py",
    "deploy/observability/render-envoy.py",
    "deploy/observability/smoke/run.py",
    "deploy/observability/tests/verify.py",
    "deploy/project-build/run.sh",
    "scripts/build-project-image.sh",
    "scripts/publish-project-image.sh",
    "scripts/render-release-components.py",
    *HELM_EXECUTABLES,
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path, value):
    path.write_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def evidence(bundle, path):
    return {"path": path.relative_to(bundle).as_posix(), "sha256": sha256(path)}


def copy_evidence(source, bundle, source_name, artifact_name):
    original = source / source_name
    if not original.is_file() or any(
        path.is_symlink() for path in (original, *original.parents) if path.is_relative_to(source)
    ):
        raise ValueError(f"Missing regular source evidence: {source_name}")
    copied = bundle / artifact_name
    copied.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(original, copied)
    return evidence(bundle, copied)


def descriptor(media_type, path):
    return {"mediaType": media_type, "digest": "sha256:" + sha256(path), "size": path.stat().st_size}


def put_blob(blobs, temporary, media_type):
    result = descriptor(media_type, temporary)
    temporary.rename(blobs / result["digest"].split(":", 1)[1])
    return result


def put_json_blob(layout, blobs, media_type, value):
    temporary = layout / ".blob.json"
    write_json(temporary, value)
    return put_blob(blobs, temporary, media_type)


def add_layer_file(layer, path, name, mode, epoch):
    with path.open("rb") as content:
        entry = tarfile.TarInfo(name)
        entry.size = os.fstat(content.fileno()).st_size
        entry.mode = mode
        entry.uid = entry.gid = 0
        entry.mtime = epoch
        layer.addfile(entry, content)


def add_notes_layout(layer, layout, epoch):
    # The layout was just generated by write_image in this same bundle.
    blobs = sorted((layout / "blobs/sha256").iterdir())
    if len(blobs) != 3 or any(not re.fullmatch(r"[0-9a-f]{64}", blob.name) for blob in blobs):
        raise ValueError("expected one manifest, config and layer for the Notes example")
    for path in (layout / "oci-layout", layout / "index.json", *blobs):
        if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= MAX_NOTES_LAYER:
            raise ValueError(f"invalid Notes layout file: {path.name}")
        name = f"{NOTES_LAYER_DIRECTORY}/{path.relative_to(layout).as_posix()}"
        add_layer_file(layer, path, name, 0o444, epoch)


def write_image(bundle, name, binary, revision, epoch, created, *, entrypoint_args=(), cmd=(), notes_layout=None):
    layout = bundle / "oci" / name
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    layer_path = layout / ".layer.tar"
    with tarfile.open(layer_path, "w", format=tarfile.USTAR_FORMAT) as layer:
        add_layer_file(layer, binary, binary.name, 0o755, epoch)
        if notes_layout is not None:
            add_notes_layout(layer, notes_layout, epoch)
    layer = put_blob(blobs, layer_path, LAYER_TYPE)

    labels = {
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.title": name,
    }
    runtime = {"Entrypoint": ["/" + binary.name, *entrypoint_args], "User": "65532:65532", "Labels": labels}
    if cmd:
        runtime["Cmd"] = list(cmd)
    config = put_json_blob(layout, blobs, CONFIG_TYPE, {
        **PLATFORM,
        "created": created,
        "config": runtime,
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
    })
    manifest = put_json_blob(layout, blobs, MANIFEST_TYPE, {
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": config,
        "layers": [layer],
        "annotations": labels,
    })
    write_json(layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
    write_json(layout / "index.json", {
        "schemaVersion": 2,
        "mediaType": INDEX_TYPE,
        "manifests": [{
            **manifest,
            "platform": PLATFORM,
            "annotations": {"org.opencontainers.image.ref.name": name},
        }],
    })
    return {"path": layout.relative_to(bundle).as_posix(), "digest": manifest["digest"]}


def copy_migrations(source, bundle):
    registry = "internal/store/migrate.go"
    migration_source = (source / registry).read_text(encoding="utf-8")
    embedded = sorted(re.findall(r"^//go:embed migrations/(\d{14}_[a-z0-9_]+\.sql)$", migration_source, re.MULTILINE))
    if not embedded or len(set(name[:14] for name in embedded)) != len(embedded):
        raise ValueError("Expected uniquely versioned embedded migrations")
    (bundle / "migrations").mkdir()
    files = [
        {
            "version": name[:14],
            **copy_evidence(source, bundle, f"internal/store/migrations/{name}", f"migrations/{name}"),
        }
        for name in embedded
    ]
    digests = {name: entry["sha256"] for name, entry in zip(embedded, files, strict=True)}
    HELM_INVENTORY["verify_release_migration_tail"](embedded, digests.get, RELEASE_VERSION)
    return {
        "latestVersion": files[-1]["version"],
        "files": files,
        "registry": copy_evidence(source, bundle, registry, "evidence/store-migrate.go"),
    }


def write_checksums(bundle, epoch):
    checksums = bundle / "SHA256SUMS"
    lines = [
        f"{sha256(path)}  {path.relative_to(bundle).as_posix()}\n"
        for path in sorted(bundle.rglob("*"))
        if path.is_file()
    ]
    checksums.write_bytes("".join(lines).encode("utf-8"))
    executables = {bundle / "bin" / name for name in NATIVE_COMPONENTS}
    executables.update(bundle / name for name in SITE_EXECUTABLES)
    for path in [bundle, *bundle.rglob("*")]:
        path.chmod(0o755 if path.is_dir() or path in executables else 0o644)
        os.utime(path, (epoch, epoch))


def main():
    source = Path(sys.argv[1])
    binaries = Path(sys.argv[2])
    bundle = Path(sys.argv[3])
    revision, source_epoch, go_version = sys.argv[4:7]
    epoch = int(source_epoch)
    created = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    kubelet_config = HELM_INVENTORY["KIND_KUBELET_CONFIG"]
    charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][RELEASE_VERSION]
    site = {name: copy_evidence(source, bundle, name, name) for name in SITE_ASSETS
            if name != kubelet_config and name not in charts}
    installations = HELM_INVENTORY["PLATFORM_INSTALLATIONS"]
    if site[installations]["sha256"] != HELM_INVENTORY["PLATFORM_INSTALLATIONS_SHA256"][RELEASE_VERSION]:
        raise ValueError("unexpected namespace installation plan")
    for item in PLATFORM_CHARTS["installations"](source):
        name = f"deploy/platform/helm/{item.archive}"
        path = bundle / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(PLATFORM_CHARTS["package"](source, item))
        site[name] = evidence(bundle, path)
        if charts.get(name) != site[name]["sha256"]:
            raise ValueError(f"unexpected namespace chart digest: {name}")
    if set(site) != set(SITE_ASSETS) - {kubelet_config}:
        raise ValueError("unexpected generated namespace chart inventory")
    HELM_INVENTORY["verify_database_order_sql"](bundle, RELEASE_VERSION)
    chart = HELM_INVENTORY["kaname_installation_for_version"](RELEASE_VERSION)
    if site[chart]["sha256"] != HELM_INVENTORY["KANAME_INSTALLATION_SHA256"][chart]:
        raise ValueError("release requires the pinned Kaname installation chart")
    for path, expected in HELM_INVENTORY["kind_chart_pins"](RELEASE_VERSION).items():
        if site[path]["sha256"] != expected:
            raise ValueError(f"unexpected Kind chart digest: {path}")
    for path, expected in HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][RELEASE_VERSION].items():
        if site[path]["sha256"] != expected:
            raise ValueError(f"unexpected Kind build registry input digest: {path}")
    HELM_INVENTORY["verify_kaname_runtime_patch"](
        bundle / HELM_INVENTORY["KANAME_RUNTIME_BUILDER"], site[HELM_INVENTORY["KANAME_RUNTIME_PATCH"]]["sha256"],
    )
    if RELEASE_VERSION >= 78:
        HELM_INVENTORY["verify_native_kaname"](bundle, RELEASE_VERSION)

    (bundle / "bin").mkdir()
    components = {
        name: copy_evidence(binaries, bundle, name, f"bin/{name}") for name in NATIVE_COMPONENTS
    }
    for name in IMAGE_COMPONENTS:
        components[name] = write_image(bundle, name, binaries / name, revision, epoch, created)
    for name in (
        API_COMPONENT, PLACEMENT_OWNER, RETIRED_ROUTE_OWNER, ROUTE_EFFECT_OWNER, ADAPTER,
        VAULT_PROJECTION_OWNER, WORKLOAD_PROFILE_OWNER, CONTROLLER,
    ):
        notes_layout = bundle / components[NOTES]["path"] if name == ADAPTER else None
        components[name] = write_image(
            bundle, name, binaries / name, revision, epoch, created, cmd=("--help",), notes_layout=notes_layout,
        )
    # The init image packages the same launcher executable and Go build information.
    components[LAUNCH_INIT] = write_image(
        bundle, LAUNCH_INIT, bundle / "bin/iori-launch", revision, epoch, created, entrypoint_args=("--install",),
    )
    shutil.copyfile(bundle / "evidence/iori-launch.go-version-m.txt", bundle / f"evidence/{LAUNCH_INIT}.go-version-m.txt")
    components[ADMIN] = write_image(
        bundle, ADMIN, bundle / "bin/iori", revision, epoch, created, entrypoint_args=("admin", "pod"),
    )
    shutil.copyfile(bundle / "evidence/iori.go-version-m.txt", bundle / f"evidence/{ADMIN}.go-version-m.txt")
    for name, component in components.items():
        component["buildInfo"] = evidence(bundle, bundle / "evidence" / f"{name}.go-version-m.txt")

    protobuf = bundle / "contracts/iori.pb"
    kaname_registration = bundle / "contracts/kaname-registration.pb"
    for descriptor in (protobuf, kaname_registration):
        if not descriptor.is_file() or descriptor.stat().st_size == 0:
            raise ValueError(f"Expected the generated protobuf descriptor: {descriptor.name}")
    runbook = HELM_INVENTORY["KIND_RUNBOOK"]
    instructions = HELM_INVENTORY["kind_runbook"](
        (bundle / runbook).read_text(encoding="utf-8"), revision, components, RELEASE_VERSION,
    )
    (bundle / runbook).write_text(instructions, encoding="utf-8")
    site[runbook] = evidence(bundle, bundle / runbook)
    profile = bundle / kubelet_config
    write_json(profile, HELM_INVENTORY["kubelet_provider_config"](components[LAUNCH_INIT]["digest"]))
    site[kubelet_config] = evidence(bundle, profile)
    projection_journal = copy_evidence(
        source, bundle, "deploy/postgresql/20261207030000_vault_projection_journal.sql", "contracts/vault-projection-journal.sql",
    )
    if projection_journal["sha256"] != HELM_INVENTORY["VAULT_PROJECTION_JOURNAL_SHA256"][RELEASE_VERSION]:
        raise ValueError("unexpected Vault projection journal digest")
    write_json(bundle / "release.json", {
        "version": RELEASE_VERSION,
        "artifact": "iori-release-components",
        "sourceRevision": revision,
        "goVersion": go_version,
        "platform": PLATFORM,
        "components": components,
        "contracts": {
            "kanameCatalog": copy_evidence(
                source, bundle, "deploy/kaname/iori.iam.yaml", "contracts/kaname-catalog.iam.yaml",
            ),
            "kanameInstallation": copy_evidence(
                source, bundle, "deploy/kaname/iori-installation.iam.yaml", "contracts/kaname-installation.iam.yaml",
            ),
            "kanameRegistration": evidence(bundle, kaname_registration),
            "openapi": copy_evidence(source, bundle, "docs/product/production/openapi-v1.yaml", "contracts/openapi-v1.yaml"),
            "imageImportOpenapi": copy_evidence(
                source, bundle, "docs/product/production/image-import-openapi.yaml", "contracts/image-import-openapi.yaml",
            ),
            "protobuf": evidence(bundle, protobuf),
            "workloadReadback": copy_evidence(
                source, bundle, "deploy/postgresql/20261204090000_workload_readback.sql", "contracts/workload-readback.sql",
            ),
            "workloadPlans": copy_evidence(
                source, bundle, "deploy/postgresql/20261205075400_workload_plans.sql", "contracts/workload-plans.sql",
            ),
            "workloadFence": copy_evidence(
                source, bundle, "deploy/postgresql/20261205082600_workload_fence.sql", "contracts/workload-fence.sql",
            ),
            "jobLedger": copy_evidence(
                source, bundle, "deploy/postgresql/20261205130000_job_ledger.sql", "contracts/job-ledger.sql",
            ),
            "jobOutcomes": copy_evidence(
                source, bundle, "deploy/postgresql/20261205140000_job_outcomes.sql", "contracts/job-outcomes.sql",
            ),
            "jobFenceDispatch": copy_evidence(
                source, bundle, "deploy/postgresql/20261213020000_job_fence_dispatch.sql", "contracts/job-fence-dispatch.sql",
            ),
            "jobPodAttempts": copy_evidence(
                source, bundle, "deploy/postgresql/20261213030000_job_pod_attempts.sql", "contracts/job-pod-attempts.sql",
            ),
            "jobIssuance": copy_evidence(
                source, bundle, "deploy/postgresql/20261213010000_job_issuance.sql", "contracts/job-issuance.sql",
            ),
            "jobPlans": copy_evidence(
                source, bundle, "deploy/postgresql/20261207020000_job_plans.sql", "contracts/job-plans.sql",
            ),
            "placementBindings": copy_evidence(
                source, bundle, "deploy/postgresql/20261205160000_placement_bindings.sql", "contracts/placement-bindings.sql",
            ),
            "routeLedger": copy_evidence(
                source, bundle, "deploy/postgresql/20261205170000_route_ledger.sql", "contracts/route-ledger.sql",
            ),
            "vaultRouteAttempts": copy_evidence(
                source, bundle, "deploy/postgresql/20261207010000_vault_route_attempts.sql", "contracts/vault-route-attempts.sql",
            ),
            "vaultProjectionJournal": projection_journal,
        },
        "dependencies": {
            "goMod": copy_evidence(source, bundle, "go.mod", "evidence/go.mod"),
            "goSum": copy_evidence(source, bundle, "go.sum", "evidence/go.sum"),
        },
        "migrations": copy_migrations(source, bundle),
        "siteAssets": site,
    })
    write_checksums(bundle, epoch)


if __name__ == "__main__":
    main()
