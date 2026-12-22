# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Build offline Helm packages from pinned vendor inputs and native templates."""

from dataclasses import dataclass
from gzip import GzipFile
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from tarfile import TarInfo, USTAR_FORMAT, open as tar_open


PLATFORM = Path("deploy/platform")
VENDOR = Path("deploy/kind-mvp/prerequisites/helm")
DOMAINS = (
    "cert-manager", "trust-manager", "openbao", "cnpg", "zot", "envoy",
    "observability", "kyverno", "kaname", "oci-publish", "iori",
)
CHART_VERSION = "0.2.0"
CURRENT_RELEASE_VERSION = 83
OPENBAO_ARCHIVE = "openbao-0.30.8.tgz"
OPENBAO_ARCHIVE_SHA256 = "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b"
ZOT_ARCHIVE = "zot-0.1.124.tgz"
ZOT_ARCHIVE_SHA256 = "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965"
ENVOY_ARCHIVE = "gateway-helm-v1.10.1.tgz"
ENVOY_ARCHIVE_SHA256 = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
IORI_SQL = {
    "walObservationSQL": "wal-observation-functions.sql",
    "walGenesisSQL": "wal-genesis.sql",
    "vaultRouteAttemptSQL": "20261207010000_vault_route_attempts.sql",
    "vaultProjectionJournalSQL": "20261207030000_vault_projection_journal.sql",
    "workloadFenceSQL": "20261205082600_workload_fence.sql",
    "workloadPlansSQL": "20261205075400_workload_plans.sql",
    "workloadReadbackSQL": "20261204090000_workload_readback.sql",
}
IORI_JOB_SQL = {
    "ledger": (
        "20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
        "20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql",
        "20261220060000_kind_job_activation.sql", "20261220100000_kind_job_outcome_readback.sql",
        "20261220190000_kind_job_activation_expiry.sql",
    ),
    "plan": ("20261207020000_job_plans.sql", "20261220180000_job_migration_approvals.sql"),
    "issuance": ("20261213010000_job_issuance.sql", "20261220080000_kind_job_native_issuance.sql",
                 "20261220090000_kind_job_native_issuance_readback.sql"),
    "migration": ("20261220070000_job_migration_leases.sql", "20261220191000_job_migration_network.sql",
                  "20261220234000_job_migration_api_readback.sql",
                  "20261220234100_job_migration_job_observations.sql",
                  "20261220234200_job_migration_broker_work.sql"),
    "pod-reader": ("20261220120000_kind_job_admitted_pod_readback.sql",),
}
V77_IORI_DATABASE_ORDER_SQL = (
    *(Path("internal/dborderowner") / name for name in (
        "schema.sql", "effects.sql", "qualification.sql", "scope_enrollment_grants.sql", "scope_provider.sql",
        "scope_provider_openbao_generation.sql", "scope_directory.sql",
    )),
    Path("deploy/postgresql/openbao-binding-leases.sql"),
)
IORI_DATABASE_ORDER_SQL = (
    *V77_IORI_DATABASE_ORDER_SQL,
    Path("internal/dborderowner/scope_directory_enrollment.sql"),
    Path("internal/dborderowner/scope_directory_enrollment_witness.sql"),
)


@dataclass(frozen=True)
class Installation:
    namespace: str
    release: str
    chart: str
    timeout: str
    dependencies: dict[str, str]

    @property
    def domain(self):
        return self.namespace.removeprefix("prt-")

    @property
    def archive(self):
        return f"{self.chart}-{CHART_VERSION}.tgz"


def installations(source):
    raw = json.loads((source / PLATFORM / "installations.json").read_bytes())
    plan = tuple(Installation(**item) for item in raw)
    if (tuple(item.namespace for item in plan) != tuple(f"prt-{d}" for d in DOMAINS)
            or len({item.release for item in plan}) != len(plan)
            or len({item.archive for item in plan}) != len(plan)):
        raise ValueError("expected one release per platform namespace in installation order")
    for item in plan:
        if (item.chart != ("iori" if item.domain == "iori" else "iori-" + item.domain)
                or not re.fullmatch(r"[a-z][a-z0-9-]{0,52}", item.release)
                or not re.fullmatch(r"[1-9][0-9]?m", item.timeout)):
            raise ValueError(f"invalid Helm installation for {item.namespace}")
        for name, expected in item.dependencies.items():
            if (not re.fullmatch(r"[a-z][a-z0-9-]*-v?\d+\.\d+\.\d+\.tgz", name)
                    or not re.fullmatch(r"[a-f0-9]{64}", expected)):
                raise ValueError(f"invalid Helm dependency for {item.namespace}")
    return plan


def _read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular chart file: {path}")
    return path.read_bytes()


def _kaname_dependency(data, add):
    """Reuse only the pinned, six-patch subchart. Its former parent is not installed."""
    prefix = "kaname-installation/charts/kaname/"
    with tar_open(fileobj=BytesIO(data), mode="r:gz") as archive:
        for entry in archive:
            name = entry.name
            if name == "kaname-installation/PROVENANCE":
                target = "files/kaname/PROVENANCE"
            elif name.startswith(prefix):
                target = "charts/kaname/" + name[len(prefix):]
            else:
                continue
            if not entry.isfile() or entry.size > 4 * 1024 * 1024:
                raise ValueError(f"unexpected Kaname dependency member: {name}")
            add(target, archive.extractfile(entry).read())


def _pinned_dependency_members(raw, chart, upstream, expected_digest):
    if sha256(raw).hexdigest() != expected_digest:
        raise ValueError(f"unexpected upstream {upstream} dependency digest")
    files = {}
    prefix = f"{chart}/"
    with tar_open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        for entry in archive:
            name = entry.name.removeprefix(prefix)
            if (not entry.name.startswith(prefix) or not entry.isfile() or not 0 <= entry.size <= 4 * 1024 * 1024
                    or name in files or "\\" in name or any(part in ("", ".", "..") for part in name.split("/"))):
                raise ValueError(f"unexpected {upstream} dependency member: {entry.name}")
            with archive.extractfile(entry) as contents:
                files[name] = contents.read()
    return files


def _remove_pinned_templates(files, upstream, *names):
    for name in names:
        if name not in files:
            raise ValueError(f"missing pinned {upstream} dependency member: {name}")
        del files[name]


def openbao_v78_dependency(raw):
    """Derive the v78 subchart from the OpenBao archive pinned by OPENBAO_ARCHIVE_SHA256.

    Bao starts directly with the pinned standalone HCL. Kubelet retries a sealed
    start with a refreshed projection and preserves the drain delay before
    signaling Bao. The parent HTTPS test uses no server volumes.
    """
    files = _pinned_dependency_members(raw, "openbao", "OpenBao", OPENBAO_ARCHIVE_SHA256)
    # The upstream test inherits all server volumes, including the Shamir shares.
    _remove_pinned_templates(files, "OpenBao", "templates/tests/server-test.yaml")
    template = "templates/server-statefulset.yaml"
    statefulset = files[template]
    old_mode = b'{{ template "openbao.mode" . }}\n'
    standalone_mode = old_mode + b'''{{- $server := .Values.server }}
{{- if not (and (eq .mode "standalone") (empty $server.extraArgs)
               (not $server.shareProcessNamespace)
               (not .Values.global.tlsDisable) $server.readinessProbe.enabled
               (eq $server.readinessProbe.path "/v1/sys/health")
               (empty $server.livenessProbe.execCommand)
               (kindIs "string" $server.standalone.config)
               (eq (sha256sum (trim $server.standalone.config)) "3b78205299f03047f5a2bb55be8057be57822d72b0b363d2c6260eb49d180442")) }}
  {{- fail "Iori OpenBao v78 requires the pinned standalone HCL, a private process namespace, HTTP readiness and no server argument or exec probe overrides" }}
{{- end }}
'''
    old_spec = b'    spec:\n      {{ template "openbao.affinity" . }}'
    protected_spec = b'    spec:\n      runtimeClassName: iori-openbao\n      {{ template "openbao.affinity" . }}'
    old_command = b'''          command:
          - "/bin/sh"
          - "-ec"
          args: {{ template "openbao.args" . }}
'''
    direct_command = b'''          command: ["/usr/bin/bao"]
          args: ["server", "-config=/openbao/config/extraconfig-from-values.hcl"]
          startupProbe:
            httpGet: {scheme: HTTPS, path: /v1/sys/health, port: 8200}
            periodSeconds: 5
            timeoutSeconds: 3
            failureThreshold: 60
'''
    old_shutdown = b'''            # openbao container doesn't receive SIGTERM from Kubernetes
            # and after the grace period ends, Kube sends SIGKILL.  This
            # causes issues with graceful shutdowns such as deregistering itself
            # from Consul (zombie services).
            preStop:
              exec:
                command: [
                    "/bin/sh", "-c",
                    # Adding a sleep here to give the pod eviction a
                    # chance to propagate, so requests will not be made
                    # to this pod while it's terminating
                    "sleep {{ .Values.server.preStopSleepSeconds }} && kill -SIGTERM $(pidof bao)",
                  ]
'''
    native_shutdown = b'''            preStop:
              sleep:
                seconds: {{ .Values.server.preStopSleepSeconds | toJson }}
'''
    for upstream, replacement in (
        (old_mode, standalone_mode), (old_spec, protected_spec),
        (old_command, direct_command), (old_shutdown, native_shutdown),
    ):
        if statefulset.count(upstream) != 1:
            raise ValueError("the pinned OpenBao StatefulSet no longer matches the v78 patch")
        statefulset = statefulset.replace(upstream, replacement, 1)
    files[template] = statefulset
    return package_members("openbao", files)


def zot_v78_dependency(raw):
    """Remove the upstream catalog probes in favor of the parent's registry authentication tests."""
    files = _pinned_dependency_members(raw, "zot", "Zot", ZOT_ARCHIVE_SHA256)
    _remove_pinned_templates(files, "Zot", "templates/tests/test-connection.yaml", "templates/tests/test-connection-fails.yaml")
    return package_members("zot", files)


def envoy_v78_dependency(raw):
    """Remove the upstream certgen hooks because cert-manager issues the Envoy TLS Secrets."""
    chart = "gateway-helm"
    files = _pinned_dependency_members(raw, chart, "Envoy", ENVOY_ARCHIVE_SHA256)
    # The pinned templates render even when certgen.enabled is false.
    _remove_pinned_templates(files, "Envoy", "templates/certgen.yaml", "templates/certgen-rbac.yaml")
    return package_members(chart, files)


def members(source, item, *, database_order_sql=IORI_DATABASE_ORDER_SQL, release_version=CURRENT_RELEASE_VERSION):
    """Collect each resource once. No template evaluation, environment or network access."""
    root = source / PLATFORM / item.domain
    files = {}

    def put(name, data):
        if (name in files or "\\" in name or name.startswith("/")
                or any(part in ("", ".", "..") for part in name.split("/"))):
            raise ValueError(f"duplicate or unsafe chart member: {name}")
        files[name] = data

    def add(name, path):
        put(name, _read(path))

    def tree(path, target):
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"expected a chart directory: {path}")
        for child in sorted(path.iterdir()):
            if child.name.startswith(".") or child.is_symlink():
                raise ValueError(f"unexpected chart input: {child}")
            name = target + "/" + child.name
            if child.is_dir():
                tree(child, name)
            else:
                add(name, child)

    for name in ("Chart.yaml", "values.yaml"):
        add(name, root / name)
    if (root / "values.schema.json").exists():
        add("values.schema.json", root / "values.schema.json")
    for directory in ("templates", "files", "crds"):
        if (root / directory).exists():
            tree(root / directory, directory)
    if item.domain in ("iori", "observability"):
        app = source / "deploy" / item.domain
        tree(app / "templates", "templates")
        if item.domain == "iori":
            tree(app / "crds", "crds")
            tree(app / "files", "files")
            for key, filename in IORI_SQL.items():
                add("files/kind/sql/" + key + ".sql", source / "deploy/postgresql" / filename)
            # Archived namespace charts predate the native Job stores.
            if (app / "templates/_job-storage.tpl").is_file():
                for store, contracts in IORI_JOB_SQL.items():
                    put(f"files/kind/sql/job-{store}.sql", b"\n".join(
                        _read(source / "deploy/postgresql" / filename) for filename in contracts))
            for path in database_order_sql:
                add("files/kind/sql/database-order/" + path.name, source / path)
            add("files/kind/database.yaml", source / VENDOR.parent / "iori-postgres.yaml")
        else:
            if release_version >= 78:
                # Iori uses native tenant-scoped Victoria APIs. The standalone
                # chart's static Envoy proxy is not a member of this release.
                files.pop("templates/query.yaml")
                files.pop("templates/query-config.yaml")
            put("templates/_observability-backends.tpl", files.pop("templates/backends.yaml"))
            tree(app / "config", "config")

    if item.domain not in ("cert-manager", "trust-manager"):
        add("templates/platform/_trust-manager.tpl", source / PLATFORM / "shared/templates/_trust-manager.tpl")
        add("files/platform/inventory.yaml", source / VENDOR / "bao-certificates/files/inventory.yaml")
        add("files/platform/iori-base.yaml", source / VENDOR / "bao-certificates/files/iori-base.yaml")
    if item.domain not in ("cert-manager", "trust-manager", "openbao"):
        common = source / PLATFORM / "shared/templates"
        templates = ["_public-trust.tpl", "certificates.yaml"]
        if item.domain in ("kaname", "iori", "kyverno", "cnpg"):
            templates.append("consumer-ca.yaml")
        if item.domain in ("kaname", "iori"):
            templates.append("cnpg-profile.yaml")
        if item.domain in ("kaname", "iori", "envoy"):
            templates.append("initialize-keys.yaml")
        for name in templates:
            add("templates/platform/" + name, common / name)

    # Archived charts predate Pod admission. Whenever the installation guard
    # refers to this file, require the same bytes used by OpenBao.
    guards = "files/platform/kyverno-admission-pods.yaml"
    if item.domain == "kyverno" and guards.encode() in files["templates/installation.yaml"]:
        add(guards, source / PLATFORM / "openbao/templates/kyverno-admission-pods.yaml")

    if item.domain == "kaname":
        for name in ("iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml"):
            add("files/authority/" + name, source / "deploy/kaname" / name)
    direct_openbao = item.domain == "openbao" and release_version >= 78
    if direct_openbao and item.dependencies.keys() != {OPENBAO_ARCHIVE}:
        raise ValueError(f"OpenBao v78 requires the pinned {OPENBAO_ARCHIVE} dependency")
    zot_v78 = item.domain == "zot" and release_version >= 78
    if zot_v78 and item.dependencies.keys() != {ZOT_ARCHIVE}:
        raise ValueError(f"Zot v78 requires the pinned {ZOT_ARCHIVE} dependency")
    envoy_v78 = item.domain == "envoy" and release_version >= 78
    if envoy_v78 and ENVOY_ARCHIVE not in item.dependencies:
        raise ValueError(f"Envoy v78 requires the pinned {ENVOY_ARCHIVE} dependency")
    for name, expected in item.dependencies.items():
        raw = _read(source / VENDOR / name)
        if sha256(raw).hexdigest() != expected:
            raise ValueError(f"vendor chart digest mismatch: {name}")
        if item.domain == "kaname":
            _kaname_dependency(raw, put)
            if not all(key in files for key in ("charts/kaname/Chart.yaml", "files/kaname/PROVENANCE")):
                raise ValueError("incomplete pinned Kaname dependency")
        else:
            if direct_openbao:
                raw = openbao_v78_dependency(raw)
            elif zot_v78:
                raw = zot_v78_dependency(raw)
            elif envoy_v78 and name == ENVOY_ARCHIVE:
                raw = envoy_v78_dependency(raw)
            put("charts/" + name, raw)
    return files


def package(source, item, *, release_version=CURRENT_RELEASE_VERSION):
    return package_members(item.chart, members(source, item, release_version=release_version))


def package_members(chart, files):
    buf = BytesIO()
    with GzipFile(mode="wb", fileobj=buf, filename="", mtime=0) as gzip:
        with tar_open(mode="w", fileobj=gzip, format=USTAR_FORMAT) as archive:
            for name, content in sorted(files.items()):
                header = TarInfo(f"{chart}/{name}")
                header.mode = 0o644
                header.size = len(content)
                archive.addfile(header, BytesIO(content))
    return buf.getvalue()
