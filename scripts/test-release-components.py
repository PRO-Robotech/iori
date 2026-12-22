#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise release inventories and rendered Kubernetes resources with synthetic binaries."""

import argparse
import ast
import base64
from dataclasses import replace
from functools import cache
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
ReleaseBuilderInputsTest = runpy.run_path(str(SCRIPTS / "test-release-builder-inputs.py"))["ReleaseBuilderInputsTest"]
HELM_INVENTORY = runpy.run_path(str(SCRIPTS / "release_helm_assets.py"))
NAMESPACE_CHARTS = runpy.run_path(str(SCRIPTS / "release_namespace_charts.py"))
CURRENT_RELEASE_VERSION = NAMESPACE_CHARTS["CURRENT_RELEASE_VERSION"]
HELM_ASSETS = HELM_INVENTORY["helm_assets_for_version"](37)
HELM_EXECUTABLES = HELM_INVENTORY["HELM_EXECUTABLES"]
HELM_SITE_DIRECTORIES = HELM_INVENTORY["HELM_SITE_DIRECTORIES"]
V38_HELM_ASSETS = HELM_INVENTORY.get("V38_HELM_ASSETS", ())
V38_HELM_SITE_DIRECTORIES = HELM_INVENTORY.get("V38_HELM_SITE_DIRECTORIES", ())
V37_KANAME_INSTALLATION = HELM_INVENTORY["V37_KANAME_INSTALLATION"]
V39_KANAME_INSTALLATION = HELM_INVENTORY["V39_KANAME_INSTALLATION"]
V40_KANAME_INSTALLATION = HELM_INVENTORY["V40_KANAME_INSTALLATION"]
V44_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.7.tgz"
V45_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.8.tgz"
V52_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.12.tgz"
V54_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.13.tgz"
V55_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.14.tgz"
V56_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.15.tgz"
V57_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.19.tgz"
V59_KANAME_INSTALLATION = "deploy/kind-mvp/prerequisites/helm/kaname-installation-0.1.20.tgz"
V73_KANAME_INSTALLATION = HELM_INVENTORY["V73_KANAME_INSTALLATION"]
V75_KANAME_INSTALLATION = HELM_INVENTORY["V75_KANAME_INSTALLATION"]
V78_KANAME_INSTALLATION = HELM_INVENTORY["V78_KANAME_INSTALLATION"]
V81_KANAME_INSTALLATION = HELM_INVENTORY["V81_KANAME_INSTALLATION"]
V82_KANAME_INSTALLATION = HELM_INVENTORY["V82_KANAME_INSTALLATION"]
V72_KANAME_IMAGE_DIGEST = b"2dfd5b57be4193df7e5e73632545eab75c3c5ff0718a9f7af9ea5e27b76053ef"
V73_KANAME_IMAGE_DIGEST = b"e02e7770300de9d582a22266577994152ae30918f4d87a742c2245d2aad56cd5"
V75_KANAME_IMAGE_DIGEST = b"8ec8960bdda96f3d5ef8d8bfea7d34ce70a647eb78d1b839f49edfd712fa5686"
KIND_APPLICATION_TEMPLATE = "deploy/iori/templates/_kind-application.tpl"
ASSIGNMENT_CONTROLLER_TEMPLATE = "deploy/iori/templates/assignment-controller.yaml"
DATABASE_WORKLOAD_TEMPLATE = HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"]
PRIVATE_ADAPTER_TEMPLATE = "deploy/iori/templates/_private-adapter.tpl"
PLATFORM_INSTALLATIONS = HELM_INVENTORY["PLATFORM_INSTALLATIONS"]
KANAME_PLATFORM_ROOT = "deploy/platform/kaname/"
KANAME_PUBLICATION_READER = KANAME_PLATFORM_ROOT + "files/publication-reader.sql"
KANAME_ACL_AUTHORITY_MEMBER = "files/authority/iori-acl-controller.iam.yaml"
KANAME_ACL_AUTHORITY = KANAME_PLATFORM_ROOT + KANAME_ACL_AUTHORITY_MEMBER
KANAME_PLATFORM_INPUTS = ("files/migration-version", "templates/auth-edge.yaml")
KIND_RUNBOOK = HELM_INVENTORY["KIND_RUNBOOK"]
# Source bytes from 135f4701, before the v73 Kaname image change.
V72_KANAME_ASSET_SHA256 = {
    KIND_APPLICATION_TEMPLATE: "160c33062fcaedc267f4955a0abe376885ada120b836d67ab6ac662ffd92c016",
    "deploy/iori/tests/bao_install.py": "bdd2ce31a7a32b3562655cdc2e5a96bb1df2cedda9e4ea59a5ac1e2055650a74",
}
PLATFORM_KANAME_CHART = "deploy/platform/helm/iori-kaname-0.2.0.tgz"
PLATFORM_IORI_CHART = HELM_INVENTORY["UNIFIED_IORI_CHART"]
PLATFORM_OBSERVABILITY_CHART = "deploy/platform/helm/iori-observability-0.2.0.tgz"
MANAGED_VECTOR_TEMPLATE = "deploy/platform/observability/templates/managed-vector-config.yaml"
PLATFORM_OPENBAO_CHART = HELM_INVENTORY["UNIFIED_OPENBAO_CHART"]
OPENBAO_GENERATION_SQL = HELM_INVENTORY["DATABASE_ORDER_OPENBAO_GENERATION_SQL"]
OPENBAO_GENERATION_MEMBER = "files/kind/sql/database-order/" + Path(OPENBAO_GENERATION_SQL).name
DATABASE_ORDER_BOOTSTRAP_MEMBER = "templates/database-order-bootstrap.yaml"
OPENBAO_KIND_VALUES = "deploy/kind-mvp/prerequisites/openbao-kind.yaml"
# Canonical OpenBao inputs from v72 source commit 135f4701268f538cdefdf88bc771dcc3e17f3ad5.
V72_OPENBAO_FIXTURES = {
    PLATFORM_OPENBAO_CHART: SCRIPTS / "testdata/iori-openbao-v72-0.2.0.tgz",
    OPENBAO_KIND_VALUES: SCRIPTS / "testdata/openbao-kind-v72.yaml",
}
# Canonical namespace package from v67 source commit 4ae1f0153938b357f0b920c81ab57b958ed1a277.
V67_PLATFORM_IORI = SCRIPTS / "testdata/iori-v67-0.2.0.tgz"
V67_PLATFORM_KANAME = SCRIPTS / "testdata/iori-kaname-v67-0.2.0.tgz"
V68_PLATFORM_KANAME = SCRIPTS / "testdata/iori-kaname-v68-0.2.0.tgz"
# Canonical namespace package from v69 source commit d39669cad2bfbdf22df6879818ed028f02ed8552.
V69_PLATFORM_KANAME = SCRIPTS / "testdata/iori-kaname-v69-0.2.0.tgz"
# Canonical v70 packages and shared inventory from source commit 044eca450142dfdcb33ee467eb39ee658f66bc2e.
V70_PLATFORM_FIXTURES = {
    PLATFORM_KANAME_CHART: SCRIPTS / "testdata/iori-kaname-v70-0.2.0.tgz",
    PLATFORM_IORI_CHART: SCRIPTS / "testdata/iori-v70-0.2.0.tgz",
    PLATFORM_OBSERVABILITY_CHART: SCRIPTS / "testdata/iori-observability-v70-0.2.0.tgz",
}
V70_PKI_INVENTORY = SCRIPTS / "testdata/kind-v70-certificate-inventory.yaml"
# Canonical v71 packages from e3c1cfcff38428c53991c99fd684a5ab9521f838.
V71_PLATFORM_FIXTURES = {
    PLATFORM_IORI_CHART: SCRIPTS / "testdata/iori-v71-0.2.0.tgz",
    HELM_INVENTORY["UNIFIED_OPENBAO_CHART"]: SCRIPTS / "testdata/iori-openbao-v71-0.2.0.tgz",
    "deploy/platform/helm/iori-trust-manager-0.2.0.tgz": SCRIPTS / "testdata/iori-trust-manager-v71-0.2.0.tgz",
}
V71_SHARED_CHART_MEMBERS = (
    "files/platform/inventory.yaml",
    "templates/platform/_trust-manager.tpl",
    "templates/platform/certificates.yaml",
)
V70_OBSERVABILITY_TEMPLATES = (
    "deploy/observability/templates/query.yaml",
    "deploy/observability/templates/network-policy.yaml",
)
MANAGED_HTTPS_ISSUER_CHART = "deploy/kind-mvp/prerequisites/helm/managed-https-issuer"
KANAME_RUNTIME_BUILDER = "scripts/build-kind-kaname-oci.py"
KANAME_RUNTIME_PATCH = "deploy/kind-mvp/prerequisites/kaname-runtime/patches/openbao-private-material.patch"
KANAME_BASE_MIGRATIONS = (
    b"20261216120000_totp_seed_generations_in_bao.sql",
    b"20261217120000_mail_code_references.sql",
    b"20261217130000_operation_key_delivery.sql",
    b"20261217140000_authority_ticket_receipts.sql",
)
KANAME_GRANT_MIGRATION = b"20261217150000_iori_database_grant_read.sql"
V52_HELM_ADDITIONS = HELM_INVENTORY["V52_HELM_ADDITIONS"]
V51_HELM_ADDITIONS = ("deploy/kind-mvp/prerequisites/kyverno-zot-workload-identity.yaml",)
V50_HELM_ADDITIONS = (
    "deploy/iori/templates/native-workload-runtime-class.yaml",
    "deploy/iori/templates/registry-kubelet-pull.yaml",
    "deploy/kind-mvp/prerequisites/helm/provider-materials/templates/kyverno.yaml",
    "deploy/kind-mvp/prerequisites/helm/provider-materials/tests/verify-kyverno.py",
    "deploy/kind-mvp/prerequisites/zot-workload-identity.md",
    "deploy/kind-mvp/prerequisites/zot-workload-identity.yaml",
)
V49_HELM_ADDITIONS = (
    "deploy/iori/templates/_workload-delivery.tpl",
    "deploy/iori/templates/_workload-guard.tpl",
)
V46_HELM_ADDITIONS = tuple(f"deploy/kind-mvp/prerequisites/helm/public-gateway/{name}" for name in (
    "Chart.yaml",
    "README.md",
    "values.yaml",
    "templates/gateway.yaml",
    "tests/render.py",
)) + (
    "deploy/iori/templates/image-admission.yaml",
    "deploy/iori/templates/internal-gateway.yaml",
    "deploy/iori/tests/internal_gateway.py",
)
V40_HELM_ADDITIONS = HELM_INVENTORY["V40_HELM_ADDITIONS"]
V41_HELM_ADDITIONS = HELM_INVENTORY["V41_HELM_ADDITIONS"]
V42_HELM_ADDITIONS = (
    "deploy/iori/templates/wal/_database-clients.tpl",
    "deploy/iori/templates/wal/database-clients.yaml",
    "deploy/iori/tests/controller_cold_start.py",
)
V43_HELM_ADDITIONS = (
    "deploy/iori/templates/_vault-route.tpl",
    "deploy/iori/tests/cold_install_values.py",
    "deploy/kind-mvp/prerequisites/iori-combined.yaml",
)
V44_HELM_ADDITIONS = ("deploy/iori/tests/controller_installation_workload.py",)
V42_CLI_LOGIN_MIGRATION = "20261215020000_cli_login_sessions.sql"
CONTROLLER_DISCOVERY_MIGRATION = "20261215030000_controller_project_discovery.sql"
INITIAL_WORKLOAD_PLACEMENT_MIGRATION = "20261215040000_initial_workload_placements.sql"
INSTALLATION_CONTROLLER_PROJECTS_MIGRATION = "20261215050000_installation_controller_projects.sql"
NATIVE_REGISTRATION_MIGRATION = "20261215060000_native_registration_confirmations.sql"
WORKLOAD_ENROLLMENT_MIGRATION = "20261216010000_workload_enrollments.sql"
WORKLOAD_ENROLLMENT_HISTORY_MIGRATION = "20261216020000_workload_enrollment_history.sql"
VAULT_REGISTRATION_MIGRATION = "20261216040000_vault_registration_receipts.sql"
VAULT_HUMAN_PROJECTION_MIGRATION = "20261216050000_vault_human_projection.sql"
DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION = "20261219010000_database_order_scope_provider.sql"
RESERVATION_RECOVERY_MIGRATION = "20261220010000_reservation_recovery.sql"
LEGACY_HELM_INSTALLATION_ASSETS = HELM_INVENTORY["LEGACY_HELM_INSTALLATION_ASSETS"]
REVISION = "a" * 40
OWNER = "iori-vault-role-owner"
WORKLOAD = "iori-workload-readback"
ADMIN = "iori-admin"
ADMIN_PATH = "bin/iori-admin"
LAUNCH = "iori-launch"
LAUNCH_PATH = "bin/iori-launch"
LAUNCH_INIT = "iori-launch-init"
LAUNCH_ADMISSION = "iori-launch-admission"
WORKLOAD_PLAN_OWNER = "iori-workload-plan-owner"
WORKLOAD_PROFILE_OWNER = "iori-workload-profile-owner"
WAL_OWNER = "iori-wal-owner"
KANAME_HISTORY_OWNER = "iori-kaname-history-owner"
CONTROLLER = "iori-controller"
WORKLOAD_EFFECT_OWNER = "iori-workload-effect-owner"
JOB_EFFECT_OWNER = "iori-job-effect-owner"
API = "iori-api"
PLACEMENT_OWNER = "iori-placement-owner"
PLACEMENT_MOUNT = "/var/run/iori/placement-owner"
RETIRED_ROUTE_OWNER = "iori-retired-route-owner"
RETIRED_ROUTE_MOUNT = "/var/run/iori/retired-route-owner"
ROUTE_EFFECT_OWNER = "iori-route-effect-owner"
VAULT_ROUTE = "iori-vault-route"
VAULT_ROUTE_MOUNT = "/var/run/iori/vault-route"
VAULT_PROJECTION_OWNER = "iori-vault-projection-owner"
WORKLOAD_DELIVERY_OWNER = "iori-workload-delivery-owner"
RUNTIME_GUARD = "iori-runtime-guard"
RUNTIME_GUARD_PATH = "bin/iori-runtime-guard"
JOB_CONTRACTS = {
    "jobLedger": ("contracts/job-ledger.sql", "20261205130000_job_ledger.sql"),
    "jobOutcomes": ("contracts/job-outcomes.sql", "20261205140000_job_outcomes.sql"),
}
JOB_PLANS_CONTRACT = "contracts/job-plans.sql"
JOB_ISSUANCE_CONTRACT = "contracts/job-issuance.sql"
JOB_FENCE_DISPATCH_CONTRACT = "contracts/job-fence-dispatch.sql"
JOB_POD_ATTEMPTS_CONTRACT = "contracts/job-pod-attempts.sql"
WORKLOAD_CONTRACT = "contracts/workload-readback.sql"
WORKLOAD_PLANS_CONTRACT = "contracts/workload-plans.sql"
WORKLOAD_FENCE_CONTRACT = "contracts/workload-fence.sql"
PLACEMENT_BINDINGS_CONTRACT = "contracts/placement-bindings.sql"
ROUTE_LEDGER_CONTRACT = "contracts/route-ledger.sql"
VAULT_ROUTE_ATTEMPTS_CONTRACT = "contracts/vault-route-attempts.sql"
VAULT_PROJECTION_JOURNAL_CONTRACT = "contracts/vault-projection-journal.sql"
VAULT_PROJECTION_JOURNAL_SOURCE = "deploy/postgresql/20261207030000_vault_projection_journal.sql"
VAULT_PROJECTION_JOURNAL_MEMBER = "files/kind/sql/vaultProjectionJournalSQL.sql"
V82_IORI_HELM_INPUTS = (
    "deploy/iori/templates/_bao-oauth.tpl",
    KIND_APPLICATION_TEMPLATE,
    PRIVATE_ADAPTER_TEMPLATE,
    ASSIGNMENT_CONTROLLER_TEMPLATE,
    "deploy/iori/tests/bao_install.py",
)
KANAME_REGISTRATION_CONTRACT = "contracts/kaname-registration.pb"
IMAGE_IMPORT_OPENAPI = "contracts/image-import-openapi.yaml"
V4_COMPONENTS = ("iori", "iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", OWNER)
V5_COMPONENTS = (*V4_COMPONENTS, WORKLOAD)
V6_COMPONENTS = (*V5_COMPONENTS, ADMIN)
V7_COMPONENTS = (*V6_COMPONENTS, LAUNCH)
V8_COMPONENTS = (*V7_COMPONENTS, LAUNCH_INIT)
V9_COMPONENTS = (*V8_COMPONENTS, LAUNCH_ADMISSION)
V10_COMPONENTS = (*V9_COMPONENTS, WORKLOAD_PLAN_OWNER)
V11_COMPONENTS = (*V10_COMPONENTS, WORKLOAD_EFFECT_OWNER)
V12_COMPONENTS = (*V11_COMPONENTS, JOB_EFFECT_OWNER)
V13_COMPONENTS = (*V12_COMPONENTS, API)
V14_COMPONENTS = (*V13_COMPONENTS, PLACEMENT_OWNER)
V15_COMPONENTS = (*V14_COMPONENTS, RETIRED_ROUTE_OWNER)
V16_COMPONENTS = (*V15_COMPONENTS, ROUTE_EFFECT_OWNER)
V17_COMPONENTS = (*V16_COMPONENTS, RUNTIME_GUARD)
V18_COMPONENTS = (*V17_COMPONENTS, VAULT_ROUTE)
V19_COMPONENTS = (*V18_COMPONENTS, WORKLOAD_DELIVERY_OWNER)
V21_COMPONENTS = (*V19_COMPONENTS, VAULT_PROJECTION_OWNER)
V22_COMPONENTS = (*V21_COMPONENTS, WORKLOAD_PROFILE_OWNER)
V23_COMPONENTS = (*V22_COMPONENTS, KANAME_HISTORY_OWNER)
V25_COMPONENTS = (*V23_COMPONENTS, CONTROLLER)
V29_COMPONENTS = tuple(name for name in V25_COMPONENTS if name not in {ADMIN, "iori-migrate"})
ADAPTER = "iori-adapter"
LEGACY_ADAPTERS = ("iori-registry-owner", VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER)
V30_COMPONENTS = tuple(name for name in V29_COMPONENTS if name not in LEGACY_ADAPTERS) + (ADAPTER,)
V31_COMPONENTS = tuple(name for name in V30_COMPONENTS if name != KANAME_HISTORY_OWNER)
V32_COMPONENTS = tuple(name for name in V31_COMPONENTS if name != LAUNCH_ADMISSION)
V41_COMPONENTS = (*V32_COMPONENTS, ADMIN)
V32_DEPLOYMENT_ASSETS = ("docs/deployment/kubernetes-readback.md", "docs/deployment/launcher-admission.md")
V33_PROJECT_BUILD_ASSETS = {
    "deploy/project-build/README.md": 0o644,
    "deploy/project-build/install.yaml": 0o644,
    "deploy/project-build/job.yaml": 0o644,
    "deploy/project-build/run.sh": 0o755,
}
V35_ADMISSION_ASSETS = {
    "deploy/kyverno-admission/post-renderer/harden-rbac.py": 0o755,
    "deploy/kyverno-admission/post-renderer/plugin.yaml": 0o644,
}
V36_WORKLOAD_LOG_TRANSFORM = "deploy/observability/config/workload.vrl"
V29_SITE_ASSETS = {
    "deploy/kyverno-admission/README.md": 0o644,
    "deploy/kyverno-admission/policy.yaml": 0o644,
    "scripts/build-project-image.sh": 0o755,
    "scripts/publish-project-image.sh": 0o755,
}


class LocalEvidencePinTest(unittest.TestCase):
    def test_archived_evidence_authenticates_the_pinned_release_helper(self):
        verifier = SCRIPTS.parent / "docs/product/production/evidence/verify_local.py"
        evidence = runpy.run_path(str(verifier))
        for pin in evidence["PINS"].values():
            with self.subTest(revision=pin.revision):
                checked = evidence["release_helpers"](evidence["HELPER_PATH"], pin.helper_sha256)
                self.assertEqual(len(checked["COMPONENTS"][pin.package_version]), pin.component_count)


def restore_v72_kaname_image(original):
    prefix = b"/kaname@sha256:"
    if original.count(prefix) != 1 or original.count(prefix + V73_KANAME_IMAGE_DIGEST) != 1:
        raise ValueError("expected one pinned v73 Kaname image")
    return original.replace(prefix + V73_KANAME_IMAGE_DIGEST, prefix + V72_KANAME_IMAGE_DIGEST)


def archived_inputs(version, restored, additions=()):
    fixture = SCRIPTS / f"testdata/release-v{version}-inputs.patch"
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        listing = subprocess.check_output(("git", "apply", "--numstat", fixture), cwd=root, text=True)
        paths = [line.split("\t", 2)[2] for line in listing.splitlines()]
        for path in paths:
            destination = root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            if path in restored:
                destination.write_bytes(restored[path])
                if path in (*HELM_INVENTORY["V78_HELM_REMOVALS"], KANAME_PUBLICATION_READER):
                    destination.chmod(0o644)
                else:
                    shutil.copymode(SCRIPTS.parent / path, destination)
            elif version == 77 and path in {
                *HELM_INVENTORY["V78_HELM_REMOVALS"],
                "deploy/platform/kaname/templates/bao-agent.yaml",
                "deploy/platform/openbao/templates/authorization-controller.yaml",
                "deploy/platform/openbao/templates/cnpg-writer-fence.yaml",
                "deploy/platform/trust-manager/templates/startupapicheck.yaml",
            }:
                # These files were removed in v78. The reverse patch recreates
                # their exact contents, checked against the v77 manifest below.
                if (SCRIPTS.parent / path).exists():
                    raise ValueError(f"retired chart resource is present: {path}")
            elif version == 80 and path == KANAME_PUBLICATION_READER:
                if (SCRIPTS.parent / path).exists():
                    raise ValueError(f"retired chart resource is present: {path}")
            else:
                shutil.copy(SCRIPTS.parent / path, destination)
        subprocess.run(("git", "apply", "--reverse", fixture), cwd=root, check=True)
        for path in additions:
            if path not in paths or (root / path).exists():
                raise ValueError(f"historical release must omit the newer input: {path}")
        previous = {path: (root / path).read_bytes() for path in paths if path not in additions}
    return previous


def checked_inputs(previous, expected):
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {path}\n" for path, data in sorted(previous.items()))
    if hashlib.sha256(manifest.encode("ascii")).hexdigest() != expected:
        raise ValueError("historical release inputs do not match the archived sources")
    return previous


V78_PLATFORM_ADDITIONS = (
    "deploy/platform/cnpg/files/migration-bootstrap.sql",
    "deploy/platform/cnpg/templates/_migration-broker.tpl",
    "deploy/platform/cnpg/templates/cnpg-migration-bootstrap.yaml",
    "deploy/platform/cnpg/templates/cnpg-migration-broker-network.yaml",
    KANAME_PUBLICATION_READER,
    "deploy/platform/kaname/templates/environment-withdrawal.yaml",
    "deploy/platform/kaname/templates/postgresql-ingress.yaml",
    "deploy/platform/observability/templates/_cnpg-scrapes.tpl",
    "deploy/platform/observability/templates/_kubelet-workload-scrape.tpl",
    "deploy/platform/observability/templates/cnpg-tenant-metrics.yaml",
    "deploy/platform/observability/templates/kubelet-workload-rbac.yaml",
    "deploy/platform/observability/templates/vmagent.yaml",
    "deploy/platform/oci-publish/templates/import-cleanup.yaml",
    "deploy/platform/openbao/templates/_native-job-signing.tpl",
    "deploy/platform/openbao/templates/certificate-publication-prerequisites.yaml",
    "deploy/platform/openbao/templates/kyverno-admission-pods.yaml",
    "deploy/platform/openbao/templates/platform-key-publication.yaml",
    "deploy/platform/openbao/templates/trust-bundle-guard.yaml",
)


@cache
def v87_inputs():
    # Restore v87 from a1e35051 before applying earlier deltas.
    previous = archived_inputs(87, {})
    return checked_inputs(previous, "835a3b7c0d109051d1f673f61d5368bac0f1948a7c3f612a76e2a4c66c2cc1e6")


@cache
def v86_inputs():
    # Restore the exact v86 inputs from 3d712409 before any earlier delta.
    previous = archived_inputs(86, v87_inputs(), additions=HELM_INVENTORY["V87_HELM_ADDITIONS"])
    return v87_inputs() | checked_inputs(previous, "8c9de3db72c9180df6be36992061b521b70790283d0fdec58f10e1d7623bc194")


@cache
def v85_inputs():
    # Restore the exact v85 release inputs from 685af397 before any earlier delta.
    previous = archived_inputs(85, v86_inputs())
    return v86_inputs() | checked_inputs(previous, "bd5ea75056ee2abf0169e131876b8f6c78b6f360d1f8df2ab602e9e8bcef38ec")


@cache
def v84_inputs():
    # Restore the exact v84 release inputs from 7ab64627 before any earlier delta.
    previous = archived_inputs(84, v85_inputs())
    return v85_inputs() | checked_inputs(previous, "ae6228e2039c7b963e86cf3db839010bdb6e9e2c48c7f09b8b7165c73b69f07c")


@cache
def v83_inputs():
    # Restore the changed site assets from 7ac09f64 before applying the v82 delta.
    previous = archived_inputs(83, v84_inputs())
    return v84_inputs() | checked_inputs(previous, "0bf37465c13d5adcfc1e757c8c0618aa3d75c9fb667fdea620afc3b45f6a80c5")


@cache
def v82_inputs():
    # Restore the sources from 7abd4aa6 before applying any older release patch.
    previous = archived_inputs(82, v83_inputs(), additions=HELM_INVENTORY["V83_HELM_ADDITIONS"])
    helm = {path: previous.pop(path) for path in V82_IORI_HELM_INPUTS}
    previous[VAULT_PROJECTION_JOURNAL_SOURCE] = (SCRIPTS / "testdata/vault-projection-journal-v82.sql").read_bytes()
    return (
        v83_inputs()
        | checked_inputs(previous, "4cf84745c02abdb0f55399e1e668e1f4cb077549b4ce8ed77809f029cfe25266")
        | checked_inputs(helm, "537a79d5b6f617ef7651bc524fbd73706d2dc5e2a2b90c919d3d12e23b67ba5d")
    )


@cache
def v81_inputs():
    # Recover the exact v81 inputs from 22eb40267ca5bba9680e97c2395d82e766cfd5b8.
    previous = archived_inputs(81, v82_inputs(), additions=(KANAME_ACL_AUTHORITY,))
    # The D5 contract did not change between v81 and v82, so the v81
    # patch omits it. Carry the verified v82 bytes into earlier releases.
    return v82_inputs() | checked_inputs(previous, "fa8d79010e303198010315f7117a10c0b6304fe97eb421062287c31e076dad73")


@cache
def v80_inputs():
    # Recover the exact inputs of bd08ef2c, including the Kaname bootstrap SQL.
    previous = archived_inputs(80, v81_inputs())
    return checked_inputs(previous, "39c90aaae4c4538a82e922acd6b1e590e477fd8c8bf13994904eb749a6c5c28b")


def restore_native_chart_source(root, version):
    shutil.copytree(SCRIPTS.parent / "deploy", root / "deploy")
    for path in NAMESPACE_CHARTS["IORI_DATABASE_ORDER_SQL"]:
        if path.parts[0] == "internal":
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SCRIPTS.parent / path, root / path)
    inputs = {83: v83_inputs, 84: v84_inputs, 85: v85_inputs, 86: v86_inputs, 87: v87_inputs}
    historical = inputs[max(83, version)]()
    if version < 83:
        for path in HELM_INVENTORY["V83_HELM_ADDITIONS"]:
            (root / path).unlink()
        historical = v82_inputs()
    if version < 82:
        (root / KANAME_ACL_AUTHORITY).unlink()
        historical = v81_inputs()
    if version < 81:
        historical = historical | v80_inputs()
    for path, data in historical.items():
        if path.startswith(("deploy/", "internal/dborderowner/")):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(data)
    return root


@cache
def archived_native_charts(version):
    result = {}
    with tempfile.TemporaryDirectory() as temporary:
        root = restore_native_chart_source(Path(temporary), version)
        for item in NAMESPACE_CHARTS["installations"](root):
            path = "deploy/platform/helm/" + item.archive
            raw = NAMESPACE_CHARTS["package"](root, item, release_version=version)
            if hashlib.sha256(raw).hexdigest() != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][version][path]:
                raise ValueError(f"historical namespace chart does not match v{version}: {path}")
            result[path] = raw
    return result


@cache
def v79_inputs():
    # Recover the exact inputs of 1a22314b, including the archived Kaname parent.
    previous = archived_inputs(79, v81_inputs() | v80_inputs())
    return checked_inputs(previous, "c5b7d1108d6bb3e6e0b5fa43855338ad03c80f52b512c1d473d3a163642bc7c5")


@cache
def v78_inputs():
    previous = archived_inputs(78, v81_inputs() | v80_inputs() | v79_inputs())
    return checked_inputs(previous, "d1d937585b6658807fb0dd675d784f8af1fac7246147793f6aff4fa061e1a66b")


@cache
def v77_inputs():
    # Recover the sources of the last v77 candidate, including its OpenBao verifier policy.
    previous = archived_inputs(77, v81_inputs() | v80_inputs() | v79_inputs() | v78_inputs())
    return checked_inputs(previous, "a2c6bac1020ef20a740d9f27484e34ca73aad740b3168bd22e6c7bedf0bfae29")


@cache
def v77_chart_source():
    temporary = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(temporary.cleanup)
    # A test from another module can trigger cleanup before this module runs again.
    unittest.addModuleCleanup(v77_chart_source.cache_clear)
    root = restore_native_chart_source(Path(temporary.name), 80)
    for path in (*HELM_INVENTORY["V78_HELM_ADDITIONS"], *V78_PLATFORM_ADDITIONS):
        if path.startswith(("deploy/iori/", "deploy/platform/")):
            (root / path).unlink()
    for path, data in v77_inputs().items():
        if path.startswith(("deploy/", "internal/dborderowner/")):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(data)
    return root


@cache
def v77_charts():
    result = {}
    root = v77_chart_source()
    for item in NAMESPACE_CHARTS["installations"](root):
        path = "deploy/platform/helm/" + item.archive
        members = NAMESPACE_CHARTS["members"](root, item, release_version=77,
                                             database_order_sql=NAMESPACE_CHARTS["V77_IORI_DATABASE_ORDER_SQL"])
        raw = NAMESPACE_CHARTS["package_members"](item.chart, members)
        if hashlib.sha256(raw).hexdigest() != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][77][path]:
            raise ValueError(f"historical namespace chart does not match v77: {path}")
        result[path] = raw
    return result


@cache
def v76_inputs():
    # Recover the installed v76 sources at 03eaead72f035f1133f982fd45a5a8fb89554987.
    previous = archived_inputs(76, v81_inputs() | v80_inputs() | v79_inputs() | v78_inputs() | v77_inputs())
    return checked_inputs(previous, "5b4d78cde0c94759f0e146315255add21a823139d662b263f4be806643ebc59f")


@cache
def v76_chart_source():
    # The v77 charts add whole files. Reverse edited inputs and exclude only
    # the new chart members, then check the archived bytes against the v76 pins.
    temporary = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(temporary.cleanup)
    unittest.addModuleCleanup(v76_chart_source.cache_clear)
    root = Path(temporary.name)
    shutil.copytree(v77_chart_source(), root, dirs_exist_ok=True)
    for path in HELM_INVENTORY["V77_HELM_ADDITIONS"]:
        if path.startswith("deploy/iori/"):
            (root / path).unlink()
    for path in (
        "cnpg/files/audit-certificates.yaml",
        "cnpg/templates/cnpg-capture-clients.yaml",
        "cnpg/templates/cnpg-item-reader.yaml",
        "cnpg/templates/cnpg-kind-audit.yaml",
        "cnpg/templates/cnpg-kind-instances.yaml",
        "cnpg/templates/cnpg-native-audit.yaml",
        "cnpg/templates/cnpg-qualification-readback.yaml",
        "openbao/templates/cnpg-writer-fence.yaml",
        "openbao/templates/database-native-audit.yaml",
    ):
        (root / "deploy/platform" / path).unlink()
    for path, data in v76_inputs().items():
        if path.startswith(("deploy/", "internal/dborderowner/")):
            (root / path).write_bytes(data)
    return root


def v76_chart_members(item):
    files = NAMESPACE_CHARTS["members"](v76_chart_source(), item, release_version=76,
                                        database_order_sql=NAMESPACE_CHARTS["V77_IORI_DATABASE_ORDER_SQL"])
    if item.domain == "cnpg":
        del files["templates/platform/consumer-ca.yaml"]
    return files


@cache
def v76_charts():
    result = {}
    for item in NAMESPACE_CHARTS["installations"](v76_chart_source()):
        path = "deploy/platform/helm/" + item.archive
        raw = NAMESPACE_CHARTS["package_members"](item.chart, v76_chart_members(item))
        if hashlib.sha256(raw).hexdigest() != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][76][path]:
            raise ValueError(f"historical namespace chart does not match v76: {path}")
        result[path] = raw
    return result


@cache
def v75_inputs():
    # Reverse the exact delta from 8d2da9c60c902499aee0a45be8b41069a445b957.
    previous = archived_inputs(75, v81_inputs() | v80_inputs() | v79_inputs() | v78_inputs() | v77_inputs() | v76_inputs())
    return checked_inputs(previous, "df830ed75121ef26c73417e7d1a779d4bd1f2f5177af833e4cd0ea81efe063d6")


@cache
def v74_inputs():
    # Recover 8c4cde42d5b3f9a69966d884dd0f7f0d67926579 from its direct successor.
    previous = archived_inputs(74, v81_inputs() | v80_inputs() | v79_inputs() | v78_inputs()
                               | v77_inputs() | v76_inputs() | v75_inputs())
    # The receipt-read patch appends to the complete v74 Kaname runtime patch.
    # Read the verified v77 input, since v78 also changes files inside that prefix.
    previous[KANAME_RUNTIME_PATCH] = v77_inputs()[KANAME_RUNTIME_PATCH][:976488]
    return checked_inputs(previous, "6ecdd6b8bfd29030c1e9b3e158c4d368fe5e2be7d8a3dc7233900c360ec97645")


def v74_source_bytes(path):
    # A delta stores only changed files. Preserve the newest archived
    # baseline even when all older releases used the identical bytes.
    inputs = v81_inputs() | v80_inputs() | v79_inputs() | v78_inputs() | v77_inputs() | v76_inputs() | v75_inputs() | v74_inputs()
    return inputs[path] if path in inputs else (SCRIPTS.parent / path).read_bytes()


class HelmAssetInventoryTest(unittest.TestCase):
    def test_v59_helm_install_pin_allows_normalizing_the_release_revision_and_image_table(self):
        instructions = (SCRIPTS / "testdata/kind-v59-inputs.md").read_text(encoding="utf-8")
        components = {
            name: {"digest": "sha256:" + "f" * 64} for name in HELM_INVENTORY["KIND_IMAGES"].values()
        }
        rendered = HELM_INVENTORY["kind_runbook"](instructions, REVISION, components, 59)
        self.assertIn(f"kindApplication.sourceRevision={REVISION}", rendered)
        self.assertIn(f"`iori/iori-api@{components['iori-api']['digest']}`", rendered)
        digest = HELM_INVENTORY["kind_install_plan_sha256"]
        self.assertEqual(digest(instructions), HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][59])
        self.assertEqual(digest(rendered), digest(instructions))
        first, second = [line for line in instructions.splitlines() if line.startswith("helm install ")][:2]
        reordered = instructions.replace(first + "\n" + second, second + "\n" + first, 1)
        self.assertNotEqual(digest(reordered), digest(instructions))
        extra = instructions.replace("<!-- package:end -->", f"    {first}\n<!-- package:end -->", 1)
        with self.assertRaisesRegex(ValueError, "expected the 44 Kind Helm installs in one shell block"):
            digest(extra)

    def test_v60_installation_plan_preserves_the_archived_carrier_source(self):
        archived = (SCRIPTS / "testdata/kind-v60-install-plan.md").read_text(encoding="utf-8")
        current = (SCRIPTS.parent / HELM_INVENTORY["KIND_RUNBOOK"]).read_text(encoding="utf-8")
        components = {name: {"digest": "sha256:" + "f" * 64} for name in HELM_INVENTORY["KIND_IMAGES"].values()}
        rewrite = HELM_INVENTORY["kind_runbook"]
        rendered = rewrite(archived, REVISION, components, 60)
        self.assertIn('source.image="$IORI_CARRIER_IMAGE"', rendered)
        self.assertIn('kindApplication.images.carrier="$IORI_CARRIER_IMAGE"', rendered)
        self.assertEqual(HELM_INVENTORY["kind_install_plan_sha256"](rendered, 60),
                         HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][60])
        for instructions, version in ((current, 60), (archived, 61)):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "missing or duplicate image in Kind installation table: iori-launch-init"):
                    rewrite(instructions, REVISION, components, version)
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        readme = "deploy/kind-mvp/prerequisites/kaname/README.md.in"
        self.assertNotIn(readme, inventory(60))
        self.assertIn(readme, inventory(61))

    def test_kind_notes_example_is_bound_to_the_release_and_only_the_last_install(self):
        text = v78_inputs()[KIND_RUNBOOK].decode("utf-8")
        components = {name: {"digest": "sha256:" + "f" * 64} for name in HELM_INVENTORY["KIND_IMAGES"].values()}
        components["iori-notes"] = {"digest": "sha256:" + "a" * 64}
        rendered = HELM_INVENTORY["kind_runbook"](text, REVISION, components, 78)
        self.assertIn("| `IORI_NOTES_DIGEST` | `" + components["iori-notes"]["digest"] + "` |", rendered)
        row, = [line for line in text.splitlines() if line.startswith("| `IORI_NOTES_DIGEST`")]
        flag = ' --set-string kindApplication.notesDigest="$IORI_NOTES_DIGEST"'
        for altered in (text.replace(row, ""), text.replace(row, row + "\n" + row),
                        text.replace(row, row.replace("sha256:", "sha512:")),
                        text.replace(flag, ""), text.replace(flag, flag + flag)):
            with self.assertRaises(ValueError):
                HELM_INVENTORY["kind_runbook"](altered, REVISION, components, 78)

    def test_kind_install_rejects_missing_or_inconsistent_database_pki(self):
        text = v78_inputs()[KIND_RUNBOOK].decode("utf-8")
        plan = HELM_INVENTORY["kind_install_plan_sha256"]
        self.assertEqual(plan(text, 78), HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][78])
        for namespace, field in (("prt-trust-manager", "certificateProfile"), ("prt-openbao", "certificateProfile"),
                                 ("prt-openbao", "openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE"),
                                 ("prt-iori", "certificateProfile")):
            line, = [s for s in text.splitlines() if s.startswith("helm install ") and f" -n {namespace} " in s]
            flag = f" --set-string {field}=iori-database"
            self.assertEqual(line.count(flag), 1)
            for invalid in ("", flag.replace("iori-database", "iori-base"), flag + flag):
                with self.subTest(namespace=namespace, field=field, invalid=invalid):
                    with self.assertRaisesRegex(ValueError, f"{namespace} requires"):
                        plan(text.replace(line, line.replace(flag, invalid)), 78)

    def test_v78_publishes_exact_helm_values_from_the_verified_components(self):
        current = v78_inputs()[KIND_RUNBOOK].decode("utf-8")
        components = {name: {"digest": "sha256:" + hashlib.sha256(name.encode()).hexdigest()}
                      for name in [*HELM_INVENTORY["KIND_IMAGES"].values(), "iori-notes"]}
        bind = HELM_INVENTORY["kind_runbook"]
        book = bind(current, REVISION, components, 78)
        self.assertEqual(bind(book, REVISION, components, 78), book)
        settings = book.split("<!-- package:helm-values -->")[1].split("<!-- /package:helm-values -->")[0]
        rows = re.findall(r"^([A-Z_]+)=(\S+)$", settings, re.MULTILINE)
        values = dict(rows)
        self.assertEqual(len(rows), len(values))
        helm_vars = {key for line in book.splitlines() if line.startswith("helm install ")
                     for key in re.findall(r"\$([A-Z_]+)", line)}
        self.assertEqual(set(values), helm_vars | {"IORI_BOOTSTRAP_REGISTRY_IP"})
        for variable, name in HELM_INVENTORY["KIND_IMAGES"].items():
            if name != "iori-launch-init":
                self.assertEqual(values[variable], f"docker.io/prorobotech/{name}@" + components[name]["digest"])
        self.assertEqual(values["IORI_NOTES_DIGEST"], components["iori-notes"]["digest"])
        self.assertEqual(values["IORI_CARRIER_DIGEST"], components["iori-launch-init"]["digest"])
        self.assertEqual(values["KANAME_IMAGE"], "172.18.0.1:30555/iori/kaname@" + HELM_INVENTORY["V78_KANAME_NATIVE_DIGEST"])
        changed = book.replace(values["IORI_API_IMAGE"], values["IORI_ADMIN_IMAGE"])
        self.assertNotEqual(changed, bind(changed, REVISION, components, 78))
        with self.assertRaisesRegex(ValueError, "one Kind Helm values"):
            bind(book.replace("<!-- package:helm-values -->", ""), REVISION, components, 78)

    def test_v61_installation_plan_pins_eleven_distinct_namespaces_and_release_inputs(self):
        current = (SCRIPTS.parent / KIND_RUNBOOK).read_bytes()
        previous = v74_inputs()[KIND_RUNBOOK]
        archived = restore_v72_kaname_image(previous)
        components = {name: {"digest": "sha256:" + "f" * 64} for name in HELM_INVENTORY["KIND_IMAGES"].values()}
        v76 = v76_inputs()[KIND_RUNBOOK]
        v77 = v77_inputs()[KIND_RUNBOOK]
        v80 = v80_inputs()[KIND_RUNBOOK]
        v81 = v81_inputs()[KIND_RUNBOOK]
        v82 = v82_inputs()[KIND_RUNBOOK]
        v83 = v83_inputs()[KIND_RUNBOOK]
        v84 = v84_inputs()[KIND_RUNBOOK]
        v87 = v87_inputs()[KIND_RUNBOOK]
        components["iori-notes"] = {"digest": "sha256:" + "e" * 64}
        plans = (
            (range(61, 73), archived), (range(73, 75), previous), (range(75, 77), v76),
            ((77,), v77), (range(78, 81), v80), ((81,), v81), ((82,), v82),
            ((83,), v83), ((84,), v84), ((85, 86, 87), v87), ((88,), current),
        )
        # The v83 acceptance preflight changed without modifying the v82 install commands.
        pins = HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"]
        self.assertEqual(pins[82], pins[83])
        self.assertEqual(pins[83], pins[84])
        self.assertEqual(pins[84], pins[85])
        self.assertEqual(pins[85], pins[86])
        self.assertEqual(pins[86], pins[87])
        self.assertEqual(pins[87], pins[88])
        self.assertNotIn(b"--scenario platform-images", v82)
        self.assertIn(b"--scenario platform-images", current)
        for versions, expected in plans:
            for version in versions:
                with self.subTest(version=version):
                    self._assert_installation_plan(expected.decode("utf-8"), components, version)
                    for others, other in plans:
                        if pins[others[0]] != pins[version]:
                            with self.assertRaisesRegex(ValueError, "unexpected Kind Helm install plan digest"):
                                HELM_INVENTORY["kind_runbook"](other.decode("utf-8"), REVISION, components, version)

    def _assert_installation_plan(self, instructions, components, version):
        book = HELM_INVENTORY["kind_runbook"](instructions, REVISION, components, version)
        digest = HELM_INVENTORY["kind_install_plan_sha256"]
        self.assertEqual(digest(book, version), HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][version])
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][version]
        commands = [line for line in book.splitlines() if line.startswith("helm install ")]
        installs = json.loads((SCRIPTS.parent / PLATFORM_INSTALLATIONS).read_bytes())
        self.assertEqual(len(installs), 11)
        self.assertEqual(len({item["namespace"] for item in installs}), 11)
        for item, command in zip(installs, commands, strict=True):
            archive = f'deploy/platform/helm/{item["chart"]}-0.2.0.tgz'
            self.assertIn(archive, charts)
            self.assertTrue(command.startswith(
                f'helm install --create-namespace --wait --timeout {item["timeout"]} {item["release"]} '
                f'../../{archive.removeprefix("deploy/")} -n {item["namespace"]}'))
        self.assertEqual(len(charts), 11)
        self.assertIn('carrierDigest="$IORI_CARRIER_DIGEST"', commands[4])
        self.assertNotIn("source.", commands[4])
        self.assertIn('kindApplication.carrierDigest="$IORI_CARRIER_DIGEST"', commands[-1])
        self.assertNotIn("kindApplication.images.carrier", commands[-1])
        self.assertIn('source.registry="$IORI_BOOTSTRAP_REGISTRY"', commands[-2])
        for replacement in (commands[1], commands[0] + " --set debug=true", "", commands[0] + "\n" + commands[0]):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                HELM_INVENTORY["kind_runbook"](instructions.replace(commands[0], replacement, 1),
                                               REVISION, components, version)

    def test_v62_preserves_the_v61_installation_plan_and_pins_except_the_iori_chart(self):
        self.assertEqual(HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][62],
                         HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][61])
        self.assertEqual(HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][62],
                         HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][61])
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[62].keys(), charts[61].keys())
        changed = {name for name in charts[61] if charts[61][name] != charts[62][name]}
        self.assertEqual(changed, {HELM_INVENTORY["UNIFIED_IORI_CHART"]})
        self.assertEqual(charts[61][HELM_INVENTORY["UNIFIED_IORI_CHART"]],
                         "c763c9a4465ba04ca3fbbc663ed308c61f4d1289260e5fc7959aa0da155293b9")

    def test_archived_namespace_chart_sha256_manifests_are_unchanged(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        for version, expected in (
            (60, "1f948d08a8756029a63d4d12c16d193ad1f4a6b1a22b966d0ec18e0dc9842091"),
            (61, "0074b67150a59ce4bdf67691fb72a0d139b8d298449f25c489ec882b4d832c95"),
            (62, "02fd3425812cab6e398539bbd63569d1c41e9654a2fbe47c192030b24b58fd03"),
            (63, "9d6ef5c79ae805630adb5d70e55a285826dbd27f188ffcd72a2cfcb1346c6165"),
            (64, "dce1c07deced89fb9019c449c882334dd03dca37609cc0c39c5da8f8f5a30abd"),
            (65, "0a7eda56779102e93c16c31eef5ff3cc2b6c6a4c0ccb5924c5e73dfe480ccc57"),
            (66, "08339afa8de7570bc9056dc926bb3cbba4c05713467089a4529fe8c35b430f62"),
            (67, "8d37858801a06491946cf18284b2e59ecfc23eebb5451fbbe1818f5f92331c91"),
            (68, "58f3b55473f21d4ed01da20d47c3d2addc1dd9cb4f8c0e753325161cc99cbdcb"),
            (69, "483a2f558ca1e158c816196d4faa79b6bc896e0e8e7c4639ab6ce815ea628ed2"),
            (70, "e619e6a87e3e746e3b6a51bd4e1b913656cfdf9eddc3e728be1e9eec63ff9323"),
            (71, "59b32d6f4f2af98a74668fc174c372ec1a146e5626b947fbec88a5c9996c2fe4"),
            (72, "7dbd91d5dcfdb9fdbe10811f96763c028fb1c549558570230c5bb7f403ab6be0"),
            (73, "c146cfeeb6f32333d4bf7c1d94b3aefc832aa53215d5299a0a95c37835d7787e"),
            (74, "23ce0a020c692b6b55ae2602b55b5e4609656290b180f366ed461adc27701a34"),
        ):
            with self.subTest(version=version):
                manifest = "".join(f"{digest}  {path}\n" for path, digest in sorted(charts[version].items()))
                self.assertEqual(len(charts[version]), 11)
                self.assertEqual(hashlib.sha256(manifest.encode("ascii")).hexdigest(), expected)

    def test_v65_repackages_namespace_charts_that_bundle_the_pki_inventory(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[65].keys(), charts[64].keys())
        unchanged = {path for path in charts[65] if charts[65][path] == charts[64][path]}
        self.assertEqual(unchanged, {
            "deploy/platform/helm/iori-cert-manager-0.2.0.tgz",
            "deploy/platform/helm/iori-trust-manager-0.2.0.tgz",
        })
        for name in ("KIND_INSTALL_PLAN_SHA256", "KIND_BUILD_REGISTRY_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][65], HELM_INVENTORY[name][64])

    def test_v65_preserves_the_archived_v64_openbao_binding_lease_sql_pin(self):
        pins = HELM_INVENTORY["OPENBAO_BINDING_LEASE_SQL_SHA256"]
        self.assertEqual(pins[64], "6df94f3a7c1cfb00269b626884cc822b46b083dabc94e092bfa9a399179a620d")
        self.assertEqual(pins[65], "5c0598873a4aa06a1ab7414369a25013b46e6ebba7bf4d793fe5cddfa180b372")

    def test_v66_repins_openbao_with_the_v65_inventory(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[66].keys(), charts[65].keys())
        changed = {path for path in charts[66] if charts[66][path] != charts[65][path]}
        self.assertEqual(changed, {HELM_INVENTORY["UNIFIED_OPENBAO_CHART"]})
        for name in ("KIND_INSTALL_PLAN_SHA256", "KIND_BUILD_REGISTRY_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][66], HELM_INVENTORY[name][65])
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(66), inventory(65))

    def test_v67_repins_iori_openbao_and_cnpg_with_the_v66_inventory(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[67].keys(), charts[66].keys())
        changed = {path for path in charts[67] if charts[67][path] != charts[66][path]}
        self.assertEqual(changed, {HELM_INVENTORY["UNIFIED_IORI_CHART"], HELM_INVENTORY["UNIFIED_OPENBAO_CHART"],
                                   "deploy/platform/helm/iori-cnpg-0.2.0.tgz"})
        for name in ("KIND_INSTALL_PLAN_SHA256", "KIND_BUILD_REGISTRY_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][67], HELM_INVENTORY[name][66])
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(67), inventory(66))

    def test_v67_repins_only_scope_provider_sql_and_preserves_archive_digests(self):
        pins = HELM_INVENTORY["DATABASE_ORDER_SCOPE_SQL_SHA256"]
        for version in range(62, 67):
            with self.subTest(version=version):
                manifest = "".join(f"{digest}  {name}\n" for name, digest in sorted(pins[version].items()))
                self.assertEqual(hashlib.sha256(manifest.encode("ascii")).hexdigest(),
                                 "486cb76b425b9abe094945112dc132796e363b16ec3c87a1a023c7ce2f4f0917")
        self.assertEqual(pins[67].keys(), pins[66].keys())
        changed = {name for name, digest in pins[67].items() if digest != pins[66][name]}
        self.assertEqual(changed, {"scope_provider.sql"})
        manifest = "".join(f"{digest}  {name}\n" for name, digest in sorted(pins[67].items()))
        self.assertEqual(hashlib.sha256(manifest.encode("ascii")).hexdigest(),
                         "49407f0bfc9240fe39fc6c55ea0c15625302a9e84d1cf7150ae04f96495e6079")

    def test_v68_repins_only_the_kaname_parent_chart(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[68].keys(), charts[67].keys())
        self.assertEqual({path for path, digest in charts[68].items() if digest != charts[67][path]},
                         {PLATFORM_KANAME_CHART})
        self.assertEqual(charts[68][PLATFORM_KANAME_CHART],
                         "bf3a620915c5b48754443ab13498de80282b10ac72d817db7b234b1dc59f4346")
        for name in ("KIND_INSTALL_PLAN_SHA256", "KIND_BUILD_REGISTRY_SHA256",
                     "OPENBAO_BINDING_LEASE_SQL_SHA256", "DATABASE_ORDER_SCOPE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][68], HELM_INVENTORY[name][67])
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(68), inventory(67))

    def test_v69_pins_both_application_charts_and_scoped_cnpg_audit(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[69].keys(), charts[68].keys())
        self.assertEqual({path for path, digest in charts[69].items() if digest != charts[68][path]},
                         {PLATFORM_KANAME_CHART, HELM_INVENTORY["UNIFIED_IORI_CHART"]})
        iori = HELM_INVENTORY["UNIFIED_IORI_CHART"]
        self.assertEqual(charts[69][iori], "f9238343b3a81ec9879e5649cd0e56453684a71990ef61dae801300983edb7ed")
        self.assertEqual(hashlib.sha256(V67_PLATFORM_IORI.read_bytes()).hexdigest(), charts[67][iori])
        self.assertEqual(charts[67][iori], charts[68][iori])
        self.assertEqual(charts[69][PLATFORM_KANAME_CHART],
                         "3a5ec98c8610b9cfd451e36b2ef1f5071461a3a331d3aa51160d5bbd1df2c39a")
        for name in ("KIND_INSTALL_PLAN_SHA256",
                     "OPENBAO_BINDING_LEASE_SQL_SHA256", "DATABASE_ORDER_SCOPE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][69], HELM_INVENTORY[name][68])
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        policy = HELM_INVENTORY["KIND_CNPG_AUDIT_POLICY"]
        self.assertEqual(inventory(69), inventory(68) + (policy,))
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual(registry[69], {**registry[68],
                                       "deploy/kind-mvp/prerequisites/kind-openbao.yaml": "7f33d5d1362495ccc800f0873bc92ba751422b18d52e3d4b00e038fd1b1c69e8",
                                       policy: "a9f91f47577b0b1138e01d321b90a36a24d9dcecbdb633209b99549a2d75394b"})
        self.assertEqual(hashlib.sha256((SCRIPTS / "testdata/kind-v61-openbao.yaml").read_bytes()).hexdigest(),
                         registry[68]["deploy/kind-mvp/prerequisites/kind-openbao.yaml"])

    def test_v70_changes_only_the_kaname_parent_chart_pin(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(hashlib.sha256(V69_PLATFORM_KANAME.read_bytes()).hexdigest(),
                         charts[69][PLATFORM_KANAME_CHART])
        self.assertEqual(charts[70], {
            **charts[69],
            PLATFORM_KANAME_CHART: "3b0aeb675dd0308ec63a3515fe0dcddc71c7ba1cb7cb471e549ad325607db317",
        })
        for inventory in ("KIND_BUILD_REGISTRY_SHA256", "KIND_INSTALL_PLAN_SHA256",
                          "OPENBAO_BINDING_LEASE_SQL_SHA256", "DATABASE_ORDER_SCOPE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[inventory][70], HELM_INVENTORY[inventory][69])
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(assets(70), assets(69))

    def test_v71_repins_all_nine_charts_using_the_platform_certificate_inventory(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[71].keys(), charts[70].keys())
        unchanged = {path for path, digest in charts[71].items() if digest == charts[70][path]}
        self.assertEqual(unchanged, {
            "deploy/platform/helm/iori-cert-manager-0.2.0.tgz",
            "deploy/platform/helm/iori-trust-manager-0.2.0.tgz",
        })
        for inventory in ("KIND_INSTALL_PLAN_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256",
                          "DATABASE_ORDER_SCOPE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[inventory][71], HELM_INVENTORY[inventory][70])
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual({path for path, digest in registry[71].items() if digest != registry[70].get(path)},
                         {*V70_OBSERVABILITY_TEMPLATES, HELM_INVENTORY["KIND_PKI_INVENTORY"],
                          HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"]})
        self.assertLessEqual(registry[70].keys(), registry[71].keys())
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(assets(71), (*assets(70), HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"]))

    def test_v73_repins_openbao_and_kaname_inputs(self):
        for name, changed in (("PLATFORM_CHARTS_SHA256", {PLATFORM_OPENBAO_CHART, PLATFORM_KANAME_CHART, PLATFORM_IORI_CHART}),
                              ("KIND_BUILD_REGISTRY_SHA256", {OPENBAO_KIND_VALUES})):
            with self.subTest(inventory=name):
                pins = HELM_INVENTORY[name]
                self.assertEqual(pins[72].keys(), pins[73].keys())
                self.assertEqual({key for key, digest in pins[73].items() if digest != pins[72][key]}, changed)
                for path in changed & V72_OPENBAO_FIXTURES.keys():
                    self.assertEqual(hashlib.sha256(V72_OPENBAO_FIXTURES[path].read_bytes()).hexdigest(),
                                     pins[72][path])
        plans = HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"]
        self.assertNotEqual(plans[73], plans[72])
        for name in ("DATABASE_ORDER_SCOPE_SQL_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            with self.subTest(inventory=name):
                inventory = HELM_INVENTORY[name]
                self.assertEqual(inventory[73], inventory[72])
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(assets(73), tuple(V73_KANAME_INSTALLATION if asset == V59_KANAME_INSTALLATION else asset
                                          for asset in assets(72)))

    def test_v75_repins_the_kaname_and_iori_installs_and_database_workload(self):
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[75].keys(), charts[74].keys())
        self.assertEqual({path for path in charts[75] if charts[75][path] != charts[74][path]},
                         {PLATFORM_KANAME_CHART, PLATFORM_IORI_CHART})
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual(registry[75].keys(), registry[74].keys())
        self.assertEqual({path for path in registry[75] if registry[75][path] != registry[74][path]},
                         {DATABASE_WORKLOAD_TEMPLATE})
        for name in ("DATABASE_ORDER_SCOPE_SQL_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            with self.subTest(inventory=name):
                inventory = HELM_INVENTORY[name]
                self.assertEqual(inventory[75], inventory[74])
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(assets(75), tuple(V75_KANAME_INSTALLATION if asset == V73_KANAME_INSTALLATION else asset
                                          for asset in assets(74)))

    def test_v52_registers_the_iori_and_openbao_jwt_sources(self):
        jwt_root = "deploy/kind-mvp/prerequisites/helm/openbao-jwt-bootstrap"
        additions = {
            "deploy/iori/templates/_assignment-bao-materials.tpl",
            "deploy/iori/templates/_bao-proxy.tpl",
            "deploy/iori/templates/bao-projection-controller.yaml",
            "deploy/iori/tests/bao_controller.py",
            "deploy/iori/tests/bao_delivery.py",
            "deploy/iori/tests/bao_projection.py",
            "deploy/iori/tests/bao_proxy.py",
            f"{jwt_root}/tests/render.py",
        }
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        current = inventory(52)
        self.assertEqual(len(current), len(set(current)))
        self.assertEqual(additions - set(current), set())
        self.assertFalse(additions & set(inventory(51)))
        self.assertEqual({name for name in current if name.startswith(f"{jwt_root}/")}, {
            f"{jwt_root}/{name}" for name in (
                "Chart.yaml", "README.md", "templates/prepare.yaml", "templates/validate.yaml",
                "tests/render.py", "values.yaml",
            )
        })
        for name in current:
            self.assertNotIn("__pycache__", Path(name).parts)
            self.assertNotIn(Path(name).suffix, (".pyc", ".pyo"))
        for name in additions:
            self.assertTrue((SCRIPTS.parent / name).is_file(), name)

    def test_v54_replaces_the_chart_and_adds_the_runtime_and_chart_sources(self):
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        assets = inventory(54)
        self.assertEqual(len(assets), len(set(assets)))
        self.assertEqual(set(inventory(53)) - set(assets), {V52_KANAME_INSTALLATION})
        self.assertEqual(set(assets) - set(inventory(53)), {
            V54_KANAME_INSTALLATION,
            KANAME_RUNTIME_PATCH,
            "deploy/kind-mvp/prerequisites/kaname/patches/private-agent-socket.patch",
            "deploy/kind-mvp/prerequisites/kaname/templates/bao-private-agent.yaml",
        })
        for version in range(52, 73):
            with self.subTest(version=version):
                self.assertIn(KANAME_RUNTIME_BUILDER, inventory(version))

    def test_v57_removes_legacy_envoy_and_controller_secret_templates(self):
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        assets = inventory(57)
        self.assertEqual(len(assets), len(set(assets)))
        self.assertEqual(set(inventory(56)) - set(assets), {
            V56_KANAME_INSTALLATION,
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/Chart.yaml",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/README.md",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/files/verify-projection.py",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/files/verify_jwt_profile.py",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/openbao-values.yaml",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/templates/_projection.tpl",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/templates/_subject.tpl",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/templates/initialize.yaml",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/tests/render.py",
            "deploy/kind-mvp/prerequisites/helm/openbao-d5-bootstrap/values.yaml",
            "deploy/kind-mvp/prerequisites/helm/provider-materials/templates/envoy.yaml",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/Chart.yaml",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/README.md",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/templates/_scope.tpl",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/templates/enroll.yaml",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/templates/seed.yaml",
            "deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment/values.yaml",
        })
        self.assertEqual(set(assets) - set(inventory(56)), {
            V57_KANAME_INSTALLATION, "deploy/iori/tests/controller_issued.py",
            "deploy/iori/tests/standalone_portal.py",
            "deploy/kind-mvp/prerequisites/helm/bao-certificates/files/iori-base.yaml",
        })

    def test_v56_removes_the_password_zot_profile_and_binds_mail_issuance(self):
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        assets = inventory(56)
        self.assertEqual(len(assets), len(set(assets)))
        self.assertEqual(set(inventory(55)) - set(assets),
                         {V55_KANAME_INSTALLATION, "deploy/kind-mvp/prerequisites/zot.yaml",
                          "deploy/iori/templates/database-credentials.yaml"})
        self.assertEqual(set(assets) - set(inventory(55)), {V56_KANAME_INSTALLATION})

    def test_v55_replaces_only_the_installation_chart_in_the_helm_inventory(self):
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        assets = inventory(55)
        self.assertEqual(len(assets), len(set(assets)))
        self.assertEqual(set(inventory(54)) - set(assets), {V54_KANAME_INSTALLATION})
        self.assertEqual(set(assets) - set(inventory(54)), {V55_KANAME_INSTALLATION})

    def test_v59_adds_the_build_registry_inputs_and_managed_https_issuer_chart(self):
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        assets = inventory(59)
        additions = {
            "deploy/kind-mvp/prerequisites/kind-build-registry.yaml",
            "deploy/kind-mvp/prerequisites/helm/release-authority/tests/render.py",
            *(f"deploy/kind-mvp/prerequisites/upstream/{role}.json" for role in (
                "cnpg-iori-postgresql", "cnpg-kaname-postgresql", "kyverno-admission", "kyverno-pre",
                "kyverno-background", "kyverno-cleanup", "kyverno-reports",
            )),
            *(f"deploy/kind-mvp/prerequisites/upstream/{role}.{kind}.json"
              for role in ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy",
                           "coredns", "cert-manager-controller", "cert-manager-cainjector", "cert-manager-webhook",
                           "cert-manager-startupapicheck")
              for kind in ("index", "manifest", "oci")),
            *(f"deploy/kind-mvp/prerequisites/upstream/{role}.{kind}.json"
              for role in ("cnpg-generated-bootstrap", "kaname-mailbox", "victoria-logs", "victoria-metrics",
                           "envoy-dataplane", "victoria-operator", "kyverno-tests")
              for kind in ("index", "manifest")),
            *(f"deploy/kind-mvp/prerequisites/upstream/{role}.manifest.json"
              for role in ("openbao-agent-envoy", "zot-registry")),
            *(f"deploy/kind-mvp/prerequisites/node/bootstrap/{role}+json.json"
              for role in ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler",
                           "kubeproxydaemonset", "corednsdeployment")),
            "deploy/kind-mvp/prerequisites/cert-manager-kind.yaml",
            "deploy/kind-mvp/prerequisites/managed-https-issuer.yaml",
            *(f"{MANAGED_HTTPS_ISSUER_CHART}/{name}" for name in (
                "Chart.yaml", "values.yaml", "templates/_helpers.tpl", "templates/authorization.yaml",
                "templates/guard-certificates.yaml", "templates/guard-credentials.yaml",
                "templates/guard-resources.yaml", "templates/runtime.yaml", "tests/authorization.py",
                "tests/runtime.py",
            )),
            V59_KANAME_INSTALLATION,
        }
        self.assertEqual(len(assets), len(set(assets)))
        self.assertEqual(set(assets) - set(inventory(58)), additions)
        self.assertEqual(set(inventory(58)) - set(assets), {V57_KANAME_INSTALLATION})

    def test_kaname_patch_pin_is_a_literal_read_without_executing_builder(self):
        verify_patch = HELM_INVENTORY["verify_kaname_runtime_patch"]
        digest = "f" * 64
        pin = f'PATCH_DIGEST = "sha256:{digest}"\n'
        with tempfile.TemporaryDirectory() as directory:
            builder = Path(directory) / "builder.py"
            builder.write_text(f'{pin}raise RuntimeError("builder ran")\n', encoding="utf-8")
            verify_patch(builder, digest)
            for source in (f"# {pin}", 'PATCH_DIGEST = "sha256:" + "f" * 64\n', pin * 2):
                with self.subTest(source=source):
                    builder.write_text(source, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "does not match the builder's PATCH_DIGEST"):
                        verify_patch(builder, digest)


class KanameNativeReleaseAssetsTest(unittest.TestCase):
    version = 80

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="iori-native-kaname-release-")))
        self.native_assets = HELM_INVENTORY["KANAME_NATIVE_ASSETS"]
        self.installations = HELM_INVENTORY["PLATFORM_INSTALLATIONS"]
        self.installation = HELM_INVENTORY["kaname_installation_for_version"](self.version)
        historical = {}
        if self.version <= 81:
            historical = v81_inputs()
            if self.version == 80:
                historical = historical | v80_inputs()
        for name in (*self.native_assets, self.installation, KANAME_RUNTIME_BUILDER, KANAME_RUNTIME_PATCH,
                     self.installations):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(historical[name] if name in historical else (SCRIPTS.parent / name).read_bytes())
        source = SCRIPTS.parent
        if self.version <= 81:
            temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="iori-archived-kaname-release-"))
            source = restore_native_chart_source(Path(temporary), self.version)
        installation, = [item for item in NAMESPACE_CHARTS["installations"](source) if item.domain == "kaname"]
        self.chart = self.root / PLATFORM_KANAME_CHART
        self.chart.parent.mkdir(parents=True)
        self.members = NAMESPACE_CHARTS["members"](source, installation, release_version=self.version)
        self.write_chart(self.members)
        self.runbook = self.root / KIND_RUNBOOK
        self.runbook.parent.mkdir(parents=True)
        self.image, _ = HELM_INVENTORY["KANAME_NATIVE_RELEASES"][self.version]
        self.write_runbook([self.image])

    def verify_native(self):
        HELM_INVENTORY["verify_native_kaname"](self.root, self.version)

    def write_chart(self, members):
        self.chart.write_bytes(NAMESPACE_CHARTS["package_members"]("iori-kaname", members))

    def write_runbook(self, images):
        rows = [f"| `KANAME_IMAGE` | `iori/kaname@{image}` |" for image in images]
        self.runbook.write_text("\n".join(["<!-- package:inputs -->", *rows, "<!-- package:end -->", ""]), encoding="ascii")

    def test_native_kaname_preserves_the_previous_release_inventory(self):
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(HELM_INVENTORY["kaname_installation_for_version"](77), V75_KANAME_INSTALLATION)
        self.assertEqual(HELM_INVENTORY["kaname_installation_for_version"](78), V78_KANAME_INSTALLATION)
        self.assertTrue(V78_KANAME_INSTALLATION.endswith("-0.1.27.tgz"))
        for version in range(37, 78):
            self.assertTrue(set(self.native_assets).isdisjoint(assets(version)), version)
        self.assertLessEqual(set(self.native_assets), set(assets(self.version)))
        self.verify_native()

    def test_rejects_changed_native_inputs(self):
        for name in (*self.native_assets, KANAME_RUNTIME_BUILDER, KANAME_RUNTIME_PATCH, self.installation):
            with self.subTest(asset=name):
                path = self.root / name
                original = path.read_bytes()
                if name == self.installation:
                    path.write_bytes((SCRIPTS.parent / V75_KANAME_INSTALLATION).read_bytes())
                else:
                    path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "unexpected native Kaname (?:input digest|OCI digest)"):
                    self.verify_native()
                path.write_bytes(original)

    def test_rejects_a_different_dependency_in_the_installation_plan(self):
        path = self.root / self.installations
        plan = json.loads(path.read_bytes())
        kaname, = [entry for entry in plan if entry["namespace"] == "prt-kaname"]
        kaname["dependencies"] = {
            Path(V75_KANAME_INSTALLATION).name: HELM_INVENTORY["KANAME_INSTALLATION_SHA256"][V75_KANAME_INSTALLATION],
        }
        path.write_text(json.dumps(plan), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "namespace installation plan requires the pinned native Kaname dependency"):
            self.verify_native()

    def test_rejects_parent_chart_with_different_kaname_inputs(self):
        for name, error in (
            ("files/migration-version", "migration head"),
            ("files/kaname/PROVENANCE", "chart provenance"),
            ("charts/kaname/templates/deployment.yaml", "subchart differs"),
        ):
            with self.subTest(member=name):
                self.assertIn(name, self.members)
                self.write_chart({**self.members, name: self.members[name] + b"\n"})
                with self.assertRaisesRegex(ValueError, error):
                    self.verify_native()

    def test_requires_one_native_kaname_image_in_the_runbook(self):
        old = "sha256:ffac4bb0c673687c79879e0c9c09723232d1adedcc3250f34f9fda135de04663"
        for images in ([], [old], [self.image, old], [self.image, self.image]):
            with self.subTest(images=images):
                self.write_runbook(images)
                with self.assertRaisesRegex(ValueError, "pinned native Kaname OCI image"):
                    self.verify_native()


class KanameNativeReleaseAssetsV81Test(KanameNativeReleaseAssetsTest):
    version = 81


class KanameNativeReleaseAssetsV82Test(KanameNativeReleaseAssetsTest):
    version = 82


class ReleaseComponentsFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        self.release = self.bundle / "release.json"
        binaries = self.root / "binaries"
        binaries.mkdir()
        (self.bundle / "evidence").mkdir(parents=True)
        (self.bundle / "contracts").mkdir()
        (self.bundle / "contracts/iori.pb").write_bytes(b"fixture descriptor\n")
        (self.bundle / KANAME_REGISTRATION_CONTRACT).write_bytes(b"fixture Kaname registration descriptor\n")
        for name in (*V32_COMPONENTS, "iori-notes"):
            if name in (LAUNCH_INIT, OWNER, WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER):
                continue
            (binaries / name).write_text(f"fixture executable for {name}\n", encoding="ascii")
            (self.bundle / "evidence" / f"{name}.go-version-m.txt").write_text("fixture build info\n", encoding="ascii")
        result = self.run_script("build-release-oci.py", SCRIPTS.parent, binaries, self.bundle,
                                 REVISION, "1796360000", "go1.26.12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.metadata = json.loads(self.release.read_bytes())

    def run_script(self, script, *arguments):
        return subprocess.run([sys.executable, "-IB", SCRIPTS / script, *arguments],
                              capture_output=True, text=True, check=False)

    def assert_packaged_renderer(self, expected):
        path = "scripts/render-release-components.py"
        renderer = self.bundle / path
        self.assertEqual(renderer.read_bytes(), expected)
        self.assertEqual(renderer.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.metadata["siteAssets"][path], {
            "path": path, "sha256": hashlib.sha256(expected).hexdigest(),
        })
        return renderer

    def render(self, operation=None, *options):
        version = self.metadata["version"]
        if operation is None:
            operation = "registry-owner" if type(version) is int and version >= 78 else "vault-role-owner"
        adapter_profile = type(version) is int and version >= 30
        repository = f"iori-{operation}"
        if adapter_profile and operation in (
            "registry-owner", "vault-route", "vault-workload-route", "workload-delivery-owner",
        ):
            repository = ADAPTER
        if type(version) is int and version >= 31 and operation in ("wal-owner", "kaname-history-owner"):
            repository = WAL_OWNER
        if type(version) is int and version >= 32:
            repository = {"launch-admission": CONTROLLER, "kubernetes-readback": ADAPTER,
                          "ordinary-workload-sampler": WORKLOAD}.get(operation, repository)
        return self.run_script("render-release-components.py", operation, "--release", self.release,
                               "--namespace", "platform", "--image-repository", f"registry.example/{repository}", *options)

    def verify(self):
        return self.run_script("verify-release-components.py", self.bundle, "--revision", REVISION)

    def update_bundle(self):
        self.release.write_text(json.dumps(self.metadata, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        checksums = self.bundle / "SHA256SUMS"
        entries = []
        for path in sorted(self.bundle.rglob("*")):
            if path != checksums and path.is_file():
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                entries.append(f"{digest}  {path.relative_to(self.bundle)}\n")
        checksums.write_text("".join(entries), encoding="ascii")

    def remove_component(self, name):
        component = self.metadata["components"].pop(name)
        artifact = self.bundle / component["path"]
        if "digest" in component:
            shutil.rmtree(artifact)
        else:
            artifact.unlink()
        (self.bundle / component["buildInfo"]["path"]).unlink()

    def remove_kaname_contracts(self):
        for name in ("kanameCatalog", "kanameInstallation"):
            contract = self.metadata["contracts"].pop(name)
            (self.bundle / contract["path"]).unlink()

    def restore_oci_component(self, name, cmd=()):
        binary = self.root / "binaries" / name
        binary.write_text(f"fixture executable for {name}\n", encoding="ascii")
        builder = runpy.run_path(str(SCRIPTS / "build-release-oci.py"))
        component = builder["write_image"](
            self.bundle, name, binary, REVISION, 1796360000, "2026-12-04T04:53:20Z", cmd=cmd,
        )
        build_info = self.bundle / f"evidence/{name}.go-version-m.txt"
        build_info.write_text("fixture build info\n", encoding="ascii")
        # Restored OCI files are created after the builder's write_checksums
        # has normalized the original bundle. Match its modes for this image.
        build_info.chmod(0o644)
        layout = self.bundle / component["path"]
        for path in [layout, *layout.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        component["buildInfo"] = builder["evidence"](self.bundle, build_info)
        self.metadata["components"][name] = component

    def remove_last_migration(self, filename, variable):
        migrations = self.metadata["migrations"]
        entry = migrations["files"].pop()
        self.assertEqual(entry["path"], f"migrations/{filename}")
        self.assertEqual(migrations["latestVersion"], entry["version"])
        (self.bundle / entry["path"]).unlink()
        migrations["latestVersion"] = migrations["files"][-1]["version"]

        registry = self.bundle / migrations["registry"]["path"]
        source = registry.read_bytes()
        for line in (
            f"//go:embed migrations/{filename}\nvar {variable} string\n\n".encode(),
            f"\t{{{entry['version']}, {variable}}},\n".encode(),
        ):
            self.assertEqual(source.count(line), 1)
            source = source.replace(line, b"", 1)
        registry.write_bytes(source)
        migrations["registry"]["sha256"] = hashlib.sha256(source).hexdigest()

    def restore_kaname_chart(self, current, historical):
        del self.metadata["siteAssets"][current]
        (self.bundle / current).unlink()
        old_chart = self.bundle / historical
        shutil.copyfile(SCRIPTS.parent / historical, old_chart)
        old_chart.chmod(0o644)
        self.metadata["siteAssets"][historical] = {
            "path": historical, "sha256": hashlib.sha256(old_chart.read_bytes()).hexdigest(),
        }

    def replace_site_asset(self, name, data):
        (self.bundle / name).write_bytes(data)
        self.metadata["siteAssets"][name]["sha256"] = hashlib.sha256(data).hexdigest()

    def historical_provider_inventory(self, raw):
        # v37 through v59 shipped the same seven vendor archives. Check
        # the exact pre-trust-manager manifest independently of the bundle.
        rows = raw.splitlines(keepends=True)
        self.assertEqual(sum(row.startswith(b"trust-manager-v0.26.0.tgz\t") for row in rows), 1)
        previous = b"".join(row for row in rows if not row.startswith(b"trust-manager-v0.26.0.tgz\t"))
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         "02a4d3cf2d2f07699d02e286af26e715d06309a313358ca3f277728700175444")
        return previous

    def restore_pre_audit_kind(self):
        policy = HELM_INVENTORY["KIND_CNPG_AUDIT_POLICY"]
        (self.bundle / policy).unlink()
        del self.metadata["siteAssets"][policy]
        # The older runbooks had no audit-policy file or instructions.
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        instructions = (self.bundle / runbook).read_bytes()
        section = "#### Аудит создания ресурсов PostgreSQL в v69\n".encode()
        self.assertEqual(instructions.count(section), 1)
        before, rest = instructions.split(section)
        removed, after = rest.split(b"\n#### ", 1)
        self.assertIn(policy.encode(), removed)
        self.replace_site_asset(runbook, before + b"#### " + after)
        self.replace_site_asset("deploy/kind-mvp/prerequisites/kind-openbao.yaml",
                                (SCRIPTS / "testdata/kind-v61-openbao.yaml").read_bytes())

    def v71_iori_chart_members(self, *names):
        with tarfile.open(V71_PLATFORM_FIXTURES[PLATFORM_IORI_CHART], mode="r:gz") as archive:
            return {name: archive.extractfile(f"iori/{name}").read() for name in names}

    def v71_namespace_chart(self, path):
        if path in V71_PLATFORM_FIXTURES:
            data = V71_PLATFORM_FIXTURES[path].read_bytes()
        else:
            source = SCRIPTS.parent
            item, = (entry for entry in NAMESPACE_CHARTS["installations"](source)
                     if entry.archive == Path(path).name)
            files = (self.archived_kaname_members(item, V59_KANAME_INSTALLATION)
                     if item.domain == "kaname" else v76_chart_members(item))
            if path == PLATFORM_OBSERVABILITY_CHART:
                # v71 through v75 shared the container-timestamp Vector template.
                member = MANAGED_VECTOR_TEMPLATE.removeprefix("deploy/platform/observability/")
                self.assertIn(member, files)
                files[member] = v75_inputs()[MANAGED_VECTOR_TEMPLATE]
            shared = self.v71_iori_chart_members(*V71_SHARED_CHART_MEMBERS)
            for name in files.keys() & shared.keys():
                files[name] = shared[name]
            data = NAMESPACE_CHARTS["package_members"](item.chart, files)
        self.assertEqual(hashlib.sha256(data).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][71][path], path)
        return data

    def v70_namespace_chart(self, path):
        if path in V70_PLATFORM_FIXTURES:
            data = V70_PLATFORM_FIXTURES[path].read_bytes()
        else:
            # Other v70 charts differ from their v71 counterparts only in the shared inventory.
            chart = Path(path).name.removesuffix(f"-{NAMESPACE_CHARTS['CHART_VERSION']}.tgz")
            with tarfile.open(fileobj=io.BytesIO(self.v71_namespace_chart(path)), mode="r:gz") as archive:
                files = {entry.name.removeprefix(f"{chart}/"): archive.extractfile(entry).read() for entry in archive}
            inventory = "files/platform/inventory.yaml"
            if inventory in files:
                files[inventory] = V70_PKI_INVENTORY.read_bytes()
            data = NAMESPACE_CHARTS["package_members"](chart, files)
        self.assertEqual(hashlib.sha256(data).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][70][path], path)
        return data

    def v70_observability_templates(self):
        data = self.v70_namespace_chart(PLATFORM_OBSERVABILITY_CHART)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            return {path: archive.extractfile(path.replace("deploy/observability/", "iori-observability/")).read()
                    for path in V70_OBSERVABILITY_TEMPLATES}

    def archived_kaname_installation(self, item, installation):
        return replace(item, dependencies={
            Path(installation).name: HELM_INVENTORY["KANAME_INSTALLATION_SHA256"][installation],
        })

    def archived_kaname_members(self, item, installation):
        previous = self.archived_kaname_installation(item, installation)
        files = v76_chart_members(previous)
        files.update({name: v74_inputs()[KANAME_PLATFORM_ROOT + name] for name in KANAME_PLATFORM_INPUTS})
        return files

    def iori_chart_members(self):
        with tarfile.open(self.bundle / PLATFORM_IORI_CHART, mode="r:gz") as archive:
            return {member.name.removeprefix("iori/"): archive.extractfile(member).read()
                    for member in archive if member.isfile()}

    def assert_kaname_migration(self, installation, version, migrations):
        with tarfile.open(self.bundle / installation, "r:gz") as archive:
            migration = archive.extractfile("kaname-installation/files/migration-version").read()
            provenance = archive.extractfile("kaname-installation/PROVENANCE").read()
        self.assertEqual(migration, version + b"\n")
        patch = (self.bundle / KANAME_RUNTIME_PATCH).read_bytes()
        patch_lines = patch.splitlines()
        if installation in (V78_KANAME_INSTALLATION, V81_KANAME_INSTALLATION, V82_KANAME_INSTALLATION):
            for name in HELM_INVENTORY["KANAME_NATIVE_PATCHES"]:
                path = f"{HELM_INVENTORY['KANAME_RUNTIME_DIR']}/patches/{name}"
                patch_lines.extend((self.bundle / path).read_bytes().splitlines())
        for name in migrations:
            self.assertEqual(patch_lines.count(b"+++ b/internal/migrations/" + name), 1, name)
        digest = hashlib.sha256(patch).hexdigest()
        self.assertIn(f"Kaname runtime patch SHA-256 {digest}".encode("ascii"), provenance.splitlines())
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            self.assertEqual(archive.extractfile("iori-kaname/files/migration-version").read(), migration)
            self.assertEqual(archive.extractfile("iori-kaname/files/kaname/PROVENANCE").read(), provenance)

    def restore_native_release_inputs(self, version, previous):
        site = self.metadata["siteAssets"]
        for introduced in (83, 87):
            if version < introduced <= self.metadata["version"]:
                for path in HELM_INVENTORY[f"V{introduced}_HELM_ADDITIONS"]:
                    (self.bundle / path).unlink()
                    del site[path]
        for path in (previous.keys() & site.keys()) - {KIND_RUNBOOK}:
            self.replace_site_asset(path, previous[path])
        runbook = previous[KIND_RUNBOOK] if KIND_RUNBOOK in previous else (SCRIPTS.parent / KIND_RUNBOOK).read_bytes()
        restored = HELM_INVENTORY["kind_runbook"](
            runbook.decode("utf-8"), REVISION, self.metadata["components"], version,
        )
        self.replace_site_asset(KIND_RUNBOOK, restored.encode("utf-8"))
        for path, raw in archived_native_charts(version).items():
            if site[path]["sha256"] != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][version][path]:
                self.replace_site_asset(path, raw)
        self.metadata["version"] = version
        self.update_bundle()

    def replace_projection_journal(self, journal):
        (self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).write_bytes(journal)
        self.metadata["contracts"]["vaultProjectionJournal"]["sha256"] = hashlib.sha256(journal).hexdigest()

    def downgrade_to_v87(self):
        self.assertEqual(self.metadata["version"], 88)
        self.restore_native_release_inputs(87, v87_inputs())

    def downgrade_to_v86(self):
        self.assertIn(self.metadata["version"], (87, 88))
        self.restore_native_release_inputs(86, v86_inputs())

    def downgrade_to_v85(self):
        self.assertIn(self.metadata["version"], (86, 87, 88))
        self.restore_native_release_inputs(85, v85_inputs())

    def downgrade_to_v84(self):
        self.assertIn(self.metadata["version"], (85, 86, 87, 88))
        self.restore_native_release_inputs(84, v84_inputs())

    def downgrade_to_v83(self):
        self.assertIn(self.metadata["version"], (84, 85, 86, 87, 88))
        self.restore_native_release_inputs(83, v83_inputs())

    def downgrade_to_v82(self):
        self.assertIn(self.metadata["version"], (83, 84, 85, 86, 87, 88))
        previous = v82_inputs()
        self.replace_projection_journal(previous[VAULT_PROJECTION_JOURNAL_SOURCE])
        self.restore_native_release_inputs(82, previous)

    def downgrade_to_v81(self):
        self.assertIn(self.metadata["version"], (82, 83, 84, 85, 86, 87, 88))
        self.restore_kaname_chart(V82_KANAME_INSTALLATION, V81_KANAME_INSTALLATION)
        previous = v81_inputs()
        self.replace_projection_journal(previous[VAULT_PROJECTION_JOURNAL_SOURCE])
        self.restore_native_release_inputs(81, previous)

    def downgrade_to_v80(self):
        if self.metadata["version"] >= 82:
            self.downgrade_to_v81()
        self.assertEqual(self.metadata["version"], 81)
        self.restore_kaname_chart(V81_KANAME_INSTALLATION, V78_KANAME_INSTALLATION)
        self.restore_native_release_inputs(80, v80_inputs())

    def downgrade_to_v79(self):
        if self.metadata["version"] >= 81:
            self.downgrade_to_v80()
        self.assertEqual(self.metadata["version"], 80)
        previous = v79_inputs()
        for path in (previous.keys() & self.metadata["siteAssets"].keys()) - {KIND_RUNBOOK}:
            self.replace_site_asset(path, previous[path])
        restored = HELM_INVENTORY["kind_runbook"](
            previous[KIND_RUNBOOK].decode("utf-8"), REVISION, self.metadata["components"], 79,
        )
        self.replace_site_asset(KIND_RUNBOOK, restored.encode("utf-8"))
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, mode="r:gz") as archive:
            members = {entry.name.removeprefix("iori-kaname/"): archive.extractfile(entry).read()
                       for entry in archive if entry.isfile()}
        for member in members:
            path = KANAME_PLATFORM_ROOT + member
            if path in previous:
                members[member] = previous[path]
        chart = NAMESPACE_CHARTS["package_members"]("iori-kaname", members)
        self.assertEqual(hashlib.sha256(chart).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][79][PLATFORM_KANAME_CHART])
        self.replace_site_asset(PLATFORM_KANAME_CHART, chart)
        self.metadata["version"] = 79
        self.update_bundle()

    def downgrade_to_v78(self):
        if self.metadata["version"] >= 80:
            self.downgrade_to_v79()
        self.assertEqual(self.metadata["version"], 79)
        self.restore_oci_component(WORKLOAD_EFFECT_OWNER)
        self.restore_oci_component(JOB_EFFECT_OWNER)
        previous = v78_inputs()
        for path in previous.keys() & self.metadata["siteAssets"].keys():
            self.replace_site_asset(path, previous[path])
        restored = HELM_INVENTORY["kind_runbook"](
            previous[KIND_RUNBOOK].decode("utf-8"), REVISION, self.metadata["components"], 78,
        )
        self.replace_site_asset(KIND_RUNBOOK, restored.encode("utf-8"))
        members = self.iori_chart_members()
        for path, data in previous.items():
            if path.startswith("deploy/iori/templates/"):
                members[path.removeprefix("deploy/iori/")] = data
        chart = NAMESPACE_CHARTS["package_members"]("iori", members)
        self.assertEqual(hashlib.sha256(chart).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][78][PLATFORM_IORI_CHART])
        self.replace_site_asset(PLATFORM_IORI_CHART, chart)
        self.metadata["version"] = 78
        self.update_bundle()

    def downgrade_to_v77(self):
        if self.metadata["version"] >= 79:
            self.downgrade_to_v78()
        self.assertEqual(self.metadata["version"], 78)
        self.remove_component("iori-notes")
        self.restore_oci_component(OWNER)
        self.remove_component(ADAPTER)
        self.restore_oci_component(ADAPTER, cmd=("--help",))
        self.remove_last_migration(HELM_INVENTORY["RUNTIME_READINESS_MIGRATION"], "runtimeObserverReadinessSQL")
        self.remove_last_migration(HELM_INVENTORY["DATABASE_BINDING_CONTROL_MIGRATION"], "databaseBindingControlSQL")
        self.remove_last_migration(HELM_INVENTORY["DATABASE_PUBLICATION_READS_MIGRATION"], "databasePublicationReadsSQL")
        self.remove_last_migration(HELM_INVENTORY["DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION"], "databasePublicationActivationsSQL")
        self.remove_last_migration(HELM_INVENTORY["CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION"], "cnpgKindQualificationCaptureSQL")
        self.remove_last_migration(HELM_INVENTORY["CNPG_KIND_CREATE_AUDIT_MIGRATION"], "cnpgKindCreateAuditSQL")
        self.remove_last_migration(HELM_INVENTORY["DATABASE_ENROLLMENT_WITNESSES_MIGRATION"], "databaseEnrollmentWitnessesSQL")
        self.remove_last_migration(HELM_INVENTORY["CNPG_KIND_WRITER_GUARD_MIGRATION"], "cnpgKindWriterGuardSQL")
        self.remove_last_migration(HELM_INVENTORY["CNPG_KIND_WRITER_FENCE_MIGRATION"], "cnpgKindWriterFenceSQL")
        self.remove_last_migration(HELM_INVENTORY["MANAGED_HTTPS_ISSUERS_MIGRATION"], "managedHTTPSIssuersSQL")
        self.remove_last_migration(HELM_INVENTORY["APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION"], "applicationImageImportCleanupSQL")
        self.remove_last_migration(HELM_INVENTORY["APPLICATION_IMAGE_IMPORTS_MIGRATION"], "applicationImageImportsSQL")
        self.remove_last_migration(HELM_INVENTORY["INSTALLATION_JOB_ASSIGNMENTS_MIGRATION"],
                                   "installationJobAssignmentsSQL")
        self.remove_last_migration(HELM_INVENTORY["ENVIRONMENT_WITHDRAWAL_MIGRATION"], "environmentWithdrawalSQL")
        self.restore_kaname_chart(V78_KANAME_INSTALLATION, V75_KANAME_INSTALLATION)
        site = self.metadata["siteAssets"]
        for path in HELM_INVENTORY["V78_HELM_ADDITIONS"]:
            (self.bundle / path).unlink()
            del site[path]
        # The v78 activation file is the only member of this new directory.
        # Earlier releases reject undeclared directories, even when empty.
        (self.bundle / "deploy/iori/files/kind/sql").rmdir()
        (self.bundle / "examples/config-secret-postgres/migrations").rmdir()
        (self.bundle / "examples/config-secret-postgres").rmdir()
        (self.bundle / "examples").rmdir()
        previous = v77_inputs()
        archived = HELM_INVENTORY["V78_ARCHIVED_ASSETS"]
        for path in HELM_INVENTORY["V78_HELM_REMOVALS"] + archived:
            self.assertNotIn(path, site)
            target = self.bundle / path
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (SCRIPTS.parent / path).read_bytes() if path in archived and path not in previous else previous[path]
            target.write_bytes(raw)
            target.chmod(0o644)
            site[path] = {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}
        for path in (previous.keys() & site.keys()) - {KIND_RUNBOOK}:
            self.replace_site_asset(path, previous[path])
        book = HELM_INVENTORY["kind_runbook"](
            previous[KIND_RUNBOOK].decode("utf-8"), REVISION, self.metadata["components"], 77,
        )
        self.replace_site_asset(KIND_RUNBOOK, book.encode("utf-8"))
        for path, raw in v77_charts().items():
            if site[path]["sha256"] != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][77][path]:
                self.replace_site_asset(path, raw)
        self.metadata["version"] = 77
        self.update_bundle()

    def downgrade_to_v76(self):
        if self.metadata["version"] >= 78:
            self.downgrade_to_v77()
        self.assertEqual(self.metadata["version"], 77)
        self.remove_last_migration(HELM_INVENTORY["WORKLOAD_USAGE_MIGRATION"], "workloadUsageObservationsSQL")
        self.remove_last_migration(HELM_INVENTORY["ENVIRONMENT_RESERVATION_DELETION_MIGRATION"],
                                   "environmentReservationDeletionSQL")
        site = self.metadata["siteAssets"]
        for path in HELM_INVENTORY["V77_HELM_ADDITIONS"]:
            (self.bundle / path).unlink()
            del site[path]
        previous = v76_inputs()
        for path in (previous.keys() & site.keys()) - {KIND_RUNBOOK}:
            self.replace_site_asset(path, previous[path])
        book = HELM_INVENTORY["kind_runbook"](
            previous[KIND_RUNBOOK].decode("utf-8"), REVISION, self.metadata["components"], 76,
        )
        self.replace_site_asset(KIND_RUNBOOK, book.encode("utf-8"))
        for path, raw in v76_charts().items():
            if site[path]["sha256"] != HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][76][path]:
                self.replace_site_asset(path, raw)
        self.metadata["version"] = 76
        self.update_bundle()

    def downgrade_to_v75(self):
        if self.metadata["version"] >= 77:
            self.downgrade_to_v76()
        self.assertEqual(self.metadata["version"], 76)
        previous = v75_inputs()
        for path in previous.keys() & self.metadata["siteAssets"].keys():
            self.replace_site_asset(path, previous[path])
        for path, chart, source in (
            (PLATFORM_IORI_CHART, "iori", ASSIGNMENT_CONTROLLER_TEMPLATE),
            (PLATFORM_OBSERVABILITY_CHART, "iori-observability", MANAGED_VECTOR_TEMPLATE),
        ):
            with tarfile.open(self.bundle / path, mode="r:gz") as archive:
                files = {entry.name.removeprefix(chart + "/"): archive.extractfile(entry).read()
                         for entry in archive if entry.isfile()}
            name = "templates/" + Path(source).name
            self.assertIn(name, files)
            files[name] = previous[source]
            archived = NAMESPACE_CHARTS["package_members"](chart, files)
            self.assertEqual(hashlib.sha256(archived).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][75][path])
            self.replace_site_asset(path, archived)
        self.metadata["version"] = 75
        self.update_bundle()

    def downgrade_to_v74(self):
        if self.metadata["version"] >= 76:
            self.downgrade_to_v75()
        self.assertEqual(self.metadata["version"], 75)
        previous = v74_inputs()
        self.restore_kaname_chart(V75_KANAME_INSTALLATION, V73_KANAME_INSTALLATION)
        for path in (previous.keys() & self.metadata["siteAssets"].keys()) - {KIND_RUNBOOK}:
            self.replace_site_asset(path, previous[path])
        book = HELM_INVENTORY["kind_runbook"](
            previous[KIND_RUNBOOK].decode("utf-8"), REVISION, self.metadata["components"], 74,
        )
        self.replace_site_asset(KIND_RUNBOOK, book.encode("utf-8"))
        kaname, = (item for item in NAMESPACE_CHARTS["installations"](SCRIPTS.parent) if item.domain == "kaname")
        iori_members = self.iori_chart_members()
        for path in (KIND_APPLICATION_TEMPLATE, ASSIGNMENT_CONTROLLER_TEMPLATE,
                     DATABASE_WORKLOAD_TEMPLATE, PRIVATE_ADAPTER_TEMPLATE):
            iori_members[path.removeprefix("deploy/iori/")] = previous[path]
        for path, chart, members in (
            (PLATFORM_KANAME_CHART, kaname.chart, self.archived_kaname_members(kaname, V73_KANAME_INSTALLATION)),
            (PLATFORM_IORI_CHART, "iori", iori_members),
        ):
            archived = NAMESPACE_CHARTS["package_members"](chart, members)
            pinned = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][74][path]
            self.assertEqual(hashlib.sha256(archived).hexdigest(), pinned, path)
            self.replace_site_asset(path, archived)
        self.metadata["version"] = 74
        self.update_bundle()

    def downgrade_to_v73(self):
        self.assertEqual(self.metadata["version"], 74)
        files = self.iori_chart_members()
        source = self.bundle / OPENBAO_GENERATION_SQL
        self.assertEqual(files.pop(OPENBAO_GENERATION_MEMBER), source.read_bytes())
        bootstrap = files[DATABASE_ORDER_BOOTSTRAP_MEMBER]
        sql = b' "scope_provider_openbao_generation.sql"'
        self.assertEqual(bootstrap.count(sql), 1)
        files[DATABASE_ORDER_BOOTSTRAP_MEMBER] = bootstrap.replace(sql, b"")
        archived = NAMESPACE_CHARTS["package_members"]("iori", files)
        self.assertEqual(hashlib.sha256(archived).hexdigest(), HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][73][PLATFORM_IORI_CHART])
        self.replace_site_asset(PLATFORM_IORI_CHART, archived)
        source.unlink()
        del self.metadata["siteAssets"][OPENBAO_GENERATION_SQL]
        self.metadata["version"] = 73
        self.update_bundle()

    def downgrade_to_v72(self):
        self.assertEqual(self.metadata["version"], 73)
        for path, fixture in V72_OPENBAO_FIXTURES.items():
            self.replace_site_asset(path, fixture.read_bytes())
        source = SCRIPTS.parent
        installations = {entry.domain: entry for entry in NAMESPACE_CHARTS["installations"](source)}
        kaname = installations["kaname"]
        previous = self.archived_kaname_installation(kaname, V59_KANAME_INSTALLATION)
        self.restore_kaname_chart(V73_KANAME_INSTALLATION, V59_KANAME_INSTALLATION)
        files = self.archived_kaname_members(kaname, V59_KANAME_INSTALLATION)
        self.replace_site_asset(PLATFORM_KANAME_CHART, NAMESPACE_CHARTS["package_members"](kaname.chart, files))
        path = PLATFORM_INSTALLATIONS
        plan = json.loads((self.bundle / path).read_bytes())
        kaname, = (entry for entry in plan if entry["namespace"] == previous.namespace)
        kaname["dependencies"] = previous.dependencies
        self.replace_site_asset(path, (json.dumps(plan, indent=2) + "\n").encode("utf-8"))
        for path in (HELM_INVENTORY["KIND_RUNBOOK"], *V72_KANAME_ASSET_SHA256):
            self.replace_site_asset(path, restore_v72_kaname_image((self.bundle / path).read_bytes()))
        iori = installations["iori"]
        files = self.iori_chart_members()
        files[KIND_APPLICATION_TEMPLATE.removeprefix("deploy/iori/")] = (self.bundle / KIND_APPLICATION_TEMPLATE).read_bytes()
        self.replace_site_asset(PLATFORM_IORI_CHART, NAMESPACE_CHARTS["package_members"](iori.chart, files))
        self.metadata["version"] = 72
        self.update_bundle()

    def downgrade_to_v71(self):
        if self.metadata["version"] == 73:
            self.downgrade_to_v72()
        self.assertEqual(self.metadata["version"], 72)
        self.remove_last_migration(RESERVATION_RECOVERY_MIGRATION, "reservationRecoverySQL")
        for path, digest in HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][71].items():
            if self.metadata["siteAssets"][path]["sha256"] != digest:
                self.replace_site_asset(path, self.v71_namespace_chart(path))
        template = HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"].removeprefix("deploy/iori/")
        members = self.v71_iori_chart_members("files/platform/inventory.yaml", template)
        self.replace_site_asset(HELM_INVENTORY["KIND_PKI_INVENTORY"], members["files/platform/inventory.yaml"])
        self.replace_site_asset(HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"], members[template])
        self.metadata["version"] = 71
        self.update_bundle()

    def downgrade_to_v70(self):
        if self.metadata["version"] >= 72:
            self.downgrade_to_v71()
        self.assertEqual(self.metadata["version"], 71)
        path = HELM_INVENTORY["DATABASE_WORKLOAD_TEMPLATE"]
        (self.bundle / path).unlink()
        del self.metadata["siteAssets"][path]
        for path in HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][70]:
            self.replace_site_asset(path, self.v70_namespace_chart(path))
        for path, data in self.v70_observability_templates().items():
            self.replace_site_asset(path, data)
        self.replace_site_asset(HELM_INVENTORY["KIND_PKI_INVENTORY"], V70_PKI_INVENTORY.read_bytes())
        with tarfile.open(V70_PLATFORM_FIXTURES[PLATFORM_IORI_CHART], "r:gz") as archive:
            for name in ("files/kind/api.yaml", "templates/assignment-controller.yaml"):
                self.replace_site_asset(f"deploy/iori/{name}", archive.extractfile(f"iori/{name}").read())
        self.metadata["version"] = 70
        self.update_bundle()

    def downgrade_to_v69(self):
        self.downgrade_to_v70()
        self.replace_site_asset(PLATFORM_KANAME_CHART, V69_PLATFORM_KANAME.read_bytes())
        self.metadata["version"] = 69
        self.update_bundle()

    def downgrade_to_v68(self):
        self.downgrade_to_v70()
        self.restore_pre_audit_kind()
        self.replace_site_asset(HELM_INVENTORY["UNIFIED_IORI_CHART"], V67_PLATFORM_IORI.read_bytes())
        self.replace_site_asset(PLATFORM_KANAME_CHART, V68_PLATFORM_KANAME.read_bytes())
        self.metadata["version"] = 68
        self.update_bundle()

    def downgrade_to_v67(self):
        self.downgrade_to_v70()
        self.restore_pre_audit_kind()
        self.replace_site_asset(HELM_INVENTORY["UNIFIED_IORI_CHART"], V67_PLATFORM_IORI.read_bytes())
        self.replace_site_asset(PLATFORM_KANAME_CHART, V67_PLATFORM_KANAME.read_bytes())
        self.metadata["version"] = 67
        self.update_bundle()

    def downgrade_to_v59(self):
        if self.metadata["version"] >= 73:
            self.downgrade_to_v72()
        version = self.metadata["version"]
        self.assertGreaterEqual(version, 60)
        self.assertIn(version, HELM_INVENTORY["PLATFORM_CHARTS_SHA256"])
        if version >= 72:
            self.remove_last_migration(RESERVATION_RECOVERY_MIGRATION, "reservationRecoverySQL")
        if version >= 62:
            self.remove_last_migration(DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION, "databaseOrderScopeProviderSQL")
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        for asset in set(inventory(version)) - set(inventory(59)):
            (self.bundle / asset).unlink()
            del self.metadata["siteAssets"][asset]
        catalog = "deploy/kind-mvp/prerequisites/artifacts.tsv"
        self.replace_site_asset(catalog, self.historical_provider_inventory((self.bundle / catalog).read_bytes()))
        platform = self.bundle / HELM_INVENTORY["V60_PLATFORM"]
        self.assertFalse(any(item.is_file() for item in platform.rglob("*")))
        shutil.rmtree(platform)
        previous = HELM_INVENTORY["kind_runbook"](
            (SCRIPTS / "testdata/kind-v59-inputs.md").read_text(encoding="utf-8"),
            REVISION, self.metadata["components"], 59,
        )
        self.replace_site_asset(HELM_INVENTORY["KIND_RUNBOOK"], previous.encode("utf-8"))
        self.replace_site_asset("deploy/kind-mvp/prerequisites/kind-openbao.yaml",
                                (SCRIPTS / "testdata/kind-v59-openbao.yaml").read_bytes())
        for path, data in self.v70_observability_templates().items():
            self.replace_site_asset(path, data)
        self.metadata["version"] = 59
        self.update_bundle()

    def downgrade_to_v58(self):
        if self.metadata["version"] >= 60:
            self.downgrade_to_v59()
        self.assertEqual(self.metadata["version"], 59)
        self.restore_kaname_chart(V59_KANAME_INSTALLATION, V57_KANAME_INSTALLATION)
        for asset in HELM_INVENTORY["V59_HELM_ADDITIONS"]:
            (self.bundle / asset).unlink()
            del self.metadata["siteAssets"][asset]
        (self.bundle / HELM_INVENTORY["KIND_BUILD_REGISTRY_TEST"]).parent.rmdir()
        (self.bundle / "deploy/kind-mvp/prerequisites/upstream").rmdir()
        (self.bundle / "deploy/kind-mvp/prerequisites/node/bootstrap").rmdir()
        shutil.rmtree(self.bundle / MANAGED_HTTPS_ISSUER_CHART)
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        current = (self.bundle / runbook).read_bytes().splitlines(keepends=True)
        acceptance, = (line for line in current
                       if line.startswith(b"python3 -B ") and line.endswith(b" --scenario all\n"))
        base = acceptance.removesuffix(b" --scenario all\n")
        historical = b"".join(base + flag + b"\n"
                              for flag in (b"", b" --scenario web", b" --scenario promote", b" --scenario catalog"))
        prior = b"".join(line for line in current if b" managed-https-issuer helm/managed-https-issuer " not in line)
        prior = prior.replace(acceptance, historical, 1)
        self.replace_site_asset(runbook, prior.replace(
            Path(V59_KANAME_INSTALLATION).name.encode("ascii"), Path(V57_KANAME_INSTALLATION).name.encode("ascii"),
        ).replace(b" -f cert-manager-kind.yaml", b""))
        self.metadata["version"] = 58
        self.update_bundle()

    def downgrade_to_v57(self):
        if self.metadata["version"] >= 59:
            self.downgrade_to_v58()
        self.assertEqual(self.metadata["version"], 58)
        for asset in HELM_INVENTORY["V58_HELM_ADDITIONS"]:
            (self.bundle / asset).unlink()
            del self.metadata["siteAssets"][asset]
        (self.bundle / "deploy/kind-mvp/prerequisites/helm/acceptance").rmdir()
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        self.replace_site_asset(runbook, (self.bundle / runbook).read_bytes().replace(b" helm/acceptance/", b" helm/"))
        self.metadata["version"] = 57
        self.update_bundle()

    def downgrade_to_v56(self):
        if self.metadata["version"] >= 58:
            self.downgrade_to_v57()
        self.assertEqual(self.metadata["version"], 57)
        self.restore_kaname_chart(V57_KANAME_INSTALLATION, V56_KANAME_INSTALLATION)
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        self.replace_site_asset(runbook, (self.bundle / runbook).read_bytes().replace(
            Path(V57_KANAME_INSTALLATION).name.encode("ascii"), Path(V56_KANAME_INSTALLATION).name.encode("ascii"),
        ))
        for asset in HELM_INVENTORY["V57_HELM_ADDITIONS"]:
            (self.bundle / asset).unlink()
            del self.metadata["siteAssets"][asset]
        for path in HELM_INVENTORY["V57_HELM_REMOVALS"]:
            data = f"historical installation fixture {path}\n".encode()
            old = self.bundle / path
            old.parent.mkdir(exist_ok=True, parents=True)
            old.write_bytes(data)
            old.chmod(0o644)
            self.metadata["siteAssets"][path] = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
        self.metadata["version"] = 56
        self.update_bundle()

    def downgrade_to_v55(self):
        if self.metadata["version"] >= 57:
            self.downgrade_to_v56()
        self.assertEqual(self.metadata["version"], 56)
        self.restore_kaname_chart(V56_KANAME_INSTALLATION, V55_KANAME_INSTALLATION)
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        self.replace_site_asset(runbook, (self.bundle / runbook).read_bytes().replace(
            Path(V56_KANAME_INSTALLATION).name.encode("ascii"), Path(V55_KANAME_INSTALLATION).name.encode("ascii"),
        ))
        for path in HELM_INVENTORY["V56_HELM_REMOVALS"]:
            data = f"historical installation fixture {path}\n".encode()
            old = self.bundle / path
            old.write_bytes(data)
            old.chmod(0o644)
            self.metadata["siteAssets"][path] = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
        self.metadata["version"] = 55
        self.update_bundle()

    def downgrade_to_v54(self):
        if self.metadata["version"] >= 56:
            self.downgrade_to_v55()
        self.assertEqual(self.metadata["version"], 55)
        self.restore_kaname_chart(V55_KANAME_INSTALLATION, V54_KANAME_INSTALLATION)
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        instructions = (self.bundle / runbook).read_bytes().replace(
            Path(V55_KANAME_INSTALLATION).name.encode("ascii"), Path(V54_KANAME_INSTALLATION).name.encode("ascii"),
        )
        self.replace_site_asset(runbook, instructions)
        self.metadata["version"] = 54
        self.update_bundle()

    def downgrade_to_v53(self):
        if self.metadata["version"] >= 55:
            self.downgrade_to_v54()
        self.assertEqual(self.metadata["version"], 54)
        self.restore_kaname_chart(V54_KANAME_INSTALLATION, V52_KANAME_INSTALLATION)
        for asset in HELM_INVENTORY["V54_HELM_ADDITIONS"]:
            del self.metadata["siteAssets"][asset]
            path = self.bundle / asset
            path.unlink()
            for directory in path.parents:
                if directory == self.bundle or any(directory.iterdir()):
                    break
                directory.rmdir()
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        instructions = (self.bundle / runbook).read_bytes().replace(
            Path(V54_KANAME_INSTALLATION).name.encode("ascii"), Path(V52_KANAME_INSTALLATION).name.encode("ascii"),
        )
        self.replace_site_asset(runbook, instructions)
        self.metadata["version"] = 53
        self.update_bundle()

    def downgrade_to_v52(self):
        if self.metadata["version"] >= 54:
            self.downgrade_to_v53()
        self.assertEqual(self.metadata["version"], 53)
        del self.metadata["contracts"]["imageImportOpenapi"]
        (self.bundle / IMAGE_IMPORT_OPENAPI).unlink()
        for asset in HELM_INVENTORY["V53_HELM_ADDITIONS"]:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.metadata["version"] = 52
        self.update_bundle()

    def downgrade_to_v51(self):
        if self.metadata["version"] >= 53:
            self.downgrade_to_v52()
        self.assertEqual(self.metadata["version"], 52)
        self.restore_kaname_chart(V52_KANAME_INSTALLATION, V45_KANAME_INSTALLATION)
        for historical in HELM_INVENTORY["V52_HELM_REMOVALS"]:
            old_template = self.bundle / historical
            old_template.parent.mkdir(parents=True, exist_ok=True)
            old_template.write_bytes(f"historical installation fixture {historical}\n".encode())
            old_template.chmod(0o644)
            self.metadata["siteAssets"][historical] = {
                "path": historical, "sha256": hashlib.sha256(old_template.read_bytes()).hexdigest(),
            }
        for asset in V52_HELM_ADDITIONS + (HELM_INVENTORY["KIND_KUBELET_CONFIG"],):
            del self.metadata["siteAssets"][asset]
            path = self.bundle / asset
            path.unlink()
            for directory in path.parents:
                if directory == self.bundle or any(directory.iterdir()):
                    break
                directory.rmdir()
        self.remove_last_migration(VAULT_HUMAN_PROJECTION_MIGRATION, "vaultHumanProjectionSQL")
        self.metadata["version"] = 51
        self.update_bundle()

    def downgrade_to_v50(self):
        if self.metadata["version"] >= 52:
            self.downgrade_to_v51()
        self.assertEqual(self.metadata["version"], 51)
        self.remove_last_migration(VAULT_REGISTRATION_MIGRATION, "vaultRegistrationReceiptsSQL")
        for asset in V51_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.metadata["version"] = 50
        self.update_bundle()

    def downgrade_to_v49(self):
        if self.metadata["version"] >= 51:
            self.downgrade_to_v50()
        self.assertEqual(self.metadata["version"], 50)
        for asset in V50_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.metadata["version"] = 49
        self.update_bundle()

    def downgrade_to_v48(self):
        if self.metadata["version"] >= 50:
            self.downgrade_to_v49()
        self.assertEqual(self.metadata["version"], 49)
        for asset in V49_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.metadata["version"] = 48
        self.update_bundle()

    def downgrade_to_v47(self):
        if self.metadata["version"] >= 49:
            self.downgrade_to_v48()
        self.assertEqual(self.metadata["version"], 48)
        self.remove_last_migration(WORKLOAD_ENROLLMENT_HISTORY_MIGRATION, "workloadEnrollmentHistorySQL")
        self.metadata["version"] = 47
        self.update_bundle()

    def downgrade_to_v46(self):
        if self.metadata["version"] >= 48:
            self.downgrade_to_v47()
        self.assertEqual(self.metadata["version"], 47)
        self.remove_last_migration(WORKLOAD_ENROLLMENT_MIGRATION, "workloadEnrollmentsSQL")
        self.metadata["version"] = 46
        self.update_bundle()

    def downgrade_to_v45(self):
        if self.metadata["version"] >= 47:
            self.downgrade_to_v46()
        self.assertEqual(self.metadata["version"], 46)
        for asset in V46_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            path = self.bundle / asset
            path.unlink()
            for parent in path.parents:
                if parent == self.bundle or any(parent.iterdir()):
                    break
                parent.rmdir()
        self.metadata["version"] = 45
        self.update_bundle()

    def downgrade_to_v44(self):
        if self.metadata["version"] >= 46:
            self.downgrade_to_v45()
        self.assertEqual(self.metadata["version"], 45)
        self.restore_kaname_chart(V45_KANAME_INSTALLATION, V44_KANAME_INSTALLATION)
        self.metadata["version"] = 44
        self.update_bundle()

    def downgrade_to_v43(self):
        if self.metadata["version"] >= 45:
            self.downgrade_to_v44()
        self.assertEqual(self.metadata["version"], 44)
        for asset in V44_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.restore_kaname_chart(V44_KANAME_INSTALLATION, V40_KANAME_INSTALLATION)
        self.remove_last_migration(NATIVE_REGISTRATION_MIGRATION, "nativeRegistrationConfirmationsSQL")
        self.metadata["version"] = 43
        self.update_bundle()

    def downgrade_to_v42(self):
        if self.metadata["version"] >= 44:
            self.downgrade_to_v43()
        self.assertEqual(self.metadata["version"], 43)
        for asset in V43_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.remove_last_migration(INSTALLATION_CONTROLLER_PROJECTS_MIGRATION, "installationControllerProjectsSQL")
        self.remove_last_migration(INITIAL_WORKLOAD_PLACEMENT_MIGRATION, "initialWorkloadPlacementsSQL")
        self.remove_last_migration(CONTROLLER_DISCOVERY_MIGRATION, "controllerProjectDiscoverySQL")
        self.metadata["version"] = 42
        self.update_bundle()

    def downgrade_to_v41(self):
        if self.metadata["version"] >= 43:
            self.downgrade_to_v42()
        self.assertEqual(self.metadata["version"], 42)
        for asset in V42_HELM_ADDITIONS:
            del self.metadata["siteAssets"][asset]
            (self.bundle / asset).unlink()
        self.remove_last_migration(V42_CLI_LOGIN_MIGRATION, "cliLoginSessionsSQL")
        self.metadata["version"] = 41
        self.update_bundle()

    def downgrade_to_v38(self):
        if self.metadata["version"] >= 42:
            self.downgrade_to_v41()
        if self.metadata["version"] == 41:
            self.remove_component(ADMIN)
            for asset in V41_HELM_ADDITIONS:
                del self.metadata["siteAssets"][asset]
                path = self.bundle / asset
                path.unlink()
                for directory in path.parents:
                    if directory == self.bundle or any(directory.iterdir()):
                        break
                    directory.rmdir()
            self.metadata["version"] = 40
        if self.metadata["version"] == 40:
            for asset in (*V40_HELM_ADDITIONS, V40_KANAME_INSTALLATION):
                del self.metadata["siteAssets"][asset]
                (self.bundle / asset).unlink()
            for asset in (*LEGACY_HELM_INSTALLATION_ASSETS, V37_KANAME_INSTALLATION):
                if asset == V37_KANAME_INSTALLATION:
                    content = (SCRIPTS.parent / V39_KANAME_INSTALLATION).read_bytes()
                else:
                    content = f"historical installation fixture {asset}\n".encode()
                path = self.bundle / asset
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                path.chmod(0o644)
                self.metadata["siteAssets"][asset] = {
                    "path": asset, "sha256": hashlib.sha256(content).hexdigest(),
                }
            self.metadata["version"] = 38
            self.update_bundle()

    def downgrade_to_v37(self):
        self.downgrade_to_v38()
        for path in V38_HELM_ASSETS:
            del self.metadata["siteAssets"][path]
            (self.bundle / path).unlink()
        for path in V38_HELM_SITE_DIRECTORIES:
            shutil.rmtree(self.bundle / path)
        del self.metadata["contracts"]["kanameRegistration"]
        (self.bundle / KANAME_REGISTRATION_CONTRACT).unlink()
        self.metadata["version"] = 37
        self.update_bundle()

    def downgrade_to_v36(self):
        if "kanameRegistration" in self.metadata["contracts"]:
            self.downgrade_to_v37()
        for path in HELM_ASSETS:
            del self.metadata["siteAssets"][path]
            (self.bundle / path).unlink()
        for directory in HELM_SITE_DIRECTORIES:
            shutil.rmtree(self.bundle / directory)
        self.metadata["version"] = 36
        self.update_bundle()

    def downgrade_to_v35(self):
        if any(path in self.metadata["siteAssets"] for path in HELM_ASSETS):
            self.downgrade_to_v36()
        del self.metadata["siteAssets"][V36_WORKLOAD_LOG_TRANSFORM]
        (self.bundle / V36_WORKLOAD_LOG_TRANSFORM).unlink()
        self.metadata["version"] = 35
        self.update_bundle()

    def downgrade_to_v34(self):
        if V36_WORKLOAD_LOG_TRANSFORM in self.metadata["siteAssets"]:
            self.downgrade_to_v35()
        for path in V35_ADMISSION_ASSETS:
            del self.metadata["siteAssets"][path]
            (self.bundle / path).unlink()
        (self.bundle / "deploy/kyverno-admission/post-renderer").rmdir()
        self.metadata["version"] = 34
        self.update_bundle()

    def downgrade_to_v33(self):
        if "deploy/kyverno-admission/post-renderer/plugin.yaml" in self.metadata["siteAssets"]:
            self.downgrade_to_v34()
        path = "scripts/render-release-components.py"
        del self.metadata["siteAssets"][path]
        (self.bundle / path).unlink()
        self.metadata["version"] = 33
        self.update_bundle()

    def downgrade_to_v32(self):
        if "scripts/render-release-components.py" in self.metadata["siteAssets"]:
            self.downgrade_to_v33()
        for name in V33_PROJECT_BUILD_ASSETS:
            del self.metadata["siteAssets"][name]
            (self.bundle / name).unlink()
        (self.bundle / "deploy/project-build").rmdir()
        self.metadata["version"] = 32
        self.update_bundle()

    def downgrade_to_v31(self):
        if "deploy/project-build/job.yaml" in self.metadata["siteAssets"]:
            self.downgrade_to_v32()
        self.restore_oci_component(LAUNCH_ADMISSION)
        for name in V32_DEPLOYMENT_ASSETS:
            del self.metadata["siteAssets"][name]
            (self.bundle / name).unlink()
        self.metadata["version"] = 31
        self.update_bundle()

    def downgrade_to_v30(self):
        if LAUNCH_ADMISSION not in self.metadata["components"]:
            self.downgrade_to_v31()
        self.restore_oci_component(KANAME_HISTORY_OWNER, ("--help",))
        self.metadata["version"] = 30
        self.update_bundle()

    def downgrade_to_v29(self):
        if KANAME_HISTORY_OWNER not in self.metadata["components"]:
            self.downgrade_to_v30()
        self.remove_component(ADAPTER)
        self.restore_oci_component("iori-registry-owner")
        self.restore_oci_component(VAULT_ROUTE, ("--help",))
        self.restore_oci_component(WORKLOAD_DELIVERY_OWNER, ("--help",))
        self.metadata["version"] = 29
        self.update_bundle()

    def downgrade_to_v28(self):
        if ADAPTER in self.metadata["components"]:
            self.downgrade_to_v29()
        admin = self.bundle / ADMIN_PATH
        admin.write_text(f"fixture executable for {ADMIN}\n", encoding="ascii")
        admin.chmod(0o755)
        build_info = self.bundle / f"evidence/{ADMIN}.go-version-m.txt"
        build_info.write_text("fixture build info\n", encoding="ascii")
        build_info.chmod(0o644)
        self.metadata["components"][ADMIN] = {
            "path": ADMIN_PATH,
            "sha256": hashlib.sha256(admin.read_bytes()).hexdigest(),
            "buildInfo": {
                "path": build_info.relative_to(self.bundle).as_posix(),
                "sha256": hashlib.sha256(build_info.read_bytes()).hexdigest(),
            },
        }
        self.restore_oci_component("iori-migrate")
        for name in V29_SITE_ASSETS:
            del self.metadata["siteAssets"][name]
            (self.bundle / name).unlink()
        (self.bundle / "deploy/kyverno-admission").rmdir()
        self.metadata["version"] = 28
        self.update_bundle()

    def downgrade_to_v27(self):
        if self.metadata["version"] > 28:
            self.downgrade_to_v28()
        assets = self.metadata["siteAssets"]
        for name in list(assets):
            if name.startswith("deploy/observability/"):
                del assets[name]
        shutil.rmtree(self.bundle / "deploy/observability")
        ingress_docs = "docs/product/production/ingress-logs.md"
        del assets[ingress_docs]
        (self.bundle / ingress_docs).unlink()
        self.metadata["version"] = 27
        self.update_bundle()

    def downgrade_to_v26(self):
        if "docs/product/production/ingress-logs.md" in self.metadata["siteAssets"]:
            self.downgrade_to_v27()
        del self.metadata["contracts"]["jobPodAttempts"]
        (self.bundle / JOB_POD_ATTEMPTS_CONTRACT).unlink()
        self.metadata["version"] = 26
        self.update_bundle()

    def downgrade_to_v25(self):
        if "jobPodAttempts" in self.metadata["contracts"]:
            self.downgrade_to_v26()
        del self.metadata["contracts"]["jobFenceDispatch"]
        (self.bundle / JOB_FENCE_DISPATCH_CONTRACT).unlink()
        self.metadata["version"] = 25
        self.update_bundle()

    def downgrade_to_v24(self):
        if "jobFenceDispatch" in self.metadata["contracts"]:
            self.downgrade_to_v25()
        self.remove_component(CONTROLLER)
        del self.metadata["contracts"]["jobIssuance"]
        (self.bundle / JOB_ISSUANCE_CONTRACT).unlink()
        self.metadata["version"] = 24
        self.update_bundle()

    def downgrade_to_v23(self):
        if CONTROLLER in self.metadata["components"]:
            self.downgrade_to_v24()
        for name in self.metadata.pop("siteAssets"):
            (self.bundle / name).unlink()
        self.metadata["version"] = 23
        self.update_bundle()

    def downgrade_to_v22(self):
        if "siteAssets" in self.metadata:
            self.downgrade_to_v23()
        self.remove_component(KANAME_HISTORY_OWNER)
        self.metadata["version"] = 22
        self.update_bundle()

    def downgrade_to_v21(self):
        if "siteAssets" in self.metadata or KANAME_HISTORY_OWNER in self.metadata["components"]:
            self.downgrade_to_v22()
        self.remove_component(WORKLOAD_PROFILE_OWNER)
        self.metadata["version"] = 21
        self.update_bundle()

    def downgrade_to_v20(self):
        if WORKLOAD_PROFILE_OWNER in self.metadata["components"]:
            self.downgrade_to_v21()
        self.remove_component(VAULT_PROJECTION_OWNER)
        del self.metadata["contracts"]["vaultProjectionJournal"]
        (self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).unlink()
        self.metadata["version"] = 20
        self.update_bundle()

    def downgrade_to_v19(self):
        if VAULT_PROJECTION_OWNER in self.metadata["components"]:
            self.downgrade_to_v20()
        del self.metadata["contracts"]["jobPlans"]
        (self.bundle / JOB_PLANS_CONTRACT).unlink()
        self.metadata["version"] = 19
        self.update_bundle()

    def downgrade_to_v18(self):
        if "jobPlans" in self.metadata["contracts"]:
            self.downgrade_to_v19()
        self.remove_component(WORKLOAD_DELIVERY_OWNER)
        self.metadata["version"] = 18
        self.update_bundle()

    def downgrade_to_v17(self):
        if ADAPTER in self.metadata["components"] or WORKLOAD_DELIVERY_OWNER in self.metadata["components"]:
            self.downgrade_to_v18()
        self.remove_component(VAULT_ROUTE)
        del self.metadata["contracts"]["vaultRouteAttempts"]
        (self.bundle / VAULT_ROUTE_ATTEMPTS_CONTRACT).unlink()
        self.metadata["version"] = 17
        self.update_bundle()

    def downgrade_to_v16(self):
        if "vaultRouteAttempts" in self.metadata["contracts"]:
            self.downgrade_to_v17()
        self.remove_component(RUNTIME_GUARD)
        self.metadata["version"] = 16
        self.update_bundle()

    def downgrade_to_v15(self):
        if RUNTIME_GUARD in self.metadata["components"]:
            self.downgrade_to_v16()
        self.remove_component(ROUTE_EFFECT_OWNER)
        self.metadata["version"] = 15
        self.update_bundle()

    def downgrade_to_v14(self):
        if ROUTE_EFFECT_OWNER in self.metadata["components"]:
            self.downgrade_to_v15()
        self.remove_component(RETIRED_ROUTE_OWNER)
        del self.metadata["contracts"]["routeLedger"]
        (self.bundle / ROUTE_LEDGER_CONTRACT).unlink()
        self.metadata["version"] = 14
        self.update_bundle()

    def downgrade_to_v13(self):
        if RETIRED_ROUTE_OWNER in self.metadata["components"]:
            self.downgrade_to_v14()
        self.remove_component(PLACEMENT_OWNER)
        del self.metadata["contracts"]["placementBindings"]
        (self.bundle / PLACEMENT_BINDINGS_CONTRACT).unlink()
        self.metadata["version"] = 13
        self.update_bundle()

    def downgrade_to_v12(self):
        if self.metadata["version"] > 13:
            self.downgrade_to_v13()
        self.remove_component(API)
        self.metadata["version"] = 12
        self.update_bundle()

    def downgrade_to_v11(self):
        if self.metadata["version"] > 12:
            self.downgrade_to_v12()
        self.remove_component(JOB_EFFECT_OWNER)
        for key, (path, _) in JOB_CONTRACTS.items():
            del self.metadata["contracts"][key]
            (self.bundle / path).unlink()
        self.metadata["version"] = 11
        self.update_bundle()

    def downgrade_to_v10(self):
        if JOB_EFFECT_OWNER in self.metadata["components"]:
            self.downgrade_to_v11()
        self.remove_component(WORKLOAD_EFFECT_OWNER)
        del self.metadata["contracts"]["workloadFence"]
        (self.bundle / WORKLOAD_FENCE_CONTRACT).unlink()
        self.metadata["version"] = 10
        self.update_bundle()

    def downgrade_to_v9(self):
        if self.metadata["version"] > 10:
            self.downgrade_to_v10()
        self.remove_component(WORKLOAD_PLAN_OWNER)
        del self.metadata["contracts"]["workloadPlans"]
        (self.bundle / WORKLOAD_PLANS_CONTRACT).unlink()
        self.metadata["version"] = 9
        self.update_bundle()

    def downgrade_to_v8(self):
        self.downgrade_to_v9()
        self.remove_component(LAUNCH_ADMISSION)
        self.metadata["version"] = 8
        self.update_bundle()

    def downgrade_to_v7(self):
        self.downgrade_to_v8()
        self.remove_component(LAUNCH_INIT)
        self.metadata["version"] = 7
        self.update_bundle()

    def downgrade_to_v6(self):
        if self.metadata["version"] > 7:
            self.downgrade_to_v7()
        self.remove_component(LAUNCH)
        self.metadata["version"] = 6
        self.update_bundle()

    def downgrade_to_v5(self):
        self.downgrade_to_v6()
        self.remove_component(ADMIN)
        self.metadata["version"] = 5
        self.update_bundle()

    def downgrade_to_v4(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        del self.metadata["contracts"]["workloadReadback"]
        (self.bundle / WORKLOAD_CONTRACT).unlink()
        self.metadata["version"] = 4
        self.update_bundle()

    def image_index(self, name):
        return json.loads((self.bundle / "oci" / name / "index.json").read_bytes())

    def image_blob(self, name, descriptor):
        return self.bundle / "oci" / name / "blobs/sha256" / descriptor["digest"].removeprefix("sha256:")

    def replace_image_blob(self, name, descriptor, content):
        self.image_blob(name, descriptor).unlink()
        descriptor["digest"] = "sha256:" + hashlib.sha256(content).hexdigest()
        descriptor["size"] = len(content)
        self.image_blob(name, descriptor).write_bytes(content)

    def update_image(self, name, index, manifest, config):
        self.replace_image_blob(name, manifest["config"], json.dumps(config).encode())
        descriptor, = index["manifests"]
        self.replace_image_blob(name, descriptor, json.dumps(manifest).encode())
        self.metadata["components"][name]["digest"] = descriptor["digest"]
        (self.bundle / "oci" / name / "index.json").write_text(json.dumps(index), encoding="utf-8")
        self.update_bundle()

    def assert_verified_image_and_database_contract(self, owner, contract, filename, key):
        native = {"iori", ADMIN, LAUNCH}
        if self.metadata["version"] >= 17:
            native.add(RUNTIME_GUARD)
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, native)
        component = self.metadata["components"][owner]
        self.assertEqual(component["path"], f"oci/{owner}")
        self.assertEqual(component["buildInfo"]["path"], f"evidence/{owner}.go-version-m.txt")
        descriptor, = self.image_index(owner)["manifests"]
        self.assertEqual(component["digest"], descriptor["digest"])
        manifest = json.loads(self.image_blob(owner, descriptor).read_bytes())
        config = json.loads(self.image_blob(owner, manifest["config"]).read_bytes())
        self.assertEqual(config["config"]["Entrypoint"], [f"/{owner}"])
        self.assertEqual(config["config"]["User"], "65532:65532")
        data = (self.bundle / contract).read_bytes()
        self.assertEqual(data, v74_source_bytes(f"deploy/postgresql/{filename}"))
        self.assertEqual(self.metadata["contracts"][key], {
            "path": contract, "sha256": hashlib.sha256(data).hexdigest(),
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{owner} {component['digest']}", result.stdout)

    def assert_verified_image_without_native_install(self, name, version, components):
        self.assertEqual(self.metadata["version"], version)
        self.assertEqual(set(self.metadata["components"]), set(components))
        native = {"iori", ADMIN, LAUNCH}
        if version >= 17:
            native.add(RUNTIME_GUARD)
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, native)
        entry = self.metadata["components"][name]
        self.assertEqual(entry["path"], f"oci/{name}")
        self.assertEqual(entry["buildInfo"]["path"], f"evidence/{name}.go-version-m.txt")
        descriptor, = self.image_index(name)["manifests"]
        self.assertEqual(entry["digest"], descriptor["digest"])
        manifest = json.loads(self.image_blob(name, descriptor).read_bytes())
        config = json.loads(self.image_blob(name, manifest["config"]).read_bytes())
        self.assertEqual(config["config"]["Entrypoint"], [f"/{name}"])
        self.assertEqual(config["config"]["Cmd"], ["--help"])
        self.assertEqual(config["config"]["User"], "65532:65532")
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{name} {entry['digest']}", result.stdout)

class ReleaseComponentsTest(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v74()
        self.downgrade_to_v73()

    def test_v15_contains_verified_retired_route_owner_image_and_ledger_contract(self):
        self.downgrade_to_v15()
        self.assert_verified_image_without_native_install(RETIRED_ROUTE_OWNER, 15, V15_COMPONENTS)
        self.assert_verified_image_and_database_contract(RETIRED_ROUTE_OWNER, ROUTE_LEDGER_CONTRACT,
                                                         "20261205170000_route_ledger.sql", "routeLedger")

    def test_v15_requires_and_verifies_route_ledger_contract(self):
        self.assert_requires_and_verifies_contract(ROUTE_LEDGER_CONTRACT, "routeLedger")

    def test_v14_rejects_v15_route_ledger_contract(self):
        self.downgrade_to_v15()
        self.remove_component(RETIRED_ROUTE_OWNER)
        self.metadata["version"] = 14
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v15_requires_retired_route_owner_and_v14_rejects_it(self):
        self.downgrade_to_v15()
        self.metadata["version"] = 14
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v14()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{RETIRED_ROUTE_OWNER} is absent from component release metadata version 14",
                      self.render("retired-route-owner", "--secret", "route-a-material-v1").stderr)
        self.metadata["version"] = 15
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)

    def test_v16_contains_verified_route_effect_owner_and_ledger_contract(self):
        self.downgrade_to_v16()
        self.assert_verified_image_without_native_install(ROUTE_EFFECT_OWNER, 16, V16_COMPONENTS)
        self.assert_verified_image_and_database_contract(ROUTE_EFFECT_OWNER, ROUTE_LEDGER_CONTRACT,
                                                         "20261205170000_route_ledger.sql", "routeLedger")

    def test_v16_requires_route_effect_owner_and_v15_rejects_it(self):
        self.downgrade_to_v16()
        self.metadata["version"] = 15
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v15()
        self.assertEqual(self.verify().returncode, 0)
        self.assertIn(f"{ROUTE_EFFECT_OWNER} is absent from component release metadata version 15",
                      self.render("route-effect-owner", "--secret", "route-a-material-v1").stderr)
        self.metadata["version"] = 16
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v17_contains_verified_native_runtime_guard(self):
        self.downgrade_to_v17()
        self.assertEqual(self.metadata["version"], 17)
        self.assertEqual(set(self.metadata["components"]), set(V17_COMPONENTS))
        entry = self.metadata["components"][RUNTIME_GUARD]
        executable = self.bundle / RUNTIME_GUARD_PATH
        self.assertEqual(entry["path"], RUNTIME_GUARD_PATH)
        self.assertEqual(entry["sha256"], hashlib.sha256(executable.read_bytes()).hexdigest())
        self.assertEqual(executable.stat().st_mode & 0o777, 0o755)
        self.assertEqual(entry["buildInfo"]["path"], f"evidence/{RUNTIME_GUARD}.go-version-m.txt")
        self.assertFalse((self.bundle / "oci" / RUNTIME_GUARD).exists())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{RUNTIME_GUARD} sha256:{entry['sha256']}", result.stdout)
        rendered = self.render("route-effect-owner", "--secret", "route-a-material-v1")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v17_requires_runtime_guard_and_v16_rejects_it(self):
        self.downgrade_to_v17()
        self.metadata["version"] = 16
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v16()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.metadata["version"] = 17
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v18_includes_verified_vault_route_image_and_attempts_ddl(self):
        self.downgrade_to_v18()
        self.assert_verified_image_without_native_install(VAULT_ROUTE, 18, V18_COMPONENTS)
        self.assert_verified_image_and_database_contract(VAULT_ROUTE, VAULT_ROUTE_ATTEMPTS_CONTRACT,
                                                         "20261207010000_vault_route_attempts.sql", "vaultRouteAttempts")
        self.assertNotIn("20261207010000", {migration["version"] for migration in self.metadata["migrations"]["files"]})

    def test_v18_requires_and_verifies_vault_route_attempts_ddl(self):
        self.assert_requires_and_verifies_contract(VAULT_ROUTE_ATTEMPTS_CONTRACT, "vaultRouteAttempts")

    def test_v17_rejects_v18_vault_route_attempts_ddl(self):
        self.downgrade_to_v18()
        self.remove_component(VAULT_ROUTE)
        self.metadata["version"] = 17
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v18_requires_vault_route_and_v17_rejects_it(self):
        version = self.metadata["version"]
        self.metadata["version"] = 17
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.metadata["version"] = version
        self.downgrade_to_v17()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{VAULT_ROUTE} is absent from component release metadata version 17",
                      self.render("vault-route", "--secret", "vault-route-material-v1").stderr)
        self.metadata["version"] = 18
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)

    def test_v19_includes_verified_workload_delivery_image(self):
        self.downgrade_to_v19()
        self.assert_verified_image_without_native_install(WORKLOAD_DELIVERY_OWNER, 19, V19_COMPONENTS)
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(WORKLOAD_DELIVERY_OWNER, invalid_arg="--config")

    def test_v20_includes_verified_job_plan_database_contract(self):
        self.downgrade_to_v20()
        self.assertEqual(self.metadata["version"], 20)
        self.assertEqual(set(self.metadata["components"]), set(V19_COMPONENTS))
        self.assert_verified_image_and_database_contract(WORKLOAD_PLAN_OWNER, JOB_PLANS_CONTRACT,
                                                         "20261207020000_job_plans.sql", "jobPlans")
        self.assertNotIn("20261207020000", {migration["version"] for migration in self.metadata["migrations"]["files"]})
        rendered = self.render("workload-plan-owner", "--secret", "job-plan-material-v1")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v20_requires_and_verifies_job_plans_ddl(self):
        self.downgrade_to_v20()
        self.assert_requires_and_verifies_contract(JOB_PLANS_CONTRACT, "jobPlans")

    def test_v19_rejects_v20_job_plans_ddl(self):
        self.downgrade_to_v20()
        self.metadata["version"] = 19
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)
        del self.metadata["contracts"]["jobPlans"]
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v21_includes_verified_vault_projection_owner_and_journal(self):
        self.downgrade_to_v21()
        self.assert_verified_image_without_native_install(VAULT_PROJECTION_OWNER, 21, V21_COMPONENTS)
        self.assert_verified_image_and_database_contract(
            VAULT_PROJECTION_OWNER, VAULT_PROJECTION_JOURNAL_CONTRACT,
            "20261207030000_vault_projection_journal.sql", "vaultProjectionJournal",
        )
        self.assertNotIn("20261207030000", {migration["version"] for migration in self.metadata["migrations"]["files"]})

    def test_v21_requires_vault_projection_owner_and_v20_rejects_it(self):
        self.downgrade_to_v21()
        self.metadata["version"] = 20
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.remove_component(VAULT_PROJECTION_OWNER)
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)
        self.metadata["version"] = 21
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v21_requires_and_verifies_vault_projection_journal(self):
        self.downgrade_to_v21()
        self.assert_requires_and_verifies_contract(VAULT_PROJECTION_JOURNAL_CONTRACT, "vaultProjectionJournal")

    def test_v22_includes_verified_workload_profile_owner(self):
        self.downgrade_to_v22()
        self.assert_verified_image_without_native_install(WORKLOAD_PROFILE_OWNER, 22, V22_COMPONENTS)
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(WORKLOAD_PROFILE_OWNER, invalid_arg="--config")

    def test_v22_requires_workload_profile_owner_and_v21_rejects_it(self):
        self.downgrade_to_v22()
        self.metadata["version"] = 21
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v21()
        self.assertEqual(self.verify().returncode, 0)
        legacy = self.render(
            "workload-profile-owner", "--secret", "profile-material", "--service-account", "profile-reader",
            "--kubernetes-token-audience", "kube-api", "--peer", "control:app=guard",
        )
        self.assertIn(f"{WORKLOAD_PROFILE_OWNER} is absent from component release metadata version 21", legacy.stderr)
        self.metadata["version"] = 22
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v23_includes_verified_kaname_history_owner(self):
        self.downgrade_to_v23()
        self.assert_verified_image_without_native_install(KANAME_HISTORY_OWNER, 23, V23_COMPONENTS)
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(KANAME_HISTORY_OWNER, invalid_arg="--config")

    def test_v23_requires_kaname_history_owner_and_v22_rejects_it(self):
        self.downgrade_to_v23()
        operation = "kaname-history-owner"
        options = ("--secret", "history-material-v1", "--peer", "iam:app=kaname")
        self.metadata["version"] = 22
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render(operation, *options).stderr)
        self.downgrade_to_v22()
        self.assertEqual(self.verify().returncode, 0)
        self.assertIn(f"{KANAME_HISTORY_OWNER} is absent from component release metadata version 22",
                      self.render(operation, *options).stderr)
        self.metadata["version"] = 23
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render(operation, *options).stderr)

    def test_v24_includes_verified_site_assets(self):
        self.downgrade_to_v24()
        self.assertEqual(self.metadata["version"], 24)
        self.assertEqual(set(self.metadata["components"]), set(V23_COMPONENTS))
        assets = self.metadata["siteAssets"]
        self.assertEqual(len(assets), 17)
        self.assertIn("deploy/envoy-gateway/templates/routes.yaml", assets)
        self.assertIn("deploy/database-example/templates/postgresql.yaml", assets)
        self.assertIn("docs/deployment/project-file.md", assets)
        for name, entry in assets.items():
            with self.subTest(name=name):
                content = v74_source_bytes(name)
                self.assertEqual((self.bundle / name).read_bytes(), content)
                self.assertEqual(entry, {"path": name, "sha256": hashlib.sha256(content).hexdigest()})
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.render("kaname-history-owner", "--secret", "history-material-v1", "--peer", "iam:app=kaname")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v24_requires_site_asset_and_metadata_after_rechecksumming(self):
        self.downgrade_to_v24()
        name = "deploy/envoy-gateway/templates/gateway.yaml"
        (self.bundle / name).unlink()
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)
        del self.metadata["siteAssets"][name]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)
        del self.metadata["siteAssets"]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v24_rejects_tampered_site_asset_after_rechecksumming(self):
        self.downgrade_to_v24()
        name = "deploy/database-example/templates/postgresql.yaml"
        asset = self.bundle / name
        asset.write_bytes(asset.read_bytes() + b"\n# changed site asset\n")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)

    def test_v24_rejects_wrong_site_asset_path_after_rechecksumming(self):
        self.downgrade_to_v24()
        name = "docs/deployment/project-file.md"
        self.metadata["siteAssets"][name]["path"] = "deploy/envoy-gateway/README.md"
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)

    def test_v24_rejects_extra_site_asset_paths_after_rechecksumming(self):
        self.downgrade_to_v24()
        extra_file = self.bundle / "deploy/database-example/templates/unexpected.yaml"
        extra_file.write_bytes(b"extra site asset\n")
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/database-example", self.verify().stderr)
        extra_file.unlink()
        (self.bundle / "deploy/envoy-gateway/unexpected").mkdir()
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/envoy-gateway", self.verify().stderr)

    def test_v25_includes_verified_controller_image(self):
        self.downgrade_to_v25()
        self.assert_verified_image_without_native_install(CONTROLLER, 25, V25_COMPONENTS)
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(CONTROLLER, invalid_arg="--config")

    def test_v25_requires_controller_and_v24_rejects_it(self):
        options = ("--secret", "controller-material-v1", "--state-claim", "controller-journal")
        version = self.metadata["version"]
        self.metadata["version"] = 24
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render("controller", *options).stderr)
        self.metadata["version"] = version
        self.downgrade_to_v24()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn(f"{CONTROLLER} is absent from component release metadata version 24",
                      self.render("controller", *options).stderr)
        self.metadata["version"] = 25
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render("controller", *options).stderr)

    def test_v25_requires_and_verifies_protected_job_issuance_contract(self):
        self.downgrade_to_v25()
        self.assert_verified_image_and_database_contract(
            WORKLOAD_DELIVERY_OWNER, JOB_ISSUANCE_CONTRACT,
            "20261213010000_job_issuance.sql", "jobIssuance",
        )
        self.assert_requires_and_verifies_contract(JOB_ISSUANCE_CONTRACT, "jobIssuance")

    def test_v26_requires_and_verifies_job_fence_dispatch_contract(self):
        self.downgrade_to_v26()
        self.assertEqual(self.metadata["version"], 26)
        self.assert_verified_image_and_database_contract(
            JOB_EFFECT_OWNER, JOB_FENCE_DISPATCH_CONTRACT,
            "20261213020000_job_fence_dispatch.sql", "jobFenceDispatch",
        )
        self.assert_requires_and_verifies_contract(JOB_FENCE_DISPATCH_CONTRACT, "jobFenceDispatch")

    def test_v25_rejects_v26_job_fence_dispatch_contract(self):
        self.downgrade_to_v26()
        self.metadata["version"] = 25
        self.update_bundle()
        self.assertIn("unexpected release contract", self.verify().stderr)

    def test_v27_requires_and_verifies_job_pod_attempts_contract(self):
        self.downgrade_to_v27()
        self.assertEqual(self.metadata["version"], 27)
        self.assert_verified_image_and_database_contract(
            JOB_EFFECT_OWNER, JOB_POD_ATTEMPTS_CONTRACT,
            "20261213030000_job_pod_attempts.sql", "jobPodAttempts",
        )
        self.assert_requires_and_verifies_contract(JOB_POD_ATTEMPTS_CONTRACT, "jobPodAttempts")

    def test_v26_rejects_v27_job_pod_attempts_contract(self):
        self.downgrade_to_v27()
        self.metadata["version"] = 26
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)
        del self.metadata["contracts"]["jobPodAttempts"]
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v25_requires_v24_site_assets(self):
        self.downgrade_to_v25()
        self.assertEqual(len(self.metadata["siteAssets"]), 17)
        name = "docs/deployment/project-file.md"
        (self.bundle / name).unlink()
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)

    def test_v28_preserves_observability_assets_and_executable_modes(self):
        self.downgrade_to_v28()
        self.assertEqual(self.metadata["version"], 28)
        self.assertEqual(set(self.metadata["components"]), set(V25_COMPONENTS))
        assets = self.metadata["siteAssets"]
        source = SCRIPTS.parent
        paths = {
            path.relative_to(source).as_posix() for path in
            (source / "deploy/observability").rglob("*") if path.is_file()
        }
        paths.remove(V36_WORKLOAD_LOG_TRANSFORM)
        self.assertEqual({name for name in assets if name.startswith("deploy/observability/")}, paths)
        paths.add("docs/product/production/ingress-logs.md")
        executables = {
            "deploy/observability/render-envoy.py",
            "deploy/observability/smoke/run.py",
            "deploy/observability/tests/verify.py",
        }
        previous = self.v70_observability_templates()
        for name in paths:
            with self.subTest(name=name):
                expected = previous[name] if name in previous else v74_source_bytes(name)
                artifact = self.bundle / name
                self.assertEqual(artifact.read_bytes(), expected)
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o755 if name in executables else 0o644)
                self.assertEqual(assets[name], {"path": name, "sha256": hashlib.sha256(expected).hexdigest()})
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.render("controller", "--secret", "controller-material", "--state-claim", "controller-journal")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v29_requires_the_unified_cli_inventory(self):
        self.downgrade_to_v29()
        self.assertEqual(self.metadata["version"], 29)
        self.assertEqual(set(self.metadata["components"]), set(V29_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", LAUNCH, RUNTIME_GUARD})
        self.assertFalse((self.bundle / f"evidence/{ADMIN}.go-version-m.txt").exists())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.render().returncode, 0)

        self.metadata["version"] = 28
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)

        self.downgrade_to_v28()
        self.metadata["version"] = 29
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        del self.metadata["components"][ADMIN]
        del self.metadata["components"]["iori-migrate"]
        self.update_bundle()
        self.assertIn("unexpected native binary inventory", self.verify().stderr)

    def test_v29_api_migration_init_uses_the_api_digest_and_a_separate_database_secret(self):
        self.downgrade_to_v29()
        self.assertNotIn("iori-migrate", self.metadata["components"])
        self.assertFalse((self.bundle / "oci/iori-migrate").exists())
        result = self.render("api", "--secret", "api-material-v7")
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = json.loads(result.stdout)["items"]
        self.assertNotIn("Job", {resource["kind"] for resource in resources})
        deployment, = (resource for resource in resources if resource["kind"] == "Deployment")
        pod = deployment["spec"]["template"]["spec"]
        api, = pod["containers"]
        migration, = pod["initContainers"]
        digest = self.metadata["components"][API]["digest"]
        self.assertEqual(migration["name"], "iori-migrate")
        self.assertEqual(migration["image"], f"registry.example/iori-api@{digest}")
        self.assertEqual(migration["image"], api["image"])
        self.assertEqual(migration["securityContext"], api["securityContext"])
        self.assertNotIn("restartPolicy", migration)
        self.assertNotIn("env", migration)
        self.assertEqual(migration["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt",
        ])
        self.assertEqual(migration["volumeMounts"], [{
            "name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True,
        }])
        self.assertEqual(api["volumeMounts"], [{
            "name": "material", "mountPath": "/var/run/iori/api", "readOnly": True,
        }])
        self.assertFalse(pod["automountServiceAccountToken"])
        volume, = (volume for volume in pod["volumes"] if volume["name"] == "migration-material")
        self.assertEqual(volume["secret"], {
            "secretName": "iori-migrate-material",
            "defaultMode": 0o440,
            "items": [{"key": "dsn", "path": "dsn"}, {"key": "ca.crt", "path": "ca.crt"}],
        })

    def test_v28_api_render_rejects_an_image_without_the_integrated_migrator(self):
        self.downgrade_to_v28()
        result = self.render("api", "--secret", "api-material-v7")
        self.assertEqual(result.returncode, 1)
        self.assertIn("requires component release metadata version 29 or later", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_standalone_migration_job_render_is_removed(self):
        result = self.render("migrate")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid choice: 'migrate'", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_v29_requires_the_exact_admission_policy_and_signed_image_tools(self):
        self.downgrade_to_v29()
        for name, mode in V29_SITE_ASSETS.items():
            with self.subTest(asset=name):
                artifact = self.bundle / name
                original = v74_source_bytes(name)
                self.assertEqual(artifact.read_bytes(), original)
                self.assertEqual(artifact.stat().st_mode & 0o777, mode)
                self.assertEqual(self.metadata["siteAssets"][name], {
                    "path": name, "sha256": hashlib.sha256(original).hexdigest(),
                })

        path = "deploy/kyverno-admission/policy.yaml"
        with (self.bundle / path).open("ab") as policy:
            policy.write(b"\n# alternate policy\n")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {path}", self.verify().stderr)

    def test_v33_verifies_the_restricted_project_build_assets(self):
        self.downgrade_to_v33()
        self.assertEqual(self.metadata["version"], 33)
        self.assertEqual(set(self.metadata["components"]), set(V32_COMPONENTS))
        for name, mode in V33_PROJECT_BUILD_ASSETS.items():
            with self.subTest(asset=name):
                artifact = self.bundle / name
                original = v74_source_bytes(name)
                self.assertEqual(artifact.read_bytes(), original)
                self.assertEqual(artifact.stat().st_mode & 0o777, mode)
                self.assertEqual(self.metadata["siteAssets"][name], {
                    "path": name, "sha256": hashlib.sha256(original).hexdigest(),
                })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.render("launch-admission")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v33_rejects_altered_project_build_job_after_rechecksumming(self):
        path = "deploy/project-build/job.yaml"
        with (self.bundle / path).open("ab") as job:
            job.write(b"\n# alternate Job\n")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {path}", self.verify().stderr)

    def test_v33_rejects_unlisted_project_build_files_after_rechecksumming(self):
        (self.bundle / "deploy/project-build/alternate.yaml").touch()
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/project-build", self.verify().stderr)

    def test_v33_rejects_non_executable_project_build_runner(self):
        path = "deploy/project-build/run.sh"
        (self.bundle / path).chmod(0o644)
        self.assertIn(f"invalid site asset mode: {path}", self.verify().stderr)

    def test_v35_requires_the_kyverno_post_renderer_and_its_metadata(self):
        self.downgrade_to_v35()
        self.assertEqual(self.metadata["version"], 35)
        for name, mode in V35_ADMISSION_ASSETS.items():
            with self.subTest(asset=name):
                artifact = self.bundle / name
                original = v74_source_bytes(name)
                self.assertEqual(artifact.read_bytes(), original)
                self.assertEqual(artifact.stat().st_mode & 0o777, mode)
                self.assertEqual(self.metadata["siteAssets"][name], {
                    "path": name, "sha256": hashlib.sha256(original).hexdigest(),
                })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

        name = "deploy/kyverno-admission/post-renderer/plugin.yaml"
        (self.bundle / name).unlink()
        del self.metadata["siteAssets"][name]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v36_requires_the_workload_log_transform(self):
        self.downgrade_to_v36()
        self.assertEqual(self.metadata["version"], 36)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        artifact = self.bundle / V36_WORKLOAD_LOG_TRANSFORM
        self.assertEqual(artifact.read_bytes(), (SCRIPTS.parent / V36_WORKLOAD_LOG_TRANSFORM).read_bytes())
        self.assertEqual(artifact.stat().st_mode & 0o777, 0o644)
        artifact.unlink()
        del self.metadata["siteAssets"][V36_WORKLOAD_LOG_TRANSFORM]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v37_seals_the_helm_installation_assets(self):
        self.downgrade_to_v37()
        self.assertEqual(self.metadata["version"], 37)
        for name in HELM_ASSETS:
            with self.subTest(asset=name):
                source_name = V39_KANAME_INSTALLATION if name == V37_KANAME_INSTALLATION else name
                if (name in LEGACY_HELM_INSTALLATION_ASSETS
                        or name in HELM_INVENTORY["V52_HELM_REMOVALS"]
                        or name in HELM_INVENTORY["V56_HELM_REMOVALS"]
                        or name in HELM_INVENTORY["V57_HELM_REMOVALS"]):
                    original = f"historical installation fixture {name}\n".encode()
                elif name == OPENBAO_KIND_VALUES:
                    original = V72_OPENBAO_FIXTURES[name].read_bytes()
                    self.assertEqual(hashlib.sha256(original).hexdigest(), HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][72][name])
                else:
                    original = v74_source_bytes(source_name)
                    if name == "deploy/kind-mvp/prerequisites/artifacts.tsv":
                        original = self.historical_provider_inventory(original)
                artifact = self.bundle / name
                self.assertEqual(artifact.read_bytes(), original)
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o755 if name in HELM_EXECUTABLES else 0o644)
                self.assertEqual(self.metadata["siteAssets"][name], {
                    "path": name, "sha256": hashlib.sha256(original).hexdigest(),
                })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = "deploy/iori/crds/wal-admission.yaml"
        (self.bundle / path).unlink()
        del self.metadata["siteAssets"][path]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v41_requires_the_pinned_kaname_chart_and_descriptor(self):
        self.downgrade_to_v41()
        self.assertEqual(self.metadata["version"], 41)
        self.assertIn(V40_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertNotIn(V39_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertFalse(set(LEGACY_HELM_INSTALLATION_ASSETS) & self.metadata["siteAssets"].keys())
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261215010000")
        self.assertEqual((self.bundle / V40_KANAME_INSTALLATION).read_bytes(),
                         (SCRIPTS.parent / V40_KANAME_INSTALLATION).read_bytes())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        descriptor = self.bundle / KANAME_REGISTRATION_CONTRACT
        self.assertEqual(self.metadata["contracts"]["kanameRegistration"], {
            "path": KANAME_REGISTRATION_CONTRACT,
            "sha256": hashlib.sha256(descriptor.read_bytes()).hexdigest(),
        })

        descriptor.write_bytes(b"another descriptor")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {KANAME_REGISTRATION_CONTRACT}",
                      self.verify().stderr)

        descriptor.unlink()
        del self.metadata["contracts"]["kanameRegistration"]
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v41_binds_the_admin_image_to_the_native_cli(self):
        self.downgrade_to_v41()
        entry = self.metadata["components"][ADMIN]
        layout = self.bundle / entry["path"]
        blobs = layout / "blobs" / "sha256"
        manifest = json.loads((blobs / entry["digest"].split(":")[1]).read_bytes())
        config = json.loads((blobs / manifest["config"]["digest"].split(":")[1]).read_bytes())
        self.assertEqual(config["config"]["Entrypoint"], ["/iori", "admin", "pod"])
        self.assertEqual(config["config"]["User"], "65532:65532")
        self.assertEqual(self.verify().returncode, 0)
        self.assertEqual(self.render().returncode, 0)
        (self.bundle / "bin" / "iori").write_text("another native executable\n", encoding="ascii")
        self.metadata["components"]["iori"]["sha256"] = hashlib.sha256(
            (self.bundle / "bin" / "iori").read_bytes(),
        ).hexdigest()
        self.update_bundle()
        self.assertIn("admin image executable does not match native iori CLI", self.verify().stderr)

    def test_v42_requires_the_database_gate_and_controller_assets(self):
        self.downgrade_to_v42()
        self.assertEqual(self.metadata["version"], 42)
        self.assertEqual(set(self.metadata["components"]), set(V41_COMPONENTS))
        self.assert_packaged_helm_assets(V42_HELM_ADDITIONS)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v43_requires_the_combined_installation_assets(self):
        self.downgrade_to_v43()
        self.assertEqual(self.metadata["version"], 43)
        self.assertEqual(set(self.metadata["components"]), set(V41_COMPONENTS))
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261215050000")
        self.assertIn(V40_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertNotIn(V44_KANAME_INSTALLATION, self.metadata["siteAssets"])
        wal = "deploy/postgresql/wal-genesis.sql"
        self.assertEqual((self.bundle / wal).read_bytes(), (SCRIPTS.parent / wal).read_bytes())
        self.assert_packaged_helm_assets(V43_HELM_ADDITIONS)

    def test_v44_requires_the_pinned_kaname_chart_and_installation_workload_fixture(self):
        self.downgrade_to_v44()
        self.assertEqual(self.metadata["version"], 44)
        self.assertEqual(set(self.metadata["components"]), set(V41_COMPONENTS))
        chart = self.bundle / V44_KANAME_INSTALLATION
        with tarfile.open(chart, "r:gz") as archive:
            manifest = archive.extractfile("kaname-installation/Chart.yaml").read().decode("utf-8")
        self.assertIn("appVersion: 6f7686e74f08a20e9884b226814a9fa5e7a22fae", manifest.splitlines())
        self.assertIn("version: 0.1.7", manifest.splitlines())
        self.assertEqual(self.metadata["siteAssets"][V44_KANAME_INSTALLATION]["sha256"],
                         "9bf2f61d7cf56f02d37c8d91927b486aa3faca95085f7ad2db1cedf729b05839")
        self.assert_packaged_helm_assets((V44_KANAME_INSTALLATION, *V44_HELM_ADDITIONS))
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v44_rejects_a_rechecksummed_alternate_kaname_chart(self):
        self.downgrade_to_v44()
        chart = self.bundle / V44_KANAME_INSTALLATION
        shutil.copyfile(SCRIPTS.parent / V40_KANAME_INSTALLATION, chart)
        self.metadata["siteAssets"][V44_KANAME_INSTALLATION]["sha256"] = hashlib.sha256(chart.read_bytes()).hexdigest()
        self.update_bundle()
        self.assertIn("release requires the pinned Kaname installation chart", self.verify().stderr)

    def test_v44_rejects_an_extra_older_kaname_chart(self):
        self.downgrade_to_v44()
        self.assertFalse((self.bundle / V40_KANAME_INSTALLATION).exists())
        old_chart = self.bundle / V40_KANAME_INSTALLATION
        shutil.copyfile(SCRIPTS.parent / V40_KANAME_INSTALLATION, old_chart)
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/kind-mvp/prerequisites", self.verify().stderr)

    def test_v44_requires_the_native_registration_confirmation_migration(self):
        self.downgrade_to_v44()
        entry = self.metadata["migrations"]["files"][-1]
        source = SCRIPTS.parent / "internal/store/migrations" / NATIVE_REGISTRATION_MIGRATION
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261215060000")
        self.assertEqual(entry["path"], f"migrations/{NATIVE_REGISTRATION_MIGRATION}")
        self.assertEqual((self.bundle / entry["path"]).read_bytes(), source.read_bytes())
        self.remove_last_migration(NATIVE_REGISTRATION_MIGRATION, "nativeRegistrationConfirmationsSQL")
        self.update_bundle()
        self.assertIn("release requires the native registration confirmation migration", self.verify().stderr)

    def test_v45_requires_the_kaname_gen1_owner_chart(self):
        self.downgrade_to_v45()
        self.assertEqual(self.metadata["version"], 45)
        chart = self.bundle / V45_KANAME_INSTALLATION
        with tarfile.open(chart, "r:gz") as archive:
            manifest = archive.extractfile("kaname-installation/Chart.yaml").read().decode("utf-8").splitlines()
            provenance = archive.extractfile("kaname-installation/PROVENANCE").read().decode("utf-8").splitlines()
            migration = archive.extractfile("kaname-installation/files/migration-version").read()
        self.assertIn("appVersion: f564026b1a9776b19a08a781a6ddbbd8fe239764", manifest)
        self.assertIn("version: 0.1.8", manifest)
        self.assertIn("Kaname revision f564026b1a9776b19a08a781a6ddbbd8fe239764", provenance)
        self.assertIn("Deployment tree 71be0a69e66e70a7137723524aff909d823e88a6", provenance)
        self.assertEqual(migration, b"20261215124000\n")
        self.assertEqual(self.metadata["siteAssets"][V45_KANAME_INSTALLATION]["sha256"],
                         "748153cc135f156ed4d4834d90a9a0ddc43950012a1ac558661629f622225bd4")
        self.assert_packaged_helm_assets((V45_KANAME_INSTALLATION, *V44_HELM_ADDITIONS))
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v45_rejects_the_older_chart_alongside_or_in_place_of_the_pin(self):
        self.downgrade_to_v45()
        old_chart = self.bundle / V44_KANAME_INSTALLATION
        self.assertFalse(old_chart.exists())
        shutil.copyfile(SCRIPTS.parent / V44_KANAME_INSTALLATION, old_chart)
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/kind-mvp/prerequisites", self.verify().stderr)

        chart = self.bundle / V45_KANAME_INSTALLATION
        old_chart.replace(chart)
        self.metadata["siteAssets"][V45_KANAME_INSTALLATION]["sha256"] = hashlib.sha256(chart.read_bytes()).hexdigest()
        self.update_bundle()
        self.assertIn("release requires the pinned Kaname installation chart", self.verify().stderr)

    def test_v46_requires_the_shared_public_gateway_chart(self):
        self.downgrade_to_v46()
        self.assertEqual(self.metadata["version"], 46)
        self.assert_packaged_helm_assets(V46_HELM_ADDITIONS)
        self.assertIn(V45_KANAME_INSTALLATION, self.metadata["siteAssets"])
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v47_requires_the_workload_enrollment_migration(self):
        self.downgrade_to_v47()
        entry = self.metadata["migrations"]["files"][-1]
        source = SCRIPTS.parent / "internal/store/migrations" / WORKLOAD_ENROLLMENT_MIGRATION
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261216010000")
        self.assertEqual(entry["path"], f"migrations/{WORKLOAD_ENROLLMENT_MIGRATION}")
        self.assertEqual((self.bundle / entry["path"]).read_bytes(), source.read_bytes())
        verified, rendered = self.verify(), self.render()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

        self.remove_last_migration(WORKLOAD_ENROLLMENT_MIGRATION, "workloadEnrollmentsSQL")
        self.update_bundle()
        self.assertIn("release requires the workload enrollment migration", self.verify().stderr)

    def test_v48_requires_the_workload_enrollment_history_migration(self):
        self.downgrade_to_v48()
        entry = self.metadata["migrations"]["files"][-1]
        source = SCRIPTS.parent / "internal/store/migrations" / WORKLOAD_ENROLLMENT_HISTORY_MIGRATION
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261216020000")
        self.assertEqual(entry["path"], f"migrations/{WORKLOAD_ENROLLMENT_HISTORY_MIGRATION}")
        self.assertEqual((self.bundle / entry["path"]).read_bytes(), source.read_bytes())
        verified, rendered = self.verify(), self.render()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

        self.remove_last_migration(WORKLOAD_ENROLLMENT_HISTORY_MIGRATION, "workloadEnrollmentHistorySQL")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release requires the workload enrollment history migration", result.stderr)

    def test_v51_requires_the_kyverno_credential_provider_overlay(self):
        self.downgrade_to_v51()
        self.assertEqual(self.metadata["version"], 51)
        self.assert_packaged_helm_assets(V51_HELM_ADDITIONS)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v51_packages_the_native_vault_registration_migration_in_order(self):
        self.downgrade_to_v51()
        self.assertEqual(self.metadata["version"], 51)
        migrations = self.metadata["migrations"]
        files = migrations["files"]
        self.assertEqual(migrations["latestVersion"], VAULT_REGISTRATION_MIGRATION[:14])
        self.assertEqual([entry["path"] for entry in files[-2:]],
                         [f"migrations/{name}" for name in
                          (WORKLOAD_ENROLLMENT_HISTORY_MIGRATION, VAULT_REGISTRATION_MIGRATION)])
        source = SCRIPTS.parent / "internal/store/migrations" / VAULT_REGISTRATION_MIGRATION
        self.assertEqual((self.bundle / files[-1]["path"]).read_bytes(), source.read_bytes())
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)

        files[-2], files[-1] = files[-1], files[-2]
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected migration version", result.stderr)

    def test_v52_requires_the_vault_human_projection_migration(self):
        self.downgrade_to_v52()
        migrations = self.metadata["migrations"]
        self.assertEqual(migrations["latestVersion"], VAULT_HUMAN_PROJECTION_MIGRATION[:14])
        self.assertEqual([entry["path"] for entry in migrations["files"][-3:]], [
            f"migrations/{name}" for name in (
                WORKLOAD_ENROLLMENT_HISTORY_MIGRATION, VAULT_REGISTRATION_MIGRATION, VAULT_HUMAN_PROJECTION_MIGRATION,
            )
        ])
        source = SCRIPTS.parent / "internal/store/migrations" / VAULT_HUMAN_PROJECTION_MIGRATION
        self.assertEqual((self.bundle / migrations["files"][-1]["path"]).read_bytes(), source.read_bytes())
        self.assertEqual(self.verify().returncode, 0)

        self.remove_last_migration(VAULT_HUMAN_PROJECTION_MIGRATION, "vaultHumanProjectionSQL")
        self.update_bundle()
        rejected = self.verify()
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("release requires the Vault human projection migration", rejected.stderr)

    def test_v52_pins_the_kaname_chart_and_every_stock_chart(self):
        self.downgrade_to_v52()
        self.assertNotIn(V45_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertEqual(self.metadata["siteAssets"][V52_KANAME_INSTALLATION]["sha256"],
                         "d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541")
        self.assertFalse(set(HELM_INVENTORY["V52_HELM_REMOVALS"]) & self.metadata["siteAssets"].keys())
        base = "deploy/kind-mvp/prerequisites"
        pins = (self.bundle / base / "artifacts.tsv").read_text().splitlines()
        expected = {line.split("\t")[0]: line.split("\t")[3] for line in pins
                    if not line.startswith("#") and line.split("\t")[0].endswith(".tgz")}
        self.assertEqual(len(expected), 7)
        for filename, digest in expected.items():
            name = f"{base}/helm/{filename}"
            with self.subTest(chart=filename):
                self.assertEqual(self.metadata["siteAssets"][name]["sha256"], digest)
                self.assertEqual(hashlib.sha256((self.bundle / name).read_bytes()).hexdigest(), digest)
        for name in ("deploy/iori/templates/_workload-observation.tpl", "deploy/iori/templates/workload-observation.yaml",
                     "deploy/iori/templates/_openbao-agent.tpl", "deploy/iori/templates/_kind-runtime.tpl",
                     "deploy/iori/tests/bao_api.py", f"{base}/kind-kaname.yaml", f"{base}/kaname/templates/bao-agent.yaml",
                     f"{base}/kaname/patches/postgres-mtls.patch", f"{base}/helm/bao-cnpg-profile/templates/profile.yaml",
                     f"{base}/helm/kaname-test-mailbox/values.schema.json",
                     f"{base}/helm/kind-identity/kaname-publication.yaml",
                     "deploy/iori/tests/assignment_controller.py", "deploy/iori/tests/workload_observation.py",
                     f"{base}/helm/bao-agent-keys/templates/initializer.yaml", f"{base}/openbao-kind.yaml",
                     f"{base}/helm/bao-certificates/templates/certificates.yaml",
                     f"{base}/helm/kind-certificates/files/inventory.yaml", f"{base}/helm/jetstack.gpg",
                     f"{base}/helm/cert-manager-v1.21.3.tgz.prov"):
            self.assertIn(name, self.metadata["siteAssets"])
        self.assertEqual(self.verify().returncode, 0)

    def test_v52_rejects_a_different_kubelet_carrier_even_with_rehashed_assets(self):
        self.downgrade_to_v52()
        path = HELM_INVENTORY["KIND_KUBELET_CONFIG"]
        file = self.bundle / path
        config = json.loads(file.read_bytes())
        provider, = config["providers"]
        self.assertEqual(provider["args"][-1], "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@" +
                         self.metadata["components"][LAUNCH_INIT]["digest"])
        self.assertEqual(provider["tokenAttributes"], {
            "cacheType": "Token", "requireServiceAccount": True,
            "serviceAccountTokenAudience": "https://zot.prt-zot.svc.cluster.local:5000/runtime",
        })
        provider["args"][-1] = provider["args"][-1].split("@")[0] + "@sha256:" + "e" * 64
        file.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")))
        self.metadata["siteAssets"][path]["sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("kubelet must use the exact release carrier", result.stderr)

    def test_v52_kind_release_excludes_hosted_signature_services(self):
        self.downgrade_to_v52()
        self.assert_packaged_helm_assets(V50_HELM_ADDITIONS + V51_HELM_ADDITIONS + V52_HELM_ADDITIONS)
        prerequisites = "deploy/kind-mvp/prerequisites/"
        service_assets = re.compile(r"(?:^|[/._-])(?:rekor|tuf|private-sigstore)(?:$|[/._-])", re.IGNORECASE)
        for path in self.metadata["siteAssets"]:
            if path.startswith(prerequisites):
                self.assertNotRegex(path, service_assets)

        pins = (self.bundle / prerequisites / "artifacts.tsv").read_text()
        entries = [line.split("\t") for line in pins.splitlines() if not line.startswith("#")]
        self.assertTrue(entries)
        for entry in entries:
            self.assertEqual(len(entry), 4)
            filename, _, url, _ = entry
            self.assertNotRegex(filename, service_assets)
            self.assertNotRegex(url, service_assets)

    def test_v52_rejects_tampered_openbao_jwt_test_and_unlisted_cache(self):
        self.downgrade_to_v52()
        jwt_root = "deploy/kind-mvp/prerequisites/helm/openbao-jwt-bootstrap"
        name = f"{jwt_root}/tests/render.py"
        asset = self.bundle / name
        original = asset.read_bytes()
        self.assertEqual(self.metadata["siteAssets"][name], {
            "path": name, "sha256": hashlib.sha256(original).hexdigest(),
        })
        asset.write_bytes(original + b"\n# changed test\n")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"release evidence does not match bundle: {name}", result.stderr)

        asset.write_bytes(original)
        extra = self.bundle / jwt_root / "tests/__pycache__/render.cpython-314.pyc"
        extra.parent.mkdir()
        extra.write_bytes(b"unlisted bytecode")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release site asset inventory", result.stderr)

    def test_v54_accepts_the_previous_signing_only_chart(self):
        self.downgrade_to_v54()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_v55_accepts_the_previous_totp_chart(self):
        self.downgrade_to_v55()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_v73_migration_matches_the_kaname_runtime_and_provenance(self):
        self.assert_kaname_migration(V73_KANAME_INSTALLATION, b"20261217140000", KANAME_BASE_MIGRATIONS)

    def test_v73_namespace_charts_are_pinned_and_every_documented_path_exists(self):
        self.assertEqual(self.metadata["version"], 73)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][73]
        self.assertEqual(len(charts), 11)
        for name, digest in charts.items():
            self.assertEqual(hashlib.sha256((self.bundle / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(self.metadata["siteAssets"][name], {"path": name, "sha256": digest})
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            self.assertEqual(archive.extractfile("iori-kaname/templates/auth-edge.yaml").read(),
                             v74_inputs()[KANAME_PLATFORM_ROOT + "templates/auth-edge.yaml"])
            self.assertEqual(archive.extractfile("iori-kaname/values.yaml").read(),
                             v74_source_bytes(KANAME_PLATFORM_ROOT + "values.yaml"))
            with archive.extractfile("iori-kaname/files/authority/iori.iam.yaml") as packaged:
                self.assertEqual(packaged.read(), v74_source_bytes("deploy/kaname/iori.iam.yaml"))
        chart = self.bundle / HELM_INVENTORY["UNIFIED_IORI_CHART"]
        with tarfile.open(chart, "r:gz") as archive:
            with archive.extractfile("iori/templates/assignment-controller.yaml") as packaged:
                self.assertEqual(packaged.read(), v74_inputs()[ASSIGNMENT_CONTROLLER_TEMPLATE])
        chart = self.bundle / HELM_INVENTORY["UNIFIED_OPENBAO_CHART"]
        with tarfile.open(chart, "r:gz") as archive:
            with archive.extractfile("iori-openbao/values.yaml") as packaged:
                self.assertEqual(packaged.read(), v74_source_bytes("deploy/platform/openbao/values.yaml"))
            for name in ("database-issuance-guard.yaml", "database-rbac-guard.yaml", "database-enrollment-guard.yaml"):
                member = f"iori-openbao/templates/{name}"
                # These three guards are shared by v73 and v74. The current
                # controller policy has a different set of permitted writers.
                source = "deploy/platform/openbao/templates/" + name
                with archive.extractfile(member) as packaged:
                    self.assertEqual(packaged.read(), v74_source_bytes(source))
        providers = self.bundle / "deploy/kind-mvp/prerequisites"
        entries = [line.split("\t") for line in (providers / "artifacts.tsv").read_text().splitlines()
                   if not line.startswith("#") and line.split("\t")[0].endswith(".tgz")]
        self.assertEqual(len({name for name, *_ in entries}), 8)
        self.assertEqual(len(entries), 8)
        for name, _, _, expected in entries:
            archive = providers / "helm" / name
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), expected)
            self.assertEqual(self.metadata["siteAssets"][archive.relative_to(self.bundle).as_posix()]["sha256"],
                             expected)
        path = self.bundle / HELM_INVENTORY["KIND_RUNBOOK"]
        book = path.read_text(encoding="utf-8")
        self.assertEqual(book.count("helm install --create-namespace --wait "), 11)
        self.assertIn("kindApplication.sourceRevision=" + REVISION, book)
        self.assertNotIn("--post-renderer", book)
        for variable, image in HELM_INVENTORY["KIND_IMAGES"].items():
            digest = self.metadata["components"][image]["digest"]
            if image == "iori-launch-init":
                self.assertEqual(book.count(f"| `IORI_CARRIER_DIGEST` | `{digest}` |"), 1)
                self.assertNotIn("IORI_CARRIER_IMAGE", book)
                self.assertEqual(book.count('carrierDigest="$IORI_CARRIER_DIGEST"'), 2)
            else:
                self.assertEqual(book.count(f"| `{variable}` | `iori/{image}@{digest}` |"), 1)
        self.assert_installation_links(path, self.bundle / "deploy/iori/README.md",
                                       *sorted((providers / "helm").glob("*/README.md")),
                                       providers / "kaname/README.md")

    def test_v72_and_v73_require_their_own_openbao_chart_and_kind_values(self):
        current = {path: (self.bundle / path).read_bytes() for path in V72_OPENBAO_FIXTURES}
        previous = {path: fixture.read_bytes() for path, fixture in V72_OPENBAO_FIXTURES.items()}
        errors = {
            PLATFORM_OPENBAO_CHART: "unexpected namespace chart digest",
            OPENBAO_KIND_VALUES: "unexpected Kind build registry input digest",
        }
        for version, expected, other in ((73, current, previous), (72, previous, current)):
            if version == 72:
                self.downgrade_to_v72()
            for path, data in expected.items():
                self.replace_site_asset(path, data)
            self.update_bundle()
            with self.subTest(version=version):
                verified = self.verify()
                self.assertEqual(verified.returncode, 0, verified.stderr)
                rendered = self.render()
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
            for path, data in other.items():
                with self.subTest(version=version, mixed_asset=path):
                    self.replace_site_asset(path, data)
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{errors[path]}: {path}", result.stderr)
                    self.replace_site_asset(path, expected[path])

    @unittest.skipUnless(shutil.which("helm"), "offline OpenBao manifest checks require Helm")
    def test_v73_renders_separate_retained_openbao_audit_storage_from_both_inputs(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("offline OpenBao manifest checks require PyYAML")

        vendor = "openbao-0.30.8.tgz"
        parent = self.root / "iori-openbao"
        (parent / "charts").mkdir(parents=True)
        (parent / "templates").mkdir()
        with tarfile.open(self.bundle / PLATFORM_OPENBAO_CHART, "r:gz") as archive:
            # These members render the vendor StatefulSet and validate its storage completely offline.
            for name in ("Chart.yaml", "values.yaml", "templates/installation.yaml", f"charts/{vendor}"):
                (parent / name).write_bytes(archive.extractfile(f"iori-openbao/{name}").read())
        kind = (self.bundle / OPENBAO_KIND_VALUES).parent
        image = "registry.example/iori-adapter@sha256:" + "a" * 64
        profiles = {
            "namespace chart": (parent, "--set-string", f"openbao.ioriAdapterImage={image}"),
            "Kind values": (kind / "helm" / vendor, "-f", kind / "openbao.yaml",
                            "-f", kind / "openbao-kind.yaml", "--set-string", f"ioriAdapterImage={image}"),
        }
        for profile, args in profiles.items():
            with self.subTest(profile=profile):
                result = subprocess.run([
                    "helm", "template", "openbao", *args, "--namespace", "prt-openbao",
                    "--kube-version", "1.37.0", "--dry-run=client", "--kubeconfig", "/dev/null",
                ], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                resources = {(doc["kind"], doc["metadata"]["name"]): doc
                             for doc in yaml.safe_load_all(result.stdout) if doc}
                stateful = resources["StatefulSet", "openbao"]["spec"]
                self.assertEqual(stateful["persistentVolumeClaimRetentionPolicy"],
                                 {"whenDeleted": "Retain", "whenScaled": "Retain"})
                claims = {claim["metadata"]["name"]: claim["spec"] for claim in stateful["volumeClaimTemplates"]}
                self.assertEqual(set(claims), {"audit", "data"})
                self.assertEqual(claims["audit"], {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "2Gi"}},
                    "storageClassName": "standard",
                })
                pod = stateful["template"]["spec"]
                mounts = {container["name"]: {entry["name"]: entry for entry in container["volumeMounts"]}
                          for group in ("initContainers", "containers") for container in pod[group]}
                self.assertEqual({name for name, entries in mounts.items() if "data" in entries}, {"openbao"})
                self.assertEqual({name for name, entries in mounts.items() if "audit" in entries},
                                 {"openbao", "install-openbao-hook"})
                self.assertEqual(mounts["openbao"]["data"]["mountPath"], "/bao/data")
                for name in ("openbao", "install-openbao-hook"):
                    self.assertEqual(mounts[name]["audit"]["mountPath"], "/bao/audit")
                self.assertEqual(mounts["install-openbao-hook"]["no-api-token"], {
                    "name": "no-api-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
                    "readOnly": True,
                })
                self.assertIn({"name": "no-api-token", "emptyDir": {}}, pod["volumes"])
                config, = resources["ConfigMap", "openbao-config"]["data"].values()
                self.assertIn('path = "/bao/data/storage"', config)
                self.assertEqual(re.findall(r"^\s*file_path\s*=\s*(.+)$", config, re.MULTILINE),
                                 ['"/bao/audit/private/events.jsonl"'])

    def test_v72_database_workload_template_matches_the_pinned_parent_chart(self):
        self.downgrade_to_v72()
        path = DATABASE_WORKLOAD_TEMPLATE
        raw = (self.bundle / path).read_bytes()
        self.assertEqual(raw, v74_inputs()[path])
        with tarfile.open(self.bundle / PLATFORM_IORI_CHART, "r:gz") as archive:
            self.assertEqual(raw, archive.extractfile(path.removeprefix("deploy/")).read())
        self.replace_site_asset(path, raw + b"\n")
        self.update_bundle()
        self.assertIn(f"unexpected Kind build registry input digest: {path}", self.verify().stderr)

    def test_v72_pins_managed_observation_sources_and_packages_their_resources(self):
        self.downgrade_to_v72()
        inventory = HELM_INVENTORY["KIND_PKI_INVENTORY"]
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][72]
        for path in (*V70_OBSERVABILITY_TEMPLATES, inventory):
            data = (self.bundle / path).read_bytes()
            self.assertEqual(data, v74_source_bytes(path))
            self.assertEqual(registry[path], hashlib.sha256(data).hexdigest())
            self.assertEqual(self.metadata["siteAssets"][path], {"path": path, "sha256": registry[path]})
        observation_sources = {
            "files/platform/inventory.yaml": inventory,
            **{f"templates/{Path(path).name}": path for path in V70_OBSERVABILITY_TEMPLATES},
            **{name: f"deploy/platform/observability/{name}" for name in (
                "templates/managed-registry.yaml", "templates/managed-vector-config.yaml",
                "templates/managed-vector.yaml", "values.yaml", "values.schema.json",
            )},
        }
        with tarfile.open(self.bundle / PLATFORM_OBSERVABILITY_CHART, "r:gz") as archive:
            for member, path in observation_sources.items():
                with self.subTest(path=path):
                    expected = v74_source_bytes(path)
                    self.assertEqual(archive.extractfile(f"iori-observability/{member}").read(), expected)
        with tarfile.open(self.bundle / PLATFORM_IORI_CHART, "r:gz") as archive:
            name = "files/kind/api.yaml"
            self.assertEqual(archive.extractfile(f"iori/{name}").read(), v74_source_bytes("deploy/iori/" + name))

    def test_v72_pins_the_database_order_sql_from_its_canonical_sources(self):
        self.downgrade_to_v72()
        chart = self.bundle / HELM_INVENTORY["UNIFIED_IORI_CHART"]
        pins = {
            **HELM_INVENTORY["DATABASE_ORDER_SCOPE_SQL_SHA256"][72],
            **HELM_INVENTORY["V63_DATABASE_ORDER_WAL_SQL_SHA256"],
        }
        with tarfile.open(chart, mode="r:gz") as archive:
            for name, digest in pins.items():
                member = f"iori/files/kind/sql/database-order/{name}"
                with self.subTest(name=name), archive.extractfile(member) as packaged:
                    path = f"internal/dborderowner/{name}"
                    source = v74_source_bytes(path)
                    self.assertEqual(hashlib.sha256(source).hexdigest(), digest)
                    self.assertEqual(packaged.read(), source)
                    if name in HELM_INVENTORY["V63_DATABASE_ORDER_WAL_SQL_SHA256"]:
                        self.assertEqual((self.bundle / path).read_bytes(), source)
                        self.assertEqual(self.metadata["siteAssets"][path], {"path": path, "sha256": digest})

            path = HELM_INVENTORY["OPENBAO_BINDING_LEASE_SQL"]
            digest = HELM_INVENTORY["OPENBAO_BINDING_LEASE_SQL_SHA256"][72]
            source = (SCRIPTS.parent / path).read_bytes()
            member = f"iori/files/kind/sql/database-order/{Path(path).name}"
            with archive.extractfile(member) as packaged:
                self.assertEqual(packaged.read(), source)
            self.assertEqual(hashlib.sha256(source).hexdigest(), digest)
            self.assertEqual((self.bundle / path).read_bytes(), source)
            self.assertEqual(self.metadata["siteAssets"][path], {"path": path, "sha256": digest})

        verify = HELM_INVENTORY["verify_database_order_sql"]
        verify(self.bundle, 72)
        verify(self.bundle, 67)
        with self.assertRaisesRegex(ValueError, r"unexpected database order bootstrap SQL digest: .*/scope_provider\.sql"):
            verify(self.bundle, 66)

    def test_v72_rejects_the_rechecksummed_openbao_binding_lease_sql_source(self):
        self.downgrade_to_v72()
        path = HELM_INVENTORY["OPENBAO_BINDING_LEASE_SQL"]
        self.replace_site_asset(path, (self.bundle / path).read_bytes() + b"\n")
        self.update_bundle()
        self.assertIn(f"unexpected OpenBao binding lease SQL source digest: {path}", self.verify().stderr)

    def test_v63_rejects_rechecksummed_database_order_wal_sources(self):
        for filename in ("schema.sql", "effects.sql"):
            with self.subTest(filename=filename):
                path = f"internal/dborderowner/{filename}"
                original = (self.bundle / path).read_bytes()
                self.replace_site_asset(path, original + b"\n")
                self.update_bundle()
                self.assertIn(f"unexpected database order WAL SQL source digest: {path}", self.verify().stderr)
                self.replace_site_asset(path, original)

    def test_v63_rejects_a_rechecksummed_database_order_scope_provider_migration(self):
        self.downgrade_to_v71()
        migration = self.metadata["migrations"]["files"][-1]
        self.assertEqual(migration["version"], "20261219010000")
        self.assertEqual(migration["path"], f"migrations/{DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION}")
        path = self.bundle / migration["path"]
        original = path.read_bytes()
        changed = original + b"\n"
        path.write_bytes(changed)
        migration["sha256"] = hashlib.sha256(changed).hexdigest()
        self.update_bundle()
        self.assertIn("unexpected database order scope provider migration digest", self.verify().stderr)
        path.write_bytes(original)
        migration["sha256"] = hashlib.sha256(original).hexdigest()
        self.remove_last_migration(DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION, "databaseOrderScopeProviderSQL")
        self.update_bundle()
        self.assertIn("release requires the database order scope provider as the latest embedded migration",
                      self.verify().stderr)

    def test_v72_requires_both_final_migrations_in_order_with_their_pins(self):
        self.downgrade_to_v72()
        migrations = self.metadata["migrations"]
        final = migrations["files"][-2:]
        self.assertEqual([entry["path"] for entry in final], [
            f"migrations/{DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION}",
            f"migrations/{RESERVATION_RECOVERY_MIGRATION}",
        ])
        self.assertEqual(migrations["latestVersion"], "20261220010000")
        for entry, description in zip(final, ("database order scope provider", "reservation recovery"), strict=True):
            with self.subTest(migration=entry["path"]):
                path = self.bundle / entry["path"]
                original = path.read_bytes()
                changed = original + b"\n"
                path.write_bytes(changed)
                entry["sha256"] = hashlib.sha256(changed).hexdigest()
                self.update_bundle()
                self.assertIn(f"unexpected {description} migration digest", self.verify().stderr)
                path.write_bytes(original)
                entry["sha256"] = hashlib.sha256(original).hexdigest()

        migrations["files"][-2:] = reversed(final)
        self.update_bundle()
        self.assertIn("unexpected migration version", self.verify().stderr)
        migrations["files"][-2:] = final
        self.remove_last_migration(RESERVATION_RECOVERY_MIGRATION, "reservationRecoverySQL")
        self.update_bundle()
        self.assertIn("followed by reservation recovery as the final embedded migrations", self.verify().stderr)

    def test_v71_remains_verifiable_with_its_original_migration_tail_and_chart_pins(self):
        self.metadata["version"] = 71
        self.update_bundle()
        self.assertIn("as the latest embedded migration", self.verify().stderr)
        self.metadata["version"] = 73
        self.downgrade_to_v71()
        migrations = self.metadata["migrations"]
        self.assertEqual(migrations["latestVersion"], "20261219010000")
        self.assertFalse((self.bundle / "migrations" / RESERVATION_RECOVERY_MIGRATION).exists())
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v63_rejects_an_unlisted_migration_file(self):
        (self.bundle / "migrations/20261219020000_unlisted.sql").write_text("SELECT 1;\n", encoding="ascii")
        self.update_bundle()
        self.assertIn("unexpected release migration inventory", self.verify().stderr)

    def test_v63_verifier_rejects_missing_packaged_runbook_links(self):
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        original = (self.bundle / name).read_bytes()
        for link, reason in (
            ("../product/production/kaname-adapter.md", "target"),
            ("#unknown-heading", "heading"),
            ("cli.md#unknown-heading", "heading"),
            ("../../../outside.md", "target"),
        ):
            with self.subTest(link=link):
                self.replace_site_asset(name, original.replace(
                    b"<!-- package:end -->", f"[test]({link})\n\n<!-- package:end -->".encode()))
                self.update_bundle()
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"missing packaged Kind instruction {reason}", result.stderr)

    def test_v72_rechecksummed_chart_plan_or_kyverno_helper_is_rejected(self):
        self.downgrade_to_v72()
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][72]
        for name, expected in [
            *((path, "unexpected namespace chart digest") for path in charts),
            ("deploy/platform/installations.json", "unexpected namespace installation plan"),
            ("deploy/platform/kyverno/registry-helper.yaml", "unexpected Kyverno registry helper values"),
            ("deploy/kind-mvp/prerequisites/kind-openbao.yaml", "unexpected Kind build registry input digest"),
        ]:
            with self.subTest(path=name):
                original = (self.bundle / name).read_bytes()
                self.replace_site_asset(name, original + b"\n")
                self.update_bundle()
                self.assertIn(expected, self.verify().stderr)
                self.replace_site_asset(name, original)

    def test_v71_rejects_the_rechecksummed_v70_namespace_charts(self):
        self.downgrade_to_v71()
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        for path, digest in charts[71].items():
            if digest == charts[70][path]:
                continue
            with self.subTest(path=path):
                original = (self.bundle / path).read_bytes()
                self.replace_site_asset(path, self.v70_namespace_chart(path))
                self.update_bundle()
                self.assertIn(f"unexpected namespace chart digest: {path}", self.verify().stderr)
                self.replace_site_asset(path, original)

    def test_v71_rejects_rechecksummed_v70_observation_inputs(self):
        self.downgrade_to_v71()
        previous = self.v70_observability_templates()
        previous[HELM_INVENTORY["KIND_PKI_INVENTORY"]] = V70_PKI_INVENTORY.read_bytes()
        for path, data in previous.items():
            with self.subTest(path=path):
                original = (self.bundle / path).read_bytes()
                self.replace_site_asset(path, data)
                self.update_bundle()
                self.assertIn(f"unexpected Kind build registry input digest: {path}", self.verify().stderr)
                self.replace_site_asset(path, original)

    def test_v70_rejects_the_archived_package_versions(self):
        self.downgrade_to_v70()
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        for archived_version in range(69, 59, -1):
            if archived_version == 68:
                self.restore_pre_audit_kind()
            with self.subTest(version=archived_version):
                chart = next(path for path, pin in charts[archived_version].items() if charts[70][path] != pin)
                self.metadata["version"] = archived_version
                self.update_bundle()
                self.assertIn(f"unexpected namespace chart digest: {chart}", self.verify().stderr)

    def test_v72_rejects_a_broader_audit_policy_even_when_rechecksummed(self):
        self.downgrade_to_v72()
        path = HELM_INVENTORY["KIND_CNPG_AUDIT_POLICY"]
        data = (self.bundle / path).read_bytes()
        self.assertIn(b'["prt-cnpg"]', data)
        self.replace_site_asset(path, data.replace(b'["prt-cnpg"]', b'[]'))
        self.update_bundle()
        self.assertIn(f"unexpected Kind build registry input digest: {path}", self.verify().stderr)

    def test_v72_rejects_the_archived_kind_profile(self):
        self.downgrade_to_v72()
        path = "deploy/kind-mvp/prerequisites/kind-openbao.yaml"
        self.replace_site_asset(path, (SCRIPTS / "testdata/kind-v59-openbao.yaml").read_bytes())
        self.update_bundle()
        self.assertIn(f"unexpected Kind build registry input digest: {path}", self.verify().stderr)

    def test_v70_rejects_the_pre_gateway_recipient_iori_chart(self):
        self.downgrade_to_v70()
        path = HELM_INVENTORY["UNIFIED_IORI_CHART"]
        self.replace_site_asset(path, V67_PLATFORM_IORI.read_bytes())
        self.update_bundle()
        self.assertIn(f"unexpected namespace chart digest: {path}", self.verify().stderr)

    def test_v70_rejects_the_rechecksummed_v71_kaname_parent_chart(self):
        v71 = self.v71_namespace_chart(PLATFORM_KANAME_CHART)
        self.downgrade_to_v70()
        self.replace_site_asset(PLATFORM_KANAME_CHART, v71)
        self.update_bundle()
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}", self.verify().stderr)

    def test_v70_rejects_the_v69_kaname_parent_chart(self):
        self.downgrade_to_v70()
        self.replace_site_asset(PLATFORM_KANAME_CHART, V69_PLATFORM_KANAME.read_bytes())
        self.update_bundle()
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}", self.verify().stderr)

    def test_v70_rejects_the_v68_kaname_parent_chart(self):
        self.downgrade_to_v70()
        self.replace_site_asset(PLATFORM_KANAME_CHART, V68_PLATFORM_KANAME.read_bytes())
        self.update_bundle()
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}", self.verify().stderr)

    def test_v70_rejects_the_v67_kaname_parent_chart(self):
        self.downgrade_to_v70()
        self.replace_site_asset(PLATFORM_KANAME_CHART, V67_PLATFORM_KANAME.read_bytes())
        self.update_bundle()
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}", self.verify().stderr)

    def test_v70_kaname_parent_updates_only_the_auth_edge_template(self):
        v70_chart = self.v70_namespace_chart(PLATFORM_KANAME_CHART)
        with (tarfile.open(V69_PLATFORM_KANAME, "r:gz") as archived,
              tarfile.open(fileobj=io.BytesIO(v70_chart), mode="r:gz") as current):
            names = archived.getnames()
            self.assertEqual(current.getnames(), names)
            changed = [name for name in names if archived.extractfile(name).read() != current.extractfile(name).read()]
        self.assertEqual(changed, ["iori-kaname/templates/auth-edge.yaml"])

    def test_v70_archive_opens_with_its_pinned_platform_charts(self):
        self.downgrade_to_v70()
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"][70]
        self.assert_archive_opens_with_pinned_platform_charts(
            {name: self.v70_namespace_chart(name) for name in charts})

    def test_v69_archive_opens_with_its_pinned_kaname_parent_chart(self):
        self.downgrade_to_v69()
        self.assert_archive_opens_with_pinned_platform_charts({PLATFORM_KANAME_CHART: V69_PLATFORM_KANAME.read_bytes()})

    def test_v67_archive_opens_with_its_pinned_kaname_parent_chart(self):
        self.downgrade_to_v67()
        self.assert_archive_opens_with_pinned_platform_charts({PLATFORM_KANAME_CHART: V67_PLATFORM_KANAME.read_bytes()})

    def assert_archive_opens_with_pinned_platform_charts(self, expected_charts):
        archive = self.root / f"release-v{self.metadata['version']}.tar.gz"
        with tarfile.open(archive, "w:gz") as packaged:
            for path in sorted(self.bundle.iterdir()):
                packaged.add(path, arcname=path.name)
        args = argparse.Namespace(
            archive=archive, destination=self.root / "installed", revision=REVISION,
            archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        )
        opener = runpy.run_path(str(SCRIPTS / "open-release-archive.py"))["open_bundle"]

        def verify(open_args, bundle):
            verified = self.run_script("verify-release-components.py", bundle, "--revision", open_args.revision)
            self.assertEqual(verified.returncode, 0, verified.stderr)

        with patch.dict(opener.__globals__, {"verify_signature": verify}):
            self.assertEqual(opener(args), args.destination)
        for name, data in expected_charts.items():
            self.assertEqual((args.destination / name).read_bytes(), data, name)
        self.release = args.destination / "release.json"
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v63_rejects_missing_or_misdirected_service_checks(self):
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        book = (self.bundle / name).read_bytes()
        for prefix in (b"helm test ", b'python3 -IB "$IORI_PACKAGE/deploy/platform/tests/'):
            line, = (line for line in book.splitlines(keepends=True) if line.startswith(prefix))
            for replacement in (b"", line + line, line.replace(b"kind-iori-rollout", b"kind-other")):
                with self.subTest(prefix=prefix, replacement=replacement):
                    self.replace_site_asset(name, book.replace(line, replacement, 1))
                    self.update_bundle()
                    self.assertIn("expected OpenBao, Zot and Kyverno checks", self.verify().stderr)

    def test_v63_rejects_rechecksummed_namespace_argument_changes(self):
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        book = (self.bundle / name).read_bytes()
        for old, replacement in (
            (b" -n prt-kaname ", b" -n prt-iori "),
            (b" --no-hooks ", b" "),
            (b" --server-side=false ", b" "),
            (b" -f ../../platform/kyverno/registry-helper.yaml ", b" "),
            (b' --set-string carrierDigest="$IORI_CARRIER_DIGEST"', b' --set-string source.image="$IORI_CARRIER_IMAGE"'),
            (b' kindApplication.carrierDigest="$IORI_CARRIER_DIGEST"', b' kindApplication.carrierDigest="unrelated"'),
        ):
            with self.subTest(old=old):
                changed = book.replace(old, replacement, 1)
                self.assertNotEqual(changed, book)
                self.replace_site_asset(name, changed)
                self.update_bundle()
                self.assertIn("unexpected Kind Helm install plan digest", self.verify().stderr)

    def test_v59_kind_instructions_match_this_release_and_resolve_local_links(self):
        self.downgrade_to_v59()
        # Pair the v59 runbook with the matching guide from 199f0b00. The v60
        # guide links to namespace charts which v59 did not ship.
        guide = (SCRIPTS / "testdata/kind-v59-prerequisites.md").read_bytes()
        self.assertEqual(hashlib.sha256(guide).hexdigest(),
                         "d7d3912a8e22eeff051c25de4c20f7853a679b138f913a3de08876d883fb06d4")
        self.replace_site_asset("deploy/kind-mvp/prerequisites/README.md", guide)
        self.update_bundle()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        path = self.bundle / name
        body = path.read_text(encoding="utf-8")
        self.assertEqual(body.count("helm install --create-namespace --wait "), 44)
        self.assertIn("kindApplication.sourceRevision=" + REVISION, body)
        self.assertNotIn("SHA256SUMS", body)
        self.assertIn("--timeout 15m iori-kyverno helm/kyverno-", body)
        self.assertIn(f" kaname helm/{Path(V59_KANAME_INSTALLATION).name} ", body)
        self.assertEqual(body.count("--set-string certificateProfile=iori-base"), 1)
        self.assertIn("bao-certificates helm/bao-certificates -n prt-iori --set-string certificateProfile=iori-base ", body)
        self.assertTrue((self.bundle / "deploy/kind-mvp/prerequisites/helm/bao-certificates/files/iori-base.yaml").is_file())
        for variable, image in HELM_INVENTORY["KIND_IMAGES"].items():
            digest = self.metadata["components"][image]["digest"]
            self.assertEqual(body.count(f"| `{variable}` | `iori/{image}@{digest}` |"), 1)
        self.assert_installation_links(path)

    def assert_installation_links(self, path, *guides):
        for doc in (path, self.bundle / "deploy/kind-mvp/prerequisites/README.md", *guides):
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                if link.startswith(("https://", "http://")):
                    continue
                target, _, anchor = link.partition("#")
                local = (doc.parent / target).resolve() if target else doc.resolve()
                self.assertTrue(local.is_relative_to(self.bundle) and local.is_file(), link)
                if anchor and local.suffix == ".md":
                    headings = re.findall(r"^#{1,6} (.+)$", local.read_text(encoding="utf-8"), re.MULTILINE)
                    anchors = {re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-") for text in headings}
                    self.assertIn(anchor, anchors, link)

    def test_v59_packages_the_pinned_build_registry_inputs(self):
        self.downgrade_to_v59()
        self.assertEqual(self.metadata["version"], 59)
        self.assert_packaged_helm_assets(HELM_INVENTORY["V59_HELM_ADDITIONS"])
        for name, expected in HELM_INVENTORY["V59_BUILD_REGISTRY_SHA256"].items():
            with self.subTest(name=name):
                self.assertEqual(self.metadata["siteAssets"][name]["sha256"], expected)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_v59_requires_the_managed_https_issuer_immediately_after_public_gateway(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        original = (self.bundle / name).read_bytes()
        public_gateway, = (line for line in original.splitlines(keepends=True)
                           if b" public-gw helm/public-gateway -n prt-envoy " in line)
        issuer = (b"helm install --create-namespace --wait --timeout 5m "
                  b"managed-https-issuer helm/managed-https-issuer -n prt-openbao -f managed-https-issuer.yaml "
                  b'--set-string runtime.image="$IORI_ADAPTER_IMAGE" '
                  b'--set-string runtime.controllerImage="$IORI_CONTROLLER_IMAGE"\n')
        self.assertEqual(original.count(public_gateway + issuer), 1)
        self.replace_site_asset(name, original.replace(public_gateway + issuer, issuer + public_gateway, 1))
        self.update_bundle()
        self.assertIn("unexpected Kind Helm install plan digest", self.verify().stderr)

    def test_v59_rejects_omitting_a_managed_https_issuer_asset(self):
        self.downgrade_to_v59()
        name = f"{MANAGED_HTTPS_ISSUER_CHART}/templates/guard-credentials.yaml"
        del self.metadata["siteAssets"][name]
        (self.bundle / name).unlink()
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v59_rejects_replaced_platform_images_and_overrides(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        original = (self.bundle / name).read_bytes()
        for field in (b"database.image", b"postgresql.image", b"reportsController.image.registry"):
            with self.subTest(field=field):
                marker = field + b"="
                self.assertEqual(original.count(marker), 1)
                self.replace_site_asset(name, original.replace(marker, field + b".other="))
                self.update_bundle()
                self.assertIn("unexpected Kind mirror argument", self.verify().stderr)
        child = b"8f9afdc182f397d757f1c5383be112915ae9a2186f7387acf5bb3fe6d5f7ad3f"
        self.assertEqual(original.count(child), 2)
        # Editing both the documented pin and its release command must still fail.
        self.replace_site_asset(name, original.replace(child, b"0" * 64))
        self.update_bundle()
        self.assertIn("unexpected Kind upstream image mapping", self.verify().stderr)

    def test_v59_checks_kubeadm_and_helm_images_against_the_upstream_index(self):
        self.downgrade_to_v59()
        base = "deploy/kind-mvp/prerequisites"
        for path, old, new, error in (
            ("upstream/kube-controller-manager.manifest.json", b"layers", b"blobs", "upstream manifest"),
            ("upstream/kube-scheduler.oci.json", b"layer.v1", b"layer.v2", "OCI conversion"),
            ("upstream/cert-manager-cainjector.oci.json", b"config", b"changed", "OCI conversion"),
            ("upstream/victoria-logs.manifest.json", b"layers", b"blobs", "upstream manifest"),
            ("upstream/kyverno-tests.manifest.json", b"layers", b"blobs", "upstream manifest"),
            ("node/bootstrap/kubeproxydaemonset+json.json", b"/spec/template", b"/template", "kubeadm override"),
            ("node/bootstrap/corednsdeployment+json.json", b"replace", b"add", "kubeadm override"),
            ("node/bootstrap/etcd+json.json", b"test", b"add", "kubeadm override"),
            ("node/bootstrap/kube-apiserver+json.json", b":30555", b":30556", "kubeadm override"),
        ):
            with self.subTest(path=path):
                name = f"{base}/{path}"
                raw = (self.bundle / name).read_bytes()
                self.assertIn(old, raw)
                self.replace_site_asset(name, raw.replace(old, new, 1))
                self.update_bundle()
                self.assertIn(f"unexpected Kind {error}", self.verify().stderr)
                self.replace_site_asset(name, raw)
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        raw = (self.bundle / name).read_bytes()
        self.replace_site_asset(name, raw.replace(b"/kube-apiserver:v1.37.0@", b"/kube-apiserver:v1.37.1@"))
        self.update_bundle()
        self.assertIn("unexpected Kind upstream image mapping", self.verify().stderr)

    def test_v59_requires_the_consumer_chart_overrides_in_order(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        raw = (self.bundle / name).read_bytes()
        for old, new in (
            (b" -f cert-manager-kind.yaml", b""),
            (b" -f cert-manager-kind.yaml", b" -f cert-manager-kind.yaml -f cert-manager.yaml"),
            (b" -f openbao.yaml -f openbao-kind.yaml", b" -f openbao-kind.yaml -f openbao.yaml"),
            (b" -f observability.yaml", b" -f values.yaml"),
            (b" -f managed-https-issuer.yaml", b""),
        ):
            with self.subTest(old=old, new=new):
                self.assertIn(old, raw)
                self.replace_site_asset(name, raw.replace(old, new, 1))
                self.update_bundle()
                self.assertIn("unexpected Kind values", self.verify().stderr)

    def test_v59_rejects_rechecksummed_helm_argument_changes(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        original = (self.bundle / name).read_bytes()
        for release, old, replacement in (
            (b"cnpg", b"", b" --set-string image.repository=registry.invalid/cnpg"),
            (b"iori-victoria-operator", b"", b" --set-string=image.repository=registry.invalid/operator"),
            (b"iori-observability", b"", b" --set=kindBuildRegistry=false"),
            (b"iori-kyverno", b"", b" --set-string=test.image.registry=registry.invalid"),
            (b"cert-manager", b"", b" --values=unexpected.yaml"),
            (b"application-publisher", b"", b" -f unexpected.yaml"),
            (b"kaname", b"", b" --set-file=publication.manifests.extra=unexpected.yaml"),
            (b"envoy", b" --no-hooks", b""),
            (b"iori", b" --skip-crds", b""),
            (b"managed-https-issuer", b'runtime.image="$IORI_ADAPTER_IMAGE"',
             b'runtime.image="$IORI_CONTROLLER_IMAGE"'),
            (b"managed-https-issuer", b' --set-string runtime.controllerImage="$IORI_CONTROLLER_IMAGE"', b""),
        ):
            with self.subTest(release=release, old=old, replacement=replacement):
                command, = (line for line in original.splitlines()
                            if line.startswith(b"helm install ") and line.split()[6] == release)
                if old:
                    self.assertIn(old, command)
                    changed = command.replace(old, replacement, 1)
                else:
                    changed = command + replacement
                self.replace_site_asset(name, original.replace(command, changed, 1))
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("unexpected Kind Helm install plan digest", result.stderr)

    def test_v59_rejects_rechecksummed_fixed_installation_image_changes(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        original = (self.bundle / name).read_bytes()
        for variable in (b"IORI_ENVOY_GATEWAY_IMAGE", b"IORI_PUBLISHER_TOOLING_IMAGE", b"KANAME_IMAGE"):
            with self.subTest(variable=variable):
                prefix = b"| `" + variable + b"` | "
                row, = (line for line in original.splitlines() if line.startswith(prefix))
                changed = re.sub(rb"sha256:[a-f0-9]{64}", b"sha256:" + b"0" * 64, row)
                self.assertNotEqual(changed, row)
                self.replace_site_asset(name, original.replace(row, changed, 1))
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("unexpected Kind Helm install plan digest", result.stderr)

    def test_v59_rejects_rechecksummed_build_registry_input_replacements(self):
        self.downgrade_to_v59()
        for name, old, replacement in (
            ("deploy/kind-mvp/prerequisites/upstream/etcd.index.json", b"amd64", b"other"),
            ("deploy/kind-mvp/prerequisites/upstream/zot-registry.manifest.json", b"layers", b"blobs"),
            ("deploy/kind-mvp/prerequisites/cert-manager-kind.yaml", b"30555", b"30554"),
            ("deploy/kind-mvp/prerequisites/openbao-kind.yaml", b"30555", b"30554"),
            ("deploy/kind-mvp/prerequisites/observability.yaml", b"true", b"false"),
            ("deploy/observability/templates/backends.yaml", b"30555", b"30554"),
            ("deploy/kind-mvp/prerequisites/kind-openbao.yaml", b"iori-registry/bootstrap", b"iori-registry/unpinned"),
            ("deploy/kind-mvp/prerequisites/upstream/cnpg-kaname-postgresql.json", b"amd64", b"other"),
            ("deploy/kind-mvp/prerequisites/kyverno-zot-workload-identity.yaml", b"iori/upstream", b"other/upstream"),
            (HELM_INVENTORY["KIND_BUILD_REGISTRY"], b"172.18.0.1", b"0.0.0.0"),
            (HELM_INVENTORY["KIND_BUILD_REGISTRY"], b"hostPort: 30555", b"hostPort: 30556"),
            (HELM_INVENTORY["KIND_MANAGED_HTTPS_ISSUER"], b"30555", b"30556"),
            ("deploy/kind-mvp/prerequisites/release-zot.yaml", b"nodePort: 30555", b"nodePort: 30556"),
            ("deploy/kind-mvp/prerequisites/helm/release-authority/templates/authority.yaml",
             b"$.Values.registryAddress", b' "172.18.0.2"'),
        ):
            with self.subTest(name=name, old=old):
                data = (self.bundle / name).read_bytes()
                self.assertIn(old, data)
                self.replace_site_asset(name, data.replace(old, replacement, 1))
                self.update_bundle()
                self.assertIn(f"unexpected Kind build registry input digest: {name}", self.verify().stderr)
                self.replace_site_asset(name, data)

    def test_v58_remains_verifiable_without_the_v59_assets(self):
        self.downgrade_to_v58()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v58_packages_hook_charts_and_uses_them_for_installation(self):
        self.downgrade_to_v58()
        self.assertEqual(self.metadata["version"], 58)
        self.assert_packaged_helm_assets(HELM_INVENTORY["V58_HELM_ADDITIONS"])
        book = (self.bundle / HELM_INVENTORY["KIND_RUNBOOK"]).read_text()
        self.assertEqual(book.count("helm install --create-namespace --wait "), 43)
        self.assertNotIn(" managed-https-issuer helm/managed-https-issuer ", book)
        for path, expected in HELM_INVENTORY["KIND_HOOK_CHARTS"].items():
            self.assertEqual(hashlib.sha256((self.bundle / path).read_bytes()).hexdigest(), expected)
            if "/acceptance/" in path:
                self.assertIn(" helm/acceptance/" + Path(path).name + " ", book)

    def test_v58_rejects_rechecksummed_test_hook_replacement(self):
        chart = next(name for name in HELM_INVENTORY["KIND_HOOK_CHARTS"] if "/acceptance/" in name)
        self.replace_site_asset(chart, (self.bundle / chart.replace("/acceptance/", "/")).read_bytes())
        self.update_bundle()
        self.assertIn("unexpected Kind chart digest", self.verify().stderr)

    def test_v73_requires_one_combined_acceptance_for_all_seven_scenarios(self):
        self.assertEqual(self.metadata["version"], 73)
        source = (self.bundle / "deploy/iori/tests/accept_openbao_kind.py").read_text(encoding="utf-8")
        scenarios, = (statement.value for statement in ast.parse(source).body
                      if isinstance(statement, ast.Assign) and any(isinstance(target, ast.Name)
                          and target.id == "ACCEPTANCE_SCENARIOS" for target in statement.targets))
        self.assertEqual(ast.literal_eval(scenarios), ("worker", "web", "promote", "catalog", "account-replay", "web-update", "revocation"))
        self.assert_combined_acceptance()

    def test_v59_requires_one_combined_acceptance_for_all_scenarios(self):
        self.downgrade_to_v59()
        self.assert_combined_acceptance()

    def assert_combined_acceptance(self):
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        book = (self.bundle / name).read_bytes()
        entry = (b'python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" '
                 b'--context kind-iori-rollout --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY"')
        complete = entry + b" --scenario all\n"
        self.assertEqual([line for line in book.splitlines(keepends=True) if line.startswith(entry)], [complete])
        for replacement in (
            b"", entry + b" --scenario web\n", complete + b"  " + entry + b" --scenario account-replay\n",
            complete.replace(b"kind-iori-rollout", b"kind-wrong"),
        ):
            with self.subTest(replacement=replacement):
                self.replace_site_asset(name, book.replace(complete, replacement, 1))
                self.update_bundle()
                self.assertIn("installed Kind context", self.verify().stderr)

    def test_v58_rejects_mismatched_kind_context_or_duplicate_scenario(self):
        self.downgrade_to_v58()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        book = (self.bundle / name).read_bytes()
        for old, wrong in ((b"--name iori-", b"--name other-"), (b"--context kind-", b"--context kind-other-"),
                           (b"--scenario catalog", b"--scenario web")):
            with self.subTest(old=old):
                self.assertIn(old, book)
                self.replace_site_asset(name, book.replace(old, wrong, 1))
                self.update_bundle()
                self.assertIn("installed Kind context", self.verify().stderr)

    def test_v58_rejects_install_of_the_untested_chart(self):
        self.downgrade_to_v59()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        self.replace_site_asset(name, (self.bundle / name).read_bytes().replace(b" helm/acceptance/zot-", b" helm/zot-"))
        self.update_bundle()
        self.assertIn("pinned zot acceptance chart", self.verify().stderr)

    def test_v57_packages_the_new_chart_builder_and_patch(self):
        self.downgrade_to_v59()
        self.assertEqual(self.metadata["version"], 59)
        self.assertNotIn(V56_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertFalse((self.bundle / V56_KANAME_INSTALLATION).exists())
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assert_packaged_helm_assets((
            V59_KANAME_INSTALLATION, KANAME_RUNTIME_BUILDER, *HELM_INVENTORY["V54_HELM_ADDITIONS"],
        ))

    def test_v73_rejects_a_rechecksummed_alternate_kaname_chart(self):
        self.replace_site_asset(V73_KANAME_INSTALLATION, (SCRIPTS.parent / V59_KANAME_INSTALLATION).read_bytes())
        self.update_bundle()
        self.assertIn("release requires the pinned Kaname installation chart", self.verify().stderr)

    def test_v57_rejects_a_rechecksummed_kaname_runtime_patch(self):
        original = (self.bundle / KANAME_RUNTIME_PATCH).read_bytes()
        self.replace_site_asset(KANAME_RUNTIME_PATCH, original + b"\n# changed after packaging\n")
        self.update_bundle()
        self.assertIn("Kaname runtime patch does not match the builder's PATCH_DIGEST", self.verify().stderr)

    def test_v57_rejects_rechecksummed_instructions_for_the_old_kaname_chart(self):
        self.downgrade_to_v59()
        runbook = HELM_INVENTORY["KIND_RUNBOOK"]
        instructions = (self.bundle / runbook).read_bytes().replace(
            Path(V59_KANAME_INSTALLATION).name.encode("ascii"), Path(V56_KANAME_INSTALLATION).name.encode("ascii"),
        )
        self.replace_site_asset(runbook, instructions)
        self.update_bundle()
        self.assertIn("Kind instructions must install the pinned Kaname chart", self.verify().stderr)

    def test_v53_accepts_the_historical_kaname_builder_without_a_patch_pin(self):
        self.downgrade_to_v53()
        self.replace_site_asset(KANAME_RUNTIME_BUILDER, b"# historical builder fixture\n")
        self.update_bundle()
        self.assertFalse((self.bundle / KANAME_RUNTIME_PATCH).exists())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v53_rejects_stale_helm_pins_even_if_the_instructions_are_rehashed(self):
        self.downgrade_to_v53()
        name = HELM_INVENTORY["KIND_RUNBOOK"]
        path = self.bundle / name
        original = path.read_text(encoding="utf-8")
        for pin in (REVISION, self.metadata["components"]["iori-api"]["digest"]):
            with self.subTest(pin=pin):
                path.write_text(original.replace(pin, pin[:-1] + ("0" if pin[-1] != "0" else "1")), encoding="utf-8")
                self.metadata["siteAssets"][name]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                self.update_bundle()
                self.assertIn("Kind instructions must match", self.verify().stderr)

    def test_v53_packages_and_verifies_the_image_import_openapi(self):
        self.downgrade_to_v53()
        self.assertEqual(self.metadata["version"], 53)
        contract = self.bundle / IMAGE_IMPORT_OPENAPI
        data = contract.read_bytes()
        source = SCRIPTS.parent / "docs/product/production/image-import-openapi.yaml"
        self.assertEqual(data, source.read_bytes())
        self.assertEqual(contract.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.metadata["contracts"]["imageImportOpenapi"], {
            "path": IMAGE_IMPORT_OPENAPI, "sha256": hashlib.sha256(data).hexdigest(),
        })
        verified, rendered = self.verify(), self.render()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v53_requires_both_the_image_import_openapi_file_and_evidence(self):
        self.downgrade_to_v53()
        contract = self.bundle / IMAGE_IMPORT_OPENAPI
        data = contract.read_bytes()
        entry = self.metadata["contracts"].pop("imageImportOpenapi")
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

        contract.unlink()
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

        self.metadata["contracts"]["imageImportOpenapi"] = entry
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

        contract.write_bytes(data)
        contract.with_name("duplicate-image-import-openapi.yaml").write_bytes(data)
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v53_rejects_changed_image_import_openapi_path_or_digest(self):
        self.downgrade_to_v53()
        contract = self.bundle / IMAGE_IMPORT_OPENAPI
        entry = self.metadata["contracts"]["imageImportOpenapi"]
        entry["path"] = self.metadata["contracts"]["openapi"]["path"]
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {IMAGE_IMPORT_OPENAPI}", self.verify().stderr)

        entry["path"] = IMAGE_IMPORT_OPENAPI
        self.update_bundle()
        with contract.open("ab") as stream:
            stream.write(b"\n# changed after packaging\n")
        self.assertIn(f"checksum mismatch: {IMAGE_IMPORT_OPENAPI}", self.verify().stderr)

        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {IMAGE_IMPORT_OPENAPI}", self.verify().stderr)

    def test_v52_rejects_a_v53_image_import_openapi_inventory(self):
        self.downgrade_to_v53()
        self.metadata["version"] = 52
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v50_rejects_stamping_the_v51_helm_inventory_with_the_old_version(self):
        self.downgrade_to_v51()
        self.metadata["version"] = 50
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release site asset inventory", result.stderr)

    def test_v50_requires_the_current_kind_helm_assets(self):
        self.downgrade_to_v50()
        self.assertEqual(self.metadata["version"], 50)
        self.assertEqual(self.metadata["migrations"]["latestVersion"], WORKLOAD_ENROLLMENT_HISTORY_MIGRATION[:14])
        helm_prefixes = tuple(directory + "/" for directory in HELM_SITE_DIRECTORIES)
        packaged = {path for path in self.metadata["siteAssets"] if path.startswith(helm_prefixes)}
        previous = {path for path in HELM_INVENTORY["helm_assets_for_version"](49) if path.startswith(helm_prefixes)}
        self.assertEqual(packaged, previous | set(V50_HELM_ADDITIONS))
        self.assert_packaged_helm_assets(V50_HELM_ADDITIONS)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v49_rejects_stamping_the_v50_helm_inventory_with_the_old_version(self):
        self.downgrade_to_v50()
        self.metadata["version"] = 49
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release site asset inventory", result.stderr)

    def test_v49_requires_the_native_workload_proxy_templates(self):
        self.downgrade_to_v49()
        self.assertEqual(self.metadata["version"], 49)
        self.assert_packaged_helm_assets(V49_HELM_ADDITIONS)
        self.assertIn(V45_KANAME_INSTALLATION, self.metadata["siteAssets"])
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_v48_rejects_stamping_the_new_helm_inventory_with_the_old_version(self):
        self.downgrade_to_v49()
        self.metadata["version"] = 48
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release site asset inventory", result.stderr)

    def assert_packaged_helm_assets(self, names):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in names:
            with self.subTest(asset=name):
                artifact = self.bundle / name
                if self.metadata["version"] <= 59 and name == "deploy/kind-mvp/prerequisites/kind-openbao.yaml":
                    original = (SCRIPTS / "testdata/kind-v59-openbao.yaml").read_bytes()
                    self.assertEqual(hashlib.sha256(original).hexdigest(),
                                     HELM_INVENTORY["V59_BUILD_REGISTRY_SHA256"][name])
                else:
                    original = v74_source_bytes(name)
                if self.metadata["version"] <= 72 and name in V72_KANAME_ASSET_SHA256:
                    original = restore_v72_kaname_image(original)
                    self.assertEqual(hashlib.sha256(original).hexdigest(), V72_KANAME_ASSET_SHA256[name])
                self.assertEqual(artifact.read_bytes(), original)
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o644)
                entry = self.metadata["siteAssets"].pop(name)
                self.assertEqual(entry, {"path": name, "sha256": hashlib.sha256(original).hexdigest()})
                artifact.unlink()
                self.update_bundle()
                self.assertIn("unexpected release site asset inventory", self.verify().stderr)
                artifact.write_bytes(original)
                artifact.chmod(0o644)
                self.metadata["siteAssets"][name] = entry
        self.update_bundle()

    def test_v42_requires_the_durable_cli_login_migration(self):
        self.downgrade_to_v42()
        entry = self.metadata["migrations"]["files"][-1]
        source = SCRIPTS.parent / "internal/store/migrations" / V42_CLI_LOGIN_MIGRATION
        self.assertEqual(entry["path"], f"migrations/{V42_CLI_LOGIN_MIGRATION}")
        self.assertEqual((self.bundle / entry["path"]).read_bytes(), source.read_bytes())
        self.remove_last_migration(V42_CLI_LOGIN_MIGRATION, "cliLoginSessionsSQL")
        self.update_bundle()
        self.assertIn("release requires the durable CLI login migration", self.verify().stderr)

    def test_v30_uses_one_adapter_digest_and_separate_mode_material(self):
        self.downgrade_to_v30()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.metadata["version"], 30)
        self.assertEqual(set(self.metadata["components"]), set(V30_COMPONENTS))
        self.assertTrue(all(not (self.bundle / "oci" / name).exists() for name in LEGACY_ADAPTERS))
        digest = self.metadata["components"][ADAPTER]["digest"]
        for operation, mode, uses_audit in (
            ("registry-owner", "registry", False),
            ("vault-route", "openbao-user", False),
            ("vault-workload-route", "openbao-workload", True),
            ("workload-delivery-owner", "workload-delivery", True),
        ):
            with self.subTest(mode=mode):
                secret = f"{mode}-material"
                options = ["--secret", secret]
                if uses_audit:
                    options.extend(["--audit-claim", "trusted-audit"])
                result = self.render(operation, *options)
                self.assertEqual(result.returncode, 0, result.stderr)
                resources = json.loads(result.stdout)["items"]
                deployment, = (item for item in resources if item["kind"] == "Deployment")
                service_account, = (item for item in resources if item["kind"] == "ServiceAccount")
                pod = deployment["spec"]["template"]["spec"]
                container, = pod["containers"]
                self.assertEqual(container["image"], f"registry.example/{ADAPTER}@{digest}")
                self.assertEqual(container["args"][:2], [mode, "--config"])
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertFalse(service_account["automountServiceAccountToken"])
                self.assertEqual(pod["serviceAccountName"], deployment["metadata"]["name"])
                self.assertEqual(pod["serviceAccountName"], service_account["metadata"]["name"])
                material = next(volume for volume in pod["volumes"] if volume["name"] == "material")
                if "secret" in material:
                    self.assertEqual(material["secret"]["secretName"], secret)
                else:
                    self.assertEqual(material["projected"]["sources"], [{"secret": {"name": secret}}])
                audit = [volume["persistentVolumeClaim"] for volume in pod["volumes"] if volume["name"] == "pod-audit"]
                self.assertEqual(audit, [{"claimName": "trusted-audit", "readOnly": True}] if uses_audit else [])

        self.metadata["version"] = 29
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render("registry-owner").stderr)

    def test_v31_uses_one_authority_digest_for_two_independent_installations(self):
        self.downgrade_to_v31()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.metadata["version"], 31)
        self.assertEqual(set(self.metadata["components"]), set(V31_COMPONENTS))
        self.assertFalse((self.bundle / "oci" / KANAME_HISTORY_OWNER).exists())
        self.assertFalse((self.bundle / "evidence" / f"{KANAME_HISTORY_OWNER}.go-version-m.txt").exists())
        digest = self.metadata["components"][WAL_OWNER]["digest"]
        specs = (
            ("wal-owner", WAL_OWNER, "postgres-wal", ()),
            ("kaname-history-owner", KANAME_HISTORY_OWNER, "kaname-history",
             ("--secret", "history-material-v1", "--peer", "iam:app=kaname")),
        )
        rendered = {}
        for operation, identity, mode, options in specs:
            with self.subTest(mode=mode):
                result = self.render(operation, *options)
                self.assertEqual(result.returncode, 0, result.stderr)
                items = json.loads(result.stdout)["items"]
                service_account, = (item for item in items if item["kind"] == "ServiceAccount")
                self.assertEqual(service_account["metadata"]["name"], identity)
                self.assertFalse(service_account["automountServiceAccountToken"])
                deployment, = (item for item in items if item["kind"] == "Deployment")
                self.assertEqual(deployment["metadata"]["name"], identity)
                pod = deployment["spec"]["template"]["spec"]
                self.assertEqual(pod.pop("serviceAccountName"), identity)
                self.assertFalse(pod["automountServiceAccountToken"])
                container, = pod["containers"]
                self.assertEqual(container["image"], f"registry.example/{WAL_OWNER}@{digest}")
                self.assertEqual(container["args"].pop(0), mode)
                items.remove(service_account)
                rendered[operation] = items

        # Compare the backends' listeners, Secret mounts, and policy with the previous package.
        self.downgrade_to_v30()
        for operation, identity, mode, options in specs:
            with self.subTest(previous_release=mode):
                result = self.render(operation, *options)
                self.assertEqual(result.returncode, 0, result.stderr)
                previous = json.loads(result.stdout)["items"]
                previous_deployment, = (item for item in previous if item["kind"] == "Deployment")
                previous_container, = previous_deployment["spec"]["template"]["spec"]["containers"]
                self.assertEqual(previous_container["image"],
                                 f"registry.example/{identity}@{self.metadata['components'][identity]['digest']}")
                deployment, = (item for item in rendered[operation] if item["kind"] == "Deployment")
                deployment["spec"]["template"]["spec"]["containers"][0]["image"] = previous_container["image"]
                self.assertEqual(rendered[operation], previous)

    def test_v31_rejects_the_old_history_image_and_nonstandard_authority_runtime(self):
        self.downgrade_to_v31()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(WAL_OWNER, invalid_arg="kaname-history")
        self.restore_oci_component(KANAME_HISTORY_OWNER, ("--help",))
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render("wal-owner").stderr)

    def test_v28_rejects_missing_receipt_changed_bytes_and_nonexecutable_postrenderer(self):
        self.downgrade_to_v28()
        name = "deploy/observability/render-envoy.py"
        renderer = self.bundle / name
        self.assertEqual(renderer.stat().st_mode & 0o777, 0o755)
        renderer.chmod(0o644)
        self.assertIn(f"invalid site asset mode: {name}", self.verify().stderr)
        renderer.chmod(0o755)
        original = renderer.read_bytes()
        renderer.write_bytes(original + b"\n# tampered\n")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)
        renderer.write_bytes(original)
        del self.metadata["siteAssets"][name]
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory", self.verify().stderr)

    def test_v27_rejects_an_undeclared_observability_chart_even_with_a_checksum(self):
        self.downgrade_to_v27()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        injected = self.bundle / "deploy/observability/Chart.yaml"
        injected.parent.mkdir()
        injected.write_text("apiVersion: v2\n")
        self.update_bundle()
        self.assertIn("unexpected release site asset inventory: deploy/observability", self.verify().stderr)

    def test_v25_controller_renders_one_outbound_deployment_with_private_journal(self):
        result = self.render("controller", "--secret", "controller-material-v1", "--state-claim", "controller-journal",
                             "--pull-secret", "registry-auth")
        self.assertEqual(result.returncode, 0, result.stderr)
        workload = json.loads(result.stdout)
        self.assertEqual((workload["apiVersion"], workload["kind"]), ("apps/v1", "Deployment"))
        self.assertEqual((workload["metadata"]["namespace"], workload["metadata"]["name"]), ("platform", CONTROLLER))
        spec = workload["spec"]
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["strategy"], {"type": "Recreate"})
        template = spec["template"]
        self.assertEqual(template["metadata"]["labels"], {
            **spec["selector"]["matchLabels"], "app.kubernetes.io/version": REVISION,
        })
        self.assertEqual(template["metadata"]["labels"]["app"], CONTROLLER)
        pod = template["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(pod["securityContext"], {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
            "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"},
        })
        self.assertNotIn("serviceAccountName", pod)
        self.assertNotIn("initContainers", pod)
        self.assertEqual(pod["imagePullSecrets"], [{"name": "registry-auth"}])
        self.assertEqual(pod["volumes"], [
            {"name": "material", "secret": {"secretName": "controller-material-v1", "defaultMode": 0o440}},
            {"name": "state", "persistentVolumeClaim": {"claimName": "controller-journal"}},
        ])
        container, = pod["containers"]
        digest = self.metadata["components"][CONTROLLER]["digest"]
        self.assertEqual(container["image"], f"registry.example/iori-controller@{digest}")
        self.assertEqual(container["args"], ["--config", "/var/run/iori/controller/config.json"])
        self.assertEqual(container["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(container["volumeMounts"], [
            {"name": "material", "mountPath": "/var/run/iori/controller", "readOnly": True},
            {"name": "state", "mountPath": "/var/lib/iori-controller", "subPath": "journal"},
        ])
        for inbound in ("ports", "readinessProbe", "startupProbe", "livenessProbe"):
            self.assertNotIn(inbound, container)

    def test_v25_controller_requires_secret_and_preprovisioned_claim(self):
        for options in ((), ("--secret", "controller-material"), ("--state-claim", "controller-journal"),
                        ("--secret", "controller-material", "--state-claim", "../journal")):
            with self.subTest(options=options):
                self.assertEqual(self.render("controller", *options).returncode, 2)

    def test_v14_contains_verified_placement_owner_image_without_native_install(self):
        self.downgrade_to_v14()
        self.assert_verified_image_without_native_install(PLACEMENT_OWNER, 14, V14_COMPONENTS)

    def test_v14_contains_verified_placement_bindings_contract(self):
        self.downgrade_to_v14()
        self.assert_verified_image_and_database_contract(PLACEMENT_OWNER, PLACEMENT_BINDINGS_CONTRACT,
                                                         "20261205160000_placement_bindings.sql", "placementBindings")

    def test_v14_requires_and_verifies_placement_bindings_contract(self):
        self.downgrade_to_v14()
        self.assert_requires_and_verifies_contract(PLACEMENT_BINDINGS_CONTRACT, "placementBindings")

    def test_v13_rejects_v14_placement_bindings_contract(self):
        self.downgrade_to_v14()
        self.remove_component(PLACEMENT_OWNER)
        self.metadata["version"] = 13
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release contract inventory", result.stderr)

    def test_v14_requires_placement_owner_and_v13_rejects_it(self):
        self.downgrade_to_v14()
        self.metadata["version"] = 13
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v13()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{PLACEMENT_OWNER} is absent from component release metadata version 13",
                      self.render("placement-owner", "--secret", "placement-material-v1").stderr)
        self.metadata["version"] = 14
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v13_contains_verified_api_image_without_native_install(self):
        self.downgrade_to_v13()
        self.assert_verified_image_without_native_install(API, 13, V13_COMPONENTS)

    def test_v13_requires_api_and_v12_rejects_it(self):
        self.downgrade_to_v13()
        self.metadata["version"] = 12
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v12()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{API} is absent from component release metadata version 12",
                      self.render("api", "--secret", "api-material-v7").stderr)
        self.metadata["version"] = 13
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v12_contains_verified_job_effect_owner_image_and_both_database_contracts(self):
        self.downgrade_to_v12()
        self.assertEqual(self.metadata["version"], 12)
        self.assertEqual(set(self.metadata["components"]), set(V12_COMPONENTS))
        for key, (contract, source) in JOB_CONTRACTS.items():
            with self.subTest(contract=contract):
                self.assert_verified_image_and_database_contract(JOB_EFFECT_OWNER, contract, source, key)

    def test_v12_requires_job_effect_owner_and_v11_rejects_it(self):
        self.downgrade_to_v12()
        self.metadata["version"] = 11
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v11()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{JOB_EFFECT_OWNER} is absent from component release metadata version 11",
                      self.render("job-effect-owner").stderr)
        self.metadata["version"] = 12
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v11_contains_verified_workload_effect_owner_image_and_database_contract(self):
        self.downgrade_to_v11()
        self.assertEqual(self.metadata["version"], 11)
        self.assertEqual(set(self.metadata["components"]), set(V11_COMPONENTS))
        self.assert_verified_image_and_database_contract(WORKLOAD_EFFECT_OWNER, WORKLOAD_FENCE_CONTRACT,
                                                         "20261205082600_workload_fence.sql", "workloadFence")

    def test_v10_contains_verified_workload_plan_owner_image_and_database_contract(self):
        self.downgrade_to_v10()
        self.assertEqual(set(self.metadata["components"]), set(V10_COMPONENTS))
        self.assert_verified_image_and_database_contract(WORKLOAD_PLAN_OWNER, WORKLOAD_PLANS_CONTRACT,
                                                         "20261205075400_workload_plans.sql", "workloadPlans")

    def test_v11_requires_workload_effect_owner_and_v10_rejects_it(self):
        self.downgrade_to_v11()
        self.metadata["version"] = 10
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v10()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{WORKLOAD_EFFECT_OWNER} is absent from component release metadata version 10",
                      self.render("workload-effect-owner").stderr)
        self.metadata["version"] = 11
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v10_requires_workload_plan_owner_and_v9_rejects_it(self):
        self.downgrade_to_v10()
        self.metadata["version"] = 9
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.downgrade_to_v9()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{WORKLOAD_PLAN_OWNER} is absent from component release metadata version 9",
                      self.render("workload-plan-owner").stderr)
        self.metadata["version"] = 10
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def assert_requires_and_verifies_contract(self, path, key):
        contract = self.bundle / path
        contract.write_bytes(contract.read_bytes() + b"-- changed after release evidence was generated\n")
        self.update_bundle()
        self.assertIn(f"release evidence does not match bundle: {path}", self.verify().stderr)
        del self.metadata["contracts"][key]
        contract.unlink()
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v12_requires_and_verifies_job_ledger_contract(self):
        self.downgrade_to_v12()
        self.assert_requires_and_verifies_contract(JOB_CONTRACTS["jobLedger"][0], "jobLedger")

    def test_v12_requires_and_verifies_job_outcomes_contract(self):
        self.downgrade_to_v12()
        self.assert_requires_and_verifies_contract(JOB_CONTRACTS["jobOutcomes"][0], "jobOutcomes")

    def test_v11_rejects_v12_job_contracts(self):
        self.downgrade_to_v12()
        self.remove_component(JOB_EFFECT_OWNER)
        self.metadata["version"] = 11
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v11_requires_and_verifies_workload_fence_contract(self):
        self.downgrade_to_v11()
        self.assert_requires_and_verifies_contract(WORKLOAD_FENCE_CONTRACT, "workloadFence")

    def test_v10_requires_and_verifies_workload_plans_contract(self):
        self.downgrade_to_v10()
        self.assert_requires_and_verifies_contract(WORKLOAD_PLANS_CONTRACT, "workloadPlans")

    def test_v10_rejects_v11_workload_fence_contract(self):
        self.downgrade_to_v11()
        self.remove_component(WORKLOAD_EFFECT_OWNER)
        self.metadata["version"] = 10
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v9_rejects_v10_workload_plans_contract(self):
        self.downgrade_to_v10()
        self.remove_component(WORKLOAD_PLAN_OWNER)
        self.metadata["version"] = 9
        self.update_bundle()
        self.assertIn("unexpected release contract inventory", self.verify().stderr)

    def test_v9_contains_verified_admission_image_without_native_install(self):
        self.downgrade_to_v9()
        self.assertEqual(self.metadata["version"], 9)
        self.assertEqual(set(self.metadata["components"]), set(V9_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN, LAUNCH})
        component = self.metadata["components"][LAUNCH_ADMISSION]
        self.assertEqual(component["path"], f"oci/{LAUNCH_ADMISSION}")
        self.assertEqual(component["buildInfo"]["path"], f"evidence/{LAUNCH_ADMISSION}.go-version-m.txt")
        descriptor, = self.image_index(LAUNCH_ADMISSION)["manifests"]
        self.assertEqual(component["digest"], descriptor["digest"])
        manifest = json.loads(self.image_blob(LAUNCH_ADMISSION, descriptor).read_bytes())
        config = json.loads(self.image_blob(LAUNCH_ADMISSION, manifest["config"]).read_bytes())
        self.assertEqual(config["config"]["Entrypoint"], [f"/{LAUNCH_ADMISSION}"])
        self.assertEqual(config["config"]["User"], "65532:65532")
        layer, = manifest["layers"]
        with tarfile.open(self.image_blob(LAUNCH_ADMISSION, layer), "r:") as archive:
            executable, = archive.getmembers()
            self.assertEqual((executable.name, executable.mode), (LAUNCH_ADMISSION, 0o755))
            with archive.extractfile(executable) as stream:
                self.assertEqual(stream.read(), f"fixture executable for {LAUNCH_ADMISSION}\n".encode())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{LAUNCH_ADMISSION} {component['digest']}", result.stdout)

    def test_v9_requires_admission_and_v8_rejects_admission(self):
        self.downgrade_to_v9()
        self.metadata["version"] = 8
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.remove_component(LAUNCH_ADMISSION)
        self.update_bundle()
        self.assertEqual(self.verify().returncode, 0)
        self.assertIn(f"{LAUNCH_ADMISSION} is absent from component release metadata version 8",
                      self.render("launch-admission").stderr)
        self.metadata["version"] = 9
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def assert_rejects_changed_runtime_after_rehashing_oci_graph(self, component, invalid_arg="--help"):
        index = self.image_index(component)
        manifest = json.loads(self.image_blob(component, index["manifests"][0]).read_bytes())
        config = json.loads(self.image_blob(component, manifest["config"]).read_bytes())
        runtime = config["config"]
        for changed in ({"Entrypoint": ["/iori"]}, {"Cmd": [invalid_arg]}, {"User": "0:0"}):
            with self.subTest(changed=changed):
                config["config"] = {**runtime, **changed}
                self.update_image(component, index, manifest, config)
                help_images = (
                    API, PLACEMENT_OWNER, RETIRED_ROUTE_OWNER, ROUTE_EFFECT_OWNER,
                    VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER, VAULT_PROJECTION_OWNER, WORKLOAD_PROFILE_OWNER,
                    KANAME_HISTORY_OWNER, CONTROLLER,
                )
                field = "default command" if component in help_images and "Cmd" in changed else "runtime"
                self.assertIn(f"invalid OCI {field}: {component}", self.verify().stderr)

    def test_v9_rejects_changed_admission_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v9()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(LAUNCH_ADMISSION)

    def test_v10_rejects_changed_workload_plan_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v10()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(WORKLOAD_PLAN_OWNER)

    def test_v11_rejects_changed_workload_effect_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v11()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(WORKLOAD_EFFECT_OWNER)

    def test_v12_rejects_changed_job_effect_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v12()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(JOB_EFFECT_OWNER)

    def test_v13_rejects_changed_api_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v13()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(API, invalid_arg="--config")

    def test_v14_rejects_changed_placement_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v14()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(PLACEMENT_OWNER, invalid_arg="--config")

    def test_v15_rejects_changed_retired_route_owner_runtime_after_rehashing_oci_graph(self):
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(RETIRED_ROUTE_OWNER, invalid_arg="--config")

    def test_v16_rejects_changed_route_effect_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v16()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(ROUTE_EFFECT_OWNER, invalid_arg="--config")

    def test_v18_rejects_changed_vault_route_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v18()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(VAULT_ROUTE, invalid_arg="--config")

    def test_v21_rejects_changed_projection_owner_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v21()
        self.assert_rejects_changed_runtime_after_rehashing_oci_graph(VAULT_PROJECTION_OWNER, invalid_arg="--mode")

    def test_v8_contains_distinct_launcher_image_with_native_executable(self):
        self.downgrade_to_v8()
        self.assertEqual(self.metadata["version"], 8)
        self.assertEqual(set(self.metadata["components"]), set(V8_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN, LAUNCH})
        expected_images = (set(V5_COMPONENTS) - {"iori"}) | {LAUNCH_INIT}
        self.assertEqual({path.name for path in (self.bundle / "oci").iterdir()}, expected_images)
        carrier = self.metadata["components"][LAUNCH_INIT]
        descriptor, = self.image_index(LAUNCH_INIT)["manifests"]
        manifest = json.loads(self.image_blob(LAUNCH_INIT, descriptor).read_bytes())
        config = json.loads(self.image_blob(LAUNCH_INIT, manifest["config"]).read_bytes())
        self.assertEqual(carrier["digest"], descriptor["digest"])
        self.assertEqual(descriptor["annotations"]["org.opencontainers.image.ref.name"], LAUNCH_INIT)
        self.assertEqual(config["config"]["Entrypoint"], ["/iori-launch", "--install"])
        self.assertEqual(config["config"]["User"], "65532:65532")
        self.assertEqual(carrier["buildInfo"]["sha256"], self.metadata["components"][LAUNCH]["buildInfo"]["sha256"])
        layer, = manifest["layers"]
        with tarfile.open(self.image_blob(LAUNCH_INIT, layer), "r:") as archive:
            executable, = archive.getmembers()
            self.assertEqual((executable.name, executable.mode), (LAUNCH, 0o755))
            with archive.extractfile(executable) as stream:
                self.assertEqual(stream.read(), (self.bundle / LAUNCH_PATH).read_bytes())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{LAUNCH_INIT} {carrier['digest']}", result.stdout)
        self.assertEqual(self.render("workload-readback").returncode, 0)
        self.assertEqual(self.render("launch-init").returncode, 2)
        release_image = runpy.run_path(str(SCRIPTS / "render-release-components.py"))["release_image"]
        with self.assertRaisesRegex(ValueError, f"{LAUNCH_INIT} is absent"):
            release_image(self.release, LAUNCH_INIT)

    def test_v8_requires_carrier_and_v7_rejects_carrier(self):
        self.downgrade_to_v8()
        self.metadata["version"] = 7
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)
        self.remove_component(LAUNCH_INIT)
        self.metadata["version"] = 8
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v8_rejects_changed_launcher_layer_after_rehashing_oci_graph(self):
        self.downgrade_to_v8()
        index = self.image_index(LAUNCH_INIT)
        manifest = json.loads(self.image_blob(LAUNCH_INIT, index["manifests"][0]).read_bytes())
        config = json.loads(self.image_blob(LAUNCH_INIT, manifest["config"]).read_bytes())
        layer, = manifest["layers"]
        with tarfile.open(self.image_blob(LAUNCH_INIT, layer), "r:") as archive:
            executable, = archive.getmembers()
        replacement = b"a" * executable.size
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            archive.addfile(executable, io.BytesIO(replacement))
        self.replace_image_blob(LAUNCH_INIT, layer, data.getvalue())
        config["rootfs"]["diff_ids"] = [layer["digest"]]
        self.update_image(LAUNCH_INIT, index, manifest, config)
        self.assertIn("launcher image executable does not match native launcher", self.verify().stderr)

    def test_v8_rejects_changed_launcher_runtime_after_rehashing_oci_graph(self):
        self.downgrade_to_v8()
        index = self.image_index(LAUNCH_INIT)
        manifest = json.loads(self.image_blob(LAUNCH_INIT, index["manifests"][0]).read_bytes())
        config = json.loads(self.image_blob(LAUNCH_INIT, manifest["config"]).read_bytes())
        runtime = config["config"]
        for changed in ({"Entrypoint": ["/iori-launch"]}, {"Cmd": ["--install"]}, {"User": "0:0"}):
            with self.subTest(changed=changed):
                config["config"] = {**runtime, **changed}
                self.update_image(LAUNCH_INIT, index, manifest, config)
                self.assertIn(f"invalid OCI runtime: {LAUNCH_INIT}", self.verify().stderr)

    def test_v8_rejects_different_launcher_build_info_after_rehashing(self):
        self.downgrade_to_v8()
        carrier_info = self.metadata["components"][LAUNCH_INIT]["buildInfo"]
        content = b"different build info\n"
        (self.bundle / carrier_info["path"]).write_bytes(content)
        carrier_info["sha256"] = hashlib.sha256(content).hexdigest()
        self.update_bundle()
        self.assertIn("launcher image build information does not match native launcher", self.verify().stderr)

    def test_v7_includes_verified_native_launcher(self):
        self.downgrade_to_v7()
        self.assertEqual(self.metadata["version"], 7)
        self.assertEqual(set(self.metadata["components"]), set(V7_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN, LAUNCH})
        self.assertEqual({path.name for path in (self.bundle / "oci").iterdir()}, set(V5_COMPONENTS) - {"iori"})
        launcher = self.bundle / LAUNCH_PATH
        self.assertEqual(launcher.stat().st_mode & 0o777, 0o755)
        digest = hashlib.sha256(launcher.read_bytes()).hexdigest()
        build_info_path = f"evidence/{LAUNCH}.go-version-m.txt"
        build_info = (self.bundle / build_info_path).read_bytes()
        self.assertEqual(self.metadata["components"][LAUNCH], {
            "path": LAUNCH_PATH, "sha256": digest,
            "buildInfo": {"path": build_info_path, "sha256": hashlib.sha256(build_info).hexdigest()},
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{LAUNCH} sha256:{digest}", result.stdout)

        workload = self.render("workload-readback")
        self.assertEqual(workload.returncode, 0, workload.stderr)
        self.downgrade_to_v6()
        self.assertEqual(workload.stdout, self.render("workload-readback").stdout)

    def test_v7_requires_launcher_in_component_and_binary_inventories(self):
        self.downgrade_to_v7()
        launcher = self.bundle / LAUNCH_PATH
        original = self.root / LAUNCH
        launcher.rename(original)
        self.update_bundle()
        self.assertIn("unexpected native binary inventory", self.verify().stderr)
        original.rename(launcher)
        self.remove_component(LAUNCH)
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v7_rejects_launcher_without_executable_mode(self):
        self.downgrade_to_v7()
        (self.bundle / LAUNCH_PATH).chmod(0o644)
        self.assertIn(f"invalid CLI mode: {LAUNCH}", self.verify().stderr)

    def test_v7_rejects_changed_native_launcher_and_build_info(self):
        self.downgrade_to_v7()
        build_info_path = self.metadata["components"][LAUNCH]["buildInfo"]["path"]
        for name in (LAUNCH_PATH, build_info_path):
            with self.subTest(name=name):
                path = self.bundle / name
                original = path.read_bytes()
                path.write_bytes(b"different content\n")
                self.assertIn(f"checksum mismatch: {name}", self.verify().stderr)
                self.update_bundle()
                self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)
                path.write_bytes(original)
                self.update_bundle()

    def test_v7_rejects_mismatched_native_launcher_metadata(self):
        self.downgrade_to_v7()
        entry = self.metadata["components"][LAUNCH]
        for changed in ({**entry, "path": ADMIN_PATH},
                        {**entry, "buildInfo": self.metadata["components"][ADMIN]["buildInfo"]}):
            with self.subTest(changed=changed):
                self.metadata["components"][LAUNCH] = changed
                self.update_bundle()
                self.assertIn("release evidence does not match bundle", self.verify().stderr)

    def test_v6_includes_verified_native_admin(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        self.assertEqual(set(self.metadata["components"]), set(V6_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN})
        admin = self.bundle / ADMIN_PATH
        self.assertEqual(admin.stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.bundle / "oci" / ADMIN).exists())
        build_info = self.bundle / "evidence/iori-admin.go-version-m.txt"
        digest = hashlib.sha256(admin.read_bytes()).hexdigest()
        self.assertEqual(self.metadata["components"][ADMIN], {
            "path": ADMIN_PATH, "sha256": digest,
            "buildInfo": {
                "path": "evidence/iori-admin.go-version-m.txt", "sha256": hashlib.sha256(build_info.read_bytes()).hexdigest(),
            },
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{ADMIN} sha256:{digest}", result.stdout)
        self.assertEqual(self.render("workload-readback").returncode, 0)

    def test_v6_rejects_missing_native_admin(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        self.remove_component(ADMIN)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render().returncode, 1)

    def test_v6_rejects_tampered_native_admin_even_if_checksums_are_updated(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        admin = self.bundle / ADMIN_PATH
        admin.write_bytes(b"different native admin\n")
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("checksum mismatch: bin/iori-admin", result.stderr)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release evidence does not match bundle: bin/iori-admin", result.stderr)

    def test_v6_requires_the_exact_native_binary_inventory(self):
        self.downgrade_to_v6()
        admin = self.bundle / ADMIN_PATH
        original = self.root / ADMIN
        admin.rename(original)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected native binary inventory", result.stderr)
        original.rename(admin)
        (admin.parent / "other-cli").write_bytes(b"undeclared executable\n")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected native binary inventory", result.stderr)

    def test_v6_rejects_native_admin_without_executable_mode(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        (self.bundle / ADMIN_PATH).chmod(0o644)
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid CLI mode: iori-admin", result.stderr)

    def test_v6_rejects_mismatched_native_admin_metadata(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        exact = self.metadata["components"][ADMIN]
        for entry in ({**exact, "path": "bin/iori"}, {**exact, "sha256": "b" * 64},
                      {**exact, "digest": "sha256:" + exact["sha256"]},
                      {**exact, "buildInfo": self.metadata["components"]["iori"]["buildInfo"]}):
            with self.subTest(entry=entry):
                self.metadata["components"][ADMIN] = entry
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stderr, "invalid native component metadata|release evidence does not match bundle")

    def test_rejects_unknown_or_noninteger_versions(self):
        unsupported = max(HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]) + 1
        for version in (unsupported, "73", 73.0, True):
            with self.subTest(version=version):
                self.metadata["version"] = version
                self.update_bundle()
                self.assertIn("release metadata does not match requested component profile", self.verify().stderr)
                self.assertIn("unsupported component release metadata", self.render().stderr)

    def test_v5_includes_verified_workload_reader_and_database_contract(self):
        self.downgrade_to_v5()
        self.assertEqual(set(self.metadata["components"]), set(V5_COMPONENTS))
        data = (self.bundle / WORKLOAD_CONTRACT).read_bytes()
        source = SCRIPTS.parent / "deploy/postgresql/20261204090000_workload_readback.sql"
        self.assertEqual(data, source.read_bytes())
        self.assertEqual(self.metadata["contracts"]["workloadReadback"], {
            "path": WORKLOAD_CONTRACT, "sha256": hashlib.sha256(data).hexdigest(),
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{WORKLOAD} {self.metadata['components'][WORKLOAD]['digest']}", result.stdout)

    def test_v5_requires_exact_workload_reader_inventory(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render("workload-readback").returncode, 1)

    def test_v5_rejects_invalid_database_contract_metadata(self):
        self.downgrade_to_v5()
        contracts = self.metadata["contracts"]
        exact = contracts["workloadReadback"]
        for entry in (None, {**exact, "path": "contracts/other.sql"}, {**exact, "sha256": "b" * 64},
                      {**exact, "unrecognized": True}):
            with self.subTest(entry=entry):
                if entry is None:
                    del contracts["workloadReadback"]
                else:
                    contracts["workloadReadback"] = entry
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stderr, "unexpected release contract|release evidence does not match bundle")

    def test_v5_rejects_unlisted_contract_and_changed_database_contract_contents(self):
        self.downgrade_to_v5()
        unexpected = self.bundle / "contracts/unlisted.sql"
        unexpected.write_text("unlisted\n", encoding="ascii")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release contract inventory", result.stderr)
        unexpected.unlink()
        with (self.bundle / WORKLOAD_CONTRACT).open("ab") as contract:
            contract.write(b"-- changed after release evidence was generated\n")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release evidence does not match bundle", result.stderr)

    def test_v4_includes_verified_vault_role_owner(self):
        self.downgrade_to_v4()
        self.assertEqual(self.metadata["version"], 4)
        self.assertEqual(set(self.metadata["components"]), set(V4_COMPONENTS))
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{OWNER} {self.metadata['components'][OWNER]['digest']}", result.stdout)
        result = self.render("workload-readback")
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{WORKLOAD} is absent from component release metadata version 4", result.stderr)

    def test_v4_rejects_v5_database_contract(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        self.metadata["version"] = 4
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release contract inventory", result.stderr)

    def test_v4_rejects_absent_owner(self):
        self.downgrade_to_v4()
        self.remove_component(OWNER)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render().returncode, 1)

    def test_v4_requires_both_kaname_contracts(self):
        self.downgrade_to_v4()
        self.remove_kaname_contracts()
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Kaname installation and catalog contracts must be present together", result.stderr)

    def test_v1_to_v3_keep_their_component_inventories(self):
        # Early v3 packages and their predecessors did not contain the Kaname contracts.
        self.downgrade_to_v4()
        self.remove_kaname_contracts()
        for version, absent in ((3, OWNER), (2, "iori-wal-owner"), (1, "iori-registry-owner")):
            with self.subTest(version=version):
                self.remove_component(absent)
                self.metadata["version"] = version
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.render("portal").returncode, 0)
                result = self.render()
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"{OWNER} is absent from component release metadata version {version}", result.stderr)

    def test_api_renders_only_public_and_private_services_and_protected_pod(self):
        result = self.render("api", "--secret", "api-material-v7", "--pull-secret", "registry-auth")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, public, private = json.loads(result.stdout)["items"]
        self.assertEqual([resource["kind"] for resource in (policy, deployment, public, private)],
                         ["NetworkPolicy", "Deployment", "Service", "Service"])
        self.assertEqual(deployment["spec"]["replicas"], 2)
        template = deployment["spec"]["template"]
        pod = template["spec"]
        container, = pod["containers"]
        self.assertEqual(template["metadata"]["labels"]["app.kubernetes.io/version"], REVISION)
        self.assertEqual(container["image"], f"registry.example/{API}@{self.metadata['components'][API]['digest']}")
        self.assertEqual(container["args"], ["--config", "/var/run/iori/api/config.json", "--kubernetes"])
        self.assertNotIn("env", container)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(pod["terminationGracePeriodSeconds"], 30)
        self.assertEqual(pod["imagePullSecrets"], [{"name": "registry-auth"}])
        self.assertEqual(pod["securityContext"], {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        })
        self.assertEqual(container["securityContext"], {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(container["resources"], {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "1", "memory": "512Mi"},
        })
        self.assertEqual(container["volumeMounts"], [{
            "name": "material", "mountPath": "/var/run/iori/api", "readOnly": True,
        }])
        api_volume, migration_volume = pod["volumes"]
        self.assertEqual(api_volume, {
            "name": "material",
            "projected": {"defaultMode": 0o440, "sources": [{"secret": {"name": "api-material-v7"}}]},
        })
        self.assertEqual(migration_volume["name"], "migration-material")
        self.assertEqual({port["name"]: port["containerPort"] for port in container["ports"]},
                         {"public": 8443, "private": 9443, "ops": 8081})
        for probe, path in (("startupProbe", "/livez"), ("livenessProbe", "/livez"), ("readinessProbe", "/readyz")):
            self.assertEqual(container[probe]["httpGet"], {"port": "ops", "path": path, "scheme": "HTTP"})
        for service, name, lane, port in ((public, API, "public", 443), (private, f"{API}-private", "private", 9443)):
            self.assertEqual(service["metadata"]["name"], name)
            self.assertEqual(service["spec"], {
                "type": "ClusterIP",
                "selector": deployment["spec"]["selector"]["matchLabels"],
                "ports": [{"name": lane, "port": port, "targetPort": lane, "protocol": "TCP"}],
            })
        self.assertEqual(policy["spec"], {
            "podSelector": deployment["spec"]["selector"], "policyTypes": ["Ingress"], "ingress": [],
        })

    def test_api_production_ha_reserves_capacity_and_spreads_the_protected_deployment(self):
        common = (
            "--secret", "api-material-v7", "--name", "api-green",
            "--public-peer", "edge:app=iori-ingress", "--private-peer", "controllers:app=iori-controller",
            "--projection-authority-peer", "projection:app=iori-projection",
        )
        default = self.render("api", *common)
        self.assertEqual(default.returncode, 0, default.stderr)
        baseline = json.loads(default.stdout)["items"]
        for flags, replicas in (((), 3), (("--replicas", "3"), 3), (("--replicas", "9"), 9)):
            with self.subTest(replicas=replicas, selection=flags):
                result = self.render("api", *common, "--profile", "production-ha", *flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                items = json.loads(result.stdout)["items"]
                policy, deployment, *services, budget = items
                self.assertEqual(policy, baseline[0])
                self.assertEqual(services, baseline[2:])
                spec = deployment["spec"]
                pod = spec["template"]["spec"]
                self.assertEqual(spec["replicas"], replicas)
                self.assertEqual(spec["strategy"], baseline[1]["spec"]["strategy"])
                self.assertEqual(pod.pop("topologySpreadConstraints"), [{
                    "maxSkew": 1, "minDomains": 3, "topologyKey": "topology.kubernetes.io/zone",
                    "whenUnsatisfiable": "DoNotSchedule", "nodeTaintsPolicy": "Honor",
                    "labelSelector": spec["selector"], "matchLabelKeys": ["pod-template-hash"],
                }])
                self.assertEqual(pod["containers"][0]["resources"], {
                    "requests": {"cpu": "4", "memory": "4Gi"},
                    "limits": {"cpu": "4", "memory": "4Gi"},
                })
                baseline_pod = baseline[1]["spec"]["template"]["spec"]
                pod["containers"][0]["resources"] = baseline_pod["containers"][0]["resources"]
                self.assertEqual(pod, baseline_pod)
                self.assertEqual(budget, {
                    "apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": deployment["metadata"],
                    "spec": {"maxUnavailable": 1, "selector": spec["selector"]},
                })

    def test_api_production_ha_rejects_replica_counts_outside_supported_range(self):
        for replicas in ("2", "10"):
            with self.subTest(replicas=replicas):
                result = self.render("api", "--secret", "api-material", "--profile", "production-ha",
                                     "--replicas", replicas)
                self.assertEqual(result.returncode, 2)
                self.assertIn("production-ha requires 3 to 9 API replicas", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_api_limits_each_ingress_port_to_exact_peers_and_maintenance_has_no_service(self):
        result = self.render(
            "api", "--secret", "api-material-v7", "--name", "api-green", "--replicas", "3", "--with-maintenance",
            "--public-peer", "edge:app.kubernetes.io/name=ingress",
            "--private-peer", "control:app.iori.example/id=controllerA",
            "--private-peer", "observers:role=observer-2",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, public, private = json.loads(result.stdout)["items"]
        self.assertEqual(deployment["spec"]["replicas"], 3)
        self.assertEqual(public["metadata"]["name"], "api-green")
        self.assertEqual(private["metadata"]["name"], "api-green-private")
        self.assertEqual(policy["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"], "api-green")
        container, = deployment["spec"]["template"]["spec"]["containers"]
        self.assertIn({"name": "maintenance", "containerPort": 10443, "protocol": "TCP"}, container["ports"])
        self.assertEqual(public["spec"]["ports"][0]["targetPort"], "public")
        self.assertEqual(private["spec"]["ports"][0]["targetPort"], "private")
        self.assertEqual(policy["spec"]["ingress"], [
            {"ports": [{"port": 8443, "protocol": "TCP"}], "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "edge"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "ingress"}},
            }]},
            {"ports": [{"port": 9443, "protocol": "TCP"}], "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                "podSelector": {"matchLabels": {"app.iori.example/id": "controllerA"}},
            }, {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "observers"}},
                "podSelector": {"matchLabels": {"role": "observer-2"}},
            }]},
        ])

    def test_api_rejects_open_peers_and_requires_material_secret_name(self):
        self.assertIn("--secret", self.render("api").stderr)
        for peer in ("*:role=controller", "control", "control:role", "control:role=",
                     "control:role=*", "control:*=controller", "control:role=controller,admin"):
            with self.subTest(peer=peer):
                result = self.render("api", "--secret", "api-material-v7", "--private-peer", peer)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
        options = ("api", "--secret", "api-material-v7")
        self.assertEqual(self.render(*options, "--name", "a" * 55).returncode, 0)
        self.assertEqual(self.render(*options, "--name", "a" * 56).returncode, 2)

    def test_api_uses_the_configured_migration_secret_and_api_image(self):
        result = self.render(
            "api", "--secret", "api-runtime-v3", "--migration-secret", "database-admin-v2",
            "--image-repository", "registry.private:5443/platform/api",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, = (item for item in json.loads(result.stdout)["items"] if item["kind"] == "Deployment")
        pod = deployment["spec"]["template"]["spec"]
        api, = pod["containers"]
        migration, = pod["initContainers"]
        self.assertEqual(migration["image"], api["image"])
        self.assertEqual(api["image"], f"registry.private:5443/platform/api@{self.metadata['components'][API]['digest']}")
        self.assertEqual(migration["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt",
        ])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["migration-material"]["secret"]["secretName"], "database-admin-v2")
        self.assertEqual(volumes["material"]["projected"]["sources"], [{"secret": {"name": "api-runtime-v3"}}])

    def test_api_rejects_the_same_secret_for_serve_and_migration(self):
        for options in (
            ("--secret", "iori-migrate-material"),
            ("--secret", "database-admin-v2", "--migration-secret", "database-admin-v2"),
        ):
            with self.subTest(options=options):
                result = self.render("api", *options)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--migration-secret must differ from --secret", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_api_projection_authority_requires_opt_in_and_exact_peer(self):
        options = ("api", "--secret", "api-material-v21")
        default = self.render(*options)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertNotIn("11443", default.stdout)
        result = self.render(*options, "--projection-authority-peer", "control:role=projector")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, _, _, projection = json.loads(result.stdout)["items"]
        container, = deployment["spec"]["template"]["spec"]["containers"]
        self.assertIn({"name": "projection", "containerPort": 11443, "protocol": "TCP"}, container["ports"])
        self.assertEqual(projection["metadata"]["name"], "iori-api-projection")
        self.assertEqual(projection["spec"], {
            "type": "ClusterIP",
            "selector": deployment["spec"]["selector"]["matchLabels"],
            "ports": [{"name": "projection", "port": 11443, "targetPort": "projection", "protocol": "TCP"}],
        })
        self.assertEqual(policy["spec"]["ingress"], [{"ports": [{"port": 11443, "protocol": "TCP"}], "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
            "podSelector": {"matchLabels": {"role": "projector"}},
        }]}])
        self.assertEqual(self.render(*options, "--projection-authority-peer", "*:role=projector").returncode, 2)
        self.assertEqual(self.render(*options, "--projection-authority-peer", "control:role=projector",
                                     "--name", "a" * 53).returncode, 2)
        self.downgrade_to_v20()
        legacy = self.render(*options, "--projection-authority-peer", "control:role=projector")
        self.assertIn("requires component release metadata version 29 or later", legacy.stderr)

    def test_retired_route_owner_renders_scoped_private_service_and_pinned_material(self):
        self.assertIn("--secret", self.render("retired-route-owner").stderr)
        options = ("retired-route-owner", "--name", "route-a-owner", "--secret", "route-a-material-v1")
        self.assertEqual(self.render(*options, "--service-type", "LoadBalancer").returncode, 2)
        default = self.render(*options)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(json.loads(default.stdout)["items"][0]["spec"]["ingress"], [])
        result = self.render(*options, "--peer", "control:app.kubernetes.io/name=iori-api")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, service = json.loads(result.stdout)["items"]
        for resource, kind in zip((policy, deployment, service), ("NetworkPolicy", "Deployment", "Service"), strict=True):
            self.assertEqual(resource["kind"], kind)
            self.assertEqual(resource["metadata"]["name"], "route-a-owner")
        spec = deployment["spec"]
        pod = spec["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["strategy"], {"type": "Recreate"})
        container, = pod["containers"]
        digest = self.metadata["components"][RETIRED_ROUTE_OWNER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{RETIRED_ROUTE_OWNER}@{digest}")
        self.assertEqual(container["args"], ["--config", f"{RETIRED_ROUTE_MOUNT}/config.json", "--kubernetes"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": RETIRED_ROUTE_MOUNT, "readOnly": True}])
        self.assertEqual(pod["volumes"], [{
            "name": "material", "projected": {"defaultMode": 0o440, "sources": [
                {"secret": {
                    "name": "route-a-material-v1",
                    "items": [{"key": key, "path": key} for key in (
                        "config.json", "tls.crt", "tls.key", "ca.crt", "postgres-dsn", "postgres-ca.crt",
                        "wal-ca.crt", "wal-client.crt", "wal-client.key",
                    )],
                }},
                {"secret": {
                    "name": "route-a-material-v1", "optional": True,
                    "items": [
                        {"key": "capture-postgres-dsn", "path": "capture-postgres-dsn"},
                        {"key": "probe-ca.crt", "path": "probe-ca.crt"},
                    ],
                }},
            ]},
        }])
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        self.assertEqual(service["spec"], {
            "type": "ClusterIP", "selector": spec["selector"]["matchLabels"],
            "ports": [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}],
        })
        self.assertEqual(policy["spec"], {
            "podSelector": spec["selector"], "policyTypes": ["Ingress", "Egress"], "egress": [], "ingress": [{
                "ports": [{"port": 8443, "protocol": "TCP"}],
                "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                          "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api"}}}],
            }],
        })

    def test_route_effect_owner_renders_private_control_with_exact_material(self):
        options = ("route-effect-owner", "--name", "route-a-control", "--secret", "route-a-control-v1")
        self.assertEqual(self.render(*options, "--service-type", "LoadBalancer").returncode, 2)
        default = self.render(*options)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(json.loads(default.stdout)["items"][0]["spec"]["ingress"], [])
        rendered = self.render(*options, "--peer", "control:role=controller")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        policy, deployment, service = json.loads(rendered.stdout)["items"]
        self.assertEqual([item["kind"] for item in (policy, deployment, service)], ["NetworkPolicy", "Deployment", "Service"])
        pod = deployment["spec"]["template"]["spec"]
        container, = pod["containers"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(container["image"], f"registry.example/{ROUTE_EFFECT_OWNER}@{self.metadata['components'][ROUTE_EFFECT_OWNER]['digest']}")
        self.assertEqual(container["args"], ["--config", "/var/run/iori/route-effect-owner/config.json", "--kubernetes"])
        volume, = pod["volumes"]
        projection, optional = volume["projected"]["sources"]
        self.assertEqual(projection["secret"]["name"], "route-a-control-v1")
        self.assertEqual({item["key"] for item in projection["secret"]["items"]}, {
            "config.json", "tls.crt", "tls.key", "ca.crt", "postgres-dsn", "postgres-ca.crt",
            "wal-ca.crt", "wal-client.crt", "wal-client.key", "iori-target-ca.crt",
            "iori-target-client.crt", "iori-target-client.key", "controller-bearer", "fence-signing-seed",
        })
        self.assertTrue(optional["secret"]["optional"])
        self.assertEqual(optional["secret"]["name"], "route-a-control-v1")
        self.assertEqual({item["key"] for item in optional["secret"]["items"]}, {
            "pool-placement-ca.crt", "pool-placement-client.crt", "pool-placement-client.key",
            "pool-workload-ca.crt", "pool-workload-client.crt", "pool-workload-client.key",
        })
        self.assertEqual(policy["spec"]["egress"], [])
        self.assertEqual(policy["spec"]["ingress"], [{
            "ports": [{"port": 8443, "protocol": "TCP"}],
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                      "podSelector": {"matchLabels": {"role": "controller"}}}],
        }])
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])

    def test_vault_route_renders_private_service_and_projected_configuration(self):
        options = ("vault-route", "--secret", "vault-route-material-v1")
        self.assertEqual(self.render(*options, "--service-type", "LoadBalancer").returncode, 2)
        default = self.render(*options)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(json.loads(default.stdout)["items"][0]["spec"]["ingress"], [])
        rendered = self.render(*options, "--peer", "control:app.kubernetes.io/name=iori-api")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        policy, deployment, service, service_account = json.loads(rendered.stdout)["items"]
        self.assertEqual([item["kind"] for item in (policy, deployment, service, service_account)],
                         ["NetworkPolicy", "Deployment", "Service", "ServiceAccount"])
        pod = deployment["spec"]["template"]["spec"]
        container, = pod["containers"]
        digest = self.metadata["components"][ADAPTER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{ADAPTER}@{digest}")
        self.assertEqual(container["args"], ["openbao-user", "--config", f"{VAULT_ROUTE_MOUNT}/config.json"])
        self.assertEqual(container["volumeMounts"], [
            {"name": "material", "mountPath": VAULT_ROUTE_MOUNT, "readOnly": True},
        ])
        self.assertEqual(pod["volumes"], [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [{"secret": {"name": "vault-route-material-v1"}}],
        }}])
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], service_account["metadata"]["name"])
        self.assertFalse(service_account["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(container["readinessProbe"]["tcpSocket"], {"port": "https"})
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])
        self.assertEqual(policy["spec"]["ingress"], [{
            "ports": [{"port": 8443, "protocol": "TCP"}],
            "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api"}},
            }],
        }])

    def test_v21_renders_separate_vault_projection_proof_and_reconcile_workloads(self):
        proof_options = ("vault-projection-proof", "--secret", "proof-material-v2")
        closed = self.render(*proof_options)
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertEqual(json.loads(closed.stdout)["items"][0]["spec"]["ingress"], [])
        proof = self.render(*proof_options, "--peer", "control:app.kubernetes.io/name=iori-api")
        reconcile = self.render("vault-projection-reconcile", "--secret", "writer-material-v4", "--attempt", "pass-07")
        self.assertEqual(proof.returncode, 0, proof.stderr)
        self.assertEqual(reconcile.returncode, 0, reconcile.stderr)
        proof_policy, deployment, service = json.loads(proof.stdout)["items"]
        writer_policy, job = json.loads(reconcile.stdout)["items"]
        self.assertEqual([item["kind"] for item in (proof_policy, deployment, service, writer_policy, job)],
                         ["NetworkPolicy", "Deployment", "Service", "NetworkPolicy", "Job"])
        digest = self.metadata["components"][VAULT_PROJECTION_OWNER]["digest"]
        for mode, policy, workload, name, secret in (
            ("proof", proof_policy, deployment, "iori-vault-projection-proof", "proof-material-v2"),
            ("reconcile", writer_policy, job, "iori-vault-projection-reconcile-pass-07", "writer-material-v4"),
        ):
            with self.subTest(mode=mode):
                mount = f"/run/iori/vault-projection-{mode}"
                labels = {
                    "app.kubernetes.io/name": VAULT_PROJECTION_OWNER,
                    "app.kubernetes.io/component": f"vault-projection-{mode}",
                    "app.kubernetes.io/instance": name,
                }
                self.assertEqual(workload["metadata"]["name"], name)
                self.assertEqual(workload["metadata"]["namespace"], "platform")
                self.assertEqual(policy["spec"]["policyTypes"], ["Ingress"])
                self.assertEqual(policy["spec"]["podSelector"], {"matchLabels": labels})
                template = workload["spec"]["template"]
                self.assertEqual(template["metadata"]["labels"], {**labels, "app.kubernetes.io/version": REVISION})
                pod = template["spec"]
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertFalse(pod["enableServiceLinks"])
                self.assertTrue(pod["securityContext"]["runAsNonRoot"])
                self.assertEqual(pod["securityContext"]["runAsUser"], 65532)
                self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
                    "secretName": secret, "defaultMode": 0o440,
                }}])
                container, = pod["containers"]
                self.assertEqual(container["image"], f"registry.example/iori-vault-projection-{mode}@{digest}")
                self.assertEqual(container["args"], ["--mode", mode, "--config", f"{mount}/config.json"])
                self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
                self.assertEqual(container["securityContext"], {
                    "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
                })
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["selector"], proof_policy["spec"]["podSelector"]["matchLabels"])
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])
        proof_container, = deployment["spec"]["template"]["spec"]["containers"]
        self.assertEqual(proof_container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        self.assertEqual(proof_policy["spec"]["ingress"], [{
            "ports": [{"port": 8443, "protocol": "TCP"}],
            "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api"}},
            }],
        }])
        self.assertEqual(writer_policy["spec"]["ingress"], [])
        for field, value in (("parallelism", 1), ("completions", 1), ("backoffLimit", 0), ("podReplacementPolicy", "Failed")):
            self.assertEqual(job["spec"][field], value)
        writer_pod = job["spec"]["template"]["spec"]
        self.assertEqual(writer_pod["restartPolicy"], "Never")
        writer_container, = writer_pod["containers"]
        for field in ("ports", "readinessProbe", "livenessProbe"):
            self.assertNotIn(field, writer_container)

    def test_vault_projection_render_requires_v21_and_dedicated_inputs(self):
        proof = ("vault-projection-proof",)
        writer = ("vault-projection-reconcile", "--attempt", "pass-07")
        secret = ("--secret", "projection-material-v1")
        for options in (proof, writer):
            with self.subTest(options=options):
                result = self.render(*options)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--secret", result.stderr)
        for options in ((*proof, "--service-type", "LoadBalancer"), (*writer, "--peer", "control:role=api"),
                        ("vault-projection-reconcile",), ("vault-projection-reconcile", "--attempt", "bad.attempt")):
            with self.subTest(options=options):
                self.assertEqual(self.render(*options, *secret).returncode, 2)
        self.metadata["components"][VAULT_PROJECTION_OWNER]["digest"] = "sha256:invalid"
        self.update_bundle()
        for options in (proof, writer):
            result = self.render(*options, *secret)
            self.assertEqual(result.returncode, 1)
            self.assertIn(f"invalid image digest for {VAULT_PROJECTION_OWNER}", result.stderr)
        self.downgrade_to_v20()
        for options in (proof, writer):
            result = self.render(*options, *secret)
            self.assertEqual(result.returncode, 1)
            self.assertIn(f"{VAULT_PROJECTION_OWNER} is absent from component release metadata version 20", result.stderr)

    def test_v19_renders_both_separate_workload_services_with_readonly_audit(self):
        self.downgrade_to_v19()
        for operation, component, flag, mount in (
            ("workload-delivery-owner", WORKLOAD_DELIVERY_OWNER, "--config", "/var/run/iori/workload-delivery-owner"),
            ("vault-workload-route", VAULT_ROUTE, "--workload-config", "/var/run/iori/vault-workload-route"),
        ):
            with self.subTest(operation=operation):
                result = self.render(operation, "--secret", "workload-material-v1", "--audit-claim", "cluster-a-metadata",
                                     "--peer", "control:role=workload-reader")
                self.assertEqual(result.returncode, 0, result.stderr)
                policy, deployment, service = json.loads(result.stdout)["items"]
                pod = deployment["spec"]["template"]["spec"]
                container, = pod["containers"]
                digest = self.metadata["components"][component]["digest"]
                self.assertEqual(container["image"], f"registry.example/iori-{operation}@{digest}")
                self.assertEqual(container["args"], [flag, f"{mount}/config.json"])
                self.assertIn({"name": "pod-audit", "mountPath": "/var/run/iori/pod-audit", "readOnly": True}, container["volumeMounts"])
                self.assertIn({"name": "pod-audit", "persistentVolumeClaim": {"claimName": "cluster-a-metadata", "readOnly": True}},
                              pod["volumes"])
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertEqual(len(policy["spec"]["ingress"]), 1)
                self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.downgrade_to_v18()
        result = self.render("vault-workload-route", "--secret", "workload-material-v1", "--audit-claim", "cluster-a-metadata")
        self.assertEqual(result.returncode, 1)
        self.assertIn("version 19 or later", result.stderr)

    def test_placement_owner_renders_single_private_service_and_immutable_profile_rollout(self):
        result = self.render("placement-owner", "--secret", "placement-material-v1", "--pull-secret", "registry-auth")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual([resource["kind"] for resource in (policy, deployment, service)],
                         ["NetworkPolicy", "Deployment", "Service"])
        for resource in (policy, deployment, service):
            self.assertEqual(resource["metadata"]["name"], PLACEMENT_OWNER)
            self.assertEqual(resource["metadata"]["namespace"], "platform")
        spec = deployment["spec"]
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["strategy"], {"type": "Recreate"})
        template = spec["template"]
        self.assertEqual(template["metadata"]["labels"]["app.kubernetes.io/version"], REVISION)
        pod = template["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertNotIn("serviceAccountName", pod)
        self.assertEqual(pod["imagePullSecrets"], [{"name": "registry-auth"}])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        self.assertEqual(pod["volumes"], [{
            "name": "material", "projected": {"defaultMode": 0o440, "sources": [{"secret": {
                "name": "placement-material-v1",
                "items": [{"key": key, "path": key} for key in (
                    "config.json", "policy.json", "tls.crt", "tls.key", "ca.crt", "postgres-dsn", "postgres-ca.crt",
                    "wal-ca.crt", "wal-client.crt", "wal-client.key",
                )],
            }}]},
        }])
        container, = pod["containers"]
        digest = self.metadata["components"][PLACEMENT_OWNER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{PLACEMENT_OWNER}@{digest}")
        self.assertEqual(container["args"], ["--config", f"{PLACEMENT_MOUNT}/config.json", "--kubernetes"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": PLACEMENT_MOUNT, "readOnly": True}])
        self.assertEqual(container["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        for probe in ("readinessProbe", "livenessProbe"):
            self.assertEqual(container[probe]["tcpSocket"], {"port": "https"})
            self.assertNotIn("httpGet", container[probe])
        self.assertEqual(service["spec"], {
            "type": "ClusterIP", "selector": spec["selector"]["matchLabels"],
            "ports": [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}],
        })
        self.assertEqual(policy["spec"], {
            "podSelector": spec["selector"], "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": [],
        })

    def test_placement_owner_allows_only_explicit_peer_selectors_and_requires_secret(self):
        result = self.render("placement-owner")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--secret", result.stderr)
        options = ("placement-owner", "--secret", "placement-material-v2")
        result = self.render(*options, "--peer", "control:app.kubernetes.io/name=iori-api", "--peer", "other:role=controller")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, _ = json.loads(result.stdout)["items"]
        self.assertEqual(policy["spec"]["ingress"], [{
            "ports": [{"port": 8443, "protocol": "TCP"}], "from": [
                {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
                 "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api"}}},
                {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "other"}},
                 "podSelector": {"matchLabels": {"role": "controller"}}},
            ],
        }])
        volume, = deployment["spec"]["template"]["spec"]["volumes"]
        self.assertEqual(volume["projected"]["sources"][0]["secret"]["name"], "placement-material-v2")
        for invalid in ("*:role=controller", "control:role=", "control:role=*", "control:*=controller", "control"):
            with self.subTest(invalid=invalid):
                result = self.render(*options, "--peer", invalid)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_vault_role_owner_mounts_only_its_protected_secret(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual((deployment["kind"], service["kind"]), ("Deployment", "Service"))
        self.assertEqual(deployment["metadata"]["name"], OWNER)
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{OWNER}-material", "defaultMode": 0o440,
        }}])
        container, = pod["containers"]
        digest = self.metadata["components"][OWNER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{OWNER}@{digest}")
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        mount = "/var/run/iori/vault-role-owner"
        self.assertEqual(container["args"], ["--config", f"{mount}/vault-role-owner.json"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_launch_admission_renders_private_digest_pinned_service_and_rolling_deployment(self):
        self.downgrade_to_v31()
        result = self.render("launch-admission")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual((deployment["kind"], service["kind"]), ("Deployment", "Service"))
        self.assertEqual(deployment["metadata"]["name"], LAUNCH_ADMISSION)
        self.assertEqual(service["metadata"]["name"], LAUNCH_ADMISSION)
        self.assertEqual(deployment["spec"]["replicas"], 2)
        self.assertEqual(deployment["spec"]["strategy"], {
            "type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1},
        })
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{LAUNCH_ADMISSION}-material", "defaultMode": 0o440,
        }}])
        container, = pod["containers"]
        digest = self.metadata["components"][LAUNCH_ADMISSION]["digest"]
        self.assertEqual(container["image"], f"registry.example/{LAUNCH_ADMISSION}@{digest}")
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        mount = "/var/run/iori/launch-admission"
        self.assertEqual(container["args"], ["--config", f"{mount}/launch-admission.json"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_v59_launch_admission_uses_certificate_injection_and_exact_api_server_sources(self):
        self.downgrade_to_v59()
        self.assertEqual(self.metadata["version"], 59)
        tls_mount = "/var/run/iori/launch-admission-tls"
        profile = self.root / "launch-admission.json"
        configuration = {
            "version": 1, "namespaces": ["acc0123456789abcdefg"], "vaultAgentImage": "",
            "listen": {
                "address": "0.0.0.0:8443", "certificateFile": f"{tls_mount}/tls.crt",
                "keyFile": f"{tls_mount}/tls.key",
            },
            "jobPodRegistrations": [{"namespace": "acc0123456789abcdefg", "jobName": "approved-job"}],
        }
        profile.write_text(json.dumps(configuration), encoding="utf-8")
        options = ("--issuer", "provider-ca", "--issuer-kind", "ClusterIssuer", "--admission-config", profile)
        for cidr in (None, "192.0.2.0/24", "2001:db8::/64", "0.0.0.0/32", "192.0.2.3"):
            with self.subTest(cidr=cidr):
                sources = () if cidr is None else ("--api-server-cidr", cidr)
                result = self.render("launch-admission", *options, *sources)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--api-server-cidr", result.stderr)

        sources = ("--api-server-cidr", "192.0.2.3/32", "--api-server-cidr", "2001:db8::5/128")
        result = self.render("launch-admission", *options, *sources, "--name", "a" * 53)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at most 52 characters", result.stderr)
        result = self.render("launch-admission", *options, *sources, "--name", "a" * 52)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["items"][1]["metadata"]["name"], f"tls-{'a' * 52}-server")

        result = self.render("launch-admission", *options, *sources, "--secret", "admission-config-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        items = json.loads(result.stdout)["items"]
        policy, cert, deployment, service, identity, mutating, validating = items
        name = f"tls-{LAUNCH_ADMISSION}-server"
        self.assertEqual([item["kind"] for item in items], [
            "NetworkPolicy", "Certificate", "Deployment", "Service", "ServiceAccount",
            "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration",
        ])
        self.assertEqual(policy["spec"], {
            "podSelector": deployment["spec"]["selector"], "policyTypes": ["Ingress"],
            "ingress": [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": [
                {"ipBlock": {"cidr": "192.0.2.3/32"}}, {"ipBlock": {"cidr": "2001:db8::5/128"}},
            ]}],
        })
        self.assertEqual(cert["metadata"], {"name": name, "namespace": "platform"})
        self.assertEqual(cert["spec"], {
            "secretName": name, "dnsNames": [f"{LAUNCH_ADMISSION}.platform.svc"],
            "issuerRef": {"group": "cert-manager.io", "kind": "ClusterIssuer", "name": "provider-ca"},
            "usages": ["server auth"], "privateKey": {"rotationPolicy": "Always"},
        })
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["enableServiceLinks"])
        self.assertFalse(identity["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], identity["metadata"]["name"])
        self.assertEqual(pod["volumes"], [
            {"name": "material", "secret": {"secretName": "admission-config-v1", "defaultMode": 0o440}},
            {"name": "server-tls", "secret": {"secretName": name, "defaultMode": 0o440, "items": [
                {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
            ]}},
        ])
        self.assertEqual(pod["containers"][0]["volumeMounts"], [
            {"name": "material", "mountPath": "/var/run/iori/launch-admission", "readOnly": True},
            {"name": "server-tls", "mountPath": tls_mount, "readOnly": True},
        ])
        digest = self.metadata["components"][CONTROLLER]["digest"]
        self.assertEqual(pod["containers"][0]["image"], f"registry.example/{CONTROLLER}@{digest}")
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        for mode, item, side_effects in (("mutate", mutating, "None"), ("validate", validating, "NoneOnDryRun")):
            webhook, = item["webhooks"]
            self.assertEqual(item["metadata"]["annotations"], {"cert-manager.io/inject-ca-from": f"platform/{name}"})
            self.assertEqual(webhook["clientConfig"], {"service": {
                "name": LAUNCH_ADMISSION, "namespace": "platform", "path": f"/{mode}", "port": 443,
            }})
            self.assertEqual(webhook["failurePolicy"], "Fail")
            self.assertEqual(webhook["sideEffects"], side_effects)
            self.assertNotIn("matchConditions", webhook)
            self.assertEqual(webhook["namespaceSelector"]["matchExpressions"][0]["values"], configuration["namespaces"])
        self.assertEqual(mutating["webhooks"][0]["reinvocationPolicy"], "IfNeeded")
        self.assertEqual(validating["webhooks"][0]["rules"][0]["resources"], ["pods", "pods/ephemeralcontainers"])
        self.assertEqual(validating["webhooks"][0]["rules"][0]["operations"], ["CREATE", "UPDATE"])

        configuration["callerUri"] = "spiffe://example.test/apiserver"
        profile.write_text(json.dumps(configuration), encoding="utf-8")
        result = self.render("launch-admission", *options, *sources)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("profile for server TLS", result.stderr)
        del configuration["callerUri"]

        configuration["vaultAgentImage"] = "fixture-vault-image"
        profile.write_text(json.dumps(configuration), encoding="utf-8")
        result = self.render("launch-admission", *options, *sources)
        self.assertIn("direct-only profile", result.stderr)
        del configuration["jobPodRegistrations"]
        profile.write_text(json.dumps(configuration), encoding="utf-8")
        result = self.render("launch-admission", *options, *sources)
        self.assertEqual(result.returncode, 0, result.stderr)
        mutating, validating = json.loads(result.stdout)["items"][-2:]
        self.assertNotIn("oldObject", mutating["webhooks"][0]["matchConditions"][0]["expression"])
        self.assertIn("oldObject", validating["webhooks"][0]["matchConditions"][0]["expression"])
        self.assertEqual(validating["webhooks"][0]["sideEffects"], "None")

    def test_v32_renders_admission_from_controller_with_separate_runtime_identity(self):
        self.downgrade_to_v32()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.metadata["version"], 32)
        self.assertEqual(set(self.metadata["components"]), set(V32_COMPONENTS))
        self.assertFalse((self.bundle / "oci" / LAUNCH_ADMISSION).exists())
        # These two runbooks changed in v78. Pin archived bytes independently
        # of the current admission implementation and its installation guide.
        for name in V32_DEPLOYMENT_ASSETS:
            self.assertEqual((self.bundle / name).read_bytes(), v77_inputs()[name])
        result = self.render("launch-admission")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, service, identity = json.loads(result.stdout)["items"]
        self.assertEqual([value["kind"] for value in (deployment, service, identity)],
                         ["Deployment", "Service", "ServiceAccount"])
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(identity["metadata"]["name"], LAUNCH_ADMISSION)
        self.assertFalse(identity["automountServiceAccountToken"])
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], LAUNCH_ADMISSION)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{LAUNCH_ADMISSION}-material", "defaultMode": 0o440,
        }}])
        container, = pod["containers"]
        digest = self.metadata["components"][CONTROLLER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{CONTROLLER}@{digest}")
        self.assertEqual(container["args"], ["admission", "--config", "/var/run/iori/launch-admission/launch-admission.json"])

        result = self.render("controller", "--state-claim", "reconcile-state", "--secret", "reconcile-material")
        self.assertEqual(result.returncode, 0, result.stderr)
        controller = json.loads(result.stdout)
        self.assertEqual(controller["kind"], "Deployment")
        pod = controller["spec"]["template"]["spec"]
        container, = pod["containers"]
        self.assertEqual(container["image"], f"registry.example/{CONTROLLER}@{digest}")
        self.assertEqual(container["args"], ["--config", "/var/run/iori/controller/config.json"])
        self.assertNotIn("ports", container)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["volumes"][-1]["persistentVolumeClaim"], {"claimName": "reconcile-state"})

    def test_v32_kubernetes_readback_has_private_listener_and_minimal_kubernetes_rbac(self):
        options = (
            "--name", "readback-a", "--secret", "readback-a-material", "--workload-namespace", "account-a",
            "--workload-service-account", "application-a", "--workload-deployment", "web-a",
            "--kubernetes-token-audience", "kube-api", "--peer", "platform:app=iori-api",
        )
        result = self.render("kubernetes-readback", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        items = json.loads(result.stdout)["items"]
        resources = {item["kind"]: item for item in items}
        self.assertEqual(len(items), 8)
        self.assertEqual(set(resources), {
            "Deployment", "Service", "ServiceAccount", "NetworkPolicy", "Role", "RoleBinding",
            "ClusterRole", "ClusterRoleBinding",
        })
        self.assertEqual(resources["Service"]["spec"]["type"], "ClusterIP")
        policy = resources["NetworkPolicy"]["spec"]
        self.assertEqual(policy["podSelector"], resources["Deployment"]["spec"]["selector"])
        self.assertEqual(policy["ingress"], [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "platform"}},
            "podSelector": {"matchLabels": {"app": "iori-api"}},
        }]}])
        self.assertEqual(resources["ServiceAccount"]["metadata"]["name"], "readback-a")
        self.assertFalse(resources["ServiceAccount"]["automountServiceAccountToken"])
        pod = resources["Deployment"]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertEqual(pod["serviceAccountName"], "readback-a")
        self.assertEqual(pod["volumes"], [
            {"name": "material", "projected": {
                "defaultMode": 0o440, "sources": [{"secret": {"name": "readback-a-material"}}],
            }},
            {"name": "kubernetes-identity", "projected": {"defaultMode": 0o440, "sources": [
                {"serviceAccountToken": {"audience": "kube-api", "expirationSeconds": 600, "path": "token"}},
            ]}},
        ])
        container, = pod["containers"]
        digest = self.metadata["components"][ADAPTER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{ADAPTER}@{digest}")
        self.assertEqual(container["args"], ["kubernetes", "--config", "/var/run/iori/kubernetes/config.json"])
        self.assertEqual(container["volumeMounts"][-1], {
            "name": "kubernetes-identity", "mountPath": "/var/run/iori/kubernetes-identity", "readOnly": True,
        })

        role_name = "readback-a.platform.iori-readback"
        self.assertEqual(resources["ClusterRole"]["metadata"], {"name": role_name})
        self.assertEqual(resources["ClusterRole"]["rules"], [
            {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"], "resourceNames": ["account-a"]},
        ])
        self.assertEqual(resources["Role"]["metadata"], {"name": role_name, "namespace": "account-a"})
        self.assertEqual(resources["Role"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get"], "resourceNames": ["application-a"]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"], "resourceNames": ["web-a"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
            {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
        ])
        for role in ("ClusterRole", "Role"):
            binding = resources[f"{role}Binding"]
            self.assertEqual(binding["metadata"], resources[role]["metadata"])
            self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": role, "name": role_name})
            self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "readback-a", "namespace": "platform"}])
        self.assertEqual(self.render("kubernetes-readback", *options[:-2]).returncode, 2)
        default_identity = self.render("kubernetes-readback", *options, "--name", "default")
        self.assertEqual(default_identity.returncode, 2)
        self.assertIn("must identify a dedicated ServiceAccount", default_identity.stderr)
        tenant_identity = self.render("kubernetes-readback", *options, "--namespace", "account-a")
        self.assertEqual(tenant_identity.returncode, 2)
        self.assertIn("distinct from --workload-namespace", tenant_identity.stderr)
        self.downgrade_to_v31()
        self.assertIn("requires component release metadata version 32", self.render("kubernetes-readback", *options).stderr)

    def assert_workload_services(self, operation, component, other_port="publisher"):
        result = self.render(operation)
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, reader, secondary = json.loads(result.stdout)["items"]
        self.assertEqual((deployment["kind"], reader["kind"], secondary["kind"]), ("Deployment", "Service", "Service"))
        self.assertEqual(deployment["metadata"]["name"], component)
        selector = {"app.kubernetes.io/name": component, "app.kubernetes.io/instance": component}
        self.assertEqual(deployment["spec"]["selector"]["matchLabels"], selector)
        for service, name, port_name, port in ((reader, component, "reader", 8443),
                                                (secondary, f"{component}-{other_port}", other_port, 9443)):
            self.assertEqual(service["metadata"]["name"], name)
            self.assertEqual(service["spec"]["type"], "ClusterIP")
            self.assertEqual(service["spec"]["selector"], selector)
            self.assertEqual(service["spec"]["ports"], [{"name": port_name, "port": port, "targetPort": port_name, "protocol": "TCP"}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        container, = pod["containers"]
        digest = self.metadata["components"][component]["digest"]
        self.assertEqual(container["image"], f"registry.example/{component}@{digest}")
        self.assertEqual(container["ports"], [{"name": "reader", "containerPort": 8443, "protocol": "TCP"},
                                              {"name": other_port, "containerPort": 9443, "protocol": "TCP"}])
        mount = f"/var/run/iori/{operation}"
        self.assertEqual(container["args"], ["--config", f"{mount}/config.json"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        return pod

    def assert_secret_material(self, pod, component):
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{component}-material", "defaultMode": 0o440,
        }}])

    def test_workload_reader_renders_two_private_services_and_protected_material(self):
        pod = self.assert_workload_services("workload-readback", WORKLOAD)
        self.assert_secret_material(pod, WORKLOAD)

    def test_routed_workload_sampler_has_one_private_listener_and_projected_read_token(self):
        result = self.render("routed-workload-sampler", "--name", "sampler-slot-b", "--secret", "sampler-material",
                             "--service-account", "sampler", "--kubernetes-token-audience", "kube-api",
                             "--peer", "controllers:app=iori-controller")
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual([policy["kind"], deployment["kind"], service["kind"]], ["NetworkPolicy", "Deployment", "Service"])
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(policy["spec"]["egress"], [])
        source, = policy["spec"]["ingress"][0]["from"]
        self.assertEqual(source["namespaceSelector"]["matchLabels"], {"kubernetes.io/metadata.name": "controllers"})
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "sampler")
        self.assertFalse(pod["automountServiceAccountToken"])
        container, = pod["containers"]
        self.assertEqual(container["args"], ["--sampler-config", "/var/run/iori/workload-readback/sampler.json"])
        self.assertTrue(container["image"].endswith(self.metadata["components"][WORKLOAD]["digest"]))
        volume, = pod["volumes"]
        self.assertEqual(volume["projected"]["sources"], [
            {"secret": {"name": "sampler-material"}},
            {"serviceAccountToken": {"audience": "kube-api", "expirationSeconds": 600, "path": "kubernetes-token"}},
        ])

    def test_v34_ordinary_sampler_has_a_separate_read_only_identity_and_exact_upstreams(self):
        operation = "ordinary-workload-sampler"
        options = (
            "--name", "ordinary-web", "--secret", "ordinary-web-v1", "--workload-namespace", "account-a",
            "--workload-service-account", "application-a", "--workload-deployment", "web-a",
            "--workload-node", "node-b", "--workload-node", "node-a.example", "--kubernetes-token-audience", "kube-api",
            "--peer", "platform:app=iori-controller", "--dns-peer", "kube-system:k8s-app=kube-dns",
        )
        endpoints = ("--egress-endpoint", "10.43.0.1:443", "--egress-endpoint", "state:app=reader:8443",
                     "--egress-endpoint", "[fd01::5]:443")
        # This fixture was downgraded through v78, the last release before local-only effects.
        package_renderer = self.assert_packaged_renderer(v78_inputs()["scripts/render-release-components.py"])
        result = subprocess.run([
            sys.executable, "-IB", package_renderer, operation, "--release", self.release,
            "--namespace", "platform", "--image-repository", f"registry.example/{WORKLOAD}", *options, *endpoints,
        ], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        items = json.loads(result.stdout)["items"]
        resources = {item["kind"]: item for item in items}
        self.assertEqual((len(items), set(resources)), (8, {
            "Deployment", "Service", "ServiceAccount", "NetworkPolicy", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding",
        }))
        policy = resources["NetworkPolicy"]["spec"]
        selector = resources["Deployment"]["spec"]["selector"]
        self.assertEqual(policy["podSelector"], selector)
        self.assertEqual(resources["Service"]["spec"]["type"], "ClusterIP")
        self.assertEqual(resources["Service"]["spec"]["selector"], selector["matchLabels"])
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "platform"}},
            "podSelector": {"matchLabels": {"app": "iori-controller"}},
        }]}])
        self.assertEqual(policy["egress"], [
            {"to": [{"ipBlock": {"cidr": "10.43.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "state"}},
                     "podSelector": {"matchLabels": {"app": "reader"}}}], "ports": [{"protocol": "TCP", "port": 8443}]},
            {"to": [{"ipBlock": {"cidr": "fd01::5/128"}}], "ports": [{"protocol": "TCP", "port": 443}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"protocol": protocol, "port": 53} for protocol in ("UDP", "TCP")]},
        ])
        deployment = resources["Deployment"]["spec"]
        self.assertEqual(deployment["replicas"], 1)
        self.assertEqual(deployment["strategy"], {"type": "Recreate"})
        pod = deployment["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertFalse(resources["ServiceAccount"]["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], resources["ServiceAccount"]["metadata"]["name"])
        container, = pod["containers"]
        self.assertEqual(container["args"], [
            "--native-sampler-config", "/var/run/iori/workload-readback/sampler.json", "--native-sampler-serve",
        ])
        self.assertEqual(container["image"], f"registry.example/{WORKLOAD}@{self.metadata['components'][WORKLOAD]['digest']}")
        self.assertEqual(container["volumeMounts"][-1]["mountPath"], "/var/run/iori/kubernetes-identity")
        self.assertEqual(pod["volumes"][-1]["projected"]["sources"], [{
            "serviceAccountToken": {"audience": "kube-api", "path": "token", "expirationSeconds": 600},
        }])
        self.assertEqual(resources["ClusterRole"]["rules"], [
            {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"], "resourceNames": ["account-a"]},
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"], "resourceNames": ["node-a.example", "node-b"]},
        ])
        rules = {rule["resources"][0]: rule for rule in resources["Role"]["rules"]}
        self.assertEqual(set(rules), {"serviceaccounts", "deployments", "pods", "replicasets"})
        self.assertEqual(rules["serviceaccounts"]["resourceNames"], ["application-a"])
        self.assertEqual(rules["deployments"]["resourceNames"], ["web-a"])
        self.assertEqual(rules["pods"]["verbs"], ["list"])
        for kind in ("ClusterRoleBinding", "RoleBinding"):
            self.assertEqual(resources[kind]["subjects"], [
                {"kind": "ServiceAccount", "name": "ordinary-web", "namespace": "platform"},
            ])
        watcher = self.render(operation, *options, *endpoints, "--watch-pods")
        self.assertEqual(watcher.returncode, 0, watcher.stderr)
        role = next(item for item in json.loads(watcher.stdout)["items"] if item["kind"] == "Role")
        pods = next(rule for rule in role["rules"] if rule["resources"] == ["pods"])
        self.assertEqual(pods["verbs"], ["list", "watch"])

        self.assertEqual(self.render(operation, *options).returncode, 2)
        self.assertEqual(self.render(operation, *options, "--egress-endpoint", "10.43.0.0/16:443").returncode, 2)
        self.assertEqual(self.render(operation, *options, *endpoints, "--workload-namespace", "platform").returncode, 2)
        self.assertEqual(self.render(operation, *options, *endpoints, "--name", "default").returncode, 2)
        self.downgrade_to_v33()
        self.assertIn("requires component release metadata version 34", self.render(operation, *options, *endpoints).stderr)

    def test_workload_plan_owner_renders_two_private_services_and_protected_material(self):
        pod = self.assert_workload_services("workload-plan-owner", WORKLOAD_PLAN_OWNER)
        self.assert_secret_material(pod, WORKLOAD_PLAN_OWNER)
        self.assertEqual(self.render("workload-plan-owner", "--service-type", "LoadBalancer").returncode, 2)

    def test_kaname_history_owner_renders_private_service_and_dedicated_material(self):
        self.downgrade_to_v30()
        operation = "kaname-history-owner"
        options = ("--secret", "history-material-v1", "--peer", "iam:app=kaname")
        result = self.render(operation, *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual([policy["kind"], deployment["kind"], service["kind"]], ["NetworkPolicy", "Deployment", "Service"])
        selector = deployment["spec"]["selector"]["matchLabels"]
        self.assertEqual(service["spec"], {"type": "ClusterIP", "selector": selector,
                          "ports": [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}]})
        self.assertEqual(policy["spec"]["podSelector"], {"matchLabels": selector})
        self.assertEqual(policy["spec"]["ingress"], [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "iam"}},
            "podSelector": {"matchLabels": {"app": "kaname"}},
        }]}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        container, = pod["containers"]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertTrue(container["image"].endswith(self.metadata["components"][KANAME_HISTORY_OWNER]["digest"]))
        self.assertEqual(container["args"], ["--config", "/var/run/iori/kaname-history-owner/config.json"])
        volume, = pod["volumes"]
        self.assertEqual(volume["projected"]["defaultMode"], 0o440)
        source, = volume["projected"]["sources"]
        self.assertEqual(source["secret"]["name"], "history-material-v1")
        self.assertEqual({item["key"] for item in source["secret"]["items"]}, {
            "config.json", "tls.crt", "tls.key", "kaname-client-ca.pem",
            "etcd-ca.pem", "etcd-reader.crt", "etcd-reader.key", "signing.key",
        })
        for index in range(0, len(options), 2):
            partial = self.render(operation, *options[:index], *options[index + 2:])
            self.assertEqual(partial.returncode, 2)
            self.assertIn(options[index], partial.stderr)
        self.assertEqual(self.render(operation, *options, "--service-type", "LoadBalancer").returncode, 2)

    def test_workload_profile_owner_renders_one_private_service_and_dedicated_token(self):
        options = ("--secret", "profile-material", "--service-account", "profile-reader",
                   "--kubernetes-token-audience", "kube-api", "--peer", "control:app=guard")
        result = self.render("workload-profile-owner", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        policy, deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual([policy["kind"], deployment["kind"], service["kind"]], ["NetworkPolicy", "Deployment", "Service"])
        self.assertEqual(service["spec"], {
            "type": "ClusterIP",
            "selector": deployment["spec"]["selector"]["matchLabels"],
            "ports": [{"name": "reader", "port": 8443, "targetPort": "reader", "protocol": "TCP"}],
        })
        self.assertEqual(policy["spec"]["ingress"], [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "control"}},
            "podSelector": {"matchLabels": {"app": "guard"}},
        }]}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "profile-reader")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        container, = pod["containers"]
        self.assertEqual(container["args"], ["--config", "/var/run/iori/workload-profile-owner/config.json"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(container["ports"], [{"name": "reader", "containerPort": 8443, "protocol": "TCP"}])
        volume, = pod["volumes"]
        secret, token = volume["projected"]["sources"]
        self.assertEqual(secret["secret"]["name"], "profile-material")
        self.assertEqual({item["key"] for item in secret["secret"]["items"]}, {
            "config.json", "tls.crt", "tls.key", "guard-ca.crt", "coordinator-ca.crt",
            "coordinator-client.crt", "coordinator-client.key", "kubernetes-ca.crt", "receipt.seed",
        })
        self.assertEqual(token["serviceAccountToken"], {
            "audience": "kube-api", "expirationSeconds": 600, "path": "kubernetes-token",
        })
        for index in range(0, len(options), 2):
            partial = self.render("workload-profile-owner", *options[:index], *options[index + 2:])
            self.assertEqual(partial.returncode, 2)
            self.assertIn(options[index], partial.stderr)
        self.assertEqual(self.render("workload-profile-owner", *options, "--service-type", "LoadBalancer").returncode, 2)

    def test_workload_effect_owner_renders_two_private_services_and_protected_material(self):
        pod = self.assert_workload_services("workload-effect-owner", WORKLOAD_EFFECT_OWNER, other_port="controller")
        self.assertNotIn("serviceAccountName", pod)
        self.assertEqual(pod["volumes"], [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [{"secret": {"name": f"{WORKLOAD_EFFECT_OWNER}-material"}}],
        }}])
        self.assertEqual(pod["securityContext"]["runAsUser"], 65532)
        self.assertEqual(pod["securityContext"]["runAsGroup"], 65532)
        container, = pod["containers"]
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]})
        for service_type in ("LoadBalancer", "NodePort"):
            self.assertEqual(self.render("workload-effect-owner", "--service-type", service_type).returncode, 2)

    def test_workload_effect_owner_projects_token_only_for_explicit_account_and_audience(self):
        service_account = ("--service-account", "workload-slot-operator")
        audience = ("--kubernetes-token-audience", "https://kubernetes.default.svc")
        for incomplete in (service_account, audience):
            with self.subTest(incomplete=incomplete):
                result = self.render("workload-effect-owner", *incomplete)
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be set together", result.stderr)
        result = self.render("workload-effect-owner", *service_account, *audience,
                             "--name", "a" * 52, "--secret", "owner-profile")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, _, controller = json.loads(result.stdout)["items"]
        self.assertEqual(controller["metadata"]["name"], "a" * 52 + "-controller")
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], service_account[1])
        self.assertEqual(pod["volumes"], [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [
                {"secret": {"name": "owner-profile"}},
                {"serviceAccountToken": {"audience": audience[1], "expirationSeconds": 600, "path": "kubernetes-token"}},
            ],
        }}])
        self.assertEqual(self.render("workload-effect-owner", "--name", "a" * 53).returncode, 2)

    def test_job_effect_owner_renders_private_services_and_optional_webhook(self):
        pod = self.assert_workload_services("job-effect-owner", JOB_EFFECT_OWNER, other_port="controller")
        self.assertNotIn("serviceAccountName", pod)
        self.assertEqual(pod["volumes"], [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [{"secret": {"name": f"{JOB_EFFECT_OWNER}-material"}}],
        }}])
        result = self.render("job-effect-owner", "--with-webhook", "--name", "job-arbiter")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, reader, controller, webhook = json.loads(result.stdout)["items"]
        self.assertEqual([item["metadata"]["name"] for item in (deployment, reader, controller, webhook)],
                         ["job-arbiter", "job-arbiter", "job-arbiter-controller", "job-arbiter-webhook"])
        self.assertEqual(webhook["spec"]["type"], "ClusterIP")
        self.assertEqual(webhook["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(webhook["spec"]["ports"], [{"name": "webhook", "port": 443, "targetPort": "webhook", "protocol": "TCP"}])
        container, = deployment["spec"]["template"]["spec"]["containers"]
        self.assertEqual(container["ports"][-1], {"name": "webhook", "containerPort": 10443, "protocol": "TCP"})
        for service_type in ("LoadBalancer", "NodePort"):
            self.assertEqual(self.render("job-effect-owner", "--service-type", service_type).returncode, 2)

    def test_job_effect_owner_projects_writer_token_only_for_explicit_account_and_audience(self):
        service_account = ("--service-account", "job-writer")
        audience = ("--kubernetes-token-audience", "https://kubernetes.default.svc")
        for incomplete in (service_account, audience):
            with self.subTest(incomplete=incomplete):
                result = self.render("job-effect-owner", *incomplete)
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be set together", result.stderr)
        result = self.render("job-effect-owner", *service_account, *audience, "--name", "a" * 52)
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, _, controller = json.loads(result.stdout)["items"]
        self.assertEqual(controller["metadata"]["name"], "a" * 52 + "-controller")
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], service_account[1])
        self.assertEqual(pod["volumes"][0]["projected"]["sources"][1], {"serviceAccountToken": {
            "audience": audience[1], "expirationSeconds": 600, "path": "kubernetes-token",
        }})
        self.assertEqual(self.render("job-effect-owner", "--name", "a" * 53).returncode, 2)

    def test_workload_service_names_have_space_for_publisher_service(self):
        for operation in ("workload-readback", "workload-plan-owner"):
            with self.subTest(operation=operation):
                result = self.render(operation, "--name", "a" * 53, "--secret", "owner-tls")
                self.assertEqual(result.returncode, 0, result.stderr)
                deployment, reader, publisher = json.loads(result.stdout)["items"]
                self.assertEqual(reader["metadata"]["name"], "a" * 53)
                self.assertEqual(publisher["metadata"]["name"], "a" * 53 + "-publisher")
                pod = deployment["spec"]["template"]["spec"]
                self.assertEqual(pod["volumes"][0]["secret"]["secretName"], "owner-tls")
                self.assertEqual(self.render(operation, "--name", "a" * 54).returncode, 2)

    def assert_signed_evidence_requires_component(self, components):
        prepare_index = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["prepare_index"]
        evidence = self.root / "release-evidence"
        (evidence / "sbom").mkdir(parents=True)
        (evidence / "provenance").mkdir()
        args = argparse.Namespace(bundle=self.bundle, evidence=evidence, revision=REVISION)
        for directory, suffix in (("sbom", ".spdx.json"), ("provenance", ".sigstore.json")):
            with self.subTest(directory=directory):
                for name in components[:-1]:
                    (evidence / directory / (name + suffix)).touch()
                with self.assertRaisesRegex(ValueError, f"unexpected {directory} inventory"):
                    prepare_index(args, None, None, [], self.root)
                (evidence / directory / (components[-1] + suffix)).touch()

    def test_v4_signed_evidence_requires_owner_sbom_and_provenance(self):
        self.downgrade_to_v4()
        self.assert_signed_evidence_requires_component(V4_COMPONENTS)

    def test_v5_signed_evidence_requires_workload_reader_sbom_and_provenance(self):
        self.downgrade_to_v5()
        self.assert_signed_evidence_requires_component(V5_COMPONENTS)

    def test_v6_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v6()
        self.assert_signed_evidence_requires_component(V6_COMPONENTS)

    def test_v7_signed_evidence_requires_launcher_sbom_and_provenance(self):
        self.downgrade_to_v7()
        self.assert_signed_evidence_requires_component(V7_COMPONENTS)

    def test_v8_signed_evidence_requires_launcher_image_sbom_and_provenance(self):
        self.downgrade_to_v8()
        self.assert_signed_evidence_requires_component(V8_COMPONENTS)

    def test_v9_signed_evidence_requires_admission_sbom_and_provenance(self):
        self.downgrade_to_v9()
        self.assert_signed_evidence_requires_component(V9_COMPONENTS)

    def test_v10_signed_evidence_requires_workload_plan_owner_sbom_and_provenance(self):
        self.downgrade_to_v10()
        self.assert_signed_evidence_requires_component(V10_COMPONENTS)

    def test_v11_signed_evidence_requires_workload_effect_owner_sbom_and_provenance(self):
        self.downgrade_to_v11()
        self.assert_signed_evidence_requires_component(V11_COMPONENTS)

    def test_v12_signed_evidence_requires_job_effect_owner_sbom_and_provenance(self):
        self.downgrade_to_v12()
        self.assert_signed_evidence_requires_component(V12_COMPONENTS)

    def test_v13_signed_evidence_requires_api_sbom_and_provenance(self):
        self.downgrade_to_v13()
        self.assert_signed_evidence_requires_component(V13_COMPONENTS)

    def test_v14_signed_evidence_requires_placement_owner_sbom_and_provenance(self):
        self.downgrade_to_v14()
        self.assert_signed_evidence_requires_component(V14_COMPONENTS)

    def test_v15_signed_evidence_requires_retired_route_owner_sbom_and_provenance(self):
        self.downgrade_to_v15()
        self.assert_signed_evidence_requires_component(V15_COMPONENTS)

    def test_v16_signed_evidence_requires_route_effect_owner_sbom_and_provenance(self):
        self.downgrade_to_v16()
        self.assert_signed_evidence_requires_component(V16_COMPONENTS)

    def test_v17_signed_evidence_requires_runtime_guard_sbom_and_provenance(self):
        self.downgrade_to_v17()
        self.assert_signed_evidence_requires_component(V17_COMPONENTS)

    def test_v18_signed_evidence_requires_vault_route_sbom_and_provenance(self):
        self.downgrade_to_v18()
        self.assert_signed_evidence_requires_component(V18_COMPONENTS)

    def test_v19_signed_evidence_requires_workload_delivery_owner(self):
        self.downgrade_to_v19()
        self.assert_signed_evidence_requires_component(V19_COMPONENTS)

    def test_v20_signed_evidence_requires_same_components_as_v19(self):
        self.downgrade_to_v20()
        self.assert_signed_evidence_requires_component(V19_COMPONENTS)

    def test_v21_signed_evidence_requires_vault_projection_owner(self):
        self.downgrade_to_v21()
        self.assert_signed_evidence_requires_component(V21_COMPONENTS)

    def test_v22_signed_evidence_requires_workload_profile_owner(self):
        self.downgrade_to_v22()
        self.assert_signed_evidence_requires_component(V22_COMPONENTS)

    def test_v23_signed_evidence_requires_kaname_history_owner(self):
        self.downgrade_to_v23()
        self.assert_signed_evidence_requires_component(V23_COMPONENTS)

    def test_v24_signed_evidence_requires_same_components_as_v23(self):
        self.downgrade_to_v24()
        self.assert_signed_evidence_requires_component(V23_COMPONENTS)

    def test_v25_signed_evidence_requires_controller_sbom_and_provenance(self):
        self.downgrade_to_v25()
        self.assert_signed_evidence_requires_component(V25_COMPONENTS)

    def test_v26_signed_evidence_requires_controller_sbom_and_provenance(self):
        self.downgrade_to_v26()
        self.assert_signed_evidence_requires_component(V25_COMPONENTS)

    def test_v27_signed_evidence_requires_controller_sbom_and_provenance(self):
        self.downgrade_to_v27()
        self.assert_signed_evidence_requires_component(V25_COMPONENTS)

    def test_v28_signed_evidence_requires_controller_sbom_and_provenance(self):
        self.downgrade_to_v28()
        self.assert_signed_evidence_requires_component(V25_COMPONENTS)

    def test_v29_signed_evidence_requires_the_unified_cli_inventory(self):
        self.downgrade_to_v29()
        self.assert_signed_evidence_requires_component(V29_COMPONENTS)

    def test_v30_signed_evidence_requires_the_shared_adapter(self):
        self.downgrade_to_v30()
        self.assert_signed_evidence_requires_component(V30_COMPONENTS)

    def test_v31_signed_evidence_requires_the_shared_authority(self):
        self.downgrade_to_v31()
        components = tuple(name for name in V31_COMPONENTS if name != WAL_OWNER)
        self.assert_signed_evidence_requires_component((*components, WAL_OWNER))

    def test_v32_signed_evidence_requires_the_shared_controller(self):
        self.downgrade_to_v32()
        components = tuple(name for name in V32_COMPONENTS if name != CONTROLLER)
        self.assert_signed_evidence_requires_component((*components, CONTROLLER))

    def assert_provenance_binds_image_name_and_manifest_digest(self, component, other_name, other_digest):
        verify_statement = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["verify_statement"]
        digest = self.metadata["components"][component]["digest"].removeprefix("sha256:")
        policy = {"builderId": "builder", "buildType": "build", "externalParameters": {}, "sourceUri": "source"}
        statement = {
            "_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {"buildType": "build", "externalParameters": {}, "resolvedDependencies": [
                    {"uri": "source", "digest": {"gitCommit": REVISION}},
                ]},
                "runDetails": {"builder": {"id": "builder"}},
            },
        }
        envelope = {"payloadType": "application/vnd.in-toto+json", "signatures": [{}]}
        for name, sha in ((component, digest), (other_name, digest), (component, other_digest)):
            with self.subTest(name=name, digest=sha):
                statement["subject"] = [{"name": name, "digest": {"sha256": sha}}]
                envelope["payload"] = base64.b64encode(json.dumps(statement).encode())
                if (name, sha) == (component, digest):
                    verify_statement(envelope, component, digest, REVISION, policy)
                else:
                    with self.assertRaisesRegex(ValueError, f"provenance subject mismatch: {component}"):
                        verify_statement(envelope, component, digest, REVISION, policy)

    def test_v8_provenance_binds_launcher_image_name_and_manifest_digest(self):
        self.downgrade_to_v8()
        self.assert_provenance_binds_image_name_and_manifest_digest(
            LAUNCH_INIT, LAUNCH, self.metadata["components"][LAUNCH]["sha256"],
        )

    def test_v9_provenance_binds_admission_image_name_and_manifest_digest(self):
        self.downgrade_to_v9()
        self.assert_provenance_binds_image_name_and_manifest_digest(
            LAUNCH_ADMISSION, LAUNCH_INIT, self.metadata["components"][LAUNCH_INIT]["digest"].removeprefix("sha256:"),
        )

    def test_v10_provenance_binds_workload_plan_owner_image_name_and_manifest_digest(self):
        self.downgrade_to_v10()
        self.assert_provenance_binds_image_name_and_manifest_digest(
            WORKLOAD_PLAN_OWNER, WORKLOAD, self.metadata["components"][WORKLOAD]["digest"].removeprefix("sha256:"),
        )

    def test_v11_provenance_binds_workload_effect_owner_image_name_and_manifest_digest(self):
        self.downgrade_to_v11()
        plan_owner = self.metadata["components"][WORKLOAD_PLAN_OWNER]
        self.assert_provenance_binds_image_name_and_manifest_digest(
            WORKLOAD_EFFECT_OWNER, WORKLOAD_PLAN_OWNER, plan_owner["digest"].removeprefix("sha256:"),
        )

    def test_v12_provenance_binds_job_effect_owner_image_name_and_manifest_digest(self):
        self.downgrade_to_v12()
        previous_owner = self.metadata["components"][WORKLOAD_EFFECT_OWNER]
        self.assert_provenance_binds_image_name_and_manifest_digest(
            JOB_EFFECT_OWNER, WORKLOAD_EFFECT_OWNER, previous_owner["digest"].removeprefix("sha256:"),
        )

    def test_v13_provenance_binds_api_image_name_and_manifest_digest(self):
        self.downgrade_to_v13()
        self.assert_provenance_binds_image_name_and_manifest_digest(
            API, "iori", self.metadata["components"]["iori"]["sha256"],
        )

    def test_v25_provenance_binds_controller_image_name_and_manifest_digest(self):
        self.assert_provenance_binds_image_name_and_manifest_digest(
            CONTROLLER, API, self.metadata["components"][API]["digest"].removeprefix("sha256:"),
        )

    def test_v14_provenance_binds_placement_owner_image_name_and_manifest_digest(self):
        self.assert_provenance_binds_image_name_and_manifest_digest(
            PLACEMENT_OWNER, API, self.metadata["components"][API]["digest"].removeprefix("sha256:"),
        )

    def assert_sbom_build_scans_every_component(self, components):
        build = runpy.run_path(str(SCRIPTS / "build-release-sbom.py"))["build"]
        output = self.root / "sbom-output"
        scanned = []

        def generate(_scanner, _config, _environment, _bundle, name, entry, revision, go_version, _timestamp):
            self.assertEqual(entry, self.metadata["components"][name])
            self.assertEqual(revision, REVISION)
            self.assertEqual(go_version, "go1.26.12")
            scanned.append(name)
            return json.dumps({"fixture": name})

        with patch.dict(build.__globals__, {"install_scanner": lambda *_: (None, None, None), "generate": generate}):
            self.assertEqual(build(self.bundle, REVISION, None, output), output)
        self.assertEqual(scanned, sorted(components))
        self.assertEqual({path.name for path in output.iterdir()}, {f"{name}.spdx.json" for name in components})

    def test_v5_sbom_build_scans_every_component(self):
        self.downgrade_to_v5()
        self.assert_sbom_build_scans_every_component(V5_COMPONENTS)

    def test_v6_sbom_build_scans_every_component(self):
        self.downgrade_to_v6()
        self.assert_sbom_build_scans_every_component(V6_COMPONENTS)

    def test_v7_sbom_build_scans_every_component(self):
        self.downgrade_to_v7()
        self.assert_sbom_build_scans_every_component(V7_COMPONENTS)

    def test_v8_sbom_build_scans_every_component(self):
        self.downgrade_to_v8()
        self.assert_sbom_build_scans_every_component(V8_COMPONENTS)

    def test_v9_sbom_build_scans_every_component(self):
        self.downgrade_to_v9()
        self.assert_sbom_build_scans_every_component(V9_COMPONENTS)

    def test_v10_sbom_build_scans_every_component(self):
        self.downgrade_to_v10()
        self.assert_sbom_build_scans_every_component(V10_COMPONENTS)

    def test_v11_sbom_build_scans_every_component(self):
        self.downgrade_to_v11()
        self.assert_sbom_build_scans_every_component(V11_COMPONENTS)

    def test_v12_sbom_build_scans_every_component(self):
        self.downgrade_to_v12()
        self.assert_sbom_build_scans_every_component(V12_COMPONENTS)

    def test_v13_sbom_build_scans_every_component(self):
        self.downgrade_to_v13()
        self.assert_sbom_build_scans_every_component(V13_COMPONENTS)

    def test_v14_sbom_build_scans_every_component(self):
        self.downgrade_to_v14()
        self.assert_sbom_build_scans_every_component(V14_COMPONENTS)

    def test_v15_sbom_build_scans_every_component(self):
        self.downgrade_to_v15()
        self.assert_sbom_build_scans_every_component(V15_COMPONENTS)

    def test_v16_sbom_build_scans_every_component(self):
        self.downgrade_to_v16()
        self.assert_sbom_build_scans_every_component(V16_COMPONENTS)

    def test_v17_sbom_build_scans_every_component(self):
        self.downgrade_to_v17()
        self.assert_sbom_build_scans_every_component(V17_COMPONENTS)

    def test_v18_sbom_build_scans_every_component(self):
        self.downgrade_to_v18()
        self.assert_sbom_build_scans_every_component(V18_COMPONENTS)

    def test_v19_sbom_build_scans_every_component(self):
        self.downgrade_to_v19()
        self.assert_sbom_build_scans_every_component(V19_COMPONENTS)

    def test_v20_sbom_build_scans_every_component(self):
        self.downgrade_to_v20()
        self.assert_sbom_build_scans_every_component(V19_COMPONENTS)

    def test_v21_sbom_build_scans_every_component(self):
        self.downgrade_to_v21()
        self.assert_sbom_build_scans_every_component(V21_COMPONENTS)

    def test_v22_sbom_build_scans_every_component(self):
        self.downgrade_to_v22()
        self.assert_sbom_build_scans_every_component(V22_COMPONENTS)

    def test_v23_sbom_build_scans_every_component(self):
        self.downgrade_to_v23()
        self.assert_sbom_build_scans_every_component(V23_COMPONENTS)

    def test_v24_sbom_build_scans_same_components_as_v23(self):
        self.downgrade_to_v24()
        self.assert_sbom_build_scans_every_component(V23_COMPONENTS)

    def test_v25_sbom_build_scans_controller_and_preexisting_components(self):
        self.downgrade_to_v25()
        self.assert_sbom_build_scans_every_component(V25_COMPONENTS)

    def test_v29_sbom_build_scans_the_unified_cli_inventory(self):
        self.downgrade_to_v29()
        self.assert_sbom_build_scans_every_component(V29_COMPONENTS)

    def test_v30_sbom_build_scans_the_shared_adapter(self):
        self.downgrade_to_v30()
        self.assert_sbom_build_scans_every_component(V30_COMPONENTS)

    def test_v31_sbom_build_scans_the_shared_authority(self):
        self.downgrade_to_v31()
        self.assert_sbom_build_scans_every_component(V31_COMPONENTS)

    def test_v32_sbom_build_scans_the_shared_controller(self):
        self.downgrade_to_v32()
        self.assert_sbom_build_scans_every_component(V32_COMPONENTS)

    def assert_sbom_reconciles_go_target_under_image_subject(self, component, command):
        generate = runpy.run_path(str(SCRIPTS / "build-release-sbom.py"))["generate"]
        entry = self.metadata["components"][component]
        build_info = self.bundle / entry["buildInfo"]["path"]
        build_info.write_text(
            f"\tpath\tgithub.com/PRO-Robotech/iori/cmd/{command}\n"
            "\tmod\tgithub.com/PRO-Robotech/iori\t(devel)\n"
            "\tdep\tgolang.org/x/sys\tv0.49.0\n", encoding="utf-8",
        )
        spdx = {"documentNamespace": "scanner namespace", "creationInfo": {}}
        scanner_output = argparse.Namespace(stdout=json.dumps(spdx).encode())
        manifest_digest = entry["digest"].removeprefix("sha256:")

        def validate_subject(_document, name, digest, modules):
            self.assertEqual((name, digest), (component, manifest_digest))
            self.assertEqual(modules, {("github.com/PRO-Robotech/iori", "UNKNOWN"),
                                       ("stdlib", "go1.26.12"), ("golang.org/x/sys", "v0.49.0")})
            return "SPDXRef-IMAGE"

        with (patch.dict(generate.__globals__, {"validate_subject": validate_subject}),
              patch.object(subprocess, "run", return_value=scanner_output) as scan):
            output = generate("syft", "syft.yaml", {}, self.bundle, component, entry, REVISION,
                              "go1.26.12", "2026-12-04T00:00:00Z")
            self.assertEqual(scan.call_args.args[0][:8], [
                "syft", "scan", f"oci/{component}", "--from", "oci-dir", "--source-name", component, "--config",
            ])
        self.assertIn(f"/{component}/{manifest_digest}/", json.loads(output)["documentNamespace"])

    def test_v8_sbom_reconciles_launcher_target_under_image_subject(self):
        self.downgrade_to_v8()
        self.assert_sbom_reconciles_go_target_under_image_subject(LAUNCH_INIT, LAUNCH)

    def test_v9_sbom_reconciles_admission_target_under_image_subject(self):
        self.downgrade_to_v9()
        self.assert_sbom_reconciles_go_target_under_image_subject(LAUNCH_ADMISSION, LAUNCH_ADMISSION)

    def test_v10_sbom_reconciles_workload_plan_owner_target_under_image_subject(self):
        self.downgrade_to_v10()
        self.assert_sbom_reconciles_go_target_under_image_subject(WORKLOAD_PLAN_OWNER, WORKLOAD_PLAN_OWNER)

    def test_v11_sbom_reconciles_workload_effect_owner_target_under_image_subject(self):
        self.downgrade_to_v11()
        self.assert_sbom_reconciles_go_target_under_image_subject(WORKLOAD_EFFECT_OWNER, WORKLOAD_EFFECT_OWNER)


    def test_v12_sbom_reconciles_job_effect_owner_target_under_image_subject(self):
        self.downgrade_to_v12()
        self.assert_sbom_reconciles_go_target_under_image_subject(JOB_EFFECT_OWNER, JOB_EFFECT_OWNER)

    def test_v13_sbom_reconciles_api_target_under_image_subject(self):
        self.downgrade_to_v13()
        self.assert_sbom_reconciles_go_target_under_image_subject(API, API)

    def test_v14_sbom_reconciles_placement_owner_target_under_image_subject(self):
        self.assert_sbom_reconciles_go_target_under_image_subject(PLACEMENT_OWNER, PLACEMENT_OWNER)

    def test_v15_sbom_reconciles_retired_route_owner_target_under_image_subject(self):
        self.assert_sbom_reconciles_go_target_under_image_subject(RETIRED_ROUTE_OWNER, RETIRED_ROUTE_OWNER)

    def test_v16_sbom_reconciles_route_effect_owner_target_under_image_subject(self):
        self.assert_sbom_reconciles_go_target_under_image_subject(ROUTE_EFFECT_OWNER, ROUTE_EFFECT_OWNER)

    def test_v18_sbom_reconciles_vault_route_target_under_image_subject(self):
        self.downgrade_to_v18()
        self.assert_sbom_reconciles_go_target_under_image_subject(VAULT_ROUTE, VAULT_ROUTE)

    def test_v25_sbom_reconciles_controller_target_under_image_subject(self):
        self.assert_sbom_reconciles_go_target_under_image_subject(CONTROLLER, CONTROLLER)

    def test_v41_sbom_reconciles_native_cli_under_admin_image_subject(self):
        self.downgrade_to_v41()
        self.assert_sbom_reconciles_go_target_under_image_subject(ADMIN, "iori")

    def test_v42_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v42()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v43_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v43()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v44_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v44()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v45_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v45()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v52_signed_evidence_keeps_the_v50_component_set(self):
        self.downgrade_to_v52()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v53_signed_evidence_keeps_the_v52_component_set(self):
        self.downgrade_to_v53()
        self.assertEqual(self.metadata["version"], 53)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v73_signed_evidence_keeps_the_v72_component_set(self):
        self.assertEqual(self.metadata["version"], 73)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v72_signed_evidence_keeps_the_v71_component_set(self):
        self.downgrade_to_v72()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v71_signed_evidence_keeps_the_v70_component_set(self):
        self.downgrade_to_v71()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v70_signed_evidence_keeps_the_v69_component_set(self):
        self.downgrade_to_v70()
        self.assertEqual(self.metadata["version"], 70)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v69_signed_evidence_keeps_the_v68_component_set(self):
        self.downgrade_to_v69()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v68_signed_evidence_keeps_the_v67_component_set(self):
        self.downgrade_to_v68()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v67_signed_evidence_keeps_the_v66_component_set(self):
        self.downgrade_to_v67()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v59_signed_evidence_keeps_the_v58_component_set(self):
        self.downgrade_to_v59()
        self.assertEqual(self.metadata["version"], 59)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v58_signed_evidence_keeps_the_v57_component_set(self):
        self.downgrade_to_v58()
        self.assertEqual(self.metadata["version"], 58)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v57_signed_evidence_keeps_the_v56_component_set(self):
        self.downgrade_to_v57()
        self.assertEqual(self.metadata["version"], 57)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v56_signed_evidence_keeps_the_v55_component_set(self):
        self.downgrade_to_v56()
        self.assertEqual(self.metadata["version"], 56)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v55_signed_evidence_keeps_the_v54_component_set(self):
        self.downgrade_to_v55()
        self.assertEqual(self.metadata["version"], 55)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v50_signed_evidence_keeps_the_v49_component_set(self):
        self.downgrade_to_v50()
        self.assertEqual(self.metadata["version"], 50)
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v46_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v46()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v47_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v47()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v48_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v48()
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)

    def test_v49_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.assert_signed_evidence_requires_component(V41_COMPONENTS)


class ReleaseComponentsV74Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v74()

    def test_v74_pins_the_openbao_enrollment_sql_and_current_inventory(self):
        self.assertEqual(self.metadata["version"], 74)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        source = (SCRIPTS.parent / OPENBAO_GENERATION_SQL).read_bytes()
        self.assertEqual((self.bundle / OPENBAO_GENERATION_SQL).read_bytes(), source)
        self.assertEqual(self.iori_chart_members()[OPENBAO_GENERATION_MEMBER], source)
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))
        self.assertEqual(evidence["COMPONENTS"][74], evidence["COMPONENTS"][73])
        self.replace_site_asset(OPENBAO_GENERATION_SQL, source + b"\n-- changed initialization\n")
        self.update_bundle()
        verified = self.verify()
        self.assertEqual(verified.returncode, 1)
        self.assertIn("unexpected OpenBao enrollment SQL source digest", verified.stderr)

    def test_v74_and_v73_reject_each_others_iori_archive(self):
        current = (self.bundle / PLATFORM_IORI_CHART).read_bytes()
        source = (self.bundle / OPENBAO_GENERATION_SQL).read_bytes()
        generation = self.metadata["siteAssets"][OPENBAO_GENERATION_SQL]
        self.downgrade_to_v73()
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        archived = (self.bundle / PLATFORM_IORI_CHART).read_bytes()
        self.replace_site_asset(PLATFORM_IORI_CHART, current)
        self.update_bundle()
        verified = self.verify()
        self.assertEqual(verified.returncode, 1)
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_IORI_CHART}", verified.stderr)
        (self.bundle / OPENBAO_GENERATION_SQL).write_bytes(source)
        (self.bundle / OPENBAO_GENERATION_SQL).chmod(0o644)
        self.metadata["siteAssets"][OPENBAO_GENERATION_SQL] = generation
        self.metadata["version"] = 74
        self.replace_site_asset(PLATFORM_IORI_CHART, archived)
        self.update_bundle()
        verified = self.verify()
        self.assertEqual(verified.returncode, 1)
        self.assertIn(f"unexpected namespace chart digest: {PLATFORM_IORI_CHART}", verified.stderr)


class ReleaseComponentsV75Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v75()

    def test_v75_uses_the_pinned_kaname_receipt_read_inputs(self):
        self.assertEqual(self.metadata["version"], 75)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assert_kaname_migration(V75_KANAME_INSTALLATION, b"20261217150000",
                                     (*KANAME_BASE_MIGRATIONS, KANAME_GRANT_MIGRATION))
        iori = self.iori_chart_members()
        template = iori[KIND_APPLICATION_TEMPLATE.removeprefix("deploy/iori/")]
        runbook = (self.bundle / KIND_RUNBOOK).read_bytes()
        for content in (template, runbook):
            self.assertEqual(content.count(b"/kaname@sha256:" + V75_KANAME_IMAGE_DIGEST), 1)
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            auth_edge = archive.extractfile("iori-kaname/templates/auth-edge.yaml").read()
            self.assertEqual(auth_edge, (SCRIPTS.parent / KANAME_PLATFORM_ROOT / "templates/auth-edge.yaml").read_bytes())
        self.assertEqual(iori[DATABASE_WORKLOAD_TEMPLATE.removeprefix("deploy/iori/")],
                         (self.bundle / DATABASE_WORKLOAD_TEMPLATE).read_bytes())
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))
        self.assertEqual(evidence["COMPONENTS"][75], evidence["COMPONENTS"][74])
        self.assertEqual(evidence["COMPONENTS"][75], set(self.metadata["components"]))

    def test_v75_and_v74_reject_each_others_rechecksummed_inputs(self):
        errors = {
            PLATFORM_KANAME_CHART: f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}",
            PLATFORM_IORI_CHART: f"unexpected namespace chart digest: {PLATFORM_IORI_CHART}",
            PLATFORM_INSTALLATIONS: "unexpected namespace installation plan",
            KIND_RUNBOOK: "unexpected Kind Helm install plan digest",
            DATABASE_WORKLOAD_TEMPLATE: f"unexpected Kind build registry input digest: {DATABASE_WORKLOAD_TEMPLATE}",
        }
        current = {path: (self.bundle / path).read_bytes() for path in errors}
        current[V75_KANAME_INSTALLATION] = (self.bundle / V75_KANAME_INSTALLATION).read_bytes()
        self.downgrade_to_v74()
        previous = {path: (self.bundle / path).read_bytes() for path in errors}
        previous[V73_KANAME_INSTALLATION] = (self.bundle / V73_KANAME_INSTALLATION).read_bytes()
        self.assert_rejects_other_release_inputs(current, V73_KANAME_INSTALLATION, V75_KANAME_INSTALLATION, errors)
        self.setUp()
        self.assert_rejects_other_release_inputs(previous, V75_KANAME_INSTALLATION, V73_KANAME_INSTALLATION, errors)

    def assert_rejects_other_release_inputs(self, other, kaname, other_kaname, errors):
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        errors = {**errors, kaname: "release requires the pinned Kaname installation chart"}
        for path, error in errors.items():
            with self.subTest(version=self.metadata["version"], path=path):
                original = (self.bundle / path).read_bytes()
                self.replace_site_asset(path, other[other_kaname if path == kaname else path])
                self.update_bundle()
                verified = self.verify()
                self.assertEqual(verified.returncode, 1)
                self.assertIn(error, verified.stderr)
                self.replace_site_asset(path, original)
        self.update_bundle()


class ReleaseComponentsV76Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v76()

    def test_managed_access_time_and_controller_enrollment_are_pinned_together(self):
        self.assertEqual(self.metadata["version"], 76)
        versions = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(versions[75].keys(), versions[76].keys())
        changed = {name for name in versions[76] if versions[76][name] != versions[75][name]}
        self.assertEqual(changed, {PLATFORM_IORI_CHART, PLATFORM_OBSERVABILITY_CHART})
        self.assertIn(b"enrollmentVersion", self.iori_chart_members()["templates/assignment-controller.yaml"])
        with tarfile.open(self.bundle / PLATFORM_OBSERVABILITY_CHART, "r:gz") as archive:
            vector = archive.extractfile("iori-observability/templates/managed-vector-config.yaml").read()
        self.assertIn(b"iori.gateway.access.v2", vector)
        self.assertIn(b"request_start", vector)
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))
        self.assertEqual(evidence["COMPONENTS"][76], set(self.metadata["components"]))
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        live = {name: (self.bundle / name).read_bytes() for name in changed}
        self.downgrade_to_v75()
        previous = {name: (self.bundle / name).read_bytes() for name in changed}
        for other in (live, previous):
            if other is previous:
                self.setUp()
            result = self.verify()
            self.assertEqual(result.returncode, 0, result.stderr)
            for name, raw in other.items():
                with self.subTest(version=self.metadata["version"], path=name):
                    original = (self.bundle / name).read_bytes()
                    self.replace_site_asset(name, raw)
                    self.update_bundle()
                    result = self.verify()
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(f"unexpected namespace chart digest: {name}", result.stderr)
                    self.replace_site_asset(name, original)
            self.update_bundle()


class ReleaseComponentsV77Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v77()

    def test_managed_postgres_install(self):
        self.assertEqual(self.metadata["version"], 77)
        source = (self.bundle / "deploy/iori/tests/accept_openbao_kind.py").read_text(encoding="utf-8")
        scenarios, = (node.value for node in ast.parse(source).body if isinstance(node, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == "ACCEPTANCE_SCENARIOS" for t in node.targets))
        self.assertEqual(ast.literal_eval(scenarios),
                         ("worker", "web", "promote", "catalog", "account-replay", "web-update", "revocation", "database"))
        versions = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(versions[77].keys(), versions[76].keys())
        changed = {Path(name).name for name in versions[77] if versions[77][name] != versions[76][name]}
        self.assertEqual(changed, {"iori-0.2.0.tgz"} | {f"iori-{domain}-0.2.0.tgz" for domain in
                         ("cnpg", "envoy", "kaname", "kyverno", "observability", "oci-publish", "openbao", "zot")})
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))
        self.assertEqual(evidence["COMPONENTS"][77], set(self.metadata["components"]))
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261220030000")
        book = (self.bundle / KIND_RUNBOOK).read_text()
        self.assertEqual(sum(line.startswith("helm install --create-namespace --wait ") for line in book.splitlines()), 11)
        for flag in ("--set cnpgWriterFence.enabled=true", "--set managedQualification.kindAudit=true",
                     "--set databaseOrder.nativeRuntime=true", "--set databaseOrder.kindWriterFence=true"):
            self.assertIn(flag, book)
        members = self.iori_chart_members()
        for source in HELM_INVENTORY["V77_HELM_ADDITIONS"]:
            if source.startswith("deploy/iori/"):
                self.assertEqual(members[source.removeprefix("deploy/iori/")], (self.bundle / source).read_bytes())
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_earlier_chart_policy_and_sql_after_rechecksumming(self):
        for name, raw in (
            (PLATFORM_IORI_CHART, v76_charts()[PLATFORM_IORI_CHART]),
            ("deploy/platform/helm/iori-cnpg-0.2.0.tgz", v76_charts()["deploy/platform/helm/iori-cnpg-0.2.0.tgz"]),
            *((path, v76_inputs()[path]) for path in (HELM_INVENTORY["KIND_CNPG_AUDIT_POLICY"],
                                                      "internal/dborderowner/qualification.sql",
                                                      "internal/dborderowner/scope_provider.sql")),
        ):
            with self.subTest(path=name):
                original = (self.bundle / name).read_bytes()
                self.assertNotEqual(raw, original)
                self.replace_site_asset(name, raw)
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(name, result.stderr)
                self.replace_site_asset(name, original)
                self.update_bundle()

    def test_requires_the_workload_usage_migration(self):
        self.remove_last_migration(HELM_INVENTORY["WORKLOAD_USAGE_MIGRATION"], "workloadUsageObservationsSQL")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("workload usage observations", result.stderr)

    def test_requires_the_environment_reservation_deletion_migration(self):
        self.remove_last_migration(HELM_INVENTORY["WORKLOAD_USAGE_MIGRATION"], "workloadUsageObservationsSQL")
        self.remove_last_migration(HELM_INVENTORY["ENVIRONMENT_RESERVATION_DELETION_MIGRATION"],
                                   "environmentReservationDeletionSQL")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("environment reservation deletion", result.stderr)


class LauncherReleaseRendererTest(unittest.TestCase):
    def test_launcher_requires_federation_in_v78_and_retains_the_v77_renderer(self):
        renderer = SCRIPTS / "render-release-components.py"
        supported = runpy.run_path(str(renderer))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        release = root / "release.json"
        namespace = "acc0123456789abcdefg"
        digest = "sha256:" + "a" * 64
        profile = root / "launch-admission.json"
        tls_mount = "/var/run/iori/launch-admission-tls"
        approval = {
            "namespace": namespace, "serviceAccount": "iap-0123456789abcdefg", "profileId": "approved",
            "profileDigest": digest, "launchPlanDigest": digest, "assignmentGeneration": "1", "revision": "5",
            "configMap": "delivery.approved", "materialDigest": digest,
            "subjectTokenAudience": "kaname:workload", "federationTokenAudience": "https://kaname.fixture.test",
            "vaultAudience": "vault:workload", "applicationImage": f"registry.example/tenant/web@{digest}",
            "applicationArgs": ["--", "/app"], "runtimeClassName": "iori-protected", "runAsUser": 65532, "runAsGroup": 65532,
        }
        configuration = {
            "version": 1, "namespaces": [namespace], "carrierImage": f"registry.example/iori/launch-init@{digest}",
            "listen": {
                "address": "0.0.0.0:8443", "certificateFile": f"{tls_mount}/tls.crt", "keyFile": f"{tls_mount}/tls.key",
            },
            "directApprovals": [approval],
        }

        def render_config(config, version=78):
            components = supported["RENDERABLE_IMAGES"][version] | supported["NATIVE_COMPONENTS"].get(version, {"iori"})
            release.write_text(json.dumps({
                "artifact": "iori-release-components", "platform": supported["PLATFORM"],
                "sourceRevision": REVISION, "version": version,
                "components": {name: {"digest": digest} for name in (components | {"iori-launch-init"})},
            }), encoding="utf-8")
            profile.write_text(json.dumps(config), encoding="utf-8")
            return subprocess.run([sys.executable, "-IB", renderer, "launch-admission", "--release", release,
                                   "--namespace", "platform", "--image-repository", "registry.example/iori-controller",
                                   "--issuer", "provider-ca", "--admission-config", profile, "--api-server-cidr", "192.0.2.3/32"],
                                  check=False, capture_output=True, text=True)

        result = render_config(configuration)
        self.assertEqual(result.returncode, 0, result.stderr)
        for item in json.loads(result.stdout)["items"][-2:]:
            webhook, = item["webhooks"]
            self.assertEqual(webhook["failurePolicy"], "Fail")
            self.assertEqual(webhook["namespaceSelector"]["matchExpressions"][0]["values"], [namespace])
            self.assertNotIn("matchConditions", webhook)

        legacy = {**configuration, "vaultAgentImage": f"registry.example/legacy/vault@{digest}", "directApprovals": []}
        for invalid, message in (
            (legacy, "vaultAgentImage is retired"),
            ({**configuration, "directApprovals": []}, "requires nonempty directApprovals"),
            ({**configuration, "directApprovals": [{**approval, "federationTokenAudience": ""}]}, "distinct subject, federation"),
            ({**configuration, "directApprovals": [{**approval, "vaultAudience": approval["federationTokenAudience"]}]},
             "distinct subject, federation"),
        ):
            result = render_config(invalid)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn(message, result.stderr)

        for version in (77, 59):
            with self.subTest(historical_version=version):
                result = render_config(legacy, version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                mutate, validate = (item["webhooks"][0] for item in json.loads(result.stdout)["items"][-2:])
                self.assertIn("vault.hashicorp.com/agent-inject", mutate["matchConditions"][0]["expression"])
                self.assertIn("oldObject", validate["matchConditions"][0]["expression"])


class ReleaseComponentsV80Test(ReleaseComponentsFixture):
    def test_only_the_pinned_kaname_chart_changes_from_v79(self):
        self.downgrade_to_v80()
        pins = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(pins[79].keys(), pins[80].keys())
        self.assertEqual({path for path, pin in pins[80].items() if pin != pins[79][path]},
                         {PLATFORM_KANAME_CHART})
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(evidence[79], evidence[80])
        self.assertEqual(set(self.metadata["components"]), evidence[80])
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v79_and_v80_can_only_use_their_own_kaname_chart(self):
        self.downgrade_to_v80()
        self.metadata["version"] = 79
        self.update_bundle()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(PLATFORM_KANAME_CHART, result.stderr)
        self.metadata["version"] = 80
        self.downgrade_to_v79()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.metadata["version"] = 80
        self.update_bundle()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(PLATFORM_KANAME_CHART, result.stderr)


class ReleaseComponentsV81Test(ReleaseComponentsFixture):
    def test_original_kaname_runtime_and_parent_chart_remain_verifiable(self):
        self.downgrade_to_v81()
        self.assertEqual(self.metadata["version"], 81)
        self.assertIn(V81_KANAME_INSTALLATION, self.metadata["siteAssets"])
        lock = json.loads((self.bundle / HELM_INVENTORY["KANAME_NATIVE_LOCK"]).read_bytes())
        for path in ("deploy/kind-mvp/prerequisites/kaname/README.md", "docs/product/production/integration-contracts.md"):
            guide = (self.bundle / path).read_text()
            self.assertIn(f"`{lock['upstream']}`", guide, path)
            self.assertIn(f"`{lock['migrationHead']}`", guide, path)
            self.assertIn("`20261220050000`", guide, path)
        self.assertNotIn(V78_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertNotIn(V82_KANAME_INSTALLATION, self.metadata["siteAssets"])
        member = KANAME_PUBLICATION_READER.removeprefix(KANAME_PLATFORM_ROOT)
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            self.assertNotIn(f"iori-kaname/{member}", archive.getnames())
            self.assertNotIn(f"iori-kaname/{KANAME_ACL_AUTHORITY_MEMBER}", archive.getnames())
        self.assert_kaname_migration(V81_KANAME_INSTALLATION, b"20261220130000", [
            b"20261220050000_iori_environment_withdrawal.sql", HELM_INVENTORY["KANAME_NATIVE_MODEL_MIGRATION"],
        ])
        journal = v81_inputs()[VAULT_PROJECTION_JOURNAL_SOURCE]
        self.assertEqual((self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).read_bytes(), journal)
        self.assertEqual(self.metadata["contracts"]["vaultProjectionJournal"],
                         {"path": VAULT_PROJECTION_JOURNAL_CONTRACT, "sha256": hashlib.sha256(journal).hexdigest()})
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v80_and_v81_reject_each_others_kaname_image(self):
        path = HELM_INVENTORY["KANAME_NATIVE_IMAGE"]
        old = v80_inputs()[path]
        self.downgrade_to_v81()
        current = (self.bundle / path).read_bytes()
        self.assertNotEqual(old, current)
        for version, incorrect in ((81, old), (80, current)):
            with self.subTest(version=version):
                if version == 80:
                    self.downgrade_to_v80()
                self.replace_site_asset(path, incorrect)
                self.update_bundle()
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected native Kaname OCI digest", result.stderr)

    def test_current_and_archived_renderers_each_match_their_inputs(self):
        path = "scripts/render-release-components.py"
        current = (SCRIPTS.parent / path).read_bytes()
        self.assert_packaged_renderer(current)
        v87 = v87_inputs()[path]
        self.assertNotEqual(current, v87)
        self.downgrade_to_v87()
        self.assert_packaged_renderer(v87)
        v86 = v86_inputs()[path]
        self.assertNotEqual(v87, v86)
        self.downgrade_to_v86()
        self.assert_packaged_renderer(v86)
        v85 = v85_inputs()[path]
        self.assertNotEqual(v86, v85)
        self.downgrade_to_v85()
        self.assert_packaged_renderer(v85)
        v84 = v84_inputs()[path]
        self.assertNotEqual(v85, v84)
        self.downgrade_to_v84()
        self.assert_packaged_renderer(v84)
        v83 = v83_inputs()[path]
        self.assertNotEqual(v84, v83)
        self.downgrade_to_v83()
        self.assert_packaged_renderer(v83)
        v82 = v82_inputs()[path]
        self.assertNotEqual(v83, v82)
        self.downgrade_to_v82()
        self.assert_packaged_renderer(v82)
        v81 = v81_inputs()[path]
        self.assertNotEqual(v82, v81)
        self.downgrade_to_v81()
        self.assert_packaged_renderer(v81)
        v80 = v80_inputs()[path]
        self.assertNotEqual(v81, v80)
        self.downgrade_to_v80()
        self.assert_packaged_renderer(v80)
        v79 = v79_inputs()[path]
        self.assertNotEqual(v80, v79)
        self.downgrade_to_v79()
        self.assert_packaged_renderer(v79)
        v78 = v78_inputs()[path]
        self.assertNotEqual(v79, v78)
        self.downgrade_to_v78()
        self.assert_packaged_renderer(v78)

    def test_current_and_archived_publishers_each_match_their_inputs(self):
        path = "scripts/publish-project-image.sh"
        current = (SCRIPTS.parent / path).read_bytes()
        v81 = v81_inputs().get(path, current)
        v80 = v80_inputs().get(path, v81)
        v79 = v79_inputs().get(path, v80)
        self.assertEqual(hashlib.sha256(v79).hexdigest(),
                         "864b416f68c7b8ec116a884d5e3c774ffc1c68b7958fc0a4055dd9a55828ffc7")
        v78 = v78_inputs()[path]
        self.assertNotEqual(v79, v78)
        self.assertIn(b"IORI_BUILD_REGISTRY_TLS_DIR", current)
        for version, expected in ((88, current), (87, current), (86, current), (85, current), (84, current),
                                  (83, current), (82, current), (81, v81), (80, v80), (79, v79), (78, v78)):
            with self.subTest(version=version):
                if version == 87:
                    self.downgrade_to_v87()
                if version == 86:
                    self.downgrade_to_v86()
                if version == 85:
                    self.downgrade_to_v85()
                if version == 84:
                    self.downgrade_to_v84()
                if version == 83:
                    self.downgrade_to_v83()
                if version == 82:
                    self.downgrade_to_v82()
                if version == 81:
                    self.downgrade_to_v81()
                if version == 80:
                    self.downgrade_to_v80()
                if version == 79:
                    self.downgrade_to_v79()
                if version == 78:
                    self.downgrade_to_v78()
                self.assertEqual(self.metadata["version"], version)
                self.assertEqual((self.bundle / path).read_bytes(), expected)
                self.assertEqual((self.bundle / path).stat().st_mode & 0o777, 0o755)
                self.assertEqual(self.metadata["siteAssets"][path],
                                 {"path": path, "sha256": hashlib.sha256(expected).hexdigest()})
                verification = self.verify()
                self.assertEqual(verification.returncode, 0, verification.stderr)


class ReleaseComponentsV82Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v82()

    def test_release_pins_acl_kaname_runtime_and_preserves_component_inventory(self):
        self.assertEqual(self.metadata["version"], 82)
        contracts = "docs/product/production/integration-contracts.md"
        self.assertEqual((self.bundle / contracts).read_bytes(), v82_inputs()[contracts])
        self.assertEqual(v81_inputs()[contracts], v82_inputs()[contracts])
        self.assertNotEqual(v80_inputs()[contracts], v81_inputs()[contracts])
        source = v82_inputs()[KIND_RUNBOOK].decode("utf-8")
        self.assertIn("## Профиль v82 и граница проверки", source)
        installed = (self.bundle / KIND_RUNBOOK).read_text(encoding="utf-8")
        self.assertIn(f"Исходники стенда закреплены на `{REVISION}`", installed)
        self.assertIn(f"kindApplication.sourceRevision={REVISION}", installed)
        self.assertEqual(HELM_INVENTORY["kind_install_plan_sha256"](installed, 82),
                         HELM_INVENTORY["KIND_INSTALL_PLAN_SHA256"][82])
        pin = "sha256:dc246440f776b47af1e48e4185c613d7963247f09217a9a6a42a6ed434fd2635"
        self.assertEqual(HELM_INVENTORY["V82_KANAME_NATIVE_DIGEST"], pin)
        self.assertEqual((self.bundle / HELM_INVENTORY["KANAME_NATIVE_IMAGE"]).read_text(), pin + "\n")
        self.assertEqual(self.metadata["siteAssets"][V82_KANAME_INSTALLATION]["sha256"],
                         "9f339007c0e654b970e0859b0cd65f4cc0930a5153db9d3ca5a2ea88eaa13805")
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(set(inventory(82)) - set(inventory(81)), {V82_KANAME_INSTALLATION})
        self.assertEqual(set(inventory(81)) - set(inventory(82)), {V81_KANAME_INSTALLATION})
        members = self.iori_chart_members()
        for path in HELM_INVENTORY["V83_HELM_ADDITIONS"]:
            self.assertNotIn(path, self.metadata["siteAssets"])
            self.assertNotIn(path.removeprefix("deploy/iori/"), members)
            self.assertFalse((self.bundle / path).exists())
        for path in V82_IORI_HELM_INPUTS:
            self.assertEqual((self.bundle / path).read_bytes(), v82_inputs()[path], path)
        self.assertNotIn(V81_KANAME_INSTALLATION, self.metadata["siteAssets"])
        self.assertFalse((self.bundle / V81_KANAME_INSTALLATION).exists())
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[82].keys(), charts[81].keys())
        changed_charts = {path for path in charts[82] if charts[82][path] != charts[81][path]}
        self.assertEqual(changed_charts, {
            f"deploy/platform/helm/iori-{domain}-0.2.0.tgz" for domain in (
                "cnpg", "envoy", "kaname", "kyverno", "observability", "oci-publish", "openbao", "zot",
            )
        } | {PLATFORM_IORI_CHART})
        for path, digest in charts[82].items():
            self.assertEqual(hashlib.sha256((self.bundle / path).read_bytes()).hexdigest(), digest, path)
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(set(self.metadata["components"]), components[81])
        self.assertEqual(components[82], components[81])
        journal = (self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).read_bytes()
        self.assertEqual(journal, v82_inputs()[VAULT_PROJECTION_JOURNAL_SOURCE])
        self.assertNotEqual(journal, v81_inputs()[VAULT_PROJECTION_JOURNAL_SOURCE])
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_kaname_parent_delivers_acl_seed_federation_and_publication(self):
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            seed = archive.extractfile(f"iori-kaname/{KANAME_ACL_AUTHORITY_MEMBER}").read()
            identity = archive.extractfile("iori-kaname/templates/kind-identity.yaml").read()
            publication = archive.extractfile("iori-kaname/templates/_publication.tpl").read()
            values = archive.extractfile("iori-kaname/values.yaml").read()
        self.assertEqual(seed, (SCRIPTS.parent / KANAME_ACL_AUTHORITY).read_bytes())
        self.assertIn(b"module: iori-acl-controller-installation\n", seed)
        self.assertIn(b"    - account: system\n      name: kacho-iori-acl-controller\n", seed)
        self.assertIn(b'"module" "iori-acl-controller-installation"', identity)
        self.assertIn(b'"serviceAccountName" "kacho-iori-acl-controller"', identity)
        self.assertIn(b'"audience" "https://iori-api-projection.prt-iori.svc.cluster.local:11444"', identity)
        self.assertIn(b'"federation" $selection "aclFederation" $acl', identity)
        self.assertIn(b'--acl-initial-federation-file', publication)
        self.assertIn(b'--acl-initial-federation-sha256', publication)
        self.assertIn(b'"iori-acl-controller.iam.yaml"', publication)
        self.assertIn(b"          - iori-acl-controller.iam.yaml\n", values)

    def test_v81_and_v82_require_their_own_kaname_image_and_parent_chart(self):
        image_path = HELM_INVENTORY["KANAME_NATIVE_IMAGE"]
        current = {path: (self.bundle / path).read_bytes() for path in (image_path, PLATFORM_KANAME_CHART)}
        previous = {image_path: v81_inputs()[image_path], PLATFORM_KANAME_CHART: archived_native_charts(81)[PLATFORM_KANAME_CHART]}
        failures = {
            image_path: "unexpected native Kaname OCI digest",
            PLATFORM_KANAME_CHART: f"unexpected namespace chart digest: {PLATFORM_KANAME_CHART}",
        }
        for version, incorrect in ((82, previous), (81, current)):
            if version == 81:
                self.downgrade_to_v81()
            for path, reason in failures.items():
                with self.subTest(version=version, path=path):
                    original = (self.bundle / path).read_bytes()
                    self.assertNotEqual(original, incorrect[path])
                    self.replace_site_asset(path, incorrect[path])
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)
                    self.replace_site_asset(path, original)
                    self.update_bundle()


class ReleaseComponentsV83Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v83()

    def test_running_image_check_precedes_all_helm_tests(self):
        book = (self.bundle / KIND_RUNBOOK).read_text()
        preflight, = (line for line in book.splitlines(True) if line.endswith(" --scenario platform-images\n"))
        first_hook, = (line for line in book.splitlines(True) if "/helm_service_checks.py\" --accept " in line)
        self.assertLess(book.rindex("helm install --create-namespace --wait"), book.index(preflight))
        self.assertLess(book.index(preflight), book.index(first_hook))
        original = book.replace(preflight, "")
        for altered in (original, original.replace(first_hook, first_hook + preflight), book.replace(preflight, preflight * 2)):
            self.replace_site_asset(KIND_RUNBOOK, altered.encode())
            self.update_bundle()
            self.assertNotEqual(self.verify().returncode, 0)

    def test_only_the_iori_chart_changes_and_carries_the_pinned_journal(self):
        self.assertEqual(self.metadata["version"], 83)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[83].keys(), charts[82].keys())
        self.assertEqual({path for path, pin in charts[83].items() if pin != charts[82][path]}, {PLATFORM_IORI_CHART})
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        additions = set(HELM_INVENTORY["V83_HELM_ADDITIONS"])
        self.assertEqual(set(inventory(83)) - set(inventory(82)), additions)
        self.assertFalse(set(inventory(82)) - set(inventory(83)))
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[83], components[82])
        self.assertEqual(set(self.metadata["components"]), components[83])
        journal = (self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).read_bytes()
        self.assertEqual(journal, (SCRIPTS.parent / VAULT_PROJECTION_JOURNAL_SOURCE).read_bytes())
        self.assertNotEqual(journal, v82_inputs()[VAULT_PROJECTION_JOURNAL_SOURCE])
        members = self.iori_chart_members()
        self.assertEqual(journal, members[VAULT_PROJECTION_JOURNAL_MEMBER])
        for path in additions:
            self.assertIn(path, self.metadata["siteAssets"])
            self.assertEqual((self.bundle / path).read_bytes(), members[path.removeprefix("deploy/iori/")], path)
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v82_and_v83_reject_each_others_journal_and_chart_with_valid_checksums(self):
        journal = (self.bundle / VAULT_PROJECTION_JOURNAL_CONTRACT).read_bytes()
        chart = (self.bundle / PLATFORM_IORI_CHART).read_bytes()
        former_journal = v82_inputs()[VAULT_PROJECTION_JOURNAL_SOURCE]
        former_chart = archived_native_charts(82)[PLATFORM_IORI_CHART]
        for version, correct, mismatched in (
            (83, (journal, chart), (former_journal, former_chart)),
            (82, (former_journal, former_chart), (journal, chart)),
        ):
            with self.subTest(version=version):
                if version == 82:
                    self.downgrade_to_v82()
                self.replace_projection_journal(mismatched[0])
                self.update_bundle()
                self.assertIn("unexpected Vault projection journal digest", self.verify().stderr)
                self.replace_projection_journal(correct[0])
                self.replace_site_asset(PLATFORM_IORI_CHART, mismatched[1])
                self.update_bundle()
                self.assertIn(f"unexpected namespace chart digest: {PLATFORM_IORI_CHART}", self.verify().stderr)
                self.replace_site_asset(PLATFORM_IORI_CHART, correct[1])
                self.update_bundle()


class ReleaseComponentsV84Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v84()

    def test_pins_managed_https_admission_without_changing_the_installation_profile(self):
        self.assertEqual(self.metadata["version"], 84)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[84].keys(), charts[83].keys())
        self.assertEqual({path for path in charts[84] if charts[84][path] != charts[83][path]}, {PLATFORM_IORI_CHART})
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(84), inventory(83))
        for name in ("KIND_INSTALL_PLAN_SHA256", "PLATFORM_INSTALLATIONS_SHA256",
                     "VAULT_PROJECTION_JOURNAL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][84], HELM_INVENTORY[name][83])
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[84], components[83])
        self.assertEqual(set(self.metadata["components"]), components[84])

        template = (self.bundle / ASSIGNMENT_CONTROLLER_TEMPLATE).read_bytes()
        self.assertEqual(template, self.iori_chart_members()["templates/assignment-controller.yaml"])
        self.assertIn(b"managed-https-request.iori.pro-robotech.io", template)
        former = v83_inputs()
        self.assertNotIn(b"managed-https-request.iori.pro-robotech.io", former[ASSIGNMENT_CONTROLLER_TEMPLATE])
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_webhook_paths_in_both_runbooks_match_the_shipped_templates(self):
        members = self.iori_chart_members()
        paths = set()
        for name in ("templates/assignment-controller.yaml", "templates/_native-job-admission.tpl"):
            paths.update(re.findall(r"path: (/(?:mutate|validate)[a-z/-]*)", members[name].decode()))
        self.assertEqual(len(paths), 11)
        for name, heading in ((KIND_RUNBOOK, "### Вебхук контроллера"),
                              ("docs/deployment/openbao-bootstrap-calls.md", "## Как Kubernetes вызывает вебхук")):
            with self.subTest(runbook=name):
                section = (self.bundle / name).read_text().split(heading, 1)[1].split("\n##", 1)[0]
                documented = set(re.findall(r"`(/(?:mutate|validate)[a-z/-]*)`", section))
                self.assertEqual(documented, paths)

    def test_v83_and_v84_reject_each_others_charts_with_valid_checksums(self):
        current = (self.bundle / PLATFORM_IORI_CHART).read_bytes()
        former = archived_native_charts(83)[PLATFORM_IORI_CHART]
        self.assertNotEqual(current, former)
        for version, wrong in ((84, former), (83, current)):
            with self.subTest(version=version):
                if version == 83:
                    self.downgrade_to_v83()
                self.replace_site_asset(PLATFORM_IORI_CHART, wrong)
                self.update_bundle()
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"unexpected namespace chart digest: {PLATFORM_IORI_CHART}", result.stderr)

    def test_v84_rejects_v83_admission_inputs_with_valid_checksums(self):
        inputs = (
            ASSIGNMENT_CONTROLLER_TEMPLATE,
            "deploy/iori/tests/accept_openbao_kind.py",
            "deploy/iori/tests/controller_installation_workload.py",
            "deploy/iori/tests/test_accept_openbao_kind.py",
        )
        priors = v83_inputs()
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual(registry[84].keys() - registry[83].keys(), set(inputs))
        for path in inputs:
            with self.subTest(path=path):
                original = (self.bundle / path).read_bytes()
                self.assertNotEqual(original, priors[path])
                self.replace_site_asset(path, priors[path])
                self.update_bundle()
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"unexpected Kind build registry input digest: {path}", result.stderr)
                self.replace_site_asset(path, original)
                self.update_bundle()


class ReleaseComponentsV85Test(ReleaseComponentsFixture):
    def setUp(self):
        super().setUp()
        self.downgrade_to_v85()

    def test_only_the_openbao_chart_changes_and_bootstraps_with_a_leaf(self):
        self.assertEqual(self.metadata["version"], 85)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[85].keys(), charts[84].keys())
        self.assertEqual({path for path in charts[85] if charts[85][path] != charts[84][path]},
                         {PLATFORM_OPENBAO_CHART})
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(85), inventory(84))
        for name in ("KIND_INSTALL_PLAN_SHA256", "PLATFORM_INSTALLATIONS_SHA256", "VAULT_PROJECTION_JOURNAL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][85], HELM_INVENTORY[name][84])
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[85], components[84])
        self.assertEqual(set(self.metadata["components"]), components[85])

        template = "templates/bootstrap-certificates.yaml"
        with tarfile.open(self.bundle / PLATFORM_OPENBAO_CHART, mode="r:gz") as archive:
            bootstrap = archive.extractfile(f"iori-openbao/{template}").read()
        self.assertIn(b"name: tls-openbao-bootstrap-server", bootstrap)
        self.assertIn(b"isCA: false", bootstrap)
        self.assertNotIn(b"tls-openbao-bootstrap-ca", bootstrap)
        self.assertIn(b"tls-openbao-bootstrap-ca", v84_inputs()[f"deploy/platform/openbao/{template}"])
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v84_and_v85_reject_each_others_charts_and_acceptance_inputs(self):
        paths = (PLATFORM_OPENBAO_CHART, "deploy/iori/tests/accept_openbao_kind.py",
                 "deploy/iori/tests/test_accept_openbao_kind.py")
        current = {path: (self.bundle / path).read_bytes() for path in paths}
        former = {**v84_inputs(), PLATFORM_OPENBAO_CHART: archived_native_charts(84)[PLATFORM_OPENBAO_CHART]}
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual({path for path in registry[84] if registry[84][path] != registry[85][path]}, set(paths[1:]))
        for version, matching, mismatched in ((85, current, former), (84, former, current)):
            if version == 84:
                self.downgrade_to_v84()
            for path in paths:
                with self.subTest(version=version, path=path):
                    self.assertNotEqual(matching[path], mismatched[path])
                    self.replace_site_asset(path, mismatched[path])
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    kind = "namespace chart" if path == PLATFORM_OPENBAO_CHART else "Kind build registry input"
                    self.assertIn(f"unexpected {kind} digest: {path}", result.stderr)
                    self.replace_site_asset(path, matching[path])
                    self.update_bundle()

    def test_v85_rejects_the_v84_pki_checker_and_its_test_with_valid_checksums(self):
        paths = ("scripts/verify-kind-pki.py", "scripts/test-verify-kind-pki.py")
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual(registry[85].keys() - registry[84].keys(), set(paths))
        for path in paths:
            with self.subTest(path=path):
                original = (self.bundle / path).read_bytes()
                former = v84_inputs()[path]
                self.assertNotEqual(original, former)
                self.replace_site_asset(path, former)
                self.update_bundle()
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"unexpected Kind build registry input digest: {path}", result.stderr)
                self.replace_site_asset(path, original)
                self.update_bundle()


class ReleaseComponentsV86Test(ReleaseComponentsFixture):
    changed_charts = (
        PLATFORM_OPENBAO_CHART,
        "deploy/platform/helm/iori-cnpg-0.2.0.tgz",
        "deploy/platform/helm/iori-zot-0.2.0.tgz",
        "deploy/platform/helm/iori-envoy-0.2.0.tgz",
        PLATFORM_OBSERVABILITY_CHART,
        "deploy/platform/helm/iori-kyverno-0.2.0.tgz",
        PLATFORM_KANAME_CHART,
        "deploy/platform/helm/iori-oci-publish-0.2.0.tgz",
        PLATFORM_IORI_CHART,
    )
    inventory = HELM_INVENTORY["KIND_PKI_INVENTORY"]
    changed_inputs = (
        inventory,
        "deploy/iori/templates/postgresql.yaml",
        "deploy/iori/tests/accept_openbao_kind.py",
        "deploy/iori/tests/cnpg_mtls.py",
        "deploy/iori/tests/proxy.py",
        "deploy/iori/tests/test_accept_openbao_kind.py",
    )

    def setUp(self):
        super().setUp()
        self.downgrade_to_v86()

    def test_release_pins_separate_replication_identities_and_keeps_installation_profile(self):
        self.assertEqual(self.metadata["version"], 86)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[86].keys(), charts[85].keys())
        self.assertEqual(len(charts[86]), 11)
        self.assertEqual({path for path in charts[86] if charts[86][path] != charts[85][path]},
                         set(self.changed_charts))
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(inventory(86), inventory(85))
        for name in ("KIND_INSTALL_PLAN_SHA256", "PLATFORM_INSTALLATIONS_SHA256", "VAULT_PROJECTION_JOURNAL_SHA256",
                     "KANAME_NATIVE_RELEASES", "DATABASE_ORDER_SCOPE_SQL_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][86], HELM_INVENTORY[name][85], name)
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[86], components[85])
        self.assertEqual(set(self.metadata["components"]), components[86])

        inventory_bytes = (self.bundle / self.inventory).read_bytes()
        prior = archived_native_charts(85)
        for path in charts[86]:
            with self.subTest(path=path):
                chart_bytes = (self.bundle / path).read_bytes()
                if path not in self.changed_charts:
                    self.assertEqual(chart_bytes, prior[path])
                    continue
                with (tarfile.open(fileobj=io.BytesIO(prior[path]), mode="r:gz") as old,
                      tarfile.open(fileobj=io.BytesIO(chart_bytes), mode="r:gz") as new):
                    names = new.getnames()
                    self.assertEqual(names, old.getnames())
                    changed = {name.split("/", 1)[1] for name in names
                               if old.extractfile(name).read() != new.extractfile(name).read()}
                    expected = {"files/platform/inventory.yaml"}
                    archive_root = names[0].split("/", 1)[0]
                    self.assertEqual(new.extractfile(f"{archive_root}/files/platform/inventory.yaml").read(),
                                     inventory_bytes)
                    if path in (PLATFORM_IORI_CHART, PLATFORM_KANAME_CHART):
                        expected.add("templates/postgresql.yaml")
                    self.assertEqual(changed, expected)
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v85_and_v86_reject_each_others_charts_and_registry_inputs(self):
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual({path for path, digest in registry[86].items() if registry[85].get(path) != digest},
                         set(self.changed_inputs))
        current = {path: (self.bundle / path).read_bytes() for path in (*self.changed_charts, *self.changed_inputs)}
        former = v85_inputs() | archived_native_charts(85)
        shared_inputs = tuple(path for path in self.changed_inputs if path in registry[85])
        for version, matching, mismatched, inputs in (
            (86, current, former, self.changed_inputs),
            (85, former, current, shared_inputs),
        ):
            if version == 85:
                self.downgrade_to_v85()
            for path in (*self.changed_charts, *inputs):
                with self.subTest(version=version, path=path):
                    self.assertNotEqual(matching[path], mismatched[path])
                    self.replace_site_asset(path, mismatched[path])
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    kind = "namespace chart" if path in self.changed_charts else "Kind build registry input"
                    self.assertIn(f"unexpected {kind} digest: {path}", result.stderr)
                    self.replace_site_asset(path, matching[path])
                    self.update_bundle()


class ReleaseComponentsV87Test(ReleaseComponentsFixture):
    browser_doc = "docs/deployment/browser.md"
    chart_inputs = (
        "deploy/iori/files/kind/api.yaml",
        "deploy/iori/templates/_bao-api-materials.tpl",
        "deploy/iori/templates/admin.yaml",
    )
    acceptance_inputs = ("deploy/iori/tests/bao_install.py", "deploy/iori/tests/proxy.py")

    def setUp(self):
        super().setUp()
        self.downgrade_to_v87()

    def test_release_pins_the_embedded_console_and_keeps_the_installation_profile(self):
        self.assertEqual(self.metadata["version"], 87)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[87].keys(), charts[86].keys())
        self.assertEqual(len(charts[87]), 11)
        self.assertEqual({path for path in charts[87] if charts[87][path] != charts[86][path]}, {PLATFORM_IORI_CHART})
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(HELM_INVENTORY["V87_HELM_ADDITIONS"], (self.browser_doc,))
        self.assertEqual(set(inventory(87)), set(inventory(86)) | {self.browser_doc})
        for name in ("KIND_INSTALL_PLAN_SHA256", "PLATFORM_INSTALLATIONS_SHA256", "VAULT_PROJECTION_JOURNAL_SHA256",
                     "KANAME_NATIVE_RELEASES", "DATABASE_ORDER_SCOPE_SQL_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][87], HELM_INVENTORY[name][86], name)
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[87], components[86])
        self.assertEqual(set(self.metadata["components"]), components[87])

        current = self.iori_chart_members()
        former_chart = archived_native_charts(86)[PLATFORM_IORI_CHART]
        with tarfile.open(fileobj=io.BytesIO(former_chart), mode="r:gz") as archive:
            former = {member.name.removeprefix("iori/"): archive.extractfile(member).read()
                      for member in archive if member.isfile()}
        self.assertEqual(current.keys(), former.keys())
        changed_members = {name for name, raw in current.items() if raw != former[name]}
        self.assertEqual(changed_members, {path.removeprefix("deploy/iori/") for path in self.chart_inputs})
        for path in self.chart_inputs:
            self.assertEqual(current[path.removeprefix("deploy/iori/")], (self.bundle / path).read_bytes())
        self.assertIn(b"revisionApiCaFile:", former["files/kind/api.yaml"])
        self.assertIn(b"consoleEnabled: true", current["files/kind/api.yaml"])
        self.assertNotIn(b"revisionApiCaFile:", current["files/kind/api.yaml"])
        for path in ("docs/deployment/api.md", "docs/deployment/cli.md", self.browser_doc):
            with self.subTest(path=path):
                self.assertEqual((self.bundle / path).read_bytes(), (SCRIPTS.parent / path).read_bytes())
                self.assertEqual((self.bundle / path).stat().st_mode & 0o777, 0o644)
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_v86_and_v87_reject_each_others_chart_and_pinned_inputs_with_valid_checksums(self):
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        changed_inputs = self.chart_inputs + self.acceptance_inputs
        self.assertEqual({path for path, digest in registry[87].items() if registry[86].get(path) != digest},
                         set(changed_inputs))
        self.assertFalse(registry[86].keys() - registry[87].keys())
        current = {path: (self.bundle / path).read_bytes() for path in (PLATFORM_IORI_CHART, *changed_inputs)}
        former = v86_inputs() | archived_native_charts(86)
        shared = tuple(path for path in changed_inputs if path in registry[86])
        for version, matching, mismatched, inputs in (
            (87, current, former, changed_inputs),
            (86, former, current, shared),
        ):
            if version == 86:
                self.downgrade_to_v86()
            for path in (PLATFORM_IORI_CHART, *inputs):
                with self.subTest(version=version, path=path):
                    self.assertNotEqual(matching[path], mismatched[path])
                    self.replace_site_asset(path, mismatched[path])
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    kind = "namespace chart" if path == PLATFORM_IORI_CHART else "Kind build registry input"
                    self.assertIn(f"unexpected {kind} digest: {path}", result.stderr)
                    self.replace_site_asset(path, matching[path])
                    self.update_bundle()

    def test_browser_document_is_required_in_v87_and_rejected_in_v86(self):
        document = self.bundle / self.browser_doc
        original = document.read_bytes()
        assets = self.metadata["siteAssets"]
        entry = assets.pop(self.browser_doc)
        document.unlink()
        self.update_bundle()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected release site asset inventory", result.stderr)

        document.write_bytes(original)
        assets[self.browser_doc] = entry
        self.downgrade_to_v86()
        self.assertFalse(document.exists())
        self.assertNotIn(self.browser_doc, assets)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        document.write_bytes(original)
        document.chmod(0o644)
        assets[self.browser_doc] = entry
        self.update_bundle()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected release site asset inventory", result.stderr)


class ReleaseComponentsV88Test(ReleaseComponentsFixture):
    changed_charts = (
        PLATFORM_OPENBAO_CHART,
        "deploy/platform/helm/iori-cnpg-0.2.0.tgz",
        "deploy/platform/helm/iori-zot-0.2.0.tgz",
        "deploy/platform/helm/iori-envoy-0.2.0.tgz",
        PLATFORM_OBSERVABILITY_CHART,
        "deploy/platform/helm/iori-kyverno-0.2.0.tgz",
        PLATFORM_KANAME_CHART,
        "deploy/platform/helm/iori-oci-publish-0.2.0.tgz",
        PLATFORM_IORI_CHART,
    )
    inventory = HELM_INVENTORY["KIND_PKI_INVENTORY"]
    trust_fixture = "deploy/iori/tests/trust_manager_fixture.py"
    changed_inputs = (
        inventory,
        "deploy/iori/tests/accept_openbao_kind.py",
        "deploy/iori/tests/test_accept_openbao_kind.py",
        trust_fixture,
        "scripts/test-verify-kind-pki.py",
        "scripts/verify-kind-pki.py",
    )

    def test_release_pins_the_system_webhook_profiles_and_preserves_the_installation_plan(self):
        self.assertEqual(self.metadata["version"], 88)
        charts = HELM_INVENTORY["PLATFORM_CHARTS_SHA256"]
        self.assertEqual(charts[88].keys(), charts[87].keys())
        self.assertEqual(len(charts[88]), 11)
        self.assertEqual({path for path in charts[88] if charts[88][path] != charts[87][path]},
                         set(self.changed_charts))
        assets = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(assets(88), assets(87))
        for name in ("KIND_INSTALL_PLAN_SHA256", "PLATFORM_INSTALLATIONS_SHA256", "VAULT_PROJECTION_JOURNAL_SHA256",
                     "KANAME_NATIVE_RELEASES", "DATABASE_ORDER_SCOPE_SQL_SHA256", "OPENBAO_BINDING_LEASE_SQL_SHA256"):
            self.assertEqual(HELM_INVENTORY[name][88], HELM_INVENTORY[name][87], name)
        components = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(components[88], components[87])
        self.assertEqual(set(self.metadata["components"]), components[88])

        updated_inventory = v87_inputs()[self.inventory]
        for role in ("cnpg-webhook", "kyverno-admission", "kyverno-cleanup", "victoria-webhook"):
            authority = f"      authority: {role}\n".encode("ascii")
            self.assertEqual(updated_inventory.count(authority), 1)
            updated_inventory = updated_inventory.replace(authority, b"      authority: root\n")
        self.assertEqual((self.bundle / self.inventory).read_bytes(), updated_inventory)

        prior = archived_native_charts(87)
        for path in charts[88]:
            with self.subTest(path=path):
                chart_bytes = (self.bundle / path).read_bytes()
                if path not in self.changed_charts:
                    self.assertEqual(chart_bytes, prior[path])
                    continue
                expected = {
                    "files/platform/inventory.yaml": self.inventory,
                    "templates/platform/_trust-manager.tpl": "deploy/platform/shared/templates/_trust-manager.tpl",
                }
                if path != PLATFORM_OPENBAO_CHART:
                    expected["templates/platform/_public-trust.tpl"] = "deploy/platform/shared/templates/_public-trust.tpl"
                if path == PLATFORM_OBSERVABILITY_CHART:
                    expected["templates/victoria-webhook.yaml"] = (
                        "deploy/platform/observability/templates/victoria-webhook.yaml"
                    )
                with (tarfile.open(fileobj=io.BytesIO(prior[path]), mode="r:gz") as old,
                      tarfile.open(fileobj=io.BytesIO(chart_bytes), mode="r:gz") as new):
                    names = new.getnames()
                    self.assertEqual(names, old.getnames())
                    archive_root = names[0].split("/", 1)[0]
                    changed = {name.split("/", 1)[1] for name in names
                               if old.extractfile(name).read() != new.extractfile(name).read()}
                    self.assertEqual(changed, expected.keys())
                    for member, source in expected.items():
                        self.assertEqual(new.extractfile(f"{archive_root}/{member}").read(),
                                         (SCRIPTS.parent / source).read_bytes())
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_profile_packages_its_trust_distribution_counts(self):
        instructions = (self.bundle / KIND_RUNBOOK).read_text(encoding="utf-8")
        self.assertRegex(instructions, r"24 `Bundle`[^\n]+67 целев[^\n]+ConfigMap")
        self.downgrade_to_v87()
        instructions = (self.bundle / KIND_RUNBOOK).read_text(encoding="utf-8")
        self.assertRegex(instructions, r"28 `Bundle`[^\n]+71 целев[^\n]+ConfigMap")
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v87_and_v88_reject_each_others_charts_and_pinned_inputs_with_valid_checksums(self):
        registry = HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"]
        self.assertEqual(registry[88].keys(), registry[87].keys() | {self.trust_fixture})
        self.assertEqual({path for path, digest in registry[88].items() if registry[87].get(path) != digest},
                         set(self.changed_inputs))
        paths = (*self.changed_charts, *self.changed_inputs)
        current = {path: (self.bundle / path).read_bytes() for path in paths}
        former = v87_inputs() | archived_native_charts(87)
        shared_inputs = tuple(path for path in self.changed_inputs if path in registry[87])
        for version, matching, mismatched, inputs in (
            (88, current, former, self.changed_inputs),
            (87, former, current, shared_inputs),
        ):
            if version == 87:
                self.downgrade_to_v87()
            for path in (*self.changed_charts, *inputs):
                with self.subTest(version=version, path=path):
                    self.assertEqual((self.bundle / path).read_bytes(), matching[path])
                    self.assertNotEqual(matching[path], mismatched[path])
                    self.replace_site_asset(path, mismatched[path])
                    self.update_bundle()
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    kind = "namespace chart" if path in self.changed_charts else "Kind build registry input"
                    self.assertIn(f"unexpected {kind} digest: {path}", result.stderr)
                    self.replace_site_asset(path, matching[path])
                    self.update_bundle()
            result = self.verify()
            self.assertEqual(result.returncode, 0, result.stderr)


class ReleaseComponentsV79Test(ReleaseComponentsFixture):
    def test_v79_retires_remote_execution_without_dropping_native_journals(self):
        self.downgrade_to_v79()
        expected = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(expected[78] - expected[79], {WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER})
        self.assertEqual(set(self.metadata["components"]), expected[79])
        self.assertIn(CONTROLLER, expected[79])
        self.assertIn("workloadFence", self.metadata["contracts"])
        self.assertTrue(JOB_CONTRACTS.keys() <= self.metadata["contracts"].keys())
        for name in (WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER):
            with self.subTest(component=name):
                self.assertFalse((self.bundle / "oci" / name).exists())
                self.assertFalse((self.bundle / "evidence" / f"{name}.go-version-m.txt").exists())
                self.assertFalse((SCRIPTS.parent / "cmd" / name / "main.go").exists())
                rendered = self.render(name.removeprefix("iori-"))
                self.assertNotEqual(rendered.returncode, 0)
                self.assertIn(f"{name} is absent from component release metadata version 79", rendered.stderr)
                self.assertEqual(rendered.stdout, "")
                self.restore_oci_component(name)
                self.update_bundle()
                self.assertIn("unexpected release components", self.verify().stderr)
                self.assertIn("unexpected release components", self.render().stderr)
                self.remove_component(name)
                self.update_bundle()
        checked = self.verify()
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_v78_archive_is_still_verifiable_and_cannot_be_relabelled(self):
        self.downgrade_to_v78()
        checked = self.verify()
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.metadata["version"] = 79
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)


class ReleaseComponentsV78Test(ReleaseComponentsFixture):
    def test_release_excludes_standalone_infrastructure_readers_and_projection_job(self):
        self.assertNotIn(OWNER, self.metadata["components"])
        self.assertFalse((self.bundle / "oci" / OWNER).exists())
        self.assertFalse((self.bundle / "evidence" / f"{OWNER}.go-version-m.txt").exists())
        archived = self.render("vault-role-owner")
        self.assertIn(f"{OWNER} is absent from component release metadata version {CURRENT_RELEASE_VERSION}", archived.stderr)
        self.assertNotEqual(archived.returncode, 0)
        self.assertEqual(archived.stdout, "")
        for operation, options, reason in (
            ("vault-projection-proof", (), "standalone Vault projection is retired"),
            ("vault-projection-reconcile", ("--attempt", "pass-07"), "standalone Vault projection is retired"),
            ("kubernetes-readback", (
                "--name", "readback-a", "--workload-namespace", "account-a",
                "--workload-service-account", "application-a", "--workload-deployment", "web-a",
                "--kubernetes-token-audience", "kube-api", "--peer", "platform:app=iori-api",
            ), "standalone Kubernetes readback is retired"),
            ("ordinary-workload-sampler", (
                "--name", "ordinary-web", "--workload-namespace", "account-a", "--workload-service-account", "application-a",
                "--workload-deployment", "web-a", "--workload-node", "node-a",
                "--kubernetes-token-audience", "kube-api", "--peer", "platform:app=iori-controller",
                "--dns-peer", "kube-system:k8s-app=kube-dns", "--egress-endpoint", "10.43.0.1:443",
            ), "standalone ordinary sampler is retired"),
            ("routed-workload-sampler", (
                "--name", "sampler-slot-b", "--service-account", "sampler",
                "--kubernetes-token-audience", "kube-api", "--peer", "controllers:app=iori-controller",
            ), "standalone routed sampler is retired"),
        ):
            with self.subTest(operation=operation):
                result = self.render(operation, "--secret", "reader-v1", *options)
                self.assertEqual(result.returncode, 2)
                self.assertIn(reason, result.stderr)
                self.assertEqual(result.stdout, "")
        self.restore_oci_component(OWNER)
        self.update_bundle()
        self.assertNotEqual(self.verify().returncode, 0)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_admin_instructions_link_to_packaged_files(self):
        assets = self.metadata["siteAssets"]
        root = self.bundle.resolve()
        for entry in ("docs/deployment/cli.md", "docs/deployment/kaname-cli-quickstart.md",
                      "examples/config-secret-postgres/README.md"):
            guide = root / entry
            self.assertIn(entry, assets)
            for relative in re.findall(r"\]\(([^#):]+)(?=[#)])", guide.read_text()):
                with self.subTest(guide=entry, link=relative):
                    path = (guide.parent / relative).resolve().relative_to(root)
                    self.assertIn(path.as_posix(), assets)
                    self.assertTrue((root / path).is_file())
        self.assertIn("proto/kacho/cloud/iori/v1/resources.proto", assets)
        for path in ("docs/deployment/kaname-cli-quickstart.md", "docs/product/production/api-contract.md"):
            self.assertNotIn(path, HELM_INVENTORY["helm_assets_for_version"](77))

    def test_retired_bootstrap_jobs_cannot_be_installed_from_the_package(self):
        for component in ("bao-agent-keys", "bao-certificates"):
            base = Path(HELM_INVENTORY["PREREQUISITES"]) / "helm" / component
            expected = {"README.md"}
            if component == "bao-certificates":
                expected.update({"files/inventory.yaml", "files/iori-base.yaml"})
            for root in (SCRIPTS.parent, self.bundle):
                directory = root / base
                self.assertEqual({str(p.relative_to(directory)) for p in directory.rglob("*")
                                  if p.is_file() and "__pycache__" not in p.parts}, expected)
            self.assertIn(str(base / "Chart.yaml"), v77_inputs())

    def test_profile_reader_receives_only_its_api_identity(self):
        options = ("--secret", "profile-material", "--service-account", "profile-reader", "--peer", "control:app=guard")
        retired = self.render("workload-profile-owner", *options, "--kubernetes-token-audience", "kube-api")
        self.assertEqual(retired.returncode, 2)
        self.assertIn("--kubernetes-token-audience is retired", retired.stderr)
        result = self.render("workload-profile-owner", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        _, deployment, _ = json.loads(result.stdout)["items"]
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], "profile-reader")
        volume, = pod["volumes"]
        source, = volume["projected"]["sources"]
        self.assertEqual(set(source), {"secret"})
        self.assertEqual({x["key"] for x in source["secret"]["items"]}, {
            "config.json", "tls.crt", "tls.key", "guard-ca.crt", "coordinator-ca.crt",
            "coordinator-client.crt", "coordinator-client.key", "receipt.seed",
            "material-authority-ca.crt", "material-authority-client.crt", "material-authority-client.key",
        })

    def test_workload_services_use_controller_observations_without_audit_pvc(self):
        secret = ("--secret", "workload-material-v1")
        audit = ("--audit-claim", "old-audit")
        for options in (secret, (*secret, *audit)):
            delivery = self.render("workload-delivery-owner", *options)
            self.assertNotEqual(delivery.returncode, 0)
            self.assertIn("standalone delivery is retired", delivery.stderr)
        retired = self.render("vault-workload-route", *secret, *audit)
        self.assertNotEqual(retired.returncode, 0)
        self.assertIn("--audit-claim is retired", retired.stderr)
        route = self.render("vault-workload-route", *secret)
        self.assertEqual(route.returncode, 0, route.stderr)
        resources = json.loads(route.stdout)["items"]
        deployment, = (obj for obj in resources if obj["kind"] == "Deployment")
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(any("persistentVolumeClaim" in volume for volume in pod["volumes"]))
        self.assertNotIn("pod-audit", route.stdout)

    def test_managed_https_is_only_installed_by_the_openbao_parent(self):
        values = "deploy/kind-mvp/prerequisites/managed-https-issuer.yaml"
        for root in (SCRIPTS.parent, self.bundle):
            self.assertFalse((root / MANAGED_HTTPS_ISSUER_CHART).exists())
            self.assertFalse((root / values).exists())
        self.assertNotIn(values, HELM_INVENTORY["KIND_BUILD_REGISTRY_SHA256"][78])
        self.assertIn(values, v77_inputs())
        self.assertIn(f"{MANAGED_HTTPS_ISSUER_CHART}/Chart.yaml", v77_inputs())
        with tarfile.open(self.bundle / PLATFORM_OPENBAO_CHART, "r:gz") as archive:
            for template in ("authorization", "guard-certificates", "guard-credentials", "guard-resources", "runtime"):
                path = f"templates/managed-https-issuer/{template}.yaml"
                with archive.extractfile(f"iori-openbao/{path}") as packed:
                    self.assertEqual(packed.read(), (SCRIPTS.parent / "deploy/platform/openbao" / path).read_bytes())

    def test_kaname_parent_chart_carries_the_current_iori_authority(self):
        source = (SCRIPTS.parent / "deploy/kaname/iori.iam.yaml").read_bytes()
        self.assertNotEqual(source, v77_inputs()["deploy/kaname/iori.iam.yaml"])
        with tarfile.open(self.bundle / PLATFORM_KANAME_CHART, "r:gz") as archive:
            with archive.extractfile("iori-kaname/files/authority/iori.iam.yaml") as packaged:
                self.assertEqual(packaged.read(), source)

    def test_pins_withdrawal_and_native_job_storage(self):
        self.assertEqual(self.metadata["version"], CURRENT_RELEASE_VERSION)
        self.assertEqual(self.metadata["migrations"]["latestVersion"], "20261221140000")
        self.assert_kaname_migration(V82_KANAME_INSTALLATION, b"20261220130000", [
            b"20261220050000_iori_environment_withdrawal.sql", HELM_INVENTORY["KANAME_NATIVE_MODEL_MIGRATION"],
        ])
        inventory = HELM_INVENTORY["helm_assets_for_version"]
        self.assertEqual(set(inventory(78)) - set(inventory(77)), {
            V78_KANAME_INSTALLATION, *HELM_INVENTORY["V78_HELM_ADDITIONS"],
        })
        self.assertEqual(set(inventory(77)) - set(inventory(78)), {
            V75_KANAME_INSTALLATION, *HELM_INVENTORY["V78_HELM_REMOVALS"], *HELM_INVENTORY["V78_ARCHIVED_ASSETS"],
        })
        assets = runpy.run_path(str(SCRIPTS / "build-release-oci.py"))["SITE_ASSETS"]
        self.assertEqual(self.metadata["siteAssets"].keys(), set(assets))
        evidence = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["COMPONENTS"]
        self.assertEqual(set(self.metadata["components"]), evidence[CURRENT_RELEASE_VERSION])
        members = self.iori_chart_members()
        for group, paths in NAMESPACE_CHARTS["IORI_JOB_SQL"].items():
            self.assertEqual(members[f"files/kind/sql/job-{group}.sql"],
                             b"\n".join((self.bundle / "deploy/postgresql" / path).read_bytes() for path in paths))
        for check in (self.verify, self.render):
            result = check()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_standalone_bootstrap_and_legacy_hook_inputs_are_absent(self):
        retired = HELM_INVENTORY["V78_ARCHIVED_ASSETS"]
        self.assertTrue(set(retired) <= set(HELM_INVENTORY["helm_assets_for_version"](77)))
        self.assertFalse(set(retired) & set(self.metadata["siteAssets"]))
        for path in retired:
            self.assertFalse((self.bundle / path).exists(), path)
        pins = HELM_INVENTORY["kind_chart_pins"](78)
        self.assertEqual({Path(path).name for path in pins}, {"openbao-0.30.8.tgz", "zot-0.1.124.tgz"})
        for path, digest in pins.items():
            self.assertEqual(hashlib.sha256((self.bundle / path).read_bytes()).hexdigest(), digest)

    def test_notes_is_a_standalone_application_image_with_its_own_module(self):
        self.assertEqual(self.metadata["components"]["iori-notes"]["path"], "oci/iori-notes")
        self.assertEqual(self.metadata["components"]["iori-notes"]["buildInfo"]["path"],
                         "evidence/iori-notes.go-version-m.txt")
        self.assertIn(b"module github.com/PRO-Robotech/iori/examples/config-secret-postgres\n",
                      (self.bundle / "examples/config-secret-postgres/go.mod").read_bytes())
        recipe = (self.bundle / "examples/config-secret-postgres/Dockerfile").read_text()
        self.assertRegex(recipe, r"FROM docker\.io/library/golang:1\.26\.12-bookworm@sha256:[0-9a-f]{64} AS build\n")
        self.assertEqual(recipe.split("FROM scratch\n")[-1].splitlines(), [
            "COPY --from=build /iori-notes /iori-notes", "USER 65532:65532", 'ENTRYPOINT ["/iori-notes"]',
        ])
        for path in ("go.sum", "iori.yaml", "migrations/001_notes.sql", "main.go", "config.go", "notes.go", "migrate.go"):
            self.assertTrue((self.bundle / "examples/config-secret-postgres" / path).is_file())
        self.remove_component("iori-notes")
        self.update_bundle()
        self.assertNotEqual(self.verify().returncode, 0)

    def adapter_image(self):
        index = self.image_index(ADAPTER)
        descriptor, = index["manifests"]
        manifest = json.loads(self.image_blob(ADAPTER, descriptor).read_bytes())
        config = json.loads(self.image_blob(ADAPTER, manifest["config"]).read_bytes())
        return index, manifest, config

    def test_adapter_contains_the_same_notes_oci_in_its_single_layer(self):
        _, manifest, config = self.adapter_image()
        layer, = manifest["layers"]
        self.assertEqual(config["rootfs"]["diff_ids"], [layer["digest"]])
        prefix = "usr/share/iori/examples/notes/"
        layout = self.bundle / "oci/iori-notes"
        expected = {prefix + path.relative_to(layout).as_posix(): path
                    for path in layout.rglob("*") if path.is_file()}
        self.assertEqual(len(expected), 5)
        with tarfile.open(self.image_blob(ADAPTER, layer), "r:") as archive:
            executable, *payload = archive.getmembers()
            self.assertEqual((executable.name, executable.mode), (ADAPTER, 0o755))
            self.assertEqual({member.name for member in payload}, set(expected))
            self.assertEqual(len(payload), len(expected))
            for member in payload:
                self.assertEqual((member.type, member.mode, member.uid, member.gid), (tarfile.REGTYPE, 0o444, 0, 0))
                with archive.extractfile(member) as content:
                    self.assertEqual(content.read(), expected[member.name].read_bytes())
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

        builder = runpy.run_path(str(SCRIPTS / "build-release-oci.py"))
        rebuilt = builder["write_image"](
            self.root / "repacked", ADAPTER, self.root / "binaries" / ADAPTER,
            REVISION, 1796360000, config["created"], cmd=("--help",), notes_layout=layout,
        )
        self.assertEqual(rebuilt["digest"], self.metadata["components"][ADAPTER]["digest"])

    def test_rehashed_adapter_layer_cannot_replace_add_or_make_notes_files_writable(self):
        _, manifest, _ = self.adapter_image()
        original = self.image_blob(ADAPTER, manifest["layers"][0]).read_bytes()
        with tarfile.open(fileobj=io.BytesIO(original), mode="r:") as archive:
            item = archive.getmember("usr/share/iori/examples/notes/index.json")
        offset = item.offset_data
        changed_bytes = original[:offset] + bytes([original[offset] ^ 1]) + original[offset + 1:]
        item.mode = 0o644
        writable = original[:item.offset] + item.tobuf(tarfile.USTAR_FORMAT) + original[offset:]
        item.mode = 0o444
        item.name = "usr/share/iori/examples/notes/oci-layout"
        duplicate = original[:item.offset] + item.tobuf(tarfile.USTAR_FORMAT) + original[offset:]
        cases = (
            ("mutated payload", changed_bytes, "adapter Notes layout bytes mismatch"),
            ("writable payload", writable, "invalid adapter Notes layout header"),
            ("duplicate name", duplicate, "invalid adapter Notes layout header"),
            ("extra tar after end padding", original + original, "unexpected data after the adapter Notes layout"),
        )
        for name, content, error in cases:
            with self.subTest(name):
                index, manifest, config = self.adapter_image()
                layer, = manifest["layers"]
                self.replace_image_blob(ADAPTER, layer, content)
                config["rootfs"]["diff_ids"] = [layer["digest"]]
                self.update_image(ADAPTER, index, manifest, config)
                result = self.verify()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_standalone_notes_layout_metadata_is_bounded_before_reuse(self):
        path = self.bundle / "oci/iori-notes/oci-layout"
        path.write_bytes(path.read_bytes() + b" " * (16 << 10))
        self.update_bundle()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid Notes OCI metadata size", result.stderr)

    def test_notes_sbom_requires_the_exact_example_module(self):
        inventory = runpy.run_path(str(SCRIPTS / "build-release-sbom.py"))["go_inventory"]
        build = self.bundle / self.metadata["components"]["iori-notes"]["buildInfo"]["path"]
        example = "github.com/PRO-Robotech/iori/examples/config-secret-postgres"
        build.write_text(f"path\t{example}\nmod\t{example}\t(devel)\n"
                         "dep\tgithub.com/jackc/pgx/v5\tv5.10.0\n", encoding="ascii")
        self.assertIn((example, "UNKNOWN"), inventory(build, "iori-notes", "go1.26.12"))
        with self.assertRaisesRegex(ValueError, "unexpected Go build target"):
            inventory(build, "iori", "go1.26.12")

    def test_rejects_previous_controller_chart_and_changed_job_sql(self):
        helper = "deploy/platform/kyverno/registry-helper.yaml"
        for path, data in ((PLATFORM_IORI_CHART, v77_charts()[PLATFORM_IORI_CHART]),
                           (helper, v77_inputs()[helper]),
                           ("deploy/postgresql/20261220100000_kind_job_outcome_readback.sql", b"SELECT 1;\n"),
                           ("deploy/postgresql/20261220190000_kind_job_activation_expiry.sql", b"SELECT 1;\n"),
                           ("deploy/postgresql/20261220191000_job_migration_network.sql", b"SELECT 1;\n"),
                           ("deploy/postgresql/20261220234000_job_migration_api_readback.sql", b"SELECT 1;\n"),
                           ("deploy/postgresql/20261220234100_job_migration_job_observations.sql", b"SELECT 1;\n"),
                           ("deploy/postgresql/20261220234200_job_migration_broker_work.sql", b"SELECT 1;\n"),
                           ("internal/dborderowner/scope_directory_enrollment.sql", b"SELECT 1;\n"),
                           ("internal/dborderowner/scope_directory_enrollment_witness.sql", b"SELECT 1;\n")):
            with self.subTest(path=path):
                previous = (self.bundle / path).read_bytes()
                self.replace_site_asset(path, data)
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertIn(path, result.stderr)
                self.replace_site_asset(path, previous)
                self.update_bundle()

    def test_requires_the_v78_migrations_in_order(self):
        for key, variable in (("RUNTIME_READINESS_MIGRATION", "runtimeObserverReadinessSQL"),
                              ("DATABASE_BINDING_CONTROL_MIGRATION", "databaseBindingControlSQL"),
                              ("DATABASE_PUBLICATION_READS_MIGRATION", "databasePublicationReadsSQL"),
                              ("DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION", "databasePublicationActivationsSQL"),
                              ("CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION", "cnpgKindQualificationCaptureSQL"),
                              ("CNPG_KIND_CREATE_AUDIT_MIGRATION", "cnpgKindCreateAuditSQL"),
                              ("DATABASE_ENROLLMENT_WITNESSES_MIGRATION", "databaseEnrollmentWitnessesSQL"),
                              ("CNPG_KIND_WRITER_GUARD_MIGRATION", "cnpgKindWriterGuardSQL"),
                              ("CNPG_KIND_WRITER_FENCE_MIGRATION", "cnpgKindWriterFenceSQL"),
                              ("MANAGED_HTTPS_ISSUERS_MIGRATION", "managedHTTPSIssuersSQL"),
                              ("APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION", "applicationImageImportCleanupSQL"),
                              ("APPLICATION_IMAGE_IMPORTS_MIGRATION", "applicationImageImportsSQL"),
                              ("INSTALLATION_JOB_ASSIGNMENTS_MIGRATION", "installationJobAssignmentsSQL"),
                              ("ENVIRONMENT_WITHDRAWAL_MIGRATION", "environmentWithdrawalSQL")):
            with self.subTest(migration=key):
                self.remove_last_migration(HELM_INVENTORY[key], variable)
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertIn("release requires these final migrations in order", result.stderr)
                self.assertIn(HELM_INVENTORY[key], result.stderr)


class SignedArchiveOpenTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.opener = runpy.run_path(str(SCRIPTS / "open-release-archive.py"))["open_bundle"]
        self.archive = self.root / "release.tar.gz"
        self.destination = self.root / "installed"

    def arguments(self, names=("./bin/iori",)):
        content = b"fixture executable\n"
        with tarfile.open(self.archive, "w:gz") as archive:
            for name in names:
                member = tarfile.TarInfo(name)
                member.mode = 0o755
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        return argparse.Namespace(
            archive=self.archive, destination=self.destination, revision=REVISION,
            archive_sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            evidence=self.root / "evidence", policy=self.root / "policy.json", cosign=self.root / "cosign",
        )

    def assert_stage_removed(self):
        self.assertEqual(list(self.root.glob(".iori-install-*")), [])

    def test_archive_digest_failure_leaves_destination_absent(self):
        def unexpected_call(*_args):
            self.fail("digest failure must precede archive parsing and signature verification")

        args = self.arguments()
        args.archive_sha256 = "0" * 64
        with patch.dict(self.opener.__globals__, {
            "extract_archive": unexpected_call, "verify_signature": unexpected_call,
        }):
            with self.assertRaisesRegex(ValueError, "archive SHA-256 mismatch"):
                self.opener(args)
        self.assertFalse(self.destination.exists())
        self.assert_stage_removed()

    def test_verified_bundle_keeps_executable_mode(self):
        def verify(args, bundle):
            self.assertEqual(args.destination, self.destination)
            self.assertFalse(self.destination.exists())
            self.assertEqual((bundle / "bin/iori").read_bytes(), b"fixture executable\n")

        with patch.dict(self.opener.__globals__, {"verify_signature": verify}):
            self.assertEqual(self.opener(self.arguments()), self.destination)
        self.assertEqual((self.destination / "bin").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.destination / "bin/iori").stat().st_mode & 0o777, 0o755)
        self.assert_stage_removed()

    def test_verifier_failure_leaves_destination_absent(self):
        def reject(_args, _bundle):
            raise subprocess.CalledProcessError(1, "release-evidence")

        with patch.dict(self.opener.__globals__, {"verify_signature": reject}):
            with self.assertRaises(subprocess.CalledProcessError):
                self.opener(self.arguments())
        self.assertFalse(self.destination.exists())
        self.assert_stage_removed()

    def test_duplicate_archive_path_rejected_before_verification(self):
        args = self.arguments(("./bin/iori", "bin/iori"))
        with patch.dict(self.opener.__globals__, {"verify_signature": lambda *_: self.fail("unexpected verifier call")}):
            with self.assertRaisesRegex(ValueError, "invalid or duplicate archive path"):
                self.opener(args)
        self.assertFalse(self.destination.exists())
        self.assert_stage_removed()

    def test_destination_created_during_verification_is_preserved(self):
        def verify(_args, _bundle):
            self.destination.mkdir()

        with patch.dict(self.opener.__globals__, {"verify_signature": verify}):
            with self.assertRaises(FileExistsError):
                self.opener(self.arguments())
        self.assertTrue(self.destination.is_dir())
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assert_stage_removed()


if __name__ == "__main__":
    unittest.main()
