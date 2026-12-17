# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Site assets introduced by the Helm installation profile."""

import ast
import hashlib
import json
import re

HELM_SITE_DIRECTORIES = ("deploy/iori", "deploy/kind-mvp/prerequisites")
PREREQUISITES = HELM_SITE_DIRECTORIES[1]
V37_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.4.tgz"
V39_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.5.tgz"
V40_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.6.tgz"
V44_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.7.tgz"
V45_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.8.tgz"
V52_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.12.tgz"
V54_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.13.tgz"
V55_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.14.tgz"
V56_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.15.tgz"
V57_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.19.tgz"
KIND_HOOK_CHARTS = {
    f"{PREREQUISITES}/helm/openbao-0.30.8.tgz": "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b",
    f"{PREREQUISITES}/helm/zot-0.1.124.tgz": "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965",
    f"{PREREQUISITES}/helm/acceptance/openbao-0.30.8.tgz": "f796de69de03e0aa7ad9d4c817af325c5e8672c69dafc52598c2283ea451fa64",
    f"{PREREQUISITES}/helm/acceptance/zot-0.1.124.tgz": "33eff390ebf0e71abb9916fbcd1dbd68db84b1c30b17374e2d74d93367f5706f",
}
KIND_BUILD_REGISTRY = f"{PREREQUISITES}/kind-build-registry.yaml"
KIND_BUILD_REGISTRY_TEST = f"{PREREQUISITES}/helm/release-authority/tests/render.py"
# Keep the upstream tag and index as provenance. Kind pulls the exact amd64 child.
KIND_PROVIDERS = {
    "cnpg-kaname-postgresql": (
        "ghcr.io/cloudnative-pg/postgresql:16.16-202612140810-standard-trixie", "database.image",
        "fc1d69e76b6af748870952705311c14d5b33df7f0d8306fa045bd67c91e32241",
    ),
    "cnpg-iori-postgresql": (
        "ghcr.io/cloudnative-pg/postgresql:18.6-system-trixie", "postgresql.image",
        "48a0038fdd9672d12853d5300666b2592f97f9d34a993ea42e3ecb5a9a5e43e3",
    ),
    "kyverno-admission": (
        "reg.kyverno.io/kyverno/kyverno:v1.20.0", "admissionController.container.image",
        "9de49c5416ea536f00a205527197ac048abdf32c5a75d633cd9afff8928f359d",
    ),
    "kyverno-pre": (
        "reg.kyverno.io/kyverno/kyvernopre:v1.20.0", "admissionController.initContainer.image",
        "339067e083430e0c97007541bef9cfdbac89bee13f7228772c77ae8aead14b8b",
    ),
    "kyverno-background": (
        "reg.kyverno.io/kyverno/background-controller:v1.20.0", "backgroundController.image",
        "c72df38320a48fc9de10f9d23d087a117853bb08207b7f60f6d1e8457fb3ddb7",
    ),
    "kyverno-cleanup": (
        "reg.kyverno.io/kyverno/cleanup-controller:v1.20.0", "cleanupController.image",
        "0f9ce0c203561c52499e871a987ff987371f57385fcafe7af1a01dfd6db1feee",
    ),
    "kyverno-reports": (
        "reg.kyverno.io/kyverno/reports-controller:v1.20.0", "reportsController.image",
        "f54e3cc106fadb1a615d0ec11c42f741f51d3580a5f70dfbe7bd7ec58864ef03",
    ),
}
KIND_PROVIDER_INDEXES = {
    f"{PREREQUISITES}/upstream/{role}.json": pin for role, (_, _, pin) in KIND_PROVIDERS.items()
}
KIND_CONTROL_PLANE = {
    "kube-apiserver": ("v1.36.1", "2460df74307cafacf674573c88df511aeb1aece9daa7fbd968fe27cb1c8c4588"),
    "kube-controller-manager": ("v1.36.1", "c8adb8daee5b30576bd87638a89351ab8388b3fda466bedb7eacf10cde77dbe7"),
    "kube-scheduler": ("v1.36.1", "3a4333e8ba6e1f74c9bc467c791a06a26808474e8819582cf130cfe0fddc3155"),
    "etcd": ("3.6.8-0", "397189418d1a00e500c0605ad18d1baf3b541a1004d768448c367e48071622e5"),
}
KIND_CONTROL_ASSETS = tuple(
    f"{PREREQUISITES}/{path}" for role in KIND_CONTROL_PLANE
    for path in (f"upstream/{role}.index.json", f"upstream/{role}.manifest.json",
                 f"upstream/{role}.oci.json", f"node/bootstrap/{role}+json.json")
)
V59_HELM_ADDITIONS = (KIND_BUILD_REGISTRY, KIND_BUILD_REGISTRY_TEST, *KIND_PROVIDER_INDEXES, *KIND_CONTROL_ASSETS)
# The Kind mapping, consumer node image, certificate and Zot service must agree.
# The Zot chart archive itself is already pinned in KIND_HOOK_CHARTS.
V59_BUILD_REGISTRY_SHA256 = {
    **KIND_PROVIDER_INDEXES,
    **{f"{PREREQUISITES}/upstream/{role}.index.json": pin for role, (_, pin) in KIND_CONTROL_PLANE.items()},
    f"{PREREQUISITES}/kyverno-zot-workload-identity.yaml": "24fca997942d746cc77df0c042721ca037020ebbf0bcda45540a2a7b398c0e83",
    KIND_BUILD_REGISTRY: "77181dda3f3c86b2e5ff80144b0f3f14dd93ec2e3771b80467f1e88902498485",
    f"{PREREQUISITES}/kind-openbao.yaml": "73f7bf8e5de17200b9cab72677202210c79621431b2522f07cd015542b5ab373",
    f"{PREREQUISITES}/release-zot.yaml": "200ed18454d1e2646adcb2fff11f1fdbe173f6aade31c8d20e5c7ed996fa408a",
    f"{PREREQUISITES}/helm/release-authority/Chart.yaml": "b0b89d81c689554b56de05f1f266b7b7fe1832e8536c5ac28e337c20ca8632d3",
    f"{PREREQUISITES}/helm/release-authority/templates/authority.yaml": "7aeb1981cc415dc1b28cb1078c7c29d3570dc0a4f2eef841b814cfe55062d303",
    f"{PREREQUISITES}/helm/release-authority/values.yaml": "bb84694faa6e0bf05383112ba5e267260218eb023b419012f786702efb35e2e4",
}
V58_HELM_ADDITIONS = (
    *(name for name in KIND_HOOK_CHARTS if "/acceptance/" in name),
    "scripts/build-kind-hook-charts.py",
    "scripts/test-kind-hook-charts.py",
    "scripts/verify-kind-pki.py",
    "scripts/test-verify-kind-pki.py",
)
V57_HELM_ADDITIONS = (
    f"{PREREQUISITES}/helm/bao-certificates/files/iori-base.yaml",
    "deploy/iori/tests/controller_issued.py",
    "deploy/iori/tests/standalone_portal.py",
)
V57_HELM_REMOVALS = (
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/Chart.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/README.md",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify-projection.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify_jwt_profile.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/openbao-values.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_projection.tpl",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_subject.tpl",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/initialize.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/tests/render.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/values.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/Chart.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/README.md",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/_scope.tpl",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/enroll.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/seed.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/values.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/envoy.yaml",
)
V56_HELM_REMOVALS = (
    f"{PREREQUISITES}/zot.yaml",
    "deploy/iori/templates/database-credentials.yaml",
)
KANAME_RUNTIME_BUILDER = "scripts/build-kind-kaname-oci.py"
KANAME_RUNTIME_PATCH = f"{PREREQUISITES}/kaname-runtime/patches/openbao-private-material.patch"
V51_MAILBOX_FORWARD = f"{PREREQUISITES}/helm/kaname-test-mailbox/templates/port-forward.yaml"
KIND_KUBELET_CONFIG = f"{PREREQUISITES}/node/credentials.json"
KIND_RUNBOOK = "docs/deployment/openbao-kind.md"
V53_HELM_ADDITIONS = (
    KIND_RUNBOOK,
    "docs/deployment/cli.md",
    "docs/deployment/platform.md",
    "docs/product/production/implementation.md",
    "docs/product/production/readiness.md",
    "docs/product/production/quality.md",
    "docs/product/production/reviews.md",
    "docs/product/production/openbao-platform.md",
    "docs/product/production/image-import.md",
)
V54_HELM_ADDITIONS = (
    KANAME_RUNTIME_PATCH,
    f"{PREREQUISITES}/kaname/patches/private-agent-socket.patch",
    f"{PREREQUISITES}/kaname/templates/bao-private-agent.yaml",
)
KIND_IMAGES = {
    "IORI_ADAPTER_IMAGE": "iori-adapter",
    "IORI_ADMIN_IMAGE": "iori-admin",
    "IORI_CONTROLLER_IMAGE": "iori-controller",
    "IORI_API_IMAGE": "iori-api",
    "IORI_PROJECTION_IMAGE": "iori-vault-projection-owner",
    "IORI_CARRIER_IMAGE": "iori-launch-init",
    "IORI_WAL_IMAGE": "iori-wal-owner",
}


def verify_kind_control_plane(root, instructions):
    """Anchor all four kubeadm substitutions in the original upstream indexes."""
    site = root / PREREQUISITES
    for role, (tag, pin) in KIND_CONTROL_PLANE.items():
        source = f"registry.k8s.io/{role}:{tag}"
        prefix = site / "upstream" / role
        index = json.loads(prefix.with_suffix(".index.json").read_bytes())
        children = [m for m in index["manifests"] if m.get("platform", {}).get("os") == "linux"
                    and m["platform"].get("architecture") == "amd64"]
        raw = prefix.with_suffix(".manifest.json").read_bytes()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        docker = "application/vnd.docker.distribution.manifest.v2+json"
        if (len(children) != 1 or children[0]["digest"] != digest or children[0]["size"] != len(raw)
                or children[0]["mediaType"] != docker):
            raise ValueError(f"unexpected Kind control plane manifest for {role}")
        manifest = json.loads(raw)
        if (manifest["schemaVersion"] != 2 or manifest["mediaType"] != docker
                or manifest["config"]["mediaType"] != "application/vnd.docker.container.image.v1+json"
                or any(x["mediaType"] != "application/vnd.docker.image.rootfs.diff.tar.gzip"
                       for x in manifest["layers"])):
            raise ValueError(f"unexpected Kind control plane media types for {role}")
        # Preserve the config, exact compressed blobs and layer order.
        manifest["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
        manifest["config"]["mediaType"] = "application/vnd.oci.image.config.v1+json"
        for layer in manifest["layers"]:
            layer["mediaType"] = "application/vnd.oci.image.layer.v1.tar+gzip"
        oci = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        if prefix.with_suffix(".oci.json").read_bytes() != oci:
            raise ValueError(f"unexpected Kind control plane OCI conversion for {role}")
        image = f"172.18.0.1:30555/iori/upstream/{source}@sha256:{hashlib.sha256(oci).hexdigest()}"
        patch = [{"op": "test", "path": "/spec/containers/0/image", "value": source},
                 {"op": "replace", "path": "/spec/containers/0/image", "value": image}]
        actual = (site / "node/bootstrap" / f"{role}+json.json").read_bytes()
        if actual != (json.dumps(patch, indent=2) + "\n").encode():
            raise ValueError(f"unexpected Kind static Pod override for {role}")
        link = f"../../{PREREQUISITES}/upstream/{role}"
        row = (f"| `{source}` | [`sha256:{pin}`]({link}.index.json) | [`{digest}`]({link}.manifest.json) "
               f"| [`{image}`]({link}.oci.json) |")
        if instructions.splitlines().count(row) != 1:
            raise ValueError(f"unexpected Kind control plane image mapping for {role}")


def verify_kind_provider_images(root, instructions):
    """Bind Helm inputs and the publication table to the checked upstream indexes."""
    verify_kind_control_plane(root, instructions)
    installs = [line for line in instructions.splitlines() if line.startswith("helm install ")]
    kyverno = (root / PREREQUISITES / "kyverno-zot-workload-identity.yaml").read_text(encoding="utf-8")
    for role, (source, field, pin) in KIND_PROVIDERS.items():
        index = json.loads((root / PREREQUISITES / "upstream" / f"{role}.json").read_bytes())
        children = [entry for entry in index["manifests"]
                    if entry.get("platform", {}).get("os") == "linux"
                    and entry["platform"].get("architecture") == "amd64"]
        if len(children) != 1 or children[0]["mediaType"] != "application/vnd.oci.image.manifest.v1+json":
            raise ValueError(f"expected one linux/amd64 OCI manifest for {role}")
        digest = children[0]["digest"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            raise ValueError(f"invalid linux/amd64 image digest for {role}")
        image = f"iori/upstream/{source}@{digest}"
        row = f"| `{source}` | [`sha256:{pin}`](../../{PREREQUISITES}/upstream/{role}.json) | `{image}` |"
        if instructions.splitlines().count(row) != 1:
            raise ValueError(f"unexpected Kind upstream image mapping for {role}")
        if role.startswith("kyverno-"):
            release = "iori-kyverno"
            argument = f'--set-string "{field}.registry=${{IORI_BOOTSTRAP_REGISTRY:?}}"'
            repository, tag = image.split(":", 1)
            if f"repository: {repository}\n" not in kyverno or f"tag: {tag}\n" not in kyverno:
                raise ValueError(f"unexpected Kind Kyverno values for {role}")
        else:
            release = "kaname" if role == "cnpg-kaname-postgresql" else "iori-postgres"
            argument = f'--set-string {field}="$IORI_BOOTSTRAP_REGISTRY/{image}"'
        matches = [line for line in installs if f" {release} " in line]
        if (len(matches) != 1 or matches[0].count(argument) != 1
                or matches[0].count(f"{field}.registry=" if release == "iori-kyverno" else f"{field}=") != 1):
            raise ValueError(f"unexpected Kind mirror argument for {role}")


def kind_runbook(document, revision, components, version):
    """Bind the published Helm instructions to the actual images in this package.

    The checksum of SHA256SUMS and the results of a run are external evidence.
    Including them in their own input files would create a circular dependency.
    """
    start, end = "<!-- package:inputs -->", "<!-- package:end -->"
    if document.count(start) != 1 or document.count(end) != 1:
        raise ValueError("expected one Kind installation section")
    body, stop, _ = document.split(start, 1)[1].partition(end)
    commands = [line for line in body.splitlines() if line.startswith("helm ")]
    if not stop or len(commands) != 43 or any(
        not line.startswith("helm install --create-namespace --wait ") for line in commands
    ):
        raise ValueError("expected the 43 ordered Kind installs")
    if version >= 54:
        chart = kaname_installation_for_version(version).removeprefix(f"{PREREQUISITES}/")
        kaname_charts = [
            match[1] for command in commands if (match := re.search(r"(?<!\S)kaname\s+(helm/\S+)", command))
        ]
        if kaname_charts != [chart]:
            raise ValueError("Kind instructions must install the pinned Kaname chart")
    if version >= 58:
        clusters = re.findall(r"`kind create cluster --config kind-openbao\.yaml --name ([a-z0-9][-a-z0-9]*) --wait 180s`", body)
        acceptance = [line for line in body.splitlines()
                      if line.startswith('python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" ')]
        if len(clusters) != 1:
            raise ValueError("expected one Kind cluster for acceptance")
        scenarios = ["", " --scenario web", " --scenario promote", " --scenario catalog"]
        if version >= 59:
            scenarios.extend([" --scenario account-replay", " --scenario web-update"])
        entry = ('python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" '
                 f'--context kind-{clusters[0]} --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY"')
        if acceptance != [entry + flag for flag in scenarios]:
            raise ValueError("acceptance must use the installed Kind context and every ordered scenario")
        for service in ("openbao", "zot"):
            archive, = (name.removeprefix(f"{PREREQUISITES}/") for name in KIND_HOOK_CHARTS
                        if f"/acceptance/{service}-" in name)
            matches = [line for line in commands if f" {service} helm/" in line]
            if (len(matches) != 1 or f" {service} {archive} " not in matches[0]
                    or '--set-string ioriAdapterImage="$IORI_ADAPTER_IMAGE"' not in matches[0]
                    or (service == "zot" and '--set-string ioriCarrierImage="$IORI_CARRIER_IMAGE"' not in matches[0])):
                raise ValueError(f"Kind instructions must install the pinned {service} acceptance chart")
    for variable, image in KIND_IMAGES.items():
        prefix = f"| `{variable}` | `iori/{image}@"
        body, count = re.subn(re.escape(prefix) + r"sha256:[a-f0-9]{64}` \|",
                              prefix + components[image]["digest"] + "` |", body)
        if count != 1:
            raise ValueError(f"missing or duplicate image in Kind installation table: {image}")
    body, count = re.subn(r"kindApplication\.sourceRevision=[a-f0-9]{40}\b",
                          "kindApplication.sourceRevision=" + revision, body)
    if count != 1:
        raise ValueError("expected one Iori source revision in the Kind installation")
    return (f"# Iori и OpenBao на чистом Kind\n\nИсходники стенда закреплены на `{revision}`. "
            "Контрольная сумма всего комплекта указывается во внешней описи. "
            "После последнего релиза разрешена только приёмка.\n\n"
            f"## Входы установки\n\n{start}\n{body.strip()}\n\n{end}\n")


def kubelet_provider_config(carrier_digest):
    """Bind the kubelet to the same immutable launch image as the release."""
    registry = "zot.prt-zot.svc.cluster.local:5000"
    carrier = registry + "/iori/system/iori-launch-init"
    return {
        "apiVersion": "kubelet.config.k8s.io/v1", "kind": "CredentialProviderConfig",
        "providers": [{
            "name": "iori", "apiVersion": "credentialprovider.kubelet.k8s.io/v1",
            "defaultCacheDuration": "0s", "matchImages": [registry + "/iori/apps", carrier],
            "args": ["kubelet-credential-provider", "--registry", registry,
                     "--carrier-image", f"{carrier}@{carrier_digest}"],
            "tokenAttributes": {
                "serviceAccountTokenAudience": f"https://{registry}/runtime",
                "cacheType": "Token", "requireServiceAccount": True,
            },
        }],
    }


def verify_kaname_runtime_patch(builder, patch_sha256):
    """Check the builder's literal patch pin without executing the bundled script."""
    try:
        module = ast.parse(builder.read_bytes(), filename=str(builder))
    except SyntaxError as error:
        raise ValueError("invalid Kaname runtime builder syntax") from error
    pins = [
        statement.value for statement in module.body
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PATCH_DIGEST" for target in statement.targets
        )
    ]
    if len(pins) != 1 or not isinstance(pins[0], ast.Constant) or pins[0].value != f"sha256:{patch_sha256}":
        raise ValueError("Kaname runtime patch does not match the builder's PATCH_DIGEST")


V52_HELM_REMOVALS = (
    V51_MAILBOX_FORWARD,
    f"{PREREQUISITES}/helm/kaname-auth-edge/templates/materials.yaml",
    *(f"{PREREQUISITES}/kaname/{name}" for name in (
        "files/prepare-database.sh", "files/publish-receipt.py", "files/publish.sh",
        "files/writer-seats.sql", "tests/test_publication_receipt.py",
    )),
)
KANAME_INSTALLATION_SHA256 = {
    V44_KANAME_INSTALLATION: "9bf2f61d7cf56f02d37c8d91927b486aa3faca95085f7ad2db1cedf729b05839",
    V45_KANAME_INSTALLATION: "748153cc135f156ed4d4834d90a9a0ddc43950012a1ac558661629f622225bd4",
    V52_KANAME_INSTALLATION: "d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541",
    V54_KANAME_INSTALLATION: "4d5b2d3d94ce4fb10a4e84decb968dca732ef1179b5b66b0880970a88ddf1965",
    V55_KANAME_INSTALLATION: "643d5935979a4e3be10b658dae4ca7d3d671b0d9c8a606b45ba32810bd7b81c9",
    V56_KANAME_INSTALLATION: "e7c439538d59c5b7470457a87a06cbdddac7c0931e6058e1501e30261e2c5ac4",
    V57_KANAME_INSTALLATION: "59dc6f9b25a950af00205a5b9182ce067547cbf5ec0160cbca7a35e09c355a30",
}
V52_HELM_ADDITIONS = (
    KANAME_RUNTIME_BUILDER,
    "scripts/build-kind-envoy-oci.py",
    f"{PREREQUISITES}/envoy/patches/oidc-hmac-from-openbao-agent.patch",
    f"{PREREQUISITES}/iori-openbao.yaml",
    "deploy/iori/templates/_kind-application.tpl",
    "deploy/iori/templates/kind-application.yaml",
    *(f"deploy/iori/files/kind/{name}" for name in (
        "api.yaml", "assignment-controller.yaml",
        "controller-profiles.yaml", "helm-values.yaml", "kaname-registration.pb",
        "vault-projection-catalog.yaml", "vault-projection-proof.yaml", "vault-projection-reconcile.yaml",
        "vault-route.yaml", "workload-delivery.yaml", "workload-guard.yaml", "workload-observation.yaml",
    )),
    "deploy/iori/templates/_kind-runtime.tpl",
    "deploy/iori/templates/_openbao-agent.tpl",
    "deploy/iori/templates/_api-postgres.tpl",
    "deploy/iori/templates/_bao-api-materials.tpl",
    "deploy/iori/templates/_bao-oauth.tpl",
    "deploy/iori/templates/_assignment-bao-materials.tpl",
    "deploy/iori/templates/_bao-proxy.tpl",
    "deploy/iori/templates/bao-projection-controller.yaml",
    "deploy/iori/tests/bao_materials.py",
    "deploy/iori/tests/bao_oauth.py",
    "deploy/iori/tests/api_postgres.py",
    "deploy/iori/tests/bao_api.py",
    "deploy/iori/tests/bao_controller.py",
    "deploy/iori/tests/bao_install.py",
    "deploy/iori/tests/accept_openbao_kind.py",
    "deploy/iori/tests/test_accept_openbao_kind.py",
    "deploy/iori/tests/bao_delivery.py",
    "deploy/iori/tests/bao_projection.py",
    "deploy/iori/tests/bao_proxy.py",
    "deploy/iori/templates/_workload-observation.tpl",
    "deploy/iori/templates/workload-observation.yaml",
    "deploy/iori/tests/assignment_controller.py",
    "deploy/iori/tests/cnpg_certificates.py",
    "deploy/iori/tests/cnpg_mtls.py",
    "deploy/iori/tests/workload_observation.py",
    *(f"{PREREQUISITES}/{name}" for name in (
        "cert-manager.yaml",
        "kind-kaname.yaml",
        "helm/kind-identity/kaname-publication.yaml",
        "kaname/templates/_kind-bao.tpl",
        "kaname/templates/_postgres.tpl",
        "kaname/patches/postgres-mtls.patch",
        "kaname/patches/native-migration.patch",
        "kind-openbao.yaml",
        "admission/admission.yaml",
        "admission/webhook.kubeconfig",
        "node/hosts",
        "node/registries/zot.prt-zot.svc.cluster.local_5000_/hosts.toml",
        "helm/bao-certificates/templates/kind-zot.yaml",
        "helm/bao-certificates/tests/zot.py",
        "helm/bao-certificates/templates/kind-admission.yaml",
        "helm/bao-certificates/tests/render.py",
        "helm/kaname-auth-edge/templates/_trust.tpl",
        "helm/application-publisher/Chart.yaml",
        "helm/application-publisher/README.md",
        "helm/application-publisher/values.yaml",
        "helm/application-publisher/templates/publisher.yaml",
        "helm/application-publisher/tests/render.py",
        "helm/kaname-test-mailbox/values.schema.json",
        "helm/openbao-jwt-bootstrap/tests/render.py",
        "helm/provider-materials/templates/zot-public.yaml",
        "helm/provider-materials/tests/verify-zot-workload-identity.py",
        "helm/bao-cnpg-profile/Chart.yaml",
        "helm/bao-cnpg-profile/values.yaml",
        "helm/bao-cnpg-profile/templates/profile.yaml",
        "helm/bao-cnpg-profile/tests/render.py",
        "helm/bao-kyverno-profile/Chart.yaml",
        "helm/bao-kyverno-profile/values.yaml",
        "helm/bao-kyverno-profile/templates/profile.yaml",
        "helm/bao-kyverno-profile/tests/render.py",
        "kaname/templates/bao-agent.yaml",
        "kaname/tests/test_kind_bao.py",
        "kaname/tests/test_postgresql_tls.py",
        "release-zot.yaml",
        "helm/bao-platform-controller/.helmignore",
        "helm/bao-platform-controller/Chart.yaml",
        "helm/bao-platform-controller/values.yaml",
        "helm/bao-platform-controller/templates/controller.yaml",
        "helm/bao-platform-controller/tests/render.py",
        "helm/bao-agent-keys/.helmignore",
        "helm/bao-agent-keys/tests/render.py",
        "helm/bao-agent-keys/Chart.yaml",
        "helm/bao-agent-keys/README.md",
        "helm/bao-agent-keys/values.yaml",
        "helm/bao-agent-keys/templates/initializer.yaml",
        "helm/bao-certificates/Chart.yaml",
        "helm/bao-certificates/README.md",
        "helm/bao-certificates/values.yaml",
        "helm/bao-certificates/files/inventory.yaml",
        "helm/bao-certificates/templates/certificates.yaml",
        "helm/cert-manager-v1.21.3.tgz",
        "helm/cert-manager-v1.21.3.tgz.prov",
        "helm/cloudnative-pg-0.30.0.tgz",
        "helm/gateway-helm-v1.10.1.tgz",
        "helm/jetstack.gpg",
        "helm/kyverno-3.10.0.tgz",
        "helm/openbao-0.30.8.tgz",
        "helm/victoria-metrics-operator-0.69.0.tgz",
        "helm/zot-0.1.124.tgz",
        "helm/kind-certificates/files/inventory.yaml",
        "helm/kind-certificates/templates/certificates.yaml",
        "helm/kind-certificates/templates/readiness.yaml",
        "helm/kind-identity/templates/install.yaml",
        "helm/launch-publisher/templates/publish.yaml",
        "helm/release-authority/Chart.yaml",
        "helm/release-authority/templates/authority.yaml",
        "helm/release-authority/values.yaml",
    )),
    *(f"{PREREQUISITES}/helm/{chart}/{name}"
      for chart in ("kind-certificates", "kind-identity", "launch-publisher")
      for name in ("Chart.yaml", "README.md", "values.yaml", "tests/render.py")),
)
V51_HELM_ADDITIONS = (f"{PREREQUISITES}/kyverno-zot-workload-identity.yaml",)
V50_HELM_ADDITIONS = (
    "deploy/iori/templates/native-workload-runtime-class.yaml",
    "deploy/iori/templates/registry-kubelet-pull.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/kyverno.yaml",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-kyverno.py",
    f"{PREREQUISITES}/zot-workload-identity.md",
    f"{PREREQUISITES}/zot-workload-identity.yaml",
)
V49_HELM_ADDITIONS = (
    "deploy/iori/templates/_workload-delivery.tpl",
    "deploy/iori/templates/_workload-guard.tpl",
)

V46_HELM_ADDITIONS = tuple(f"{PREREQUISITES}/helm/public-gateway/{name}" for name in (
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

V44_HELM_ADDITIONS = ("deploy/iori/tests/controller_installation_workload.py",)

V43_HELM_ADDITIONS = (
    "deploy/iori/templates/_vault-route.tpl",
    "deploy/iori/tests/cold_install_values.py",
    f"{PREREQUISITES}/iori-combined.yaml",
)

V42_HELM_ADDITIONS = (
    "deploy/iori/templates/wal/_database-clients.tpl",
    "deploy/iori/templates/wal/database-clients.yaml",
    "deploy/iori/tests/controller_cold_start.py",
)

V41_HELM_ADDITIONS = (
    "deploy/iori/templates/_portal-api.tpl",
    "deploy/iori/templates/admin.yaml",
    "deploy/iori/tests/proxy.py",
    f"{PREREQUISITES}/helm/provider-materials/templates/envoy.yaml",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-envoy.py",
)

V40_HELM_ADDITIONS = (
    "deploy/iori/templates/_portal-enrollment.tpl",
    "deploy/iori/templates/_vault-projection-readback.tpl",
    f"{PREREQUISITES}/kaname/patches/publication-lifecycle.patch",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify_jwt_profile.py",
)
LEGACY_HELM_INSTALLATION_ASSETS = (
    "deploy/iori/templates/wal-bootstrap.yaml",
    "deploy/iori/templates/wal-genesis.yaml",
    *(f"{PREREQUISITES}/{name}" for name in (
        "helm/kaname-portal-enrollment/Chart.yaml",
        "helm/kaname-portal-enrollment/README.md",
        "helm/kaname-portal-enrollment/templates/enrollment.yaml",
        "helm/kaname-portal-enrollment/values.yaml",
        "helm/openbao-d5-bootstrap/templates/verify-projection.yaml",
        "helm/openbao-jwt-bootstrap/files/configure.py",
        "helm/openbao-jwt-bootstrap/templates/configure.yaml",
        "kaname/templates/authority-test.yaml",
    )),
)

HELM_EXECUTABLES = (
    "deploy/iori/render-values.py",
    f"{PREREQUISITES}/install.sh",
)

V38_HELM_ASSETS = (
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_subject.tpl",
)

HELM_ASSETS = (
    *HELM_EXECUTABLES,
    "deploy/iori/Chart.yaml",
    "deploy/iori/README.md",
    "deploy/iori/crds/wal-admission.yaml",
    "deploy/iori/templates/_kube-api.tpl",
    "deploy/iori/templates/_portal-client.tpl",
    "deploy/iori/templates/_private-adapter.tpl",
    "deploy/iori/templates/_vault-projection.tpl",
    "deploy/iori/templates/_kaname-publication.tpl",
    "deploy/iori/templates/api-materials.yaml",
    "deploy/iori/templates/api.yaml",
    "deploy/iori/templates/assignment-controller.yaml",
    "deploy/iori/templates/components.yaml",
    "deploy/iori/templates/database-credentials.yaml",
    "deploy/iori/templates/database-order-bootstrap.yaml",
    "deploy/iori/templates/database-order-install.yaml",
    "deploy/iori/templates/database-reference.yaml",
    "deploy/iori/templates/openbao-binding-enrollment.yaml",
    "deploy/iori/templates/openbao-binding-lease.yaml",
    "deploy/iori/templates/portal-edge.yaml",
    "deploy/iori/templates/portal.yaml",
    "deploy/iori/templates/postgresql.yaml",
    "deploy/iori/templates/registry-owner.yaml",
    "deploy/iori/templates/route-reference.yaml",
    "deploy/iori/templates/vault-projection-ledger-init.yaml",
    "deploy/iori/templates/vault-projection.yaml",
    "deploy/iori/templates/vault-route-ledger-init.yaml",
    "deploy/iori/templates/vault-route.yaml",
    "deploy/iori/templates/wal-owner.yaml",
    "deploy/iori/templates/wal/_genesis.tpl",
    "deploy/iori/templates/wal/admission.yaml",
    "deploy/iori/templates/wal/kind-database-ingress.yaml",
    "deploy/iori/templates/wal/rbac.yaml",
    "deploy/iori/values.yaml",
    "deploy/postgresql/openbao-binding-leases.sql",
    "deploy/postgresql/wal-admission-mvp.md",
    "deploy/postgresql/wal-genesis.sql",
    "deploy/postgresql/wal-observation.sql",
    "deploy/postgresql/wal-observation-functions.sql",
    "internal/dborderowner/effects.sql",
    "internal/dborderowner/qualification.sql",
    "internal/dborderowner/schema.sql",
    V37_KANAME_INSTALLATION,
    *(f"{PREREQUISITES}/{name}" for name in (
        "README.md",
        "artifacts.tsv",
        "cloudnative-pg.yaml",
        "envoy-gateway.yaml",
        "helm/envoy-class/Chart.yaml",
        "helm/envoy-class/templates/class.yaml",
        "helm/envoy-crds-1.10.1.tgz",
        "helm/gateway-api-crds-1.6.1.tgz",
        "helm/kaname-auth-edge/Chart.yaml",
        "helm/kaname-auth-edge/README.md",
        "helm/kaname-auth-edge/files/auth.js",
        "helm/kaname-auth-edge/files/form.html",
        "helm/kaname-auth-edge/templates/edge.yaml",
        "helm/kaname-auth-edge/templates/materials.yaml",
        "helm/kaname-auth-edge/tests/browser.cjs",
        "helm/kaname-auth-edge/tests/render.py",
        "helm/kaname-auth-edge/values.yaml",
        "helm/kaname-controller-enrollment/Chart.yaml",
        "helm/kaname-controller-enrollment/README.md",
        "helm/kaname-controller-enrollment/templates/_scope.tpl",
        "helm/kaname-controller-enrollment/templates/enroll.yaml",
        "helm/kaname-controller-enrollment/templates/seed.yaml",
        "helm/kaname-controller-enrollment/values.yaml",
        "helm/kaname-test-mailbox/Chart.yaml",
        "helm/kaname-test-mailbox/README.md",
        "helm/kaname-test-mailbox/templates/mailbox.yaml",
        "helm/kaname-test-mailbox/templates/port-forward.yaml",
        "helm/kaname-test-mailbox/values.yaml",
        "helm/kyverno-admission-rbac/Chart.yaml",
        "helm/kyverno-admission-rbac/README.md",
        "helm/kyverno-admission-rbac/templates/_helpers.tpl",
        "helm/kyverno-admission-rbac/templates/aggregated-roles.yaml",
        "helm/kyverno-admission-rbac/templates/rbac.yaml",
        "helm/openbao-d5-bootstrap/Chart.yaml",
        "helm/openbao-d5-bootstrap/README.md",
        "helm/openbao-d5-bootstrap/files/verify-projection.py",
        "helm/openbao-d5-bootstrap/openbao-values.yaml",
        "helm/openbao-d5-bootstrap/templates/_projection.tpl",
        "helm/openbao-d5-bootstrap/templates/initialize.yaml",
        "helm/openbao-d5-bootstrap/tests/render.py",
        "helm/openbao-d5-bootstrap/values.yaml",
        "helm/openbao-jwt-bootstrap/Chart.yaml",
        "helm/openbao-jwt-bootstrap/README.md",
        "helm/openbao-jwt-bootstrap/templates/prepare.yaml",
        "helm/openbao-jwt-bootstrap/templates/validate.yaml",
        "helm/openbao-jwt-bootstrap/values.yaml",
        "helm/provider-materials/Chart.yaml",
        "helm/provider-materials/README.md",
        "helm/provider-materials/templates/materials.yaml",
        "helm/provider-materials/values.schema.json",
        "helm/provider-materials/values.yaml",
        "iori-postgres.yaml",
        "kaname/Chart.yaml",
        "kaname/README.md",
        "kaname/assemble-chart.py",
        "kaname/files/prepare-database.sh",
        "kaname/files/publish-receipt.py",
        "kaname/files/publish.sh",
        "kaname/files/writer-seats.sql",
        "kaname/patches/migration-sidecar.patch",
        "kaname/patches/postgres-ca.patch",
        "kaname/templates/_helpers.tpl",
        "kaname/templates/authority-delivery.yaml",
        "kaname/templates/authority-publication.yaml",
        "kaname/templates/material.yaml",
        "kaname/templates/postgresql.yaml",
        "kaname/tests/test_publication_receipt.py",
        "kaname/tests/test_registration_writer_config.py",
        "kaname/values.yaml",
        "kyverno.yaml",
        "migration/openbao-existing-pvc.yaml",
        "migration/zot-existing-pvc.yaml",
        "observability.yaml",
        "openbao-kind.yaml",
        "openbao.yaml",
        "victoria-operator.yaml",
        "zot.yaml",
    )),
)


def kaname_installation_for_version(version):
    if version >= 57:
        return V57_KANAME_INSTALLATION
    if version >= 56:
        return V56_KANAME_INSTALLATION
    if version >= 55:
        return V55_KANAME_INSTALLATION
    if version >= 54:
        return V54_KANAME_INSTALLATION
    if version >= 52:
        return V52_KANAME_INSTALLATION
    if version >= 45:
        return V45_KANAME_INSTALLATION
    if version >= 44:
        return V44_KANAME_INSTALLATION
    if version >= 40:
        return V40_KANAME_INSTALLATION
    if version >= 39:
        return V39_KANAME_INSTALLATION
    return V37_KANAME_INSTALLATION


def helm_assets_for_version(version):
    archive = kaname_installation_for_version(version)
    if version >= 40:
        assets = HELM_ASSETS + V40_HELM_ADDITIONS
    else:
        assets = HELM_ASSETS + LEGACY_HELM_INSTALLATION_ASSETS
    assets = tuple(archive if asset == V37_KANAME_INSTALLATION else asset for asset in assets)
    if version >= 38:
        assets += V38_HELM_ASSETS
    if version >= 41:
        assets += V41_HELM_ADDITIONS
    if version >= 42:
        assets += V42_HELM_ADDITIONS
    if version >= 43:
        assets += V43_HELM_ADDITIONS
    if version >= 44:
        assets += V44_HELM_ADDITIONS
    if version >= 46:
        assets += V46_HELM_ADDITIONS
    if version >= 49:
        assets += V49_HELM_ADDITIONS
    if version >= 50:
        assets += V50_HELM_ADDITIONS
    if version >= 51:
        assets += V51_HELM_ADDITIONS
    if version >= 52:
        assets = tuple(asset for asset in assets if asset not in V52_HELM_REMOVALS)
        assets += V52_HELM_ADDITIONS + (KIND_KUBELET_CONFIG,)
    if version >= 53:
        assets += V53_HELM_ADDITIONS
    if version >= 54:
        assets += V54_HELM_ADDITIONS
    if version >= 56:
        assets = tuple(asset for asset in assets if asset not in V56_HELM_REMOVALS)
    if version >= 57:
        assets = tuple(asset for asset in assets if asset not in V57_HELM_REMOVALS) + V57_HELM_ADDITIONS
    if version >= 58:
        assets += V58_HELM_ADDITIONS
    if version >= 59:
        assets += V59_HELM_ADDITIONS
    if version >= 53 and len(assets) != len(set(assets)):
        raise ValueError("duplicate release Helm asset")
    return assets
