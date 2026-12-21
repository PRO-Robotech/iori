#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check Kubernetes access and mutation ownership in the packaged Kind Helm releases.

Render through the read-only loopback discovery fixture and check declared
workloads, credentials and RBAC before container or admission execution.
"""

from collections import defaultdict
from contextlib import nullcontext
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
import runpy
import unittest

import yaml

from test_namespace_postgres_tls import install_d5_admission_guards, render_fixture_namespace_chart


FIXTURE = runpy.run_path(str(Path(__file__).with_name("test-namespace-charts.py")))
NATIVE = runpy.run_path(str(Path(__file__).with_name("test-kind-native-database-render.py")))
RELEASES = {
    "cert-manager", "trust-manager", "openbao", "cnpg", "zot", "envoy", "observability", "kyverno",
    "kaname", "oci-publish", "iori",
}
POD_KINDS = {"Pod", "Job", "CronJob", "DaemonSet", "Deployment", "ReplicaSet", "ReplicationController", "StatefulSet"}
PERSISTENT = {"DaemonSet", "Deployment", "StatefulSet"}
SHELL_WRITE = re.compile(
    r"\b(?:kubectl|oc)\b[^\n;|&]*\b(?:apply|create|replace|patch|delete|scale|annotate|label|exec|cp|rollout\s+restart)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall|rollback)\b"
)
RETIRED_STAGE = re.compile(
    r"(?<![a-z0-9-])(?:initialize-platform-keys|initialize-d5-lease-key|wait-platform-key-consumer|"
    r"verify-bao-certificates|openbao-authorization-controller|gateway-oauth|kind-publisher|"
    r"prepare-gateway|wait-database-clients|bootstrap-closed|--require-wal|"
    r"openbao-binding-enrollment|kaname-publication-receipt|portal-enroll|controller-enroll)(?![a-z0-9-])"
)
RBAC_WRITE = {"create", "patch", "update", "delete", "deletecollection", "bind", "escalate", "impersonate", "*"}
EXEC_SUBRESOURCES = {"pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "nodes/proxy", "services/proxy"}
AUTH_REVIEW = {
    ("authentication.k8s.io", "tokenreviews"), ("authentication.k8s.io", "selfsubjectreviews"),
    ("authorization.k8s.io", "subjectaccessreviews"), ("authorization.k8s.io", "localsubjectaccessreviews"),
    ("authorization.k8s.io", "selfsubjectaccessreviews"), ("authorization.k8s.io", "selfsubjectrulesreviews"),
}
TOKEN_REQUEST = "serviceaccounts/token"
KUBE_AUDIENCE = {"", "https://kubernetes.default.svc", "https://kubernetes.default.svc.cluster.local"}
KUBE_TOKEN_MOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
BUILTIN_READERS = {"system:auth-delegator", "system:service-account-issuer-discovery", "system:discovery", "view"}
SOURCE = re.compile(r"^# Source: (.+)$", re.MULTILINE)
CONTROLLERS = {
    ("prt-openbao", "openbao-platform-controller", "controller", "openbao-platform-controller"),
    ("prt-openbao", "iori-managed-https-issuer-owner", "issuer", "managed-https-issuer"),
    ("prt-cnpg", "iori-cnpg-qualification-capture", "audit", "cnpg-audit-cut"),
    ("prt-oci-publish", "application-publisher", "application-publisher", "application-publisher"),
    ("prt-iori", "iori-controller", "iori-controller", "reconcile"),
}
UPSTREAM_CONTROLLERS = {
    ("prt-cert-manager", "cert-manager", "cert-manager-controller"),
    ("prt-cert-manager", "cert-manager-cainjector", "cert-manager-cainjector"),
    ("prt-cert-manager", "cert-manager-webhook", "cert-manager-webhook"),
    ("prt-trust-manager", "trust-manager", "trust-manager"),
    ("prt-cnpg", "cnpg", "manager"),
    ("prt-envoy", "envoy-gateway", "envoy-gateway"),
    ("prt-observability", "iori-victoria-operator", "operator"),
    ("prt-kyverno", "kyverno-admission-controller", "kyverno"),
    ("prt-kyverno", "kyverno-background-controller", "controller"),
    ("prt-kyverno", "kyverno-cleanup-controller", "controller"),
    ("prt-kyverno", "kyverno-reports-controller", "controller"),
}
SENSITIVE_HOST_PATHS = {"/etc/kubernetes", "/var/lib/kubelet", "/var/run/docker.sock", "/run/docker.sock",
                        "/var/run/containerd", "/run/containerd", "/var/run/crio", "/run/crio"}
PUBLIC_CNPG_HOST_FILES = {"/etc/kubernetes/pki/apiserver.crt", "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml"}


@dataclass(frozen=True)
class Manifest:
    domain: str
    namespace: str
    source: str
    data: dict

    @property
    def name(self):
        return self.data["metadata"]["name"]

    @property
    def kind(self):
        return self.data["kind"]

    @property
    def vendor(self):
        return "/charts/" in self.source

    @property
    def key(self):
        return self.kind, self.namespace, self.name

    @property
    def location(self):
        return f"{self.namespace}/{self.kind}/{self.name} [{self.source}]"

    @property
    def hook(self):
        return self.data.get("metadata", {}).get("annotations", {}).get("helm.sh/hook", "")


def manifests(text, domain, namespace):
    for chunk in re.split(r"^---\s*$", text, flags=re.MULTILINE):
        doc = yaml.safe_load(chunk)
        if doc:
            origin = SOURCE.search(chunk)
            if not origin:
                raise ValueError(f"Helm did not identify the source of {doc['kind']}/{doc['metadata']['name']}")
            yield Manifest(domain, doc["metadata"].get("namespace", namespace), origin[1], doc)


def pod_template(doc):
    if doc.kind == "Pod":
        return doc.data
    spec = doc.data["spec"]
    if doc.kind == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return spec["template"]


def matches_service_account(subject, binding_namespace, namespace, account):
    kind, name = subject.get("kind"), subject.get("name")
    if kind == "ServiceAccount":
        return (subject.get("namespace", binding_namespace), name) == (namespace, account)
    if kind == "User":
        return name == f"system:serviceaccount:{namespace}:{account}"
    if kind == "Group":
        return name in {"system:authenticated", "system:serviceaccounts", f"system:serviceaccounts:{namespace}"}
    return False


def write_rules(rule):
    all_verbs = set(rule["verbs"])
    mutations = all_verbs & RBAC_WRITE
    if rule.get("nonResourceURLs"):
        return {f"{verb} {url}" for verb in mutations for url in rule["nonResourceURLs"]}
    names = "=" + ",".join(rule["resourceNames"]) if rule.get("resourceNames") else ""
    access = set()
    for group in rule.get("apiGroups", []):
        for resource in rule.get("resources", []):
            if (group, resource) in AUTH_REVIEW:
                continue
            verbs = all_verbs if resource in EXEC_SUBRESOURCES else mutations
            access.update(f"{verb} {group or 'core'}/{resource}{names}" for verb in verbs)
    return access


def platform_token_volume(volume, legacy_tokens):
    if volume.get("secret", {}).get("secretName") in legacy_tokens:
        return True
    for projection in volume.get("projected", {}).get("sources", []):
        if projection.get("secret", {}).get("name") in legacy_tokens:
            return True
        token = projection.get("serviceAccountToken")
        if token is None:
            continue
        audience = token.get("audience", "")
        if audience in KUBE_AUDIENCE or not audience.startswith(("iori://kind/", "vault://", "https://zot.")):
            return True
    return False


def mounted_scripts(container, volumes, configs):
    for mount in container.get("volumeMounts", []):
        volume = volumes.get(mount["name"], {})
        direct = volume.get("configMap")
        projected = [p["configMap"] for p in volume.get("projected", {}).get("sources", []) if "configMap" in p]
        for source in ([direct] if direct else []) + projected:
            data = configs.get(source["name"], {})
            for key in [item["key"] for item in source.get("items", [])] or data:
                content = data.get(key, "")
                if key.endswith((".sh", ".bash", ".py", ".pl", ".rb")) or content.startswith("#!"):
                    yield key


class RenderedKubernetesAccess:
    def __init__(self, docs):
        self.accounts = {}
        self.configs = defaultdict(dict)
        self.legacy_tokens = defaultdict(set)
        self.roles = {}
        self.bindings = []
        for doc in docs:
            if doc.kind == "ServiceAccount":
                self.accounts[doc.namespace, doc.name] = doc.data
            elif doc.kind == "Secret" and doc.data.get("type") == "kubernetes.io/service-account-token":
                self.legacy_tokens[doc.namespace].add(doc.name)
            elif doc.kind == "ConfigMap":
                self.configs[doc.namespace][doc.name] = doc.data.get("data", {})
            elif doc.kind in {"Role", "ClusterRole"}:
                self.roles[doc.kind, doc.namespace if doc.kind == "Role" else "", doc.name] = doc
            elif doc.kind in {"RoleBinding", "ClusterRoleBinding"}:
                self.bindings.append(doc)

    def permissions(self, namespace, account, *, include_builtin_readers=False):
        for binding in self.bindings:
            match = any(matches_service_account(subject, binding.namespace, namespace, account)
                        for subject in binding.data.get("subjects", []))
            if not match:
                continue
            ref = binding.data["roleRef"]
            role = self.roles.get((ref["kind"], binding.namespace if ref["kind"] == "Role" else "", ref["name"]))
            if role is not None:
                for rule in role.data.get("rules", []):
                    yield binding, rule
            elif ref["name"] in BUILTIN_READERS:
                if include_builtin_readers:
                    # Built-ins are not in the release. A reference to one is
                    # still a grant outside the product's exact API contract.
                    yield binding, {"builtinRole": ref["name"]}
            else:
                # A missing role in the packaged releases may be provided by the cluster.
                # Do not assume its privileges are read-only.
                yield binding, {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}

    def credentials(self, doc, pod, container):
        account = pod.get("serviceAccountName", "default")
        sa = self.accounts.get((doc.namespace, account), {})
        mounts = container.get("volumeMounts", [])
        implicit = pod.get("automountServiceAccountToken", sa.get("automountServiceAccountToken", True))
        if implicit and not any(mount["mountPath"] == KUBE_TOKEN_MOUNT for mount in mounts):
            return True
        secrets = self.legacy_tokens[doc.namespace]
        if any(env.get("valueFrom", {}).get("secretKeyRef", {}).get("name") in secrets
               for env in (container.get("env") or [])) or any(
                env.get("secretRef", {}).get("name") in secrets for env in (container.get("envFrom") or [])):
            return True
        mounted = {mount["name"] for mount in mounts}
        return any(volume["name"] in mounted and platform_token_volume(volume, self.legacy_tokens[doc.namespace])
                   for volume in pod.get("volumes", []))


def startup_command_violation(argv):
    command = " ".join(argv)
    if RETIRED_STAGE.search(command):
        return "retired installation stage"
    if SHELL_WRITE.search(command):
        return "imperative Kubernetes write command"
    if re.search(r"\b(?:bao|vault)\s+(?:write|delete|auth|secrets|policy|operator|token|kv)\b", command):
        return "configuration CLI"
    if not argv:
        return None
    tool = Path(argv[0]).name
    if tool == "busybox" and argv[1:2] == ["test"]:
        return None
    if tool == "bao" and argv[1:2] in (["agent"], ["server"]):
        return None
    if tool in {"sh", "bash", "zsh", "ash", "dash", "ksh", "fish", "busybox", "env", "ruby", "node",
                "perl", "pwsh", "powershell"} or re.fullmatch(r"python[0-9.]*", tool) or tool.endswith(
                    (".sh", ".bash", ".py", ".rb", ".pl")):
        return "setup interpreter or script"
    if tool in {"kubectl", "oc", "helm", "bao", "vault", "psql", "curl", "wget", "skopeo", "cosign"}:
        return "configuration CLI"
    return None


def lasting_owner(doc, pod, stage, container):
    if doc.kind not in PERSISTENT or doc.hook or pod.get("serviceAccountName") != doc.name:
        return False
    owner = (doc.namespace, doc.name, container["name"])
    if stage != "containers":
        # Only the continuous platform controller may take this position.
        # The succeeding Agent consumes the policy published at readiness.
        if not (stage == "initContainers" and owner == ("prt-openbao", "openbao-platform-controller", "controller")
                and doc.kind == "Deployment" and doc.domain == "openbao" and not doc.vendor
                and container.get("restartPolicy") == "Always"
                and container.get("startupProbe", {}).get("httpGet") == {"path": "/readyz", "port": "http"}):
            return False
    if doc.vendor and owner in UPSTREAM_CONTROLLERS:
        return True
    mode, *_ = container.get("args") or [""]
    return (*owner, mode) in CONTROLLERS


def upstream_dry_run(doc, pod, stage, container, writes):
    # This exact upstream command uses a client with DryRun enabled.
    return (doc.vendor and doc.domain == "cert-manager" and doc.namespace == "prt-cert-manager"
            and doc.name == "cert-manager-startupapicheck" and doc.kind == "Job" and doc.hook == "post-install"
            and pod.get("serviceAccountName") == doc.name and stage == "containers" and container["name"] == doc.name
            and container.get("args", [])[:2] == ["check", "api"]
            and writes == {"create cert-manager.io/certificaterequests"})


def cnpg_fence_canary_is_sealed(docs, doc, pod, permissions):
    name = "iori-cnpg-writer-fence"
    canary = name + "-canary"
    if ((doc.domain, doc.namespace, doc.kind, doc.name) != ("iori", "prt-iori", "Deployment", "iori-api")
            or pod.get("serviceAccountName") != "iori-api"
            or [(binding.namespace, rule) for binding, rule in permissions if write_rules(rule)] != [
                ("prt-cnpg", {"apiGroups": [""], "resources": ["configmaps"],
                             "resourceNames": [canary], "verbs": ["get", "patch"]}),
            ]):
        return False
    expected = json.loads((FIXTURE["SOURCE"] / "deploy/iori/files/kind/cnpg-writer-fence-policy.json").read_text())
    constraints = expected["matchConstraints"]
    deny_canary_update = (
        "!(request.resource.group == '' && request.resource.resource == 'configmaps' && request.namespace == 'prt-cnpg' && "
        "request.name == 'iori-cnpg-writer-fence-canary') || request.operation == 'CREATE'"
    )
    if (expected.get("failurePolicy") != "Fail" or expected.get("matchConditions") or expected.get("paramKind")
            or constraints.get("matchPolicy") != "Exact" or constraints.get("excludeResourceRules")
            or constraints.get("namespaceSelector") or constraints.get("objectSelector")
            or {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE", "DELETE"],
                "resourceNames": [canary], "resources": ["configmaps"], "scope": "Namespaced"} not in constraints["resourceRules"]
            or not any(validation.get("expression") == deny_canary_update for validation in expected["validations"])):
        return False
    for kind, expected_spec in (("ValidatingAdmissionPolicy", expected),
                                ("ValidatingAdmissionPolicyBinding", {"policyName": name, "validationActions": ["Audit", "Deny"]})):
        specs = [item.data.get("spec") for item in docs if (item.domain, item.kind, item.name) == ("iori", kind, name)]
        if specs != [expected_spec]:
            return False
    records = [item.data for item in docs if (item.domain, item.namespace, item.kind, item.name) ==
               ("iori", "prt-cnpg", "ConfigMap", canary)]
    return len(records) == 1 and records[0].get("immutable") is True and records[0].get("data") == {"purpose": "writer-fence-canary"}


def admitted_kyverno_pod(docs, doc, pod):
    # Model only the checked, unconditional single removal. The Kubernetes
    # evaluator in TestKyvernoPodGuards runs the actual CEL and JSONPatch.
    rules = FIXTURE["kyverno_guards"]()
    actual = [d.data for d in docs if d.domain == "openbao" and d.name in
              {"iori-kyverno-fresh-install", "iori-kyverno-init-isolation"}]
    init = pod.get("initContainers", [])
    if (len(actual) != 4 or not all(rule in actual for rule in rules)
            or doc.namespace != "prt-kyverno" or doc.kind != "Deployment" or not doc.vendor
            or pod.get("serviceAccountName") != "kyverno-admission-controller"
            or len(init) != 2 or init[0]["name"] != "install-iori-registry-helper" or init[1]["name"] != "kyverno-pre"
            or not init[1]["image"].endswith("/iori/upstream/reg.kyverno.io/kyverno/kyvernopre:v1.20.0@sha256:"
                                             "0b3ef40d1570c36b5f00c2847e48c1be80130af2eb97712f78f6fb225a064625")):
        return pod
    return {**pod, "initContainers": init[:1]}


def unsafe_host_mount(doc, container, volume, mount):
    host = volume.get("hostPath", {}).get("path")
    if host is None:
        return False
    if (doc.namespace, doc.name, container["name"]) == ("prt-cnpg", "iori-cnpg-qualification-capture", "audit"):
        if host in PUBLIC_CNPG_HOST_FILES or host == "/var/log/iori-cnpg-audit/private":
            return mount.get("readOnly") is not True
    return any(host == path or host.startswith(path + "/") or path.startswith(host.rstrip("/") + "/")
               for path in SENSITIVE_HOST_PATHS)


TOKEN_REVIEW_ONLY = {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]}


def proxy_token_projection(doc, pod, container, access):
    mounts = [mount for mount in container.get("volumeMounts", []) if mount["name"] == "workload-delivery"]
    if pod.get("automountServiceAccountToken") is not False or mounts != [
        {"name": "workload-delivery", "mountPath": "/var/run/iori/workload-delivery-owner", "readOnly": True},
    ]:
        return False
    volumes = pod.get("volumes", [])
    delivery = [volume for volume in volumes if volume["name"] == "workload-delivery"]
    if len(delivery) != 1:
        return False
    volume = delivery[0]
    projected = volume.get("projected", {})
    sources = projected.get("sources", [])
    token = {"serviceAccountToken": {"path": "kube-token", "expirationSeconds": 600}}
    if sources.count(token) != 1:
        return False
    # Check for other credentials available to the proxy using the same
    # Kubernetes audience and legacy token rules as the ownership scan.
    remaining = volume | {"projected": projected | {"sources": [source for source in sources if source != token]}}
    without_delivery_token = pod | {"volumes": [remaining if candidate is volume else candidate for candidate in volumes]}
    return not access.credentials(doc, without_delivery_token, container)


def product_kubernetes_identity(doc, pod, stage, container, access):
    # The API shares its service account with the controller. Check the
    # container that can actually read the credentials, including init stages.
    if (stage != "containers" or doc.kind != "Deployment" or doc.hook
            or doc.namespace != "prt-iori" or pod.get("serviceAccountName") != doc.name
            or container.get("command")):
        return False
    args = container.get("args") or []
    owner = (doc.name, container["name"])
    if owner == ("iori-controller", "iori-controller"):
        return lasting_owner(doc, pod, stage, container)
    if owner == ("iori-api", "iori-infrastructure-controller"):
        return args == ["infrastructure-controller", "--config", "/var/run/iori/control-input/config.json"]
    if owner != ("iori-proxy", "iori-proxy"):
        return False
    permissions = [rule for _, rule in access.permissions(doc.namespace, doc.name, include_builtin_readers=True)]
    return (args == ["proxy", "--config", "/var/run/iori/proxy/config.json"]
            and permissions == [TOKEN_REVIEW_ONLY] and proxy_token_projection(doc, pod, container, access))


def ownership_violations(docs):
    access = RenderedKubernetesAccess(docs)
    violations = []
    for doc in docs:
        if doc.kind not in POD_KINDS:
            continue
        pod = pod_template(doc)["spec"]
        if doc.domain == "kyverno" and doc.name == "kyverno-admission-controller":
            pod = admitted_kyverno_pod(docs, doc, pod)
        volumes = {v["name"]: v for v in pod.get("volumes", [])}
        account = pod.get("serviceAccountName", "default")
        permissions = list(access.permissions(doc.namespace, account))
        writes = set().union(*(write_rules(rule) for _, rule in permissions))
        # The role grants a patch of one ConfigMap. The exact Fail/Deny policy
        # prohibits every persisted UPDATE and DELETE on it for this actor.
        if writes and cnpg_fence_canary_is_sealed(docs, doc, pod, permissions):
            writes = set()
        for stage in ("initContainers", "containers", "ephemeralContainers"):
            for container in pod.get(stage, []):
                name = f"{doc.location} {stage}/{container['name']}"
                arguments = (container.get("command", []) or []) + (container.get("args", []) or [])
                configs = access.configs[doc.namespace]
                if violation := startup_command_violation(arguments):
                    violations.append(f"{name} has a {violation}")
                for script in mounted_scripts(container, volumes, configs):
                    violations.append(f"{name} mounts setup script {script}")
                for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
                    command = (container.get(probe) or {}).get("exec", {}).get("command", [])
                    if violation := startup_command_violation(command):
                        violations.append(f"{name} {probe} has a {violation}")
                for mount in container.get("volumeMounts", []):
                    if unsafe_host_mount(doc, container, volumes.get(mount["name"], {}), mount):
                        violations.append(f"{name} mounts Kubernetes host credentials or a runtime socket through {mount['name']}")
                credential = access.credentials(doc, pod, container)
                if (credential and doc.namespace in {"prt-iori", "prt-kaname"}
                        and not product_kubernetes_identity(doc, pod, stage, container, access)):
                    violations.append(f"{name} receives Kubernetes credentials for application startup or unapproved infrastructure access")
                if doc.namespace == "prt-iori" and doc.name == "iori-gateway" and stage != "containers":
                    violations.append(f"{name} runs a gateway bootstrap container")
                if (credential and writes and not lasting_owner(doc, pod, stage, container)
                        and not upstream_dry_run(doc, pod, stage, container, writes)):
                    violations.append(f"{name} has write or token issuance access through {account}: {', '.join(sorted(writes))}")
                for event_name, event in (container.get("lifecycle") or {}).items():
                    command = event.get("exec", {}).get("command", [])
                    if violation := startup_command_violation(command):
                        violations.append(f"{name} {event_name} has a {violation}")
                    if credential and writes:
                        violations.append(f"{name} {event_name} has write or token issuance access through {account}")
    return violations


class KindStateOwnershipTests(NATIVE["KindNativeDatabaseRenderTests"]):
    def setUp(self):
        super().setUp()
        name = "iori-launch-publisher-config"
        digest = FIXTURE["applications"].CARRIER_DIGEST
        self.server.documents[f"/api/v1/namespaces/prt-zot/configmaps/{name}"] = FIXTURE["publication"](
            "prt-zot", "zot", name, {"carrier-digest": digest})

    def render(self, domain, *, values=None, error=None, release=None, flags=(),
               release_version=FIXTURE["charts"].CURRENT_RELEASE_VERSION):
        item = FIXTURE["PLAN"][domain]
        archive = FIXTURE["charts"].package(FIXTURE["SOURCE"], item, release_version=release_version)
        without_adapter = release_version >= 78 and domain in {"observability", "trust-manager"}
        defaults = {} if without_adapter else {"adapterImage": FIXTURE["IMAGE"]}
        result = render_fixture_namespace_chart(self, item, archive, defaults | (values or {}),
                                                 release=release, flags=flags)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        self.last_render = tuple(manifests(result.stdout, domain, item.namespace))
        return {(doc.kind, doc.name): doc.data for doc in self.last_render}

    def render_release(self, domain, native):
        fixture = FIXTURE
        image, registry = fixture["IMAGE"], fixture["REGISTRY"]
        documents = self.server.documents
        if domain == "openbao":
            self.render_openbao("iori-database" if native else "iori-base", nativeJobs={"enabled": True})
            return self.last_render
        if domain == "iori":
            values = self.iori_inputs()
            values["nativeJobs"] = {"enabled": True}
            self.publish_native_job_key()
            if native:
                # Existing qualification fixtures provide the live UID, public keys,
                # and read-only discovery needed by the opt-in native profile.
                self.install_cnpg()
                self.install_openbao()
                install_d5_admission_guards(documents)
                values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
                self.render_database_qualification(values)
            else:
                self.render(domain, values=values)
            return self.last_render
        values = {
            "kaname": {"kaname": {"image": fixture["NATIVE_KANAME_IMAGE"]}},
            "envoy": {"gateway-helm": {"global": {"images": {"envoyGateway": {"image": image}}}}},
            "zot": {"carrierDigest": fixture["applications"].CARRIER_DIGEST},
            "oci-publish": {"source": {"registry": registry, "caPEM": fixture["pem"]("registry")}},
            "trust-manager": {"certificateProfile": "iori-database"} if native else {},
            "cnpg": {"managedQualification": {"enabled": True, "kindAudit": True}} if native else {},
        }.get(domain)
        flags = ()
        if domain == "kyverno":
            fixture["install_kyverno_guards"](documents)
            flags = ("-f", str(fixture["SOURCE"] / "deploy/platform/kyverno/registry-helper.yaml"),
                     "--set-string", f"kyverno.admissionController.extraInitContainers[0].image={image}")
        if domain == "oci-publish":
            documents["/api/v1/namespaces/prt-zot/services/zot"] = fixture["service"](
                "prt-zot", "zot", "10.96.0.50", 5000, "zot", "zot")
            identity = {"version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": "172.19.0.2", "apiEndpointPort": 6443}
            documents["/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"] = fixture["publication"](
                "prt-kaname", "kaname", "iori-kind-identity-config", {"config.json": json.dumps(identity)})
        self.render(domain, values=values, flags=flags)
        return self.last_render

    def render_releases(self, native=False):
        self.assertEqual(set(FIXTURE["PLAN"]), RELEASES)
        for domain in FIXTURE["PLAN"]:
            # Scope discovery, public PKI and node identity to this render.
            case = type(self)("test_active_release_ownership")
            try:
                case.setUp()
                if native:
                    case.install_kind_control_plane()
                else:
                    FIXTURE["install_pki"](case.server.documents, case.inventory)
                yield from case.render_release(domain, native)
            finally:
                case.doCleanups()

    def test_no_setup_interpreters_or_cli_in_any_stage(self):
        def check(container, stage="containers", *, data=None):
            pod = {stage: [{"name": "server", **container}], "automountServiceAccountToken": False,
                   "volumes": [{"name": "config", "configMap": {"name": "config"}}]}
            workload = Manifest("iori", "prt-iori", "iori/templates/api.yaml",
                                {"kind": "Pod", "metadata": {"name": "api"}, "spec": pod})
            cm = Manifest("iori", "prt-iori", "iori/templates/config.yaml",
                          {"kind": "ConfigMap", "metadata": {"name": "config"}, "data": data or {}})
            return ownership_violations([cm, workload])

        for argv in (["/bin/bash", "-ec", "setup"], ["/usr/bin/bao", "policy", "write", "p", "data"],
                     ["vault", "kv", "put", "a"], ["helm", "upgrade", "a"], ["psql", "-f", "config.sql"],
                     ["curl", "-XPOST", "https://example.invalid"], ["python3", "-c", "setup()"],
                     ["/bin/busybox", "sh", "-c", "setup"], ["openbao-binding-enrollment"],
                     ["prepare-gateway"], ["wait-database-clients"], ["bootstrap-closed"], ["migrate", "--require-wal"]):
            with self.subTest(tool=argv[0]):
                self.assertTrue(check({"command": argv[:1], "args": argv[1:]}, "initContainers"))
                self.assertTrue(check({"lifecycle": {"postStart": {"exec": {"command": argv}}}}))
                self.assertTrue(check({"startupProbe": {"exec": {"command": argv}}}))
        mount = {"volumeMounts": [{"name": "config", "mountPath": "/config"}]}
        self.assertTrue(check(mount, data={"setup": "#!/bin/sh\\ntrue"}))
        self.assertTrue(check(mount, data={"init.sh": "true"}))
        self.assertFalse(check(mount, data={"config.yaml": "mode: reconcile"}))
        self.assertFalse(check({"command": ["/usr/bin/bao"], "args": ["agent", "-config=a"]}))
        self.assertFalse(check({"readinessProbe": {"exec": {"command": ["/bin/busybox", "test", "-S", "/agent"]}}}))

    def test_application_startup_cannot_receive_a_read_only_kubernetes_token(self):
        for name, container, stage in (("iori-api", "iori-api", "containers"),
                                       ("iori-api", "iori-migrate", "initContainers"),
                                       ("iori-gateway", "iori-gateway", "containers"),
                                       ("iori-api", "openbao-agent", "initContainers"),
                                       ("iori-proxy", "iori-proxy", "containers"),
                                       ("iori-api", "iori-infrastructure-controller", "initContainers"),
                                       ("service", "service", "containers")):
            with self.subTest(name=name):
                pod = {"automountServiceAccountToken": False, "serviceAccountName": name,
                       stage: [{"name": container, "volumeMounts": [{"name": "inputs", "mountPath": "/inputs"}]}],
                       "volumes": [{"name": "inputs", "projected": {"sources": [
                           {"configMap": {"name": "public"}},
                           {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
                       ]}}]}
                workload = Manifest("iori", "prt-iori", "iori/templates/api.yaml",
                                    {"kind": "Pod", "metadata": {"name": name}, "spec": pod})
                self.assertTrue(any("Kubernetes credentials for application startup" in reason
                                    for reason in ownership_violations([workload])))
                pod["volumes"][0]["projected"]["sources"].pop()
                self.assertFalse(ownership_violations([workload]))

    def test_openbao_binding_lease_cannot_receive_a_kubernetes_token(self):
        name = "iori-openbao-binding-lease"
        sources = [{"serviceAccountToken": {"path": "audience-token", "expirationSeconds": 600,
                                             "audience": "iori://kind/iori-database-current-metadata"}}]
        container = {
            "name": name,
            "args": ["openbao-binding-lease", "--config", "/var/run/iori/openbao-binding-lease/config.json"],
            "volumeMounts": [{"name": "database-openbao-v2", "mountPath": "/var/run/iori/database-v2", "readOnly": True}],
        }
        pod = {
            "serviceAccountName": name, "automountServiceAccountToken": False, "containers": [container],
            "volumes": [{"name": "database-openbao-v2", "projected": {"sources": sources}}],
        }
        deployment = Manifest("iori", "prt-iori", "iori/templates/openbao-binding-lease.yaml",
                              {"kind": "Deployment", "metadata": {"name": name}, "spec": {"template": {"spec": pod}}})
        self.assertFalse(ownership_violations([deployment]))
        sources.append({"serviceAccountToken": {"path": "kube-token", "expirationSeconds": 600}})
        self.assertTrue(any(f"containers/{name} receives Kubernetes credentials" in reason
                            for reason in ownership_violations([deployment])))

    def test_infrastructure_read_access_is_not_inherited_by_a_product(self):
        def manifest(kind, name, **data):
            return Manifest("iori", "prt-iori", "iori/templates/rbac.yaml",
                            {"kind": kind, "metadata": {"name": name}, **data})

        name = "iori-proxy"
        mount = {"name": "workload-delivery", "mountPath": "/var/run/iori/workload-delivery-owner", "readOnly": True}
        token = {"path": "kube-token", "expirationSeconds": 600}
        sources = [{"serviceAccountToken": token}, {"serviceAccountToken": {
            "path": "zot-registry-token", "audience": "https://zot.prt-zot.svc.cluster.local:5000/registry-read",
            "expirationSeconds": 600}}]
        main = {"name": name, "args": ["proxy", "--config", "/var/run/iori/proxy/config.json"], "volumeMounts": [mount]}
        pod = {"serviceAccountName": name, "automountServiceAccountToken": False, "containers": [main],
               "volumes": [{"name": mount["name"], "projected": {"sources": sources}}]}
        deployment = manifest("Deployment", name, spec={"template": {"spec": pod}})
        review = manifest("ClusterRole", "token-review", rules=[TOKEN_REVIEW_ONLY])
        allow = manifest("ClusterRoleBinding", "token-review",
                         roleRef={"kind": "ClusterRole", "name": "token-review"},
                         subjects=[{"kind": "ServiceAccount", "name": name, "namespace": "prt-iori"}])
        expected = [deployment, review, allow]
        self.assertFalse(ownership_violations(expected))
        read = manifest("Role", "read", rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
        for ref in ({"kind": "Role", "name": "read"}, {"kind": "ClusterRole", "name": "view"},
                    {"kind": "ClusterRole", "name": "external"}):
            for group in ("system:serviceaccounts:prt-iori", "system:authenticated", "system:serviceaccounts"):
                with self.subTest(ref=ref, group=group):
                    binding = manifest("RoleBinding", "read", roleRef=ref, subjects=[{"kind": "Group", "name": group}])
                    self.assertTrue(any("unapproved infrastructure access" in reason
                                        for reason in ownership_violations([*expected, read, binding])))
        for mapping, key, value in ((mount, "mountPath", "/elsewhere"), (token, "path", "token"),
                                    (token, "expirationSeconds", 3600), (pod, "automountServiceAccountToken", True)):
            with self.subTest(changed=key):
                previous = mapping[key]
                mapping[key] = value
                self.assertTrue(any("unapproved infrastructure access" in reason for reason in ownership_violations(expected)))
                mapping[key] = previous
        for path in ("kube-token", "second-token"):
            with self.subTest(second_token_path=path):
                sources.append({"serviceAccountToken": token | {"path": path}})
                self.assertTrue(any("unapproved infrastructure access" in reason for reason in ownership_violations(expected)))
                sources.pop()
        projected_token = sources.pop(0)
        self.assertFalse(proxy_token_projection(deployment, pod, main, RenderedKubernetesAccess(expected)))
        sources.insert(0, projected_token)
        old = manifest("Secret", "legacy", type="kubernetes.io/service-account-token")
        for field, source in (("envFrom", {"secretRef": {"name": "legacy"}}),
                              ("env", {"valueFrom": {"secretKeyRef": {"name": "legacy", "key": "token"}}})):
            with self.subTest(field=field):
                main[field] = [source]
                self.assertTrue(any("unapproved infrastructure access" in reason
                                    for reason in ownership_violations([*expected, old])))
                del main[field]
        for namespace in ("prt-iori", "prt-kaname"):
            with self.subTest(namespace=namespace):
                product = replace(deployment, namespace=namespace)
                pod["automountServiceAccountToken"] = True
                main["args"] = ["server"]
                self.assertTrue(any("unapproved infrastructure access" in reason for reason in ownership_violations([product])))

    def test_fixed_slot_kubernetes_credentials_belong_to_the_controller(self):
        entries = FIXTURE["fixed_slot_readback_entries"]()
        base = FIXTURE["install_fixed_slot_api_prerequisites"](self)
        values = FIXTURE["fixed_slot_api_inputs"](base, {"kubernetesReadback": entries})
        self.render("iori", values=values)
        docs = self.last_render
        self.assertFalse(violations := ownership_violations(docs), "\n" + "\n".join(violations))
        self.assert_fixed_slot_kube_projection(docs, "observations")
        api, = [doc for doc in docs if doc.key == ("Deployment", "prt-iori", "iori-api")]
        pod = pod_template(api)["spec"]
        app = next(c for c in pod["containers"] if c["name"] == "iori-api")
        app["volumeMounts"].append({"name": "observations", "mountPath": "/var/run/iori/observations", "readOnly": True})
        self.assertTrue(any("containers/iori-api receives Kubernetes credentials for application startup" in problem
                            for problem in ownership_violations(docs)))

    def assert_fixed_slot_kube_projection(self, docs, volume):
        api, = [doc for doc in docs if doc.key == ("Deployment", "prt-iori", "iori-api")]
        pod = pod_template(api)["spec"]
        access = RenderedKubernetesAccess(docs)
        for stage in ("initContainers", "containers", "ephemeralContainers"):
            for container in pod.get(stage, []):
                controller = (stage, container["name"]) == ("containers", "iori-infrastructure-controller")
                mounts = [m for m in container.get("volumeMounts", []) if m["name"] == volume]
                self.assertEqual(mounts, [{"name": volume, "mountPath": f"/var/run/iori/{volume}", "readOnly": True}]
                                 if controller else [])
                self.assertEqual(access.credentials(api, pod, container), controller)
        projection, = [v["projected"] for v in pod["volumes"] if v["name"] == volume]
        self.assertEqual(projection["defaultMode"], 0o440)
        self.assertIn({"serviceAccountToken": {"path": "token", "expirationSeconds": 600}}, projection["sources"])
        self.assertIn({"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "kube-ca.crt"}]}},
                      projection["sources"])

    def test_active_release_ownership(self):
        for native in (False, True):
            with self.subTest(profile="iori-database" if native else "iori-base"):
                entries = FIXTURE["fixed_slot_readback_entries"]("iori-kind")
                readback = FIXTURE["kind_fixed_slot_readback"](entries) if native else nullcontext()
                with readback:
                    docs = list(self.render_releases(native))
                self.assertEqual({doc.domain for doc in docs}, RELEASES)
                self.assertFalse(violations := ownership_violations(docs), "\n" + "\n".join(violations))
                if native:
                    self.assert_fixed_slot_kube_projection(docs, "cnpg-writer-fence")
                    config, = [doc for doc in docs if doc.key == ("ConfigMap", "prt-iori", "iori-api-config")]
                    evidence = json.loads(config.data["data"]["config.json"])["platform"]["evidence"]
                    self.assertEqual(evidence["kubernetesReadback"], entries)
                    self.assertFalse(any(doc.name.startswith(FIXTURE["FIXED_SLOT_RBAC"]) for doc in docs))
                    platform, = [doc for doc in docs if doc.key == ("Deployment", "prt-openbao", "openbao-platform-controller")]
                    pod = pod_template(platform)["spec"]
                    controller, = pod["initContainers"]
                    self.assertTrue(lasting_owner(platform, pod, "initContainers", controller))
                    for field in ("restartPolicy", "startupProbe"):
                        one_shot = {key: value for key, value in controller.items() if key != field}
                        self.assertFalse(lasting_owner(platform, pod, "initContainers", one_shot))
                for guard in ("iori-kyverno-fresh-install", "iori-kyverno-init-isolation"):
                    stripped = [doc for doc in docs if doc.name != guard]
                    self.assertTrue(any("initContainers/kyverno-pre" in problem for problem in ownership_violations(stripped)))
                if native:
                    self.assert_cnpg_canary_ownership(docs)
                access = RenderedKubernetesAccess(docs)
                self.assert_proxy_kubernetes_access(docs, access)
                self.assert_trust_bundle_access(access, native)
                token_rules = [(binding.namespace, rule) for binding, rule in access.permissions("prt-openbao", "openbao-platform-controller")
                               if {TOKEN_REQUEST, "*", "*/token"}.intersection(rule.get("resources", []))
                               and {"", "*"}.intersection(rule.get("apiGroups", []))
                               and {"create", "*"}.intersection(rule["verbs"])]
                expected = [("prt-openbao", {"apiGroups": [""], "resources": [TOKEN_REQUEST],
                                             "resourceNames": ["openbao-platform-controller"], "verbs": ["create"]})] if native else []
                self.assertEqual(token_rules, expected)

    def assert_trust_bundle_access(self, access, native):
        inventory = self.database_inventory if native else self.inventory
        bundles = sorted(FIXTURE["trust_bundle_plan"](inventory, cnpg_audit=native))
        actors = {
            ("prt-openbao", "openbao-platform-controller"): [
                {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles"],
                 "resourceNames": bundles, "verbs": ["get", "patch", "create"]},
            ],
            ("prt-trust-manager", "trust-manager"): [
                {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/status"], "verbs": ["patch"]},
                {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/finalizers"],
                 "resourceNames": bundles, "verbs": ["update"]},
            ],
            ("prt-openbao", "openbao"): [],
        }
        for (namespace, account), expected in actors.items():
            with self.subTest(trust_account=f"{namespace}/{account}"):
                rules = [rule for _, rule in access.permissions(namespace, account)
                         if {"trust.cert-manager.io", "*"}.intersection(rule.get("apiGroups", []))
                         and ({"*", "*/status", "*/finalizers"}.intersection(rule.get("resources", []))
                              or any(resource.split("/")[0] == "bundles" for resource in rule.get("resources", [])))]
                self.assertCountEqual(rules, expected)

    def assert_proxy_kubernetes_access(self, docs, access):
        grants = list(access.permissions("prt-iori", "iori-proxy", include_builtin_readers=True))
        self.assertEqual([rule for _, rule in grants], [TOKEN_REVIEW_ONLY])
        binding, _ = grants[0]
        self.assertEqual((binding.kind, binding.name), ("ClusterRoleBinding", "iori-workload-delivery-token-review"))
        proxy, = [doc for doc in docs if doc.key == ("Deployment", "prt-iori", "iori-proxy")]
        pod = pod_template(proxy)["spec"]
        container, = [container for container in pod["containers"] if container["name"] == "iori-proxy"]
        self.assertTrue(proxy_token_projection(proxy, pod, container, access),
                        "iori-proxy must mount exactly the workload-delivery Kubernetes token")

    def assert_cnpg_canary_ownership(self, docs):
        name = "iori-cnpg-writer-fence"
        cases = {
            kind: [doc for doc in docs if (doc.kind, doc.name) != (kind, name)]
            for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")
        }
        role, = [doc for doc in docs if doc.key == ("Role", "prt-cnpg", name)]
        rules = [rule | {"resourceNames": ["another-configmap"]} if "patch" in rule["verbs"] else rule for rule in role.data["rules"]]
        cases["different resource"] = [replace(doc, data=doc.data | {"rules": rules}) if doc is role else doc for doc in docs]
        for case, changed in cases.items():
            with self.subTest(canary=case):
                violations = [problem for problem in ownership_violations(changed) if "prt-iori/Deployment/iori-api " in problem]
                self.assertTrue(any("containers/iori-infrastructure-controller" in problem for problem in violations), violations)
                self.assertFalse(any(" containers/iori-api " in problem for problem in violations), violations)
                self.assertFalse(any("initContainers/iori-migrate" in problem for problem in violations), violations)

    def test_kyverno_registry_helper_isolates_the_api_token(self):
        docs = self.render_release("kyverno", False)
        deploy, = [doc for doc in docs if doc.kind == "Deployment" and doc.name == "kyverno-admission-controller"]
        pod = pod_template(deploy)["spec"]
        helper, = [c for c in pod["initContainers"] if c["name"] == "install-iori-registry-helper"]
        mount, = [m for m in helper["volumeMounts"] if m["mountPath"] == KUBE_TOKEN_MOUNT]
        volume, = [v for v in pod["volumes"] if v["name"] == mount["name"]]
        self.assertIs(mount["readOnly"], True)
        self.assertEqual(volume, {"name": mount["name"], "emptyDir": {}})
        access = RenderedKubernetesAccess(docs)
        self.assertFalse(access.credentials(deploy, pod, helper))
        self.assertTrue(access.credentials(deploy, pod, pod["containers"][0]))
        registry_helper = FIXTURE["SOURCE"] / "deploy/platform/kyverno/registry-helper.yaml"
        self.render("kyverno", flags=("-f", str(registry_helper),
                                      "--set-string", f"kyverno.admissionController.extraInitContainers[0].image={FIXTURE['IMAGE']}",
                                      "--set-string", "kyverno.admissionController.extraInitContainers[0].volumeMounts[1].mountPath=/other"),
                    error="requires an empty read-only volume at the Kubernetes token path")


def kyverno_guard_fixture():
    """Supply the real upstream Pod and both platform policies to the CEL test."""
    case = KindStateOwnershipTests("test_active_release_ownership")
    case.setUpClass()
    try:
        case.setUp()
        docs = case.render_release("kyverno", False)
        deployment, = [doc for doc in docs if doc.kind == "Deployment" and doc.name == "kyverno-admission-controller"]
        pod = pod_template(deployment)
        pod["metadata"].update({"name": "kyverno-admission-controller-test", "namespace": deployment.namespace})
        policies = {obj["kind"]: obj for obj in FIXTURE["kyverno_guards"]()}
        return {"pod": pod, **policies}
    finally:
        case.doCleanups()
        case.tearDownClass()
        case.doClassCleanups()


def load_tests(loader, tests, pattern):
    names = ["test_active_release_ownership", "test_kyverno_registry_helper_isolates_the_api_token",
             "test_no_setup_interpreters_or_cli_in_any_stage",
             "test_application_startup_cannot_receive_a_read_only_kubernetes_token",
             "test_openbao_binding_lease_cannot_receive_a_kubernetes_token",
             "test_infrastructure_read_access_is_not_inherited_by_a_product",
             "test_fixed_slot_kubernetes_credentials_belong_to_the_controller"]
    return unittest.TestSuite(KindStateOwnershipTests(name) for name in names)


if __name__ == "__main__":
    unittest.main()
