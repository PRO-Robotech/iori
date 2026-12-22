#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check Kubernetes access and mutation ownership in the packaged Kind Helm releases.

Render through the read-only loopback discovery fixture and check declared
workloads, credentials and RBAC before container or admission execution.
"""

from collections import defaultdict
from contextlib import nullcontext
from copy import deepcopy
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
ACL_ACCOUNT = "iori-vault-projection-reconcile"
ACL_FEDERATION = ACL_ACCOUNT + "-federation"
ACL_AUDIENCE = "https://kaname.prt-kaname.svc.cluster.local:9096"
ACL_DEPLOYMENT = "iori-acl-controller"
ACL_CONTAINER = "iori-vault-projection-owner"
ACL_MATERIAL = "/run/iori/vault-projection-reconcile"
ZOT_ORIGIN = "https://zot.prt-zot.svc.cluster.local:5000"
INFRA_CONTAINER = "iori-infrastructure-controller"
DATABASE_TOKEN_ROLE = "iori-database-v2-data-token"
DATABASE_TOKEN_GUARD = "openbao-database-data-token.iori.pro-robotech.io"
CNPG_FENCE = "iori-cnpg-writer-fence"
CNPG_CANARY = CNPG_FENCE + "-canary"
CNPG_CANARY_RULE = {"apiGroups": [""], "resources": ["configmaps"],
                    "resourceNames": [CNPG_CANARY], "verbs": ["get", "patch"]}
CNPG_CANARY_READ_RULES = [
    {"apiGroups": [""], "resources": ["configmaps"],
     "resourceNames": ["iori-cnpg-native-audit-epoch", "iori-cnpg-qualification-public", "iori-cnpg-qualification-clients"],
     "verbs": ["get"]},
    {"apiGroups": [""], "resources": ["serviceaccounts"], "resourceNames": ["iori-cnpg-qualification-capture"], "verbs": ["get"]},
    {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"],
     "resourceNames": ["iori-cnpg-native-writer"], "verbs": ["get"]},
]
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


def enforced_admission_policy(docs, domain, name, policy, actions):
    for kind, spec in (("ValidatingAdmissionPolicy", policy),
                       ("ValidatingAdmissionPolicyBinding", {"policyName": name, "validationActions": actions})):
        matches = [doc for doc in docs if (doc.kind, doc.name) == (kind, name)]
        if len(matches) != 1:
            return False
        doc, = matches
        if (doc.domain != domain or doc.vendor or doc.hook or doc.data.get("apiVersion") != "admissionregistration.k8s.io/v1"
                or doc.data.get("spec") != spec):
            return False
    return True


def exclusive_iori_role_grant(docs, access, namespace, name, account, rule, *, read_rules=()):
    roles = [doc for doc in docs if doc.key == ("Role", namespace, name)]
    related = [binding for binding in access.bindings if binding.key == ("RoleBinding", namespace, name)
               or (binding.namespace == namespace and binding.data["roleRef"]["kind"] == "Role"
                   and binding.data["roleRef"]["name"] == name)]
    if len(roles) != 1 or len(related) != 1:
        return None
    role, = roles
    binding, = related
    rules = role.data.get("rules", [])
    if (binding.key != ("RoleBinding", namespace, name)
            or any(doc.domain != "iori" or doc.vendor or doc.hook or doc.data.get("apiVersion") != "rbac.authorization.k8s.io/v1"
                   for doc in (role, binding))
            or binding.data["roleRef"] != {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}
            or binding.data.get("subjects") != [{"kind": "ServiceAccount", "namespace": "prt-iori", "name": account}]
            or rules != [rule, *read_rules]):
        return None
    return binding, rule


def token_request_rule(account):
    return {"apiGroups": [""], "resources": [TOKEN_REQUEST], "resourceNames": [account], "verbs": ["create"]}


def token_request_is_guarded(docs, account):
    pod_identity = (
        "'authentication.kubernetes.io/pod-name' in request.userInfo.extra && "
        "request.userInfo.extra['authentication.kubernetes.io/pod-name'] == [object.spec.boundObjectRef.name] && "
        "'authentication.kubernetes.io/pod-uid' in request.userInfo.extra && "
        "request.userInfo.extra['authentication.kubernetes.io/pod-uid'] == [object.spec.boundObjectRef.uid]"
    )
    pod_binding = "object.spec.boundObjectRef.apiVersion == 'v1' && object.spec.boundObjectRef.kind == 'Pod' && "
    target = {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": [TOKEN_REQUEST]}
    subject = f"system:serviceaccount:prt-iori:{account}"
    if account == ACL_ACCOUNT:
        return enforced_admission_policy(docs, "iori", ACL_FEDERATION, {
            "failurePolicy": "Fail", "matchConstraints": {"resourceRules": [target]},
            "matchConditions": [{"name": "controller", "expression": f'request.userInfo.username == "{subject}"'}],
            "validations": [
                {"expression": f'request.namespace == "prt-iori" && request.name == "{account}" && '
                 f'object.spec.audiences == ["{ACL_AUDIENCE}"] && object.spec.expirationSeconds == 600',
                 "message": "Controller federation requires its own ServiceAccount and one short-lived issuer assertion"},
                {"expression": "has(object.spec.boundObjectRef) && " + pod_binding + pod_identity,
                 "message": "Controller federation can bind an assertion only to its own authenticated Pod"},
            ],
        }, ["Deny"])
    if account != "iori-api":
        return False
    return enforced_admission_policy(docs, "openbao", DATABASE_TOKEN_GUARD, {
        "failurePolicy": "Fail", "matchConstraints": {"matchPolicy": "Exact", "resourceRules": [target | {"scope": "Namespaced"}]},
        "matchConditions": [{"name": "database-data-reader", "expression": f"request.userInfo.username == '{subject}'"}],
        "validations": [{
            "expression": (
                "request.namespace == 'prt-iori' && request.name == 'iori-api' && "
                "has(object.spec.expirationSeconds) && object.spec.expirationSeconds == 600 && "
                "(!has(object.spec.attestations) || size(object.spec.attestations) == 0) && "
                "has(object.spec.audiences) && size(object.spec.audiences) == 1 && "
                "object.spec.audiences[0].matches('^iori://kind/iori-database-data-read/[a-f0-9]{64}$') && "
                "has(object.spec.boundObjectRef) && object.spec.boundObjectRef != null && "
                + pod_binding + "has(request.userInfo.extra) && " + pod_identity
            ),
            "reason": "Forbidden",
            "message": "Database data access requires a source-specific audience and the infrastructure controller's own Pod.",
        }],
    }, ["Deny"])


def cnpg_fence_canary_is_sealed(docs):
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
                "resourceNames": [CNPG_CANARY], "resources": ["configmaps"], "scope": "Namespaced"} not in constraints["resourceRules"]
            or not any(validation.get("expression") == deny_canary_update for validation in expected["validations"])):
        return False
    if not enforced_admission_policy(docs, "iori", CNPG_FENCE, expected, ["Audit", "Deny"]):
        return False
    records = [item.data for item in docs if (item.domain, item.namespace, item.kind, item.name) ==
               ("iori", "prt-cnpg", "ConfigMap", CNPG_CANARY)]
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


def iori_controller_account(doc, pod, stage, container):
    if (doc.domain != "iori" or doc.namespace != "prt-iori" or doc.kind != "Deployment" or doc.vendor or doc.hook
            or stage != "containers" or container.get("command") or pod.get("shareProcessNamespace") or pod.get("hostPID")):
        return None
    account = pod.get("serviceAccountName")
    owner = (doc.name, account, container["name"])
    args = container.get("args")
    if (owner == ("iori-api", "iori-api", INFRA_CONTAINER)
            and args == ["infrastructure-controller", "--config", "/var/run/iori/control-input/config.json"]):
        return account
    if owner == (ACL_DEPLOYMENT, ACL_ACCOUNT, ACL_CONTAINER) and args == [
        "--mode", "reconcile", "--config", ACL_MATERIAL + "/config.json",
        "--interval", "30s", "--readiness-file", "/var/run/iori/acl-controller-ops/reconcile.ready",
    ]:
        return account
    return None


def projected_tokens(pod):
    return [(volume["name"], source["serviceAccountToken"]) for volume in pod.get("volumes", [])
            for source in volume.get("projected", {}).get("sources", []) if "serviceAccountToken" in source]


def projected_token(path, audience=""):
    token = {"path": path, "expirationSeconds": 600}
    return token | {"audience": audience} if audience else token


def vault_projection_tokens(mode):
    return [projected_token(f"{purpose}.jwt", f"vault://prt-iori/iori-projection-{mode}-{purpose}")
            for purpose in ("metadata", "profile")]


def acl_registry_configuration(access, namespace, volumes):
    configs = [access.configs[namespace].get(source["configMap"]["name"], {}).get("config.json")
               for volume in volumes if volume["name"] == "material"
               for source in volume.get("projected", {}).get("sources", []) if "configMap" in source
               and {"key": "config.json", "path": "config.json"} in source["configMap"].get("items", [])]
    if len(configs) != 1 or configs[0] is None:
        return False
    try:
        registry = json.loads(configs[0])["nativeWorkloads"]["registry"]
    except (KeyError, TypeError, ValueError):
        return False
    return registry == {"origin": ZOT_ORIGIN, "caFile": ACL_MATERIAL + "/zot-ca.crt",
                        "bearerTokenFile": ACL_MATERIAL + "/zot-registry-token"}


def controller_token_projections(doc, pod, container, access, account):
    if pod.get("automountServiceAccountToken") is not False:
        return False
    volumes = pod.get("volumes", [])
    volume_names = {volume["name"] for volume in volumes}
    mounts = container.get("volumeMounts", [])
    mounted = {mount["name"] for mount in mounts}
    projected = projected_tokens(pod)
    actual = [(name, token) for name, token in projected if name in mounted]
    if account == ACL_ACCOUNT:
        if not acl_registry_configuration(access, doc.namespace, volumes):
            return False
        expected = {
            "kubernetes": ("/var/run/iori/kubernetes", [projected_token("token", "https://kubernetes.default.svc.cluster.local")]),
            "material": (ACL_MATERIAL, vault_projection_tokens("reconcile")
                         + [projected_token("zot-registry-token", ZOT_ORIGIN + "/registry-read")]),
        }
    else:
        expected = {}
        if "cnpg-writer-fence" in volume_names:
            expected["cnpg-writer-fence"] = ("/var/run/iori/cnpg-writer-fence", [projected_token("token")])
            expected["infrastructure-control-input"] = ("/var/run/iori/control-input", [
                projected_token("data-probe-token", "iori://kind/iori-database-data-probe"),
                projected_token("binding-probe-token", "iori://kind/iori-database-binding-probe"),
            ])
        elif "observations" in volume_names:
            expected["observations"] = ("/var/run/iori/observations", [projected_token("token")])
        if "vault-projection-proof" in volume_names:
            expected["vault-projection-proof"] = ("/run/iori/vault-projection-proof", vault_projection_tokens("proof"))
    expected_tokens = [(name, token) for name, (_, tokens) in expected.items() for token in tokens]
    if len(actual) != len(expected_tokens) or any(actual.count(token) != 1 for token in expected_tokens):
        return False
    for name, (path, _) in expected.items():
        if ([mount for mount in mounts if mount["name"] == name] != [{"name": name, "mountPath": path, "readOnly": True}]
                or sum(volume["name"] == name for volume in volumes) != 1):
            return False
    # Preserve checks for long-lived tokens from Secrets, volumes and environment.
    without_projected_tokens = pod | {"volumes": [
        volume | {"projected": volume["projected"] | {"sources": [
            source for source in volume["projected"]["sources"] if "serviceAccountToken" not in source
        ]}} if volume["name"] in expected else volume for volume in volumes
    ]}
    return not access.credentials(doc, without_projected_tokens, container)


def scoped_iori_grants(docs, access, account):
    if account == ACL_ACCOUNT:
        grant = exclusive_iori_role_grant(docs, access, "prt-iori", ACL_FEDERATION, account, token_request_rule(account))
        if grant and token_request_is_guarded(docs, account) and list(
            access.permissions("prt-iori", account, include_builtin_readers=True)
        ) == [grant]:
            return [grant]
        return []
    grants = []
    token = exclusive_iori_role_grant(docs, access, "prt-iori", DATABASE_TOKEN_ROLE, account, token_request_rule(account))
    if token and token_request_is_guarded(docs, account):
        grants.append(token)
    canary = exclusive_iori_role_grant(docs, access, "prt-cnpg", CNPG_FENCE, account, CNPG_CANARY_RULE,
                                     read_rules=CNPG_CANARY_READ_RULES)
    if canary and cnpg_fence_canary_is_sealed(docs):
        grants.append(canary)
    return grants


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
    if (stage != "containers" or doc.kind != "Deployment" or doc.hook
            or doc.namespace != "prt-iori" or pod.get("serviceAccountName") != doc.name
            or container.get("command")):
        return False
    args = container.get("args") or []
    owner = (doc.name, container["name"])
    if owner == ("iori-controller", "iori-controller"):
        return lasting_owner(doc, pod, stage, container)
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
        all_writes = set().union(*(write_rules(rule) for _, rule in permissions))
        protected = doc.key in {("Deployment", "prt-iori", "iori-api"), ("Deployment", "prt-iori", ACL_DEPLOYMENT)}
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
                controller = iori_controller_account(doc, pod, stage, container)
                grants = []
                approved = False
                if controller:
                    approved = controller_token_projections(doc, pod, container, access, controller)
                    if approved:
                        grants = scoped_iori_grants(docs, access, controller)
                        approved = controller != ACL_ACCOUNT or bool(grants)
                    if not approved:
                        violations.append(f"{name} has unapproved infrastructure access or an invalid token projection")
                elif protected:
                    mounted = {mount["name"] for mount in container.get("volumeMounts", [])}
                    tokens = [(volume, token) for volume, token in projected_tokens(pod) if volume in mounted]
                    agent_token = ("openbao-identity", projected_token("token", "iori://kind/iori-reader"))
                    if ((doc.name, stage, container["name"]) == ("iori-api", "initContainers", "openbao-agent")
                            and tokens == [agent_token]):
                        tokens = []
                    if tokens:
                        violations.append(f"{name} receives a service account projection outside the controller")
                if (credential and not approved and doc.namespace in {"prt-iori", "prt-kaname"}
                        and not product_kubernetes_identity(doc, pod, stage, container, access)):
                    violations.append(f"{name} receives Kubernetes credentials for application startup or unapproved infrastructure access")
                if doc.namespace == "prt-iori" and doc.name == "iori-gateway" and stage != "containers":
                    violations.append(f"{name} runs a gateway bootstrap container")
                # The two TokenRequests are constrained by admission. The
                # canary policy prevents every persisted patch of the ConfigMap.
                writes = all_writes
                if grants:
                    writes = set().union(*(write_rules(rule) for binding, rule in permissions if (binding, rule) not in grants))
                if (credential and writes and not lasting_owner(doc, pod, stage, container)
                        and not upstream_dry_run(doc, pod, stage, container, writes)):
                    violations.append(f"{name} has write or token issuance access through {account}: {', '.join(sorted(writes))}")
                for event_name, event in (container.get("lifecycle") or {}).items():
                    command = event.get("exec", {}).get("command", [])
                    if violation := startup_command_violation(command):
                        violations.append(f"{name} {event_name} has a {violation}")
                    if credential and all_writes:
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
                self.assert_fixed_slot_kube_projection(docs, "cnpg-writer-fence" if native else "observations")
                if native:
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
                self.assertEqual([binding.name for binding, _ in scoped_iori_grants(docs, access, ACL_ACCOUNT)], [ACL_FEDERATION])
                self.assertCountEqual([binding.name for binding, _ in scoped_iori_grants(docs, access, "iori-api")],
                                      [DATABASE_TOKEN_ROLE, CNPG_FENCE] if native else [])
                if native:
                    self.assert_guarded_token_ownership(docs, "iori-api", INFRA_CONTAINER, "cnpg-writer-fence",
                                                        DATABASE_TOKEN_ROLE, DATABASE_TOKEN_GUARD)
                else:
                    self.assert_guarded_token_ownership(docs, ACL_DEPLOYMENT, ACL_CONTAINER, "kubernetes",
                                                        ACL_FEDERATION, ACL_FEDERATION)
                self.assert_proxy_kubernetes_access(docs, access)
                self.assert_trust_bundle_access(access, native)
                token_rules = [(binding.namespace, rule) for binding, rule in access.permissions("prt-openbao", "openbao-platform-controller")
                               if {TOKEN_REQUEST, "*", "*/token"}.intersection(rule.get("resources", []))
                               and {"", "*"}.intersection(rule.get("apiGroups", []))
                               and {"create", "*"}.intersection(rule["verbs"])]
                expected = [("prt-openbao", {"apiGroups": [""], "resources": [TOKEN_REQUEST],
                                             "resourceNames": ["openbao-platform-controller"], "verbs": ["create"]})] if native else []
                self.assertEqual(token_rules, expected)

    def assert_guarded_token_ownership(self, docs, deployment_name, controller, token_volume, role_name, guard_name):
        def changed(doc, **fields):
            updated = replace(doc, data=doc.data | fields)
            return [updated if candidate is doc else candidate for candidate in docs]

        def reject(label, altered, container=controller):
            with self.subTest(token_guard=guard_name, change=label):
                violations = ownership_violations(altered)
                self.assertTrue(any(f"/{container} " in reason for reason in violations), violations)

        deployment, = [doc for doc in docs if doc.key == ("Deployment", "prt-iori", deployment_name)]
        role, = [doc for doc in docs if doc.key == ("Role", "prt-iori", role_name)]
        binding, = [doc for doc in docs if doc.key == ("RoleBinding", "prt-iori", role_name)]
        rule, = role.data["rules"]
        for label, rules in (
            ("any service account", [{key: value for key, value in rule.items() if key != "resourceNames"}]),
            ("another service account", [rule | {"resourceNames": [*rule["resourceNames"], "iori-proxy"]}]),
            ("another resource", [rule | {"resources": [TOKEN_REQUEST, "secrets"]}]),
            ("read access", [rule, {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]),
        ):
            reject(label, changed(role, rules=rules))
        app = {"kind": "ServiceAccount", "namespace": "prt-iori", "name": "unrelated"}
        subjects = binding.data["subjects"]
        reject("another recipient", changed(binding, subjects=[*subjects, app]))
        reject("service account group", changed(binding, subjects=[{"kind": "Group", "name": "system:serviceaccounts:prt-iori"}]))
        alias = replace(binding, data=binding.data | {"metadata": {"name": "extra-token-recipient"}, "subjects": [app]})
        reject("second binding to the same role", [*docs, alias])

        policy, = [doc for doc in docs if (doc.kind, doc.name) == ("ValidatingAdmissionPolicy", guard_name)]
        enforcement, = [doc for doc in docs if (doc.kind, doc.name) == ("ValidatingAdmissionPolicyBinding", guard_name)]
        reject("missing policy", [doc for doc in docs if doc is not policy])
        reject("missing enforcement", [doc for doc in docs if doc is not enforcement])
        reject("audit without deny", changed(enforcement, spec=enforcement.data["spec"] | {"validationActions": ["Audit"]}))
        spec = policy.data["spec"]
        reject("failure policy ignore", changed(policy, spec=spec | {"failurePolicy": "Ignore"}))
        for label, original, weakened in (
            ("token lifetime", "expirationSeconds == 600", "expirationSeconds <= 3600"),
            ("Pod UID binding", "authentication.kubernetes.io/pod-uid", "authentication.kubernetes.io/node-uid"),
            ("token audience", "object.spec.audiences", "object.spec.alternateAudiences"),
        ):
            validations = [validation | {"expression": validation["expression"].replace(original, weakened)}
                           for validation in spec["validations"]]
            self.assertNotEqual(validations, spec["validations"])
            reject(label, changed(policy, spec=spec | {"validations": validations}))

        for label in ("automount", "extra Kubernetes token", "extra OpenBao token", "app recipient", "init recipient",
                      "shared process namespace", "lifecycle"):
            spec = deepcopy(deployment.data["spec"])
            pod = spec["template"]["spec"]
            container, = [item for item in pod["containers"] if item["name"] == controller]
            mount, = [item for item in container["volumeMounts"] if item["name"] == token_volume]
            volume, = [item for item in pod["volumes"] if item["name"] == token_volume]
            target = controller
            if label == "automount":
                pod["automountServiceAccountToken"] = True
            elif label.startswith("extra"):
                audience = "vault://prt-iori/extra" if label == "extra OpenBao token" else ""
                volume["projected"]["sources"].append({"serviceAccountToken": projected_token("extra", audience)})
            elif label in {"app recipient", "init recipient"}:
                stage = "containers" if label == "app recipient" else "initContainers"
                recipient = next((item for item in pod.get(stage, []) if item["name"] in {"iori-api", "iori-migrate"}), None)
                if recipient is None:
                    recipient = {"name": "unrelated", "image": container["image"]}
                    pod.setdefault(stage, []).append(recipient)
                recipient.setdefault("volumeMounts", []).append(mount)
                target = recipient["name"]
            elif label == "shared process namespace":
                pod["shareProcessNamespace"] = True
            else:
                container["lifecycle"] = {"postStart": {"exec": {"command": ["/iori", "reconcile"]}}}
            reject(label, changed(deployment, spec=spec), target)

        if role_name == ACL_FEDERATION:
            material, = [doc for doc in docs if doc.kind == "ConfigMap" and doc.namespace == "prt-iori"
                         and doc.name.startswith(ACL_ACCOUNT + "-material-")]
            config = json.loads(material.data["data"]["config.json"])
            del config["nativeWorkloads"]["registry"]
            reject("Zot token without registry configuration",
                   changed(material, data=material.data["data"] | {"config.json": json.dumps(config)}))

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
