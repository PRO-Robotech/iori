#!/usr/bin/env python3
"""Render the native proxy against a private, read-only Helm discovery fixture."""

from base64 import b64decode, b64encode
from copy import deepcopy
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

import yaml


CHART = Path(__file__).resolve().parents[1]
KIND = CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml"
NAMESPACE = "prt-iori"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
REVISION = "a" * 40
UID = "10000000-1234-4234-8234-000000000000"
WAL_NODE = "iori-control-plane"
WAL_NODE_UID = "90000000-1234-4234-8234-000000000000"
KIND_RUNTIME_SECRET = "iori-kind-runtime"
ADAPTER_CONNECTIONS = "iori-postgres-adapter-connections"
CONTROLLER_POSTGRES_CERTIFICATE = "tls-iori-controller-to-postgres-client"
PROXY_POSTGRES_CERTIFICATE = "tls-iori-proxy-to-postgres-client"
POSTGRES_COMPONENT_LOGINS = {
    "iori-controller": ("iori_controller", ("iori_workload_fence", "iori_workload_plan")),
    "iori-proxy": ("iori_proxy", (
        "iori_vault_projection_proof", "iori_vault_route", "iori_vault_workload_guard",
        "iori_workload_fence_reader", "iori_workload_readback",
    )),
}
# Standalone bootstrap grants these two logins in SQL. The installer is
# NOLOGIN and the publication manager is confined to the native profile.
POSTGRES_ORDER_LOGINS = {"iori_db_order_reader", "iori_db_order_lease"}
OPENBAO_KEY_DIR = "/var/run/iori/openbao-keys"
KIND_OPENBAO_IMAGE = (
    "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:"
    "b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
)
OPENBAO_CA_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
ZOT_CA_PATH = "/api/v1/namespaces/prt-zot/configmaps/zot-ca"
ZOT_ORIGIN = "https://zot.prt-zot.svc.cluster.local:5000"
ZOT_TOKEN = {"serviceAccountToken": {
    "audience": ZOT_ORIGIN + "/registry-read", "expirationSeconds": 600, "path": "zot-registry-token",
}}
OPENBAO_KEY_FILES = (
    "preconditions-v1.key", "cursors-v1.key", "vault-digests-v1.key", "cli-session-v1.key", "vault-route-body.key",
)


OPENBAO = "https://openbao.prt-openbao.svc.cluster.local:8200"
KANAME = "https://kaname.prt-kaname.svc.cluster.local:9096"
KANAME_JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
API = "https://iori-api-projection.prt-iori.svc.cluster.local:11443"
ACL_API = "https://iori-api-projection.prt-iori.svc.cluster.local:11444"
ACL_ACCOUNT = "acc1a18042d81fb438d6"
ACL_SERVICE_ACCOUNT = "iori-vault-projection-reconcile"
ACL_ACCOUNT_ID = "svad3c477f1b3ffbb975"
ACL_CLIENT_ID = "soc10000000000000002"
ACL_KUBE_ISSUER = "https://kubernetes.default.svc.cluster.local"
WAL = "https://iori-wal-owner.prt-iori.svc.cluster.local:443"
DOMAIN = "spiffe://iori-kind.local"
SERVICE_ID = f"{DOMAIN}/ns/{NAMESPACE}/sa"
API_SERVER_URI = f"{DOMAIN}/owners/iori-api"
PROXY_SERVER_URI = f"{DOMAIN}/owners/iori-proxy"
API_TO_PROXY_URI = f"{SERVICE_ID}/iori-api-to-proxy"
CONTROLLER_TO_PROXY_URI = f"{SERVICE_ID}/iori-controller-to-proxy"
ACL_TO_PROXY_URI = f"{SERVICE_ID}/iori-acl-controller-to-proxy"
ACL_TO_API_URI = f"{SERVICE_ID}/{ACL_SERVICE_ACCOUNT}"
PROXY_INTERNAL_URI = f"{SERVICE_ID}/iori-proxy-internal"
PROXY_TO_API_URI = f"{SERVICE_ID}/iori-proxy-to-api"
PROJECTION_RECEIPT = "openbao-iori-projection-profile"
JWT_BOOTSTRAP_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-iori-jwt-bootstrap"


def projection_jwt_inputs(installation):
    from cold_install_values import OPENBAO_CA

    config = json.dumps({
        "bound_issuer": KANAME, "jwks_url": KANAME_JWKS, "jwks_ca_pem": OPENBAO_CA,
        "jwt_supported_algs": "ES256", "default_role": "",
    })
    ttl = {"role_type": "jwt", "token_type": "service", "token_ttl": "5s", "token_max_ttl": "5s",
           "token_explicit_max_ttl": "5s", "token_period": "0s", "token_no_default_policy": True}
    role = json.dumps({**ttl, "bound_audiences": OPENBAO, "user_claim": "sub"})
    workload = json.dumps({
        **ttl, "bound_audiences": OPENBAO + "/workload", "user_claim": "kaname_sa_key_id",
        "token_policies_template_claims": True, "bound_claims": {"kaname_principal_type": "service_account"},
    })
    human = json.dumps({"installationId": installation, "deferred": True})
    data = {
        "jwt-config.json": config, "jwt-role.json": role, "jwt-workload-role.json": workload,
        "jwt-human-token-policies.json": human, "kaname-ca.crt": OPENBAO_CA,
    }
    annotations = {}
    for prefix, auth, profile, policy in (
        ("", "iori-kind", role, human), ("workload-", "iori-workload", workload, ""),
    ):
        revision = "sha256:" + sha256("\0".join((
            "iori-openbao-jwt-profile-input-v1", auth, config, profile, policy,
        )).encode()).hexdigest()
        digest = "sha256:" + sha256("\0".join((
            "iori-openbao-profile-v1", OPENBAO, "", auth, "kaname", revision,
        )).encode()).hexdigest()
        annotations[f"iori.pro-robotech.io/{prefix}jwt-revision-digest"] = revision
        annotations[f"iori.pro-robotech.io/openbao-{prefix}profile-digest"] = digest
    return data, annotations


def discovery(group, items):
    return {"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": group, "resources": [
        {"name": plural, "kind": kind, "namespaced": namespaced, "verbs": ["get", "list"]}
        for plural, kind, namespaced in items
    ]}


def kube_documents():
    docs = {
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/api/v1": discovery("v1", [
            ("configmaps", "ConfigMap", True), ("secrets", "Secret", True), ("services", "Service", True),
            ("serviceaccounts", "ServiceAccount", True), ("pods", "Pod", True),
            ("persistentvolumeclaims", "PersistentVolumeClaim", True), ("nodes", "Node", False),
            ("persistentvolumes", "PersistentVolume", False),
        ]),
        "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
        ZOT_CA_PATH: {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "zot-ca", "namespace": "prt-zot", "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": "zot-ca", "meta.helm.sh/release-namespace": "prt-zot"}},
            "data": {"ca.crt": "fixture-zot-ca"},
        },
    }
    groups = []
    for group, resources in {
        "apps/v1": [("deployments", "Deployment", True), ("statefulsets", "StatefulSet", True)],
        "networking.k8s.io/v1": [("networkpolicies", "NetworkPolicy", True)],
        "node.k8s.io/v1": [("runtimeclasses", "RuntimeClass", False)],
        "policies.kyverno.io/v1": [("imagevalidatingpolicies", "ImageValidatingPolicy", False)],
        "admissionregistration.k8s.io/v1": [
            ("mutatingadmissionpolicies", "MutatingAdmissionPolicy", False),
            ("mutatingadmissionpolicybindings", "MutatingAdmissionPolicyBinding", False),
            ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
            ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
        ],
        "iori.pro-robotech.io/v1alpha1": [("waladmissions", "WALAdmission", True)],
        "postgresql.cnpg.io/v1": [("clusters", "Cluster", True)],
        "cert-manager.io/v1": [("certificates", "Certificate", True), ("issuers", "Issuer", True)],
        "gateway.envoyproxy.io/v1alpha1": [("envoyproxies", "EnvoyProxy", True)],
        "gateway.networking.k8s.io/v1": [("gateways", "Gateway", True), ("httproutes", "HTTPRoute", True), ("tlsroutes", "TLSRoute", True),
                                         ("backendtlspolicies", "BackendTLSPolicy", True), ("referencegrants", "ReferenceGrant", True)],
        "rbac.authorization.k8s.io/v1": [
            ("roles", "Role", True), ("rolebindings", "RoleBinding", True),
            ("clusterroles", "ClusterRole", False), ("clusterrolebindings", "ClusterRoleBinding", False),
        ],
    }.items():
        name, version = group.split("/")
        v = {"groupVersion": group, "version": version}
        groups.append({"name": name, "preferredVersion": v, "versions": [v]})
        docs[f"/apis/{group}"] = discovery(group, resources)
    docs["/apis"] = {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups}
    return docs


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        # Other chart suites reuse this handler with their own request log.
        if hasattr(self.server, "requests"):
            self.server.requests.append(path)
        doc = self.server.documents.get(path)
        self.send_response(200 if doc is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(doc if doc is not None else {
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404,
        }).encode())

    def log_message(self, *_):
        pass


def provider_values():
    base = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION, "imagePullSecrets": [{"name": "adapter"}]}
    registry = {
        **base, "registryId": "zot", "callerUri": "spiffe://fixture.test/api/registry",
        "emptyScopes": True, "profiles": {"amd64": {"platforms": ["linux/amd64"]}},
        "materialFiles": {key: f"registry {key}" for key in ("tls.crt", "tls.key", "client-ca.crt")},
    }
    account = "account-fixture"

    def pin(name, namespace=account):
        return {"name": name, "namespace": namespace, "uid": UID}

    route = {
        **base, "accountId": account, "caller": {"uri": "spiffe://fixture.test/api/route", "spkiSha256": "a" * 64},
        "kaname": {"address": "kaname-internal.prt-kaname.svc.cluster.local:9091",
                   "peerUri": "spiffe://fixture.test/kaname"},
        "kubernetes": {"apiServerIP": "10.96.0.1", "apiServerEndpoints": [{"ip": "172.19.0.2", "port": 6443}]},
        "bindings": [{
            "address": {"accountId": account, "projectId": "project-fixture",
                        "applicationId": "iap-0123456789abcdefg", "environmentId": "ien-0123456789abcdefg"},
            "httpRoute": pin("route-one"), "gateway": pin("gateway-one"), "gatewayClass": pin("envoy", ""),
            "service": pin("backend"), "backendProtocol": "http", "componentId": "web", "routeId": "public",
            "routeVersion": "initial", "listenerName": "https", "hostname": "app.fixture.test",
            "controllerName": "gateway.envoyproxy.io/prt-envoy", "tlsSecretName": "route-tls", "servicePort": 8080,
        }],
        "tls": {"server": {"issuer": "bao-route-server", "uri": "spiffe://fixture.test/route"},
                "kanameClient": {"issuer": "bao-route-kaname", "uri": "spiffe://fixture.test/route-to-kaname"}},
    }
    return {
        "proxy": {"enabled": True}, "registryOwner": registry, "routeReference": route,
        "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
    }


class ProxyRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = TemporaryDirectory(prefix="iori-proxy-render.")
        cls.addClassCleanup(cls.work.cleanup)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.documents = kube_documents()
        thread = Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

        def stop_server():
            cls.server.shutdown()
            thread.join()
            cls.server.server_close()

        cls.addClassCleanup(stop_server)
        cls.kubeconfig = Path(cls.work.name) / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))
        cls.kubeconfig.chmod(0o600)

    def setUp(self):
        self.server.documents = kube_documents()
        self.server.requests = []

    def render(self, values, expected=None, server=True, release="iori-proxy", chart=CHART, base_values=None, upgrade=False):
        inputs = Path(self.work.name) / "values.json"
        inputs.write_text(json.dumps(values))
        command = [
            "helm", "template", release, str(chart), "-n", NAMESPACE,
            "--kubeconfig", str(self.kubeconfig), f"--dry-run={'server' if server else 'client'}",
            "--disable-openapi-validation", "--skip-crds",
        ]
        if base_values is not None:
            command.extend(["-f", str(base_values)])
        if upgrade:
            command.append("--is-upgrade")
        proc = subprocess.run(command + ["-f", str(inputs)], text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(expected, proc.stderr)
            return {}
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [resource for resource in yaml.safe_load_all(proc.stdout) if resource]
        by_key = {(resource["kind"], resource["metadata"]["name"]): resource for resource in docs}
        self.assertEqual(len(by_key), len(docs), "duplicate rendered object")
        return by_key

    def assert_zot_reader(self, config, material, sources, mount):
        self.assertEqual(config, {"origin": ZOT_ORIGIN, "caFile": f"{mount}/zot-ca.crt",
                                  "bearerTokenFile": f"{mount}/zot-registry-token"})
        self.assertEqual(b64decode(material["zot-ca.crt"]), b"fixture-zot-ca")
        self.assertNotIn("zot-password", material)
        self.assertNotIn("zot-registry-token", material)
        self.assertEqual(sources.count(ZOT_TOKEN), 1)

    def projected_files(self, sources):
        files = {}
        for source in sources:
            (kind, ref), = source.items()
            if kind in {"secret", "configMap"}:
                for item in ref.get("items", ()):
                    path = item["path"]
                    self.assertNotIn(path, files)
                    files[path] = kind, ref["name"], item["key"]
        return files

    def assert_projection_jwts(self, sources, mode):
        expected = [{"serviceAccountToken": {
            "path": f"{purpose}.jwt", "expirationSeconds": 600,
            "audience": f"vault://prt-iori/iori-projection-{mode}-{purpose}",
        }} for purpose in ("metadata", "profile")]
        tokens = [source for source in sources if "serviceAccountToken" in source]
        self.assertEqual([source for source in tokens if source["serviceAccountToken"].get("path") in
                          {"metadata.jwt", "profile.jwt"} or source["serviceAccountToken"].get("audience", "").startswith(
                              "vault://prt-iori/iori-projection-")], expected)
        self.assertTrue({"metadata.jwt", "profile.jwt", "metadata.crt", "metadata.key", "profile.crt", "profile.key",
                         "projection-client.ca.crt"}.isdisjoint(self.projected_files(sources)))

    def assert_acl_federation(self, docs, pod, sources, config):
        role = ACL_SERVICE_ACCOUNT + "-federation"
        self.assertEqual(docs["Role", role]["rules"], [{"apiGroups": [""], "resources": ["serviceaccounts/token"],
                                                        "resourceNames": [ACL_SERVICE_ACCOUNT], "verbs": ["create"]}])
        binding = docs["RoleBinding", role]
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "namespace": NAMESPACE, "name": ACL_SERVICE_ACCOUNT}])
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role})
        guard = docs["ValidatingAdmissionPolicy", role]["spec"]
        self.assertEqual(guard["failurePolicy"], "Fail")
        self.assertEqual(guard["matchConstraints"], {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"],
                                                                        "operations": ["CREATE"], "resources": ["serviceaccounts/token"]}]})
        self.assertEqual(guard["matchConditions"], [{"name": "controller", "expression":
                        f'request.userInfo.username == "system:serviceaccount:{NAMESPACE}:{ACL_SERVICE_ACCOUNT}"'}])
        self.assertIn(f'object.spec.audiences == ["{KANAME}"]', guard["validations"][0]["expression"])
        self.assertIn('object.spec.expirationSeconds == 600', guard["validations"][0]["expression"])
        binding_check = guard["validations"][1]["expression"]
        self.assertIn("object.spec.boundObjectRef.kind == 'Pod'", binding_check)
        self.assertIn("request.userInfo.extra['authentication.kubernetes.io/pod-name'] == [object.spec.boundObjectRef.name]", binding_check)
        self.assertIn("request.userInfo.extra['authentication.kubernetes.io/pod-uid'] == [object.spec.boundObjectRef.uid]", binding_check)
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", role]["spec"]["validationActions"], ["Deny"])
        self.assertEqual(pod["serviceAccountName"], ACL_SERVICE_ACCOUNT)
        self.assertFalse(pod["automountServiceAccountToken"])
        owner, = pod["containers"]
        self.assertEqual(owner["name"], "iori-vault-projection-owner")
        self.assertFalse(pod.get("initContainers"))
        self.assertIn({"name": "kubernetes", "mountPath": "/var/run/iori/kubernetes", "readOnly": True}, owner["volumeMounts"])
        kube, = [volume["projected"] for volume in pod["volumes"] if volume["name"] == "kubernetes"]
        self.assertEqual(kube, {"defaultMode": 0o440, "sources": [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600, "audience": ACL_KUBE_ISSUER}},
        ]})
        self.assertFalse(any("secret" in source for source in sources))
        self.assert_projection_jwts(sources, "reconcile")
        self.assertEqual(config["acl"]["privateAudience"], ACL_API)
        federation = config["acl"]["federatedCredential"]
        self.assertEqual(federation["kubernetes"]["serviceAccount"], ACL_SERVICE_ACCOUNT)
        self.assertEqual(federation["issuance"]["origin"], KANAME)
        self.assertEqual(federation["jwks"]["origin"], "https://kaname-internal.prt-kaname.svc.cluster.local:9097")
        self.assertEqual(federation["issuance"]["spkiSha256"], federation["jwks"]["spkiSha256"])
        self.assertTrue({"wal", "database", "proof"}.isdisjoint(config))
        self.assertNotIn("fence", config["nativeWorkloads"])
        for authority in ("candidateAuthority", "runtimeBindingAuthority"):
            self.assertEqual(config[authority], {"origin": ACL_API, "peerUri": API_SERVER_URI,
                "tls": {"caFile": "/run/iori/vault-projection-reconcile/backend-servers-ca.crt"}})

    def assert_tls_aliases(self, files, secret, *stems):
        for stem in stems:
            self.assertEqual(files[f"{stem}.crt"], ("secret", secret, "tls.crt"))
            self.assertEqual(files[f"{stem}.key"], ("secret", secret, "tls.key"))

    def assert_local_wal_containers(self, pod, owner, image, database_clients=False):
        serving, controller = pod["containers"]
        self.assertEqual(serving["name"], owner)
        mode, config = ("proxy", "proxy") if owner == "iori-proxy" else ("postgres-wal", "wal-owner")
        self.assertEqual(serving["args"], [mode, "--config", f"/var/run/iori/{config}/config.json"])
        self.assertEqual(controller["name"], "iori-wal-controller")
        self.assertEqual(controller["image"], image)
        self.assertEqual(controller["args"], ["kind-controller", "--wal-clients"] if database_clients else ["kind-controller"])
        self.assertEqual(controller["readinessProbe"]["tcpSocket"], {"port": 18086})
        self.assertEqual({key: pod["securityContext"][key] for key in ("runAsUser", "runAsGroup", "fsGroup")},
                         dict.fromkeys(("runAsUser", "runAsGroup", "fsGroup"), 65532))
        control = {"name": "wal-control", "mountPath": "/run/iori/wal-control"}
        self.assertIn(control, serving["volumeMounts"])
        self.assertIn({"name": "wal-control", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}}, pod["volumes"])
        expected_mounts = [dict(control, readOnly=True),
                           {"name": "wal-observer", "mountPath": "/var/run/iori/wal-owner", "readOnly": True},
                           {"name": "genesis-material", "mountPath": "/var/run/iori/wal-genesis", "readOnly": True}]
        if database_clients:
            expected_mounts.append({"name": "database-clients", "mountPath": "/var/run/iori/database-clients", "readOnly": True})
        self.assertCountEqual(controller["volumeMounts"], expected_mounts)
        private = {mount["name"] for mount in expected_mounts} - {"wal-control"}
        for container in [serving, *pod.get("initContainers", [])]:
            self.assertFalse(private & {m["name"] for m in container.get("volumeMounts", [])})
        return serving, controller

    def assert_no_kubernetes_credentials(self, sources):
        self.assertFalse({"kube-token", "kube-ca.crt"} & self.projected_files(sources).keys())
        self.assertFalse(any(source.get("serviceAccountToken", {}).get("path") == "kube-token" for source in sources))

    def assert_local_workload_profile(self, docs, values, *, guard=False, collection=False, token_review=None):
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"] if "projected" in volume}
        observer_files = self.projected_files(volumes["wal-observer"])
        observer_ref = observer_files["observer.json"][1]
        self.assertEqual(observer_files["workload.json"], ("configMap", observer_ref, "workload.json"))
        observer = docs["ConfigMap", observer_ref]
        self.assertIs(observer["immutable"], True)
        self.assertEqual(set(observer["data"]), {"observer.json", "workload.json"})
        fence = values["proxy"]["fence"]
        expected = {
            "version": 1, "installationId": "iori-mvp", "nodeName": WAL_NODE,
            "targetId": fence["targetId"], "controllerId": fence["controllerId"],
            "systemAccountId": fence["systemAccountId"], "clusterId": fence["clusterId"],
            "guard": guard, "collection": collection,
        }
        if token_review is not None:
            expected["tokenReview"] = token_review
        self.assertEqual(json.loads(observer["data"]["workload.json"]), expected)
        genesis = volumes["genesis-material"]
        genesis_files = self.projected_files(genesis)
        config_ref = genesis_files["config.json"][1]
        config = docs["ConfigMap", config_ref]["data"]["config.json"]
        config = json.loads(config)
        self.assertIs(config["localWorkload"], True)
        self.assertEqual(config["origin"], "https://10.96.0.1:443")
        self.assertEqual(config["caFile"], "/var/run/iori/wal-genesis/kube-ca.crt")
        self.assertEqual(config["tokenFile"], "/var/run/iori/wal-genesis/token")
        self.assertEqual(genesis_files["kube-ca.crt"], ("configMap", "kube-root-ca.crt", "ca.crt"))
        self.assertIn({"serviceAccountToken": {"expirationSeconds": 600, "path": "token"}}, genesis)
        return observer_ref

    def test_registry_proxy_and_route_controller_isolate_credentials_and_networks(self):
        docs = self.render(provider_values())
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy"):
            self.assertEqual({name for resource, name in docs if resource == kind},
                             {"iori-proxy", "iori-route-reference"})
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod", "RuntimeClass"})
        registry = "iori-registry-owner"
        route = "iori-route-reference"
        registry_mount = "/var/run/iori/registry-owner"
        route_mount = "/var/run/iori/route-reference"
        api_caller = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api",
        }}}
        for workload, service, port_name, args in (
            ("iori-proxy", registry, "registry", ["proxy", "--config", "/var/run/iori/proxy/config.json"]),
            (route, route, "https", ["route-reference-controller", "--config", f"{route_mount}/config.json"]),
        ):
            deployment = docs["Deployment", workload]["spec"]
            selector = deployment["selector"]["matchLabels"]
            endpoint = docs["Service", service]["spec"]
            self.assertEqual(endpoint["type"], "ClusterIP")
            self.assertEqual(endpoint["selector"], selector)
            self.assertEqual(endpoint["ports"], [{"name": "https", "port": 443, "targetPort": port_name, "protocol": "TCP"}])
            pod = deployment["template"]
            self.assertEqual(pod["metadata"]["labels"]["app.kubernetes.io/version"], REVISION)
            spec = pod["spec"]
            self.assertEqual(spec["serviceAccountName"], workload)
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertFalse(docs["ServiceAccount", workload]["automountServiceAccountToken"])
            self.assertNotIn("initContainers", spec)
            self.assertEqual(spec["imagePullSecrets"], [{"name": "adapter"}])
            container, = spec["containers"]
            self.assertEqual(container["args"], args)
            self.assertEqual(container["image"], IMAGE)
            self.assertEqual(container["readinessProbe"]["tcpSocket"]["port"], port_name)
            self.assertEqual(container["ports"], [{"name": port_name, "containerPort": 8443, "protocol": "TCP"}])
            network = docs["NetworkPolicy", workload]["spec"]
            self.assertEqual(network["podSelector"]["matchLabels"], selector)
            ingress, = network["ingress"]
            self.assertEqual(ingress["from"], [api_caller])
            self.assertEqual(ingress["ports"], [{"port": "registry" if workload == "iori-proxy" else 8443, "protocol": "TCP"}])

        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        proxy_volumes = {volume["name"]: volume for volume in proxy["volumes"]}
        self.assertEqual(set(proxy_volumes), {"registry", "proxy-config"})
        config = docs["ConfigMap", proxy_volumes["proxy-config"]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(json.loads(config["data"]["config.json"]), {"version": 1, "listeners": [
            {"name": "registry", "mode": "registry", "configFile": f"{registry_mount}/config.json"},
        ]})
        sources = proxy_volumes["registry"]["projected"]["sources"]
        material = docs["Secret", sources[0]["secret"]["name"]]
        self.assertTrue(material["immutable"])
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["listen"]["address"], ":8443")
        self.assertEqual(b64decode(material["data"]["tls.key"]), b"registry tls.key")
        self.assertEqual(sources[1:], [ZOT_TOKEN])
        self.assert_no_kubernetes_credentials(sources)
        self.assert_zot_reader(config["upstream"], material["data"], sources, registry_mount)
        self.assertNotIn("kaname.key", material["data"])
        self.assertIn(ZOT_CA_PATH, self.server.requests)
        self.assertFalse([path for path in self.server.requests if path.startswith("/api/v1/namespaces/prt-zot/secrets")])

        controller = docs["Deployment", route]["spec"]["template"]["spec"]
        volume, = controller["volumes"]
        self.assertEqual(controller["containers"][0]["volumeMounts"],
                         [{"name": volume["name"], "mountPath": route_mount, "readOnly": True}])
        sources = volume["projected"]["sources"]
        material = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertTrue(material["immutable"])
        self.assertEqual(set(material["data"]), {"config.json"})
        config = json.loads(material["data"]["config.json"])
        self.assertEqual(config["listen"]["address"], ":8443")
        self.assertEqual(config["bindings"][0]["httpRoute"]["uid"], UID)
        self.assertEqual(config["kubernetes"], {"origin": "https://10.96.0.1:443", "caFile": f"{route_mount}/kube-ca.crt",
                                                "tokenFile": f"{route_mount}/kube-token"})
        issued = provider_values()["routeReference"]["tls"]
        server = "tls-iori-route-reference-server"
        client = "tls-iori-route-reference-to-kaname-client"
        files = self.projected_files(sources)
        for name, purpose, stem, usage in ((server, "server", "tls", "server auth"),
                                           (client, "kanameClient", "kaname", "client auth")):
            cert = docs["Certificate", name]["spec"]
            self.assertEqual(cert["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": issued[purpose]["issuer"]})
            self.assertEqual(cert["uris"], [issued[purpose]["uri"]])
            self.assertEqual(cert["usages"], ["digital signature", usage])
            self.assertEqual(cert["secretName"], name)
            self.assertEqual(cert["privateKey"]["rotationPolicy"], "Always")
            self.assertEqual(cert.get("dnsNames", []), [f"{route}.{NAMESPACE}.svc.cluster.local"] if name == server else [])
            self.assertNotIn(("Secret", name), docs)
            for suffix in ("crt", "key"):
                self.assertEqual(files[f"{stem}.{suffix}"], ("secret", name, f"tls.{suffix}"))
        self.assertEqual(files["client-ca.crt"], ("configMap", "trust-proxy-client", "ca.crt"))
        self.assertEqual(files["kaname-ca.crt"], ("configMap", "trust-kaname-server", "ca.crt"))
        self.assertEqual(sources[-2:], [
            {"serviceAccountToken": {"expirationSeconds": 600, "path": "kube-token"}},
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "kube-ca.crt"}]}},
        ])

        cluster_role = f"{route}-{NAMESPACE}"
        for kind, name in (("RoleBinding", route), ("ClusterRoleBinding", cluster_role)):
            self.assertEqual(docs[kind, name]["subjects"], [
                {"kind": "ServiceAccount", "name": route, "namespace": NAMESPACE},
            ])
            self.assertEqual(docs[kind, name]["roleRef"]["name"], name)
        self.assertEqual(docs["Role", route]["metadata"]["namespace"], config["bindings"][0]["address"]["accountId"])
        gateway_group = "gateway.networking.k8s.io"
        self.assertEqual(docs["Role", route]["rules"], [
            {"apiGroups": [gateway_group], "resources": ["httproutes"], "resourceNames": ["route-one"], "verbs": ["get"]},
            {"apiGroups": [gateway_group], "resources": ["gateways"], "resourceNames": ["gateway-one"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["services"], "resourceNames": ["backend"], "verbs": ["get"]},
        ])
        self.assertEqual(docs["ClusterRole", cluster_role]["rules"], [
            {"apiGroups": [gateway_group], "resources": ["gatewayclasses"], "resourceNames": ["envoy"], "verbs": ["get"]},
        ])
        route_egress = docs["NetworkPolicy", route]["spec"]["egress"]
        for cidr, port in (("10.96.0.1/32", 443), ("172.19.0.2/32", 6443)):
            self.assertIn({"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": port}]}, route_egress)
        self.assertEqual({p["port"] for rule in route_egress for p in rule["ports"]}, {53, 443, 6443, 9091})
        proxy_egress = docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertEqual({p["port"] for rule in proxy_egress for p in rule["ports"]}, {53, 5000})
        self.assertFalse(any("ipBlock" in peer for rule in proxy_egress for peer in rule["to"]))

    def test_single_provider_and_standalone_render(self):
        values = provider_values()
        values["routeReference"]["enabled"] = False
        registry_only = self.render(values)
        self.assertIn(("Deployment", "iori-proxy"), registry_only)
        self.assertNotIn(("RoleBinding", "iori-route-reference"), registry_only)
        self.assertNotIn(("Service", "iori-route-reference"), registry_only)
        values["registryOwner"]["enabled"] = False
        values["routeReference"]["enabled"] = True
        route_only = self.render(values, server=False)
        self.assertFalse(any(kind == "Secret" for kind, _ in route_only))
        self.assertEqual(len([name for kind, name in route_only if kind == "Certificate"]), 2)
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy", "Service"):
            self.assertEqual({name for resource, name in route_only if resource == kind}, {"iori-route-reference"})
        values["proxy"]["enabled"] = False
        self.assertEqual(self.render(values, server=False), route_only)
        values["registryOwner"]["enabled"] = True
        standalone = self.render(values)
        self.assertIn(("Deployment", "iori-registry-owner"), standalone)
        self.assertIn(("Deployment", "iori-route-reference"), standalone)
        self.assertNotIn(("Deployment", "iori-proxy"), standalone)
        pod = standalone["Deployment", "iori-registry-owner"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-registry-owner")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertIn(ZOT_TOKEN, pod["volumes"][0]["projected"]["sources"])
        self.assertNotIn(("RoleBinding", "iori-registry-owner"), standalone)
        self.assertEqual(standalone["RoleBinding", "iori-route-reference"]["subjects"][0]["name"], "iori-route-reference")

    def test_application_registry_profile_preserves_the_read_only_proxy(self):
        values = provider_values()
        registry = values["registryOwner"]
        registry.pop("emptyScopes")
        registry["applicationProfileId"] = "amd64"
        docs = self.render(values)
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        sources = volumes["registry"]["projected"]["sources"]
        material = docs["Secret", sources[0]["secret"]["name"]]
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["applicationProfileId"], "amd64")
        self.assertFalse(config["emptyScopes"])
        self.assertEqual(config["scopes"], [])
        self.assertEqual(config["projectScopes"], [])
        self.assert_zot_reader(config["upstream"], material["data"], sources, "/var/run/iori/registry-owner")
        self.assertNotIn(("Deployment", "iori-registry-owner"), docs)

    def test_kubelet_pull_grants_one_audience_to_the_kind_node(self):
        role = "iori-kubelet-registry-audience"
        values = provider_values()
        registry = values["registryOwner"]
        registry.update(applicationProfileId="amd64", emptyScopes=False)
        default = self.render(values, release="iori")
        self.assertNotIn(("ClusterRole", role), default)
        self.assertNotIn(("ClusterRoleBinding", "iori-zot-issuer-discovery"), default)
        audience = "https://registry.fixture.test:5000/runtime"
        registry["kubeletPull"] = {"nodeName": "iori-control-plane", "audience": audience}
        docs = self.render(values, release="iori")
        self.assertEqual(docs["ClusterRole", role]["rules"], [{
            "apiGroups": [""], "resources": [audience], "verbs": ["request-serviceaccounts-token-audience"],
        }])
        binding = docs["ClusterRoleBinding", role]
        self.assertEqual(binding["roleRef"], {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role,
        })
        self.assertEqual(binding["subjects"], [{
            "apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "system:node:iori-control-plane",
        }])

        self.assertNotIn(("ClusterRoleBinding", "iori-zot-issuer-discovery"), docs)

    def test_kubelet_pull_rejects_scope_widening_or_wrong_release(self):
        values = provider_values()
        registry = values["registryOwner"]
        registry.update(applicationProfileId="amd64", emptyScopes=False)
        audience = "https://registry.fixture.test:5000/runtime"
        for inputs in (
            {"nodeName": "*", "audience": audience},
            {"nodeName": "iori-control-plane", "audience": "*"},
            {"nodeName": "iori-control-plane", "audience": "https://openbao.fixture.test/workload"},
            {"nodeName": "iori-control-plane", "audience": audience, "group": "system:nodes"},
            {"nodeName": ["iori-control-plane"], "audience": audience},
        ):
            with self.subTest(inputs=inputs):
                registry["kubeletPull"] = inputs
                self.render(values, release="iori", expected="requires one canonical nodeName")
        registry["kubeletPull"] = {"nodeName": "iori-control-plane", "audience": audience}
        self.render(values, release="iori-proxy", expected="requires the main prt-iori/iori release")
        registry.update(applicationProfileId="", emptyScopes=True)
        self.render(values, release="iori", expected="with an application registry profile")

    def test_application_registry_profile_rejects_conflicts_and_reserved_repositories(self):
        for profile, empty, expected in (
            ("amd64", True, "explicit emptyScopes without either"),
            ("unknown", False, "known platform profile"),
            ("amd64/other", False, "valid profile ID"),
            (42, False, "must be a string"),
        ):
            with self.subTest(profile=profile, empty=empty):
                values = provider_values()
                values["registryOwner"].update(applicationProfileId=profile, emptyScopes=empty)
                self.render(values, expected=expected, server=False)
        for scopes in ("scopes", "projectScopes"):
            with self.subTest(scopes=scopes):
                values = provider_values()
                values["registryOwner"].update(applicationProfileId="amd64", emptyScopes=False)
                values["registryOwner"][scopes] = [{"repositories": ["iori/apps/foreign"]}]
                self.render(values, expected="reserves iori/apps/ for application repositories", server=False)

    def test_refuses_mixed_candidates_empty_proxy_or_missing_zot(self):
        values = provider_values()
        for field, other in (("image", "fixture.test/other@sha256:" + "b" * 64), ("sourceRevision", "e" * 40)):
            with self.subTest(field=field):
                mismatch = deepcopy(values)
                mismatch["routeReference"][field] = other
                self.render(mismatch, expected="same pinned adapter image and source revision")
                mismatch["proxy"]["enabled"] = False
                self.render(mismatch)
        empty = {"proxy": {"enabled": True}}
        self.render(empty, expected="proxy requires an enabled native provider", server=False)
        self.render(values, expected="install the immutable Helm-managed Zot CA", server=False)

    def test_route_only_rejects_inline_or_shared_credentials(self):
        values = provider_values()
        values["registryOwner"]["enabled"] = False
        for key in ("materialFiles", "materialBinaryFiles"):
            bad = deepcopy(values)
            bad["routeReference"][key] = {"tls.key": "must-never-be-embedded"}
            self.render(bad, server=False, expected="routeReference rejects inline credentials")
        for field in ("issuer", "uri"):
            bad = deepcopy(values)
            tls = bad["routeReference"]["tls"]
            tls["kanameClient"][field] = tls["server"][field]
            self.render(bad, server=False, expected="routeReference requires separate server and Kaname client")
        del values["routeReference"]["tls"]["server"]
        self.render(values, server=False, expected="routeReference.tls.server requires a namespaced Issuer")

    def test_route_only_requires_image_digest_and_full_source_revision(self):
        for field, invalid, expected in (
            ("image", "fixture.test/iori-adapter:latest", "routeReference.image must be pinned"),
            ("sourceRevision", "abc123", "routeReference.sourceRevision must be the full Git revision"),
        ):
            with self.subTest(field=field):
                values = provider_values()
                values["registryOwner"]["enabled"] = False
                values["routeReference"][field] = invalid
                self.render(values, expected=expected, server=False)

    def test_registry_readers_require_the_exact_immutable_zot_ca(self):
        valid = deepcopy(self.server.documents[ZOT_CA_PATH])
        for name, change, expected in (
            ("mutable", lambda config: config.update(immutable=False), "immutable Helm-managed Zot CA"),
            ("wrong release", lambda config: config["metadata"]["annotations"].update({
                "meta.helm.sh/release-name": "other",
            }), "immutable Helm-managed Zot CA"),
            ("wrong managed-by", lambda config: config["metadata"]["labels"].clear(), "immutable Helm-managed Zot CA"),
            ("extra data", lambda config: config["data"].update({"other.crt": "unexpected"}), "contain only ca.crt"),
            ("binary data", lambda config: config.update(binaryData={"other.crt": "eA=="}), "contain only ca.crt"),
            ("empty CA", lambda config: config["data"].update({"ca.crt": " "}), "contain only ca.crt"),
        ):
            with self.subTest(name=name):
                config = deepcopy(valid)
                change(config)
                self.server.documents[ZOT_CA_PATH] = config
                self.render(provider_values(), expected=expected)

    def test_refuses_prepackaged_provider_and_foreign_route_scope(self):
        values = provider_values()
        duplicate = deepcopy(values)
        duplicate["components"] = [{"apiVersion": "apps/v1", "kind": "Deployment",
                                    "metadata": {"name": "iori-registry-owner", "namespace": NAMESPACE}}]
        self.render(duplicate, expected="prepackaged proxy provider resources")
        tenant = values["routeReference"]["accountId"]
        for api_version, kind, metadata in (
            ("apps/v1", "Deployment", {"name": "iori-route-reference", "namespace": NAMESPACE}),
            ("rbac.authorization.k8s.io/v1", "RoleBinding", {"name": "iori-route-reference", "namespace": tenant}),
            ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", {"name": f"iori-route-reference-{NAMESPACE}"}),
        ):
            for proxy in (True, False):
                with self.subTest(kind=kind, proxy=proxy):
                    duplicate["proxy"]["enabled"] = proxy
                    duplicate["components"] = [{"apiVersion": api_version, "kind": kind, "metadata": metadata}]
                    self.render(duplicate, expected="prepackaged route reference resources")
        values["routeReference"]["bindings"][0]["service"]["namespace"] = "foreign"
        self.render(values, expected="Service must be an exact name in the expected scope")

    def add_installed_resource(self, kind, document, release):
        plural = {
            "ServiceAccount": "serviceaccounts", "Role": "roles", "RoleBinding": "rolebindings",
            "ValidatingAdmissionPolicy": "validatingadmissionpolicies",
            "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
            "WALAdmission": "waladmissions", "Cluster": "clusters", "ConfigMap": "configmaps",
            "Pod": "pods", "PersistentVolumeClaim": "persistentvolumeclaims",
            "Node": "nodes", "PersistentVolume": "persistentvolumes",
            "Service": "services", "Deployment": "deployments", "Secret": "secrets", "Certificate": "certificates",
            "Issuer": "issuers",
        }[kind]
        prefix = "/api/v1" if document["apiVersion"] == "v1" else "/apis/" + document["apiVersion"]
        meta = document["metadata"]
        if meta.get("namespace"):
            prefix += f"/namespaces/{meta['namespace']}"
        if release:
            meta.setdefault("labels", {})["app.kubernetes.io/managed-by"] = "Helm"
            meta.setdefault("annotations", {}).update({
                "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": meta.get("namespace", NAMESPACE),
            })
        self.server.documents[f"{prefix}/{plural}/{meta['name']}"] = document

    def install_wal_trust(self):
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "bao-certificates-trust", "namespace": NAMESPACE,
                         "labels": {"app.kubernetes.io/managed-by": "Helm"}},
            "data": {"proxy-client.ca.crt": "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1jYQ==\n-----END CERTIFICATE-----\n"},
        }, "bao-certificates")

    def install_wal_placement(self, cluster):
        cluster_name = cluster["metadata"]["name"]
        cluster_uid = cluster["metadata"]["uid"]
        self.add_installed_resource("Node", {
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": WAL_NODE, "uid": WAL_NODE_UID, "labels": {"kubernetes.io/hostname": WAL_NODE}},
            "spec": {"providerID": f"kind://docker/iori/{WAL_NODE}", "podCIDR": "10.244.0.0/24"},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }, None)
        for index in (1, 2):
            name = f"{cluster_name}-{index}"
            claim_uid = f"{index + 4}0000000-1234-4234-8234-000000000000"
            volume_name = f"pvc-{claim_uid}"
            self.add_installed_resource("Pod", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {
                    "name": name, "namespace": NAMESPACE, "uid": f"{index + 2}0000000-1234-4234-8234-000000000000",
                    "labels": {"cnpg.io/cluster": cluster_name},
                    "ownerReferences": [{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                                         "name": cluster_name, "uid": cluster_uid, "controller": True}],
                },
                "spec": {"nodeName": WAL_NODE, "volumes": [
                    {"name": "pgdata", "persistentVolumeClaim": {"claimName": name}},
                ]},
                "status": {"phase": "Running", "podIP": f"10.244.0.{index + 1}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, None)
            self.add_installed_resource("PersistentVolumeClaim", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": name, "namespace": NAMESPACE, "uid": claim_uid,
                             "annotations": {"volume.kubernetes.io/selected-node": WAL_NODE}},
                "spec": {"volumeName": volume_name}, "status": {"phase": "Bound"},
            }, None)
            self.add_installed_resource("PersistentVolume", {
                "apiVersion": "v1", "kind": "PersistentVolume",
                "metadata": {"name": volume_name, "uid": f"{index + 6}0000000-1234-4234-8234-000000000000",
                             "annotations": {"local.path.provisioner/selected-node": WAL_NODE}},
                "spec": {
                    "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "name": name,
                                 "namespace": NAMESPACE, "uid": claim_uid},
                    "hostPath": {"path": f"/var/local-path-provisioner/{volume_name}_{NAMESPACE}_{name}",
                                 "type": "DirectoryOrCreate"},
                    "nodeAffinity": {"required": {"nodeSelectorTerms": [
                        {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": [WAL_NODE]}]},
                    ]}},
                },
                "status": {"phase": "Bound"},
            }, None)

    def install_wal_fixture(self, vault=False, workload_contracts=False, workload_guard=False, owner="iori-proxy"):
        wal = {"profile": "kind-single-node", "ownerWorkload": owner}
        record_values = {"walAdmission": {**wal, "enabled": True}, "postgresql": {"enabled": False}}
        records = self.render(record_values, server=False, release="iori-wal-record")
        self.assertEqual(records["ServiceAccount", owner]["automountServiceAccountToken"], False)
        grant = records["Role", "iori-wal-admission-publisher"]["rules"]
        self.assertEqual(grant, [{"apiGroups": ["iori.pro-robotech.io"], "resources": ["waladmissions"],
                                  "resourceNames": ["iori-mvp"], "verbs": ["get", "update"]}])
        bound = records["RoleBinding", "iori-wal-admission-publisher"]["subjects"]
        self.assertEqual(bound, [{"kind": "ServiceAccount", "name": owner, "namespace": NAMESPACE}])
        guard = records["ValidatingAdmissionPolicy", "iori-kind-wal-genesis"]["spec"]
        self.assertIn(f"system:serviceaccount:prt-iori:{owner}", guard["matchConditions"][0]["expression"])
        self.assertIn("oldObject.spec.generation == '0' && !oldObject.spec.active", guard["validations"][0]["expression"])
        self.assertIn("object.spec.generation == '1' && object.spec.active", guard["validations"][0]["expression"])
        policy = records["ValidatingAdmissionPolicy", "iori-kind-wal-genesis"]
        admission = records["WALAdmission", "iori-mvp"]
        admission["metadata"].update(uid=UID, resourceVersion="11", generation=1)
        for (kind, _), document in records.items():
            self.add_installed_resource(kind, document, "iori-wal-record")

        db_values = yaml.safe_load((CHART.parent / "kind-mvp/prerequisites/iori-postgres.yaml").read_text())
        db_values["walAdmission"].update(wal)
        for key, file in (("walObservationSQL", "wal-observation-functions.sql"), ("walGenesisSQL", "wal-genesis.sql")):
            db_values["postgresql"][key] = (CHART.parent / "postgresql" / file).read_text()
        if vault:
            for key, file in (("vaultProjectionJournalSQL", "20261207030000_vault_projection_journal.sql"),
                              ("vaultRouteAttemptSQL", "20261207010000_vault_route_attempts.sql")):
                db_values["postgresql"][key] = (CHART.parent / "postgresql" / file).read_text()
        if workload_contracts:
            for key, file in (("workloadFenceSQL", "20261205082600_workload_fence.sql"),
                              ("workloadPlansSQL", "20261205075400_workload_plans.sql"),
                              ("workloadReadbackSQL", "20261204090000_workload_readback.sql")):
                db_values["postgresql"][key] = (CHART.parent / "postgresql" / file).read_text()
            if not vault:
                self.render(db_values, release="iori-postgres", upgrade=True,
                            expected="WAL genesis requires a fresh Kind database install")
        if workload_guard:
            db_values["postgresql"]["vaultWorkloadGuardCredentials"] = True
        bootstrap = self.render(db_values, release="iori-postgres")
        if workload_contracts:
            self.assert_workload_contracts(bootstrap, db_values)
        self.assertFalse([name for kind, name in bootstrap if kind == "Secret"])
        for name in (ADAPTER_CONNECTIONS, "iori-wal-postgres-connections"):
            self.add_installed_resource("ConfigMap", bootstrap["ConfigMap", name], "iori-postgres")
        if workload_guard:
            roles = {role["name"]: role for role in bootstrap["Cluster", "iori-postgres"]["spec"]["managed"]["roles"]}
            self.assertEqual(roles["iori_vault_workload_guard"], {
                "name": "iori_vault_workload_guard", "login": True, "inherit": True, "disablePassword": True,
                "superuser": False, "createdb": False, "createrole": False, "replication": False, "bypassrls": False,
                "inRoles": ["iori_vault_route_runtime"],
            })
        intake = bootstrap["ConfigMap", "iori-wal-genesis-intake"]
        bound = json.loads(intake["data"]["intake.json"])
        if owner == "iori-wal-owner":
            self.assertNotIn("ownerWorkload", bound)
        else:
            self.assertEqual(bound["ownerWorkload"], owner)
        identity = bound.pop("identity")
        self.assertEqual(identity, sha256(json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()).hexdigest())
        cluster = bootstrap["Cluster", "iori-postgres"]
        self.assertEqual(cluster["metadata"]["annotations"]["iori.pro-robotech.io/wal-genesis-intake"], identity)
        peers = bootstrap["NetworkPolicy", "iori-wal-genesis-fence"]["spec"]["ingress"][0]["from"]
        self.assertEqual(peers[-1], {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": owner, "app.kubernetes.io/instance": owner,
        }}})
        cluster_uid = "20000000-1234-4234-8234-000000000000"
        cluster["metadata"]["uid"] = cluster_uid
        cluster["status"] = {"readyInstances": 2, "currentPrimary": "iori-postgres-1", "targetPrimary": "iori-postgres-1"}
        self.add_installed_resource("Cluster", cluster, "iori-postgres")
        self.add_installed_resource("ConfigMap", intake, "iori-postgres")
        self.install_wal_placement(cluster)

        values = provider_values()
        values["routeReference"]["enabled"] = False
        values["walAdmission"].update(wal)
        values["proxy"]["image"] = IMAGE
        values["walOwner"] = {
            "enabled": True, "image": "fixture.test/iori-wal-owner@sha256:" + "d" * 64, "sourceRevision": REVISION,
            "callerUri": "spiffe://fixture.test/api/wal",
            "kubernetes": {"apiServerIP": "10.96.0.1"},
        }
        self.install_wal_trust()
        return values, policy, admission, intake

    def assert_workload_contracts(self, docs, values):
        self.assertEqual([name for kind, name in docs if kind == "Cluster"], ["iori-postgres"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod", "Database"})
        spec = docs["Cluster", "iori-postgres"]["spec"]
        init = spec["bootstrap"]["initdb"]
        self.assertEqual(init["database"], "iori")
        self.assertEqual(init["owner"], "iori_migrate")
        managed = {role["name"]: role for role in spec["managed"]["roles"]}
        self.assertEqual(managed["iori_api"]["inRoles"], ["iori_runtime"])
        self.assert_postgres_certificate_access(spec, POSTGRES_ORDER_LOGINS)
        for role in managed.values():
            self.assertTrue(role["disablePassword"])
            self.assertNotIn("passwordSecret", role)
        for name, value in (("fence", "workloadFenceSQL"), ("plan", "workloadPlansSQL"),
                            ("readback", "workloadReadbackSQL")):
            with self.subTest(contract=name):
                role = f"iori_workload_{name}"
                prefix = f"iori-workload-{name}"
                attributes = "NOLOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS"
                sql = init["postInitApplicationSQL"]
                self.assertIn(f"CREATE ROLE {role}_owner {attributes}", sql)
                self.assertIn(f"CREATE ROLE {role}_runtime {attributes}", sql)
                self.assertIn(f"GRANT CONNECT ON DATABASE iori TO {role}_runtime", sql)
                self.assertEqual(managed[role], {"name": role, "login": True, "inherit": True,
                    "superuser": False, "createdb": False, "createrole": False, "replication": False, "bypassrls": False,
                    "inRoles": [f"{role}_runtime"], "disablePassword": True})
                ref = {"name": f"{prefix}-init", "key": "contract.sql"}
                self.assertIn(ref, init["postInitApplicationSQLRefs"]["configMapRefs"])
                contract = docs["ConfigMap", ref["name"]]
                self.assertTrue(contract["immutable"])
                rendered = contract["data"][ref["key"]]
                pinned = values["postgresql"][value]
                body = pinned.replace("\nBEGIN;\n", "\n\n", 1).removesuffix("COMMIT;\n").strip()
                reader_grants = [
                    "GRANT USAGE ON SCHEMA iori_workload_fence TO iori_workload_fence_reader;",
                    "GRANT SELECT ON iori_workload_fence.heads, iori_workload_fence.events TO iori_workload_fence_reader;",
                    "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_fence_reader;",
                ] if name == "fence" else []
                self.assertEqual(rendered, "\n".join([
                    "BEGIN;", "SET LOCAL search_path = pg_catalog, pg_temp;",
                    f"GRANT CREATE ON DATABASE iori TO {role}_owner;", f"SET LOCAL ROLE {role}_owner;",
                    body, "RESET ROLE;", f"REVOKE CREATE ON DATABASE iori FROM {role}_owner;",
                    f"GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO {role}_runtime;", *reader_grants, "COMMIT;",
                ]))
        reader = "iori_workload_fence_reader"
        attributes = "LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS"
        self.assertIn(f"CREATE ROLE {reader} {attributes}", init["postInitApplicationSQL"])
        self.assertIn(f"GRANT CONNECT ON DATABASE iori TO {reader}", init["postInitApplicationSQL"])
        self.assertEqual(managed[reader], {"name": reader, "login": True, "inherit": False,
            "superuser": False, "createdb": False, "createrole": False, "replication": False, "bypassrls": False,
            "disablePassword": True})

    def assert_postgres_certificate_access(self, spec, order_logins):
        postgres = spec["postgresql"]
        logins = {role["name"] for role in spec["managed"]["roles"]}
        direct_logins = logins | order_logins | {"iori_migrate"}
        expected_hba = []
        expected_ident = ["cnpg_streaming_replica iori-postgres-replication streaming_replica"]
        expected_selectors = []
        if "iori_vault_projection_reconcile" in logins:
            expected_hba.append("hostssl iori iori_vault_projection_reconcile ${podselector:iori-api} cert map=iori_projection_api")
            expected_ident.append("iori_projection_api iori_api iori_vault_projection_reconcile")
            expected_selectors.append({"name": "iori-api", "selector": {"matchLabels": {
                "app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api",
            }}})
            direct_logins.remove("iori_vault_projection_reconcile")
        for component, (subject, users) in POSTGRES_COMPONENT_LOGINS.items():
            active = [user for user in users if user in logins]
            if not active:
                continue
            address = "${podselector:" + component + "}"
            expected_hba.append(f"hostssl iori {','.join(active)} {address} cert map={subject}")
            expected_ident.extend(f"{subject} {subject} {user}" for user in active)
            expected_selectors.append({"name": component, "selector": {"matchLabels": {
                "app.kubernetes.io/name": component, "app.kubernetes.io/instance": component,
            }}})
            direct_logins.difference_update(active)
        if "iori_vault_projection_proof" in logins:
            expected_hba.append("hostssl iori iori_vault_projection_proof ${podselector:iori-vault-projection-proof} cert")
            expected_selectors.append({"name": "iori-vault-projection-proof", "selector": {"matchLabels": {
                "app.kubernetes.io/name": "iori-vault-projection-owner",
                "app.kubernetes.io/instance": "iori-vault-projection-proof",
                "app.kubernetes.io/component": "vault-projection-proof",
            }}})
        cleartext, *component_rules, direct, fallback, replication = postgres["pg_hba"]
        self.assertEqual(cleartext, "hostnossl all all all reject")
        self.assertEqual(component_rules, expected_hba)
        kind, database, members, address, method = direct.split()
        self.assertEqual((kind, database, address, method), ("hostssl", "iori", "all", "cert"))
        self.assertEqual(set(members.split(",")), direct_logins)
        self.assertNotIn("iori_db_order_installer", direct_logins)
        self.assertNotIn("iori_db_order_lease_manager", direct_logins)
        self.assertEqual(fallback, "host all all all reject")
        self.assertEqual(replication, "host replication all all reject")
        self.assertEqual(postgres.get("pg_ident", []), expected_ident)
        self.assertEqual(spec.get("podSelectorRefs", []), expected_selectors)

    def assert_installed_postgres(self, files, sources, role, path, mount, leaf="postgres-client"):
        user = "iori_" + role.replace("-", "_")
        address = urlsplit(files[path])
        self.assertEqual((address.scheme, address.username, address.password), ("postgresql", user, None))
        self.assertEqual((address.hostname, address.port, address.path), ("iori-postgres-rw.prt-iori.svc", 5432, "/iori"))
        self.assertEqual(parse_qs(address.query), {
            "sslmode": ["verify-full"], "sslcert": [f"{mount}/{leaf}.crt"], "sslkey": [f"{mount}/{leaf}.key"],
        })
        certificate = PROXY_POSTGRES_CERTIFICATE
        self.assertIn({"secret": {"name": certificate, "items": [
            {"key": "tls.crt", "path": leaf + ".crt"}, {"key": "tls.key", "path": leaf + ".key"},
        ]}}, sources)
        self.assertIn({"configMap": {"name": "trust-iori-postgres-anchor",
                                  "items": [{"key": "ca.crt", "path": "postgres-ca.crt"}]}}, sources)

    def assert_postgres_projection(self, sources, connection, user, path, mount, leaf="postgres-client", ca=True):
        key = f"{connection}.dsn"
        expected = [
            {"configMap": {"name": ADAPTER_CONNECTIONS, "items": [{"key": key, "path": path}]}},
            {"secret": {"name": PROXY_POSTGRES_CERTIFICATE, "items": [
                {"key": "tls.crt", "path": f"{leaf}.crt"}, {"key": "tls.key", "path": f"{leaf}.key"},
            ]}},
        ]
        if ca:
            expected.append({"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "postgres-ca.crt"}]}})
        self.assertEqual(sources, expected)
        config = self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/{ADAPTER_CONNECTIONS}"]
        self.assertTrue(config["immutable"])
        dsn = urlsplit(config["data"][key])
        self.assertEqual((dsn.username, dsn.password, dsn.hostname, dsn.port, dsn.path),
                         (user, None, "iori-postgres-rw.prt-iori.svc", 5432, "/iori"))
        self.assertEqual(parse_qs(dsn.query), {"sslmode": ["verify-full"], "sslcert": [f"{mount}/{leaf}.crt"],
                                               "sslkey": [f"{mount}/{leaf}.key"]})

    def test_bootstrap_workload_contracts_with_distinct_runtime_roles(self):
        self.install_wal_fixture(workload_contracts=True)
        self.render({"postgresql": {"workloadFenceSQL": "SELECT 1"}}, server=False,
                    expected="workload PostgreSQL contracts require the initial PostgreSQL release")

    def install_vault_oauth_fixture(self, workload_contracts=False, workload_guard=False):
        values, _, _, _ = self.install_wal_fixture(vault=True, workload_contracts=workload_contracts,
                                                   workload_guard=workload_guard)
        values["api"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION, "database": {"kindGenesis": True}}
        from bao_materials import install_bao_adapter_materials

        self.enable_cli_login_fixture(values)
        pins = install_bao_adapter_materials(self, values)
        data, annotations = projection_jwt_inputs("iori-mvp")
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
            "metadata": {"name": "openbao-iori-jwt-bootstrap", "namespace": "prt-openbao",
                         "uid": UID, "resourceVersion": "1", "annotations": annotations},
        }, "openbao")
        self.server.documents[OPENBAO_CA_PATH]["metadata"].update(uid=UID, resourceVersion="1")
        self.server.documents["/api/v1/namespaces/prt-iori/configmaps/bao-certificates-trust"]["data"].update({
            name + ".ca.crt": data["kaname-ca.crt"] for name in (
                "proof-client", "workload-observer-client", "workload-readback-client",
            )
        })
        jwt = {"authMount": "iori-kind", "role": "kaname",
               "revisionDigest": annotations["iori.pro-robotech.io/jwt-revision-digest"]}
        vault = {"origin": OPENBAO, "kvMount": "iori-kv", "openBao": jwt,
                 "profileDigest": annotations["iori.pro-robotech.io/openbao-profile-digest"]}
        wal = {"profile": "kind-single-node", "owner": {"origin": WAL, "peerUri": PROXY_SERVER_URI}}
        signer = {"issuer": "iori-projection-proof", "keyId": "installation-v1"}
        route = {
            "version": 1, "installationId": "iori-mvp", "vault": vault, "wal": wal, "kanameIssuer": KANAME,
            "callerUri": API_TO_PROXY_URI,
            "kaname": {"iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091", "audience": OPENBAO,
                       "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect"},
            "proof": {"key": {"publicKey": pins["api-route-proof.ed25519"]}},
            "projection": {"owner": {"origin": "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443",
                                     "peerUri": PROXY_SERVER_URI},
                           "key": {**signer, "publicKey": pins["vault-projection-proof-signing.ed25519"]}},
        }
        values["vaultRoute"] = {
            "enabled": True, "image": IMAGE, "sourceRevision": REVISION, "configurationJSON": json.dumps(route),
        }
        values["api"].update(baoCertificates={"enabled": True}, generateRuntimeKeys=True, replicas=2)
        values["walOwner"]["allowedCallers"] = {"proxy": {
            "uri": PROXY_INTERNAL_URI,
            "spkiSha256": pins["iori-proxy-internal-client.spki.sha256"],
        }}
        return values

    def install_vault_fixture(self, workload_contracts=True, workload_guard=False):
        values = self.install_vault_oauth_fixture(workload_contracts=workload_contracts, workload_guard=workload_guard)
        route = json.loads(values["vaultRoute"]["configurationJSON"])
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "kaname-server-public", "namespace": "prt-kaname", "uid": UID, "resourceVersion": "1"},
            "data": {"kaname-server.spki.sha256": "9" * 64},
        }, "bao-certificates")
        projection = {"enabled": True, "image": "fixture.test/iori-vault-projection-owner@sha256:" + "f" * 64,
                      "sourceRevision": REVISION}
        proof = {"version": 1, "installationId": "iori-mvp", "timeout": "3s", "vault": route["vault"], "wal": route["wal"],
                 "candidateAuthority": {"origin": API, "peerUri": API_SERVER_URI},
                 "proof": {"callers": [API_TO_PROXY_URI, PROXY_INTERNAL_URI], "audience": "iori-kind-vault-projection",
                           "signingKey": {key: route["projection"]["key"][key] for key in ("issuer", "keyId")}}}
        projection["proof"] = {"configurationJSON": json.dumps(proof)}
        acl = yaml.safe_load((CHART / "files/kind/vault-projection-reconcile.yaml").read_text())["acl"]
        acl.update(accountId=ACL_ACCOUNT, controllerId=ACL_ACCOUNT_ID, privateAudience=ACL_API)
        federation = acl["federatedCredential"]
        federation.update(clientId=ACL_CLIENT_ID, maxTokenTtl="15m", trustExpiresAt="2126-01-01T00:00:00Z")
        federation["kubernetes"]["origin"] = "https://kubernetes.default.svc.cluster.local"
        writer = {"version": 1, "installationId": "iori-mvp", "timeout": "3s", "vault": route["vault"], "acl": acl,
                  "candidateAuthority": {"origin": ACL_API, "peerUri": API_SERVER_URI}}
        projection["reconcile"] = {"configurationJSON": json.dumps(writer)}
        values["vaultProjection"] = projection
        self.enable_fence_profile(values)
        self.enable_native_acl_profile(values)
        files = values["api"]["materialFiles"]
        api = json.loads(files["config.json"])
        api["runtime"]["workloadEnrollment"] = {"clusterId": values["proxy"]["fence"]["clusterId"]}
        api["vaultProjectionAuthority"] = {
            "callerUris": [PROXY_TO_API_URI, ACL_TO_API_URI],
            "aclFederation": {"accountId": ACL_ACCOUNT, "clientId": ACL_CLIENT_ID, "serviceAccountId": ACL_ACCOUNT_ID,
                              "audience": ACL_API},
            "nativeWorkloads": {"callerUri": ACL_TO_API_URI, "proofCallerUri": PROXY_TO_API_URI},
        }
        files["config.json"] = json.dumps(api)
        return values

    def enable_cli_login_fixture(self, values):
        issuer = KANAME
        primary_audience = "https://iori-api.prt-iori.svc.cluster.local"
        bootstrap = issuer
        version = {"groupVersion": "batch/v1", "version": "v1"}
        self.server.documents["/apis"]["groups"].append({
            "name": "batch", "versions": [version], "preferredVersion": version,
        })
        self.server.documents["/apis/batch/v1"] = discovery("batch/v1", [("jobs", "Job", True)])
        vault_audience = OPENBAO
        runtime, options = {}, {"enabled": True, "postgres": {"enabled": True}}
        for mode, origin, audience in (("primary", primary_audience, primary_audience),
                                       ("vault", "https://iori-vault-portal.prt-iori.svc.cluster.local", vault_audience)):
            runtime[mode] = {"origin": origin, "allowedAcrs": ["2", "3"],
                             "kaname": {"issuer": issuer, "origin": issuer, "audience": audience}}
            options[mode] = {"enrollment": {
                "image": IMAGE, "clientName": f"iori-cli-{mode}", "kanameNamespace": "prt-kaname",
                "kanameTrustDomain": "kaname.local", "bootstrapAudience": bootstrap,
                "kubernetes": {"apiServerIP": "10.96.0.1"},
            }}
        options["registration"] = deepcopy(options["vault"])
        options["registration"]["enrollment"]["clientName"] = "iori-cli-registration"
        runtime["registration"] = {
            "origin": "https://iori-registration-login.prt-iori.svc.cluster.local", "allowedAcrs": ["2", "3"],
            "kaname": {"issuer": issuer, "origin": issuer, "audience": issuer},
        }
        config = {"cliLogin": runtime, "runtime": {"kanameIssuer": issuer, "publicKaname": {"audience": primary_audience}},
                  "platform": {"vault": {"authMode": "protected-oauth", "protected": {"kaname": {"audience": vault_audience}}}}}
        values["api"].update(cliLogin=options, materialFiles={"config.json": json.dumps(config)}, peers={"public": [{
            "namespace": "prt-iori", "podLabels": {"app.kubernetes.io/name": "iori-gateway",
                                                     "app.kubernetes.io/instance": "iori-gateway"},
        }]})
        values["portalEdge"] = {"enabled": True, "backendCAConfigMap": "fixture-api-ca"}
        meta = {"name": "kaname", "namespace": "prt-kaname", "labels": {"app.kubernetes.io/managed-by": "Helm"}}
        self.add_installed_resource("Deployment", {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {**meta, "generation": 1, "uid": UID},
            "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "kaname", "env": [
                {"name": "KANAME_CONFIG_PATH", "value": "/etc/kaname/config.yaml"},
                {"name": "KANAME_INTERACTIVE_CLIENT_AUDIENCE", "value": primary_audience},
                {"name": "KANAME_BOOTSTRAP_TOKEN_AUDIENCE", "value": bootstrap},
            ], "volumeMounts": [{"name": "config", "mountPath": "/etc/kaname", "readOnly": True}]}],
                "volumes": [{"name": "config", "configMap": {"name": "kaname-config"}}],
            }}}, "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1},
        }, "kaname")
        self.add_installed_resource("ConfigMap", {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {**meta, "name": "kaname-config"},
            "data": {"config.yaml": yaml.safe_dump({"authn": {"interactive-client": {"allowed-audiences": [primary_audience, vault_audience, issuer]}}})},
        }, "kaname")

    def enable_cold_controller_fixture(self, values):
        import controller_issued as issued

        image = "fixture.test/iori-controller@sha256:" + "3" * 64
        account_id, controller_id = "acc0123456789abcdefg", "sva0123456789abcdefg"
        issued.public_map(self.server.documents, "prt-kaname", "kaname-server-public",
                          {"kaname-server.spki.sha256": issued.SERVER_SPKI})
        trust = self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/bao-certificates-trust"]
        trust["data"]["backend-servers.ca.crt"] = issued.SERVER_CA
        config = {"version": 1, "installationId": "iori-mvp", "coldStart": True, "pollInterval": "5s", "timeout": "3s",
                  "environments": [], "projectTemplates": [], "iori": {
            "accountId": account_id, "controllerId": controller_id, "privateAudience": issued.IORI_ORIGIN,
            "connection": issued.peer(issued.IORI_ORIGIN, "spiffe://iori-kind.local/owners/iori-api", "controller"),
            "federatedCredential": issued.federation(),
        }}
        values["assignmentController"] = {
            "enabled": True, "image": image, "sourceRevision": REVISION,
            "federationAPIServer": {"cidr": "10.96.0.1/32", "port": 443},
            "materialFiles": {"config.json": json.dumps(config)}, "egressPeers": issued.ISSUED_EGRESS,
        }

    def test_proxy_render_consumes_the_exact_wal_record_and_separates_mounts(self):
        values, policy, _, intake = self.install_wal_fixture()
        release = self.render(values)
        self.assertEqual([name for kind, name in release if kind == "Deployment"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in release} & {"ServiceAccount", "Job", "Pod", "CronJob"})
        pod = release["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-proxy")
        owner, _ = self.assert_local_wal_containers(pod, "iori-proxy", values["walOwner"]["image"])
        self.assertFalse(pod.get("initContainers"))
        self.assertEqual(owner["image"], IMAGE)
        self.assertEqual(pod["nodeSelector"]["kubernetes.io/hostname"], "iori-control-plane")
        volumes = {item["name"]: item for item in pod["volumes"]}
        genesis_sources = volumes["genesis-material"]["projected"]["sources"]
        reader_sources = volumes["wal-observer"]["projected"]["sources"]
        listener_sources = volumes["postgres-wal"]["projected"]["sources"]
        consumer = "tls-iori-wal-genesis-to-postgres-client"
        self.assertIn(consumer, [item["secret"]["name"] for item in genesis_sources if "secret" in item])
        self.assertNotIn(consumer, [item["secret"]["name"] for item in reader_sources if "secret" in item])
        for sources in (genesis_sources, reader_sources):
            self.assertEqual([source["serviceAccountToken"] for source in sources if "serviceAccountToken" in source],
                             [{"expirationSeconds": 600, "path": "token"}])
            self.assertFalse({"tls.key", "tls.crt"} & self.projected_files(sources).keys())
        self.assertFalse(any("serviceAccountToken" in source for source in listener_sources))
        self.assertEqual(set(self.projected_files(listener_sources)), {"config.json", "tls.crt", "tls.key", "client-ca.crt"})
        service = release["Service", "iori-wal-owner"]["spec"]
        self.assertEqual(service["ports"][0]["targetPort"], "postgres-wal")
        self.assertIn({"name": "postgres-wal", "containerPort": 10443, "protocol": "TCP"}, owner["ports"])
        self.assertEqual(owner["readinessProbe"]["tcpSocket"]["port"], "postgres-wal")
        self.assertEqual(release["RoleBinding", "iori-wal-owner"]["subjects"][0]["name"], "iori-proxy")
        bad = deepcopy(policy["spec"])
        policy["spec"]["validations"][0]["expression"] = "true"
        self.render(values, expected="exact Kind WAL publication admission policy")
        policy["spec"] = bad
        original = intake["data"]["intake.json"]
        intake["data"]["intake.json"] = original.replace("iori-proxy", "iori-wal-owner")
        self.render(values, expected="exact prepared Kind database")

    def test_standalone_wal_projects_issued_tls_and_public_configuration(self):
        name = "iori-wal-owner"
        fixture_values, _, _, _ = self.install_wal_fixture(owner=name)
        values = {key: fixture_values[key] for key in ("walOwner", "walAdmission", "postgresql")}
        self.server.requests = []
        docs = self.render(values, release=name)
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])

        pod = docs["Deployment", name]["spec"]["template"]["spec"]
        self.assert_local_wal_containers(pod, name, values["walOwner"]["image"])
        self.assertEqual(pod["serviceAccountName"], name)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod.get("initContainers"))
        volumes = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"] if "projected" in volume}
        def refs(volume, kind):
            return {source[kind]["name"]: source[kind]["items"] for source in volumes[volume] if kind in source}

        listener = refs("material", "secret")
        reader = refs("wal-observer", "secret")
        genesis = refs("genesis-material", "secret")
        self.assertEqual(listener, {"tls-iori-proxy-server": [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ]})
        self.assertNotIn("tls-iori-proxy-server", genesis)
        self.assertNotIn("tls-iori-proxy-server", reader)
        self.assertNotIn("tls-iori-wal-genesis-to-postgres-client", reader)
        self.assertIn("tls-iori-wal-genesis-to-postgres-client", genesis)
        config = refs("material", "configMap")
        self.assertEqual(config["trust-proxy-client"], [{"key": "ca.crt", "path": "client-ca.crt"}])
        material, = [name for name in config if name.startswith("iori-wal-owner-config-")]
        self.assertEqual(config[material], [{"key": "config.json", "path": "config.json"}])
        self.assertEqual(refs("genesis-material", "configMap")[material], [{"key": "genesis.json", "path": "config.json"}])
        self.assertTrue(docs["ConfigMap", material]["immutable"])
        self.assertEqual(set(docs["ConfigMap", material]["data"]), {"config.json", "genesis.json"})
        owner_config = json.loads(docs["ConfigMap", material]["data"]["config.json"])
        self.assertEqual(owner_config["callerUri"], values["walOwner"]["callerUri"])
        self.assertEqual(set(owner_config), {"version", "installationId", "profile", "callerUri", "timeout", "listen",
                                             "allowedCallers", "localController"})
        self.assertIs(owner_config["localController"], True)
        observer_ref, = [config_map for config_map in refs("wal-observer", "configMap")
                         if config_map.startswith("iori-wal-observer-config-")]
        observer_material = docs["ConfigMap", observer_ref]
        self.assertTrue(observer_material["immutable"])
        self.assertEqual(set(observer_material["data"]), {"observer.json"})
        observer = json.loads(observer_material["data"]["observer.json"])
        self.assertEqual(set(observer), {"version", "installationId", "profile", "timeout", "kubernetes", "postgres"})
        self.assertEqual(observer["kubernetes"]["tokenFile"], "/var/run/iori/wal-owner/token")
        primary_claim_uid = "50000000-1234-4234-8234-000000000000"
        standby_claim_uid = "60000000-1234-4234-8234-000000000000"
        volume_names = [f"pvc-{primary_claim_uid}", f"pvc-{standby_claim_uid}"]
        self.assertEqual(observer["postgres"]["kindPlacement"], {
            "nodeName": WAL_NODE, "nodeUid": WAL_NODE_UID,
            "primary": {"claimUid": primary_claim_uid, "volumeName": volume_names[0],
                        "volumeUid": "70000000-1234-4234-8234-000000000000"},
            "standby": {"claimUid": standby_claim_uid, "volumeName": volume_names[1],
                        "volumeUid": "80000000-1234-4234-8234-000000000000"},
        })
        self.assertEqual(docs["ClusterRole", name]["rules"], [
            {"apiGroups": [""], "resources": ["nodes"], "resourceNames": [WAL_NODE], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["persistentvolumes"], "resourceNames": volume_names, "verbs": ["get"]},
        ])
        claim_collection = f"/api/v1/namespaces/{NAMESPACE}/persistentvolumeclaims"
        self.assertEqual({path for path in self.server.requests
                          if path.startswith(("/api/v1/nodes", "/api/v1/persistentvolumes", claim_collection))}, {
            f"/api/v1/nodes/{WAL_NODE}", *(f"/api/v1/persistentvolumes/{volume}" for volume in volume_names),
            f"{claim_collection}/iori-postgres-1", f"{claim_collection}/iori-postgres-2",
        })

        for field, supplied in (("materialFiles", {"tls.key": "fixture-private-input"}),
                                ("materialBinaryFiles", {"tls.key": "Zml4dHVyZQ=="}), ("materialFiles", [])):
            with self.subTest(field=field, value_type=type(supplied)):
                invalid = deepcopy(values)
                invalid["walOwner"][field] = supplied
                self.render(invalid, release=name, expected=f"walOwner.{field} rejects inline material")

        self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/bao-certificates-trust"]["immutable"] = False
        self.render(values, release=name, expected="requires immutable prt-iori/bao-certificates-trust")

    def test_kind_wal_owner_requires_exact_live_placement(self):
        release = "iori-wal-owner"
        fixture_values, _, _, _ = self.install_wal_fixture(owner=release)
        values = {key: fixture_values[key] for key in ("walOwner", "walAdmission", "postgresql")}
        core = f"/api/v1/namespaces/{NAMESPACE}"
        node = f"/api/v1/nodes/{WAL_NODE}"
        pod = f"{core}/pods/iori-postgres-2"
        claim = f"{core}/persistentvolumeclaims/iori-postgres-2"
        volume = "/api/v1/persistentvolumes/pvc-60000000-1234-4234-8234-000000000000"
        deleted = "2026-01-02T03:04:05Z"
        for case, path, field, replacement, expected in (
            ("missing node", node, (), None, "requires its live Node"),
            ("wrong node name", node, ("metadata", "name"), "other-control-plane", "requires its live Node"),
            ("malformed node UID", node, ("metadata", "uid"), "invalid", "requires its live Node"),
            ("deleting node", node, ("metadata", "deletionTimestamp"), deleted, "requires its live Node"),
            ("foreign node provider", node, ("spec", "providerID"), "other://iori", "ready Kind control-plane Node"),
            ("different pod node", pod, ("spec", "nodeName"), "other-control-plane", "same Kind node"),
            ("wrong pod claim", pod, ("spec", "volumes"), [], "requires its exact pgdata claim"),
            ("missing claim", claim, (), None, "requires its live PersistentVolumeClaim"),
            ("deleting claim", claim, ("metadata", "deletionTimestamp"), deleted, "requires its live PersistentVolumeClaim"),
            ("unbound claim", claim, ("status", "phase"), "Pending", "requires its own bound claim"),
            ("arbitrary volume name", claim, ("spec", "volumeName"), "other-volume", "requires its own bound claim"),
            ("missing volume", volume, (), None, "requires its live PersistentVolume"),
            ("deleting volume", volume, ("metadata", "deletionTimestamp"), deleted, "requires its live PersistentVolume"),
            ("foreign claim reference", volume, ("spec", "claimRef", "namespace"), "other",
             "requires the exact bound Kind volume and claim reference"),
            ("stale claim UID", volume, ("spec", "claimRef", "uid"), UID,
             "requires the exact bound Kind volume and claim reference"),
            ("wrong affinity", volume, ("spec", "nodeAffinity"), {},
             "requires the exact bound Kind volume and claim reference"),
            ("reused volume UID", volume, ("metadata", "uid"), "70000000-1234-4234-8234-000000000000",
             "requires distinct Kubernetes identities"),
        ):
            with self.subTest(case=case):
                original = self.server.documents.pop(path)
                try:
                    if field:
                        self.server.documents[path] = changed = deepcopy(original)
                        for key in field[:-1]:
                            changed = changed[key]
                        changed[field[-1]] = replacement
                    self.render(values, release=release, expected=expected)
                finally:
                    self.server.documents[path] = original

        self.render(values, release=release, upgrade=True, expected="install the Kind WAL owner")

    def enable_fence_profile(self, values):
        from bao_materials import PUBLIC_PINS

        public = values.get("api", {}).get("baoCertificates", {}).get("enabled")
        pin = self.server.documents[PUBLIC_PINS]["data"]["iori-proxy-internal-client.spki.sha256"] if public else "8" * 64
        values["walOwner"].setdefault("allowedCallers", {})["proxy"] = {
            "uri": PROXY_INTERNAL_URI if public else "spiffe://fixture.test/ns/prt-iori/sa/iori-proxy-internal",
            "spkiSha256": pin,
        }
        values["proxy"]["fence"] = {
            "enabled": True, "sourceRevision": REVISION, "targetId": "workloads", "controllerId": "installation-controller",
            "clusterId": "kind-cluster", "systemAccountId": "acc00000000000000001",
            "readers": ({"api": API_TO_PROXY_URI, "proxy": PROXY_INTERNAL_URI}
                        if public else {"api": "spiffe://fixture.test/api"}),
            "kubernetes": {"apiServerIP": "10.96.0.1", "apiServerEndpoints": [{"ip": "172.18.0.2", "port": 6443}]},
            "walPeerUri": PROXY_SERVER_URI if public else "spiffe://fixture.test/wal-owner",
            "materialFiles": {key: f"fence {key}" for key in (
                "tls.crt", "tls.key", "client-ca.crt", "wal-client.crt", "wal-client.key", "wal-ca.crt",
            )} if not public else {},
        }

    def enable_native_acl_profile(self, values):
        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["runtimeBindingAuthority"] = deepcopy(config["candidateAuthority"])
        config["nativeWorkloads"] = {
            "subjectTokenAudience": "urn:iori:pod",
            "render": {"readOnlyRootFilesystem": True},
        }
        reconcile["configurationJSON"] = json.dumps(config)
        reconcile["additionalEgressPeers"] = []

    def test_proxy_fence_profile_uses_only_installed_read_authority(self):
        values, _, _, _ = self.install_wal_fixture(workload_contracts=True)
        self.enable_fence_profile(values)
        values["registryOwner"] = {"enabled": False}
        docs = self.render(values)
        name = "iori-workload-fence-readback"
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in docs} & {"Pod", "Job", "CronJob", "HTTPRoute"})
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        container, _ = self.assert_local_wal_containers(spec, "iori-proxy", values["walOwner"]["image"])
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        self.assertEqual(spec["serviceAccountName"], "iori-proxy")
        self.assertFalse(spec["automountServiceAccountToken"])
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]
        mount = "/var/run/iori/workload-fence-readback"
        self.assertEqual(json.loads(proxy_config["data"]["config.json"])["listeners"], [
            {"name": "kubernetes", "mode": "kubernetes", "configFile": f"{mount}/config.json"},
            {"name": "postgres-wal", "mode": "postgres-wal", "configFile": "/var/run/iori/wal-owner/config.json"},
        ])
        self.assertIn({"name": "workload-fence", "containerPort": 14443, "protocol": "TCP"}, container["ports"])
        service = docs["Service", name]["spec"]
        self.assertEqual(service["type"], "ClusterIP")
        self.assertEqual(service["ports"], [{"name": "https", "port": 443, "targetPort": "workload-fence", "protocol": "TCP"}])
        fence_sources = volumes["kubernetes"]["projected"]["sources"]
        self.assert_no_kubernetes_credentials(fence_sources)
        material, *database = fence_sources
        self.assert_postgres_projection(database, "fence", "iori_workload_fence_reader", "fence.dsn", mount)
        material = docs["Secret", material["secret"]["name"]]
        self.assertTrue(material["immutable"])
        cfg = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(cfg, {
            "version": 1, "installationId": "iori-mvp", "targetId": "workloads", "timeout": "3s",
            "controllerObservations": {"localController": True, "nodeName": WAL_NODE},
            "listener": {"listen": {"address": ":14443", "certificateFile": f"{mount}/tls.crt", "keyFile": f"{mount}/tls.key",
                                    "clientCAFile": f"{mount}/client-ca.crt"}},
            "fence": {"controllerId": "installation-controller", "install": {
                "clusterId": "kind-cluster", "systemAccountId": "acc00000000000000001",
                "readerUris": ["spiffe://fixture.test/api"],
            }, "database": {"dsnFile": f"{mount}/fence.dsn", "caFile": f"{mount}/postgres-ca.crt"},
                "wal": {"owner": {"origin": "https://iori-wal-owner.prt-iori.svc.cluster.local:443",
                                  "peerUri": "spiffe://fixture.test/wal-owner", "tls": {
                                      "certificateFile": f"{mount}/wal-client.crt", "keyFile": f"{mount}/wal-client.key",
                                      "caFile": f"{mount}/wal-ca.crt",
                                  }}, "profile": "kind-single-node", "timeout": "3s"}},
        })
        self.assertEqual(docs["ClusterRole", name]["rules"], [
            {"apiGroups": [""], "resources": ["namespaces", "serviceaccounts"], "verbs": ["get"]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"]},
        ])
        self.assertEqual(docs["ClusterRoleBinding", name]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-proxy", "namespace": NAMESPACE},
        ])
        self.assert_local_workload_profile(docs, values)
        obsolete = deepcopy(values)
        obsolete["proxy"]["fence"]["readers"]["aclController"] = "spiffe://fixture.test/acl-controller"
        self.render(obsolete, expected="proxy.fence.readers permits only proxy or api")
        for field, value in (("apiServerIP", "10.96.0.2"), ("apiServerPort", 6443)):
            with self.subTest(field=field):
                foreign_api = deepcopy(values)
                foreign_api["proxy"]["fence"]["kubernetes"][field] = value
                self.render(foreign_api, expected="proxy.fence Kubernetes API origin must match the local WAL controller genesis origin")
        with_route = deepcopy(values)
        with_route["routeReference"]["enabled"] = True
        with_route["registryOwner"]["enabled"] = False
        combined = self.render(with_route)
        self.assertIn(("Deployment", "iori-route-reference"), combined)
        combined_pod = combined["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        combined_sources = {v["name"]: v["projected"]["sources"] for v in combined_pod["volumes"] if "projected" in v}
        self.assert_no_kubernetes_credentials(combined_sources["kubernetes"])
        self.assertNotIn("route-reference", combined_sources)
        egress = combined["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertFalse(any(peer.get("ipBlock", {}).get("cidr") == "172.19.0.2/32"
                             for rule in egress for peer in rule["to"]))
        self.assert_local_workload_profile(combined, with_route)
        with_route["routeReference"]["sourceRevision"] = "e" * 40
        self.render(with_route, expected="same pinned adapter image and source revision")
        net = docs["NetworkPolicy", "iori-proxy"]["spec"]
        sources = [rule["from"] for rule in net["ingress"] if rule["ports"] == [{"port": "workload-fence", "protocol": "TCP"}]]
        self.assertEqual(sources, [[
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}}},
        ]])
        peer = {"podSelector": {"matchLabels": service["selector"]}}
        self.assertIn({"to": [peer], "ports": [{"protocol": "TCP", "port": 10443}]}, net["egress"])
        wal_ingress, = [rule for rule in net["ingress"] if rule["ports"] == [{"port": "postgres-wal", "protocol": "TCP"}]]
        self.assertEqual(wal_ingress["from"], [
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}}},
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy"}}},
        ])
        wal_material = volumes["postgres-wal"]["projected"]["sources"][0]["configMap"]["name"]
        wal_config = json.loads(docs["ConfigMap", wal_material]["data"]["config.json"])
        self.assertEqual(wal_config["allowedCallers"], values["walOwner"]["allowedCallers"])
        for address, port in (("10.96.0.1/32", 443), ("172.18.0.2/32", 6443)):
            self.assertIn({"to": [{"ipBlock": {"cidr": address}}], "ports": [{"protocol": "TCP", "port": port}]}, net["egress"])
        self.assertIn({"to": [{"podSelector": {"matchLabels": {"cnpg.io/cluster": "iori-postgres"}}}],
                       "ports": [{"protocol": "TCP", "port": 5432}]}, net["egress"])
        for key, value, error in (
            ("readers", {}, "one or more exact reader roles"),
            ("readers", {"other": "spiffe://fixture.test/api"}, "proxy.fence.readers permits only"),
            ("readers", {"api": "spiffe://fixture.test/*"}, "distinct canonical SPIFFE URI"),
            ("systemAccountId", "installation-account", "installation controller's exact Account namespace"),
            ("sourceRevision", "e" * 40, "same pinned adapter image and source revision"),
        ):
            with self.subTest(key=key, value=value):
                bad = deepcopy(values)
                bad["proxy"]["fence"][key] = value
                self.render(bad, expected=error)
        self.render({"proxy": {"fence": {"enabled": True}}}, server=False, expected="proxy.fence requires proxy.enabled")
        bad = deepcopy(values)
        bad["walOwner"]["allowedCallers"].clear()
        self.render(bad, expected="requires the local WAL owner and the pinned internal proxy caller")
        connections = self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/{ADAPTER_CONNECTIONS}"]
        dsn = connections["data"]["fence.dsn"]
        connections["data"]["fence.dsn"] = dsn.replace("iori_workload_fence_reader", "iori_workload_fence")
        self.render(values, expected=f"requires the installed immutable mTLS connection {ADAPTER_CONNECTIONS}/fence.dsn")
        connections["data"]["fence.dsn"] = dsn
        cluster = self.server.documents[f"/apis/postgresql.cnpg.io/v1/namespaces/{NAMESPACE}/clusters/iori-postgres"]
        reader = next(role for role in cluster["spec"]["managed"]["roles"] if role["name"] == "iori_workload_fence_reader")
        reader["inRoles"] = ["iori_workload_fence_runtime"]
        self.render(values, expected="expected the installed certificate-only CNPG role and grants for iori_workload_fence_reader")

    def enable_workload_guard(self, values):
        self.enable_fence_profile(values)
        self.enable_cold_controller_fixture(values)
        api_config = json.loads(values["api"]["materialFiles"]["config.json"])
        self.enable_native_acl_profile(values)
        fence = values["proxy"]["fence"]
        fence["clusterId"] = api_config["runtime"]["workloadEnrollment"]["clusterId"]
        api_config["vaultProjectionAuthority"] = {
            "aclFederation": {"accountId": ACL_ACCOUNT, "clientId": ACL_CLIENT_ID, "serviceAccountId": ACL_ACCOUNT_ID,
                              "audience": ACL_API},
            "callerUris": [ACL_TO_API_URI, PROXY_TO_API_URI],
            "nativeWorkloads": {
                "callerUri": ACL_TO_API_URI, "proofCallerUri": PROXY_TO_API_URI, "controllerSubjectId": "sva00000000000000001",
                "componentId": "app", "profileId": "protected", "profileDigest": "sha256:" + "8" * 64,
                "fence": {"peerUri": PROXY_SERVER_URI},
            },
        }
        values["api"]["materialFiles"]["config.json"] = json.dumps(api_config)
        proof_options = values["vaultProjection"]["proof"]
        proof_config = json.loads(proof_options["configurationJSON"])
        reconcile_options = values["vaultProjection"]["reconcile"]
        reconcile_config = json.loads(reconcile_options["configurationJSON"])
        proof_config["runtimeBindingAuthority"] = deepcopy(proof_config["candidateAuthority"])
        proof_config["nativeWorkloads"] = {**reconcile_config["nativeWorkloads"], "fence": {"peerUri": PROXY_SERVER_URI}}
        proof_config["proof"]["planPolicyCallerUri"] = CONTROLLER_TO_PROXY_URI
        proof_options["configurationJSON"] = json.dumps(proof_config)
        proof_options["additionalEgressPeers"] = deepcopy(reconcile_options["additionalEgressPeers"])
        from bao_materials import PUBLIC_PINS
        pins = self.server.documents[PUBLIC_PINS]["data"]
        values["walOwner"]["allowedCallers"]["assignmentController"] = {
            "uri": CONTROLLER_TO_PROXY_URI,
            "spkiSha256": pins["iori-controller-to-proxy-client.spki.sha256"],
        }
        config = yaml.safe_load((CHART / "files/kind/workload-guard.yaml").read_text())
        config["nativeObservation"]["render"].pop("carrierImage")
        config["nativeObservation"]["witnessPublicKey"] = pins["workload-owner.ed25519"]
        config["proof"]["key"]["publicKey"] = pins["delivery-proof.ed25519"]
        config["proof"]["profileDigest"] = "sha256:" + "8" * 64
        config["vault"]["openBao"]["revisionDigest"] = self.server.documents[JWT_BOOTSTRAP_PATH]["metadata"]["annotations"][
            "iori.pro-robotech.io/workload-jwt-revision-digest"]
        values["proxy"]["workloadGuard"] = {
            "enabled": True, "configurationJSON": json.dumps(config), "materialFiles": {},
            "planPolicyCallerUri": PROXY_INTERNAL_URI,
            "targetCallerUri": PROXY_TO_API_URI,
        }
        return config

    def test_native_workload_guard_uses_the_proxy_and_dedicated_ledger(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        original = self.enable_workload_guard(values)
        original["nativeObservation"]["fence"]["origin"] = "https://iori-workload-fence-readback.prt-iori.svc.cluster.local:443"
        original["nativeObservation"]["projection"]["origin"] = "https://iori-vault-projection-proof.prt-iori.svc.cluster.local"
        values["proxy"]["workloadGuard"]["configurationJSON"] = json.dumps(original)
        docs = self.render(values, release="iori")
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assert_local_wal_containers(proxy, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        self.assertNotIn(("Deployment", "iori-vault-workload-route"), docs)
        self.assertNotIn(("Job", "iori-vault-workload-route"), docs)
        self.assertEqual(proxy["serviceAccountName"], "iori-proxy")
        self.assertFalse(proxy["automountServiceAccountToken"])
        guard = next(volume["projected"]["sources"] for volume in proxy["volumes"] if volume["name"] == "openbao-workload")
        material, *database_and_tls, zot_token = guard
        files = docs["ConfigMap", material["configMap"]["name"]]["data"]
        projected = self.projected_files(database_and_tls)
        self.assert_tls_aliases(projected, "tls-iori-proxy-server", "tls")
        self.assert_tls_aliases(projected, "tls-iori-proxy-internal-client", "guard-to-fence", "guard-to-policy", "guard-to-wal")
        self.assert_tls_aliases(projected, "tls-iori-proxy-to-api-client", "guard-to-target")
        self.assert_tls_aliases(projected, "tls-iori-proxy-to-kaname-client", "proxy-to-kaname")
        self.assert_tls_aliases(projected, PROXY_POSTGRES_CERTIFICATE, "postgres-client", "witness-postgres")
        mount = "/var/run/iori/vault-workload-route"
        self.assert_installed_postgres(files, database_and_tls, "vault-workload-guard", "attempt.dsn", mount)
        self.assert_installed_postgres(files, database_and_tls, "workload-fence-reader", "witness.dsn",
                                       mount, leaf="witness-postgres")
        self.assertEqual(zot_token, ZOT_TOKEN)
        self.assert_no_kubernetes_credentials(guard)
        self.assert_local_workload_profile(docs, values, guard=True)
        config = json.loads(files["config.json"])
        self.assertEqual(config["listen"]["address"], ":15443")
        self.assertNotEqual(config["proof"]["profileDigest"], config["vault"]["profileDigest"])
        self.assertEqual(config["proof"]["profileDigest"], original["proof"]["profileDigest"])
        self.assertEqual(config["proof"]["clusterId"], values["proxy"]["fence"]["clusterId"])
        self.assertTrue(config["database"]["dsnFile"].endswith("/attempt.dsn"))
        self.assertTrue(config["nativeObservation"]["planDatabase"]["dsnFile"].endswith("/witness.dsn"))
        self.assertNotIn("kubernetes", config["nativeObservation"])
        self.assertEqual(config["nativeObservation"]["workloadFenceConfigFile"],
                         "/var/run/iori/workload-fence-readback/config.json")
        self.assertEqual(config["nativeObservation"]["target"]["origin"],
                         "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertEqual(config["nativeObservation"]["fence"]["origin"],
                         "https://iori-workload-fence-readback.prt-iori.svc.cluster.local")
        self.assertEqual(config["nativeObservation"]["projection"]["origin"],
                         "https://iori-vault-projection-proof.prt-iori.svc.cluster.local")
        selector = docs["Service", "iori-vault-workload-route"]["spec"]["selector"]
        guard_ports = [{"protocol": "TCP", "port": "workload-guard"}]
        guard_ingress = [rule for rule in docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
                         if rule["ports"] == guard_ports]
        self.assertEqual(guard_ingress, [{"from": [{"podSelector": {"matchLabels": selector}}], "ports": guard_ports}])
        rules = docs["ClusterRole", "iori-workload-fence-readback"]["rules"]
        self.assertEqual(rules, [
            {"apiGroups": [""], "resources": ["namespaces", "serviceaccounts", "pods", "configmaps"], "verbs": ["get"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": ["get"]},
        ])
        self.assertIn(selector, json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])["clients"])
        readers = values["proxy"]["workloadGuard"]
        volumes_by_name = {volume["name"]: volume for volume in proxy["volumes"]}
        proof_map = volumes_by_name["vault-projection-proof"]["projected"]["sources"][0]["configMap"]["name"]
        proof = json.loads(docs["ConfigMap", proof_map]["data"]["config.json"])["proof"]
        self.assertEqual(proof["planPolicyCallerUri"], CONTROLLER_TO_PROXY_URI)
        self.assertEqual(proof["runtimePlanPolicyCallerUri"], readers["planPolicyCallerUri"])
        self.assertEqual(proof["callers"], [API_TO_PROXY_URI, PROXY_INTERNAL_URI])
        proof_ingress = next(rule for rule in docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
                             if rule["ports"] == [{"protocol": "TCP", "port": "vault-proof"}])
        self.assertIn({"podSelector": {"matchLabels": selector}}, proof_ingress["from"])
        api = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        authority = api["vaultProjectionAuthority"]
        self.assertNotIn("runtimeCallerUri", authority["nativeWorkloads"])
        self.assertEqual(authority["nativeWorkloads"]["proofCallerUri"], readers["targetCallerUri"])
        self.assertEqual(authority["callerUris"], [ACL_TO_API_URI, PROXY_TO_API_URI])
        projection_ingress = next(rule for rule in docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
                                  if rule["ports"] == [{"protocol": "TCP", "port": 11443}])
        self.assertIn({"podSelector": {"matchLabels": selector}}, projection_ingress["from"])
        wal_map = volumes_by_name["postgres-wal"]["projected"]["sources"][0]["configMap"]["name"]
        wal = json.loads(docs["ConfigMap", wal_map]["data"]["config.json"])
        self.assertEqual(wal["callerUri"], API_TO_PROXY_URI)
        self.assertEqual(set(wal["allowedCallers"]), {"assignmentController", "proxy"})
        self.assertEqual(wal["allowedCallers"], values["walOwner"]["allowedCallers"])

        separate_target = "spiffe://fixture.test/workload-guard-target"
        readers["targetCallerUri"] = separate_target
        docs = self.render(values, release="iori")
        api = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        native = api["vaultProjectionAuthority"]["nativeWorkloads"]
        self.assertEqual(native["runtimeCallerUri"], separate_target)
        self.assertEqual(native["proofCallerUri"], PROXY_TO_API_URI)

    def test_platform_zot_reader_projects_the_named_bundle(self):
        chart = Path(self.work.name) / "zot-trust-projection"
        chart.mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: zot-trust-projection\nversion: 0.1.0\n")
        templates = chart / "templates"
        templates.mkdir()
        for name in ("_private-adapter.tpl", "_ca-projections.tpl", "_bao-api-materials.tpl", "wal/_genesis.tpl"):
            (templates / Path(name).name).write_text((CHART / "templates" / name).read_text())
        (templates / "zot.yaml").write_text('''
{{- define "iori.trust.pem" -}}
{{- if ne . "zot-server.ca.crt" -}}
  {{- fail "expected the Zot server CA inventory key" -}}
{{- end -}}
{{- toString . -}}
{{- end -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: zot-reader
data:
  profile.json: {{ include "iori.nativeZotRegistry" (dict "root" . "mount" "/run/registry" "namespace" "prt-iori") | quote }}
''')
        values = {
            "kindApplication": {"enabled": True, "unifiedInstallation": True},
        }
        del self.server.documents[ZOT_CA_PATH]
        docs = self.render(values, release="iori", chart=chart)
        data = docs["ConfigMap", "zot-reader"]["data"]
        self.assertNotIn("-----BEGIN CERTIFICATE-----", data["profile.json"])
        self.assertEqual(json.loads(data["profile.json"]), {
            "config": {"origin": ZOT_ORIGIN, "caFile": "/run/registry/zot-ca.crt",
                       "bearerTokenFile": "/run/registry/zot-registry-token"},
            "files": {},
            "projectedSources": [
                {"configMap": {"name": "trust-zot-server", "items": [{"key": "ca.crt", "path": "zot-ca.crt"}]}},
                ZOT_TOKEN,
            ],
        })
        self.assertNotIn(ZOT_CA_PATH, self.server.requests)

    def test_native_workload_profiles_project_distinct_zot_token_paths(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        guard = self.enable_workload_guard(values)
        guard_values = values["proxy"]["workloadGuard"]
        docs = self.render(values, release="iori")
        for deployment, account, volume, mount, field in (
            ("iori-proxy", "iori-proxy", "registry", "/var/run/iori/registry-owner", "upstream"),
            ("iori-proxy", "iori-proxy", "openbao-workload", "/var/run/iori/vault-workload-route", "nativeObservation"),
            ("iori-proxy", "iori-proxy", "vault-projection-proof", "/run/iori/vault-projection-proof", "nativeWorkloads"),
            ("iori-acl-controller", "iori-vault-projection-reconcile", "material",
             "/run/iori/vault-projection-reconcile", "nativeWorkloads"),
        ):
            with self.subTest(volume=volume):
                pod = docs["Deployment", deployment]["spec"]["template"]["spec"]
                self.assertEqual(pod["serviceAccountName"], account)
                self.assertFalse(pod["automountServiceAccountToken"])
                sources = next(item["projected"]["sources"] for item in pod["volumes"] if item["name"] == volume)
                material = docs["ConfigMap", sources[0]["configMap"]["name"]]["data"]
                config = json.loads(material["config.json"])[field]
                registry = config.get("registry", config)
                self.assertEqual(registry, {"origin": ZOT_ORIGIN, "caFile": f"{mount}/zot-ca.crt",
                                            "bearerTokenFile": f"{mount}/zot-registry-token"})
                self.assertEqual(material["zot-ca.crt"], self.server.documents[ZOT_CA_PATH]["data"]["ca.crt"])
                self.assertIn(ZOT_TOKEN, sources)
                self.assertNotIn("zot-registry-token", material)
                self.assertNotIn("zot-password", material)
                self.assertIn({"name": volume, "mountPath": mount, "readOnly": True}, pod["containers"][0]["volumeMounts"])
        peers = docs["NetworkPolicy", "iori-vault-projection-reconcile"]["spec"]["egress"]
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-zot"}},
                               "podSelector": {"matchLabels": {
                                   "app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot",
                               }}}], "ports": [{"port": 5000, "protocol": "TCP"}]}, peers)

        for filename in ("zot-password", "zot-registry-token"):
            guard_values["materialFiles"][filename] = "unexpected"
            self.render(values, release="iori", expected="nonempty text in simple non-reserved files")
            guard_values["materialFiles"].pop(filename)

        guard["nativeObservation"]["deliveryCaFile"] = "/var/run/iori/vault-workload-route/zot-registry-token"
        guard_values["configurationJSON"] = json.dumps(guard)
        self.render(values, release="iori", expected="deliveryCaFile must select a file in its dedicated proxy material volume")
        guard["nativeObservation"]["registry"] = {"origin": ZOT_ORIGIN, "username": "legacy", "passwordFile": "/old"}
        guard_values["configurationJSON"] = json.dumps(guard)
        self.render(values, release="iori", expected="Helm supplies nativeObservation.registry")

    def test_native_workload_guard_rejects_reader_identity_reuse(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        self.enable_workload_guard(values)
        same_plan = deepcopy(values)
        same_plan["proxy"]["workloadGuard"]["planPolicyCallerUri"] = CONTROLLER_TO_PROXY_URI
        self.render(same_plan, release="iori", expected="separate from existing Vault proof callers")
        values["proxy"]["workloadGuard"]["targetCallerUri"] = ACL_TO_API_URI
        self.render(values, release="iori", expected="separate from existing API projection callers")

    def enable_workload_delivery(self, values):
        config = yaml.safe_load((CHART / "files/kind/workload-delivery.yaml").read_text())
        values["proxy"]["workloadDelivery"] = {"enabled": True, "configurationJSON": json.dumps(config)}
        return config

    def test_native_workload_delivery_and_guard_share_the_existing_proxy(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        self.enable_workload_guard(values)
        runtime_class = yaml.safe_load(KIND.read_text())["nativeWorkloadRuntimeClass"]
        values["nativeWorkloadRuntimeClass"] = runtime_class
        guard_only = self.render(values, release="iori")
        guard_only_profile = self.assert_local_workload_profile(guard_only, values, guard=True)
        self.enable_workload_delivery(values)
        docs = self.render(values, release="iori")
        self.assertEqual([doc for (kind, _), doc in docs.items() if kind == "RuntimeClass"], [{
            "apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
            "metadata": {"name": runtime_class["name"]}, "handler": runtime_class["handler"],
        }])
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assert_local_wal_containers(pod, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        self.assertNotIn(("Deployment", "iori-workload-delivery-owner"), docs)
        self.assertNotIn(("Job", "iori-workload-delivery-owner"), docs)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        config_name = volumes["proxy-config"]["configMap"]["name"]
        config = json.loads(docs["ConfigMap", config_name]["data"]["config.json"])
        self.assertEqual({listener["mode"] for listener in config["listeners"]}, {
            "registry", "openbao-user", "vault-projection-proof", "kubernetes",
            "openbao-workload", "workload-delivery", "postgres-wal",
        })

        def material(mode):
            name = volumes[mode]["projected"]["sources"][0]["configMap"]["name"]
            return docs["ConfigMap", name]["data"]

        delivery_files = material("workload-delivery")
        guard_files = material("openbao-workload")
        delivery = json.loads(delivery_files["config.json"])
        guard_config = json.loads(guard_files["config.json"])
        self.assertEqual(delivery["nativeObservation"], guard_config["nativeObservation"])
        expected_render = {"readOnlyRootFilesystem": True, "runtimeClassName": runtime_class["name"]}
        self.assertEqual(delivery["nativeObservation"]["render"], {**expected_render, "runAsGroup": 1000, "runAsUser": 1000})
        for mode in ("proof", "reconcile"):
            with self.subTest(mode=mode):
                prefix = f"iori-vault-projection-{mode}-material-"
                files, = [doc["data"] for (kind, name), doc in docs.items()
                          if kind == "ConfigMap" and name.startswith(prefix)]
                config = json.loads(files["config.json"])
                self.assertEqual(config["nativeWorkloads"]["render"], expected_render)
        self.assertEqual(delivery["nativeObservation"]["deliveryOrigin"],
                         "https://iori-workload-delivery-owner.prt-iori.svc.cluster.local")
        self.assertNotEqual(delivery["nativeObservation"]["vaultProfileDigest"], guard_config["vault"]["profileDigest"])
        route, = delivery["routes"]
        self.assertEqual(route["proofAudience"], guard_config["proof"]["audience"])
        self.assertEqual(route["proofAudience"], "https://iori-vault-workload-route.prt-iori.svc.cluster.local:443")
        self.assertEqual(route["guard"]["origin"], "https://iori-vault-workload-route.prt-iori.svc.cluster.local")
        self.assertEqual(delivery["observationVault"]["kvMount"], guard_config["vault"]["kvMount"])
        kube_issuer = "https://kubernetes.default.svc.cluster.local"
        self.assertEqual(delivery["tokenReview"], {"issuer": kube_issuer, "localController": True})
        self.assert_no_kubernetes_credentials(volumes["workload-delivery"]["projected"]["sources"])
        delivery_profile = self.assert_local_workload_profile(docs, values, guard=True, token_review={
            "issuer": kube_issuer, "subjectTokenAudience": "urn:iori:workload",
            "kanameIssuer": KANAME,
        })
        self.assertNotEqual(guard_only_profile, delivery_profile)
        self.assertEqual(delivery["listen"]["address"], ":16443")
        self.assertNotIn("proof.seed", delivery_files)
        self.assertNotIn("proof.seed", guard_files)
        self.assertIn({"secret": {"name": "tls-iori-proxy-delivery-signer", "items": [{"key": "tls.key", "path": "proof.seed"}]}},
                      volumes["workload-delivery"]["projected"]["sources"])
        self.assertFalse([item for item in volumes["openbao-workload"]["projected"]["sources"]
                          if item.get("secret", {}).get("name") == "tls-iori-proxy-delivery-signer"])
        for volume_name in ("registry", "openbao-user", "vault-projection-proof", "kubernetes",
                            "openbao-workload", "workload-delivery", "postgres-wal"):
            with self.subTest(volume=volume_name):
                projected = self.projected_files(volumes[volume_name]["projected"]["sources"])
                self.assert_tls_aliases(projected, "tls-iori-proxy-server", "tls")
        delivery_projection = self.projected_files(volumes["workload-delivery"]["projected"]["sources"])
        self.assert_tls_aliases(delivery_projection, "tls-iori-proxy-internal-client", "guard")
        self.assert_tls_aliases(delivery_projection, "tls-iori-proxy-to-kaname-client", "proxy-to-kaname")
        authority = "iori-workload-delivery-token-review"
        self.assertEqual(docs["ClusterRole", authority]["rules"], [
            {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]},
        ])
        self.assertEqual(docs["ClusterRoleBinding", authority]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-proxy", "namespace": NAMESPACE},
        ])
        selector = docs["Service", "iori-workload-delivery-owner"]["spec"]["selector"]
        ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        self.assertIn({"from": [{"podSelector": {"matchLabels": selector}}],
                       "ports": [{"protocol": "TCP", "port": "workload-guard"}]}, ingress)
        self.assertIn({"from": [{"namespaceSelector": {}, "podSelector": {"matchExpressions": [
                           {"key": "iori.pro-robotech.io/environment-id", "operator": "Exists"},
                       ]}}], "ports": [{"protocol": "TCP", "port": "workload-https"}]}, ingress)

        resource = deepcopy(docs["RuntimeClass", runtime_class["name"]])
        resource["metadata"]["annotations"] = {"meta.helm.sh/release-name": "another-release",
                                                 "meta.helm.sh/release-namespace": NAMESPACE}
        resource["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "Helm"}
        self.server.documents[f"/apis/node.k8s.io/v1/runtimeclasses/{runtime_class['name']}"] = resource
        self.render(values, release="iori", expected="invalid ownership metadata")

    def test_preparatory_and_split_releases_cannot_own_the_site_runtime_class(self):
        values = {
            "nativeWorkloadRuntimeClass": {"name": "iori-native-workload", "handler": "runc"},
            "walAdmission": {"enabled": False},
            "postgresql": {"enabled": False},
        }
        for release in ("iori-wal-record", "iori-postgres", "iori-controller", "iori-proxy"):
            with self.subTest(release=release):
                self.assertFalse(any(kind == "RuntimeClass" for kind, _ in self.render(values, release=release, server=False)))

    def test_native_workload_delivery_rejects_a_replaced_guard_identity(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        self.enable_workload_guard(values)
        config = self.enable_workload_delivery(values)
        wrong_issuer = deepcopy(config)
        wrong_issuer["tokenReview"]["issuer"] = "https://foreign-kubernetes.fixture.test"
        values["proxy"]["workloadDelivery"]["configurationJSON"] = json.dumps(wrong_issuer)
        self.render(values, release="iori", expected="issuer must match the controller Kubernetes federation issuer")
        config["signer"] = {"keyId": "different"}
        values["proxy"]["workloadDelivery"]["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="accepts only public installation, Kaname and TokenReview settings")

    def test_native_workload_guard_rejects_missing_dedicated_material(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=False)
        self.enable_workload_guard(values)
        self.render(values, release="iori", expected="dedicated attempt-ledger role")

    def test_native_workload_guard_rejects_material_from_another_listener(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        config = self.enable_workload_guard(values)
        config["nativeObservation"]["deliveryCaFile"] = "/var/run/iori/vault-route/tls.key"
        values["proxy"]["workloadGuard"]["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="deliveryCaFile must select a file in its dedicated proxy material volume")

    def test_proxy_fence_allows_api_and_proof_without_direct_acl_access(self):
        values = self.install_vault_fixture(workload_contracts=True)
        self.enable_fence_profile(values)
        docs = self.render(values, release="iori")
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assert_local_wal_containers(pod, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        volumes = {v["name"]: v for v in pod["volumes"]}
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"]
        self.assertEqual({item["mode"] for item in json.loads(proxy_config)["listeners"]}, {
            "registry", "openbao-user", "vault-projection-proof", "kubernetes", "postgres-wal",
        })
        selector = docs["Service", "iori-workload-fence-readback"]["spec"]["selector"]
        network = docs["NetworkPolicy", "iori-vault-projection-reconcile"]["spec"]
        allowed_ports = {port["port"] for rule in network["egress"] for port in rule.get("ports", [])}
        self.assertTrue({5432, 10443, 11443, 14443}.isdisjoint(allowed_ports))
        self.assertIn(11444, allowed_ports)
        database = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])
        self.assertIn(selector, database["clients"])

        network = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        fence, = [rule for rule in network if rule["ports"] == [{"port": "workload-fence", "protocol": "TCP"}]]
        proxy_peer = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy"}
        self.assertIn({"podSelector": {"matchLabels": proxy_peer}}, fence["from"])
        self.assertNotIn(("Deployment", "iori-workload-fence-readback"), docs)
        fence_map = volumes["kubernetes"]["projected"]["sources"][0]["configMap"]["name"]
        fence_config = json.loads(docs["ConfigMap", fence_map]["data"]["config.json"])
        self.assertCountEqual(fence_config["fence"]["install"]["readerUris"], [API_TO_PROXY_URI, PROXY_INTERNAL_URI])

        obsolete = deepcopy(values)
        obsolete["proxy"]["fence"]["readers"]["projectionProof"] = PROXY_INTERNAL_URI
        self.render(obsolete, release="iori", expected="proxy.fence.readers permits only")

        native = deepcopy(values)
        api = json.loads(native["api"]["materialFiles"]["config.json"])
        del api["vaultProjectionAuthority"]
        native["api"]["materialFiles"]["config.json"] = json.dumps(api)
        self.render(native, release="iori", expected="requires the API native workload profile")

        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["nativeWorkloads"]["fence"] = {"origin": "https://iori-workload-fence-readback.prt-iori.svc.cluster.local:443"}
        reconcile["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="vaultProjection.reconcile must match this installation")

    def test_one_iori_release_confines_closed_client_policy_to_the_wal_controller(self):
        from bao_materials import install_bao_adapter_materials
        from cold_install_values import runtime_values

        values, _, admission, intake = self.install_wal_fixture()
        values["registryOwner"]["enabled"] = False
        values["api"] = runtime_values()["api"]
        install_bao_adapter_materials(self, values)
        docs = self.render(values, release="iori")
        self.assertFalse(admission["spec"]["active"], "fixture must not publish a previous WAL receipt")
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertFalse(proxy.get("initContainers"))
        self.assertEqual([c["name"] for c in api["initContainers"]],
                         ["openbao-agent", "iori-migrate"])
        self.assertNotIn("--require-wal", api["initContainers"][1]["args"])
        self.assertNotIn("--authorize-clients", api["initContainers"][1]["args"])
        self.assert_local_wal_containers(proxy, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        self.assertNotIn("database-clients", {v["name"] for v in api["volumes"]})
        for container in api["containers"] + api["initContainers"]:
            self.assertNotIn("database-clients", [m["name"] for m in container["volumeMounts"]])
        sources = next(v for v in proxy["volumes"] if v["name"] == "database-clients")["projected"]["sources"]
        self.assertEqual([list(source)[0] for source in sources],
                         ["configMap", "configMap", "configMap", "serviceAccountToken"])
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        rule = docs["Role", "iori-postgres-clients-opener"]["rules"][0]
        self.assertEqual(rule, {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"],
                                "resourceNames": ["iori-postgres-clients"], "verbs": ["get", "update"]})
        for kind in ("Role", "RoleBinding"):
            self.assertNotIn((kind, "iori-postgres-clients-reader"), docs)
        binding = docs["ValidatingAdmissionPolicyBinding", "iori-kind-database-clients"]["spec"]
        self.assertEqual(binding["paramRef"], {"name": "iori-mvp", "namespace": NAMESPACE,
                                               "parameterNotFoundAction": "Deny"})
        policy = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        conditions = " ".join(item["expression"] for item in policy["validations"])
        self.assertIn(json.loads(intake["data"]["intake.json"])["identity"], conditions)
        self.assertIn("params.spec.generation == '1' && params.spec.active", conditions)
        self.assertIn("!has(oldObject.spec.ingress) || size(oldObject.spec.ingress) == 0", conditions)
        self.assertIn("object.spec.ingress[0].ports[0].port == 5432", conditions)

    def test_authorization_reuses_the_platform_identity_without_a_setup_pod(self):
        docs = self.render(self.install_vault_fixture(), release="iori")
        self.assertFalse([ref for ref in docs if ref[1].startswith("openbao-authorization-controller")])
        self.assertEqual(docs["RoleBinding", "openbao-platform-authorization"]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        self.assertNotIn(("ServiceAccount", "openbao-platform-controller"), docs)

    def test_one_iori_release_serves_vault_proof_after_genesis_and_keeps_acl_separate(self):
        values = self.install_vault_fixture()
        docs = self.render(values, release="iori")
        proof = "iori-vault-projection-proof"
        reconciler = "iori-vault-projection-reconcile"
        self.assertNotIn(("Deployment", proof), docs)
        self.assertNotIn(("ServiceAccount", proof), docs)
        self.assertNotIn(("NetworkPolicy", proof), docs)
        self.assertIn(("StatefulSet", "iori-gateway"), docs)
        self.assertEqual({name for kind, name in docs if kind in {"Pod", "Job", "CronJob"}},
                         set())
        template = docs["Deployment", "iori-proxy"]["spec"]["template"]
        pod = template["spec"]
        selector = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                    "iori.pro-robotech.io/vault-projection-proof": "true"}
        service = docs["Service", proof]["spec"]
        self.assertEqual(service["selector"], selector)
        self.assertTrue(all(template["metadata"]["labels"][key] == value for key, value in selector.items()))
        self.assertEqual(service["type"], "ClusterIP")
        self.assertEqual(service["ports"], [{"name": "https", "port": 443, "targetPort": "vault-proof", "protocol": "TCP"}])
        self.assertEqual([container["name"] for container in pod["initContainers"]],
                         ["openbao-agent"])
        container, _ = self.assert_local_wal_containers(pod, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        self.assertIn({"name": "vault-proof", "containerPort": 12443, "protocol": "TCP"}, container["ports"])
        for init in pod["initContainers"]:
            self.assertFalse({"openbao-readback", "vault-projection-proof"} & {m["name"] for m in init["volumeMounts"]})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertNotIn("openbao-readback", volumes)
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertNotIn("openbao-readback", mounts)
        self.assertEqual(mounts["vault-projection-proof"]["mountPath"], "/run/iori/vault-projection-proof")
        self.assertTrue(mounts["vault-projection-proof"]["readOnly"])
        sources = volumes["vault-projection-proof"]["projected"]["sources"]
        material = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertTrue(material["immutable"])
        self.assertNotIn("tls.key", material["data"])
        self.assertIn({"secret": {"name": "tls-iori-proxy-server", "items": [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ]}}, sources)
        self.assert_installed_postgres(material["data"], sources, "vault-projection-proof", "projection.dsn",
                                       "/run/iori/vault-projection-proof")
        config = json.loads(material["data"]["config.json"])
        self.assertIs(config["proof"]["controllerObservation"], True)
        self.assertEqual(config["proof"]["listen"]["address"], ":12443")
        self.assertNotIn("catalogFile", config)
        jwt_profile = json.loads(values["vaultProjection"]["proof"]["configurationJSON"])["vault"]["openBao"]
        jwt_profile.update({
            "namespaceId": "root", "issuer": KANAME, "jwksUrl": KANAME_JWKS,
            "jwksCaPem": self.server.documents[JWT_BOOTSTRAP_PATH]["data"]["kaname-ca.crt"],
            "audiences": [OPENBAO], "supportedAlgorithms": ["ES256"], "tokenTtlSeconds": 5, "local": False,
            "humanTokenPolicies": {"installationId": "iori-mvp", "clientId": ""},
        })
        self.assertEqual(config["vault"]["openBao"], {"issuer": KANAME})
        self.assertNotIn("openBaoReadbackFile", config["vault"])
        self.assertNotIn("openBaoCertificateAuth", config["vault"])
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"]
        listeners = {item["mode"]: item for item in json.loads(proxy_config)["listeners"]}
        self.assertEqual(list(listeners), ["registry", "openbao-user", "vault-projection-proof", "kubernetes", "postgres-wal"])
        self.assertEqual(listeners["vault-projection-proof"]["configFile"], "/run/iori/vault-projection-proof/config.json")

        acl_spec = docs["Deployment", "iori-acl-controller"]["spec"]
        acl_selector = {"app.kubernetes.io/name": "iori-acl-controller", "app.kubernetes.io/instance": "iori-acl-controller",
                        "app.kubernetes.io/component": "vault-projection-reconcile"}
        self.assertEqual(acl_spec["selector"]["matchLabels"], acl_selector)
        self.assertEqual(docs["NetworkPolicy", reconciler]["spec"]["podSelector"]["matchLabels"], acl_selector)
        acl = acl_spec["template"]["spec"]
        self.assertNotIn(("ServiceAccount", "iori-acl-controller"), docs)
        self.assertEqual(acl["serviceAccountName"], reconciler)
        self.assertFalse(acl.get("initContainers"))
        acl_volumes = {item["name"]: item for item in acl["volumes"]}
        self.assertFalse(acl_volumes["openbao-readback"]["configMap"]["optional"])
        acl_material = acl_volumes["material"]["projected"]["sources"]
        acl_map = docs["ConfigMap", acl_material[0]["configMap"]["name"]]
        self.assertTrue(acl_map["metadata"]["name"].startswith(f"{reconciler}-material-"))
        self.assertTrue({"projection.dsn", "postgres-ca.crt"}.isdisjoint(acl_map["data"]))
        acl_config = json.loads(acl_map["data"]["config.json"])
        self.assert_acl_federation(docs, acl, acl_material, acl_config)
        self.assertEqual(acl_config["vault"]["openBao"], jwt_profile)
        self.assertNotIn(("Role", "iori-vault-projection-readback"), docs)
        receipt = docs["ConfigMap", PROJECTION_RECEIPT]
        self.assertNotIn("data", receipt)
        self.assertEqual(receipt["metadata"]["labels"]["iori.pro-robotech.io/installation-id"], "iori-mvp")

        ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        proof_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "vault-proof"}])
        route_selector = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                          "iori.pro-robotech.io/vault-route": "true"}
        api_selector = {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}
        self.assertEqual(proof_ingress["from"], [{"podSelector": {"matchLabels": peer}} for peer in (api_selector, route_selector)])
        wal_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}])
        proxy_peer = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy"}
        self.assertCountEqual(wal_ingress["from"], [{"podSelector": {"matchLabels": peer}}
                                                   for peer in (api_selector, proxy_peer)])
        route_ingress = next(rule for rule in ingress if {"protocol": "TCP", "port": "vault-route"} in rule["ports"])
        self.assertEqual(route_ingress["from"], [{"podSelector": {"matchLabels": api_selector}}])
        api_ingress = docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        projection_ingress = next(rule for rule in api_ingress if rule["ports"] == [{"protocol": "TCP", "port": 11443}])
        self.assertEqual(projection_ingress["from"], [{"podSelector": {"matchLabels": selector}}])
        acl_ingress = next(rule for rule in api_ingress if rule["ports"] == [{"protocol": "TCP", "port": 11444}])
        self.assertEqual(acl_ingress["from"], [{"podSelector": {"matchLabels": acl_selector}}])
        route_egress = docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                               "podSelector": {"matchLabels": selector}}],
                       "ports": [{"protocol": "TCP", "port": 12443}]}, route_egress)
        database_clients = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])["clients"]
        fence_selector = docs["Service", "iori-workload-fence-readback"]["spec"]["selector"]
        self.assertCountEqual(database_clients, [api_selector, route_selector, selector, fence_selector])
        admission = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        for peer in (selector, route_selector):
            exact_selector = json.dumps(peer, separators=(",", ":"), sort_keys=True)
            self.assertTrue(any(exact_selector in item["expression"] for item in admission["validations"]))
        self.assertNotIn(json.dumps(acl_selector, separators=(",", ":"), sort_keys=True),
                         " ".join(item["expression"] for item in admission["validations"]))

    def test_vault_proof_observation_flags_are_owned_by_helm(self):
        baseline = self.install_vault_fixture()
        for injected in (False, True):
            with self.subTest(injected=injected):
                values = deepcopy(baseline)
                profile = values["vaultProjection"]["proof"]
                config = json.loads(profile["configurationJSON"])
                config["proof"]["controllerObservation"] = injected
                profile["configurationJSON"] = json.dumps(config)
                self.render(values, release="iori", expected="Helm owns proof.controllerObservation")

                values = deepcopy(baseline)
                materials = values["api"]["materialFiles"]
                config = json.loads(materials["config.json"])
                config["vaultProjectionAuthority"]["controllerProof"] = injected
                materials["config.json"] = json.dumps(config)
                self.render(values, release="iori", expected="Helm owns vaultProjectionAuthority.controllerProof")

    def test_vault_proxy_agent_has_only_the_body_key_and_init_only_identity(self):
        docs = self.render(self.install_vault_fixture(), release="iori")
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(spec["serviceAccountName"], "iori-proxy")
        self.assertFalse(spec["automountServiceAccountToken"])
        agent, *other_inits = spec["initContainers"]
        self.assertEqual(agent["name"], "openbao-agent")
        self.assertEqual(agent["command"], ["/usr/bin/bao"])
        self.assertEqual(agent["args"], ["agent", "-config=/etc/iori-openbao-agent/agent.hcl"])
        self.assertEqual(agent["image"], KIND_OPENBAO_IMAGE)
        self.assertNotIn("env", agent)
        self.assertNotIn("envFrom", agent)
        agent_mounts = {mount["name"]: mount for mount in agent["volumeMounts"]}
        self.assertEqual(agent_mounts, {
            "openbao-agent": {"name": "openbao-agent", "mountPath": "/etc/iori-openbao-agent", "readOnly": True},
            "openbao-identity": {"name": "openbao-identity", "mountPath": "/etc/iori-openbao-identity", "readOnly": True},
            "openbao-keys": {"name": "openbao-keys", "mountPath": OPENBAO_KEY_DIR},
        })
        self.assertIn(dict(agent_mounts["openbao-keys"], readOnly=True), spec["containers"][0]["volumeMounts"])
        self.assertTrue({"openbao-agent", "openbao-identity"}.isdisjoint(
            mount["name"] for container in spec["containers"] for mount in container["volumeMounts"]))
        self.assertTrue(set(agent_mounts).isdisjoint(
            mount["name"] for container in other_inits for mount in container["volumeMounts"]))
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        self.assertEqual(volumes["openbao-keys"]["emptyDir"]["medium"], "Memory")
        self.assertEqual(volumes["openbao-identity"]["projected"]["sources"], [{"serviceAccountToken": {
            "audience": "iori://kind/iori-proxy-reader", "expirationSeconds": 600, "path": "token",
        }}, {"configMap": {"name": "bao-agent-keys-state", "items": [{"key": "phase", "path": "phase"}]}}])
        config = docs["ConfigMap", volumes["openbao-agent"]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {"agent.hcl", "ca.crt"})
        self.assertEqual(config["data"]["ca.crt"], self.server.documents[OPENBAO_CA_PATH]["data"]["ca.crt"])
        hcl = config["data"]["agent.hcl"]
        self.assertEqual(hcl.count("template {"), 1)
        for setting in ('exit_after_auth = true', 'method "kubernetes"', 'mount_path = "auth/k8s-kind"',
                        'role = "iori-proxy-reader"', 'token_path = "/etc/iori-openbao-identity/token"',
                        'ca_cert = "/etc/iori-openbao-agent/ca.crt"', 'error_on_missing_key = true',
                        'base64Decode .Data.data.value', 'perms = "0400"', 'backup = false',
                        'platform-secrets/data/prt-iori/vault-route-body/v1', f'destination = "{OPENBAO_KEY_DIR}/body.key"'):
            self.assertIn(setting, hcl)
        for stanza in ('sink ', 'listener ', 'api_proxy ', 'cache ', 'tls_skip_verify'):
            self.assertNotIn(stanza, hcl)
        egress = docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-openbao"}},
                              "podSelector": {"matchLabels": {"app.kubernetes.io/name": "openbao",
                                  "app.kubernetes.io/instance": "openbao", "component": "server"}}}],
                       "ports": [{"protocol": "TCP", "port": 8200}]}, egress)
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                              "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                       "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}, egress)

    def test_vault_proxy_rejects_inline_keys_and_untrusted_ca(self):
        values = self.install_vault_oauth_fixture()
        for option, contents in (("bodyKeyBase64", b64encode(bytes(range(32))).decode()), ("generateBodyKey", True)):
            with self.subTest(option=option):
                invalid = deepcopy(values)
                invalid["vaultRoute"][option] = contents
                self.render(invalid, release="iori", expected="remove vaultRoute.bodyKeyBase64 and vaultRoute.generateBodyKey")
        invalid = deepcopy(values)
        invalid["vaultRoute"]["materialFiles"] = {"body.key": "fixture-key"}
        self.render(invalid, release="iori", expected="must provide named text materials distinct from its projected files")
        invalid = deepcopy(values)
        config = json.loads(invalid["vaultRoute"]["configurationJSON"])
        config["proof"]["bodyKeyFile"] = "/tmp/another-key"
        invalid["vaultRoute"]["configurationJSON"] = json.dumps(config)
        self.render(invalid, release="iori", expected="owns proof.bodyKeyId and proof.bodyKeyFile")
        trusted_ca = deepcopy(self.server.documents[OPENBAO_CA_PATH])
        for fault in ("missing", "mutable", "wrong-owner", "extraneous-data"):
            with self.subTest(fault=fault):
                ca = deepcopy(trusted_ca)
                self.server.documents[OPENBAO_CA_PATH] = ca
                error = "must be immutable and owned by Helm release openbao"
                if fault == "missing":
                    del self.server.documents[OPENBAO_CA_PATH]
                elif fault == "mutable":
                    ca["immutable"] = False
                elif fault == "wrong-owner":
                    ca["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other-release"
                else:
                    ca["data"]["ignored"] = "fixture extra"
                    error = "must contain only public PEM ca.crt"
                self.render(values, release="iori", expected=error)

    def test_native_acl_uses_registered_public_oauth_receipts(self):
        values = self.install_vault_fixture(workload_contracts=True)
        native = deepcopy(values)
        config = json.loads(native["api"]["materialFiles"]["config.json"])
        native["proxy"]["fence"]["clusterId"] = config["runtime"]["workloadEnrollment"]["clusterId"]
        config["vaultProjectionAuthority"]["nativeWorkloads"] = {
            "callerUri": ACL_TO_API_URI, "proofCallerUri": PROXY_TO_API_URI,
            "controllerSubjectId": "sva00000000000000001",
            "componentId": "app", "profileId": "fixture-workload", "profileDigest": "sha256:" + "a" * 64,
            "fence": {"peerUri": PROXY_SERVER_URI, "tls": {
                "certificateFile": "/var/run/iori/api/api-to-fence.crt", "keyFile": "/var/run/iori/api/api-to-fence.key",
                "caFile": "/var/run/iori/api/backend-servers-ca.crt",
            }},
        }
        native["api"]["materialFiles"]["config.json"] = json.dumps(config)
        native_docs = self.render(native, release="iori")
        rendered = json.loads(native_docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        native_config = rendered["vaultProjectionAuthority"]["nativeWorkloads"]
        self.assertEqual(native_config["targetId"], native["proxy"]["fence"]["targetId"])
        self.assertEqual(native_config["controllerHomeAccountId"], native["proxy"]["fence"]["systemAccountId"])
        self.assertEqual(native_config["fence"]["origin"], "https://iori-workload-fence-readback.prt-iori.svc.cluster.local")
        self.assertIn(("Service", "iori-workload-fence-readback"), native_docs)
        self.assertNotIn(("Deployment", "iori-workload-fence-readback"), native_docs)
        self.assertIn(("Deployment", "iori-acl-controller"), native_docs)
        self.assertIn(("StatefulSet", "iori-gateway"), native_docs)
        self.assertEqual({name for kind, name in native_docs if kind in {"Job", "CronJob", "Pod"}},
                         set())
        human_docs = native_docs
        projected = json.loads(human_docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(projected["vaultProjectionAuthority"]["humanProjection"], {
            "callerUri": ACL_TO_API_URI, "proofCallerUri": PROXY_TO_API_URI,
        })
        pod = human_docs["Deployment", "iori-acl-controller"]["spec"]["template"]["spec"]
        sources = next(volume["projected"]["sources"] for volume in pod["volumes"] if volume["name"] == "material")
        writer = json.loads(human_docs["ConfigMap", sources[0]["configMap"]["name"]]["data"]["config.json"])
        profile = writer["nativeWorkloads"]
        self.assertEqual(profile["targetId"], native_config["targetId"])
        self.assertEqual(profile["clusterId"], config["runtime"]["workloadEnrollment"]["clusterId"])
        self.assertNotIn("fence", profile)
        self.assertEqual(writer["vault"]["openBao"]["humanTokenPolicies"], {"installationId": "iori-mvp", "clientId": ""})
        self.assertEqual(writer["humanPrimaryClientIdFile"], "/run/iori/vault-projection-reconcile/human-primary-client-id")
        self.assertIn({"configMap": {"name": "iori-api-oauth-primary-receipt",
                                  "items": [{"key": "client-id", "path": "human-primary-client-id"}]}}, sources)
        self.assertEqual(human_docs["Role", "openbao-platform-authorization"]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
             "resourceNames": ["iori-api-oauth-vault-receipt"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"],
             "resourceNames": [PROJECTION_RECEIPT]},
        ])
        drifted = deepcopy(native)
        drifted["proxy"]["fence"]["clusterId"] = "another-cluster"
        self.render(drifted, release="iori", expected="the same proxy.fence cluster")
        api_only = deepcopy(native)
        reconcile = api_only["vaultProjection"]["reconcile"]
        writer = json.loads(reconcile["configurationJSON"])
        del writer["nativeWorkloads"]
        reconcile["configurationJSON"] = json.dumps(writer)
        self.render(api_only, release="iori", expected="requires the native ACL controller")

    def test_vault_projection_requires_the_pki_installation(self):
        values = self.install_vault_fixture()
        values["api"]["baoCertificates"]["enabled"] = False
        self.render(values, release="iori", expected="vaultProjection requires OpenBao PKI, the platform controller and cert-manager")

    def test_vault_proxy_preserves_projection_and_route_gates(self):
        values = self.install_vault_fixture()
        duplicate = deepcopy(values)
        duplicate["vaultProjection"]["proof"]["materialFiles"] = {"tls.key": "fixture-private-key"}
        self.render(duplicate, release="iori", expected="vaultProjection.proof requires projected certificates")
        duplicate = deepcopy(values)
        duplicate["vaultRoute"]["materialFiles"] = {"tls.key": "fixture-private-key"}
        self.render(duplicate, release="iori", expected="OpenBao vaultRoute requires the installed signing keys, public OAuth receipts and no inline materials")
        packaged = deepcopy(values)
        packaged["components"] = [{"apiVersion": "batch/v1", "kind": "Job",
                                   "metadata": {"name": "iori-vault-route", "namespace": NAMESPACE}}]
        self.render(packaged, release="iori", expected="native vaultRoute and prepackaged route resources cannot be enabled together")
        packaged["components"] = [{"apiVersion": "apps/v1", "kind": "StatefulSet",
                                   "metadata": {"name": "iori-acl-controller", "namespace": NAMESPACE}}]
        self.render(packaged, release="iori", expected="native vaultProjection and prepackaged projection resources cannot be enabled together")
        invalid = deepcopy(values)
        config = json.loads(invalid["vaultRoute"]["configurationJSON"])
        config["projection"]["owner"]["origin"] = "https://iori-proxy.prt-iori.svc.cluster.local:12443"
        invalid["vaultRoute"]["configurationJSON"] = json.dumps(config)
        self.render(invalid, release="iori", expected="must pin the installed OpenBao, internal Kaname, projection owner and Kind WAL endpoints")

    def test_vault_projection_requires_consistent_installed_jwt_profile(self):
        values = self.install_vault_fixture()
        source = self.server.documents["/api/v1/namespaces/prt-openbao/configmaps/openbao-iori-jwt-bootstrap"]["data"]
        original = source["jwt-config.json"]
        for field, value in (("jwks_url", None), ("jwks_ca_pem", source["kaname-ca.crt"].strip())):
            with self.subTest(field=field):
                config = json.loads(original)
                if value is None:
                    del config[field]
                else:
                    config[field] = value
                source["jwt-config.json"] = json.dumps(config)
                self.render(values, release="iori", expected="OpenBao requires the installed Kaname issuer, exact service audience and deferred user binding")
        source["jwt-config.json"] = original

        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["vault"]["openBao"]["tokenTtlSeconds"] = 10
        reconcile["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="reconcile openBao.tokenTtlSeconds differs from the installed OpenBao JWT profile")

    def test_vault_projection_uses_only_public_openbao_trust(self):
        values = self.install_vault_fixture()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([request for request in self.server.requests if "/secrets/" in request])
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        identity = self.server.documents[OPENBAO_CA_PATH]
        for fault in ("mutable", "wrong-owner", "missing-ca"):
            with self.subTest(fault=fault):
                bad = deepcopy(identity)
                if fault == "mutable":
                    bad["immutable"] = False
                elif fault == "wrong-owner":
                    bad["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other"
                else:
                    del bad["data"]["ca.crt"]
                self.server.documents[OPENBAO_CA_PATH] = bad
                self.render(values, release="iori", expected="openbao-ca")
        self.server.documents[OPENBAO_CA_PATH] = identity

    def test_vault_projection_uses_only_the_installed_human_policy_profile(self):
        values = self.install_vault_fixture()
        inputs = self.server.documents[JWT_BOOTSTRAP_PATH]["data"]
        original = deepcopy(inputs)
        for key, altered in (
            ("jwt-human-token-policies.json", {"installationId": "iori-mvp", "clientId": "fixture-prebound"}),
            ("jwt-human-token-policies.json", {"installationId": "neighbor", "deferred": True}),
            ("jwt-role.json", dict(json.loads(original["jwt-role.json"]), token_policies_template_claims=True)),
        ):
            with self.subTest(key=key, altered=altered):
                inputs[key] = json.dumps(altered)
                self.render(values, release="iori", expected="exact service audience and deferred user binding")
                inputs[key] = original[key]
        inputs["jwt-human-token-policies.json"] = json.dumps(json.loads(original["jwt-human-token-policies.json"]), indent=2)
        self.render(values, release="iori", expected="the observed human JWT configuration differs from its published digests")

    def stage_wal_owner_for_api(self, owner, deployment, values):
        deployment["metadata"]["generation"] = 1
        deployment["status"] = {"observedGeneration": 1, "replicas": 1, "readyReplicas": 1,
                                "updatedReplicas": 1, "availableReplicas": 1}
        self.add_installed_resource("Deployment", deployment, owner)
        # Isolate the exact consumer template from the API's unrelated TLS,
        # Kaname and application startup material requirements.
        chart = Path(self.work.name) / f"database-ingress-{owner}"
        chart.mkdir()
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: database-ingress\nversion: 0.1.0\n")
        for name in ("_genesis.tpl", "_database-clients.tpl", "kind-database-ingress.yaml"):
            (chart / "templates" / name).write_text((CHART / "templates/wal" / name).read_text())
        for name in ("wal-owner.yaml", "_vault-projection.tpl"):
            (chart / "templates" / name).write_text((CHART / "templates" / name).read_text())
        values["api"] = {"enabled": True, "database": {"kindGenesis": True}}
        values["installationId"] = "iori-mvp"
        values["vaultRoute"] = {"enabled": False}
        values["vaultProjection"] = {"enabled": False}
        values["postgresql"]["name"] = "iori-postgres"
        values["walAdmission"]["name"] = "iori-mvp"
        return {"release": "iori-api", "chart": chart}

    def test_database_ingress_requires_published_wal_and_ready_proxy(self):
        values, _, admission, intake = self.install_wal_fixture()
        proxy = self.render(values)
        deployment = proxy["Deployment", "iori-proxy"]
        self.add_installed_resource("Service", proxy["Service", "iori-wal-owner"], "iori-proxy")
        config = next(resource for (kind, name), resource in proxy.items()
                      if kind == "ConfigMap" and name.startswith("iori-proxy-config-"))
        self.add_installed_resource("ConfigMap", config, "iori-proxy")
        kwargs = self.stage_wal_owner_for_api("iori-proxy", deployment, values)
        self.render(values, expected="lacks the committed generation-one WAL admission", **kwargs)
        admission["metadata"].update(generation=2, resourceVersion="12")
        admission["spec"].update(active=True, generation="1",
                                 genesisIntakeIdentity=json.loads(intake["data"]["intake.json"])["identity"])
        ready = self.render(values, **kwargs)
        self.assertIn(("NetworkPolicy", "iori-postgres-clients"), ready)
        controller = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller",
        }}}
        ingress = ready["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"][0]
        self.assertNotIn(controller, ingress["from"])
        values["assignmentController"] = {"enabled": True, "workloadJournal": {"enabled": True}}
        journal = self.render(values, **kwargs)["NetworkPolicy", "iori-postgres-clients"]
        self.assertEqual(journal["spec"]["ingress"], [{**ingress, "from": [*ingress["from"], controller]}])
        deployment["status"]["readyReplicas"] = 0
        self.render(values, expected="wait for the iori-proxy release", **kwargs)
        deployment["status"]["readyReplicas"] = 1
        template = deployment["spec"]["template"]
        original = deepcopy(template["spec"])
        for field, value, expected in (
            ("args", original["containers"][0]["args"] + ["--wal-controller"], "wait for the iori-proxy release"),
            ("args", original["containers"][0]["args"] + ["--wal-clients"], "wait for the iori-proxy release"),
            ("volumeMounts", original["containers"][0]["volumeMounts"] + [original["containers"][1]["volumeMounts"][1]],
             "materials belong only to iori-wal-controller"),
            ("envFrom", [{"secretRef": {"name": "tls-iori-wal-observer-to-postgres-client"}}],
             "materials belong only to iori-wal-controller"),
        ):
            with self.subTest(field=field, value=value):
                template["spec"] = deepcopy(original)
                template["spec"]["containers"][0][field] = value
                self.render(values, expected=expected, **kwargs)
        template["spec"] = deepcopy(original)
        template["spec"]["initContainers"] = [{"name": "other", "args": ["kind-controller"]}]
        self.render(values, expected="never to an init container", **kwargs)
        template["spec"] = deepcopy(original)
        volumes = {volume["name"]: volume for volume in template["spec"]["volumes"]}
        volumes["postgres-wal"]["projected"]["sources"].append({"secret": {
            "name": "tls-iori-wal-genesis-to-postgres-client", "items": [{"key": "tls.key", "path": "arbitrary.key"}],
        }})
        self.render(values, expected="materials belong only to iori-wal-controller", **kwargs)
        # In a split installation, TokenReview uses the local WAL controller
        # socket. Its ServiceAccount grants more than just TokenReview.
        for name, path, stage in (
            ("route-reference", "/var/run/iori/route-reference", "proxy"),
            ("kubernetes", "/var/run/iori/kubernetes", "proxy"),
            ("openbao-workload", "/var/run/iori/vault-workload-route", "proxy"),
            ("workload-delivery", "/var/run/iori/workload-delivery-owner", "proxy"),
            ("workload-delivery", "/var/run/iori/workload-delivery-owner", "init"),
        ):
            with self.subTest(name=name, stage=stage):
                template["spec"] = deepcopy(original)
                pod = template["spec"]
                pod["volumes"].append({"name": name, "projected": {"sources": [
                    {"serviceAccountToken": {"expirationSeconds": 600, "path": "kube-token"}},
                ]}})
                mount = {"name": name, "mountPath": path, "readOnly": True}
                if stage == "init":
                    pod["initContainers"] = [{"name": "other", "volumeMounts": [mount]}]
                else:
                    pod["containers"][0]["volumeMounts"].append(mount)
                self.render(values, expected="materials belong only to iori-wal-controller", **kwargs)
        template["spec"] = deepcopy(original)
        template["spec"]["containers"][1]["args"].append("--wal-clients")
        self.render(values, expected="wait for the iori-proxy release", **kwargs)
        template["spec"] = original
        config["data"]["config.json"] = '{"version":1,"listeners":[]}'
        self.render(values, expected="immutable Helm-owned listener configuration", **kwargs)

    def test_database_ingress_requires_the_standalone_wal_controller(self):
        owner = "iori-wal-owner"
        defaults, _, admission, intake = self.install_wal_fixture(owner=owner)
        values = {key: defaults[key] for key in ("walOwner", "walAdmission", "postgresql")}
        docs = self.render(values, release=owner)
        deployment = docs["Deployment", owner]
        values["proxy"] = {"enabled": False}
        kwargs = self.stage_wal_owner_for_api(owner, deployment, values)
        admission["metadata"].update(generation=2, resourceVersion="12")
        admission["spec"].update(active=True, generation="1",
                                 genesisIntakeIdentity=json.loads(intake["data"]["intake.json"])["identity"])
        self.assertIn(("NetworkPolicy", "iori-postgres-clients"), self.render(values, **kwargs))
        container = deployment["spec"]["template"]["spec"]["containers"][1]
        container["readinessProbe"]["tcpSocket"]["port"] = 8443
        self.render(values, expected="wait for the iori-wal-owner release", **kwargs)


if __name__ == "__main__":
    unittest.main()
