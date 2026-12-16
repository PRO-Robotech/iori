#!/usr/bin/env python3
"""Render the native proxy against a private, read-only Helm discovery fixture."""

from base64 import b64decode, b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import yaml


CHART = Path(__file__).resolve().parents[1]
KIND = CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml"
NAMESPACE = "prt-iori"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
REVISION = "a" * 40
UID = "10000000-1234-4234-8234-000000000000"
KIND_RUNTIME_SECRET = "iori-kind-runtime"
ADAPTER_CONNECTIONS = "iori-postgres-adapter-connections"
OPENBAO_KEY_DIR = "/var/run/iori/openbao-keys"
OPENBAO_CA_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
ZOT_CA_PATH = "/api/v1/namespaces/prt-zot/configmaps/zot-ca"
ZOT_ORIGIN = "https://zot.prt-zot.svc.cluster.local:5000"
ZOT_TOKEN = {"serviceAccountToken": {
    "audience": ZOT_ORIGIN + "/registry-read", "expirationSeconds": 600, "path": "zot-registry-token",
}}
OPENBAO_KEY_FILES = (
    "preconditions-v1.key", "cursors-v1.key", "vault-digests-v1.key", "cli-session-v1.key", "vault-route-body.key",
)


def discovery(group, items):
    return {"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": group, "resources": [
        {"name": plural, "kind": kind, "namespaced": namespaced, "verbs": ["get", "list"]}
        for plural, kind, namespaced in items
    ]}


def kube_documents():
    docs = {
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/api/v1": discovery("v1", [(name, kind, True) for name, kind in [
            ("configmaps", "ConfigMap"), ("secrets", "Secret"), ("services", "Service"),
            ("serviceaccounts", "ServiceAccount"), ("pods", "Pod"),
            ("persistentvolumeclaims", "PersistentVolumeClaim"),
        ]]),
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
            ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
            ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
        ],
        "iori.pro-robotech.io/v1alpha1": [("waladmissions", "WALAdmission", True)],
        "postgresql.cnpg.io/v1": [("clusters", "Cluster", True)],
        "cert-manager.io/v1": [("certificates", "Certificate", True), ("issuers", "Issuer", True)],
        "gateway.envoyproxy.io/v1alpha1": [("envoyproxies", "EnvoyProxy", True)],
        "gateway.networking.k8s.io/v1": [("gateways", "Gateway", True), ("httproutes", "HTTPRoute", True), ("tlsroutes", "TLSRoute", True),
                                         ("backendtlspolicies", "BackendTLSPolicy", True)],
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
        "materialFiles": {key: f"route {key}" for key in
                          ("tls.crt", "tls.key", "client-ca.crt", "kaname.crt", "kaname.key", "kaname-ca.crt")},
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

    def test_consolidated_listeners_preserve_scope_and_credentials(self):
        docs = self.render(provider_values())
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["iori-proxy"])
        self.assertEqual([name for kind, name in docs if kind == "ServiceAccount"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod", "RuntimeClass"})
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        spec = pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertNotIn("initContainers", spec)
        self.assertEqual(spec["imagePullSecrets"], [{"name": "adapter"}])
        container, = spec["containers"]
        self.assertEqual(container["args"], ["proxy", "--config", "/var/run/iori/proxy/config.json"])
        self.assertEqual(container["image"], IMAGE)
        self.assertEqual(container["readinessProbe"]["tcpSocket"]["port"], "route-reference")
        volumes = {v["name"]: v for v in spec["volumes"]}
        config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(json.loads(config["data"]["config.json"]), {"version": 1, "listeners": [
            {"name": "registry", "mode": "registry", "configFile": "/var/run/iori/registry-owner/config.json"},
            {"name": "route-reference", "mode": "route-reference", "configFile": "/var/run/iori/route-reference/config.json"},
        ]})
        for mode, service, port in (
            ("registry", "iori-registry-owner", 8443), ("route-reference", "iori-route-reference", 9443)
        ):
            endpoint = docs["Service", service]["spec"]
            self.assertEqual(endpoint["type"], "ClusterIP")
            self.assertEqual(endpoint["selector"], docs["Deployment", "iori-proxy"]["spec"]["selector"]["matchLabels"])
            self.assertEqual(endpoint["ports"], [{"name": "https", "port": 443, "targetPort": mode, "protocol": "TCP"}])
            self.assertIn({"name": mode, "containerPort": port, "protocol": "TCP"}, container["ports"])
            sources = volumes[mode]["projected"]["sources"]
            material = docs["Secret", sources[0]["secret"]["name"]]
            self.assertTrue(material["immutable"])
            own = json.loads(b64decode(material["data"]["config.json"]))
            self.assertEqual(own["listen"]["address"], f":{port}")
            self.assertEqual(b64decode(material["data"]["tls.key"]).decode(),
                             f"{'registry' if mode == 'registry' else 'route'} tls.key")
            if mode == "registry":
                self.assertEqual(sources[1:], [ZOT_TOKEN])
                self.assert_zot_reader(own["upstream"], material["data"], sources, "/var/run/iori/registry-owner")
                self.assertNotIn("kaname.key", material["data"])
            else:
                self.assertEqual(sources[1]["serviceAccountToken"]["path"], "kube-token")
                self.assertEqual(sources[2]["configMap"]["name"], "kube-root-ca.crt")
                self.assertEqual(own["bindings"][0]["httpRoute"]["uid"], UID)
                self.assertNotIn("zot-password", material["data"])
        self.assertIn(ZOT_CA_PATH, self.server.requests)
        self.assertFalse([path for path in self.server.requests if path.startswith("/api/v1/namespaces/prt-zot/secrets")])
        for kind, name in (("RoleBinding", "iori-route-reference"), ("ClusterRoleBinding", "iori-route-reference-prt-iori")):
            self.assertEqual(docs[kind, name]["subjects"], [
                {"kind": "ServiceAccount", "name": "iori-proxy", "namespace": NAMESPACE},
            ])
        for kind, name in (("Role", "iori-route-reference"), ("ClusterRole", "iori-route-reference-prt-iori")):
            for rule in docs[kind, name]["rules"]:
                self.assertEqual(rule["verbs"], ["get"])
                self.assertEqual(len(rule["resourceNames"]), 1)
                self.assertNotIn("*", rule["resourceNames"])
        net = docs["NetworkPolicy", "iori-proxy"]["spec"]
        source, = net["ingress"]
        self.assertEqual(source["from"], [{"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api",
        }}}])
        self.assertEqual([port["port"] for port in source["ports"]], ["registry", "route-reference"])
        self.assertTrue(all(rule["to"] and rule["ports"] for rule in net["egress"]))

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
        self.assertIn(("Deployment", "iori-proxy"), route_only)
        self.assertNotIn(("Service", "iori-registry-owner"), route_only)
        values["proxy"]["enabled"] = False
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

    def test_refuses_mixed_images_empty_proxy_or_missing_zot(self):
        values = provider_values()
        mismatch = deepcopy(values)
        mismatch["routeReference"]["image"] = "fixture.test/other@sha256:" + "b" * 64
        self.render(mismatch, expected="same pinned adapter image and source revision")
        empty = {"proxy": {"enabled": True}}
        self.render(empty, expected="at least one enabled registryOwner or routeReference", server=False)
        self.render(values, expected="install the immutable Helm-managed Zot CA", server=False)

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
        values["routeReference"]["bindings"][0]["service"]["namespace"] = "foreign"
        self.render(values, expected="Service must be an exact name in the expected scope")

    def add_installed_resource(self, kind, document, release):
        plural = {
            "ServiceAccount": "serviceaccounts", "Role": "roles", "RoleBinding": "rolebindings",
            "ValidatingAdmissionPolicy": "validatingadmissionpolicies",
            "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
            "WALAdmission": "waladmissions", "Cluster": "clusters", "ConfigMap": "configmaps",
            "Pod": "pods", "PersistentVolumeClaim": "persistentvolumeclaims",
            "Service": "services", "Deployment": "deployments", "Secret": "secrets", "Certificate": "certificates",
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
            "data": {"wal-client.ca.crt": "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1jYQ==\n-----END CERTIFICATE-----\n"},
        }, "bao-certificates")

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
        for index in (1, 2):
            name = f"iori-postgres-{index}"
            self.add_installed_resource("Pod", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {
                    "name": name, "namespace": NAMESPACE, "uid": f"{index + 2}0000000-1234-4234-8234-000000000000",
                    "labels": {"cnpg.io/cluster": "iori-postgres"},
                    "ownerReferences": [{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                                         "name": "iori-postgres", "uid": cluster_uid, "controller": True}],
                },
                "spec": {"nodeName": "iori-control-plane"},
                "status": {"phase": "Running", "podIP": f"10.244.0.{index + 1}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, None)
            self.add_installed_resource("PersistentVolumeClaim", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": NAMESPACE},
                "spec": {"volumeName": f"pvc-original-{index}"}, "status": {"phase": "Bound"},
            }, None)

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
        cleartext, certificate, fallback, replication = spec["postgresql"]["pg_hba"]
        self.assertEqual(cleartext, "hostnossl all all all reject")
        kind, database, members, address, method = certificate.split()
        self.assertEqual((kind, database, address, method), ("hostssl", "iori", "all", "cert"))
        self.assertEqual(set(members.split(",")), {"iori_migrate", *managed,
            "iori_db_order_installer", "iori_db_order_reader", "iori_db_order_lease", "iori_db_order_lease_manager"})
        self.assertEqual(fallback, "host all all all reject")
        self.assertEqual(replication, "host replication all all reject")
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

    def assert_postgres_projection(self, sources, connection, user, path, mount, leaf="postgres-client", ca=True):
        key = f"{connection}.dsn"
        expected = [
            {"configMap": {"name": ADAPTER_CONNECTIONS, "items": [{"key": key, "path": path}]}},
            {"secret": {"name": f"tls-{user.replace('_', '-').replace('iori-', 'iori-postgres-', 1)}", "items": [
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

    def install_vault_fixture(self, workload_contracts=False, workload_guard=False):
        values, _, _, _ = self.install_wal_fixture(vault=True, workload_contracts=workload_contracts,
                                                   workload_guard=workload_guard)
        values["api"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION, "database": {"kindGenesis": True}}
        values["routeReference"]["enabled"] = True
        for role, name, pin in (("vaultRoute", "iori-vault-route", "b"), ("projectionProof", "iori-vault-projection-proof", "c"),
                                ("projectionReconciler", "iori-vault-projection-reconcile", "d")):
            values["walOwner"].setdefault("allowedCallers", {})[role] = {
                "uri": f"spiffe://fixture.test/ns/{NAMESPACE}/sa/{name}", "spkiSha256": pin * 64,
            }

        def cert(name):
            if name == "openbao-ca":
                name = b64encode(name.encode()).decode()
            return f"-----BEGIN CERTIFICATE-----\n{name}\n-----END CERTIFICATE-----\n"

        def add_source(kind, name, release, data):
            secret = kind == "Secret"
            document = {"apiVersion": "v1", "kind": kind, "immutable": True,
                "metadata": {"name": name, "namespace": "prt-openbao", "uid": UID, "resourceVersion": "1",
                             "labels": {"app.kubernetes.io/managed-by": "Helm"}},
                "data": {key: b64encode(value.encode()).decode() for key, value in data.items()} if secret else data,
            }
            if secret:
                document["type"] = "kubernetes.io/tls"
            self.add_installed_resource(kind, document, release)

        origin = "https://openbao.prt-openbao.svc.cluster.local:8200"
        jwt = {"authMount": "iori-kind", "role": "kaname", "revisionDigest": "sha256:" + "e" * 64}
        digest = "sha256:" + sha256("\0".join(("iori-openbao-profile-v1", origin, "", jwt["authMount"],
                                             jwt["role"], jwt["revisionDigest"])).encode()).hexdigest()
        verifier = "iori-projection-install-readback"
        expected = {"version": 1, "authMount": "iori-projection-cert", "installationId": "iori-mvp", "profileDigest": digest,
                    "closedBootstrap": True, "subjects": {}, "workloads": {},
                    "verifier": {"role": verifier, "policy": verifier, "commonName": verifier, "certificate": cert(verifier)}}
        add_source("ConfigMap", "openbao-ca", "openbao-materials", {"ca.crt": cert("openbao-ca")})
        now = datetime.now(timezone.utc)
        self.add_installed_resource("Certificate", {
            "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
            "metadata": {"name": "iori-kind-openbao", "namespace": "prt-openbao", "uid": UID, "generation": 2},
            "spec": {"secretName": "openbao-tls", "dnsNames": ["openbao.prt-openbao.svc.cluster.local"],
                     "usages": ["server auth"],
                     "issuerRef": {"name": "iori-kind-openbao-ca", "kind": "Issuer", "group": "cert-manager.io"}},
            "status": {"notBefore": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "notAfter": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
        }, "iori-kind-certificates")
        self.add_installed_resource("Secret", {
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
            "metadata": {"name": "openbao-tls", "namespace": "prt-openbao", "uid": UID, "resourceVersion": "1",
                         "annotations": {"cert-manager.io/certificate-name": "iori-kind-openbao",
                                         "cert-manager.io/issuer-name": "iori-kind-openbao-ca",
                                         "cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io"}},
            "data": {key: b64encode(value.encode()).decode() for key, value in {
                "ca.crt": cert("openbao-ca"), "tls.crt": cert("openbao"), "tls.key": "fixture-serving-key-must-not-project",
            }.items()},
        }, None)
        add_source("Secret", "openbao-iori-projection-verifier", "openbao-d5-bootstrap",
                   {"tls.crt": cert(verifier), "tls.key": "fixture-verifier-key"})
        add_source("ConfigMap", "openbao-iori-jwt-bootstrap", "openbao-jwt-authority", {
            "jwt-config.json": json.dumps({
                "bound_issuer": "https://kaname.fixture.test",
                "jwks_url": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json",
                "jwks_ca_pem": cert("kaname-ca"), "jwt_supported_algs": "ES256", "default_role": "",
            }),
            "jwt-role.json": json.dumps({"bound_audiences": origin, "token_ttl": "5s"}),
            "jwt-workload-role.json": json.dumps({
                "bound_audiences": origin + "/workload", "bound_claims": {"kaname_principal_type": "service_account"},
            }),
            "kaname-ca.crt": cert("kaname-ca"),
        })
        vault = {"origin": origin, "profileDigest": digest, "openBao": jwt}
        wal = {"profile": "kind-single-node", "owner": {"origin": "https://iori-wal-owner.prt-iori.svc.cluster.local:443"}}
        authority = {"origin": "https://iori-api-projection.prt-iori.svc.cluster.local:11443"}
        config = {"version": 1, "installationId": "iori-mvp", "candidateAuthority": authority, "vault": vault, "wal": wal}
        values["vaultProjection"] = {"enabled": True, "image": "fixture.test/iori-vault-projection-owner@sha256:" + "f" * 64,
                                     "sourceRevision": REVISION, "readback": {"apiServerIP": "10.96.0.1"}}
        for mode in ("proof", "reconcile"):
            roles, files = {}, {}
            for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                role = f"iori-projection-{mode}-{purpose}"
                roles[field] = {"role": role, "policy": role, "commonName": role, "certificate": cert(role)}
                files[f"{purpose}.crt"] = cert(role)
                files[f"{purpose}.key"] = f"fixture-{role}-key"
            expected["workloads"][mode] = roles
            mode_config = dict(config)
            if mode == "proof":
                mode_config["proof"] = {"callers": [f"spiffe://fixture.test/ns/{NAMESPACE}/sa/iori-vault-route"]}
                files.update({"tls.crt": cert("projection-proof"), "tls.key": "fixture-proof-key", "client-ca.crt": cert("proof-ca")})
            else:
                files["catalog.json"] = '{"version":1,"subjects":[]}'
            values["vaultProjection"][mode] = {"configurationJSON": json.dumps(mode_config), "materialFiles": files}
        scripts = CHART.parent / "kind-mvp/prerequisites/helm/openbao-d5-bootstrap/files"
        add_source("ConfigMap", "openbao-iori-d5-bootstrap", "openbao-d5-bootstrap", {
            "projection-cert-auth.json": json.dumps(expected),
            "verify-projection.py": (scripts / "verify-projection.py").read_text(),
            "verify_jwt_profile.py": (scripts / "verify_jwt_profile.py").read_text(),
        })
        route_config = {"version": 1, "installationId": "iori-mvp", "vault": vault, "wal": wal, "proof": {},
            "kaname": {"iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091", "audience": origin,
                       "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect"},
            "projection": {"owner": {"origin": "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443"}},
        }
        values["vaultRoute"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION,
            "configurationJSON": json.dumps(route_config),
            "materialFiles": {"tls.crt": cert("vault-route"), "tls.key": "fixture-route-key", "client-ca.crt": cert("route-ca")},
        }
        values["api"]["materialFiles"] = {"config.json": json.dumps({"platform": {"vault": {
            "authMode": "protected-oauth", "protected": {"kaname": {"audience": origin}},
        }}})}
        return values

    def enable_cli_login_fixture(self, values):
        issuer = "https://kaname.fixture.test"
        primary_audience = "https://iori.fixture.test"
        bootstrap = "https://kaname.fixture.test/bootstrap"
        route = json.loads(values["vaultRoute"]["configurationJSON"])
        vault_audience = route["kaname"]["audience"]
        route["kanameIssuer"] = issuer
        values["vaultRoute"]["configurationJSON"] = json.dumps(route)
        runtime, options = {}, {"enabled": True}
        for mode, origin, audience in (("primary", primary_audience, primary_audience),
                                       ("vault", "https://vault.fixture.test", vault_audience)):
            runtime[mode] = {"origin": origin, "allowedAcrs": ["fixture-acr"],
                             "kaname": {"issuer": issuer, "origin": issuer, "audience": audience}}
            options[mode] = {"secretName": f"fixture-{mode}-oauth", "enrollment": {
                "image": IMAGE, "clientName": f"fixture-cli-{mode}", "kanameNamespace": "prt-kaname",
                "kanameTrustDomain": "fixture.test", "bootstrapAudience": bootstrap, "kubernetes": {"apiServerIP": "10.96.0.1"},
                "materialFiles": {"kaname-ca.pem": "-----BEGIN CERTIFICATE-----\nfixture-ca\n",
                                  "mint.crt": "-----BEGIN CERTIFICATE-----\nfixture-mint\n",
                                  "edge.crt": "-----BEGIN CERTIFICATE-----\nfixture-edge\n",
                                  "mint.key": "-----BEGIN PRIVATE KEY-----\nfixture-mint\n",
                                  "edge.key": "-----BEGIN PRIVATE KEY-----\nfixture-edge\n"},
            }}
        config = {"cliLogin": runtime, "runtime": {"kanameIssuer": issuer, "publicKaname": {"audience": primary_audience}},
                  "platform": {"vault": {"authMode": "protected-oauth", "protected": {"kaname": {"audience": vault_audience}}}}}
        values["api"].update(cliLogin=options, materialFiles={"config.json": json.dumps(config)}, peers={"public": [{
            "namespace": "prt-envoy", "podLabels": {"gateway.envoyproxy.io/owning-gateway-name": "public-gw",
                                                      "gateway.envoyproxy.io/owning-gateway-namespace": "prt-envoy"},
        }]})
        values["portalEdge"] = {"enabled": True, "backendCAConfigMap": "fixture-api-ca"}
        meta = {"name": "kaname", "namespace": "prt-kaname", "labels": {"app.kubernetes.io/managed-by": "Helm"}}
        self.add_installed_resource("Deployment", {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {**meta, "generation": 1},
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
            "data": {"config.yaml": yaml.safe_dump({"authn": {"interactive-client": {"allowed-audiences": [primary_audience, vault_audience]}}})},
        }, "kaname")

    def enable_admin_and_cold_controller_fixture(self, values):
        api = values["api"]["materialFiles"]
        config = json.loads(api["config.json"])
        maintenance_mount = "/var/run/iori/api"
        config["maintenance"] = {
            "listen": {"address": "127.0.0.1:10443", "certificateFile": f"{maintenance_mount}/maintenance.crt",
                       "keyFile": f"{maintenance_mount}/maintenance.key", "clientCAFile": f"{maintenance_mount}/maintenance-ca.crt"},
            "bindings": [{"callerUri": "spiffe://fixture.test/maintenance/operator", "subjectId": "user:fixture-operator",
                          "clientId": "fixture-operator-client"}],
        }
        api.update({"config.json": json.dumps(config), "maintenance.crt": "fixture-admin-certificate",
                    "maintenance.key": "fixture-admin-key", "maintenance-ca.crt": "fixture-admin-client-ca"})
        values["admin"] = {"enabled": True, "userScenarios": {"enabled": False}, "image": "fixture.test/iori-admin@sha256:" + "2" * 64,
                           "sourceRevision": REVISION, "operatorGroup": "fixture-operators"}

        release = "iori-controller-enrollment"
        credential = "iori-controller-credential"
        image = "fixture.test/iori-controller@sha256:" + "3" * 64
        mount = "/var/run/iori/controller"
        credentials = "/var/run/iori/controller-credential"
        kubernetes = "/var/run/iori/kubernetes"
        account_id, controller_id = "acc0123456789abcdefg", "sva0123456789abcdefg"
        issuance = "https://kaname-internal.prt-kaname.svc.cluster.local:9096"
        audience = "https://iori-private.fixture.test"
        prepared = {
            "version": 1, "installationId": "iori-mvp", "accountId": account_id, "serviceAccountId": controller_id,
            "audience": audience, "issuance": {"origin": issuance}, "kubernetes": {
                "namespace": NAMESPACE, "secret": credential, "caFile": f"{kubernetes}/ca.crt", "tokenFile": f"{kubernetes}/token",
            },
        }
        self.add_installed_resource("ConfigMap", {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": release, "namespace": NAMESPACE, "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"iori.pro-robotech.io/controller-enrollment-mode": "prepare"}},
            "data": {"config.json": json.dumps(prepared), "controllerImage": image, "sourceRevision": REVISION,
                     "kubernetesTokenAudience": "fixture-kube-audience"},
        }, release)
        config = {"version": 1, "installationId": "iori-mvp", "coldStart": True, "pollInterval": "5s", "timeout": "3s",
                  "environments": [], "projectTemplates": [], "iori": {
            "accountId": account_id, "controllerId": controller_id, "privateAudience": audience,
            "connection": {"origin": "https://iori-api-private.prt-iori.svc.cluster.local:9443",
                           "peerUri": "spiffe://fixture.test/iori/api-private", "tls": {
                               "certificateFile": f"{mount}/client.crt", "keyFile": f"{mount}/client.key", "caFile": f"{mount}/api-ca.crt",
                           }},
            "enrolledCredential": {"receiptFile": f"{credentials}/profile.json", "privateKeyFile": f"{credentials}/private-key.pem",
                                   "issuance": {"origin": issuance, "caFile": f"{mount}/issuer-ca.crt", "spkiSha256": "b" * 64},
                                   "tokenKeys": [{"id": "fixture-key", "algorithm": "ES256", "pemFile": f"{mount}/issuer.pem"}],
                                   "maxTokenTtl": "1m"},
        }}
        files = {name: f"fixture-controller-{name}" for name in ("client.crt", "client.key", "api-ca.crt", "issuer-ca.crt", "issuer.pem")}
        peers = [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": port} for port in (9091, 9096, 9097, 9098)]
        peers.append({"namespace": "kube-system", "podLabels": {"component": "kube-apiserver"}, "port": 6443})
        values["assignmentController"] = {"enabled": True, "image": image, "sourceRevision": REVISION,
            "enrollmentRelease": release, "enrollmentSecret": credential, "materialFiles": {**files, "config.json": json.dumps(config)},
            "egressPeers": peers,
        }

    def test_proxy_render_consumes_the_exact_wal_record_and_separates_mounts(self):
        values, policy, _, intake = self.install_wal_fixture()
        release = self.render(values)
        self.assertEqual([name for kind, name in release if kind == "Deployment"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in release} & {"ServiceAccount", "Job", "Pod", "CronJob"})
        pod = release["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-proxy")
        owner, = pod["containers"]
        start, = pod["initContainers"]
        self.assertEqual(owner["image"], IMAGE)
        self.assertEqual(start["image"], values["walOwner"]["image"])
        self.assertEqual(start["args"], ["genesis", "--config", "/var/run/iori/wal-genesis/config.json"])
        self.assertEqual([mount["name"] for mount in start["volumeMounts"]], ["genesis-material"])
        self.assertNotIn("genesis-material", [mount["name"] for mount in owner["volumeMounts"]])
        self.assertEqual(pod["nodeSelector"]["kubernetes.io/hostname"], "iori-control-plane")
        volumes = {item["name"]: item for item in pod["volumes"]}
        init_sources = volumes["genesis-material"]["projected"]["sources"]
        reader_sources = volumes["postgres-wal"]["projected"]["sources"]
        consumer = "tls-iori-postgres-wal-genesis-consumer"
        self.assertIn(consumer, [item["secret"]["name"] for item in init_sources if "secret" in item])
        self.assertNotIn(consumer, [item["secret"]["name"] for item in reader_sources if "secret" in item])
        for sources in (init_sources, reader_sources):
            self.assertEqual([source["serviceAccountToken"] for source in sources if "serviceAccountToken" in source],
                             [{"expirationSeconds": 600, "path": "token"}])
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
        volumes = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"]}
        def refs(volume, kind):
            return {source[kind]["name"]: source[kind]["items"] for source in volumes[volume] if kind in source}

        reader = refs("material", "secret")
        genesis = refs("genesis-material", "secret")
        self.assertEqual(reader["tls-wal-owner"], [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ])
        self.assertNotIn("tls-wal-owner", genesis)
        self.assertNotIn("tls-iori-postgres-wal-genesis-consumer", reader)
        self.assertIn("tls-iori-postgres-wal-genesis-consumer", genesis)
        config = refs("material", "configMap")
        self.assertEqual(config["bao-certificates-trust"], [{"key": "wal-client.ca.crt", "path": "client-ca.crt"}])
        material, = [name for name in config if name.startswith("iori-wal-owner-config-")]
        self.assertEqual(config[material], [{"key": "config.json", "path": "config.json"}])
        self.assertEqual(refs("genesis-material", "configMap")[material], [{"key": "genesis.json", "path": "config.json"}])
        self.assertTrue(docs["ConfigMap", material]["immutable"])
        self.assertEqual(set(docs["ConfigMap", material]["data"]), {"config.json", "genesis.json"})
        self.assertEqual(json.loads(docs["ConfigMap", material]["data"]["config.json"])["callerUri"],
                         values["walOwner"]["callerUri"])

        for field, supplied in (("materialFiles", {"tls.key": "fixture-private-input"}),
                                ("materialBinaryFiles", {"tls.key": "Zml4dHVyZQ=="}), ("materialFiles", [])):
            with self.subTest(field=field, value_type=type(supplied)):
                invalid = deepcopy(values)
                invalid["walOwner"][field] = supplied
                self.render(invalid, release=name, expected=f"walOwner.{field} rejects inline material")

        self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/bao-certificates-trust"]["immutable"] = False
        self.render(values, release=name, expected="requires immutable prt-iori/bao-certificates-trust")

    def enable_fence_profile(self, values):
        values["walOwner"].setdefault("allowedCallers", {})["workloadFenceReadback"] = {
            "uri": "spiffe://fixture.test/ns/prt-iori/sa/iori-workload-fence-readback", "spkiSha256": "8" * 64,
        }
        values["proxy"]["fence"] = {
            "enabled": True, "sourceRevision": REVISION, "targetId": "workloads", "controllerId": "installation-controller",
            "clusterId": "kind-cluster", "systemAccountId": "acc00000000000000001",
            "readers": {"aclController": "spiffe://fixture.test/acl-controller", "api": "spiffe://fixture.test/api"},
            "kubernetes": {"apiServerIP": "10.96.0.1", "apiServerEndpoints": [{"ip": "172.18.0.2", "port": 6443}]},
            "walPeerUri": "spiffe://fixture.test/wal-owner",
            "materialFiles": {key: f"fence {key}" for key in (
                "tls.crt", "tls.key", "client-ca.crt", "wal-client.crt", "wal-client.key", "wal-ca.crt",
            )},
        }

    def enable_native_acl_profile(self, values):
        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["runtimeBindingAuthority"] = deepcopy(config["candidateAuthority"])
        config["nativeWorkloads"] = {
            "subjectTokenAudience": "urn:iori:pod",
            "fence": {"peerUri": "spiffe://fixture.test/proxy-fence"},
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
        container, = spec["containers"]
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
        material, *database, token, kube_ca = volumes["kubernetes"]["projected"]["sources"]
        self.assert_postgres_projection(database, "fence", "iori_workload_fence_reader", "fence.dsn", mount)
        self.assertEqual(token["serviceAccountToken"], {"expirationSeconds": 600, "path": "kube-token"})
        self.assertEqual(kube_ca["configMap"]["name"], "kube-root-ca.crt")
        material = docs["Secret", material["secret"]["name"]]
        self.assertTrue(material["immutable"])
        cfg = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(cfg, {
            "version": 1, "installationId": "iori-mvp", "targetId": "workloads", "timeout": "3s",
            "kubernetes": {"origin": "https://10.96.0.1:443", "caFile": f"{mount}/kube-ca.crt", "tokenFile": f"{mount}/kube-token"},
            "listener": {"listen": {"address": ":14443", "certificateFile": f"{mount}/tls.crt", "keyFile": f"{mount}/tls.key",
                                    "clientCAFile": f"{mount}/client-ca.crt"}},
            "fence": {"controllerId": "installation-controller", "install": {
                "clusterId": "kind-cluster", "systemAccountId": "acc00000000000000001",
                "readerUris": ["spiffe://fixture.test/acl-controller", "spiffe://fixture.test/api"],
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
        net = docs["NetworkPolicy", "iori-proxy"]["spec"]
        sources = [rule["from"] for rule in net["ingress"] if rule["ports"] == [{"port": "workload-fence", "protocol": "TCP"}]]
        self.assertEqual(sources, [[
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-acl-controller",
                "app.kubernetes.io/instance": "iori-acl-controller", "app.kubernetes.io/component": "vault-projection-reconcile"}}},
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}}},
        ]])
        peer = {"podSelector": {"matchLabels": service["selector"]}}
        self.assertIn({"to": [peer], "ports": [{"protocol": "TCP", "port": 10443}]}, net["egress"])
        wal_ingress, = [rule for rule in net["ingress"] if rule["ports"] == [{"port": "postgres-wal", "protocol": "TCP"}]]
        self.assertIn(peer, wal_ingress["from"])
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
        self.render(bad, expected="dedicated pinned WAL caller workloadFenceReadback")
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
        api_config = self.enable_registration_login_fixture(values)
        self.enable_native_acl_profile(values)
        fence = values["proxy"]["fence"]
        fence["clusterId"] = api_config["runtime"]["workloadEnrollment"]["clusterId"]
        fence["readers"]["workloadGuard"] = "spiffe://fixture.test/workload-guard-fence"
        fence["readers"]["projectionProof"] = "spiffe://fixture.test/proof-fence"
        reconciler_uri = "spiffe://fixture.test/acl-api"
        proof_uri = "spiffe://fixture.test/proof-api"
        api_config["vaultProjectionAuthority"] = {
            "callerUris": [reconciler_uri, proof_uri],
            "nativeWorkloads": {
                "callerUri": reconciler_uri, "proofCallerUri": proof_uri, "controllerSubjectId": "sva00000000000000001",
                "componentId": "app", "profileId": "protected", "profileDigest": "sha256:" + "8" * 64,
                "fence": {"peerUri": "spiffe://fixture.test/proxy-fence"},
            },
        }
        values["api"]["materialFiles"]["config.json"] = json.dumps(api_config)
        proof_options = values["vaultProjection"]["proof"]
        proof_config = json.loads(proof_options["configurationJSON"])
        reconcile_options = values["vaultProjection"]["reconcile"]
        reconcile_config = json.loads(reconcile_options["configurationJSON"])
        proof_config["runtimeBindingAuthority"] = reconcile_config["runtimeBindingAuthority"]
        proof_config["nativeWorkloads"] = reconcile_config["nativeWorkloads"]
        proof_config["proof"]["planPolicyCallerUri"] = "spiffe://fixture.test/controller-plan-policy"
        proof_options["configurationJSON"] = json.dumps(proof_config)
        proof_options["additionalEgressPeers"] = deepcopy(reconcile_options["additionalEgressPeers"])
        wal_callers = values["walOwner"]["allowedCallers"]
        wal_callers["vaultWorkloadGuard"] = {
            "uri": f"spiffe://fixture.test/ns/{NAMESPACE}/sa/iori-vault-workload-route", "spkiSha256": "0a" * 32,
        }
        mount = "/var/run/iori/vault-workload-route"
        origin = "https://openbao.prt-openbao.svc.cluster.local:8200"
        issuer = "https://kaname.fixture.test"
        def tls(name):
            return {key: f"{mount}/{name}.{suffix}" for key, suffix in (
                ("certificateFile", "crt"), ("keyFile", "key"), ("caFile", "ca"),
            )}

        def owner(name):
            return {"peerUri": f"spiffe://fixture.test/{name}", "tls": tls(name)}

        files = {name: f"guard {name}" for name in ("tls.crt", "tls.key", "client-ca.crt", "delivery-ca.crt")}
        for name in ("kaname", "wal", "projection", "fence", "target"):
            files.update({f"{name}.{suffix}": f"guard {name}.{suffix}" for suffix in ("crt", "key", "ca")})
        public_key = "a" * 43
        config = {
            "version": 1, "installationId": values.get("installationId", "iori-mvp"), "timeout": "3s",
            "callerUri": f"spiffe://fixture.test/ns/{NAMESPACE}/sa/iori-workload-delivery-owner",
            "kanameIssuer": issuer,
            "kaname": {
                "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect",
                "iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091", "audience": origin + "/workload",
                "tls": tls("kaname"), "timeout": "3s",
            },
            "vault": {"origin": origin, "kvMount": "iori", "openBao": {
                "authMount": "iori-workload", "role": "kaname", "revisionDigest": "sha256:" + "9" * 64,
            }},
            "wal": {"profile": "kind-single-node", "timeout": "3s", "owner": {
                "origin": "https://iori-wal-owner.prt-iori.svc.cluster.local:443", **owner("wal"),
            }},
            "proof": {
                "profileId": "protected", "profileDigest": "sha256:" + "8" * 64,
                "audience": "https://iori-vault-workload-route.prt-iori.svc.cluster.local:443",
                "key": {"publicKey": public_key, "issuer": "delivery", "keyId": "delivery-v1"},
            },
            "nativeObservation": {
                "witnessPublicKey": public_key, "subjectTokenAudience": "urn:iori:workload",
                "deliveryCaFile": f"{mount}/delivery-ca.crt",
                "fence": owner("fence"), "target": owner("target"), "projection": owner("projection"),
                "render": {"readOnlyRootFilesystem": True},
            },
        }
        values["proxy"]["workloadGuard"] = {
            "enabled": True, "configurationJSON": json.dumps(config), "materialFiles": files,
            "planPolicyCallerUri": "spiffe://fixture.test/workload-guard-plan-policy",
            "targetCallerUri": "spiffe://fixture.test/workload-guard-target",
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
        self.assertEqual([container["name"] for container in proxy["containers"]], ["iori-proxy"])
        self.assertNotIn(("Deployment", "iori-vault-workload-route"), docs)
        self.assertNotIn(("Job", "iori-vault-workload-route"), docs)
        self.assertEqual(proxy["serviceAccountName"], "iori-proxy")
        self.assertFalse(proxy["automountServiceAccountToken"])
        guard = next(volume["projected"]["sources"] for volume in proxy["volumes"] if volume["name"] == "openbao-workload")
        secret, *database, zot_token, token, kube_ca = guard
        mount = "/var/run/iori/vault-workload-route"
        self.assert_postgres_projection(database[:3], "guard", "iori_vault_workload_guard", "attempt.dsn", mount)
        self.assert_postgres_projection(database[3:], "guard-witness", "iori_workload_fence_reader", "witness.dsn",
                                        mount, leaf="witness-postgres", ca=False)
        self.assertEqual(zot_token, ZOT_TOKEN)
        self.assertEqual(token, {"serviceAccountToken": {"expirationSeconds": 600, "path": "kube-token"}})
        self.assertEqual(kube_ca["configMap"]["name"], "kube-root-ca.crt")
        config = json.loads(b64decode(docs["Secret", secret["secret"]["name"]]["data"]["config.json"]))
        self.assertEqual(config["listen"]["address"], ":15443")
        self.assertNotEqual(config["proof"]["profileDigest"], config["vault"]["profileDigest"])
        self.assertEqual(config["proof"]["profileDigest"], original["proof"]["profileDigest"])
        self.assertEqual(config["proof"]["clusterId"], values["proxy"]["fence"]["clusterId"])
        self.assertTrue(config["database"]["dsnFile"].endswith("/attempt.dsn"))
        self.assertTrue(config["nativeObservation"]["planDatabase"]["dsnFile"].endswith("/witness.dsn"))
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
        proof_secret = volumes_by_name["vault-projection-proof"]["projected"]["sources"][0]["secret"]["name"]
        proof = json.loads(b64decode(docs["Secret", proof_secret]["data"]["config.json"]))["proof"]
        self.assertEqual(proof["planPolicyCallerUri"], "spiffe://fixture.test/controller-plan-policy")
        self.assertEqual(proof["runtimePlanPolicyCallerUri"], readers["planPolicyCallerUri"])
        self.assertNotIn(readers["planPolicyCallerUri"], proof["callers"])
        proof_ingress = next(rule for rule in docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
                             if rule["ports"] == [{"protocol": "TCP", "port": "vault-proof"}])
        self.assertIn({"podSelector": {"matchLabels": selector}}, proof_ingress["from"])
        api = json.loads(b64decode(docs["Secret", "iori-api-material"]["data"]["config.json"]))
        authority = api["vaultProjectionAuthority"]
        self.assertEqual(authority["nativeWorkloads"]["runtimeCallerUri"], readers["targetCallerUri"])
        self.assertNotIn(readers["targetCallerUri"], authority["callerUris"])
        projection_ingress = next(rule for rule in docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
                                  if rule["ports"] == [{"protocol": "TCP", "port": 11443}])
        self.assertIn({"podSelector": {"matchLabels": selector}}, projection_ingress["from"])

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
                material = docs["Secret", sources[0]["secret"]["name"]]["data"]
                config = json.loads(b64decode(material["config.json"]))[field]
                self.assert_zot_reader(config.get("registry", config), material, sources, mount)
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
        same_plan["proxy"]["workloadGuard"]["planPolicyCallerUri"] = "spiffe://fixture.test/controller-plan-policy"
        self.render(same_plan, release="iori", expected="separate from existing Vault proof callers")
        values["proxy"]["workloadGuard"]["targetCallerUri"] = "spiffe://fixture.test/proof-api"
        self.render(values, release="iori", expected="separate from existing API projection callers")

    def enable_workload_delivery(self, values, guard):
        mount = "/var/run/iori/workload-delivery-owner"
        files = {key: f"delivery {key}" for key in ("tls.crt", "tls.key")}

        def tls(name):
            result = {}
            for key, suffix in (("certificateFile", "crt"), ("keyFile", "key"), ("caFile", "ca")):
                filename = f"{name}.{suffix}"
                files[filename] = f"delivery {filename}"
                result[key] = f"{mount}/{filename}"
            return result

        config = {
            "version": 1, "installationId": guard["installationId"], "timeout": guard["timeout"],
            "kanameIssuer": guard["kanameIssuer"], "kaname": {**guard["kaname"], "tls": tls("kaname")},
            "tokenReview": {"issuer": "https://kubernetes.default.svc.cluster.local"},
            "guard": {"peerUri": "spiffe://fixture.test/workload-guard", "tls": tls("guard")},
            "signer": {"issuer": guard["proof"]["key"]["issuer"], "keyId": guard["proof"]["key"]["keyId"],
                       "seedFile": f"{mount}/proof.seed"},
        }
        values["proxy"]["workloadDelivery"] = {
            "enabled": True, "configurationJSON": json.dumps(config), "materialFiles": files,
            "materialBinaryFiles": {"proof.seed": b64encode(bytes(range(32))).decode()},
        }
        return config

    def test_native_workload_delivery_and_guard_share_the_existing_proxy(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        guard = self.enable_workload_guard(values)
        self.enable_workload_delivery(values, guard)
        runtime_class = yaml.safe_load(KIND.read_text())["nativeWorkloadRuntimeClass"]
        values["nativeWorkloadRuntimeClass"] = runtime_class
        docs = self.render(values, release="iori")
        self.assertEqual([doc for (kind, _), doc in docs.items() if kind == "RuntimeClass"], [{
            "apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
            "metadata": {"name": runtime_class["name"]}, "handler": runtime_class["handler"],
        }])
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual([container["name"] for container in pod["containers"]], ["iori-proxy"])
        self.assertNotIn(("Deployment", "iori-workload-delivery-owner"), docs)
        self.assertNotIn(("Job", "iori-workload-delivery-owner"), docs)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        config_name = volumes["proxy-config"]["configMap"]["name"]
        config = json.loads(docs["ConfigMap", config_name]["data"]["config.json"])
        self.assertEqual({listener["mode"] for listener in config["listeners"]}, {
            "registry", "route-reference", "openbao-user", "vault-projection-proof", "kubernetes",
            "openbao-workload", "workload-delivery", "postgres-wal",
        })

        def material(mode):
            name = volumes[mode]["projected"]["sources"][0]["secret"]["name"]
            return docs["Secret", name]["data"]

        delivery_files = material("workload-delivery")
        guard_files = material("openbao-workload")
        delivery = json.loads(b64decode(delivery_files["config.json"]))
        guard_config = json.loads(b64decode(guard_files["config.json"]))
        self.assertEqual(delivery["nativeObservation"], guard_config["nativeObservation"])
        expected_render = {"readOnlyRootFilesystem": True, "runtimeClassName": runtime_class["name"]}
        self.assertEqual(delivery["nativeObservation"]["render"], expected_render)
        for mode in ("proof", "reconcile"):
            with self.subTest(mode=mode):
                prefix = f"iori-vault-projection-{mode}-material-"
                files, = [doc["data"] for (kind, name), doc in docs.items()
                          if kind == "Secret" and name.startswith(prefix)]
                config = json.loads(b64decode(files["config.json"]))
                self.assertEqual(config["nativeWorkloads"]["render"], expected_render)
        self.assertEqual(delivery["nativeObservation"]["deliveryOrigin"],
                         "https://iori-workload-delivery-owner.prt-iori.svc.cluster.local")
        self.assertNotEqual(delivery["nativeObservation"]["vaultProfileDigest"], guard_config["vault"]["profileDigest"])
        route, = delivery["routes"]
        self.assertEqual(route["proofAudience"], guard_config["proof"]["audience"])
        self.assertEqual(route["proofAudience"], "https://iori-vault-workload-route.prt-iori.svc.cluster.local:443")
        self.assertEqual(route["guard"]["origin"], "https://iori-vault-workload-route.prt-iori.svc.cluster.local")
        self.assertEqual(delivery["observationVault"]["kvMount"], guard_config["vault"]["kvMount"])
        self.assertEqual(delivery["tokenReview"], {"issuer": "https://kubernetes.default.svc.cluster.local"})
        self.assertEqual(delivery["listen"]["address"], ":16443")
        self.assertEqual(b64decode(delivery_files["proof.seed"]), bytes(range(32)))
        self.assertNotIn("proof.seed", guard_files)
        self.assertEqual(len(volumes["workload-delivery"]["projected"]["sources"]), 1)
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
        guard = self.enable_workload_guard(values)
        config = self.enable_workload_delivery(values, guard)
        config["signer"]["keyId"] = "different"
        values["proxy"]["workloadDelivery"]["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="its pinned signer issuer and key ID")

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

    def test_proxy_fence_shares_existing_vault_proxy_and_acl_network(self):
        values = self.install_vault_fixture(workload_contracts=True)
        self.enable_fence_profile(values)
        docs = self.render(values, release="iori")
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual([item["name"] for item in pod["containers"]], ["iori-proxy"])
        volumes = {v["name"]: v for v in pod["volumes"]}
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"]
        self.assertEqual({item["mode"] for item in json.loads(proxy_config)["listeners"]}, {
            "registry", "route-reference", "openbao-user", "vault-projection-proof", "kubernetes", "postgres-wal",
        })
        selector = docs["Service", "iori-workload-fence-readback"]["spec"]["selector"]
        network = docs["NetworkPolicy", "iori-vault-projection-reconcile"]["spec"]
        self.assertIn({"to": [{"podSelector": {"matchLabels": selector}}], "ports": [{"protocol": "TCP", "port": 14443}]},
                      network["egress"])
        database = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])
        self.assertIn(selector, database["clients"])

        proof_reader = deepcopy(values)
        proof_reader["proxy"]["fence"]["readers"]["projectionProof"] = "spiffe://fixture.test/projection-fence-reader"
        proof_docs = self.render(proof_reader, release="iori")
        proof_selector = proof_docs["Service", "iori-vault-projection-proof"]["spec"]["selector"]
        network = proof_docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        fence, = [rule for rule in network if rule["ports"] == [{"port": "workload-fence", "protocol": "TCP"}]]
        self.assertIn({"podSelector": {"matchLabels": proof_selector}}, fence["from"])
        self.assertNotIn(("Deployment", "iori-workload-fence-readback"), proof_docs)

        native = deepcopy(values)
        self.enable_native_acl_profile(native)
        self.render(native, release="iori", expected="requires the API native workload profile")

        del values["proxy"]["fence"]["readers"]["aclController"]
        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["workloads"] = [{"deployment": {"fenceOwner": {
            "origin": "https://iori-workload-fence-readback.prt-iori.svc.cluster.local:443",
        }}}]
        reconcile["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="ACL controller requires its exact proxy.fence reader role")

    def test_one_iori_release_creates_closed_clients_and_orders_both_pods(self):
        values, _, admission, intake = self.install_wal_fixture()
        values["api"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION,
                         "database": {"kindGenesis": True}}
        docs = self.render(values, release="iori")
        self.assertFalse(admission["spec"]["active"], "fixture must not publish a previous WAL receipt")
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual([c["name"] for c in proxy["initContainers"]], ["genesis", "open-database-clients"])
        self.assertEqual([c["name"] for c in api["initContainers"]], ["wait-database-clients", "iori-migrate"])
        self.assertNotIn("--open", api["initContainers"][0]["args"])
        self.assertIn("--open", proxy["initContainers"][1]["args"])
        for pod in api, proxy:
            for container in pod["containers"]:
                self.assertNotIn("database-clients", [m["name"] for m in container["volumeMounts"]])
            sources = next(v for v in pod["volumes"] if v["name"] == "database-clients")["projected"]["sources"]
            self.assertEqual([list(source)[0] for source in sources],
                             ["configMap", "configMap", "configMap", "serviceAccountToken"])
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        for role, verbs in (("reader", ["get"]), ("opener", ["get", "update"])):
            rule = docs["Role", f"iori-postgres-clients-{role}"]["rules"][0]
            self.assertEqual(rule, {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"],
                                    "resourceNames": ["iori-postgres-clients"], "verbs": verbs})
        binding = docs["ValidatingAdmissionPolicyBinding", "iori-kind-database-clients"]["spec"]
        self.assertEqual(binding["paramRef"], {"name": "iori-mvp", "namespace": NAMESPACE,
                                               "parameterNotFoundAction": "Deny"})
        policy = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        conditions = " ".join(item["expression"] for item in policy["validations"])
        self.assertIn(json.loads(intake["data"]["intake.json"])["identity"], conditions)
        self.assertIn("params.spec.generation == '1' && params.spec.active", conditions)
        self.assertIn("!has(oldObject.spec.ingress) || size(oldObject.spec.ingress) == 0", conditions)
        self.assertIn("object.spec.ingress[0].ports[0].port == 5432", conditions)

    def test_openbao_readback_publisher_reads_kubernetes_credentials_from_mount(self):
        docs = self.render(self.install_vault_fixture(), release="iori")
        scripts = docs["ConfigMap", "iori-vault-projection-readback-scripts"]["data"]
        readback, = docs["Deployment", "iori-acl-controller"]["spec"]["template"]["spec"]["initContainers"]
        mounts = {mount["name"]: mount["mountPath"] for mount in readback["volumeMounts"]}
        env = {entry["name"]: entry["value"] for entry in readback["env"]}
        with TemporaryDirectory(dir=self.work.name) as directory:
            root = Path(directory)
            run, trust, kube = (root / name for name in ("run", "trust", "kube"))
            for mount in (run, trust, kube):
                mount.mkdir()
            for name in ("verify-projection.py", "verify_jwt_profile.py"):
                (run / name).write_text(scripts[name])
            (trust / "expected.json").write_text("{}")
            (trust / "openbao.crt").write_text("-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n")
            (kube / "token").write_text("fixture-token\n")
            source = scripts["publish.py"].replace(mounts["verifier-scripts"], str(run))
            source = source.replace(mounts["verifier-kubernetes"], str(kube))
            publisher = {"__name__": "publication_fixture"}
            with patch.object(sys, "path", sys.path.copy()), patch.dict(sys.modules), patch.dict(os.environ, env):
                exec(source, publisher)
                native = publisher["native"]
                context = object()
                receipt_read = Mock(side_effect=StopIteration)
                with (
                    patch.object(native, "TRUST", trust),
                    patch.object(native, "certificate_parts", return_value=(None, b"fixture", None)),
                    patch.object(publisher["ssl"], "create_default_context", return_value=context) as trust_from,
                    patch.dict(publisher, {"read_receipt": receipt_read}),
                ):
                    with self.assertRaises(StopIteration):
                        publisher["main"]()
                trust_from.assert_called_once_with(cafile=kube / "ca.crt")
                receipt_read.assert_called_once_with(
                    env["IORI_PROJECTION_KUBE_IP"], context, {"Authorization": "Bearer fixture-token"},
                    env["IORI_PROJECTION_RELEASE"], env["IORI_PROJECTION_INPUT_DIGEST"],
                )

    def test_one_iori_release_serves_vault_proof_after_genesis_and_keeps_acl_separate(self):
        values = self.install_vault_fixture()
        docs = self.render(values, release="iori")
        proof = "iori-vault-projection-proof"
        reconciler = "iori-vault-projection-reconcile"
        self.assertNotIn(("Deployment", proof), docs)
        self.assertNotIn(("ServiceAccount", proof), docs)
        self.assertNotIn(("NetworkPolicy", proof), docs)
        self.assertFalse({kind for kind, _ in docs} & {"Pod", "Job", "CronJob"})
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
                         ["openbao-agent", "genesis", "open-database-clients"])
        container, = pod["containers"]
        self.assertIn({"name": "vault-proof", "containerPort": 12443, "protocol": "TCP"}, container["ports"])
        for init in pod["initContainers"]:
            self.assertFalse({"openbao-readback", "vault-projection-proof"} & {m["name"] for m in init["volumeMounts"]})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["openbao-readback"]["configMap"], {
            "name": "openbao-iori-projection-cert-profile", "optional": True, "defaultMode": 0o440,
            "items": [{"key": "profile.json", "path": "profile.json"}],
        })
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertTrue(mounts["openbao-readback"]["readOnly"])
        self.assertEqual(mounts["openbao-readback"]["mountPath"], "/run/iori/openbao-readback")
        self.assertEqual(mounts["vault-projection-proof"]["mountPath"], "/run/iori/vault-projection-proof")
        self.assertTrue(mounts["vault-projection-proof"]["readOnly"])
        sources = volumes["vault-projection-proof"]["projected"]["sources"]
        self.assert_postgres_projection(sources[1:], "projection-proof", "iori_vault_projection_proof", "projection.dsn",
                                        "/run/iori/vault-projection-proof")
        material = docs["Secret", sources[0]["secret"]["name"]]
        self.assertTrue(material["immutable"])
        self.assertEqual(b64decode(material["data"]["tls.key"]), b"fixture-proof-key")
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["proof"]["listen"]["address"], ":12443")
        self.assertEqual(config["vault"]["openBaoReadbackFile"], "/run/iori/openbao-readback/profile.json")
        self.assertEqual(config["vault"]["openBaoReadbackSubjects"], [])
        self.assertNotIn("catalogFile", config)
        jwt_profile = {
            "authMount": "iori-kind", "role": "kaname", "revisionDigest": "sha256:" + "e" * 64,
            "namespaceId": "root", "issuer": "https://kaname.fixture.test",
            "jwksUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json",
            "jwksCaPem": "-----BEGIN CERTIFICATE-----\nkaname-ca\n-----END CERTIFICATE-----\n",
            "audiences": ["https://openbao.prt-openbao.svc.cluster.local:8200"],
            "supportedAlgorithms": ["ES256"], "tokenTtlSeconds": 5, "local": False,
        }
        self.assertEqual(config["vault"]["openBao"], jwt_profile)
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"]
        listeners = {item["mode"]: item for item in json.loads(proxy_config)["listeners"]}
        self.assertEqual(list(listeners), ["registry", "route-reference", "openbao-user", "vault-projection-proof", "postgres-wal"])
        self.assertEqual(listeners["vault-projection-proof"]["configFile"], "/run/iori/vault-projection-proof/config.json")

        acl_spec = docs["Deployment", "iori-acl-controller"]["spec"]
        acl_selector = {"app.kubernetes.io/name": "iori-acl-controller", "app.kubernetes.io/instance": "iori-acl-controller",
                        "app.kubernetes.io/component": "vault-projection-reconcile"}
        self.assertEqual(acl_spec["selector"]["matchLabels"], acl_selector)
        self.assertEqual(docs["NetworkPolicy", reconciler]["spec"]["podSelector"]["matchLabels"], acl_selector)
        acl = acl_spec["template"]["spec"]
        self.assertNotIn(("ServiceAccount", "iori-acl-controller"), docs)
        self.assertEqual(acl["serviceAccountName"], reconciler)
        readback, = acl["initContainers"]
        self.assertEqual(readback["name"], "openbao-readback")
        self.assertEqual(readback["command"], ["python3", "-IB", "/etc/iori-run/publish.py"])
        self.assertIn({"name": "verifier-kubernetes", "mountPath": "/etc/iori-kube", "readOnly": True}, readback["volumeMounts"])
        self.assertIn({"name": "verifier-identity", "mountPath": "/etc/iori-verifier", "readOnly": True}, readback["volumeMounts"])
        self.assertNotIn("verifier-kubernetes", [item["name"] for item in acl["containers"][0]["volumeMounts"]])
        self.assertNotIn("verifier-identity", [item["name"] for item in acl["containers"][0]["volumeMounts"]])
        acl_material = next(item for item in acl["volumes"] if item["name"] == "material")["projected"]["sources"]
        self.assertTrue(acl_material[0]["secret"]["name"].startswith(f"{reconciler}-material-"))
        self.assert_postgres_projection(acl_material[1:], "projection-reconcile", "iori_vault_projection_reconcile",
                                        "projection.dsn", "/run/iori/vault-projection-reconcile")
        acl_secret = docs["Secret", acl_material[0]["secret"]["name"]]
        acl_config = json.loads(b64decode(acl_secret["data"]["config.json"]))
        self.assertEqual(acl_config["vault"]["openBao"], jwt_profile)
        self.assertEqual(docs["Role", "iori-vault-projection-readback"]["rules"], [{"apiGroups": [""], "resources": ["configmaps"],
            "resourceNames": ["openbao-iori-projection-cert-profile"], "verbs": ["get", "update"],
        }])
        self.assertEqual(docs["RoleBinding", "iori-vault-projection-readback"]["subjects"], [
            {"kind": "ServiceAccount", "name": reconciler, "namespace": NAMESPACE},
        ])
        self.assertNotIn("data", docs["ConfigMap", "openbao-iori-projection-cert-profile"])
        receipt_labels = docs["ConfigMap", "openbao-iori-projection-cert-profile"]["metadata"]["labels"]
        self.assertEqual(receipt_labels["iori.pro-robotech.io/openbao-projection-ready"], "false")
        self.assertEqual(receipt_labels["app.kubernetes.io/instance"], reconciler)

        ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        proof_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "vault-proof"}])
        route_selector = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                          "iori.pro-robotech.io/vault-route": "true"}
        api_selector = {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}
        self.assertEqual(proof_ingress["from"], [{"podSelector": {"matchLabels": peer}} for peer in (api_selector, route_selector)])
        wal_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}])
        for peer in (selector, route_selector, acl_selector):
            self.assertIn({"podSelector": {"matchLabels": peer}}, wal_ingress["from"])
        route_ingress = next(rule for rule in ingress if {"protocol": "TCP", "port": "vault-route"} in rule["ports"])
        self.assertEqual(route_ingress["from"], [{"podSelector": {"matchLabels": api_selector}}])
        api_ingress = docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        projection_ingress = next(rule for rule in api_ingress if rule["ports"] == [{"protocol": "TCP", "port": 11443}])
        self.assertEqual(projection_ingress["from"], [{"podSelector": {"matchLabels": peer}} for peer in (selector, acl_selector)])
        route_egress = docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                               "podSelector": {"matchLabels": selector}}],
                       "ports": [{"protocol": "TCP", "port": 12443}]}, route_egress)
        database_clients = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])["clients"]
        self.assertEqual(database_clients, [api_selector, route_selector, selector, acl_selector])
        admission = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        for peer in (selector, route_selector, acl_selector):
            exact_selector = json.dumps(peer, separators=(",", ":"), sort_keys=True)
            self.assertTrue(any(exact_selector in item["expression"] for item in admission["validations"]))

    def test_one_iori_release_has_five_workloads_and_projects_only_cli_ids_to_proxy_main(self):
        values = self.install_vault_fixture()
        values["registryOwner"].pop("emptyScopes")
        self.enable_cli_login_fixture(values)
        self.enable_admin_and_cold_controller_fixture(values)
        wal_caller = {
            "uri": "spiffe://fixture.test/ns/prt-iori/sa/iori-controller-wal", "spkiSha256": "f1" * 32,
        }
        values["walOwner"]["allowedCallers"]["assignmentController"] = wal_caller
        docs = self.render(values, release="iori", base_values=KIND)
        controller_peer = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller",
        }}}
        proxy_peer = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
        }}}
        proxy_ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        wal_ingress, = [rule for rule in proxy_ingress if rule["ports"] == [{"port": "postgres-wal", "protocol": "TCP"}]]
        self.assertIn(controller_peer, wal_ingress["from"])
        controller_egress = docs["NetworkPolicy", "iori-controller"]["spec"]["egress"]
        self.assertIn({"to": [proxy_peer], "ports": [{"protocol": "TCP", "port": 10443}]}, controller_egress)
        volumes = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]["volumes"]
        wal_material = next(volume["projected"]["sources"][0]["configMap"]["name"] for volume in volumes
                            if volume["name"] == "postgres-wal")
        wal_config = json.loads(docs["ConfigMap", wal_material]["data"]["config.json"])
        self.assertEqual(wal_config["allowedCallers"]["assignmentController"], wal_caller)
        route = "iori-vault-route"
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn((kind, route), docs)
        controller_kinds = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
        self.assertEqual({(kind, name) for kind, name in docs if kind in controller_kinds}, {
            ("Deployment", "iori-api"), ("Deployment", "iori-controller"), ("Deployment", "iori-acl-controller"),
            ("Deployment", "iori-proxy"), ("StatefulSet", "iori-admin"),
        })
        self.assertNotIn(("PersistentVolumeClaim", "iori-controller-state"), docs)
        controller = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        self.assertEqual([item["name"] for item in controller["initContainers"]], ["enroll"])
        self.assertFalse(controller["automountServiceAccountToken"])
        self.assertEqual(controller["serviceAccountName"], "iori-controller-enrollment")
        controller_main, = controller["containers"]
        self.assertIn("installation", controller_main["readinessProbe"]["exec"]["command"])
        self.assertEqual({mount["name"] for mount in controller_main["volumeMounts"]}, {"material", "credential", "ops"})
        admin = docs["StatefulSet", "iori-admin"]["spec"]["template"]["spec"]
        self.assertEqual(admin["serviceAccountName"], "iori-admin")
        self.assertFalse(admin["automountServiceAccountToken"])
        self.assertNotIn("volumes", admin)
        admin_permissions = docs["Role", "iori-admin-exec"]["rules"]
        self.assertEqual([rule["resourceNames"] for rule in admin_permissions], [["iori-admin-0"], ["iori-admin-0"]])
        maintenance = json.loads(b64decode(docs["Secret", "iori-api-material"]["data"]["config.json"]))["maintenance"]
        self.assertEqual(maintenance["listen"]["address"], ":10443")
        self.assertTrue(maintenance["podAccess"])
        self.assertEqual(docs["Service", "iori-api-maintenance"]["spec"]["ports"][0]["port"], 10443)
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        service = docs["Service", route]["spec"]
        self.assertEqual(service, {"type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                         "iori.pro-robotech.io/vault-route": "true"},
            "ports": [{"name": "https", "port": 443, "targetPort": "vault-route", "protocol": "TCP"}],
        })
        self.assertTrue(all(pod["metadata"]["labels"][key] == value for key, value in service["selector"].items()))
        proxy = pod["spec"]
        self.assertEqual([item["name"] for item in proxy["initContainers"]],
                         ["openbao-agent", "genesis", "open-database-clients"])
        for init in proxy["initContainers"]:
            self.assertNotIn("openbao-user", [mount["name"] for mount in init["volumeMounts"]])
        container, = proxy["containers"]
        self.assertIn({"name": "vault-route", "containerPort": 13443, "protocol": "TCP"}, container["ports"])
        self.assertIn({"name": "openbao-user", "mountPath": "/var/run/iori/vault-route", "readOnly": True}, container["volumeMounts"])
        volume = next(volume for volume in proxy["volumes"] if volume["name"] == "openbao-user")
        sources = volume["projected"]["sources"]
        self.assertFalse(any(source.get("secret", {}).get("optional", False) for source in sources[:4]))
        self.assert_postgres_projection(sources[1:4], "route", "iori_vault_route", "route.dsn", "/var/run/iori/vault-route")
        agent_volume = next(v for v in proxy["volumes"] if v["name"] == "openbao-agent")
        self.assertEqual(sources[4], {"configMap": {"name": agent_volume["configMap"]["name"],
                                                   "items": [{"key": "ca.crt", "path": "openbao-ca.crt"}]}})
        self.assertNotIn(("Secret", "iori-vault-request-key"), docs)
        self.assertNotIn(("Secret", KIND_RUNTIME_SECRET), docs)
        for projected, mode in zip(sources[5:], ("primary", "vault"), strict=True):
            source = projected["secret"]
            self.assertEqual(source, {"name": f"fixture-{mode}-oauth", "optional": True,
                                      "items": [{"key": "client-id", "path": f"{mode}-client-id"}]})
            self.assertNotIn("data", docs["Secret", source["name"]])
        material = docs["Secret", sources[0]["secret"]["name"]]
        self.assertTrue(material["immutable"])
        self.assertNotIn("body.key", material["data"])
        self.assertEqual(b64decode(material["data"]["tls.key"]), b"fixture-route-key")
        self.assertFalse({"primary-client-id", "vault-client-id", "oauth-client-secret", "route.dsn"} & set(material["data"]))
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["listen"]["address"], ":13443")
        self.assertEqual(config["proof"]["bodyKeyId"], "v1")
        self.assertEqual(config["proof"]["bodyKeyFile"], f"{OPENBAO_KEY_DIR}/body.key")
        self.assertEqual(config["proof"]["cliClientBindingFiles"], {
            "primaryClientIdFile": "/var/run/iori/vault-route/primary-client-id",
            "vaultClientIdFile": "/var/run/iori/vault-route/vault-client-id",
        })
        api_deployment = docs["Deployment", "iori-api"]["spec"]
        self.assertEqual(api_deployment["replicas"], 2)
        self.assertEqual(api_deployment["strategy"]["type"], "RollingUpdate")
        api_files = docs["Secret", "iori-api-material"]["data"]
        api_config = json.loads(b64decode(api_files["config.json"]))
        self.assertEqual(api_config["cliLogin"]["postgres"]["keys"], {
            "active": "v1", "files": {"v1": f"{OPENBAO_KEY_DIR}/cli-session-v1.key"},
        })
        api = api_deployment["template"]["spec"]
        self.assertEqual(api["serviceAccountName"], "iori-api")
        self.assertFalse(api["automountServiceAccountToken"])
        for binding in ("iori-postgres-clients-reader", "iori-api-oauth-enrollment"):
            self.assertEqual(docs["RoleBinding", binding]["subjects"], [
                {"kind": "ServiceAccount", "name": "iori-api", "namespace": NAMESPACE},
            ])
        protected = api_config["platform"]["vault"]["protected"]
        self.assertEqual(protected["bodyKeyId"], "v1")
        self.assertEqual(protected["bodyKeyFile"], f"{OPENBAO_KEY_DIR}/vault-route-body.key")
        api_agent = next(v["configMap"]["name"] for v in api["volumes"] if v["name"] == "openbao-agent")
        api_hcl = docs["ConfigMap", api_agent]["data"]["agent.hcl"]
        self.assertIn("platform-secrets/data/prt-iori/vault-route-body/v1", api_hcl)
        for filename in OPENBAO_KEY_FILES:
            self.assertIn(f'{OPENBAO_KEY_DIR}/{filename}"', api_hcl)
        self.assertTrue(set(OPENBAO_KEY_FILES).isdisjoint(api_files))
        self.assertNotIn(KIND_RUNTIME_SECRET, json.dumps(api["volumes"]))
        enrollment = docs["Role", "iori-api-oauth-enrollment"]["rules"]
        self.assertFalse(any(KIND_RUNTIME_SECRET in rule.get("resourceNames", []) for rule in enrollment))
        self.assertEqual([init["name"] for init in api["initContainers"]], [
            "openbao-agent", "wait-database-clients", "iori-migrate", "enroll-iori-api-oauth-primary", "enroll-iori-api-oauth-vault",
        ])

    def test_vault_proxy_agent_has_only_the_body_key_and_init_only_identity(self):
        docs = self.render(self.install_vault_fixture(), release="iori")
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(spec["serviceAccountName"], "iori-proxy")
        self.assertFalse(spec["automountServiceAccountToken"])
        agent, *other_inits = spec["initContainers"]
        self.assertEqual(agent["name"], "openbao-agent")
        self.assertEqual(agent["command"], ["/usr/bin/bao"])
        self.assertEqual(agent["args"], ["agent", "-config=/etc/iori-openbao-agent/agent.hcl"])
        openbao = yaml.safe_load((KIND.parent / "openbao.yaml").read_text())["server"]["image"]
        self.assertEqual(agent["image"], f"{openbao['registry']}/{openbao['repository']}:{openbao['tag']}")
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
        values = self.install_vault_fixture()
        for option, contents in (("bodyKeyBase64", b64encode(bytes(range(32))).decode()), ("generateBodyKey", True)):
            with self.subTest(option=option):
                invalid = deepcopy(values)
                invalid["vaultRoute"][option] = contents
                self.render(invalid, release="iori", expected="remove vaultRoute.bodyKeyBase64 and vaultRoute.generateBodyKey")
        invalid = deepcopy(values)
        invalid["vaultRoute"]["materialFiles"]["body.key"] = "fixture-key"
        self.render(invalid, release="iori", expected="must provide named text materials distinct from its projected files")
        invalid = deepcopy(values)
        config = json.loads(invalid["vaultRoute"]["configurationJSON"])
        config["proof"]["bodyKeyFile"] = "/tmp/another-key"
        invalid["vaultRoute"]["configurationJSON"] = json.dumps(config)
        self.render(invalid, release="iori", expected="owns proof.bodyKeyId and proof.bodyKeyFile")
        values["vaultProjection"]["enabled"] = False
        trusted_ca = deepcopy(self.server.documents[OPENBAO_CA_PATH])
        for fault in ("missing", "mutable", "wrong-owner", "extraneous-data"):
            with self.subTest(fault=fault):
                ca = deepcopy(trusted_ca)
                self.server.documents[OPENBAO_CA_PATH] = ca
                error = "must be immutable and owned by Helm release openbao-materials"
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

    def enable_registration_login_fixture(self, values):
        self.enable_cli_login_fixture(values)
        self.enable_admin_and_cold_controller_fixture(values)
        values["admin"].pop("userScenarios")
        self.add_installed_resource("Service", {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "public-gw-envoy", "namespace": "prt-envoy"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.51.17", "selector": {
                "gateway.envoyproxy.io/owning-gateway-name": "public-gw",
                "gateway.envoyproxy.io/owning-gateway-namespace": "prt-envoy",
            }, "ports": [{"port": 443, "targetPort": 10443}, {"port": 9096, "targetPort": 9096}]},
        }, None)
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "kaname-publication-owner", "namespace": "prt-kaname",
                         "labels": {"app.kubernetes.io/managed-by": "Helm"}},
            "data": {"initial-federation.json": json.dumps({
                "issuer": "https://kubernetes.default.svc.cluster.local",
                "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n",
                "clientId": "not-admin-material",
            })},
        }, "kaname")
        options = values["api"]["cliLogin"]
        enrollment = deepcopy(options["vault"]["enrollment"])
        enrollment["clientName"] = "fixture-cli-registration"
        options["registration"] = {"secretName": "fixture-registration-oauth", "enrollment": enrollment}
        material = values["api"]["materialFiles"]
        config = json.loads(material["config.json"])
        for name in ("kaname-ca.crt", "public-gateway-ca.crt"):
            material[name] = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
        issuer = "https://kaname.fixture.test:9096"
        config["runtime"]["kanameIssuer"] = issuer
        config["platform"]["placement"] = {"initialWorkload": {"controllerId": "sva00000000000000001"}}
        for mode in ("primary", "vault"):
            config["cliLogin"][mode]["kaname"].update(issuer=issuer, origin=issuer)
        route = json.loads(values["vaultRoute"]["configurationJSON"])
        route["kanameIssuer"] = issuer
        values["vaultRoute"]["configurationJSON"] = json.dumps(route)
        config["cliLogin"]["registration"] = {
            "origin": "https://registration.fixture.test", "allowedAcrs": ["2", "3"],
            "kaname": {"issuer": issuer, "origin": issuer, "audience": issuer},
        }
        config["runtime"]["workloadEnrollment"] = {
            "clusterId": "kind-iori",
            "vaultAudience": "https://openbao.prt-openbao.svc.cluster.local:8200/workload",
            "kanameRestOrigin": "https://kaname.prt-kaname.svc.cluster.local:9098",
            "kanameRestCaFile": "/var/run/iori/api/kaname-ca.crt",
        }
        material["config.json"] = json.dumps(config)
        configmap = self.server.documents["/api/v1/namespaces/prt-kaname/configmaps/kaname-config"]
        kaname = yaml.safe_load(configmap["data"]["config.yaml"])
        allowed = kaname["authn"]["interactive-client"]["allowed-audiences"]
        allowed.append(issuer)
        configmap["data"]["config.yaml"] = yaml.safe_dump(kaname)
        return config

    def test_registration_login_shares_the_api_pod_and_serves_only_login(self):
        values = self.install_vault_fixture(workload_contracts=True)
        values["registryOwner"].pop("emptyScopes")
        config = self.enable_registration_login_fixture(values)
        docs = self.render(values, release="iori", base_values=KIND)
        admin = docs["StatefulSet", "iori-admin"]["spec"]["template"]["spec"]
        self.assertFalse(admin["automountServiceAccountToken"])
        self.assertEqual(admin["hostAliases"], [{"ip": "10.96.51.17", "hostnames": [
            "iori.fixture.test", "registration.fixture.test", "vault.fixture.test", "kaname.fixture.test"]}])
        main, = admin["containers"]
        self.assertTrue(main["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(admin["initContainers"][0]["command"], ["/iori", "admin", "init-workspace"])
        self.assertEqual(admin["volumes"][0]["emptyDir"], {"medium": "Memory", "sizeLimit": "16Mi"})
        self.assertFalse(any("secret" in v or "projected" in v for v in admin["volumes"]))
        mailbox_ca = next(v["configMap"] for v in admin["volumes"] if v["name"] == "mailbox-ca")
        self.assertEqual(mailbox_ca, {"name": "bao-certificates-trust", "defaultMode": 0o444, "optional": True,
                                      "items": [{"key": "kaname-server.ca.crt", "path": "kaname-server.ca.crt"}]})
        self.assertIn({"name": "mailbox-ca", "mountPath": "/etc/iori-admin-mailbox", "readOnly": True},
                      main["volumeMounts"])
        env = {entry["name"]: entry["value"] for entry in main["env"] if "value" in entry}
        self.assertEqual(env["IORI_ADMIN_MAILBOX_ORIGIN"], "https://kaname-mailbox.prt-kaname.svc.cluster.local")
        self.assertEqual(env["IORI_ADMIN_MAILBOX_CA_FILE"], "/etc/iori-admin-mailbox/kaname-server.ca.crt")
        self.assertEqual(main["volumeMounts"][0]["subPath"], "private")
        refs = [env["valueFrom"]["secretKeyRef"] for env in main["env"] if "valueFrom" in env]
        self.assertEqual(refs, [{"name": f"fixture-{mode}-oauth", "key": "client-id"}
                                for mode in ("primary", "vault", "registration")])
        public = docs["ConfigMap", "iori-admin-public"]
        self.assertTrue(public["immutable"])
        self.assertEqual(set(public["data"]), {"kaname-ca.crt", "public-gateway-ca.crt", "workload.pem"})
        self.assertNotIn("not-admin-material", str(public))
        egress = docs["NetworkPolicy", "iori-admin"]["spec"]["egress"]
        self.assertEqual([[port["port"] for port in rule["ports"]] for rule in egress],
                         [[10443, 9096], [9097], [8025], [10443], [53, 53]])
        self.assertEqual(egress[2], {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "kaname-mailbox",
                                                    "app.kubernetes.io/instance": "kaname-mailbox"}}}],
            "ports": [{"port": 8025, "protocol": "TCP"}],
        })
        rules = docs["Role", "iori-admin-exec"]["rules"]
        self.assertEqual([rule["resources"] for rule in rules], [["pods"], ["pods/exec"], ["pods/portforward"]])
        self.assertTrue(all(rule["resourceNames"] == ["iori-admin-0"] for rule in rules))
        wrong_key = deepcopy(values)
        wrong_key["api"]["materialFiles"]["kaname-ca.crt"] += "-----BEGIN PRIVATE KEY-----\n"
        self.render(wrong_key, release="iori", base_values=KIND, expected="admin requires only public certificates")
        public_gateway = self.server.documents["/api/v1/namespaces/prt-envoy/services/public-gw-envoy"]["spec"]
        public_gateway["ports"][0]["targetPort"] = 443
        self.render(values, release="iori", base_values=KIND, expected="installed prt-envoy/public-gw-envoy")
        public_gateway["ports"][0]["targetPort"] = 10443
        rendered = json.loads(b64decode(docs["Secret", "iori-api-material"]["data"]["config.json"]))
        self.assertEqual(rendered["runtime"]["workloadEnrollment"], config["runtime"]["workloadEnrollment"])
        login = rendered["cliLogin"]["registration"]["kaname"]
        self.assertEqual(login["clientIdFile"], "/var/run/iori/api-oauth-registration/client-id")
        self.assertEqual(login["enrollmentReceipt"], "/var/run/iori/api-oauth-registration-receipt/client-id")
        self.assertFalse(any(kind == "Gateway" and name != "internal-gw" for kind, name in docs))
        for section in ("iori-api", "iori-vault-login", "iori-registration-login"):
            public_route = docs["HTTPRoute", section]["spec"]
            self.assertEqual(public_route["parentRefs"], [{"name": "public-gw", "namespace": "prt-envoy", "sectionName": section}])
            self.assertEqual([backend["name"] for rule in public_route["rules"] for backend in rule["backendRefs"]],
                             ["iori-api"])
        policy = docs["BackendTLSPolicy", "iori-api"]["spec"]
        self.assertEqual(policy["targetRefs"], [{"group": "", "kind": "Service", "name": "iori-api", "sectionName": "public"}])
        charts = KIND.parent / "helm"
        gateway_values = {"listeners": {
            key: {"hostname": host, "tlsSecret": "fixture-public-cert"}
            for key, host in (
                ("ioriApi", "iori.fixture.test"), ("ioriVaultLogin", "vault.fixture.test"),
                ("ioriRegistrationLogin", "registration.fixture.test"), ("kanameAuth", "kaname.fixture.test"),
            )
        }}
        public = subprocess.run([
            "helm", "template", "public-gw", str(charts / "public-gateway"), "-n", "prt-envoy", "-f", "-",
        ], input=json.dumps(gateway_values), text=True, capture_output=True, timeout=15)
        self.assertEqual(public.returncode, 0, public.stderr)
        trust = runpy.run_path(str(charts / "kaname-auth-edge/tests/render.py"))["trust_fixture"]()
        certs = "/apis/cert-manager.io/v1/namespaces/prt-kaname/certificates"
        for key in ("login", "server"):
            certificate = trust[key]
            self.server.documents[f"{certs}/{certificate['metadata']['name']}"] = {
                "apiVersion": "cert-manager.io/v1", "kind": "Certificate", **certificate,
            }
        self.server.documents["/api/v1/namespaces/prt-kaname/configmaps/bao-certificates-trust"] = {
            "apiVersion": "v1", "kind": "ConfigMap", **trust["trust"],
        }
        group = "gateway.envoyproxy.io/v1alpha1"
        self.server.documents[f"/apis/{group}"]["resources"].extend(discovery(group, [
            ("backends", "Backend", True), ("backendtrafficpolicies", "BackendTrafficPolicy", True),
            ("httproutefilters", "HTTPRouteFilter", True),
        ])["resources"])
        kaname = subprocess.run([
            "helm", "template", "kaname-auth-edge", str(charts / "kaname-auth-edge"), "-n", "prt-kaname",
            "--set", "enabled=true,port=443", "--set-string", "hostname=kaname.fixture.test",
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
        ], text=True, capture_output=True, timeout=15)
        self.assertEqual(kaname.returncode, 0, kaname.stderr)
        resources = list(docs.values()) + [doc for doc in yaml.safe_load_all(public.stdout) if doc]
        resources += [doc for doc in yaml.safe_load_all(kaname.stdout) if doc]
        self.assertEqual({
            (r["metadata"]["namespace"], r["metadata"]["name"]) for r in resources if r["kind"] == "Gateway"
        }, {("prt-envoy", "public-gw"), ("prt-iori", "internal-gw")})
        gateway = next(r for r in resources if r["kind"] == "Gateway" and r["metadata"]["name"] == "public-gw")
        listeners = {
            listener["name"]: (listener["hostname"], listener["allowedRoutes"]["namespaces"]["selector"]["matchLabels"]
                                             ["kubernetes.io/metadata.name"])
            for listener in gateway["spec"]["listeners"]
        }
        routes = [r for r in resources if r["kind"] == "HTTPRoute"]
        self.assertEqual(len(routes), 4)
        for public_route in routes:
            section, = public_route["spec"]["parentRefs"]
            self.assertEqual((section["namespace"], section["name"]), ("prt-envoy", "public-gw"))
            host, namespace = listeners[section["sectionName"]]
            self.assertEqual(public_route["spec"]["hostnames"], [host])
            self.assertEqual(public_route["metadata"]["namespace"], namespace)
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual([container["name"] for container in pod["initContainers"]], [
            "openbao-agent", "wait-database-clients", "iori-migrate", "enroll-iori-api-oauth-primary", "enroll-iori-api-oauth-vault",
            "enroll-iori-api-oauth-registration",
        ])
        grant = docs["Role", "iori-api-oauth-enrollment"]["rules"]
        self.assertEqual(grant, [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "update"],
                                  "resourceNames": ["fixture-primary-oauth", "fixture-vault-oauth", "fixture-registration-oauth"]}])
        route = docs["HTTPRoute", "iori-registration-login"]["spec"]
        self.assertEqual(route["hostnames"], ["registration.fixture.test"])
        rule, = route["rules"]
        self.assertEqual(rule["matches"], [{"path": {"type": "PathPrefix", "value": "/cli/v1"}}])
        self.assertEqual(rule["backendRefs"], [{"group": "", "kind": "Service", "name": "iori-api", "port": 443}])
        self.assertNotIn(("BackendTLSPolicy", "iori-registration-login"), docs)
        self.assertFalse(any("registration" in name and kind in {"Deployment", "StatefulSet", "Job", "Pod"} for kind, name in docs))

        invalid = deepcopy(values)
        weak = deepcopy(config)
        weak["cliLogin"]["registration"]["allowedAcrs"] = ["1", "2"]
        invalid["api"]["materialFiles"]["config.json"] = json.dumps(weak)
        self.render(invalid, release="iori", base_values=KIND, expected="cliLogin.registration requires ACR 2 or higher")
        missing = deepcopy(values)
        del missing["api"]["cliLogin"]["registration"]
        no_login = deepcopy(config)
        del no_login["cliLogin"]["registration"]
        missing["api"]["materialFiles"]["config.json"] = json.dumps(no_login)
        self.render(missing, release="iori", base_values=KIND,
                    expected="runtime.workloadEnrollment requires the Helm-enrolled CLI registration profile")
        own_tls = deepcopy(values)
        own_tls["portalEdge"]["tlsSecret"] = "fixture-local-cert"
        self.render(own_tls, release="iori", base_values=KIND, expected="shared public-gw")
        peer = deepcopy(values)
        peer["api"]["peers"]["public"][0]["podLabels"]["gateway.envoyproxy.io/owning-gateway-name"] = "unexpected"
        self.render(peer, release="iori", base_values=KIND, expected="only the proxy of prt-envoy/public-gw")

        native = deepcopy(values)
        self.enable_fence_profile(native)
        self.enable_native_acl_profile(native)
        native["proxy"]["fence"]["clusterId"] = config["runtime"]["workloadEnrollment"]["clusterId"]
        config["vaultProjectionAuthority"] = {"nativeWorkloads": {
            "callerUri": "spiffe://fixture.test/acl-runtime", "controllerSubjectId": "sva00000000000000001",
            "componentId": "app", "profileId": "fixture-workload", "profileDigest": "sha256:" + "a" * 64,
            "fence": {"peerUri": "spiffe://fixture.test/proxy-fence", "tls": {
                "certificateFile": "/var/run/iori/api/fence-client.crt", "keyFile": "/var/run/iori/api/fence-client.key",
                "caFile": "/var/run/iori/api/fence-ca.crt",
            }},
        }}
        native["api"]["materialFiles"]["config.json"] = json.dumps(config)
        native_docs = self.render(native, release="iori", base_values=KIND)
        rendered = json.loads(b64decode(native_docs["Secret", "iori-api-material"]["data"]["config.json"]))
        native_config = rendered["vaultProjectionAuthority"]["nativeWorkloads"]
        self.assertEqual(native_config["targetId"], native["proxy"]["fence"]["targetId"])
        self.assertEqual(native_config["controllerHomeAccountId"], native["proxy"]["fence"]["systemAccountId"])
        self.assertEqual(native_config["fence"]["origin"], "https://iori-workload-fence-readback.prt-iori.svc.cluster.local")
        self.assertIn(("Service", "iori-workload-fence-readback"), native_docs)
        self.assertNotIn(("Deployment", "iori-workload-fence-readback"), native_docs)
        material, = [doc for (kind, name), doc in native_docs.items()
                     if kind == "Secret" and name.startswith("iori-vault-projection-reconcile-material-")]
        profile = json.loads(b64decode(material["data"]["config.json"]))["nativeWorkloads"]
        self.assertEqual(profile["targetId"], native_config["targetId"])
        self.assertEqual(profile["clusterId"], config["runtime"]["workloadEnrollment"]["clusterId"])
        self.assertEqual(profile["fence"]["origin"], native_config["fence"]["origin"])
        self.assertIn(("Deployment", "iori-acl-controller"), native_docs)
        self.assertFalse(any(kind in {"Job", "CronJob", "Pod"} for kind, _ in native_docs))
        projection_path = "/api/v1/namespaces/prt-openbao/configmaps/"
        jwt_inputs = self.server.documents[projection_path + "openbao-iori-jwt-bootstrap"]["data"]
        installed = self.server.documents[projection_path + "openbao-iori-d5-bootstrap"]["data"]
        original = installed["projection-cert-auth.json"]
        expected = json.loads(original)
        installation = expected["installationId"]
        human = {"installationId": installation, "clientId": "vault-fixture-client"}
        jwt_inputs["jwt-human-token-policies.json"] = json.dumps(human)
        expected["humanIdentityLookup"] = True
        installed["projection-cert-auth.json"] = json.dumps(expected)
        config["vaultProjectionAuthority"]["nativeWorkloads"]["proofCallerUri"] = "spiffe://fixture.test/acl-proof"
        native["api"]["materialFiles"]["config.json"] = json.dumps(config)
        human_docs = self.render(native, release="iori", base_values=KIND)
        projected = json.loads(b64decode(human_docs["Secret", "iori-api-material"]["data"]["config.json"]))
        self.assertEqual(projected["vaultProjectionAuthority"]["humanProjection"], {
            "callerUri": "spiffe://fixture.test/acl-runtime", "proofCallerUri": "spiffe://fixture.test/acl-proof",
        })
        trust = human_docs["ConfigMap", "iori-vault-projection-readback-trust"]["data"]
        self.assertEqual(json.loads(trust["jwt-human-token-policies.json"]), human)
        material, = [doc for (kind, name), doc in human_docs.items()
                     if kind == "Secret" and name.startswith("iori-vault-projection-reconcile-material-")]
        writer = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(writer["vault"]["openBao"]["humanTokenPolicies"], human)
        self.assertEqual(writer["humanPrimaryClientIdFile"], "/run/iori/vault-projection-reconcile/human-primary-client-id")
        volumes = human_docs["Deployment", "iori-acl-controller"]["spec"]["template"]["spec"]["volumes"]
        projected_secrets = next(volume["projected"]["sources"] for volume in volumes if volume["name"] == "material")
        self.assertIn({"secret": {"name": "fixture-primary-oauth",
                                  "items": [{"key": "client-id", "path": "human-primary-client-id"}]}}, projected_secrets)
        deferred = {"installationId": installation, "deferred": True}
        jwt_inputs["jwt-human-token-policies.json"] = json.dumps(deferred)
        self.render(native, release="iori", base_values=KIND, expected="matching OpenBao human JWT and certificate activation modes")
        expected["humanRoleActivation"] = True
        installed["projection-cert-auth.json"] = json.dumps(expected)
        deferred_docs = self.render(native, release="iori", base_values=KIND)
        pod = deferred_docs["Deployment", "iori-acl-controller"]["spec"]["template"]["spec"]
        identity_mount = {"name": "verifier-vault-oauth", "mountPath": "/etc/iori-vault-oauth", "readOnly": True}
        self.assertIn(identity_mount, pod["initContainers"][0]["volumeMounts"])
        self.assertFalse(any(identity_mount in container["volumeMounts"] for container in pod["containers"]))
        identity_volume = next(volume["secret"] for volume in pod["volumes"] if volume["name"] == "verifier-vault-oauth")
        self.assertEqual(identity_volume, {"secretName": "fixture-vault-oauth", "defaultMode": 0o440,
                                          "items": [{"key": "client-id", "path": "client-id"}]})
        material, = [doc for (kind, name), doc in deferred_docs.items()
                     if kind == "Secret" and name.startswith("iori-vault-projection-reconcile-material-")]
        writer = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(writer["vault"]["openBao"]["humanTokenPolicies"], {"installationId": installation, "clientId": ""})
        del jwt_inputs["jwt-human-token-policies.json"]
        installed["projection-cert-auth.json"] = original
        drifted = deepcopy(native)
        drifted["proxy"]["fence"]["clusterId"] = "another-cluster"
        self.render(drifted, release="iori", base_values=KIND, expected="the same proxy.fence cluster")
        api_only = deepcopy(native)
        api_only["vaultProjection"]["reconcile"] = deepcopy(values["vaultProjection"]["reconcile"])
        self.render(api_only, release="iori", base_values=KIND, expected="requires the native ACL controller")

    def test_separate_vault_projection_retains_its_service_and_required_readback(self):
        values = self.install_vault_fixture()
        values["proxy"]["enabled"] = False
        chart = Path(self.work.name) / "vault-projection"
        chart.mkdir()
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: vault-projection\nversion: 0.1.0\n")
        (chart / "values.yaml").write_bytes((CHART / "values.yaml").read_bytes())
        for name in ("vault-projection.yaml", "_vault-projection.tpl", "_vault-projection-readback.tpl",
                     "vault-route.yaml", "_vault-route.tpl", "_private-adapter.tpl", "_portal-api.tpl",
                     "wal/_database-clients.tpl", "wal/_genesis.tpl", "_api-postgres.tpl", "_bao-proxy.tpl",
                     "postgresql.yaml", "wal-owner.yaml"):
            (chart / "templates" / Path(name).name).write_bytes((CHART / "templates" / name).read_bytes())
        self.render(values, release="iori-api", chart=chart,
                    expected="vaultRoute requires the main prt-iori/iori Kind release with the iori-proxy OpenBao reader")
        values["vaultRoute"]["enabled"] = False
        docs = self.render(values, release="iori-api", chart=chart)
        proof = "iori-vault-projection-proof"
        self.assertIn(("Deployment", "iori-vault-projection-reconcile"), docs)
        self.assertNotIn(("Deployment", "iori-acl-controller"), docs)
        pod = docs["Deployment", proof]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], proof)
        volume = next(volume for volume in pod["volumes"] if volume["name"] == "openbao-readback")
        self.assertFalse(volume["configMap"]["optional"])
        self.assertEqual(docs["Service", proof]["spec"]["ports"], [
            {"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"},
        ])
        self.assertNotIn(("Deployment", "iori-vault-route"), docs)

    def test_vault_proxy_preserves_projection_and_route_gates(self):
        values = self.install_vault_fixture()
        duplicate = deepcopy(values)
        duplicate["vaultProjection"]["proof"]["materialFiles"]["tls.key"] = values["registryOwner"]["materialFiles"]["tls.key"]
        self.render(duplicate, release="iori", expected="proof listener requires its own TLS certificate and private key")
        duplicate = deepcopy(values)
        duplicate["vaultRoute"]["materialFiles"]["tls.key"] = values["registryOwner"]["materialFiles"]["tls.key"]
        self.render(duplicate, release="iori", expected="Vault route listener requires its own TLS certificate and private key")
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
        published = "/api/v1/namespaces/prt-iori/configmaps/openbao-iori-projection-cert-profile"
        self.server.documents[published] = {"apiVersion": "v1", "kind": "ConfigMap",
                                            "metadata": {"name": "openbao-iori-projection-cert-profile", "namespace": NAMESPACE}}
        self.render(values, release="iori", expected="readback destination already exists")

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
                self.render(values, release="iori", expected="from the installed OpenBao JWT profile")
        source["jwt-config.json"] = original

        reconcile = values["vaultProjection"]["reconcile"]
        config = json.loads(reconcile["configurationJSON"])
        config["vault"]["openBao"]["tokenTtlSeconds"] = 10
        reconcile["configurationJSON"] = json.dumps(config)
        self.render(values, release="iori", expected="reconcile openBao.tokenTtlSeconds differs from the installed OpenBao JWT profile")

    def test_vault_projection_uses_only_the_current_cert_manager_serving_identity(self):
        values = self.install_vault_fixture()
        certificate_path = "/apis/cert-manager.io/v1/namespaces/prt-openbao/certificates/iori-kind-openbao"
        secret_path = "/api/v1/namespaces/prt-openbao/secrets/openbao-tls"
        certificate = deepcopy(self.server.documents[certificate_path])
        secret = deepcopy(self.server.documents[secret_path])
        rendered = self.render(values, release="iori")
        rendered_text = json.dumps(list(rendered.values()))
        self.assertNotIn("fixture-serving-key-must-not-project", rendered_text)
        self.assertNotIn(secret["data"]["tls.key"], rendered_text)

        for fault, message in (
            ("stale", "Ready current OpenBao serving Certificate"),
            ("expired", "valid lifetime"),
            ("other-secret", "exact OpenBao serving Certificate and Issuer"),
            ("other-issuer", "matching OpenBao serving Secret"),
            ("other-ca", "exact installed OpenBao certificate and subject profile"),
        ):
            with self.subTest(fault=fault):
                bad_certificate, bad_secret = deepcopy(certificate), deepcopy(secret)
                if fault == "stale":
                    bad_certificate["status"]["conditions"][0]["observedGeneration"] = 1
                elif fault == "expired":
                    bad_certificate["status"]["notAfter"] = "2000-01-01T00:00:00Z"
                elif fault == "other-secret":
                    bad_certificate["spec"]["secretName"] = "other"
                elif fault == "other-issuer":
                    bad_secret["metadata"]["annotations"]["cert-manager.io/issuer-name"] = "other"
                else:
                    bad_secret["data"]["ca.crt"] = b64encode(b"different CA").decode()
                self.server.documents[certificate_path] = bad_certificate
                self.server.documents[secret_path] = bad_secret
                self.render(values, release="iori", expected=message)
        self.server.documents[certificate_path] = certificate
        self.server.documents[secret_path] = secret

    def test_vault_projection_uses_only_the_installed_human_policy_profile(self):
        values = self.install_vault_fixture()
        path = "/api/v1/namespaces/prt-openbao/configmaps/"
        inputs = self.server.documents[path + "openbao-iori-jwt-bootstrap"]["data"]
        projection = self.server.documents[path + "openbao-iori-d5-bootstrap"]["data"]
        original = projection["projection-cert-auth.json"]
        expected = json.loads(original)
        installation = expected["installationId"]
        expected["humanIdentityLookup"] = True
        projection["projection-cert-auth.json"] = json.dumps(expected)
        human = {"installationId": installation, "clientId": "vault-fixture-client"}
        inputs["jwt-human-token-policies.json"] = json.dumps(human)
        self.render(values, release="iori", expected="human Vault projection requires the enrolled primary OAuth client")
        inputs["jwt-human-token-policies.json"] = json.dumps(dict(human, installationId="neighbor"))
        self.render(values, release="iori", expected="humanTokenPolicies requires the exact installation")
        del inputs["jwt-human-token-policies.json"]
        projection["projection-cert-auth.json"] = original
        role = dict(json.loads(inputs["jwt-role.json"]), token_policies_template_claims=True)
        inputs["jwt-role.json"] = json.dumps(role)
        self.render(values, release="iori", expected="requires explicit authority for a nonempty OpenBao human JWT role")

    def test_database_ingress_requires_published_wal_and_ready_proxy(self):
        values, _, admission, intake = self.install_wal_fixture()
        proxy = self.render(values)
        deployment = proxy["Deployment", "iori-proxy"]
        deployment["metadata"]["generation"] = 1
        deployment["status"] = {"observedGeneration": 1, "replicas": 1, "readyReplicas": 1,
                                "updatedReplicas": 1, "availableReplicas": 1}
        self.add_installed_resource("Deployment", deployment, "iori-proxy")
        self.add_installed_resource("Service", proxy["Service", "iori-wal-owner"], "iori-proxy")
        config = next(resource for (kind, name), resource in proxy.items()
                      if kind == "ConfigMap" and name.startswith("iori-proxy-config-"))
        self.add_installed_resource("ConfigMap", config, "iori-proxy")

        # Isolate the exact consumer template from the API's unrelated TLS,
        # Kaname and application startup material requirements.
        chart = Path(self.work.name) / "database-ingress"
        chart.mkdir()
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: database-ingress\nversion: 0.1.0\n")
        for name in ("_genesis.tpl", "_database-clients.tpl", "kind-database-ingress.yaml"):
            (chart / "templates" / name).write_text((CHART / "templates/wal" / name).read_text())
        (chart / "templates/wal-owner.yaml").write_text((CHART / "templates/wal-owner.yaml").read_text())
        values["api"] = {"enabled": True, "database": {"kindGenesis": True}}
        values["installationId"] = "iori-mvp"
        values["vaultRoute"] = {"enabled": False}
        values["postgresql"]["name"] = "iori-postgres"
        values["walAdmission"]["name"] = "iori-mvp"
        kwargs = {"release": "iori-api", "chart": chart}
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
        config["data"]["config.json"] = '{"version":1,"listeners":[]}'
        self.render(values, expected="immutable Helm-owned listener configuration", **kwargs)


if __name__ == "__main__":
    unittest.main()
