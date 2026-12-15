#!/usr/bin/env python3
"""Render the native proxy against a private, read-only Helm discovery fixture."""

from base64 import b64decode
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import urlsplit

import yaml


CHART = Path(__file__).resolve().parents[1]
NAMESPACE = "prt-iori"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
REVISION = "a" * 40
UID = "10000000-1234-4234-8234-000000000000"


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
            ("serviceaccounts", "ServiceAccount"),
        ]]),
        "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
        "/api/v1/namespaces/prt-zot/configmaps/zot-ca": {
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "zot-ca", "namespace": "prt-zot"},
            "data": {"ca.crt": "fixture-zot-ca"},
        },
        "/api/v1/namespaces/prt-zot/secrets/zot-iori-reader": {
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/basic-auth",
            "metadata": {"name": "zot-iori-reader", "namespace": "prt-zot"},
            "data": {"username": "aW9yaS1yZWFkZXI=", "password": "Zml4dHVyZS1wYXNzd29yZA=="},
        },
    }
    groups = []
    for group, resources in {
        "apps/v1": [("deployments", "Deployment", True)],
        "networking.k8s.io/v1": [("networkpolicies", "NetworkPolicy", True)],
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
        doc = self.server.documents.get(urlsplit(self.path).path)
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

    def render(self, values, expected=None, server=True):
        inputs = Path(self.work.name) / "values.json"
        inputs.write_text(json.dumps(values))
        proc = subprocess.run([
            "helm", "template", "iori-proxy", str(CHART), "-n", NAMESPACE,
            "--kubeconfig", str(self.kubeconfig), f"--dry-run={'server' if server else 'client'}",
            "--disable-openapi-validation", "--skip-crds", "-f", str(inputs),
        ], text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(expected, proc.stderr)
            return {}
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [resource for resource in yaml.safe_load_all(proc.stdout) if resource]
        by_key = {(resource["kind"], resource["metadata"]["name"]): resource for resource in docs}
        self.assertEqual(len(by_key), len(docs), "duplicate rendered object")
        return by_key

    def test_consolidated_listeners_preserve_scope_and_credentials(self):
        docs = self.render(provider_values())
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["iori-proxy"])
        self.assertEqual([name for kind, name in docs if kind == "ServiceAccount"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        spec = pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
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
                self.assertEqual(len(sources), 1)
                self.assertEqual(own["upstream"]["username"], "iori-reader")
                self.assertEqual(b64decode(material["data"]["zot-password"]), b"fixture-password")
                self.assertNotIn("kaname.key", material["data"])
            else:
                self.assertEqual(sources[1]["serviceAccountToken"]["path"], "kube-token")
                self.assertEqual(sources[2]["configMap"]["name"], "kube-root-ca.crt")
                self.assertEqual(own["bindings"][0]["httpRoute"]["uid"], UID)
                self.assertNotIn("zot-password", material["data"])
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
        self.assertEqual(standalone["RoleBinding", "iori-route-reference"]["subjects"][0]["name"], "iori-route-reference")

    def test_refuses_mixed_images_empty_proxy_or_missing_zot(self):
        values = provider_values()
        mismatch = deepcopy(values)
        mismatch["routeReference"]["image"] = "fixture.test/other@sha256:" + "b" * 64
        self.render(mismatch, expected="same pinned adapter image and source revision")
        empty = {"proxy": {"enabled": True}}
        self.render(empty, expected="at least one enabled registryOwner or routeReference", server=False)
        self.render(values, expected="install the Zot CA and scoped reader", server=False)

    def test_refuses_prepackaged_provider_and_foreign_route_scope(self):
        values = provider_values()
        duplicate = deepcopy(values)
        duplicate["components"] = [{"apiVersion": "apps/v1", "kind": "Deployment",
                                    "metadata": {"name": "iori-registry-owner", "namespace": NAMESPACE}}]
        self.render(duplicate, expected="prepackaged proxy provider resources")
        values["routeReference"]["bindings"][0]["service"]["namespace"] = "foreign"
        self.render(values, expected="Service must be an exact name in the expected scope")


if __name__ == "__main__":
    unittest.main()
