import json
import subprocess
import unittest
from base64 import b64decode
from pathlib import Path

import yaml


CHART = Path(__file__).resolve().parents[1]
NAMESPACE = "prt-iori"
PROXY_NAMESPACE = "prt-envoy"
HOST = "internal-gw.prt-envoy.svc.cluster.local"
REVISION = "a" * 40
ADMIN_LABELS = {"app.kubernetes.io/name": "iori-admin", "app.kubernetes.io/instance": "iori-admin"}
PROXY_LABELS = {
    "gateway.envoyproxy.io/owning-gateway-name": "internal-gw",
    "gateway.envoyproxy.io/owning-gateway-namespace": NAMESPACE,
}
STATIC_OPERATOR = {
    "bindings": [{"callerUri": "spiffe://test.example/operator", "subjectId": "user:operator", "clientId": "operator"}],
}


def peer(namespace, labels):
    return {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
        "podSelector": {"matchLabels": labels},
    }


def port(number, protocol="TCP"):
    return {"port": number, "protocol": protocol}


def render(admin, identity=STATIC_OPERATOR):
    values = {
        "api": {
            "enabled": True, "image": "example.test/iori-api@sha256:" + "1" * 64, "sourceRevision": REVISION,
            "peers": {
                "private": [{"namespace": NAMESPACE, "podLabels": {"app.kubernetes.io/name": "iori-controller"}}],
            },
            "materialFiles": {"config.json": json.dumps({"maintenance": {
                "listen": {"address": "127.0.0.1:10443", "certificateFile": "/var/run/iori/api/maintenance.crt",
                           "keyFile": "/var/run/iori/api/maintenance.key", "clientCAFile": "/var/run/iori/api/client-ca.crt"},
                **identity,
            }})},
        },
        "admin": {
            "enabled": admin, "image": "example.test/iori-admin@sha256:" + "2" * 64,
            "sourceRevision": REVISION, "operatorGroup": "test-operators",
        },
    }
    result = subprocess.run(
        ["helm", "template", "iori", str(CHART), "-n", NAMESPACE, "--kube-version", "1.36.1", "-f", "-"],
        input=json.dumps(values), text=True, capture_output=True, check=True, timeout=15,
    )
    return {
        (doc["kind"], doc["metadata"]["namespace"], doc["metadata"]["name"]): doc
        for doc in yaml.safe_load_all(result.stdout) if doc
    }


class InternalGatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enabled, cls.disabled = render(True), render(False)

    def test_gateway_is_cluster_internal_and_preserves_backend_tls(self):
        proxy = self.enabled["EnvoyProxy", NAMESPACE, "internal-gw"]
        gateway = self.enabled["Gateway", NAMESPACE, "internal-gw"]
        route = self.enabled["TLSRoute", NAMESPACE, "internal-gw"]
        self.assertEqual(proxy["spec"]["provider"]["kubernetes"], {
            "useListenerPortAsContainerPort": True,
            "envoyService": {"name": "internal-gw", "type": "ClusterIP"},
        })
        self.assertEqual(gateway["spec"]["gatewayClassName"], "envoy")
        self.assertEqual(gateway["spec"]["infrastructure"]["parametersRef"], {
            "group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "internal-gw",
        })
        self.assertEqual(gateway["spec"]["listeners"], [{
            "name": "maintenance-tls", "hostname": HOST, "port": 10443, "protocol": "TLS",
            "tls": {"mode": "Passthrough"},
            "allowedRoutes": {"namespaces": {"from": "Same"},
                              "kinds": [{"group": "gateway.networking.k8s.io", "kind": "TLSRoute"}]},
        }])
        self.assertEqual(route["apiVersion"], "gateway.networking.k8s.io/v1")
        self.assertEqual(route["spec"], {
            "parentRefs": [{"name": "internal-gw", "sectionName": "maintenance-tls"}], "hostnames": [HOST],
            "rules": [{"backendRefs": [{"group": "", "kind": "Service", "name": "iori-api-maintenance", "port": 10443}]}],
        })
        listener = self.enabled["Service", NAMESPACE, "iori-api-maintenance"]["spec"]["ports"]
        self.assertEqual(listener, [{"name": "maintenance", "port": 10443, "targetPort": "maintenance", "protocol": "TCP"}])
        self.assertFalse(any(kind in {"HTTPRoute", "BackendTLSPolicy"} for kind, _, _ in self.enabled))
        self.assertFalse(any(name == "internal-gw" for _, _, name in self.disabled))

    def test_exact_network_and_operator_boundaries(self):
        gateway = self.enabled["NetworkPolicy", PROXY_NAMESPACE, "iori-internal-gateway"]["spec"]
        self.assertEqual(gateway, {
            "podSelector": {"matchLabels": PROXY_LABELS}, "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [peer(NAMESPACE, {**ADMIN_LABELS, "statefulset.kubernetes.io/pod-name": "iori-admin-0"})],
                "ports": [port(10443)],
            }],
        })
        admin = self.enabled["NetworkPolicy", NAMESPACE, "iori-admin"]["spec"]
        self.assertEqual(admin["ingress"], [])
        self.assertEqual(admin["egress"], [
            {"to": [peer(PROXY_NAMESPACE, PROXY_LABELS)], "ports": [port(10443)]},
            {"to": [peer("kube-system", {"k8s-app": "kube-dns"})], "ports": [port(53, "UDP"), port(53)]},
        ])
        api_policy = ("NetworkPolicy", NAMESPACE, "iori-api")
        self.assertEqual(self.enabled[api_policy]["spec"]["ingress"],
                         self.disabled[api_policy]["spec"]["ingress"] + [
                             {"from": [peer(PROXY_NAMESPACE, PROXY_LABELS)], "ports": [port(10443)]},
                         ])
        role = self.enabled["Role", NAMESPACE, "iori-admin-exec"]
        binding = self.enabled["RoleBinding", NAMESPACE, "iori-admin-exec"]
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["pods"], "resourceNames": ["iori-admin-0"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods/exec"], "resourceNames": ["iori-admin-0"], "verbs": ["get", "create"]},
        ])
        self.assertEqual(binding["subjects"], [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "test-operators"}])
        api_config = json.loads(b64decode(self.enabled["Secret", NAMESPACE, "iori-api-material"]["data"]["config.json"]))
        self.assertIs(api_config["maintenance"]["podAccess"], True)
        self.assertEqual(api_config["maintenance"]["listen"]["address"], ":10443")
        self.assertEqual(api_config["maintenance"]["listen"]["clientCAFile"], "/var/run/iori/api/client-ca.crt")
        self.assertEqual(api_config["maintenance"]["bindings"][0]["subjectId"], "user:operator")

    def test_operator_trust_domain_installs_before_any_operator_registers(self):
        docs = render(True, {"operatorTrustDomain": "operators.test"})
        api_config = json.loads(b64decode(docs["Secret", NAMESPACE, "iori-api-material"]["data"]["config.json"]))
        self.assertEqual(api_config["maintenance"]["operatorTrustDomain"], "operators.test")
        self.assertNotIn("bindings", api_config["maintenance"])
        self.assertEqual(api_config["maintenance"]["listen"]["address"], ":10443")
        self.assertIn(("StatefulSet", NAMESPACE, "iori-admin"), docs)

    def test_admin_requires_one_valid_operator_identity_profile(self):
        for identity, reason in [
            ({}, "one operator identity profile"),
            ({"operatorTrustDomain": "operators.test", **STATIC_OPERATOR}, "one operator identity profile"),
            ({"operatorTrustDomain": "*.operators.test"}, "canonical operator trust domain"),
            ({"operatorTrustDomain": 123}, "canonical operator trust domain"),
        ]:
            with self.subTest(identity=identity), self.assertRaises(subprocess.CalledProcessError) as error:
                render(True, identity)
            self.assertIn(reason, error.exception.stderr)


if __name__ == "__main__":
    unittest.main()
