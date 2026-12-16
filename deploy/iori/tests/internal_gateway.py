from copy import deepcopy
import json
import unittest

from cold_install_values import install_api_runtime_fixture, install_openbao_ca
import proxy as fixture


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


class InternalGatewayTests(fixture.ProxyRenderTests):
    def setUp(self):
        super().setUp()
        self.values = install_api_runtime_fixture(self)
        install_openbao_ca(self)

    def render_gateway(self, admin, identity=STATIC_OPERATOR, expected=None):
        config = {"version": 1, "maintenance": {
            "listen": {"address": "127.0.0.1:10443", "certificateFile": "/var/run/iori/api/api-maintenance.crt",
                       "keyFile": "/var/run/iori/api/api-maintenance.key",
                       "clientCAFile": "/var/run/iori/api/maintenance-client-ca.crt"},
            **identity,
        }}
        values = deepcopy(self.values)
        values["api"]["materialFiles"]["config.json"] = json.dumps(config)
        values["api"].update(
            image="example.test/iori-api@sha256:" + "1" * 64, sourceRevision=REVISION,
            peers={"private": [{"namespace": NAMESPACE, "podLabels": {"app.kubernetes.io/name": "iori-controller"}}]},
        )
        values["admin"] = {
            "enabled": admin, "image": "example.test/iori-admin@sha256:" + "2" * 64,
            "sourceRevision": REVISION, "operatorGroup": "test-operators",
        }
        docs = self.render(values, release="iori", expected=expected)
        return {(kind, doc["metadata"]["namespace"], name): doc for (kind, name), doc in docs.items()}

    def test_gateway_is_cluster_internal_and_preserves_backend_tls(self):
        enabled = self.render_gateway(True)
        disabled = self.render_gateway(False)
        proxy = enabled["EnvoyProxy", NAMESPACE, "internal-gw"]
        gateway = enabled["Gateway", NAMESPACE, "internal-gw"]
        route = enabled["TLSRoute", NAMESPACE, "internal-gw"]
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
        listener = enabled["Service", NAMESPACE, "iori-api-maintenance"]["spec"]["ports"]
        self.assertEqual(listener, [{"name": "maintenance", "port": 10443, "targetPort": "maintenance", "protocol": "TCP"}])
        self.assertFalse(any(kind in {"HTTPRoute", "BackendTLSPolicy"} for kind, _, _ in enabled))
        self.assertFalse(any(name == "internal-gw" for _, _, name in disabled))

    def test_exact_network_and_operator_boundaries(self):
        enabled = self.render_gateway(True)
        disabled = self.render_gateway(False)
        gateway = enabled["NetworkPolicy", PROXY_NAMESPACE, "iori-internal-gateway"]["spec"]
        self.assertEqual(gateway, {
            "podSelector": {"matchLabels": PROXY_LABELS}, "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [peer(NAMESPACE, {**ADMIN_LABELS, "statefulset.kubernetes.io/pod-name": "iori-admin-0"})],
                "ports": [port(10443)],
            }],
        })
        admin = enabled["NetworkPolicy", NAMESPACE, "iori-admin"]["spec"]
        self.assertEqual(admin["ingress"], [])
        self.assertEqual(admin["egress"], [
            {"to": [peer(PROXY_NAMESPACE, PROXY_LABELS)], "ports": [port(10443)]},
            {"to": [peer("kube-system", {"k8s-app": "kube-dns"})], "ports": [port(53, "UDP"), port(53)]},
        ])
        api_policy = ("NetworkPolicy", NAMESPACE, "iori-api")
        self.assertEqual(enabled[api_policy]["spec"]["ingress"],
                         disabled[api_policy]["spec"]["ingress"] + [
                             {"from": [peer(PROXY_NAMESPACE, PROXY_LABELS)], "ports": [port(10443)]},
                         ])
        role = enabled["Role", NAMESPACE, "iori-admin-exec"]
        binding = enabled["RoleBinding", NAMESPACE, "iori-admin-exec"]
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["pods"], "resourceNames": ["iori-admin-0"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods/exec"], "resourceNames": ["iori-admin-0"], "verbs": ["get", "create"]},
        ])
        self.assertEqual(binding["subjects"], [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "test-operators"}])
        self.assertFalse([name for kind, _, name in enabled if kind == "Secret"])
        api_config = json.loads(enabled["ConfigMap", NAMESPACE, "iori-api-config"]["data"]["config.json"])
        self.assertIs(api_config["maintenance"]["podAccess"], True)
        self.assertEqual(api_config["maintenance"]["listen"]["address"], ":10443")
        self.assertEqual(api_config["maintenance"]["listen"]["clientCAFile"], "/var/run/iori/api/maintenance-client-ca.crt")
        self.assertEqual(api_config["maintenance"]["bindings"][0]["subjectId"], "user:operator")

    def test_operator_trust_domain_installs_before_any_operator_registers(self):
        docs = self.render_gateway(True, {"operatorTrustDomain": "operators.test"})
        api_config = json.loads(docs["ConfigMap", NAMESPACE, "iori-api-config"]["data"]["config.json"])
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
            with self.subTest(identity=identity):
                self.render_gateway(True, identity, expected=reason)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(InternalGatewayTests(name) for name in loader.getTestCaseNames(InternalGatewayTests)
                              if name in InternalGatewayTests.__dict__)


if __name__ == "__main__":
    unittest.main()
