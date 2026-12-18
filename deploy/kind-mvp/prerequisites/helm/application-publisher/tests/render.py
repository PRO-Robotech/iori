#!/usr/bin/env python3
"""Render the application publisher using private, read-only Kubernetes discovery."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "iori" / "tests"))
import proxy as fixture


CHART = Path(__file__).resolve().parents[1]
NAME = "application-publisher"
NAMESPACE = "prt-oci-publish"
REGISTRY = "172.18.0.2:30555"
ADAPTER = fixture.IMAGE
TOOLING = fixture.IMAGE.replace("iori-adapter", "publisher-tooling")
CA = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
TRUST = f"/api/v1/namespaces/{NAMESPACE}/configmaps/bao-certificates-trust"
KUBE_SERVICE = "/api/v1/namespaces/default/services/kubernetes"
ZOT_SERVICE = "/api/v1/namespaces/prt-zot/services/zot"
IDENTITY = "/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"
KUBE_SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
API_BACKEND = "172.19.0.2"
TRUST_KEYS = (
    "root.crt", "image-signing.ca.crt", "application-publisher-server.ca.crt",
    "application-publisher-client.ca.crt", "zot-server.ca.crt",
)


class ApplicationPublisherRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.requests = []
        docs = self.server.documents
        docs[TRUST] = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {
                "name": "bao-certificates-trust", "namespace": NAMESPACE,
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "bao-certificates",
                                "meta.helm.sh/release-namespace": NAMESPACE},
            },
            "data": dict.fromkeys(TRUST_KEYS, CA),
        }
        docs[IDENTITY] = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {
                "name": "iori-kind-identity-config", "namespace": "prt-kaname",
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "iori-kind-identity",
                                "meta.helm.sh/release-namespace": "prt-kaname"},
            },
            "data": {"config.json": json.dumps({"version": 1, "apiServiceIp": "10.96.0.1",
                                                 "apiEndpointIp": API_BACKEND, "apiEndpointPort": 6443})},
        }
        docs[KUBE_SERVICE] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.1",
                     "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        docs[ZOT_SERVICE] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "prt-zot", "name": "zot"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.50",
                     "ports": [{"name": "zot", "protocol": "TCP", "port": 5000, "targetPort": "zot"}]},
        }
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        docs["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        docs["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        docs[KUBE_SLICE] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "kubernetes", "namespace": "default",
                         "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
            "endpoints": [{"addresses": [API_BACKEND], "conditions": {"ready": True}}],
        }

    def render(self, expected=None, *, registry=REGISTRY, source_ca=CA, adapter=ADAPTER, tooling=TOOLING,
               namespace=NAMESPACE, name=NAME):
        values = {"adapterImage": adapter, "toolingImage": tooling,
                  "source": {"registry": registry, "caPEM": source_ca}}
        path = Path(self.work.name) / "publisher.json"
        path.write_text(json.dumps(values))
        result = subprocess.run([
            "helm", "template", name, str(CHART), "-n", namespace, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "-f", str(path),
        ], text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(result.stdout) if item}

    def test_server_mounts_only_the_projected_identity_and_its_mtls_profile(self):
        docs = self.render()
        self.assertEqual(set(docs), {
            ("ConfigMap", NAME + "-config"), ("ServiceAccount", NAME), ("Role", NAME), ("RoleBinding", NAME),
            ("Deployment", NAME), ("Service", NAME), ("NetworkPolicy", NAME), ("NetworkPolicy", NAME + "-worker"),
        })
        self.assertTrue(all(doc["metadata"]["namespace"] == NAMESPACE for doc in docs.values()))
        self.assertTrue(all("helm.sh/hook" not in doc["metadata"].get("annotations", {}) for doc in docs.values()))
        self.assertFalse([p for p in self.server.requests if "secrets" in p.split("/")])
        config = docs["ConfigMap", NAME + "-config"]
        self.assertIs(config["immutable"], True)
        self.assertEqual(set(config["data"]), {"source-ca.crt", "server.json"})
        self.assertEqual(config["data"]["source-ca.crt"], CA)
        self.assertEqual(json.loads(config["data"]["server.json"]), {
            "registry": REGISTRY, "apiEndpoint": f"{API_BACKEND}:6443", "adapterImage": ADAPTER, "toolingImage": TOOLING,
        })
        self.assertIs(docs["ServiceAccount", NAME]["automountServiceAccountToken"], False)
        deployed = docs["Deployment", NAME]["spec"]
        labels = {"app.kubernetes.io/name": NAME}
        self.assertEqual(deployed["selector"], {"matchLabels": labels})
        self.assertEqual(deployed["template"]["metadata"]["labels"], labels)
        self.assertEqual(deployed["template"]["metadata"]["annotations"]["vault.hashicorp.com/agent-inject"], "false")
        pod = deployed["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], NAME)
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertIs(pod["enableServiceLinks"], False)
        self.assertNotIn("initContainers", pod)
        self.assertEqual(pod["securityContext"], {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        })
        self.assertEqual(len(pod["containers"]), 1)
        server = pod["containers"][0]
        self.assertEqual((server["image"], server["args"]), (ADAPTER, [NAME]))
        self.assertEqual(server["ports"], [{"name": "https", "containerPort": 9443, "protocol": "TCP"}])
        self.assertEqual(server["readinessProbe"], {"tcpSocket": {"port": "https"}})
        self.assertEqual(server["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(server["volumeMounts"], [
            {"name": name, "mountPath": f"/inputs/{name}", "readOnly": True}
            for name in ("config", "kubernetes", "tls", "client")
        ])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(set(volumes), {"config", "kubernetes", "tls", "client"})
        self.assertEqual(volumes["config"]["configMap"]["items"], [{"key": "server.json", "path": "server.json"}])
        self.assertEqual(volumes["kubernetes"]["projected"], {"defaultMode": 0o440, "sources": [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        ]})
        self.assertEqual(volumes["tls"]["secret"], {
            "secretName": "tls-application-publisher-server", "defaultMode": 0o440,
            "items": [{"key": key, "path": key} for key in ("tls.crt", "tls.key")],
        })
        self.assertEqual(volumes["client"]["configMap"], {
            "name": "bao-certificates-trust", "defaultMode": 0o440,
            "items": [{"key": "application-publisher-client.ca.crt", "path": "ca.crt"}],
        })
        self.assertEqual(docs["Service", NAME]["spec"], {
            "type": "ClusterIP", "selector": labels,
            "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 9443}],
        })

    def test_role_can_only_get_and_create_namespace_jobs_and_service_accounts(self):
        docs = self.render()
        self.assertEqual(docs["Role", NAME]["rules"], [
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["get", "create"]},
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get", "create"]},
        ])
        binding = docs["RoleBinding", NAME]
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": NAME, "namespace": NAMESPACE}])
        self.assertEqual(binding["roleRef"], {"kind": "Role", "apiGroup": "rbac.authorization.k8s.io", "name": NAME})

    def test_publisher_requires_installed_kind_identity_and_exact_api_gateway(self):
        message = "requires the immutable iori-kind-identity-config publication"
        doc = self.server.documents.pop(IDENTITY)
        self.render(message)
        self.server.documents[IDENTITY] = doc
        doc["immutable"] = False
        self.render(message)
        doc["immutable"] = True
        doc["metadata"]["annotations"]["meta.helm.sh/release-name"] = "unrelated"
        self.render(message)
        doc["metadata"]["annotations"]["meta.helm.sh/release-name"] = "iori-kind-identity"
        original = json.loads(doc["data"]["config.json"])
        for field, value in [("version", 2), ("apiServiceIp", "10.96.0.9"),
                             ("apiEndpointIp", "10.244.0.1"), ("apiEndpointPort", 443)]:
            with self.subTest(field=field):
                doc["data"]["config.json"] = json.dumps({**original, field: value})
                self.render("requires the published Kind API endpoint and Service to match the live cluster")

    def test_server_network_is_limited_to_iori_and_the_published_api_backend(self):
        self.server.documents[KUBE_SLICE]["endpoints"] += [
            {"addresses": ["172.19.0.4"], "conditions": {"ready": False}},
            {"addresses": ["172.19.0.5"], "conditions": {"ready": True, "terminating": True}},
        ]
        policy = self.render()["NetworkPolicy", NAME]["spec"]
        self.assertEqual(policy, {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": NAME}}, "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}},
            }], "ports": [{"protocol": "TCP", "port": 9443}]}],
            "egress": [
                {"to": [{"ipBlock": {"cidr": f"{API_BACKEND}/32"}}],
                 "ports": [{"protocol": "TCP", "port": 6443}]},
            ],
        })
        self.assertIn(IDENTITY, self.server.requests)
        replacement = "172.20.0.7"
        self.server.documents[KUBE_SLICE]["endpoints"][0]["addresses"] = [replacement]
        self.render("requires the published Kind API endpoint and Service to match the live cluster")
        identity = self.server.documents[IDENTITY]["data"]
        identity["config.json"] = json.dumps({**json.loads(identity["config.json"]), "apiEndpointIp": replacement})
        rendered = self.render()
        self.assertEqual(rendered["NetworkPolicy", NAME]["spec"]["egress"], [{
            "to": [{"ipBlock": {"cidr": f"{replacement}/32"}}], "ports": [{"protocol": "TCP", "port": 6443}],
        }])
        config = json.loads(rendered["ConfigMap", NAME + "-config"]["data"]["server.json"])
        self.assertEqual(config["apiEndpoint"], f"{replacement}:6443")
        self.assertIn(KUBE_SLICE, self.server.requests)
        self.assertNotIn(KUBE_SLICE.rsplit("/", 1)[0], self.server.requests)

    def test_worker_network_restricts_bootstrap_zot_and_dns(self):
        worker = NAME + "-worker"
        policy = self.render()["NetworkPolicy", worker]["spec"]
        self.assertEqual(policy, {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": worker}},
            "policyTypes": ["Ingress", "Egress"], "ingress": [],
            "egress": [
                {"to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}], "ports": [{"protocol": "TCP", "port": 30555}]},
                {"to": [{"ipBlock": {"cidr": "10.96.0.50/32"}}, {
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-zot"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}},
                }], "ports": [{"protocol": "TCP", "port": 5000}]},
                {"to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                }], "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
            ],
        })

    def test_rejects_unpinned_images_invalid_registries_and_private_pem(self):
        for registry in ("bootstrap.example.test:30555", "https://172.18.0.2:30555", "172.18.0.2:0",
                         "172.18.0.256:30555", "172.18.0.02:30555", "172.18.0.2:30555/imports"):
            with self.subTest(registry=registry):
                self.render("must be a literal IPv4:port authority", registry=registry)
        self.render("with a valid port", registry="172.18.0.2:65536")
        self.render("requires a reachable IPv4 authority", registry="127.0.0.1:30555")
        self.render("separate from Kubernetes and Zot", registry="10.96.0.50:5000")
        self.render("separate from Kubernetes and Zot", registry="10.244.0.1:6443")
        self.render("separate from Kubernetes and Zot", registry=f"{API_BACKEND}:6443")
        self.render("pinned by SHA-256", adapter="registry.example.test/iori:latest")
        self.render("pinned by SHA-256", tooling="https://" + TOOLING)
        self.render("must contain only public PEM CA certificates", source_ca=CA +
                    "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n")

    def test_requires_the_existing_bao_certificates_trust_publication(self):
        missing = "requires immutable prt-oci-publish/bao-certificates-trust owned by bao-certificates"
        trust = self.server.documents.pop(TRUST)
        self.render(missing)
        self.server.documents[TRUST] = trust
        trust["immutable"] = False
        self.render(missing)
        trust["immutable"] = True
        annotations = trust["metadata"]["annotations"]
        annotations["meta.helm.sh/release-name"] = "other"
        self.render(missing)
        annotations["meta.helm.sh/release-name"] = "bao-certificates"
        for key in TRUST_KEYS:
            with self.subTest(key=key):
                trust["data"][key] = CA + CA
                self.render(f"requires one public PEM certificate in bao-certificates-trust/{key}")
                trust["data"][key] = CA

    def test_rejects_missing_mismatched_or_terminating_discovery(self):
        spec = self.server.documents[KUBE_SERVICE]["spec"]
        spec["clusterIP"] = "None"
        self.render("requires the installed default/kubernetes HTTPS ClusterIP Service")
        spec["clusterIP"] = "10.96.0.1"
        absent = "requires exactly one Ready IPv4 backend in the default/kubernetes HTTPS EndpointSlice"
        endpoint = self.server.documents.pop(KUBE_SLICE)
        self.render(absent)
        self.server.documents[KUBE_SLICE] = endpoint
        endpoint["ports"][0]["port"] = 443
        self.render(absent)
        endpoint["ports"][0]["port"] = 6443
        endpoint["endpoints"][0]["conditions"]["terminating"] = True
        self.render(absent)
        endpoint["endpoints"][0]["conditions"]["terminating"] = False
        endpoint["endpoints"].append({"addresses": ["172.19.0.3"], "conditions": {"ready": True}})
        self.render(absent)
        endpoint["endpoints"].pop()
        self.server.documents[ZOT_SERVICE]["spec"]["ports"][0]["port"] = 5001
        self.render("requires the installed prt-zot/zot TCP 5000 ClusterIP Service")

    def test_rejects_wrong_release_or_namespace(self):
        expected = "requires the application-publisher release in prt-oci-publish"
        self.render(expected, name="other-publisher")
        self.render(expected, namespace="prt-iori")


if __name__ == "__main__":
    unittest.main()
