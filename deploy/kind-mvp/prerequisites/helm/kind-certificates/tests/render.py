#!/usr/bin/env python3
"""Render the cert-manager declarations without creating any TLS keys."""

from pathlib import Path
import subprocess
import sys
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART.parents[3] / "iori" / "tests"))
import proxy as fixture

SLICE_PATH = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"


class CertificateRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        documents = fixture.kube_documents()
        documents["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        documents["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        documents["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        documents[SLICE_PATH] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList",
            "items": [{"metadata": {"name": "kubernetes-ab", "labels": {"kubernetes.io/service-name": "kubernetes"}},
                       "addressType": "IPv4", "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
                       "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}]}],
        }
        self.server.documents = documents

    def render(self, namespace):
        result = subprocess.run([
            "helm", "template", "iori-kind-certificates", str(CHART), "--namespace", namespace,
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
            "--set-string", f"adapterImage={fixture.IMAGE}",
        ], text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = [item for item in yaml.safe_load_all(result.stdout) if item]
        for item in objects:
            if item["kind"] == "Secret":
                self.assertEqual(item["type"], "Opaque")
                self.assertNotIn("data", item)
                self.assertNotIn("stringData", item)
        certificates = {item["metadata"]["name"].removeprefix("iori-kind-"): item["spec"]
                        for item in objects if item["kind"] == "Certificate"}
        issuers = {item["metadata"]["name"]: item["spec"] for item in objects if item["kind"] == "Issuer"}
        self.assertTrue(certificates)
        self.assertEqual(len({spec["secretName"] for spec in certificates.values()}), len(certificates))
        for item in objects:
            if item["kind"] in {"Certificate", "Issuer"}:
                self.assertEqual(item["metadata"]["namespace"], namespace)
        for spec in certificates.values():
            self.assertEqual(spec["privateKey"]["encoding"], "PKCS8")
            expected = {"name": spec["issuerRef"]["name"], "kind": "Issuer", "group": "cert-manager.io"}
            self.assertEqual(spec["issuerRef"], expected)
            self.assertIn(spec["issuerRef"]["name"], issuers)
        job = next(item for item in objects if item["kind"] == "Job")
        sources = next(volume["projected"]["sources"] for volume in job["spec"]["template"]["spec"]["volumes"] if volume["name"] == "issued")
        self.assertEqual({item["secret"]["name"] for item in sources}, {spec["secretName"] for spec in certificates.values()})
        return certificates, issuers

    def test_iori_observation_and_persistent_source_keys(self):
        certs, _ = self.render("prt-iori")
        self.assertEqual(certs["workload-observer"]["dnsNames"], ["iori-workload-observer.prt-iori.svc.cluster.local"])
        self.assertEqual(certs["workload-readback"]["uris"], ["spiffe://iori/workload-readback/server"])
        self.assertEqual(certs["controller-workload-observer-client"]["issuerRef"]["name"], "iori-kind-workload-observer-client-ca")
        for role in ("controller-workload-readback-client", "api-workload-readback-client"):
            self.assertEqual(certs[role]["issuerRef"]["name"], "iori-kind-workload-readback-client-ca")
            self.assertEqual(certs[role]["usages"], ["digital signature", "client auth"])
        self.assertNotIn("kube-apiserver-client", certs)
        self.assertEqual(certs["iori-postgres-ca"]["literalSubject"], "CN=iori-postgres,OU=prt-iori")
        self.assertNotIn("commonName", certs["iori-postgres-ca"])
        self.assertEqual(certs["iori-postgres-server"]["commonName"], "iori-postgres-rw")
        for role in ("api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner",
                     "preconditions", "cursors", "vault-digests", "cli-session", "vault-route-body"):
            self.assertEqual(certs[role]["privateKey"], {"algorithm": "Ed25519", "encoding": "PKCS8", "rotationPolicy": "Never"})
            self.assertEqual(certs[role]["usages"], ["digital signature"])

    def test_kaname_and_provider_service_identities(self):
        certs, issuers = self.render("prt-kaname")
        self.assertIn("kaname-internal.prt-kaname.svc.cluster.local", certs["kaname-server"]["dnsNames"])
        self.assertEqual(certs["mailbox"]["issuerRef"]["name"], certs["kaname-server"]["issuerRef"]["name"])
        self.assertNotEqual(certs["kaname-gateway-login"]["issuerRef"], certs["kaname-gateway-internal"]["issuerRef"])
        self.assertEqual(certs["kaname-bootstrap-signer"]["privateKey"]["rotationPolicy"], "Never")
        self.assertEqual(certs["kaname-postgres-replication"]["commonName"], "streaming_replica")
        self.assertEqual(issuers["iori-kind-kaname-postgres-ca"]["ca"]["secretName"], "kaname-postgres-ca")
        for namespace, role, name in (("prt-openbao", "openbao", "openbao-tls"), ("prt-zot", "zot", "zot-tls"),
                                      ("prt-cnpg", "cnpg-webhook", "cnpg-webhook-cert")):
            with self.subTest(namespace=namespace):
                certs, _ = self.render(namespace)
                self.assertEqual(certs[role]["secretName"], name)
                self.assertEqual(certs[role]["usages"], ["digital signature", "server auth"])
                if namespace == "prt-openbao":
                    self.assertEqual(set(certs), {"openbao-ca", "openbao"})

    def test_gateway_and_xds_are_separate(self):
        certs, _ = self.render("prt-envoy")
        self.assertEqual(set(certs["public-gateway"]["dnsNames"]), {
            "iori-api.prt-iori.svc.cluster.local", "iori-vault-portal.prt-iori.svc.cluster.local",
            "iori-registration-login.prt-iori.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local",
        })
        for name in ("envoy-gateway", "envoy", "envoy-rate-limit"):
            self.assertEqual(certs[name]["secretName"], name)
            self.assertEqual(certs[name]["issuerRef"]["name"], "iori-kind-envoy-ca")
            self.assertEqual(certs[name]["secretTemplate"]["labels"], {"control-plane": "envoy-gateway"})
            self.assertEqual(certs[name]["usages"], ["digital signature", "server auth", "client auth"])


if __name__ == "__main__":
    unittest.main()
