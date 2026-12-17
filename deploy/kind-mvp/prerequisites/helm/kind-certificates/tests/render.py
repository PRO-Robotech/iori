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
        self.server.documents = documents
        self.server.requests = []

    def render(self, namespace, *extra):
        return subprocess.run([
            "helm", "template", "iori-kind-certificates", str(CHART), "--namespace", namespace,
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
            "--set-string", f"adapterImage={fixture.IMAGE}", *extra,
        ], text=True, capture_output=True, timeout=15, check=False)

    def test_bootstrap_only_presents_public_certificates_to_readiness(self):
        result = self.render("prt-openbao")
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = [item for item in yaml.safe_load_all(result.stdout) if item]
        self.assertTrue(all(doc["metadata"]["namespace"] == "prt-openbao" for doc in docs))
        self.assertFalse({"Secret", "Role", "RoleBinding"} & {doc["kind"] for doc in docs})
        self.assertFalse(any("/secrets" in path for path in self.server.requests))
        certs = {doc["metadata"]["name"]: doc["spec"] for doc in docs if doc["kind"] == "Certificate"}
        issuers = {doc["metadata"]["name"]: doc["spec"] for doc in docs if doc["kind"] == "Issuer"}
        self.assertEqual(issuers, {"iori-kind-selfsigned": {"selfSigned": {}},
                                   "iori-kind-openbao-ca": {"ca": {"secretName": "iori-kind-openbao-ca"}}})
        self.assertEqual(set(certs), {"tls-openbao-bootstrap-ca", "tls-openbao-bootstrap-server"})
        for name, spec in certs.items():
            ca = name.endswith("-ca")
            self.assertEqual(spec.get("isCA", False), ca)
            self.assertEqual(spec["secretName"], "iori-kind-openbao-ca" if ca else "openbao-tls")
            self.assertEqual(spec["secretTemplate"]["annotations"]["iori.pro-robotech.io/certificate-role"],
                             "openbao-ca" if ca else "openbao")
            self.assertEqual(spec["privateKey"], {"algorithm": "ECDSA", "encoding": "PKCS8",
                                                  "size": 256, "rotationPolicy": "Never"})
            self.assertEqual(spec["issuerRef"], {"kind": "Issuer", "group": "cert-manager.io",
                                                 "name": "iori-kind-selfsigned" if ca else "iori-kind-openbao-ca"})
        self.assertEqual(set(certs["tls-openbao-bootstrap-server"]["dnsNames"]),
                         {"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"})
        job = next(doc for doc in docs if doc["kind"] == "Job")
        pod = job["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual({v["name"] for v in pod["volumes"]}, {"issued", "config"})
        issued = next(v["projected"] for v in pod["volumes"] if v["name"] == "issued")
        self.assertEqual({s["secret"]["name"] for s in issued["sources"]}, {"iori-kind-openbao-ca", "openbao-tls"})
        for source in issued["sources"]:
            self.assertEqual(list(source), ["secret"])
            self.assertEqual([item["key"] for item in source["secret"]["items"]], ["tls.crt"])
        policy = next(doc["spec"] for doc in docs if doc["kind"] == "NetworkPolicy")
        self.assertEqual(policy["egress"], [])
        self.assertEqual(policy["ingress"], [])

    def test_application_and_provider_ca_are_managed_in_openbao(self):
        for namespace in ("prt-iori", "prt-kaname", "prt-envoy", "prt-zot", "prt-cnpg", "default"):
            with self.subTest(namespace=namespace):
                result = self.render(namespace)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("initial OpenBao listener", result.stderr)

    def test_rejects_old_operator_input_and_upgrade(self):
        for args, message in [
            (("--set-string", "operatorSPIFFE=spiffe://test/operator"), "operatorSPIFFE"),
            (("--is-upgrade",), "initial OpenBao listener"),
        ]:
            result = self.render("prt-openbao", *args)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
