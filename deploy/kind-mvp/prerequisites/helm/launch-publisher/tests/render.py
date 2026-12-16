#!/usr/bin/env python3
"""Check the carrier publisher's cert-manager and Zot authorities."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

import yaml

PREREQUISITES = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "iori" / "tests"))
import proxy as fixture


CHART = Path(__file__).resolve().parents[1]
NAME = "iori-launch-publisher"
NAMESPACE = "prt-zot"
SIGNER = "tls-launch-publisher"
SOURCE = "bootstrap.fixture.test:5055/iori/iori-launch-init@sha256:" + "b" * 64
AUDIENCE = "https://zot.prt-zot.svc.cluster.local:5000/platform-publisher"
CA = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
TRUST_PATH = "/api/v1/namespaces/prt-zot/configmaps/bao-certificates-trust"


class LaunchPublisherRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.requests = []
        docs = self.server.documents
        docs[TRUST_PATH] = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "metadata": {
            "name": "bao-certificates-trust", "namespace": NAMESPACE,
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": "bao-certificates", "meta.helm.sh/release-namespace": NAMESPACE},
        }, "data": {"root.crt": CA, "image-signing.ca.crt": CA}}
        docs["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        docs["/api/v1/namespaces/prt-zot/services/zot"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "prt-zot", "name": "zot"},
            "spec": {"clusterIP": "10.96.0.50"},
        }
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        docs["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        docs["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        docs["/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList",
            "items": [{
                "metadata": {"name": "kubernetes-ab", "labels": {"kubernetes.io/service-name": "kubernetes"}},
                "addressType": "IPv4", "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
                "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}],
            }],
        }

    def render(self, source=SOURCE, expected=None, *, source_ip="172.30.251.17", source_ca=CA):
        values = {
            "adapterImage": fixture.IMAGE, "toolingImage": fixture.IMAGE.replace("iori-adapter", "tooling"),
            "source": {"image": source, "ip": source_ip, "caPEM": source_ca},
        }
        path = Path(self.work.name) / "publisher.json"
        path.write_text(json.dumps(values))
        command = [
            "helm", "template", NAME, str(CHART), "-n", NAMESPACE, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "-f", str(path),
        ]
        result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(result.stdout) if item}

    def test_hook_mounts_the_issued_signer_and_the_two_public_certificates(self):
        docs = self.render()
        self.assertFalse({"Issuer", "Certificate", "Secret"} & {kind for kind, _ in docs})
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])
        job = docs["Job", NAME]
        self.assertEqual(job["metadata"]["annotations"]["helm.sh/hook"], "post-install")
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], NAME)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["hostAliases"], [{"ip": "172.30.251.17", "hostnames": ["bootstrap.fixture.test"]}])
        self.assertEqual(pod["containers"][0]["command"], ["/work/iori-adapter"])
        self.assertNotIn("signer", {mount["name"] for mount in pod["initContainers"][0]["volumeMounts"]})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["work"]["emptyDir"]["medium"], "Memory")
        self.assertEqual(volumes["signer"]["secret"]["secretName"], SIGNER)
        self.assertEqual(volumes["signer-trust"]["configMap"], {
            "name": "bao-certificates-trust",
            "items": [{"key": "root.crt", "path": "root.crt"}, {"key": "image-signing.ca.crt", "path": "ca.crt"}],
        })
        self.assertEqual(volumes["zot-identity"]["projected"]["sources"][0]["serviceAccountToken"]["audience"], AUDIENCE)
        self.assertEqual(docs["Role", NAME]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [NAME], "verbs": ["get", "patch"]},
        ])
        self.assertNotIn("data", docs["ConfigMap", NAME])

    def test_literal_source_ip_is_pinned_as_egress_without_a_hostname_alias(self):
        source = SOURCE.replace("bootstrap.fixture.test:5055", "172.18.0.2:30555")
        docs = self.render(source, source_ip="172.18.0.2")
        self.assertNotIn("hostAliases", docs["Job", NAME]["spec"]["template"]["spec"])
        self.assertIn({"to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}], "ports": [{"protocol": "TCP", "port": 30555}]},
                      docs["NetworkPolicy", NAME]["spec"]["egress"])
        self.render(source, expected="source.ip must match the literal registry IP")

    def test_needs_the_exact_public_signing_authority(self):
        self.server.documents[TRUST_PATH]["data"]["image-signing.ca.crt"] += CA
        self.render(expected="requires one public PEM certificate in bao-certificates-trust/image-signing.ca.crt")
        key = "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n"
        self.render(expected="source.caPEM must contain the bootstrap registry's public PEM CA", source_ca=CA + key)

    def test_requires_pinned_upstream_and_scopes_zot_write_to_carrier(self):
        self.render(SOURCE.split("@")[0] + ":latest", expected="requires the exact digest-pinned carrier")
        overlay = yaml.safe_load((PREREQUISITES / "zot-workload-identity.yaml").read_text())
        registry = json.loads(overlay["configFiles"]["config.json"])["http"]
        publisher = next(item for item in registry["auth"]["bearer"]["oidc"] if item["audiences"] == [AUDIENCE])
        checks = [item["expression"] for item in publisher["claimMapping"]["validations"]]
        self.assertIn("claims.sub == 'system:serviceaccount:prt-zot:iori-launch-publisher'", checks)
        policies = registry["accessControl"]["repositories"]
        selected = {repository for repository, policy in policies.items()
                    if any("iori-platform-publisher" in scope.get("groups", []) for scope in policy.get("policies", []))}
        self.assertEqual(selected, {"iori/system/iori-launch-init"})


if __name__ == "__main__":
    unittest.main()
