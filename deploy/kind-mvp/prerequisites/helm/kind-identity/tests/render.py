#!/usr/bin/env python3
"""Check the Kind identity hook against the installed API Service contract."""

from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "iori" / "tests"))
import proxy as fixture


CHART = Path(__file__).resolve().parents[1]
NAME = "iori-kind-identity"
NAMESPACE = "prt-kaname"
SLICE_PATH = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"


class KindIdentityRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        discovery = self.server.documents
        discovery["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        discovery["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        discovery["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        discovery[SLICE_PATH] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList",
            "items": [{
                "metadata": {"name": "kubernetes-ab", "labels": {"kubernetes.io/service-name": "kubernetes"}},
                "addressType": "IPv4", "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
                "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}],
            }],
        }

    def render(self, expected=None):
        command = [
            "helm", "template", NAME, str(CHART), "-n", NAMESPACE, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "--set-string", f"image={fixture.IMAGE}",
        ]
        result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(result.stdout) if item}

    def test_hook_seals_only_the_owned_blank_config_map(self):
        docs = self.render()
        output = docs["ConfigMap", NAME]
        self.assertEqual(output["metadata"]["annotations"], {
            "meta.helm.sh/release-name": NAME, "meta.helm.sh/release-namespace": NAMESPACE,
        })
        self.assertNotIn("data", output)
        self.assertNotIn("immutable", output)
        inputs = json.loads(docs["ConfigMap", f"{NAME}-config"]["data"]["config.json"])
        self.assertEqual((inputs["apiServiceIp"], inputs["apiEndpointIp"], inputs["apiEndpointPort"]), ("10.96.0.1", "172.19.0.2", 6443))
        self.assertEqual(docs["ClusterRole", NAME]["rules"], [{
            "nonResourceURLs": ["/.well-known/openid-configuration", "/openid/v1/jwks"], "verbs": ["get"],
        }])
        self.assertEqual(docs["Role", NAME]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [NAME], "verbs": ["get", "patch"]},
        ])
        job = docs["Job", NAME]
        self.assertEqual(job["metadata"]["annotations"]["helm.sh/hook"], "post-install")
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["containers"][0]["args"][0], "kind-identity")
        self.assertEqual(pod["serviceAccountName"], NAME)
        self.assertFalse(pod["automountServiceAccountToken"])
        egress = docs["NetworkPolicy", NAME]["spec"]["egress"]
        self.assertCountEqual([(rule["to"][0]["ipBlock"]["cidr"], rule["ports"][0]["port"]) for rule in egress],
                              [("10.96.0.1/32", 443), ("172.19.0.2/32", 6443)])

    def test_requires_one_ready_active_backend(self):
        source = self.server.documents[SLICE_PATH]
        source["items"][0]["endpoints"][0]["conditions"]["terminating"] = True
        self.render(expected="requires exactly one Ready Kubernetes Service backend")
        source["items"][0]["endpoints"][0]["conditions"]["terminating"] = False
        other = deepcopy(source["items"][0])
        other["endpoints"][0]["addresses"] = ["172.19.0.3"]
        source["items"].append(other)
        self.render(expected="requires exactly one Ready Kubernetes Service backend")


if __name__ == "__main__":
    unittest.main()
