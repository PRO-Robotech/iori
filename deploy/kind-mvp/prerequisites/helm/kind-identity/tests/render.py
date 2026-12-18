#!/usr/bin/env python3
"""Check the Kind identity hook against the installed API Service contract."""

from copy import deepcopy
from ipaddress import ip_network
from pathlib import Path
import json
import subprocess
import sys
import unittest

import yaml

CHART = Path(__file__).resolve().parents[1]
PREREQUISITES = CHART.parents[1]
SOURCE = PREREQUISITES.parents[2]
sys.path.insert(0, str(SOURCE / "deploy" / "iori" / "tests"))
sys.path.insert(0, str(PREREQUISITES / "kaname" / "tests"))
import proxy as fixture
import test_kind_bao as kaname_fixture

NAME = "iori-kind-identity"
NAMESPACE = "prt-kaname"
SLICE_PATH = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
API_BACKEND = "172.19.0.2"


class KindIdentityRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.requests = []
        discovery = self.server.documents
        discovery["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.1",
                     "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        discovery["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        discovery["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        discovery[SLICE_PATH] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"namespace": "default", "name": "kubernetes",
                         "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "addressType": "IPv4", "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
            "endpoints": [{"addresses": [API_BACKEND], "conditions": {"ready": True}}],
        }

    def render(self, *args, expected=None):
        command = [
            "helm", "template", NAME, str(CHART), "-n", NAMESPACE, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "--set-string", f"image={fixture.IMAGE}", *args,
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
        self.assertEqual((inputs["apiServiceIp"], inputs["apiEndpointIp"], inputs["apiEndpointPort"]),
                         ("10.96.0.1", API_BACKEND, 6443))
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
                              [(f"{API_BACKEND}/32", 6443)])

    def test_installation_uses_the_observed_backend_and_default_api_settings(self):
        config = yaml.safe_load((PREREQUISITES / "kind-openbao.yaml").read_text())
        self.assertEqual(len(config["nodes"]), 1)
        node = config["nodes"][0]
        self.assertEqual(node["role"], "control-plane")
        pod_subnet = ip_network(config["networking"]["podSubnet"])
        gateway = str(pod_subnet.network_address + 1)
        kubeadm = [yaml.safe_load(patch) for patch in node["kubeadmConfigPatches"]]
        for patch in kubeadm:
            api = patch.get("apiServer", {})
            self.assertNotIn(gateway, api.get("certSANs", []))
            extra_args = {item["name"] for item in api.get("extraArgs", [])}
            self.assertTrue(extra_args.isdisjoint({"advertise-address", "bind-address", "service-account-jwks-uri"}))

        replacement = "172.20.0.4"
        endpoint = self.server.documents[SLICE_PATH]["endpoints"][0]
        endpoint["addresses"] = [replacement]
        rendered = self.render()
        config = json.loads(rendered["ConfigMap", f"{NAME}-config"]["data"]["config.json"])
        self.assertEqual(config["apiEndpointIp"], replacement)
        self.assertEqual(rendered["NetworkPolicy", NAME]["spec"]["egress"], [{
            "to": [{"ipBlock": {"cidr": f"{replacement}/32"}}], "ports": [{"protocol": "TCP", "port": 6443}],
        }])
        self.assertIn(SLICE_PATH, self.server.requests)
        self.assertNotIn(SLICE_PATH.rsplit("/", 1)[0], self.server.requests)

    def test_rejects_federation_overrides_the_kaname_profile_cannot_accept(self):
        self.render("--set-string", "federation.module=some-other-module",
                    expected="requires the fixed Kaname installation controller identity and audience")

    def test_packaged_kaname_renders_with_the_shipped_publication_values(self):
        self.server.documents = kaname_fixture.fixture_documents()
        contracts = SOURCE / "contracts"
        if contracts.is_dir():
            catalog = contracts / "kaname-catalog.iam.yaml"
            installation = contracts / "kaname-installation.iam.yaml"
        else:
            catalog = SOURCE / "deploy" / "kaname" / "iori.iam.yaml"
            installation = SOURCE / "deploy" / "kaname" / "iori-installation.iam.yaml"
        command = [
            "helm", "template", "kaname", str(CHART.parent / "kaname-installation-0.1.20.tgz"),
            "-n", NAMESPACE, "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
            "-f", str(PREREQUISITES / "kind-kaname.yaml"), "-f", str(CHART / "kaname-publication.yaml"),
            "--set-string", f"kaname.image=fixture.test/kaname@sha256:{kaname_fixture.DIGEST}",
            "--set-string", f"publication.adapterImage={fixture.IMAGE}",
            "--set-file", rf"publication.manifests.iori\.iam\.yaml={catalog}",
            "--set-file", rf"publication.manifests.iori-installation\.iam\.yaml={installation}",
        ]
        rendered = subprocess.run(command, text=True, capture_output=True, timeout=15)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        docs = {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(rendered.stdout) if item}
        self.assertTrue(all(kind != "Secret" for kind, _name in docs))
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))

        lookup_path = f"{kaname_fixture.NAMESPACE}/configmaps/{NAME}"
        public_identity = self.server.documents[lookup_path]["data"]
        intent = json.loads(public_identity["initial-federation.json"])
        owner = docs["ConfigMap", "kaname-publication-owner"]
        self.assertEqual(owner["data"]["initial-federation.json"], public_identity["initial-federation.json"])

        delivery = docs["ConfigMap", "kaname-authority-delivery"]["data"]
        self.assertCountEqual(delivery, ["iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml"])
        self.assertEqual(delivery["iori.iam.yaml"], catalog.read_text())
        self.assertEqual(delivery["iori-installation.iam.yaml"], installation.read_text())
        self.assertEqual(yaml.safe_load(delivery["iori-controller.iam.yaml"]), {
            "apiVersion": "iam/v1", "module": intent["module"], "revision": 1,
            "seed": {"serviceAccounts": [{
                "account": "system", "name": intent["serviceAccountName"],
                "description": "Iori installation controller identity",
            }]},
        })

        pod = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        complete = next(container for container in pod["initContainers"] if container["name"] == "complete-publication")
        self.assertIn({"name": "INITIAL_FEDERATION_SHA256", "value": public_identity["initial-federation.sha256"]},
                      complete["env"])
        self.assertIn({"name": "BOOTSTRAP_PUBLIC_KEY_SHA256", "value": kaname_fixture.DIGEST}, complete["env"])

    def test_requires_one_ready_active_backend(self):
        expected = "requires exactly one Ready IPv4 backend"
        source = self.server.documents.pop(SLICE_PATH)
        self.render(expected=expected)
        self.server.documents[SLICE_PATH] = source
        endpoint = source["endpoints"][0]
        endpoint["conditions"]["terminating"] = True
        self.render(expected=expected)
        endpoint["conditions"]["terminating"] = False
        other = deepcopy(endpoint)
        other["addresses"] = ["172.19.0.3"]
        source["endpoints"].append(other)
        self.render(expected=expected)
        source["endpoints"].pop()
        endpoint["addresses"] = ["10.244.0.1"]
        self.render(expected=expected)


if __name__ == "__main__":
    unittest.main()
