#!/usr/bin/env python3
"""Render the optional Kind node publisher for the OpenBao Zot issuer."""

import subprocess
import unittest

import yaml

import render as bao_render


NAME = "iori-kind-zot-trust"
NAMESPACE = "prt-zot"
OUTPUT = "/run/iori-zot-trust"


class ZotTrustRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bao_render.BaoCertificateRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        bao_render.BaoCertificateRenderTests.setUp(self)

    def render(self, namespace, enabled=None):
        command = [
            "helm", "template", "bao-certificates", str(bao_render.CHART), "--namespace", namespace,
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
            "--set-string", f"adapterImage={bao_render.fixture.IMAGE}",
        ]
        if enabled is not None:
            command += ["--set", f"kindZotTrust={str(enabled).lower()}"]
        result = subprocess.run(command, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_publisher_requires_opt_in_and_zot_namespace(self):
        for namespace, enabled in ((NAMESPACE, None), (NAMESPACE, False), ("prt-openbao", True)):
            with self.subTest(namespace=namespace, enabled=enabled):
                docs = self.render(namespace, enabled)
                self.assertNotIn(("DaemonSet", NAME), docs)
                self.assertNotIn(("NetworkPolicy", NAME), docs)

    def test_publisher_mounts_only_public_inputs_and_the_kind_output(self):
        docs = self.render(NAMESPACE, True)
        daemon = docs["DaemonSet", NAME]
        self.assertEqual(daemon["metadata"]["namespace"], NAMESPACE)
        pod = daemon["spec"]["template"]["spec"]
        self.assertEqual(pod["nodeSelector"], {"node-role.kubernetes.io/control-plane": ""})
        self.assertEqual(pod["tolerations"], [
            {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"},
        ])
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod.get("hostNetwork", False))
        self.assertEqual(pod["securityContext"], {"seccompProfile": {"type": "RuntimeDefault"}})
        container, = pod["containers"]
        self.assertEqual(container["args"], ["kind-zot-trust", "sync"])
        self.assertEqual(container["readinessProbe"]["exec"]["command"], ["/iori-adapter", "kind-zot-trust", "ready"])
        self.assertEqual(container["securityContext"], {
            "runAsUser": 0, "runAsGroup": 0, "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(container["volumeMounts"], [
            {"name": "issuer", "mountPath": "/trust", "readOnly": True},
            {"name": "publication", "mountPath": OUTPUT},
        ])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes, {
            "issuer": {"name": "issuer", "configMap": {
                "name": "bao-certificates-trust", "optional": True,
                "items": [{"key": "zot-server.ca.crt", "path": "ca.crt"}, {"key": "root.crt", "path": "root.crt"}],
            }},
            "publication": {"name": "publication", "hostPath": {"path": OUTPUT, "type": "DirectoryOrCreate"}},
        })
        trust = docs["ConfigMap", "bao-certificates-trust"]
        self.assertTrue(trust["immutable"])
        self.assertEqual(trust["data"]["zot-server.ca.crt"], bao_render.public_pem("zot-server.ca.crt"))
        self.assertEqual(trust["data"]["root.crt"], bao_render.public_pem("root.crt"))
        policy = docs["NetworkPolicy", NAME]
        self.assertEqual(policy["metadata"]["namespace"], NAMESPACE)
        self.assertEqual(policy["spec"], {
            "podSelector": daemon["spec"]["selector"],
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        })


if __name__ == "__main__":
    unittest.main()
