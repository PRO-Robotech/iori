#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify the pinned Kind port, Zot Service and server certificate agree."""

from pathlib import Path
import subprocess
import unittest

import yaml

PREREQUISITES = Path(__file__).resolve().parents[3]
GATEWAY = "172.18.0.1"
PORT = 30555
BUILD_REGISTRY_NODE_IMAGE = (
    "kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5"
)


def render(name, chart, *options):
    result = subprocess.run(
        [
            "helm", "template", name, str(PREREQUISITES / chart),
            "--namespace", "prt-iori-release", "--kubeconfig", "/dev/null",
            *options,
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


class BuildRegistryRenderTest(unittest.TestCase):
    def test_kind_exposes_registry_only_on_the_pinned_bridge_gateway(self):
        profile = yaml.safe_load((PREREQUISITES / "kind-build-registry.yaml").read_text())
        self.assertEqual(profile["kind"], "Cluster")
        self.assertEqual(profile["apiVersion"], "kind.x-k8s.io/v1alpha4")
        self.assertEqual(profile["networking"]["apiServerAddress"], "127.0.0.1")
        node, = profile["nodes"]
        self.assertEqual(node["role"], "control-plane")
        self.assertEqual(node["image"], BUILD_REGISTRY_NODE_IMAGE)
        self.assertEqual(node["extraPortMappings"], [{
            "containerPort": PORT, "hostPort": PORT, "listenAddress": GATEWAY, "protocol": "TCP",
        }])

    def test_stage_certificate_verifies_the_same_gateway_address(self):
        documents = render(
            "iori-release-authority", "helm/release-authority",
            "--set-string", "registryAddress=" + GATEWAY,
        )
        certificate, = (
            doc for doc in documents
            if doc["kind"] == "Certificate" and doc["metadata"]["name"] == "tls-iori-release-zot-server"
        )
        spec = certificate["spec"]
        self.assertEqual(spec["ipAddresses"], [GATEWAY])
        self.assertEqual(spec["secretName"], "zot-tls")
        self.assertEqual(spec["issuerRef"], {"kind": "Issuer", "name": "iori-staging-ca"})
        self.assertIn("server auth", spec["usages"])

    def test_packaged_zot_exposes_the_mapped_node_port(self):
        documents = render(
            "zot", "helm/zot-0.1.124.tgz", "-f", str(PREREQUISITES / "release-zot.yaml"),
        )
        service, = (doc for doc in documents if doc["kind"] == "Service" and doc["metadata"]["name"] == "zot")
        self.assertEqual(service["spec"]["type"], "NodePort")
        port, = service["spec"]["ports"]
        self.assertEqual(port["nodePort"], PORT)
        self.assertEqual(port["protocol"], "TCP")


if __name__ == "__main__":
    unittest.main()
