#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
RELEASE = "openbao-platform-controller"
NAMESPACE = "prt-openbao"
CONFIG = f"{RELEASE}-agent"
ADAPTER_IMAGE = "registry.example/iori/adapter@sha256:" + "a" * 64
AGENT_IMAGE = (
    "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:"
    "b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
)
AGENT_CONFIG_DIR = "/etc/iori/bao-agent"
AUTH_DIR = "/var/run/iori/bao-agent-auth"
TRUST_DIR = "/etc/iori/openbao-trust"
SOCKET_DIR = "/var/run/iori/bao-agent"
WRITER_ROLE = "openbao-platform-role-writer"
WRITER_SOCKET_DIR = "/var/run/iori/bao-role-writer"
LABELS = {
    "app.kubernetes.io/name": RELEASE,
    "app.kubernetes.io/instance": RELEASE,
}


def render(*values, release=RELEASE, namespace=NAMESPACE, kubernetes="1.36.1"):
    return subprocess.run(
        ["helm", "template", release, str(CHART), "--namespace", namespace, "--kube-version", kubernetes, *values],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )


class ControllerChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = render("--set-string", f"adapterImage={ADAPTER_IMAGE}")
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.resources = list(yaml.safe_load_all(result.stdout))
        cls.by_kind = {resource["kind"]: resource for resource in cls.resources}
        cls.template = cls.by_kind["Deployment"]["spec"]["template"]
        cls.pod = cls.template["spec"]
        cls.agent, cls.writer_agent = cls.pod["initContainers"]
        cls.controller, = cls.pod["containers"]

    def test_release_has_no_kubernetes_privileges_or_public_endpoint(self):
        self.assertCountEqual(
            [resource["kind"] for resource in self.resources],
            ["ConfigMap", "ServiceAccount", "Deployment", "NetworkPolicy"],
        )
        for resource in self.resources:
            metadata = resource["metadata"]
            self.assertEqual(metadata["namespace"], NAMESPACE)
            self.assertEqual(metadata["name"], CONFIG if resource["kind"] == "ConfigMap" else RELEASE)
            self.assertFalse(metadata.get("annotations"))
        self.assertIs(self.by_kind["ServiceAccount"]["automountServiceAccountToken"], False)
        self.assertIs(self.pod["automountServiceAccountToken"], False)
        self.assertIs(self.pod["enableServiceLinks"], False)
        self.assertEqual(self.pod["serviceAccountName"], RELEASE)

    def test_agent_proxy_uses_only_its_private_identity_and_public_trust(self):
        volumes = [
            {"name": "agent-config", "configMap": {
                "name": CONFIG, "items": [
                    {"key": "agent.hcl", "path": "agent.hcl"},
                    {"key": "role-writer.hcl", "path": "role-writer.hcl"},
                ],
            }},
            {"name": "openbao-trust", "configMap": {
                "name": "openbao-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}],
            }},
        ]
        for container, name, role, config, auth, socket, directory in (
            (self.agent, "openbao-agent", RELEASE, "agent.hcl", "agent-auth", "agent-socket", SOCKET_DIR),
            (self.writer_agent, "openbao-role-writer-agent", WRITER_ROLE, "role-writer.hcl",
             "role-writer-auth", "role-writer-socket", WRITER_SOCKET_DIR),
        ):
            with self.subTest(agent=name):
                self.assertEqual(container["name"], name)
                self.assertEqual(container["image"], AGENT_IMAGE)
                self.assertEqual(container["restartPolicy"], "Always")
                self.assertEqual(container["command"], ["/usr/bin/bao"])
                self.assertEqual(container["args"], ["agent", f"-config={AGENT_CONFIG_DIR}/{config}"])
                self.assertCountEqual(container["volumeMounts"], [
                    {"name": "agent-config", "mountPath": AGENT_CONFIG_DIR, "readOnly": True},
                    {"name": "openbao-trust", "mountPath": TRUST_DIR, "readOnly": True},
                    {"name": auth, "mountPath": AUTH_DIR, "readOnly": True},
                    {"name": socket, "mountPath": directory},
                ])
                volumes.extend([
                    {"name": auth, "projected": {"defaultMode": 0o440, "sources": [
                        {"serviceAccountToken": {
                            "audience": f"iori://kind/{role}", "expirationSeconds": 600, "path": "token",
                        }},
                    ]}},
                    {"name": socket, "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                ])
        self.assertCountEqual(self.pod["volumes"], volumes)
        for container in (self.agent, self.writer_agent, self.controller):
            self.assertNotIn("env", container)
            self.assertNotIn("envFrom", container)

    def test_each_agent_configuration_uses_its_own_forced_unix_proxy(self):
        data = self.by_kind["ConfigMap"]["data"]
        self.assertCountEqual(list(data), ["agent.hcl", "role-writer.hcl"])
        for config, role, socket in (
            ("agent.hcl", RELEASE, f"{SOCKET_DIR}/auditor.sock"),
            ("role-writer.hcl", WRITER_ROLE, f"{WRITER_SOCKET_DIR}/writer.sock"),
        ):
            hcl = data[config]
            for line in (
                'log_level = "warn"',
                'address = "https://openbao.prt-openbao.svc.cluster.local:8200"',
                f'ca_cert = "{TRUST_DIR}/ca.crt"',
                'mount_path = "auth/k8s-kind"',
                'method "kubernetes" {',
                f'role = "{role}"',
                f'token_path = "{AUTH_DIR}/token"',
                'api_proxy {',
                'use_auto_auth_token = "force"',
                'listener "unix" {',
                f'address = "{socket}"',
                'socket_mode = "0600"',
                'socket_user = "65532"',
                'socket_group = "65532"',
                "tls_disable = true",
                "require_request_header = true",
            ):
                with self.subTest(config=config, line=line):
                    self.assertIn(line, [entry.strip() for entry in hcl.splitlines()])
            self.assertEqual(hcl.count("listener "), 1)
            self.assertNotRegex(hcl, r"\b(cache|sink|template|exec|tls_skip_verify)\b")
        checksum_input = json.dumps([data["agent.hcl"], data["role-writer.hcl"]], separators=(",", ":"))
        self.assertEqual(
            self.template["metadata"]["annotations"]["checksum/agent-config"],
            hashlib.sha256(checksum_input.encode()).hexdigest(),
        )

    def test_controller_probes_reconciliation_and_uses_the_socket_only(self):
        self.assertEqual(self.controller["image"], ADAPTER_IMAGE)
        self.assertEqual(self.controller["args"], [RELEASE])
        self.assertNotIn("command", self.controller)
        self.assertEqual(self.controller["volumeMounts"], [
            {"name": "agent-socket", "mountPath": SOCKET_DIR, "readOnly": True},
            {"name": "role-writer-socket", "mountPath": WRITER_SOCKET_DIR, "readOnly": True},
        ])
        self.assertEqual(self.controller["ports"], [
            {"name": "http", "containerPort": 8080, "protocol": "TCP"},
        ])
        self.assertEqual(self.controller["readinessProbe"]["httpGet"], {"path": "/readyz", "port": "http"})
        self.assertEqual(self.controller["readinessProbe"]["failureThreshold"], 1)
        self.assertNotIn("livenessProbe", self.controller)

    def test_pod_is_restricted(self):
        self.assertEqual(self.pod["securityContext"], {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
            "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"},
        })
        for field in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"):
            self.assertFalse(self.pod.get(field))
        for container in (self.agent, self.writer_agent, self.controller):
            self.assertEqual(container["securityContext"], {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            })
            self.assertEqual(set(container["resources"]), {"requests", "limits"})
            self.assertNotIn("lifecycle", container)

    def test_network_allows_only_openbao_and_cluster_dns_egress(self):
        deployment = self.by_kind["Deployment"]["spec"]
        policy = self.by_kind["NetworkPolicy"]["spec"]
        self.assertEqual(self.template["metadata"]["labels"], LABELS)
        self.assertEqual(deployment["selector"], {"matchLabels": LABELS})
        self.assertEqual(policy["podSelector"], deployment["selector"])
        self.assertCountEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [])
        self.assertCountEqual(policy["egress"], [
            {"to": [{"podSelector": {"matchLabels": {
                "app.kubernetes.io/name": "openbao", "app.kubernetes.io/instance": "openbao",
                "component": "server",
            }}}], "ports": [{"port": 8200, "protocol": "TCP"}]},
            {"to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }], "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
        ])

    def test_rejects_other_releases_and_namespaces(self):
        values = ("--set-string", f"adapterImage={ADAPTER_IMAGE}")
        for overrides in ({"namespace": "prt-iori"}, {"release": "bao-platform-controller"}):
            with self.subTest(overrides=overrides):
                result = render(*values, **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires release openbao-platform-controller in prt-openbao", result.stderr)

    def test_rejects_unpinned_or_missing_adapter_image(self):
        for values in (
            (),
            ("--set", "adapterImage=123"),
            ("--set-string", "adapterImage=registry.example/iori/adapter:latest"),
            ("--set-string", "adapterImage=registry.example/iori/adapter@sha256:wrong"),
        ):
            with self.subTest(values=values):
                result = render(*values)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("adapterImage must be pinned by sha256 digest", result.stderr)

    def test_rejects_kubernetes_without_enabled_native_sidecars_by_default(self):
        result = render("--set-string", f"adapterImage={ADAPTER_IMAGE}", kubernetes="1.28.15")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("kubeVersion", result.stderr)


if __name__ == "__main__":
    unittest.main()
