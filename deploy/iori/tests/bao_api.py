#!/usr/bin/env python3
"""Verify the native API OpenBao reader and its Pod access boundaries."""

from copy import deepcopy
import json
import re
import unittest

import proxy as fixture
from cold_install_values import (
    KEY_MOUNT, OPENBAO_CA, OPENBAO_CA_PATH, install_api_runtime_fixture, install_openbao_ca,
)


class BaoAPI(fixture.ProxyRenderTests):
    def test_startup_reads_only_the_enabled_keys_with_a_dedicated_jwt(self):
        values = install_api_runtime_fixture(self)
        install_openbao_ca(self)
        docs = self.render(values, release="iori")
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-api")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertFalse(docs["ServiceAccount", "iori-api"]["automountServiceAccountToken"])
        self.assertFalse({"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} & {kind for kind, _ in docs})

        agent, migration = pod["initContainers"]
        self.assertEqual(agent["name"], "openbao-agent")
        self.assertEqual(migration["name"], "iori-migrate")
        self.assertNotIn("restartPolicy", migration)
        self.assertTrue({"startupProbe", "readinessProbe", "ports"}.isdisjoint(migration))
        self.assertNotIn("restartPolicy", agent)
        self.assertEqual(agent["command"], ["/usr/bin/bao"])
        self.assertEqual(agent["args"], ["agent", "-config=/etc/iori-openbao-agent/agent.hcl"])
        self.assertNotIn("env", agent)
        self.assertNotIn("envFrom", agent)
        self.assertEqual(agent["image"], fixture.KIND_OPENBAO_IMAGE)
        self.assertEqual(agent["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["runAsUser"], 65532)
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)

        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertTrue({"infrastructure-control", "infrastructure-control-input", "cnpg-writer-fence", "observations"}
                        .isdisjoint(volumes))
        self.assertEqual(volumes["openbao-keys"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
        self.assertEqual(volumes["openbao-identity"]["projected"], {
            "defaultMode": 0o440, "sources": [{"serviceAccountToken": {
                "audience": "iori://kind/iori-reader", "expirationSeconds": 600, "path": "token",
            }}, {"configMap": {"name": "bao-agent-keys-state", "items": [{"key": "phase", "path": "phase"}]}}],
        })
        self.assertEqual(agent["volumeMounts"], [
            {"name": "openbao-agent", "mountPath": "/etc/iori-openbao-agent", "readOnly": True},
            {"name": "openbao-identity", "mountPath": "/etc/iori-openbao-identity", "readOnly": True},
            {"name": "openbao-keys", "mountPath": KEY_MOUNT},
        ])
        self.assertEqual(migration["volumeMounts"], [
            {"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True},
        ])
        application, = pod["containers"]
        self.assertEqual(application["volumeMounts"], [
            {"name": "material", "mountPath": "/var/run/iori/api", "readOnly": True},
            {"name": "openbao-keys", "mountPath": KEY_MOUNT, "readOnly": True},
        ])
        self.assertIn({"configMap": {"name": "iori-api-config",
                                     "items": [{"key": "config.json", "path": "config.json"}]}},
                      volumes["material"]["projected"]["sources"])
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])

        config_map = docs["ConfigMap", volumes["openbao-agent"]["configMap"]["name"]]
        self.assertTrue(config_map["immutable"])
        self.assertEqual(set(config_map["data"]), {"agent.hcl", "ca.crt"})
        self.assertEqual(config_map["data"]["ca.crt"], OPENBAO_CA)
        hcl = config_map["data"]["agent.hcl"]
        for setting in (
            "exit_after_auth = true", 'address = "https://openbao.prt-openbao.svc.cluster.local:8200"',
            'ca_cert = "/etc/iori-openbao-agent/ca.crt"', 'method "kubernetes"', 'mount_path = "auth/k8s-kind"',
            'role = "iori-reader"', 'token_path = "/etc/iori-openbao-identity/token"', "exit_on_retry_failure = true",
        ):
            self.assertIn(setting, hcl)
        self.assertNotRegex(hcl, r"\b(sink|listener|cache|api_proxy|tls_skip_verify)\b")
        blocks = re.findall(r"^template \{\n(.*?)^\}", hcl, re.MULTILINE | re.DOTALL)
        templates = {}
        for block in blocks:
            settings = dict(line.strip().split(" = ", 1) for line in block.splitlines())
            key = json.loads(settings.pop("destination"))
            contents = json.loads(settings.pop("contents"))
            templates[key] = contents
            self.assertEqual(settings, {
                "create_dest_dirs": "false", "error_on_missing_key": "true", "perms": '"0400"', "backup": "false",
            })
            self.assertIn("base64Decode .Data.data.value", contents)
            self.assertIn("(len $raw) 32", contents)
            self.assertTrue(contents.endswith("{{ $raw }}{{ end }}"))
            self.assertNotIn("\n", contents)
        self.assertEqual(set(templates), {f"{KEY_MOUNT}/{name}-v1.key" for name in (
            "preconditions", "cursors", "vault-digests",
        )})
        for name in ("preconditions", "cursors", "vault-digests"):
            self.assertIn(f'with secret "platform-secrets/data/prt-iori/{name}/v1"',
                          templates[f"{KEY_MOUNT}/{name}-v1.key"])

    def test_requires_public_immutable_ca_owned_by_openbao_materials(self):
        values = install_api_runtime_fixture(self)
        ownership_error = "must be immutable and owned by Helm release openbao"
        self.render(values, release="iori", expected=ownership_error)

        install_openbao_ca(self)
        source = self.server.documents[OPENBAO_CA_PATH]
        variants = (
            ("mutable", lambda ca: ca.update(immutable=False), ownership_error),
            ("other release", lambda ca: ca["metadata"]["annotations"].update(
                {"meta.helm.sh/release-name": "foreign"}), ownership_error),
            ("private data", lambda ca: ca["data"].update({"ca.key": "private-key"}), "must contain only public PEM ca.crt"),
            ("malformed", lambda ca: ca["data"].update({"ca.crt": "invalid"}), "must contain only public PEM ca.crt"),
        )
        for name, mutate, expected in variants:
            with self.subTest(name=name):
                self.server.documents[OPENBAO_CA_PATH] = ca = deepcopy(source)
                mutate(ca)
                self.render(values, release="iori", expected=expected)

    def test_disabling_required_certificates_or_agent_keys_fails(self):
        values = install_api_runtime_fixture(self)
        values["api"]["baoCertificates"]["enabled"] = False
        self.render(values, release="iori", expected="api.enabled requires api.baoCertificates.enabled")
        values["api"]["baoCertificates"]["enabled"] = True
        values["api"]["generateRuntimeKeys"] = False
        self.render(values, release="iori", expected="public JSON configuration and Agent keys")
        values["api"]["enabled"] = False
        values["api"]["database"]["kindGenesis"] = False
        values["walOwner"]["enabled"] = False
        self.render(values, release="iori", expected="api.baoCertificates requires api.enabled")
        values["api"]["baoCertificates"]["enabled"] = False
        docs = self.render(values, release="iori")
        self.assertNotIn(("Deployment", "iori-api"), docs)
        self.assertNotIn(("ConfigMap", "iori-api-config"), docs)
        self.assertFalse([name for kind, name in docs if kind == "Secret"])


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoAPI(name) for name in loader.getTestCaseNames(BaoAPI)
                              if name in BaoAPI.__dict__)


if __name__ == "__main__":
    unittest.main()
