#!/usr/bin/env python3
"""Render the OpenBao authorization Job as part of the Iori installation."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from bao_projection import BaoProjectionTests, PROFILE


CONTROLLER = "openbao-authorization-controller"
OPENBAO_NS = "prt-openbao"
IORI_NS = "prt-iori"


class BaoControllerTests(BaoProjectionTests):
    def test_unified_iori_emits_only_the_profile_and_namespaced_permissions(self):
        with TemporaryDirectory(prefix="iori-authorization-split.") as directory:
            chart = Path(directory)
            templates = chart / "templates"
            templates.mkdir()
            (chart / "Chart.yaml").write_text("apiVersion: v2\nname: authorization-split\nversion: 0.1.0\n")
            original = Path(__file__).resolve().parents[1] / "templates" / "bao-projection-controller.yaml"
            shutil.copyfile(original, templates / original.name)
            # Fixture the chart-wide resolved enrollment; use the real controller template.
            (templates / "_inputs.tpl").write_text(
                '{{ define "iori.apiCLILogin" }}{"vault":{"receiptName":"iori-api-oauth-vault-receipt"}}{{ end }}\n'
                '{{ define "iori.kindUnifiedWALInstallation" }}true{{ end }}\n')
            docs = self.render({
                "installationId": "iori-mvp", "api": {"baoCertificates": {"enabled": True}, "cliLogin": {"enabled": True}},
                "vaultProjection": {"enabled": True},
            }, chart=chart, release="iori", server=False)
        self.assertEqual(set(docs), {("ConfigMap", PROFILE), ("Role", CONTROLLER), ("RoleBinding", CONTROLLER)})
        self.assertEqual({resource["metadata"]["namespace"] for resource in docs.values()}, {IORI_NS})
        binding = docs["RoleBinding", CONTROLLER]
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NS}])
        self.assertEqual(docs["Role", CONTROLLER]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
             "resourceNames": ["iori-api-oauth-vault-receipt", "iori-projection-public"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"], "resourceNames": [PROFILE]},
        ])

    def test_install_creates_the_controller_and_its_exact_public_permissions(self):
        values = self.projection_values()
        for purpose in ("primary", "registration", "vault"):
            values["api"]["cliLogin"][purpose]["enrollment"]["kubernetes"] = {
                "apiServerIP": "10.96.0.1",
                "apiServerEndpoints": [{"ip": "172.20.0.2", "port": 6443}],
            }
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        self.assertNotIn(("Deployment", CONTROLLER), docs)

        result = docs["ConfigMap", PROFILE]
        self.assertFalse(result.get("data"))
        self.assertFalse(result.get("binaryData"))
        self.assertFalse(result.get("immutable"))
        self.assertEqual(result["metadata"], {
            "name": PROFILE, "namespace": IORI_NS,
            "labels": {"app.kubernetes.io/managed-by": "Helm",
                       "iori.pro-robotech.io/installation-id": values.get("installationId", "iori-mvp")},
            "annotations": {"meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": IORI_NS},
        })
        account = docs["ServiceAccount", CONTROLLER]
        self.assertEqual(account["metadata"]["namespace"], OPENBAO_NS)
        self.assertFalse(account["automountServiceAccountToken"])
        role, binding = (docs[kind, CONTROLLER] for kind in ("Role", "RoleBinding"))
        self.assertEqual(role["metadata"]["namespace"], IORI_NS)
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
             "resourceNames": ["iori-api-oauth-vault-receipt", "iori-projection-public"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"],
             "resourceNames": [PROFILE]},
        ])
        self.assertEqual(binding["metadata"]["namespace"], IORI_NS)
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": CONTROLLER})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NS}])

        job = docs["Job", CONTROLLER]
        self.assertEqual(job["metadata"]["namespace"], OPENBAO_NS)
        self.assertNotIn("helm.sh/hook", job["metadata"].get("annotations", {}))
        template = job["spec"]["template"]
        policy = docs["NetworkPolicy", CONTROLLER]
        self.assertEqual(policy["metadata"]["namespace"], OPENBAO_NS)
        self.assertEqual(policy["spec"]["podSelector"]["matchLabels"], template["metadata"]["labels"])
        self.assertEqual(policy["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["spec"]["ingress"], [])
        self.assertEqual(policy["spec"]["egress"], [
            {"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}], "ports": [{"port": 443, "protocol": "TCP"}]},
            {"to": [{"ipBlock": {"cidr": "172.20.0.2/32"}}], "ports": [{"port": 6443, "protocol": "TCP"}]},
            {"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "openbao",
                                                      "app.kubernetes.io/instance": "openbao", "component": "server"}}}],
             "ports": [{"port": 8200, "protocol": "TCP"}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                     "podSelector": {"matchLabels": {"app": "kaname"}}}],
             "ports": [{"port": 9097, "protocol": "TCP"}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
        ])

        pod = template["spec"]
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["restartPolicy"], "Never")
        self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                                  "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}})
        agent, = pod["initContainers"]
        controller, = pod["containers"]
        for container in (agent, controller):
            self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False,
                                                            "readOnlyRootFilesystem": True,
                                                            "capabilities": {"drop": ["ALL"]}})
        self.assertEqual(agent["name"], "openbao-agent")
        self.assertEqual(agent["restartPolicy"], "Always")
        self.assertEqual(agent["command"], ["/usr/bin/bao"])
        self.assertEqual({mount["name"] for mount in agent["volumeMounts"]},
                         {"agent-config", "openbao-trust", "agent-auth", "agent-socket"})
        self.assertEqual(controller["args"], [CONTROLLER, "https://10.96.0.1:443"])
        self.assertEqual(controller["image"], values["proxy"]["image"])
        self.assertEqual(controller["volumeMounts"], [
            {"name": "agent-socket", "mountPath": "/var/run/iori/bao-agent", "readOnly": True},
            {"name": "kube-api", "mountPath": "/var/run/iori/kind-identity/kubernetes", "readOnly": True},
            {"name": "authorities", "mountPath": "/var/run/iori/bao-authority", "readOnly": True},
        ])

        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["agent-socket"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
        self.assertEqual(volumes["agent-auth"]["projected"], {"defaultMode": 0o440, "sources": [
            {"serviceAccountToken": {"audience": f"iori://kind/{CONTROLLER}", "expirationSeconds": 600, "path": "token"}},
        ]})
        self.assertEqual(volumes["kube-api"]["projected"], {"defaultMode": 0o440, "sources": [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"serviceAccountToken": {"expirationSeconds": 600, "path": "token"}},
        ]})
        self.assertEqual(volumes["authorities"]["projected"], {"defaultMode": 0o440, "sources": [
            {"configMap": {"name": "openbao-ca", "items": [{"key": "ca.crt", "path": "openbao-ca.crt"}]}},
            {"configMap": {"name": "openbao-pki", "items": [
                {"key": authority, "path": authority} for authority in ("kaname-server.ca.crt", "projection-client.ca.crt")
            ]}},
        ]})
        agent_config = docs["ConfigMap", volumes["agent-config"]["configMap"]["name"]]
        self.assertEqual(agent_config["metadata"]["namespace"], OPENBAO_NS)
        self.assertTrue(agent_config["immutable"])
        hcl = agent_config["data"]["agent.hcl"]
        for setting in ('mount_path = "auth/k8s-kind"', f'role = "{CONTROLLER}"',
                        'address = "/var/run/iori/bao-agent/auditor.sock"', 'socket_mode = "0600"',
                        'use_auto_auth_token = "force"', 'require_request_header = true'):
            self.assertIn(setting, hcl)
        self.assertNotIn("sink", hcl)

    def test_bao_oauth_without_projection_omits_the_controller(self):
        docs = self.render(self.oauth_values(), release="iori")
        self.assertFalse([name for _, name in docs if name.startswith(CONTROLLER) or name == PROFILE])


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoControllerTests(name) for name in loader.getTestCaseNames(BaoControllerTests)
                              if name in BaoControllerTests.__dict__)


if __name__ == "__main__":
    unittest.main()
