#!/usr/bin/env python3
"""Validate the OpenBao platform controller permissions supplied by Iori."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from bao_projection import BaoProjectionTests, PROFILE


CONTROLLER = "openbao-platform-controller"
ROLE = "openbao-platform-authorization"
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
        self.assertEqual(set(docs), {("ConfigMap", PROFILE), ("Role", ROLE), ("RoleBinding", ROLE)})
        self.assertEqual({resource["metadata"]["namespace"] for resource in docs.values()}, {IORI_NS})
        binding = docs["RoleBinding", ROLE]
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NS}])
        self.assertEqual(docs["Role", ROLE]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
             "resourceNames": ["iori-api-oauth-vault-receipt", "iori-projection-public"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"], "resourceNames": [PROFILE]},
        ])

    def test_install_delegates_only_exact_public_permissions(self):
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
        self.assertNotIn(("ServiceAccount", CONTROLLER), docs)
        role, binding = (docs[kind, ROLE] for kind in ("Role", "RoleBinding"))
        self.assertEqual(role["metadata"]["namespace"], IORI_NS)
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
             "resourceNames": ["iori-api-oauth-vault-receipt", "iori-projection-public"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"],
             "resourceNames": [PROFILE]},
        ])
        self.assertEqual(binding["metadata"]["namespace"], IORI_NS)
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": ROLE})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NS}])

        self.assertFalse([name for kind, name in docs if kind == "Job"])
        self.assertFalse([name for _, name in docs if name.startswith("openbao-authorization-controller")])

    def test_bao_oauth_without_projection_omits_the_controller(self):
        docs = self.render(self.oauth_values(), release="iori")
        self.assertFalse([name for _, name in docs if name in (CONTROLLER, ROLE, PROFILE)])


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoControllerTests(name) for name in loader.getTestCaseNames(BaoControllerTests)
                              if name in BaoControllerTests.__dict__)


if __name__ == "__main__":
    unittest.main()
