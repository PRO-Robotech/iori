#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check that packaged Helm grants D5 writes only behind OpenBao admission."""

from copy import deepcopy
from pathlib import Path
import runpy
import unittest

import yaml

from test_namespace_postgres_tls import install_d5_admission_guards, render_fixture_namespace_chart


NATIVE = runpy.run_path(str(Path(__file__).with_name("test-kind-native-database-render.py")))
FIXTURE = runpy.run_path(str(Path(__file__).with_name("test-namespace-charts.py")))
WRITER = "iori-database-v2-certificate-writer"
TOKEN = "iori-database-v2-enrollment-token"
RBAC = "rbac.authorization.k8s.io"
ACTOR = {"kind": "ServiceAccount", "namespace": "prt-openbao", "name": "openbao-platform-controller"}


class DatabaseAdmissionAccessTests(NATIVE["KindNativeDatabaseRenderTests"]):
    def render(self, domain, *, values=None, error=None, release=None, flags=()):
        item = FIXTURE["PLAN"][domain]
        archive = FIXTURE["charts"].package(FIXTURE["SOURCE"], item)
        result = render_fixture_namespace_chart(self, item, archive, {"adapterImage": FIXTURE["IMAGE"], **(values or {})},
                                                 release=release, flags=flags)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_combined_installed_authorization_and_admission(self):
        # Use the packaged OpenBao chart for the installed guards and server defaults.
        bao = self.render_openbao("iori-database")
        for role in (WRITER, TOKEN):
            self.assertNotIn(("Role", role), bao)
            self.assertNotIn(("RoleBinding", role), bao)
        self.setUp()
        values = self.iori_inputs()
        inactive = self.render_database_qualification(values)
        for role in (WRITER, TOKEN):
            self.assertNotIn(("Role", role), inactive)
        self.install_cnpg()
        self.install_openbao()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}

        documents = self.server.documents
        guards = install_d5_admission_guards(documents, bao.values())
        self.assertEqual(len(guards), 20)
        iori = self.render_database_qualification(values)

        expected = {
            WRITER: ("prt-iori", [
                {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get", "create"]},
                {"apiGroups": ["cert-manager.io"], "resources": ["certificates", "issuers"], "verbs": ["get", "create"]},
                {"apiGroups": ["cert-manager.io"], "resources": ["certificaterequests"], "verbs": ["get"]},
                {"apiGroups": [RBAC], "resources": ["roles"], "verbs": ["get", "create", "bind", "escalate"]},
                {"apiGroups": [RBAC], "resources": ["rolebindings"], "verbs": ["get", "create"]},
            ]),
            TOKEN: ("prt-openbao", [{"apiGroups": [""], "resources": ["serviceaccounts/token"],
                                    "resourceNames": [ACTOR["name"]], "verbs": ["create"]}]),
        }
        for name, (namespace, rules) in expected.items():
            with self.subTest(role=name):
                self.assertEqual(iori["Role", name]["metadata"]["namespace"], namespace)
                self.assertEqual(iori["Role", name]["rules"], rules)
                binding = iori["RoleBinding", name]
                self.assertEqual(binding["metadata"]["namespace"], namespace)
                self.assertEqual(binding["roleRef"], {"apiGroup": RBAC, "kind": "Role", "name": name})
                self.assertEqual(binding["subjects"], [ACTOR])
                self.assertNotIn(("ClusterRole", name), iori)
                self.assertNotIn(("ClusterRoleBinding", name), iori)

        api = "/apis/admissionregistration.k8s.io/v1"
        role_policy = f"{api}/validatingadmissionpolicies/openbao-database-roles.iori.pro-robotech.io"
        binding = f"{api}/validatingadmissionpolicybindings/openbao-database-rolebindings.iori.pro-robotech.io"
        token_policy = f"{api}/validatingadmissionpolicies/openbao-database-token.iori.pro-robotech.io"

        def change(path, field, value):
            resource = deepcopy(guards[path])
            nested = resource
            for part in field[:-1]:
                nested = nested[part]
            nested[field[-1]] = value
            return resource

        for name, path, altered, error in (
            ("missing policy", role_policy, None, "requires OpenBao Helm ValidatingAdmissionPolicy "),
            ("missing binding", binding, None, "requires OpenBao Helm ValidatingAdmissionPolicyBinding "),
            ("unobserved generation", role_policy, change(role_policy, ("status", "observedGeneration"), 0), "requires the active, exact"),
            ("type warning", role_policy, change(role_policy, ("status", "typeChecking"), {"expressionWarnings": [
                {"fieldRef": "spec.validations[0].expression", "warning": "type warning"}]}), "requires the active, exact"),
            ("narrow selector", role_policy, change(role_policy, ("spec", "matchConstraints", "namespaceSelector"),
                                                   {"matchLabels": {"scope": "other"}}), "requires the active, exact"),
            ("warning-only binding", binding, change(binding, ("spec", "validationActions"), ["Warn"]), "requires the active, exact"),
            ("changed binding matcher", binding, change(binding, ("spec", "matchResources"), {"namespaceSelector": {}}), "requires the active, exact"),
            ("changed token guard", token_policy, change(token_policy, ("spec", "validations", 0, "expression"), "true"), "requires the active, exact"),
        ):
            with self.subTest(name=name):
                if altered is None:
                    del documents[path]
                else:
                    documents[path] = altered
                try:
                    self.render_database_qualification(values, error=error)
                finally:
                    documents[path] = guards[path]


def load_tests(loader, tests, pattern):
    return unittest.TestSuite([DatabaseAdmissionAccessTests("test_combined_installed_authorization_and_admission")])


if __name__ == "__main__":
    unittest.main()
