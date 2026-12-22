#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check that packaged Helm grants D5 writes only behind OpenBao admission."""

from copy import deepcopy
from pathlib import Path
import runpy
import unittest

from test_namespace_postgres_tls import install_d5_admission_guards


NATIVE = runpy.run_path(str(Path(__file__).with_name("test-kind-native-database-render.py")))
DATA_TOKEN = "iori-database-v2-data-token"
RETIRED_WRITER = "iori-database-v2-certificate-writer"
TOKEN = "iori-database-v2-enrollment-token"
RBAC = "rbac.authorization.k8s.io"
ACTOR = {"kind": "ServiceAccount", "namespace": "prt-openbao", "name": "openbao-platform-controller"}
DATA_READER = {"kind": "ServiceAccount", "namespace": "prt-iori", "name": "iori-api"}


class DatabaseAdmissionAccessTests(NATIVE["KindNativeDatabaseRenderTests"]):
    def test_combined_installed_authorization_and_admission(self):
        # Use the packaged OpenBao chart for the installed guards and server defaults.
        bao = self.render_openbao("iori-database")
        for role in (DATA_TOKEN, TOKEN, RETIRED_WRITER):
            self.assertNotIn(("Role", role), bao)
            self.assertNotIn(("RoleBinding", role), bao)
        self.setUp()
        values = self.iori_inputs()
        inactive = self.render_database_qualification(values)
        for role in (DATA_TOKEN, TOKEN, RETIRED_WRITER):
            self.assertNotIn(("Role", role), inactive)
        self.install_cnpg()
        self.install_openbao()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}

        documents = self.server.documents
        guards = install_d5_admission_guards(documents, bao.values())
        # The packaged OpenBao release must include every expected policy and
        # enforcing binding, including the separate trust-manager pair.
        expected = install_d5_admission_guards({})
        self.assertEqual(set(guards), set(expected))
        for path, reference in expected.items():
            self.assertEqual(guards[path]["spec"], reference["spec"], path)
        iori = self.render_database_qualification(values)

        for kind in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"):
            self.assertNotIn((kind, RETIRED_WRITER), iori)
        for name, actor in {DATA_TOKEN: DATA_READER, TOKEN: ACTOR}.items():
            with self.subTest(role=name):
                namespace = actor["namespace"]
                rules = [{"apiGroups": [""], "resources": ["serviceaccounts/token"],
                          "resourceNames": [actor["name"]], "verbs": ["create"]}]
                self.assertEqual(iori["Role", name]["metadata"]["namespace"], namespace)
                self.assertEqual(iori["Role", name]["rules"], rules)
                binding = iori["RoleBinding", name]
                self.assertEqual(binding["metadata"]["namespace"], namespace)
                self.assertEqual(binding["roleRef"], {"apiGroup": RBAC, "kind": "Role", "name": name})
                self.assertEqual(binding["subjects"], [actor])
                self.assertNotIn(("ClusterRole", name), iori)
                self.assertNotIn(("ClusterRoleBinding", name), iori)

        api = "/apis/admissionregistration.k8s.io/v1"
        role_policy = f"{api}/validatingadmissionpolicies/openbao-database-roles.iori.pro-robotech.io"
        binding = f"{api}/validatingadmissionpolicybindings/openbao-database-rolebindings.iori.pro-robotech.io"
        token_policy = f"{api}/validatingadmissionpolicies/openbao-database-token.iori.pro-robotech.io"
        data_policy = f"{api}/validatingadmissionpolicies/openbao-database-data-token.iori.pro-robotech.io"
        data_binding = f"{api}/validatingadmissionpolicybindings/openbao-database-data-token.iori.pro-robotech.io"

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
            ("missing data token guard", data_policy, None, "requires OpenBao Helm ValidatingAdmissionPolicy "),
            ("missing data token binding", data_binding, None, "requires OpenBao Helm ValidatingAdmissionPolicyBinding "),
            ("changed data token guard", data_policy, change(data_policy, ("spec", "validations", 0, "expression"), "true"),
             "requires the active, exact"),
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
