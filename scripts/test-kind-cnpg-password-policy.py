# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the installed password fence against the live CNPG release identity."""

import json
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location("native_database", Path(__file__).with_name("test-kind-native-database-render.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)

OPERATOR_PATH = "/api/v1/namespaces/prt-cnpg/serviceaccounts/cnpg"
OPERATOR_UID = "d6350823-2e73-49cc-a82b-f2dc2bac5026"
POLICY = "iori-cnpg-runtime-password"


class KindCNPGPasswordPolicyTests(fixture.KindNativeDatabaseRenderTests):
    def test_live_operator_password_policy(self):
        values = self.iori_inputs()
        self.install_cnpg()
        self.install_openbao()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        missing_operator = "the Kind runtime password policy requires the installed CNPG operator service account"
        self.render_database_qualification(values, error=missing_operator)

        operator = self.render("cnpg")["ServiceAccount", "cnpg"]
        operator["metadata"].update(uid=OPERATOR_UID, namespace="prt-cnpg", resourceVersion="123",
                                    annotations={"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"})
        self.server.documents[OPERATOR_PATH] = operator
        resources = self.render_database_qualification(values)
        policy = resources["ValidatingAdmissionPolicy", POLICY]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(policy["matchConstraints"]["resourceRules"], [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["secrets"], "scope": "Namespaced",
        }])
        self.assertEqual(resources["ValidatingAdmissionPolicyBinding", POLICY]["spec"], {"policyName": POLICY, "validationActions": ["Audit", "Deny"]})
        raw = json.dumps(policy)
        self.assertIn(OPERATOR_UID, raw)
        self.assertIn(fixture.fixture.CNPG_NAMESPACE_UID, raw)
        self.assertNotIn("__OPERATOR_UID__", raw)
        self.assertNotIn("object.data", policy["auditAnnotations"][0]["valueExpression"])
        self.assertNotIn("oldObject.data", policy["auditAnnotations"][0]["valueExpression"])
        operator["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        self.render_database_qualification(values, error=missing_operator)


if __name__ == "__main__":
    unittest.main(defaultTest=["KindCNPGPasswordPolicyTests.test_live_operator_password_policy"])
