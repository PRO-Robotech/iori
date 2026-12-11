# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import render


def uid(number):
    return f"00000000-0000-4000-8000-{number:012d}"


def installed(resource, number):
    result = copy.deepcopy(resource)
    created = datetime.now(timezone.utc) - timedelta(minutes=1)
    result["metadata"].update(uid=uid(number), resourceVersion=str(number), creationTimestamp=utc(created))
    return result


def utc(value):
    return value.isoformat().replace("+00:00", "Z")


class QualificationRenderTest(unittest.TestCase):
    def setUp(self):
        self.enrollment = render.Enrollment("db-infra", uid(1), "qualifier", uid(2), "iori-cnpg", "cnpg-owner.iori.example")
        self.namespace = installed(render.resource("v1", "Namespace", "db-infra", status={"phase": "Active"}), 1)
        self.namespace["metadata"]["labels"] = {"kubernetes.io/metadata.name": "db-infra"}
        self.sa = installed(render.account("db-infra", "qualifier"), 2)
        self.policy = installed(render.policy(self.enrollment), 3)
        self.policy["metadata"]["generation"] = 2
        self.policy["status"] = {"observedGeneration": 2, "typeChecking": {}}
        self.policy["spec"]["matchConstraints"].update(namespaceSelector={}, objectSelector={})
        self.binding = installed(render.binding(self.enrollment), 4)
        self.role = installed(render.role(self.enrollment), 5)
        self.role_binding = installed(render.role_binding(self.enrollment), 6)
        self.hook = {"name": "cnpg-owner.iori.example", "sideEffects": "NoneOnDryRun", "failurePolicy": "Fail", "matchPolicy": "Exact",
                     "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "db-infra"}},
                     "admissionReviewVersions": ["v1"],
                     "rules": [{"apiGroups": [render.GROUP], "apiVersions": ["v1"], "operations": ["CREATE"],
                                "resources": list(render.KINDS), "scope": "Namespaced"}],
                     "clientConfig": {"service": {"namespace": "db-infra", "name": "live-effect", "path": "/validate-cnpg-create"},
                                      "caBundle": base64.b64encode(b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----").decode()}}
        self.webhooks = installed(render.resource(render.ADMISSION, "ValidatingWebhookConfiguration", "iori-cnpg",
                                                   webhooks=[{"name": "other.iori.example"}, self.hook]), 7)

    def test_exact_guard_and_collection_creates_only(self):
        render.verify_guard(self.enrollment, self.namespace, self.sa, self.policy, self.binding)
        render.verify_access(self.enrollment, self.role, self.role_binding)
        self.assertEqual(self.role["rules"], [{"apiGroups": [render.GROUP], "resources": list(render.KINDS), "verbs": ["create"]}])
        spec = self.policy["spec"]
        self.assertEqual(spec["failurePolicy"], "Fail")
        self.assertEqual(spec["matchConstraints"]["resourceRules"][0]["apiVersions"], ["*"])
        self.assertEqual(spec["matchConstraints"]["resourceRules"][0]["resources"], ["*/*"])
        self.assertIn(f"username == '{self.enrollment.actor}' ||", spec["matchConditions"][0]["expression"])
        exact, manager, namespace = [item["expression"] for item in spec["validations"]]
        for must_require in ("request.operation == 'CREATE'", "request.dryRun == true", f"uid == '{uid(2)}'",
                             "request.kind.version == 'v1'", "request.requestResource == request.resource",
                             "request.options.dryRun == ['All']", "request.options.fieldValidation == 'Strict'", "-(migration|runtime)"):
            self.assertIn(must_require, exact)
        self.assertIn("iori-db-qualify-v1-", manager)
        self.assertIn(f"dyn(namespaceObject.metadata).uid == '{uid(1)}'", namespace)
        self.assertIn("namespaceObject.status.phase == 'Active'", namespace)
        self.assertEqual(spec["auditAnnotations"], [{"key": render.AUDIT_KEY, "valueExpression": "request.userInfo.uid"}])

    def test_rejects_unverified_or_changed_guard_readback(self):
        for field, mutate in (
            ("old CEL status", lambda n, s, p, b: p["status"].update(observedGeneration=1)),
            ("CEL warning", lambda n, s, p, b: p["status"]["typeChecking"].update(expressionWarnings=[{"warning": "bad"}])),
            ("removed type check", lambda n, s, p, b: p["status"].pop("typeChecking")),
            ("ignore on error", lambda n, s, p, b: p["spec"].update(failurePolicy="Ignore")),
            ("warn-only policy", lambda n, s, p, b: b["spec"].update(validationActions=["Warn"])),
            ("unbound policy", lambda n, s, p, b: b["spec"].update(policyName="other")),
            ("narrowed binding", lambda n, s, p, b: b["spec"].update(matchResources={"objectSelector": {"matchLabels": {"x": "y"}}})),
            ("namespace recreation", lambda n, s, p, b: n["metadata"].update(uid=uid(41))),
            ("service account recreation", lambda n, s, p, b: s["metadata"].update(uid=uid(42))),
            ("terminating namespace", lambda n, s, p, b: n["status"].update(phase="Terminating")),
        ):
            with self.subTest(field=field):
                values = copy.deepcopy((self.namespace, self.sa, self.policy, self.binding))
                mutate(*values)
                with self.assertRaises(render.Invalid):
                    render.verify_guard(self.enrollment, *values)

    def test_rejects_role_permissions_or_additional_subjects(self):
        role, binding = copy.deepcopy((self.role, self.role_binding))
        role["rules"][0]["verbs"].append("patch")
        with self.assertRaises(render.Invalid):
            render.verify_access(self.enrollment, role, binding)
        role, binding = copy.deepcopy((self.role, self.role_binding))
        binding["subjects"].append({"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:authenticated"})
        with self.assertRaises(render.Invalid):
            render.verify_access(self.enrollment, role, binding)

    def test_guard_probe_requires_exact_authenticated_native_deny(self):
        now = datetime.now(timezone.utc)
        witness = {"policy": self.enrollment.name, "binding": self.enrollment.name, "expressionIndex": 1,
                   "validationActions": ["Deny", "Audit"], "message": render.MANAGER_DENIAL}
        event = {"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "RequestResponse", "stage": "ResponseComplete",
                 "verb": "create", "auditID": uid(50), "requestReceivedTimestamp": utc(now), "stageTimestamp": utc(now),
                 "user": {"username": self.enrollment.actor, "uid": self.enrollment.service_account_uid},
                 "requestURI": f"/apis/{render.GROUP}/v1/namespaces/db-infra/databases?dryRun=All&fieldValidation=Strict&fieldManager="
                               + render.PROBE_MANAGER + uid(51),
                 "objectRef": {"namespace": "db-infra", "name": render.PROBE_NAME, "apiGroup": render.GROUP, "apiVersion": "v1",
                               "resource": "databases"},
                 "responseStatus": {"code": 403, "reason": "Forbidden",
                                    "message": f"ValidatingAdmissionPolicy '{self.enrollment.name}' with binding "
                                               f"'{self.enrollment.name}' denied request: {render.MANAGER_DENIAL}"},
                 "annotations": {render.DENIAL_AUDIT: json.dumps([witness])}}
        render.verify_guard_probe(self.enrollment, self.policy, self.binding, event)
        double_failure = [witness, {**witness, "expressionIndex": 2, "message": "namespace UID unavailable"}]
        for field, value in (("annotations", {}), ("annotations", {render.DENIAL_AUDIT: json.dumps(double_failure)}),
                             ("user", {"username": self.enrollment.actor, "uid": uid(98)}),
                             ("stageTimestamp", utc(now - timedelta(minutes=10))),
                             ("requestURI", event["requestURI"].replace("dryRun=All&", "")),
                             ("responseStatus", {"code": 403, "reason": "Forbidden", "message": "unapproved CNPG writer"})):
            with self.subTest(field=field):
                with self.assertRaises(render.Invalid):
                    render.verify_guard_probe(self.enrollment, self.policy, self.binding, {**event, field: value})

    def test_patch_is_revision_checked_exact_dry_run_only_and_idempotent(self):
        hook = self.webhooks["webhooks"][1]
        patches = render.webhook_patch(self.enrollment, self.namespace, self.webhooks)
        self.assertEqual(patches[:3], [{"op": "test", "path": "/metadata/uid", "value": uid(7)},
                                      {"op": "test", "path": "/metadata/resourceVersion", "value": "7"},
                                      {"op": "test", "path": "/webhooks/1/name", "value": self.enrollment.webhook_name}])
        self.assertEqual(patches[3]["path"], "/webhooks/1/matchConditions")
        self.assertEqual(patches[3]["value"][0]["expression"], "!(" + render.exact_dry_run(self.enrollment) + ")")
        hook["matchConditions"] = patches[3]["value"]
        self.assertEqual(render.webhook_patch(self.enrollment, self.namespace, self.webhooks), [])
        hook["matchConditions"][0]["expression"] = "false"
        with self.assertRaises(render.Invalid):
            render.webhook_patch(self.enrollment, self.namespace, self.webhooks)

    def test_patch_refuses_unrelated_or_unprotected_webhook(self):
        for field, value in (("failurePolicy", "Ignore"), ("matchPolicy", "Equivalent"),
                             ("objectSelector", {"matchLabels": {"skip": "1"}}),
                             ("namespaceSelector", {}),
                             ("namespaceSelector", {"matchExpressions": [{"key": "skip", "operator": "Exists"}]}),
                             ("matchConditions", [{"name": "existing-condition", "expression": "true"}]),
                             ("rules", []), ("clientConfig", {"url": "https://unused/some-other-path"})):
            with self.subTest(field=field):
                readback = copy.deepcopy(self.webhooks)
                readback["webhooks"][1][field] = value
                with self.assertRaises(render.Invalid):
                    render.webhook_patch(self.enrollment, self.namespace, readback)

    def test_json_inputs_reject_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"name":"first","name":"second"}')
            with self.assertRaises(render.Invalid):
                render.read_object(path)
            path.write_text(json.dumps({"namespace": "wrong"}))
            with self.assertRaises(render.Invalid):
                render.Enrollment.read(path)


if __name__ == "__main__":
    unittest.main()
