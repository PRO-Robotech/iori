#!/usr/bin/env python3
"""Render the federated assignment controller installation profiles."""

from copy import deepcopy
import json
import subprocess
import unittest

import yaml

import controller_issued as issued
import proxy as fixture
from proxy import CHART, IMAGE, NAMESPACE, REVISION


OPS = "/var/run/iori/controller-ops"
CONFIG = {
    "version": 1, "installationId": "iori-mvp", "coldStart": True, "pollInterval": "5s", "timeout": "3s",
    "environments": [], "projectTemplates": [],
    "iori": {
        "accountId": "acc0123456789abcdefg", "controllerId": "sva0123456789abcdefg",
        "privateAudience": issued.IORI_ORIGIN,
        "connection": issued.peer(issued.IORI_ORIGIN, "spiffe://iori-kind.local/owners/iori-api", "controller"),
        "federatedCredential": issued.federation(),
    },
}


class ControllerColdStartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.requests = []
        issued.install_public_inputs(self.server.documents)

    def render(self, config, error=None, overrides=None):
        profile = {
            "enabled": True, "image": IMAGE, "sourceRevision": REVISION,
            "federationAPIServer": {"cidr": "10.96.0.1/32", "port": 443},
            "egressPeers": issued.ISSUED_EGRESS,
        }
        if not config.get("coldStart"):
            profile["egressPeers"] = [*issued.ISSUED_EGRESS, *issued.WORKLOAD_EGRESS]
        profile.update(overrides or {})
        profile["materialFiles"] = {**profile.get("materialFiles", {}), "config.json": json.dumps(config)}
        values = {"assignmentController": profile, "postgresql": {"enabled": False}, "walAdmission": {"enabled": False}}
        proc = subprocess.run([
            "helm", "template", "iori-controller", str(CHART), "--namespace", NAMESPACE, "--values", "-",
            "--show-only", "templates/assignment-controller.yaml", "--disable-openapi-validation", "--skip-crds",
            "--dry-run=server", "--kubeconfig", str(self.kubeconfig),
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(proc.returncode, 0, "render accepted an invalid controller profile")
            self.assertIn(error, proc.stderr)
            return None
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {doc["kind"]: doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None}

    def test_cold_federation_only_projects_issued_tls_and_its_own_bound_identity(self):
        docs = self.render(CONFIG)
        self.assertEqual(set(docs), {"ConfigMap", "Deployment", "NetworkPolicy", "ServiceAccount", "Role", "RoleBinding",
                                     "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"})
        policy = docs["NetworkPolicy"]["spec"]
        self.assertEqual(policy["ingress"], [])
        self.assertEqual(policy["egress"][0]["to"], [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
            "podSelector": {"matchLabels": {"app": "kaname"}},
        }])
        self.assertEqual(policy["egress"][0]["ports"], [{"protocol": "TCP", "port": 9096}])
        self.assertEqual(policy["egress"][2]["to"], [{"ipBlock": {"cidr": "10.96.0.1/32"}}])
        self.assertEqual(docs["Role"]["rules"], [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "resourceNames": ["iori-controller"],
            "verbs": ["create"],
        }])
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual(docs["ServiceAccount"]["metadata"]["name"], "iori-controller")
        self.assertEqual(pod["serviceAccountName"], "iori-controller")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("initContainers", pod)
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"material", "controller-kubernetes", "ops"})
        controller, = pod["containers"]
        self.assertEqual({mount["name"] for mount in controller["volumeMounts"]}, {"material", "controller-kubernetes", "ops"})
        self.assertEqual(controller["args"], [
            "reconcile", "--config", "/var/run/iori/controller/config.json", "--readiness-file", f"{OPS}/targets.ready",
            "--install-readiness-file", f"{OPS}/installation.ready",
        ])
        self.assertEqual(controller["readinessProbe"]["exec"]["command"], [
            "/iori-controller", "readiness", "--signal", "installation", "--file", f"{OPS}/installation.ready", "--max-age", "2m",
        ])
        names = {env["name"]: env["valueFrom"]["fieldRef"]["fieldPath"] for env in controller["env"]}
        self.assertEqual(names, {"IORI_CONTROLLER_POD_NAME": "metadata.name", "IORI_CONTROLLER_POD_UID": "metadata.uid",
                                 "IORI_CONTROLLER_POD_NAMESPACE": "metadata.namespace"})
        policy = docs["ValidatingAdmissionPolicy"]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertIn(f'object.spec.audiences == ["{issued.KANAME_ISSUER}"]', policy["validations"][0]["expression"])
        self.assertIn("request.userInfo.extra['authentication.kubernetes.io/pod-uid']", policy["validations"][1]["expression"])
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding"]["spec"]["validationActions"], ["Deny"])
        self.assertEqual(json.loads(docs["ConfigMap"]["data"]["config.json"]), CONFIG)
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))

    def test_old_enrollment_and_foreign_identity_fail(self):
        for field in ("enrollmentSecret", "enrollmentRelease"):
            with self.subTest(field=field):
                self.render(CONFIG, overrides={field: "retired-enrollment-profile"}, error="rejects enrollmentSecret and enrollmentRelease")
        for field in ("enrolledCredential", "bearerFile"):
            with self.subTest(field=field):
                config = deepcopy(CONFIG)
                config["iori"][field] = "obsolete-input"
                self.render(config, error="rejects enrolledCredential and bearerFile")
        config = deepcopy(CONFIG)
        del config["iori"]["federatedCredential"]
        self.render(config, error="requires a native federatedCredential")
        config = deepcopy(CONFIG)
        config["iori"]["federatedCredential"]["kubernetes"]["serviceAccount"] = "other-controller"
        self.render(config, error="requires the exact controller ServiceAccount")
        self.render(CONFIG, overrides={"materialFiles": {"tls.key": "synthetic-inline-key"}}, error="config.json only")
        self.render(CONFIG, overrides={"federationAPIServer": {"cidr": "10.0.0.0/8", "port": 443}},
                    error="requires an exact IP CIDR")

    def test_rejects_implicit_and_mixed_profiles(self):
        for key, value, message in (
            ("coldStart", False, "requires a protected journal and exact target enrollments"),
            ("coldStart", "true", "coldStart must be a boolean"),
            ("coldStart", None, "coldStart must be a boolean"),
            ("environments", [{}], "cold start requires empty target enrollments"),
            ("projectTemplates", [{}], "cold start requires empty target enrollments"),
            ("accountTemplate", {"owners": [{}]}, "cold start requires empty target enrollments"),
            ("proofs", {"keys": [{}]}, "cold start requires empty target enrollments"),
            ("stateDirectory", "/var/lib/iori-controller/journal", "cold start requires empty target enrollments"),
            ("stateVolume", "/var/lib/iori-controller", "cold start requires empty target enrollments"),
        ):
            with self.subTest(key=key, value=value):
                self.render({**CONFIG, key: value}, error=message)
        implicit = deepcopy(CONFIG)
        del implicit["coldStart"]
        self.render(implicit, error="requires a protected journal and exact target enrollments")
        implicit["stateDirectory"] = "/var/lib/iori-controller/journal"
        self.render(implicit, error="requires a protected journal and exact target enrollments")

    def assert_targets_ready(self, rendered):
        self.assertIn("PersistentVolumeClaim", rendered)
        self.assertNotIn("Secret", rendered)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertNotIn("initContainers", pod)
        controller, = pod["containers"]
        self.assertIn({"name": "state", "mountPath": "/var/lib/iori-controller"}, controller["volumeMounts"])
        config = json.loads(rendered["ConfigMap"]["data"]["config.json"])
        self.assertEqual(config["stateVolume"], "/var/lib/iori-controller")
        self.assertEqual(config["stateDirectory"], "/var/lib/iori-controller/journal")
        self.assertNotIn("--install-readiness-file", controller["args"])
        self.assertIn(f"{OPS}/targets.ready", controller["readinessProbe"]["exec"]["command"])
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"material", "state", "controller-kubernetes", "ops"})

    def test_explicit_and_project_scopes_keep_discovery_and_state(self):
        for field, enrollments in (
            ("environments", [{"address": {"accountId": "account-fixture", "environmentId": "env-fixture"}}]),
            ("projectTemplates", [{"accountId": "account-fixture", "projectId": "project-fixture"}]),
        ):
            with self.subTest(field=field):
                config = {**CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal", field: enrollments}
                rendered = self.render(config)
                self.assert_targets_ready(rendered)
                self.assertEqual(json.loads(rendered["ConfigMap"]["data"]["config.json"])[field], enrollments)

    def test_no_http_executor_in_any_assignment_scope(self):
        for field in ("accountTemplate", "projectTemplates", "environments"):
            for kind, reason in (("jobs", "Job execution requires nativeJobs"),
                                 ("workloads", "Deployment execution requires embeddedWorkload")):
                for control in (None, {"origin": "https://owner.fixture.test"}):
                    with self.subTest(field=field, kind=kind, control=control):
                        owner = {"kind": kind, "targetId": "slot"}
                        if control:
                            owner.update(control=control, embeddedWorkload={})
                        scope = {"owners": [owner]}
                        self.render({**CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal",
                                     field: scope if field == "accountTemplate" else [scope]}, error=reason)

    def test_rejects_unbound_workload_and_mixed_account_enrollments(self):
        account = {"owners": [{"kind": "workloads", "targetId": "workloads-a", "workloadComponentId": "api"}]}
        config = {**CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal", "accountTemplate": account}
        self.render(config, error="Deployment execution requires embeddedWorkload")
        account["owners"][0]["embeddedWorkload"] = {}

        for changed in (
            {"accountTemplate": {"owners": []}},
            {"environments": [{}]},
            {"projectTemplates": [{}]},
        ):
            with self.subTest(changed=changed):
                self.render({**config, **changed}, error="accountTemplate requires pinned owners without exact target enrollments")
        self.render({**config, "accountTemplate": {**account, "accountId": "other-account"}},
                    error="accountTemplate contains an unsupported setting")
        self.render({**config, "stateDirectory": ""}, error="requires a protected journal")


if __name__ == "__main__":
    unittest.main()
