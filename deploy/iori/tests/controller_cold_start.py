#!/usr/bin/env python3
"""Render the explicit assignment controller installation profile."""

from copy import deepcopy
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

import yaml

from proxy import CHART, IMAGE, NAMESPACE, REVISION, Fixture, kube_documents


CREDENTIAL = "/var/run/iori/controller-credential"
OPS = "/var/run/iori/controller-ops"
ISSUER = "https://kaname.fixture.test"
ENROLLMENT = "iori-controller-enrollment"
SECRET = "controller-credential"
CONFIG = {
    "version": 1, "installationId": "iori-mvp", "coldStart": True,
    "environments": [], "projectTemplates": [],
    "iori": {
        "accountId": "account-fixture", "controllerId": "service-account-fixture", "privateAudience": "private-iori",
        "enrolledCredential": {
            "receiptFile": f"{CREDENTIAL}/profile.json", "privateKeyFile": f"{CREDENTIAL}/private-key.pem",
            "issuance": {"origin": ISSUER},
        },
    },
}


class ControllerColdStartTests(unittest.TestCase):
    def render(self, config, error=None, kubeconfig=None, overrides=None):
        profile = {
            "enabled": True, "image": IMAGE, "sourceRevision": REVISION,
            "enrollmentSecret": SECRET, "materialFiles": {},
            "egressPeers": [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9096}],
        }
        profile.update(overrides or {})
        profile["materialFiles"] = {**profile["materialFiles"], "config.json": json.dumps(config)}
        args = ["--dry-run=client"]
        if kubeconfig is not None:
            profile["enrollmentRelease"] = ENROLLMENT
            args = ["--dry-run=server", "--kubeconfig", str(kubeconfig)]
        values = {"assignmentController": profile, "postgresql": {"enabled": False}, "walAdmission": {"enabled": False}}
        proc = subprocess.run([
            "helm", "template", "iori", str(CHART), "--namespace", NAMESPACE, "--values", "-",
            "--show-only", "templates/assignment-controller.yaml", "--disable-openapi-validation", "--skip-crds", *args,
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertIn(error, proc.stderr)
            return None
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {doc["kind"]: doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None}

    def check_cold_profile(self, rendered):
        self.assertEqual(set(rendered), {"Secret", "Deployment", "NetworkPolicy"})
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual([container["name"] for container in pod["containers"]], ["iori-controller"])
        controller = pod["containers"][0]
        self.assertEqual(set(mount["name"] for mount in controller["volumeMounts"]), {"material", "credential", "ops"})
        self.assertEqual(controller["args"], [
            "reconcile", "--config", "/var/run/iori/controller/config.json", "--readiness-file", f"{OPS}/targets.ready",
            "--install-readiness-file", f"{OPS}/installation.ready",
        ])
        self.assertEqual(controller["readinessProbe"]["exec"]["command"], [
            "/iori-controller", "readiness", "--signal", "installation", "--file", f"{OPS}/installation.ready", "--max-age", "2m",
        ])
        policy = rendered["NetworkPolicy"]["spec"]
        self.assertEqual(policy["ingress"], [])
        self.assertEqual(policy["egress"][0]["to"], [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
            "podSelector": {"matchLabels": {"app": "kaname"}},
        }])
        self.assertEqual(policy["egress"][0]["ports"], [{"protocol": "TCP", "port": 9096}])
        return pod

    def test_cold_with_installed_credential(self):
        pod = self.check_cold_profile(self.render(CONFIG))
        self.assertNotIn("initContainers", pod)
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"credential", "material", "ops"})
        secret = next(volume["secret"] for volume in pod["volumes"] if volume["name"] == "credential")
        self.assertEqual(secret["secretName"], SECRET)
        self.assertFalse(secret.get("optional", False))

    def test_cold_with_native_enrollment(self):
        documents = kube_documents()
        key = f"/api/v1/namespaces/{NAMESPACE}/configmaps/{ENROLLMENT}"
        documents[key] = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {
                "name": ENROLLMENT, "namespace": NAMESPACE, "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {
                    "meta.helm.sh/release-name": ENROLLMENT, "meta.helm.sh/release-namespace": NAMESPACE,
                    "iori.pro-robotech.io/controller-enrollment-mode": "prepare",
                },
            },
            "data": {
                "controllerImage": IMAGE, "sourceRevision": REVISION, "kubernetesTokenAudience": "fixture-kube-audience",
                "config.json": json.dumps({
                    "version": 1, "installationId": CONFIG["installationId"], "accountId": CONFIG["iori"]["accountId"],
                    "serviceAccountId": CONFIG["iori"]["controllerId"], "audience": CONFIG["iori"]["privateAudience"],
                    "issuance": {"origin": ISSUER}, "kubernetes": {
                        "namespace": NAMESPACE, "secret": SECRET,
                        "caFile": "/var/run/iori/kubernetes/ca.crt", "tokenFile": "/var/run/iori/kubernetes/token",
                    },
                }),
            },
        }
        with TemporaryDirectory(prefix="iori-controller-render.") as temp, ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            server.documents = documents
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                kubeconfig = Path(temp) / "kubeconfig"
                kubeconfig.write_text(json.dumps({
                    "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
                    "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{server.server_port}"}}],
                    "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
                    "users": [{"name": "fixture", "user": {}}],
                }))
                pod = self.check_cold_profile(self.render(CONFIG, kubeconfig=kubeconfig))
                self.assertEqual(pod["serviceAccountName"], ENROLLMENT)
                self.assertEqual([container["name"] for container in pod["initContainers"]], ["enroll"])
                self.assertEqual(set(mount["name"] for mount in pod["initContainers"][0]["volumeMounts"]), {
                    "enrollment", "enrollment-kubernetes", "credential",
                })
                token = next(volume["projected"]["sources"][1]["serviceAccountToken"] for volume in pod["volumes"]
                             if volume["name"] == "enrollment-kubernetes")
                self.assertEqual(token["audience"], "fixture-kube-audience")

                account = {
                    **CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal",
                    "accountTemplate": {"owners": [{"kind": "workloads", "targetId": "workloads-a",
                                                    "workloadComponentId": "api"}]},
                }
                pod = self.render(account, kubeconfig=kubeconfig)["Deployment"]["spec"]["template"]["spec"]
                controller = pod["containers"][0]
                self.assertEqual([container["name"] for container in pod["initContainers"]], ["prepare-state", "enroll"])
                self.assertIn("--install-readiness-file", controller["args"])
                self.assertIn(f"{OPS}/targets.ready", controller["readinessProbe"]["exec"]["command"])
                self.assertNotIn("installation", controller["readinessProbe"]["exec"]["command"])
            finally:
                server.shutdown()
                thread.join()

    def test_federated_controller_uses_only_its_bound_native_token_request(self):
        config = deepcopy(CONFIG)
        config["iori"]["federatedCredential"] = {
            "issuance": {"origin": ISSUER},
            "jwks": {"origin": "https://kaname-internal.fixture.test:9097",
                     "caFile": "/var/run/iori/controller/kaname-ca.pem", "spkiSha256": "a" * 64},
            "clientId": "soc0123456789abcdefg",
            "kubernetes": {
                "origin": "https://kubernetes.default.svc",
                "issuer": "https://kubernetes.default.svc.cluster.local",
                "serviceAccount": "iori-controller",
                "caFile": "/var/run/iori/kubernetes/ca.crt",
                "tokenFile": "/var/run/iori/kubernetes/token",
            },
        }
        del config["iori"]["enrolledCredential"]
        values = {"enrollmentSecret": "", "federationAPIServer": {"cidr": "10.96.0.1/32", "port": 443},
                  "materialFiles": {"kaname-ca.pem": "fixture CA"}}
        docs = self.render(config, overrides=values)
        self.assertEqual(docs["Role"]["rules"], [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "resourceNames": ["iori-controller"],
            "verbs": ["create"],
        }])
        self.assertEqual(docs["ServiceAccount"]["metadata"]["name"], "iori-controller")
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-controller")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("initContainers", pod)
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"material", "controller-kubernetes", "ops"})
        names = {env["name"]: env["valueFrom"]["fieldRef"]["fieldPath"] for env in pod["containers"][0]["env"]}
        self.assertEqual(names, {"IORI_CONTROLLER_POD_NAME": "metadata.name", "IORI_CONTROLLER_POD_UID": "metadata.uid",
                                 "IORI_CONTROLLER_POD_NAMESPACE": "metadata.namespace"})
        policy = docs["ValidatingAdmissionPolicy"]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertIn('object.spec.audiences == ["https://kaname.fixture.test"]', policy["validations"][0]["expression"])
        self.assertIn("request.userInfo.extra['authentication.kubernetes.io/pod-uid']", policy["validations"][1]["expression"])
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding"]["spec"]["validationActions"], ["Deny"])
        self.assertEqual(docs["NetworkPolicy"]["spec"]["egress"][1]["to"], [{"ipBlock": {"cidr": "10.96.0.1/32"}}])
        self.render(config, overrides={**values, "enrollmentSecret": SECRET}, error="exactly one native credential")
        self.render(config, overrides={**values, "federationAPIServer": {"cidr": "10.0.0.0/8", "port": 443}},
                    error="requires an exact IP CIDR")

        account = {
            **config, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal",
            "accountTemplate": {"owners": [{"kind": "workloads", "targetId": "workloads-a",
                                            "workloadComponentId": "api"}]},
        }
        docs = self.render(account, overrides=values)
        self.assertIn("PersistentVolumeClaim", docs)
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        controller = pod["containers"][0]
        self.assertEqual([container["name"] for container in pod["initContainers"]], ["prepare-state"])
        self.assertNotIn("--install-readiness-file", controller["args"])
        self.assertIn(f"{OPS}/targets.ready", controller["readinessProbe"]["exec"]["command"])
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"material", "state", "controller-kubernetes", "ops"})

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
        ):
            with self.subTest(key=key, value=value):
                self.render({**CONFIG, key: value}, error=message)
        implicit = deepcopy(CONFIG)
        del implicit["coldStart"]
        self.render(implicit, error="requires a protected journal and exact target enrollments")
        implicit["stateDirectory"] = "/var/lib/iori-controller/journal"
        self.render(implicit, error="requires a protected journal and exact target enrollments")

    def test_scoped_profile_retains_discovery_and_state(self):
        config = {
            **CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal",
            "projectTemplates": [{"accountId": "account-fixture", "projectId": "project-fixture"}],
        }
        rendered = self.render(config)
        self.assertIn("PersistentVolumeClaim", rendered)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual([container["name"] for container in pod["initContainers"]], ["prepare-state"])
        controller = pod["containers"][0]
        self.assertNotIn("--install-readiness-file", controller["args"])
        self.assertIn(f"{OPS}/targets.ready", controller["readinessProbe"]["exec"]["command"])
        self.assertIn("state", [mount["name"] for mount in controller["volumeMounts"]])

    def test_account_profile_discovers_without_exact_target_enrollments(self):
        account = {"owners": [{"kind": "workloads", "targetId": "workloads-a", "workloadComponentId": "api"}]}
        config = {
            **CONFIG, "coldStart": False, "stateDirectory": "/var/lib/iori-controller/journal",
            "accountTemplate": account,
        }
        rendered = self.render(config)
        self.assertIn("PersistentVolumeClaim", rendered)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual([container["name"] for container in pod["initContainers"]], ["prepare-state"])
        self.assertIn(f"{OPS}/targets.ready", pod["containers"][0]["readinessProbe"]["exec"]["command"])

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
