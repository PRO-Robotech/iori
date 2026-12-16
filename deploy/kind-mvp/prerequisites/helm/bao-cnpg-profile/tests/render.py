#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from base64 import b64encode
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit
import subprocess
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "iori" / "tests"))
from proxy import Fixture, discovery


CHART = Path(__file__).resolve().parents[1]
NAME = "bao-cnpg-profile"
TRUST = "bao-certificates-trust"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
PROFILES = {
    "prt-iori": ("iori", "iori_migrate"),
    "prt-kaname": ("kaname", "kaname_migrator"),
}


def public_pem(payload):
    return "-----BEGIN CERTIFICATE-----\n" + b64encode(payload.encode()).decode() + "\n-----END CERTIFICATE-----\n"


def trust_path(namespace):
    return f"/api/v1/namespaces/{namespace}/configmaps/{TRUST}"


class PublicConfigMapFixture(Fixture):
    def do_GET(self):
        self.server.requested_paths.append(urlsplit(self.path).path)
        super().do_GET()


class CNPGProfileChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory(prefix="iori-bao-cnpg-profile.")
        cls.addClassCleanup(work.cleanup)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PublicConfigMapFixture)
        thread = Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

        def stop_server():
            cls.server.shutdown()
            thread.join()
            cls.server.server_close()

        cls.addClassCleanup(stop_server)
        cls.kubeconfig = Path(work.name) / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))

    def setUp(self):
        self.server.requested_paths = []
        groups = []
        self.server.documents = {
            "/api": {"kind": "APIVersions", "versions": ["v1"]},
            "/api/v1": discovery("v1", [("configmaps", "ConfigMap", True), ("serviceaccounts", "ServiceAccount", True)]),
            "/apis": {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups},
            "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
        }
        for group, resources in {
            "admissionregistration.k8s.io": [
                ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
                ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
            ],
            "batch": [("jobs", "Job", True)],
            "rbac.authorization.k8s.io": [("roles", "Role", True), ("rolebindings", "RoleBinding", True)],
        }.items():
            version = {"groupVersion": f"{group}/v1", "version": "v1"}
            groups.append({"name": group, "versions": [version], "preferredVersion": version})
            self.server.documents[f"/apis/{group}/v1"] = discovery(f"{group}/v1", resources)
        for namespace, (application, _) in PROFILES.items():
            self.server.documents[trust_path(namespace)] = {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                "metadata": {
                    "name": TRUST, "namespace": namespace, "uid": namespace + "-uid", "resourceVersion": "1",
                    "labels": {"app.kubernetes.io/managed-by": "Helm"},
                    "annotations": {
                        "meta.helm.sh/release-name": "bao-certificates",
                        "meta.helm.sh/release-namespace": namespace,
                    },
                },
                "data": {
                    "root.crt": public_pem("common public root"),
                    f"{application}-postgres.ca.crt": public_pem(application + " signed issuer"),
                    f"{application}-postgres.anchor.crt": public_pem(application + " trusted anchor"),
                    "another-scope.ca.crt": public_pem("other public issuer"),
                },
            }

    def render(self, namespace="prt-iori", release=NAME, image=IMAGE, upgrade=False, error=None):
        command = [
            "helm", "template", release, str(CHART), "--namespace", namespace, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "--set-string", f"adapterImage={image}",
        ]
        if upgrade:
            command.append("--is-upgrade")
        self.server.requested_paths.clear()
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertTrue(all("/secrets" not in path for path in self.server.requested_paths))
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = [obj for obj in yaml.safe_load_all(result.stdout) if obj]
        return {obj["kind"]: obj for obj in objects}

    def test_binary_publisher_has_only_required_access(self):
        for namespace, (application, owner) in PROFILES.items():
            with self.subTest(namespace=namespace):
                documents = self.render(namespace)
                self.assertCountEqual(
                    documents, ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
                                "ServiceAccount", "Role", "RoleBinding", "Job"],
                )
                self.assertEqual(
                    [path for path in self.server.requested_paths if "/configmaps/" in path], [trust_path(namespace)]
                )
                owner_object, ca_object = f"{application}-cnpg-owner", f"{application}-postgres-ca"
                self.assertEqual(documents["Role"]["rules"], [
                    {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                     "resourceNames": [owner_object, ca_object]},
                    {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]},
                ])
                binding = documents["RoleBinding"]
                self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": NAME, "namespace": namespace}])
                self.assertEqual(binding["roleRef"], {
                    "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": NAME,
                })
                for weight, kind in enumerate(("ServiceAccount", "Role", "RoleBinding", "Job"), start=-3):
                    metadata = documents[kind]["metadata"]
                    self.assertEqual(metadata["name"], NAME)
                    self.assertEqual(metadata["namespace"], namespace)
                    self.assertEqual(metadata["annotations"], {
                        "helm.sh/hook": "post-install", "helm.sh/hook-weight": str(weight),
                        "helm.sh/hook-delete-policy": "before-hook-creation,hook-succeeded",
                    })
                pod = documents["Job"]["spec"]["template"]["spec"]
                container, = pod["containers"]
                self.assertEqual(container["image"], IMAGE)
                self.assertEqual(container["args"], ["publish-cnpg-profile", namespace])
                for field in ("command", "env", "envFrom"):
                    self.assertNotIn(field, container)
                self.assertEqual(pod["serviceAccountName"], NAME)
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertEqual(pod["volumes"][1], {"name": "public-trust", "configMap": {
                    "name": TRUST, "items": [
                        {"key": "root.crt", "path": "root.crt"},
                        {"key": f"{application}-postgres.ca.crt", "path": "issuer.crt"},
                        {"key": f"{application}-postgres.anchor.crt", "path": "anchor.crt"},
                    ],
                }})

                policy = documents["ValidatingAdmissionPolicy"]["spec"]
                self.assertEqual(policy["failurePolicy"], "Fail")
                self.assertEqual(policy["matchConstraints"]["resourceRules"], [{
                    "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                    "resources": ["secrets"], "scope": "Namespaced",
                }])
                self.assertIn(f"system:serviceaccount:{namespace}:{NAME}", policy["matchConditions"][0]["expression"])
                owner_rule, ca_rule = [entry["expression"] for entry in policy["validations"][1:]]
                self.assertIn(f"dyn(object.data['username']) == '{b64encode(owner.encode()).decode()}'", owner_rule)
                self.assertIn("dyn(object.data['password']) == ''", owner_rule)
                self.assertIn("object.metadata.annotations['cnpg.io/passwordPassthrough'] == 'enabled'", owner_rule)
                anchor = public_pem(application + " trusted anchor")
                self.assertIn(f"dyn(object.data['ca.crt']) == '{b64encode(anchor.encode()).decode()}'", ca_rule)
                self.assertNotIn(b64encode(public_pem("common public root").encode()).decode(), ca_rule)
                self.assertEqual(documents["ValidatingAdmissionPolicyBinding"]["spec"], {
                    "policyName": f"{NAME}-{namespace}", "validationActions": ["Deny"],
                })

    def test_refuses_misconfigured_relays_and_unpinned_images(self):
        for overrides in ({"namespace": "prt-openbao"}, {"release": "other"}, {"upgrade": True}):
            with self.subTest(overrides=overrides):
                self.render(error="requires an install as release bao-cnpg-profile", **overrides)
        self.render(image="fixture.test/adapter:latest", error="must be pinned by sha256 digest")

    def test_refuses_an_unverified_public_configmap(self):
        trust = self.server.documents[trust_path("prt-iori")]
        trust["immutable"] = False
        self.render(error="must contain the immutable public trust")
        trust["immutable"] = True
        anchor = "iori-postgres.anchor.crt"
        trust["data"][anchor] += trust["data"]["root.crt"]
        self.render(error=f"is missing a single public certificate for {anchor}")
        del trust["data"][anchor]
        self.render(error=f"is missing a single public certificate for {anchor}")


if __name__ == "__main__":
    unittest.main()
