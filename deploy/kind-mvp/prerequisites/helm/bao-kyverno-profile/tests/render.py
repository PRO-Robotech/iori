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
NAME = "bao-kyverno-profile"
NAMESPACE = "prt-kyverno"
TRUST = "bao-certificates-trust"
TRUST_PATH = f"/api/v1/namespaces/{NAMESPACE}/configmaps/{TRUST}"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
SECRETS = {
    "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca": "kyverno-admission.ca.crt",
    "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca": "kyverno-cleanup.ca.crt",
}


def public_pem(payload):
    return "-----BEGIN CERTIFICATE-----\n" + b64encode(payload.encode()).decode() + "\n-----END CERTIFICATE-----\n"


class PublicTrustFixture(Fixture):
    def do_GET(self):
        self.server.requested_paths.append(urlsplit(self.path).path)
        super().do_GET()


class KyvernoProfileChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory(prefix="iori-bao-kyverno-profile.")
        cls.addClassCleanup(work.cleanup)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PublicTrustFixture)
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
            TRUST_PATH: {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                "metadata": {
                    "name": TRUST, "namespace": NAMESPACE, "uid": "public-trust", "resourceVersion": "1",
                    "labels": {"app.kubernetes.io/managed-by": "Helm"},
                    "annotations": {
                        "meta.helm.sh/release-name": "bao-certificates", "meta.helm.sh/release-namespace": NAMESPACE,
                    },
                },
                "data": {"root.crt": public_pem("common public root"),
                         **{key: public_pem(key) for key in SECRETS.values()}},
            },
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

    def render(self, namespace=NAMESPACE, release=NAME, image=IMAGE, error=None):
        command = [
            "helm", "template", release, str(CHART), "--namespace", namespace, "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server", "--disable-openapi-validation", "--set-string", f"adapterImage={image}",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertFalse(any("/secrets" in path for path in self.server.requested_paths))
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc["kind"]: doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_job_can_create_only_and_projects_only_public_fields(self):
        documents = self.render()
        self.assertCountEqual(documents, ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
                                          "ServiceAccount", "Role", "RoleBinding", "Job"])
        self.assertEqual([path for path in self.server.requested_paths if "/configmaps/" in path], [TRUST_PATH])
        self.assertEqual(documents["Role"]["rules"], [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}])
        self.assertEqual(documents["RoleBinding"]["subjects"], [
            {"kind": "ServiceAccount", "name": NAME, "namespace": NAMESPACE},
        ])
        for weight, kind in enumerate(("ServiceAccount", "Role", "RoleBinding", "Job"), start=-3):
            metadata = documents[kind]["metadata"]
            self.assertEqual(metadata["annotations"]["helm.sh/hook"], "post-install")
            self.assertEqual(metadata["annotations"]["helm.sh/hook-weight"], str(weight))
        pod = documents["Job"]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["containers"][0]["args"], ["publish-kyverno-profile", NAMESPACE])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["public-trust"]["configMap"]["items"], [
            {"key": key, "path": key} for key in ("root.crt", *SECRETS.values())
        ])
        self.assertEqual(volumes["published-cas"]["projected"]["sources"], [
            {"secret": {"name": name, "optional": True, "items": [{"key": "tls.crt", "path": key}]}}
            for name, key in SECRETS.items()
        ])

    def test_policy_pins_issuer_bytes_and_blocks_deletion(self):
        documents = self.render()
        policy = documents["ValidatingAdmissionPolicy"]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        matcher = policy["matchConditions"][0]["expression"]
        self.assertIn(f"system:serviceaccount:{NAMESPACE}:{NAME}", matcher)
        self.assertEqual(policy["matchConstraints"]["resourceRules"][0]["operations"], ["CREATE", "UPDATE", "DELETE"])
        self.assertEqual(policy["validations"][0]["expression"], "request.operation != 'DELETE'")
        constraints = policy["validations"][1]["expression"]
        self.assertIn("object.immutable", constraints)
        self.assertIn("request.operation == 'UPDATE' || request.userInfo.username ==", constraints)
        exact = policy["validations"][2]["expression"]
        self.assertIn("size(object.data) == 1", exact)
        for secret, key in SECRETS.items():
            encoded = b64encode(public_pem(key).encode()).decode()
            self.assertIn(f"object.metadata.name == '{secret}' && dyn(object.data['tls.crt']) == '{encoded}'", exact)
        self.assertNotIn(b64encode(public_pem("common public root").encode()).decode(), exact)
        self.assertEqual(documents["ValidatingAdmissionPolicyBinding"]["spec"], {
            "policyName": NAME, "validationActions": ["Deny"],
        })

    def test_chart_rejects_wrong_installation_or_public_trust(self):
        self.render(namespace="prt-openbao", error="requires an install as release bao-kyverno-profile")
        self.render(release="other", error="requires an install as release bao-kyverno-profile")
        self.render(image="fixture.test/adapter:latest", error="must be pinned by sha256 digest")
        trust = self.server.documents[TRUST_PATH]
        trust["immutable"] = False
        self.render(error="must contain the immutable public trust")
        trust["immutable"] = True
        trust["data"]["kyverno-cleanup.ca.crt"] += trust["data"]["root.crt"]
        self.render(error="is missing a single public certificate for kyverno-cleanup.ca.crt")


if __name__ == "__main__":
    unittest.main()
