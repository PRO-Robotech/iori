# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART.parents[3] / "iori" / "tests"))
import proxy as fixture


CA_PATH = "/api/v1/namespaces/prt-kaname/configmaps/bao-certificates-trust"
CA = "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1rYW5hbWUtY2E=\n-----END CERTIFICATE-----\n"
KANAME = "https://kaname.prt-kaname.svc.cluster.local:9096"
OPENBAO = "https://openbao.prt-openbao.svc.cluster.local:8200"
INSTALLATION = "test-installation"
ANNOTATION = "iori.pro-robotech.io/"


def tagged_sha256(*fields):
    return "sha256:" + sha256("\0".join(fields).encode()).hexdigest()


class BaoJWTBootstrap(fixture.ProxyRenderTests):
    def setUp(self):
        super().setUp()
        self.trust = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {
                "name": "bao-certificates-trust", "namespace": "prt-kaname", "uid": fixture.UID, "resourceVersion": "1",
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "bao-certificates", "meta.helm.sh/release-namespace": "prt-kaname"},
            },
            "data": {"kaname-server.ca.crt": CA, "openbao-server.ca.crt": "an unrelated authority"},
        }
        self.server.documents[CA_PATH] = self.trust

    def render_jwt(self, values=None, expected=None, release="openbao-jwt-authority", namespace="prt-openbao", upgrade=False):
        values = values if values is not None else {"baoCertificates": True, "installationId": INSTALLATION}
        command = ["helm", "template", release, str(CHART), "--namespace", namespace, "--kubeconfig", str(self.kubeconfig),
                   "--dry-run=server", "--disable-openapi-validation", "-f", "-"]
        if upgrade:
            command.append("--is-upgrade")
        result = subprocess.run(command, input=json.dumps(values), text=True, capture_output=True, timeout=20)
        if expected is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        document, = (item for item in yaml.safe_load_all(result.stdout) if item)
        return document

    def test_publishes_only_pinned_public_descriptors_for_the_controller(self):
        document = self.render_jwt()
        self.assertEqual(document["kind"], "ConfigMap")
        self.assertEqual(document["metadata"]["name"], "openbao-iori-jwt-bootstrap")
        self.assertEqual(document["metadata"]["namespace"], "prt-openbao")
        self.assertTrue(document["immutable"])
        self.assertIn(CA_PATH, self.server.requests)
        self.assertFalse(any("/secrets" in request for request in self.server.requests))
        data = document["data"]
        self.assertEqual(set(data), {
            "kaname-ca.crt", "jwt-config.json", "jwt-role.json", "jwt-workload-role.json", "jwt-human-token-policies.json",
        })
        self.assertEqual(data["kaname-ca.crt"], CA)
        self.assertEqual(json.loads(data["jwt-config.json"]), {
            "bound_issuer": KANAME, "jwks_url": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json",
            "jwks_ca_pem": CA, "jwt_supported_algs": "ES256", "default_role": "",
        })
        self.assertEqual(json.loads(data["jwt-human-token-policies.json"]), {"installationId": INSTALLATION, "deferred": True})
        human = json.loads(data["jwt-role.json"])
        self.assertEqual(human, {
            "role_type": "jwt", "user_claim": "sub", "user_claim_json_pointer": False, "groups_claim": "",
            "bound_audiences": OPENBAO, "token_policies_template_claims": False, "token_no_default_policy": True,
            "token_type": "service", "token_ttl": "5s", "token_explicit_max_ttl": "5s", "token_max_ttl": "5s", "token_period": "0s",
            "clock_skew_leeway": "-1", "expiration_leeway": "-1", "not_before_leeway": "-1", "verbose_oidc_logging": False,
        })
        self.assertEqual(json.loads(data["jwt-workload-role.json"]), human | {
            "user_claim": "kaname_sa_key_id", "bound_audiences": OPENBAO + "/workload", "bound_claims_type": "string",
            "bound_claims": {"kaname_principal_type": "service_account"}, "token_policies_template_claims": True,
            "token_policies": ["iori-workload-v1-{{.kaname_sa_key_id}}"],
        })
        annotations = document["metadata"]["annotations"]
        self.assertEqual(annotations[ANNOTATION + "kaname-ca-configmap-uid"], fixture.UID)
        self.assertNotIn(ANNOTATION + "kaname-ca-secret-uid", annotations)
        for mount, lane, role_file, human_policy in (
            ("iori-kind", "", "jwt-role.json", data["jwt-human-token-policies.json"]),
            ("iori-workload", "workload-", "jwt-workload-role.json", ""),
        ):
            with self.subTest(mount=mount):
                revision = tagged_sha256("iori-openbao-jwt-profile-input-v1", mount, data["jwt-config.json"], data[role_file], human_policy)
                profile = tagged_sha256("iori-openbao-profile-v1", OPENBAO, "", mount, "kaname", revision)
                self.assertEqual(annotations[f"{ANNOTATION}{lane}jwt-revision-digest"], revision)
                self.assertEqual(annotations[f"{ANNOTATION}openbao-{lane}profile-digest"], profile)

    def test_requires_the_exact_immutable_kaname_trust_configmap(self):
        del self.server.documents[CA_PATH]
        expected = "requires immutable prt-kaname/bao-certificates-trust owned by bao-certificates"
        self.render_jwt(expected=expected)
        for change in (
            {"immutable": False},
            {"binaryData": {"kaname-server.ca.crt": "ZnJvZ21lbnQ="}},
            {"metadata": self.trust["metadata"] | {"uid": "00000000-0000-0000-0000-000000000000"}},
            {"metadata": self.trust["metadata"] | {"deletionTimestamp": "2026-12-16T14:00:00Z"}},
            {"metadata": self.trust["metadata"] | {"annotations": {"meta.helm.sh/release-name": "other-release"}}},
        ):
            with self.subTest(change=change):
                self.server.documents[CA_PATH] = self.trust | change
                self.render_jwt(expected=expected)
        for ca in ("", "not a PEM certificate", CA + CA, CA + "-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"):
            with self.subTest(ca=ca):
                self.server.documents[CA_PATH] = self.trust | {"data": {"kaname-server.ca.crt": ca}}
                self.render_jwt(expected="requires one public Kaname server CA certificate")

    def test_rejects_other_installation_modes_and_overrides(self):
        values = {"baoCertificates": True, "installationId": INSTALLATION}
        bootstrap = "requires openbao-jwt-authority in prt-openbao, the canonical Kaname issuer and certificate-managed trust"
        self.render_jwt(values, release="other-release", expected=bootstrap)
        self.render_jwt(values, namespace="prt-iori", expected="pinned prt-openbao service origin")
        self.render_jwt(values, upgrade=True, expected="must be installed before the first start on new storage")
        for field, data, expected in (
            ("baoCertificates", "true", "baoCertificates must be a boolean"),
            ("kindMaterials", True, "kindMaterials has been retired"),
            ("kanameCaPem", CA, bootstrap),
            ("kanameIssuer", "https://other.example.test", bootstrap),
            ("humanTokenPolicies", {"installationId": INSTALLATION, "clientId": "preselected"}, bootstrap),
            ("installationId", "different/installation", "requires the exact installationId"),
        ):
            with self.subTest(field=field):
                self.render_jwt(values | {field: data}, expected=expected)

    def test_refuses_retired_secret_lookup_even_without_other_input(self):
        self.render_jwt({"kindMaterials": True}, expected="kindMaterials has been retired")
        self.assertFalse(any("/secrets" in path for path in self.server.requests))

    def test_preserves_legacy_bootstrap_requests(self):
        document = self.render_jwt({"kanameCaPem": CA, "humanTokenPolicies": {"installationId": INSTALLATION, "deferred": True}})
        data = document["data"]
        self.assertIn("zz-jwt-authority.hcl", data)
        requests = json.loads(data["bootstrap-requests.json"])
        self.assertEqual([request["path"] for request in requests], [
            "sys/auth/iori-kind", "sys/auth/iori-workload", "auth/iori-kind/config",
            "auth/iori-workload/config", "auth/iori-workload/role/kaname",
        ])
        for config in requests[2:4]:
            self.assertEqual(config["data"], json.loads(data["jwt-config.json"]) | {"skip_jwks_validation": True})
        self.assertNotIn(CA_PATH, self.server.requests)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoJWTBootstrap(name) for name in loader.getTestCaseNames(BaoJWTBootstrap)
                              if name in BaoJWTBootstrap.__dict__)


if __name__ == "__main__":
    unittest.main()
