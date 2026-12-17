#!/usr/bin/env python3
"""Verify the pinned Zot workload identity profile and public trust renders offline."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
PREREQUISITES = CHART.parents[1]
STOCK = CHART.parent / "zot-0.1.124.tgz"
STOCK_DIGEST = "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965"
REGISTRY = "zot.prt-zot.svc.cluster.local:5000"
OIDC_CA = "/etc/iory-kube-ca/ca.crt"
PUBLIC_CA = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
SOURCE_LOOKUP = 'lookup "v1" "ConfigMap" "prt-zot" "bao-certificates-trust"'


class ZotWorkloadIdentity(unittest.TestCase):
    def render(self, *args, refusal=None):
        command = ["helm", "template", *args]
        outcome = subprocess.run(command, capture_output=True, text=True, timeout=25)
        if refusal is not None:
            self.assertNotEqual(outcome.returncode, 0)
            self.assertIn(refusal, outcome.stderr)
            return []
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        return [doc for doc in yaml.safe_load_all(outcome.stdout) if doc]

    def test_stock_values_are_complete(self):
        self.assertEqual(sha256(STOCK.read_bytes()).hexdigest(), STOCK_DIGEST)
        docs = self.render("zot", STOCK, "-n", "prt-zot", "-f", PREREQUISITES / "zot-workload-identity.yaml")
        self.assertNotIn("Secret", {doc["kind"] for doc in docs})
        self.assertNotIn("ServiceAccount", {doc["kind"] for doc in docs})
        resources = {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
        self.assertEqual(resources["Service", "zot"]["spec"]["clusterIP"], "10.96.0.50")
        spec = resources["StatefulSet", "zot"]["spec"]
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["volumeClaimTemplates"][0]["spec"]["storageClassName"], "standard")
        pod = spec["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "zot")
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual([v["secret"]["secretName"] for v in volumes.values() if "secret" in v], ["tls-zot-server"])
        self.assertFalse(pod.get("imagePullSecrets"))
        self.assertEqual(volumes["kubernetes-issuer-ca"]["configMap"], {
            "name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}],
        })
        zot, = pod["containers"]
        self.assertEqual(zot["image"], "172.18.0.1:30555/iori/upstream/ghcr.io/project-zot/zot-linux-amd64:"
                         "v2.1.24@sha256:9988964dc3f76fed99ad9097d096724d2ebce996643de27fc3915c83491b5a91")
        for probe, path in (("livenessProbe", "/livez"), ("readinessProbe", "/readyz"), ("startupProbe", "/startupz")):
            self.assertEqual(zot[probe]["httpGet"], {"path": path, "port": 5000, "scheme": "HTTPS"})

        config = json.loads(resources["ConfigMap", "zot-config"]["data"]["config.json"])
        self.assertEqual(config["http"]["tls"], {"cert": "/etc/iory-tls/tls.crt", "key": "/etc/iory-tls/tls.key"})
        auth = config["http"]["auth"]
        self.assertEqual(set(auth), {"bearer", "failDelay"})
        bearer = auth["bearer"]
        self.assertEqual(set(bearer), {"realm", "service", "oidc"})
        self.assertEqual(bearer["realm"], f"https://{REGISTRY}/zot/auth/token")
        self.assertEqual(bearer["service"], REGISTRY.split(":")[0])
        suffixes = {"runtime", "publisher", "platform-publisher", "verifier", "registry-read", "acceptance"}
        oidc = bearer["oidc"]
        self.assertEqual(len(oidc), len(suffixes))
        profiles = {}
        for profile in oidc:
            audience, = profile["audiences"]
            suffix = audience.removeprefix(f"https://{REGISTRY}/")
            self.assertEqual(profile["issuer"], "https://kubernetes.default.svc.cluster.local")
            self.assertEqual(profile["certificateAuthorityFile"], OIDC_CA)
            self.assertNotIn("skipIssuerVerification", profile)
            mapping = profile["claimMapping"]
            checks = [item["expression"] for item in mapping["validations"]]
            self.assertIn(f"claims.aud == ['{audience}']", checks)
            self.assertTrue(any("vars.kube.pod.uid" in check and "vars.kube.serviceaccount.uid" in check
                                for check in checks))
            profiles[suffix] = (mapping, checks)
        self.assertEqual(set(profiles), suffixes)
        role, checks = profiles["acceptance"]
        self.assertEqual(role["username"], "vars.sa")
        self.assertEqual(role["groups"], "['iori-zot-acceptance']")
        self.assertEqual(len(checks), 5)
        self.assertIn("vars.ns == 'prt-zot' && vars.sa == 'zot-acceptance'", checks)
        self.assertIn("claims.sub == 'system:serviceaccount:' + vars.ns + ':' + vars.sa", checks)
        self.assertIn("int(claims.exp) > int(claims.iat) && int(claims.exp) - int(claims.iat) <= 600", checks)
        reader, checks = profiles["registry-read"]
        self.assertEqual(reader["username"], "vars.sa")
        self.assertEqual(reader["groups"], "['iori-registry-read']")
        self.assertEqual(len(checks), 5)
        self.assertIn("vars.ns == 'prt-iori' && vars.sa in ['iori-controller', 'iori-proxy', 'iori-registry-owner', 'iori-vault-projection-reconcile']", checks)
        self.assertIn("claims.sub == 'system:serviceaccount:' + vars.ns + ':' + vars.sa", checks)
        self.assertIn("int(claims.exp) > int(claims.iat) && int(claims.exp) - int(claims.iat) <= 900", checks)

        self.assertEqual(config["http"]["accessControl"], {
            "disableAnonymousCatalog": True,
            "repositories": {
                "**": {"defaultPolicy": []},
                "iori/apps/${username}": {"policies": [
                    {"groups": ["iori-runtime"], "actions": ["read"]},
                    {"groups": ["iori-publisher"], "actions": ["read", "create", "update"]},
                ]},
                "iori/apps/**": {"policies": [
                    {"groups": ["iori-verifier", "iori-registry-read"], "actions": ["read"]},
                ]},
                "iori/system/iori-launch-init": {"policies": [
                    {"groups": ["iori-runtime", "iori-verifier", "iori-registry-read"], "actions": ["read"]},
                    {"groups": ["iori-zot-acceptance"], "actions": ["read"]},
                    {"groups": ["iori-platform-publisher"], "actions": ["read", "create", "update"]},
                ]},
            },
        })

    def test_retired_profiles_and_values_are_rejected(self):
        for namespace, values, refusal in (
            ("prt-zot", "profile=zot", "/profile"),
            ("prt-zot", "profile=zot-public,zotWorkloadIdentity=true", "zotWorkloadIdentity"),
            ("prt-zot", "profile=zot-public,zotTLS.privateKey=unused", "zotTLS"),
            ("prt-openbao", "profile=openbao,zotTLS.privateKey=unused", "zotTLS"),
            ("prt-kyverno", "profile=kyverno,kyvernoWorkloadIdentity=false", "/kyvernoWorkloadIdentity"),
            ("prt-zot", "profile=zot-public,kyvernoWorkloadIdentity=true", "/profile"),
        ):
            with self.subTest(values=values):
                self.render("materials", CHART, "-n", namespace, "--set", values, refusal=refusal)

    def test_public_trust_render_and_source_requirements(self):
        trust = {
            "immutable": True,
            "metadata": {
                "name": "bao-certificates-trust",
                "namespace": "prt-zot",
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {
                    "meta.helm.sh/release-name": "bao-certificates",
                    "meta.helm.sh/release-namespace": "prt-zot",
                },
            },
            "data": {"zot-server.ca.crt": PUBLIC_CA, "other.ca.crt": "omit"},
        }

        with tempfile.TemporaryDirectory(prefix="iori-zot-jwt.") as directory:
            root = Path(directory)
            chart = root / "provider-materials"
            shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests"))
            for template in (chart / "templates").glob("*.yaml"):
                body = template.read_text()
                body = body.replace(SOURCE_LOOKUP, '.Values.mockTrust')
                body = body.replace('lookup "v1" "Secret"', 'fail "unexpected Secret lookup" "v1" "Secret"')
                template.write_text(body)
            schema = chart / "values.schema.json"
            validation = json.loads(schema.read_text())
            validation["properties"]["mockTrust"] = {"type": "object"}
            schema.write_text(json.dumps(validation))

            fixture = root / "mock.json"

            def supply(source):
                fixture.write_text(json.dumps({"mockTrust": source}))

            args = ("zot-ca", chart, "-n", "prt-zot", "--set", "profile=zot-public", "-f", fixture)
            kyverno_base = ("iori-kyverno-zot-materials", chart, "-f", fixture)
            kyverno = (*kyverno_base, "-n", "prt-kyverno", "--set", "profile=kyverno,kyvernoWorkloadIdentity=true")
            supply(trust)
            docs = self.render(*args)
            accounts = [doc for doc in docs if doc["kind"] == "ServiceAccount"]
            self.assertEqual({a["metadata"]["name"] for a in accounts}, {"zot", "zot-acceptance"})
            self.assertTrue(all(a["automountServiceAccountToken"] is False for a in accounts))
            self.assertEqual(len(docs), 4)
            resources = {doc["kind"]: doc for doc in docs if doc["metadata"]["name"] != "zot-acceptance"}
            self.assertEqual(set(resources), {"ClusterRoleBinding", "ConfigMap", "ServiceAccount"})
            ca = resources["ConfigMap"]
            self.assertEqual(ca["metadata"], {
                "name": "zot-ca", "namespace": "prt-zot", "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "zot-ca", "meta.helm.sh/release-namespace": "prt-zot"},
            })
            self.assertTrue(ca["immutable"])
            self.assertEqual(ca["data"], {"ca.crt": PUBLIC_CA})
            account = resources["ServiceAccount"]
            self.assertEqual(account["metadata"], {"name": "zot", "namespace": "prt-zot"})
            self.assertIs(account["automountServiceAccountToken"], False)
            binding = resources["ClusterRoleBinding"]
            self.assertEqual(binding["roleRef"], {
                "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                "name": "system:service-account-issuer-discovery",
            })
            self.assertEqual(binding["subjects"], [
                {"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "system:anonymous"},
            ])

            admission, = self.render(*kyverno)
            self.assertEqual(admission["kind"], "ConfigMap")
            self.assertEqual(admission["metadata"], {"name": "iori-zot-admission-ca", "namespace": "prt-kyverno"})
            self.assertTrue(admission["immutable"])
            self.assertEqual(set(admission["data"]), {"ca.crt", "docker-config.json"})
            self.assertEqual(admission["data"]["ca.crt"], PUBLIC_CA)
            self.assertEqual(json.loads(admission["data"]["docker-config.json"]), {"credHelpers": {REGISTRY: "iori-zot"}})
            self.assertEqual(self.render(*kyverno_base, "-n", "prt-kyverno", "--set", "profile=kyverno"), [admission])

            for override in ({}, {"immutable": False}, {"metadata": {"name": "foreign"}},
                             {"metadata": {"name": "bao-certificates-trust", "namespace": "prt-zot"}},
                             {"data": {"root.crt": PUBLIC_CA}}, {"data": {"zot-server.ca.crt": "not a PEM"}}):
                with self.subTest(override=override):
                    broken = deepcopy(trust)
                    broken.update(override)
                    if not override:
                        broken.clear()
                    supply(broken)
                    self.render(*args, refusal="prt-zot/bao-certificates-trust")
                    self.render(*kyverno, refusal="prt-zot/bao-certificates-trust")
            supply(trust)
            self.render("wrong", *args[1:], refusal="Install the zot-public profile as release zot-ca in prt-zot.")
            self.render(*kyverno_base, "-n", "default", "--set", "profile=kyverno",
                        refusal="Install the Kyverno materials in prt-kyverno.")


if __name__ == "__main__":
    unittest.main()
