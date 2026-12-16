#!/usr/bin/env python3
"""Render Vault Projection with cert-manager identities and controller readback."""

from copy import deepcopy
import json
import unittest
from urllib.parse import urlsplit

from bao_oauth import BaoOAuthTests
from proxy import PROJECTION_RECEIPT as PROFILE


class BaoProjectionTests(BaoOAuthTests):
    def projection_values(self):
        return self.install_vault_fixture()

    def test_v2_projections_use_cert_manager_and_controller_readback(self):
        values = self.projection_values()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([(kind, name) for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])
        self.assertFalse([name for _, name in docs if "projection-readback" in name])
        self.assertFalse(docs["ConfigMap", PROFILE].get("data"))
        self.assertNotIn(("Deployment", "iori-vault-projection-proof"), docs)
        self.assertEqual(docs["Service", "iori-vault-projection-proof"]["spec"]["selector"]["app.kubernetes.io/name"], "iori-proxy")

        for mode, workload, volume in (
            ("proof", "iori-proxy", "vault-projection-proof"), ("reconcile", "iori-acl-controller", "material"),
        ):
            with self.subTest(mode=mode):
                pod = docs["Deployment", workload]["spec"]["template"]["spec"]
                self.assertFalse(any(init["name"] == "openbao-readback" for init in pod.get("initContainers", ())))
                volumes = {item["name"]: item for item in pod["volumes"]}
                self.assertFalse(any(name.startswith("verifier-") for name in volumes))
                self.assertEqual(volumes["openbao-readback"]["configMap"]["items"], [{"key": "profile.json", "path": "profile.json"}])
                self.assertEqual(volumes["openbao-readback"]["configMap"]["name"], PROFILE)
                if mode == "reconcile":
                    self.assertFalse(volumes["openbao-readback"]["configMap"].get("optional", False))
                sources = volumes[volume]["projected"]["sources"]
                material = docs["ConfigMap", sources[0]["configMap"]["name"]]
                self.assertTrue(material["immutable"])
                config = json.loads(material["data"]["config.json"])
                vault = config["vault"]
                self.assertEqual(vault["openBaoReadbackFile"], "/run/iori/openbao-readback/profile.json")
                self.assertEqual(vault["openBaoReadbackSubjects"], [])
                self.assertEqual(vault["openBao"]["humanTokenPolicies"]["clientId"], "")
                files = {item["path"]: (kind, ref["name"], item["key"])
                         for source in sources for kind, ref in source.items()
                         if kind in {"secret", "configMap"} for item in ref["items"]}
                prefix = f"/run/iori/vault-projection-{mode}"
                self.assertEqual(vault["openBaoCertificateAuth"]["issuerCAFile"], prefix + "/projection-client.ca.crt")
                self.assertEqual(files["projection-client.ca.crt"], (
                    "configMap", "bao-certificates-trust", "projection-client.ca.crt",
                ))
                for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                    role = f"iori-projection-{mode}-{purpose}"
                    credential = vault["openBaoCertificateAuth"][field]
                    self.assertEqual(credential, {"role": role, "policy": role,
                                                 "certificateFile": f"{prefix}/{purpose}.crt",
                                                 "keyFile": f"{prefix}/{purpose}.key"})
                    self.assertEqual(files[purpose + ".key"], ("secret", f"tls-{role}", "tls.key"))
                    self.assertNotIn(purpose + ".key", material["data"])
                self.assertIsNone(urlsplit(material["data"]["projection.dsn"]).password)
                self.assertEqual(files["postgres-client.key"], ("secret", f"tls-iori-postgres-vault-projection-{mode}", "tls.key"))
                if mode == "proof":
                    self.assertEqual(files["vault-projection-proof-signing.seed"], ("secret", "tls-vault-projection-proof-signing", "tls.key"))
                else:
                    self.assertEqual(files["human-primary-client-id"], ("configMap", "iori-api-oauth-primary-receipt", "client-id"))
                    self.assertEqual(json.loads(material["data"]["catalog.json"]), {"version": 1, "subjects": []})

    def test_v2_rejects_inline_credentials_and_wrong_certificate_paths(self):
        values = self.projection_values()
        bad = deepcopy(values)
        bad["vaultProjection"]["proof"]["materialFiles"] = {"metadata.key": "inline-fixture-key"}
        self.render(bad, release="iori", expected="OpenBao vaultProjection.proof requires projected certificates")
        bad = deepcopy(values)
        profile = bad["vaultProjection"]["reconcile"]
        config = json.loads(profile["configurationJSON"])
        config["wal"]["owner"]["tls"] = {"keyFile": "/run/iori/vault-projection-proof/proof-to-wal.key"}
        profile["configurationJSON"] = json.dumps(config)
        self.render(bad, release="iori", expected="requires the exact projected mTLS identity for wal")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProjectionTests(name) for name in loader.getTestCaseNames(BaoProjectionTests)
                              if name in BaoProjectionTests.__dict__)


if __name__ == "__main__":
    unittest.main()
