#!/usr/bin/env python3
"""Render Vault Projection with cert-manager identities and controller readback."""

from copy import deepcopy
import json
import unittest
from urllib.parse import urlsplit

from bao_oauth import BaoOAuthTests
from proxy import API_SERVER_URI, OPENBAO_CA_PATH, PROJECTION_RECEIPT as PROFILE, PROXY_POSTGRES_CERTIFICATE, PROXY_SERVER_URI


class BaoProjectionTests(BaoOAuthTests):
    def projection_values(self):
        return self.install_vault_fixture()

    def test_v2_requires_the_kind_proxy_topology(self):
        self.render({"vaultProjection": {"enabled": True}}, release="iori", server=False,
                    expected="vaultProjection requires the prt-iori/iori Kind release with the native API, "
                             "proof listener and WAL owner in iori-proxy")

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
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        proxy_volumes = {item["name"]: item for item in proxy["volumes"]}
        self.assertNotIn("openbao-readback", proxy_volumes)
        proxy_sources = proxy_volumes["vault-projection-proof"]["projected"]["sources"]
        proxy_material = docs["ConfigMap", proxy_sources[0]["configMap"]["name"]]["data"]
        proxy_config = json.loads(proxy_material["config.json"])
        proxy_files = self.projected_files(proxy_sources)
        self.assertIs(proxy_config["proof"]["controllerObservation"], True)
        api = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertNotIn("workloadObservations", api)
        self.assertIs(api["vaultProjectionAuthority"]["controllerProof"], True)

        for mode, workload, volume in (
            ("proof", "iori-api", "vault-projection-proof"), ("reconcile", "iori-acl-controller", "material"),
        ):
            with self.subTest(mode=mode):
                pod = docs["Deployment", workload]["spec"]["template"]["spec"]
                self.assertFalse(any(init["name"] == "openbao-readback" for init in pod.get("initContainers", ())))
                volumes = {item["name"]: item for item in pod["volumes"]}
                self.assertFalse(any(name.startswith("verifier-") for name in volumes))
                self.assertEqual(volumes["openbao-readback"]["configMap"]["items"], [{"key": "profile.json", "path": "profile.json"}])
                self.assertEqual(volumes["openbao-readback"]["configMap"]["name"], PROFILE)
                self.assertIs(volumes["openbao-readback"]["configMap"].get("optional", False), mode == "proof")
                sources = volumes[volume]["projected"]["sources"]
                material = docs["ConfigMap", sources[0]["configMap"]["name"]]
                self.assertTrue(material["immutable"])
                config = json.loads(material["data"]["config.json"])
                vault = config["vault"]
                self.assertEqual(vault["openBaoReadbackFile"], "/run/iori/openbao-readback/profile.json")
                self.assertEqual(vault["openBaoReadbackSubjects"], [])
                self.assertEqual(vault["openBao"]["humanTokenPolicies"]["clientId"], "")
                self.assertIn("jwksCaPem", vault["openBao"])
                self.assertNotIn("jwksCaFile", vault["openBao"])
                self.assertNotIn("jwksCaSha256", vault["openBao"])
                files = self.projected_files(sources)
                prefix = f"/run/iori/vault-projection-{mode}"
                self.assertEqual(vault["openBaoCertificateAuth"]["issuerCAFile"], prefix + "/projection-client.ca.crt")
                self.assertEqual(files["projection-client.ca.crt"], (
                    "configMap", "trust-projection-client", "ca.crt",
                ))
                for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                    role = f"iori-projection-{mode}-{purpose}"
                    credential = vault["openBaoCertificateAuth"][field]
                    self.assertEqual(credential, {"role": role, "policy": role,
                                                 "certificateFile": f"{prefix}/{purpose}.crt",
                                                 "keyFile": f"{prefix}/{purpose}.key"})
                    component = "infrastructure-controller" if mode == "proof" else "acl-controller"
                    self.assert_tls_aliases(files, f"tls-iori-{component}-to-openbao-{purpose}-client", purpose)
                    self.assertNotIn(purpose + ".key", material["data"])
                if mode == "proof":
                    self.assertEqual(set(config), {"version", "installationId", "timeout", "vault"})
                    self.assertEqual(set(material["data"]), {"config.json", "openbao-ca.crt"})
                    self.assertEqual(material["data"]["openbao-ca.crt"], self.server.documents[OPENBAO_CA_PATH]["data"]["ca.crt"])
                    self.assertEqual(proxy_config["vault"], {
                        **{key: vault[key] for key in ("origin", "namespace", "kvMount", "databaseKvMounts", "profileDigest")
                           if key in vault}, "openBao": {"issuer": vault["openBao"]["issuer"]},
                    })
                    self.assertTrue({"metadata.crt", "metadata.key", "profile.crt", "profile.key", "openbao-ca.crt",
                                     "projection-client.ca.crt", "kaname-jwks-ca.crt"}.isdisjoint(proxy_files))
                    self.assertNotIn("observations", volumes)
                    self.assertFalse(pod["automountServiceAccountToken"])
                    self.assertNotIn(("ServiceAccount", "iori-infrastructure-controller"), docs)
                    self.assertNotIn(("ClusterRoleBinding", "iori-workload-fence-observations"), docs)
                    for container in [*pod["containers"], *pod["initContainers"]]:
                        mounts = {mount["name"] for mount in container.get("volumeMounts", [])}
                        if container["name"] == "iori-infrastructure-controller":
                            self.assertEqual(mounts, {"infrastructure-control", "infrastructure-control-input",
                                                      "vault-projection-proof", "openbao-readback"})
                            self.assertTrue(all(mount["readOnly"] for mount in container["volumeMounts"]))
                            for name in mounts:
                                self.assertFalse(any("serviceAccountToken" in source for source in
                                                     volumes[name].get("projected", {}).get("sources", [])))
                        else:
                            self.assertTrue({volume, "openbao-readback"}.isdisjoint(mounts))
                    data, database_config, database_files = proxy_material, proxy_config, proxy_files
                else:
                    data, database_config, database_files = material["data"], config, files
                database = urlsplit(data["projection.dsn"])
                self.assertEqual(database.username, f"iori_vault_projection_{mode}")
                self.assertIsNone(database.password)
                certificate = (PROXY_POSTGRES_CERTIFICATE if mode == "proof"
                               else "tls-iori-acl-controller-to-postgres-client")
                self.assert_tls_aliases(database_files, certificate, "postgres-client")
                self.assertEqual(database_config["candidateAuthority"]["peerUri"], API_SERVER_URI)
                self.assertEqual(database_config["wal"]["owner"]["peerUri"], PROXY_SERVER_URI)
                if mode == "proof":
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-server", "tls")
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-to-api-client", "proof-to-candidate")
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-internal-client", "proof-to-wal")
                    self.assertEqual(proxy_files["vault-projection-proof-signing.seed"], ("secret", "tls-iori-proxy-vault-projection-signer", "tls.key"))
                else:
                    self.assert_tls_aliases(files, "tls-iori-acl-controller-to-api-client", "reconcile-to-candidate", "reconcile-to-runtime")
                    self.assert_tls_aliases(files, "tls-iori-acl-controller-to-proxy-client", "reconcile-to-wal", "reconcile-to-fence")
                    self.assertEqual(files["human-primary-client-id"], ("configMap", "iori-api-oauth-primary-receipt", "client-id"))
                    self.assertEqual(json.loads(material["data"]["catalog.json"]), {"version": 1, "subjects": []})

    def test_v2_rejects_inline_credentials_and_wrong_certificate_paths(self):
        values = self.projection_values()
        bad = deepcopy(values)
        bad["vaultProjection"]["proof"]["materialFiles"] = {"metadata.key": "inline-fixture-key"}
        self.render(bad, release="iori", expected="OpenBao vaultProjection.proof requires projected certificates")
        mount = "/run/iori/vault-projection-reconcile"
        for tls in (
            {"keyFile": "/run/iori/vault-projection-proof/proof-to-wal.key"},
            {"caFile": mount + "/backend-servers-ca.crt", "certificateFile": mount + "/reconcile-to-candidate.crt",
             "keyFile": mount + "/reconcile-to-candidate.key"},
        ):
            with self.subTest(tls=tls):
                bad = deepcopy(values)
                profile = bad["vaultProjection"]["reconcile"]
                config = json.loads(profile["configurationJSON"])
                config["wal"]["owner"]["tls"] = tls
                profile["configurationJSON"] = json.dumps(config)
                self.render(bad, release="iori", expected="requires the exact projected mTLS identity for wal")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProjectionTests(name) for name in loader.getTestCaseNames(BaoProjectionTests)
                              if name in BaoProjectionTests.__dict__)


if __name__ == "__main__":
    unittest.main()
