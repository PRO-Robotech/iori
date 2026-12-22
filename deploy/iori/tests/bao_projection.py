#!/usr/bin/env python3
"""Render Vault Projection with scoped Kubernetes Auth and controller readback."""

from copy import deepcopy
import json
import unittest
from urllib.parse import urlsplit

from bao_oauth import BaoOAuthTests
from proxy import API_SERVER_URI, OPENBAO_CA_PATH, PROJECTION_RECEIPT as PROFILE, PROXY_POSTGRES_CERTIFICATE, PROXY_SERVER_URI


class BaoProjectionTests(BaoOAuthTests):
    def projection_values(self):
        return self.install_vault_fixture()

    def test_v3_requires_the_kind_proxy_topology(self):
        self.render({"vaultProjection": {"enabled": True}}, release="iori", server=False,
                    expected="vaultProjection requires the prt-iori/iori Kind release with the native API, "
                             "proof listener and WAL owner in iori-proxy")

    def test_v3_projections_use_separate_kubernetes_roles_and_controller_readback(self):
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
                self.assertNotIn("openBaoCertificateAuth", vault)
                self.assertEqual(vault["openBaoKubernetesAuth"], {"metadataTokenFile": f"{prefix}/metadata.jwt",
                                                                   "profileTokenFile": f"{prefix}/profile.jwt"})
                self.assert_projection_jwts(sources, mode)
                for purpose in ("metadata", "profile"):
                    self.assertNotIn(f"{purpose}.jwt", material["data"])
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
                    self.assertFalse(any("serviceAccountToken" in source for source in proxy_sources))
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
                            for name in mounts - {volume}:
                                self.assertFalse(any("serviceAccountToken" in source for source in
                                                     volumes[name].get("projected", {}).get("sources", [])))
                        else:
                            self.assertTrue({volume, "openbao-readback"}.isdisjoint(mounts))
                    database = urlsplit(proxy_material["projection.dsn"])
                    self.assertEqual(database.username, "iori_vault_projection_proof")
                    self.assertIsNone(database.password)
                    self.assert_tls_aliases(proxy_files, PROXY_POSTGRES_CERTIFICATE, "postgres-client")
                    self.assertEqual(proxy_config["candidateAuthority"]["peerUri"], API_SERVER_URI)
                    self.assertEqual(proxy_config["wal"]["owner"]["peerUri"], PROXY_SERVER_URI)
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-server", "tls")
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-to-api-client", "proof-to-candidate")
                    self.assert_tls_aliases(proxy_files, "tls-iori-proxy-internal-client", "proof-to-wal")
                    self.assertEqual(proxy_files["vault-projection-proof-signing.seed"],
                                     ("secret", "tls-iori-proxy-vault-projection-signer", "tls.key"))
                else:
                    self.assert_acl_federation(docs, pod, sources, config)
                    self.assertEqual(files["human-primary-client-id"], ("configMap", "iori-api-oauth-primary-receipt", "client-id"))
                    self.assertEqual(json.loads(material["data"]["catalog.json"]), {"version": 1, "subjects": []})

    def test_v3_rejects_inline_credentials_and_forbids_direct_reconcile_authority(self):
        values = self.projection_values()
        bad = deepcopy(values)
        bad["vaultProjection"]["proof"]["materialFiles"] = {"metadata.key": "inline-fixture-key"}
        self.render(bad, release="iori", expected="OpenBao vaultProjection.proof requires projected certificates")
        mount = "/run/iori/vault-projection-reconcile"
        for field, value, message in (
            ("wal", {}, "vaultProjection.reconcile must match this installation"),
            ("database", {}, "vaultProjection.reconcile must match this installation"),
            ("privateAudience", "https://iori-api-projection.prt-iori.svc.cluster.local:11443",
             "vaultProjection.reconcile must match this installation"),
            ("tokenFile", "/run/foreign.jwt", "reads Kubernetes authentication from the installed OpenBao profile"),
            ("keyFile", mount + "/reconcile-to-candidate.key", "ACL requires API server trust without client certificates"),
            ("serviceAccount", "iori-api", "ACL requires its own enrolled Kaname client"),
        ):
            with self.subTest(field=field):
                bad = deepcopy(values)
                profile = bad["vaultProjection"]["reconcile"]
                config = json.loads(profile["configurationJSON"])
                if field in {"wal", "database"}:
                    config[field] = value
                elif field == "privateAudience":
                    config["acl"][field] = value
                elif field == "tokenFile":
                    config["vault"]["openBaoKubernetesAuth"] = {"metadataTokenFile": value}
                elif field == "keyFile":
                    config["candidateAuthority"]["tls"] = {"keyFile": value}
                else:
                    config["acl"]["federatedCredential"]["kubernetes"][field] = value
                profile["configurationJSON"] = json.dumps(config)
                self.render(bad, release="iori", expected=message)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProjectionTests(name) for name in loader.getTestCaseNames(BaoProjectionTests)
                              if name in BaoProjectionTests.__dict__)


if __name__ == "__main__":
    unittest.main()
