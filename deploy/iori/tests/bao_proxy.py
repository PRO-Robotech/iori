#!/usr/bin/env python3
"""Render the native proxy with cert-manager TLS and public adapter configuration."""

from copy import deepcopy
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from api_postgres import CLUSTER_PATH
from bao_materials import BaoMaterialTests, PUBLIC_PINS, TRUST
from bao_oauth import BaoOAuthTests


FENCE_MOUNT = "/var/run/iori/workload-fence-readback"


class BaoProxyTests(BaoMaterialTests, BaoOAuthTests):
    def proxy_values(self):
        values = self.public_profile()
        values["registryOwner"]["enabled"] = True
        pins = self.server.documents[PUBLIC_PINS]["data"]
        self.enable_fence_profile(values)
        values["proxy"]["fence"]["materialFiles"] = {}
        values["proxy"]["fence"]["walPeerUri"] = "spiffe://iori-kind.local/owners/iori-wal-owner"
        values["walOwner"]["allowedCallers"]["workloadFenceReadback"] = {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-fence-readback",
            "spkiSha256": pins["fence-to-wal.spki.sha256"],
        }
        spec = self.server.documents[CLUSTER_PATH]["spec"]
        spec["managed"]["roles"].append({
            "name": "iori_workload_fence_reader", "login": True, "inherit": False, "disablePassword": True,
        })
        return values

    def assert_material(self, docs, volume):
        sources = volume["projected"]["sources"]
        config_ref = sources[0]["configMap"]
        material = docs["ConfigMap", config_ref["name"]]
        self.assertTrue(material["immutable"])
        self.assertEqual({item["path"] for item in config_ref["items"]}, set(material["data"]))
        return material["data"], sources

    @staticmethod
    def files(sources):
        return {
            item["path"]: (kind, ref["name"], item["key"])
            for source in sources
            for kind, ref in source.items()
            if kind in {"configMap", "secret"}
            for item in ref.get("items", ())
        }

    def test_proxy_projects_distinct_listener_and_database_identities(self):
        values = self.proxy_values()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([(kind, name) for kind, name in docs if kind == "Secret"])
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-proxy")
        volumes = {vol["name"]: vol for vol in pod["volumes"]}
        registry, sources = self.assert_material(docs, volumes["registry"])
        self.assertEqual(set(registry), {"config.json", "zot-ca.crt"})
        registry_files = self.files(sources)
        self.assertEqual(registry_files["tls.key"], ("secret", "tls-registry-owner", "tls.key"))
        self.assertEqual(registry_files["client-ca.crt"], ("configMap", "bao-certificates-trust", "registry-client.ca.crt"))
        zot = json.loads(registry["config.json"])["upstream"]
        self.assertEqual(zot["bearerTokenFile"], "/var/run/iori/registry-owner/zot-registry-token")

        fence, sources = self.assert_material(docs, volumes["kubernetes"])
        fence_files = self.files(sources)
        self.assertEqual(fence_files["tls.key"], ("secret", "tls-workload-fence", "tls.key"))
        self.assertEqual(fence_files["wal-client.key"], ("secret", "tls-fence-to-wal", "tls.key"))
        self.assertEqual(fence_files["postgres-client.key"], ("secret", "tls-iori-postgres-workload-fence-reader", "tls.key"))
        self.assertEqual(fence_files["postgres-ca.crt"], ("configMap", "bao-certificates-trust", "iori-postgres.anchor.crt"))
        database = urlsplit(fence["fence.dsn"])
        self.assertEqual(database.username, "iori_workload_fence_reader")
        self.assertEqual(database.hostname, "iori-postgres-rw.prt-iori.svc")
        self.assertIsNone(database.password)
        self.assertEqual(parse_qs(database.query), {
            "sslmode": ["verify-full"], "sslcert": [FENCE_MOUNT + "/postgres-client.crt"],
            "sslkey": [FENCE_MOUNT + "/postgres-client.key"],
        })
        self.assertNotIn("iori-workload-fence-reader-connection", str(sources))

        wal, sources = self.assert_material(docs, volumes["postgres-wal"])
        wal_files = self.files(sources)
        self.assertEqual(wal_files["tls.key"], ("secret", "tls-wal-owner", "tls.key"))
        self.assertEqual(wal_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "runtime-primary.dsn"))
        self.assertEqual(json.loads(wal["config.json"])["listen"]["address"], ":10443")
        genesis_files = self.files(volumes["genesis-material"]["projected"]["sources"])
        self.assertEqual(genesis_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "genesis-primary.dsn"))
        self.assertEqual(genesis_files["consumer.key"], ("secret", "tls-iori-postgres-wal-genesis-consumer", "tls.key"))
        self.assertNotIn("tls.key", genesis_files)
        self.assertNotIn("consumer.key", wal_files)
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])

    def test_vault_proxy_reads_public_oauth_receipts(self):
        values = self.oauth_values()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        volume = next(vol for vol in pod["volumes"] if vol["name"] == "openbao-user")
        material, sources = self.assert_material(docs, volume)
        files = self.files(sources)
        for purpose in ("primary", "vault"):
            self.assertEqual(files[f"{purpose}-client-id"], (
                "configMap", f"iori-api-oauth-{purpose}-receipt", "client-id",
            ))
        readback = json.loads(material["config.json"])
        self.assertEqual(readback["proof"]["cliClientBindingFiles"], {
            "primaryClientIdFile": "/var/run/iori/vault-route/primary-client-id",
            "vaultClientIdFile": "/var/run/iori/vault-route/vault-client-id",
        })
        self.assertNotIn("oauth-client-secret", files)
        self.assertNotIn("oauth-client-secret", material)
        self.assertEqual(files["tls.key"], ("secret", "tls-vault-route", "tls.key"))
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])

    def test_proxy_rejects_inline_credentials_and_foreign_trust(self):
        values = self.proxy_values()
        bad_fence = deepcopy(values)
        bad_fence["proxy"]["fence"]["materialFiles"] = {"tls.key": "inline-private-key"}
        self.render(bad_fence, release="iori", expected="OpenBao proxy.fence rejects inline materialFiles")
        bad_registry = deepcopy(values)
        bad_registry["registryOwner"]["materialFiles"] = {"tls.key": "inline-private-key"}
        self.render(bad_registry, release="iori", expected="OpenBao registry listener requires")
        self.server.documents[TRUST]["data"]["registry-client.ca.crt"] = "invalid public certificate"
        self.render(values, release="iori", expected="requires public issuer certificates in bao-certificates-trust/registry-client.ca.crt")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProxyTests(name) for name in loader.getTestCaseNames(BaoProxyTests)
                              if name in BaoProxyTests.__dict__)


if __name__ == "__main__":
    unittest.main()
