#!/usr/bin/env python3
"""Render the native proxy with cert-manager TLS and public adapter configuration."""

from copy import deepcopy
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from bao_materials import BaoMaterialTests, TRUST
from bao_oauth import BaoOAuthTests
from proxy import PROXY_POSTGRES_CERTIFICATE, PROXY_SERVER_URI, provider_values


FENCE_MOUNT = "/var/run/iori/workload-fence-readback"


class BaoProxyTests(BaoMaterialTests, BaoOAuthTests):
    def proxy_values(self):
        values = self.public_profile(workload_contracts=True)
        values["registryOwner"]["enabled"] = True
        self.enable_fence_profile(values)
        return values

    def assert_material(self, docs, volume):
        sources = volume["projected"]["sources"]
        config_ref = sources[0]["configMap"]
        material = docs["ConfigMap", config_ref["name"]]
        self.assertTrue(material["immutable"])
        self.assertEqual({item["path"] for item in config_ref["items"]}, set(material["data"]))
        return material["data"], sources

    def test_proxy_shares_server_identity_across_listeners(self):
        values = self.proxy_values()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([(kind, name) for kind, name in docs if kind == "Secret"])
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-proxy")
        volumes = {vol["name"]: vol for vol in pod["volumes"]}
        registry, sources = self.assert_material(docs, volumes["registry"])
        self.assertEqual(set(registry), {"config.json", "zot-ca.crt"})
        registry_files = self.projected_files(sources)
        self.assert_tls_aliases(registry_files, "tls-iori-proxy-server", "tls")
        self.assertEqual(registry_files["client-ca.crt"], ("configMap", "trust-proxy-client", "ca.crt"))
        zot = json.loads(registry["config.json"])["upstream"]
        self.assertEqual(zot["bearerTokenFile"], "/var/run/iori/registry-owner/zot-registry-token")

        fence, sources = self.assert_material(docs, volumes["kubernetes"])
        fence_files = self.projected_files(sources)
        self.assert_tls_aliases(fence_files, "tls-iori-proxy-server", "tls")
        self.assert_tls_aliases(fence_files, "tls-iori-proxy-internal-client", "wal-client")
        self.assert_tls_aliases(fence_files, PROXY_POSTGRES_CERTIFICATE, "postgres-client")
        fence_config = json.loads(fence["config.json"])["fence"]
        self.assertEqual(fence_config["wal"]["owner"]["peerUri"], PROXY_SERVER_URI)
        self.assertEqual(fence_files["postgres-ca.crt"], ("configMap", "trust-iori-postgres-anchor", "ca.crt"))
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
        wal_files = self.projected_files(sources)
        self.assert_tls_aliases(wal_files, "tls-iori-proxy-server", "tls")
        self.assert_local_wal_containers(pod, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        observer_files = self.projected_files(volumes["wal-observer"]["projected"]["sources"])
        self.assertEqual(observer_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "runtime-primary.dsn"))
        self.assertNotIn("primary.dsn", wal_files)
        self.assertNotIn("tls.key", observer_files)
        self.assertEqual(json.loads(wal["config.json"])["listen"]["address"], ":10443")
        genesis_files = self.projected_files(volumes["genesis-material"]["projected"]["sources"])
        self.assertEqual(genesis_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "genesis-primary.dsn"))
        self.assertEqual(genesis_files["consumer.key"], ("secret", "tls-iori-wal-genesis-to-postgres-client", "tls.key"))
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
        files = self.projected_files(sources)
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
        self.assert_tls_aliases(files, "tls-iori-proxy-server", "tls")
        self.assert_tls_aliases(files, "tls-iori-proxy-internal-client", "route-to-proof", "route-to-wal")
        self.assert_tls_aliases(files, "tls-iori-proxy-to-kaname-client", "proxy-to-kaname")
        self.assert_tls_aliases(files, PROXY_POSTGRES_CERTIFICATE, "postgres-client")
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])

    def test_proxy_rejects_inline_credentials_and_foreign_trust(self):
        values = self.proxy_values()
        bad_fence = deepcopy(values)
        bad_fence["proxy"]["fence"]["materialFiles"] = {"tls.key": "inline-private-key"}
        self.render(bad_fence, release="iori", expected="OpenBao proxy.fence rejects inline materialFiles")
        bad_registry = deepcopy(values)
        bad_registry["registryOwner"]["materialFiles"] = {"tls.key": "inline-private-key"}
        self.render(bad_registry, release="iori", expected="OpenBao registry listener requires")
        self.server.documents[TRUST]["data"]["proxy-client.ca.crt"] = "invalid public certificate"
        self.render(values, release="iori", expected="requires public issuer certificates in bao-certificates-trust/proxy-client.ca.crt")

    def test_openbao_release_rejects_static_route_reference_material(self):
        values = self.proxy_values()
        values["routeReference"] = provider_values()["routeReference"]
        self.render(values, release="iori", expected="static routeReference requires a separate release")

    def test_wal_rejects_foreign_or_obsolete_proxy_identities(self):
        values = self.install_vault_fixture()
        for field, replacement, expected in (
            ("uri", "spiffe://iori-kind.local/ns/prt-iori/sa/iori-vault-route",
             "walOwner.allowedCallers.proxy requires its exact namespace SPIFFE URI"),
            ("spkiSha256", "f" * 64, "WAL pin differs from the installed client for proxy"),
        ):
            with self.subTest(field=field, expected=expected):
                bad = deepcopy(values)
                bad["walOwner"]["allowedCallers"]["proxy"][field] = replacement
                self.render(bad, release="iori", expected=expected)

        duplicate = deepcopy(values)
        callers = duplicate["walOwner"]["allowedCallers"]
        callers["assignmentController"] = {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy",
            "spkiSha256": callers["proxy"]["spkiSha256"],
        }
        self.render(duplicate, release="iori", expected="walOwner.allowedCallers requires unique URI and SPKI pins")

        for role in ("vaultRoute", "projectionReconciler"):
            with self.subTest(role=role):
                bad = deepcopy(values)
                bad["walOwner"]["allowedCallers"][role] = values["walOwner"]["allowedCallers"]["proxy"]
                self.render(bad, release="iori", expected="walOwner.allowedCallers has an unsupported caller role")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProxyTests(name) for name in loader.getTestCaseNames(BaoProxyTests)
                              if name in BaoProxyTests.__dict__)


if __name__ == "__main__":
    unittest.main()
