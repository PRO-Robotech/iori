#!/usr/bin/env python3
"""Verify that API and migration use separate PostgreSQL certificate projections."""

from copy import deepcopy
import unittest
from urllib.parse import parse_qs, urlsplit

import proxy as fixture


CLUSTER_PATH = f"/apis/postgresql.cnpg.io/v1/namespaces/{fixture.NAMESPACE}/clusters/iori-postgres"
CERTIFICATES = {
    "serverCASecret": "iori-postgres-ca",
    "serverTLSSecret": "tls-iori-postgres-server",
    "clientCASecret": "iori-postgres-ca",
    "replicationTLSSecret": "tls-iori-postgres-replication",
}


class APIPostgresRenderTests(fixture.ProxyRenderTests):
    def kind_values(self, cert_auth=True):
        values, _, _, _ = self.install_wal_fixture()
        values["registryOwner"]["enabled"] = False
        values["api"] = {
            "enabled": True, "image": fixture.IMAGE, "sourceRevision": fixture.REVISION,
            "migrationSecret": "iori-db-migration-connection", "migrationCASecret": "iori-postgres-ca",
            "database": {"kindGenesis": True, "connectionSecret": "iori-db-runtime-connection",
                         "caSecret": "iori-postgres-ca"},
        }
        if cert_auth:
            spec = self.server.documents[CLUSTER_PATH]["spec"]
            spec["certificates"] = deepcopy(CERTIFICATES)
            spec["bootstrap"]["initdb"]["secret"] = {"name": "iori-cnpg-owner"}
            role = next(role for role in spec["managed"]["roles"] if role["name"] == "iori_api")
            role.pop("passwordSecret")
            role["disablePassword"] = True
        return values

    def test_api_and_migration_get_only_their_own_client_keys_and_public_dsn(self):
        docs = self.render(self.kind_values(), release="iori")
        connections = docs["ConfigMap", "iori-api-postgres-connections"]
        self.assertTrue(connections["immutable"])
        self.assertEqual(set(connections["data"]), {"runtime.dsn", "dsn"})
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        migration = next(container for container in pod["initContainers"] if container["name"] == "iori-migrate")
        main, = pod["containers"]
        self.assertEqual(main["name"], "iori-api")
        self.assertEqual(migration["restartPolicy"], "Always")
        self.assertEqual(migration["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt", "--sidecar",
        ])
        self.assertEqual(main["args"], ["--config", "/var/run/iori/api/config.json", "--kubernetes"])
        self.assertEqual(pod["initContainers"][0]["name"], "wait-database-clients")
        self.assertFalse({kind for kind, _ in docs} & {"Job", "Pod"})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        for container, volume_name, mount, user, dsn, ca, identity in (
            (main, "material", "/var/run/iori/api", "iori_api", "runtime.dsn", "pg-ca.crt", "api"),
            (migration, "migration-material", "/var/run/iori/migrate", "iori_migrate", "dsn", "ca.crt", "migrate"),
        ):
            with self.subTest(container=container["name"]):
                volumes_for_container = {item["name"]: item for item in container["volumeMounts"]}
                self.assertEqual(volumes_for_container[volume_name], {
                    "name": volume_name, "mountPath": mount, "readOnly": True,
                })
                other_volume = "migration-material" if volume_name == "material" else "material"
                self.assertNotIn(other_volume, volumes_for_container)
                projected = volumes[volume_name]["projected"]
                self.assertEqual(projected["defaultMode"], 0o440)
                postgres_sources = [
                    source for source in projected["sources"]
                    if source.get("secret", {}).get("name") != "iori-api-material"
                ]
                self.assertEqual(postgres_sources, [
                    {"configMap": {"name": "iori-api-postgres-connections", "items": [{"key": dsn, "path": dsn}]}},
                    {"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": ca}]}},
                    {"secret": {"name": f"tls-iori-postgres-{identity}", "items": [
                        {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"},
                    ]}},
                ])
                connection = urlsplit(connections["data"][dsn])
                self.assertEqual(connection.username, user)
                self.assertIsNone(connection.password)
                self.assertEqual(connection.hostname, "iori-postgres-rw.prt-iori.svc")
                self.assertEqual(connection.port, 5432)
                self.assertEqual(connection.path, "/iori")
                self.assertEqual(parse_qs(connection.query), {
                    "sslmode": ["verify-full"], "sslcert": [f"{mount}/postgres-client.crt"],
                    "sslkey": [f"{mount}/postgres-client.key"],
                })

    def test_kind_api_requires_recognized_live_cluster_authentication(self):
        values = self.kind_values()
        cluster = self.server.documents[CLUSTER_PATH]
        cluster["spec"]["certificates"]["serverCASecret"] = "foreign-ca"
        self.render(values, release="iori", expected="the exact Kind PostgreSQL certificate profile")
        cluster["spec"]["certificates"]["serverCASecret"] = "iori-postgres-ca"
        role = next(role for role in cluster["spec"]["managed"]["roles"] if role["name"] == "iori_api")
        role["disablePassword"] = False
        self.render(values, release="iori", expected="must authenticate iori_api by certificate")
        role["disablePassword"] = True
        for invalid_owner in ("unknown", "iori-db-migrate-login"):
            with self.subTest(owner=invalid_owner):
                cluster["spec"]["bootstrap"]["initdb"]["secret"]["name"] = invalid_owner
                self.render(values, release="iori",
                            expected="cannot determine authentication for the installed Kind PostgreSQL Cluster")
        del self.server.documents[CLUSTER_PATH]
        self.render(values, release="iori", expected="the CNPG cluster")

    def test_certificate_sources_reject_inline_replacements_and_shared_keys(self):
        values = self.kind_values()
        values["api"]["materialFiles"] = {"config.json": '{"version":1}', "postgres-client.key": "test-placeholder"}
        self.render(values, release="iori", expected='API materials must omit "postgres-client.key"')
        del values["api"]["materialFiles"]
        values["api"]["materialSecret"] = "tls-iori-postgres-migrate"
        self.render(values, release="iori", expected="api.materialSecret must be separate from the Kind PostgreSQL certificate materials")

    def test_previous_kind_profile_keeps_its_explicit_connection_projections(self):
        docs = self.render(self.kind_values(cert_auth=False), release="iori")
        self.assertNotIn(("ConfigMap", "iori-api-postgres-connections"), docs)
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        for volume_name, login_name in (
            ("material", "iori-db-runtime-connection"), ("migration-material", "iori-db-migration-connection"),
        ):
            with self.subTest(volume=volume_name):
                sources = volumes[volume_name]["projected"]["sources"]
                projections = {source["secret"]["name"] for source in sources}
                self.assertIn(login_name, projections)
                self.assertFalse(projections & {"tls-iori-postgres-api", "tls-iori-postgres-migrate"})


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(APIPostgresRenderTests(name) for name in loader.getTestCaseNames(APIPostgresRenderTests)
                              if name in APIPostgresRenderTests.__dict__)


if __name__ == "__main__":
    unittest.main()
