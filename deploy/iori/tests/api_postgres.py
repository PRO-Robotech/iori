#!/usr/bin/env python3
"""Verify that API and migration use separate PostgreSQL certificate projections."""

import unittest
from urllib.parse import parse_qs, urlsplit

import proxy as fixture
from cold_install_values import install_api_runtime_fixture, install_openbao_ca, runtime_values


CLUSTER_PATH = f"/apis/postgresql.cnpg.io/v1/namespaces/{fixture.NAMESPACE}/clusters/iori-postgres"


class APIPostgresRenderTests(fixture.ProxyRenderTests):
    def kind_values(self, workload_contracts=False, combined=False):
        install_openbao_ca(self)
        if not combined:
            return install_api_runtime_fixture(self)
        from bao_materials import install_bao_adapter_materials
        values, _, _, _ = self.install_wal_fixture(workload_contracts=workload_contracts)
        values["registryOwner"]["enabled"] = False
        values["api"] = runtime_values()["api"]
        install_bao_adapter_materials(self, values)
        return values

    def test_api_and_migration_get_only_their_own_client_keys_and_public_dsn(self):
        docs = self.render(self.kind_values(combined=True), release="iori")
        connections = docs["ConfigMap", "iori-api-postgres-connections"]
        self.assertTrue(connections["immutable"])
        self.assertEqual(set(connections["data"]), {"runtime.dsn", "dsn"})
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        migration = next(container for container in pod["initContainers"] if container["name"] == "iori-migrate")
        main, = pod["containers"]
        self.assertEqual(main["name"], "iori-api")
        self.assertNotIn("restartPolicy", migration)
        self.assertTrue({"startupProbe", "readinessProbe", "ports"}.isdisjoint(migration))
        self.assertEqual(migration["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt",
        ])
        self.assertEqual(migration["volumeMounts"], [
            {"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True},
        ])
        self.assertEqual(main["args"], ["--config", "/var/run/iori/api/config.json", "--kubernetes"])
        self.assertEqual([container["name"] for container in pod["initContainers"]],
                         ["openbao-agent", "iori-migrate"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "Pod", "Secret"})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        for container, volume_name, mount, user, dsn, ca, certificate in (
            (main, "material", "/var/run/iori/api", "iori_api", "runtime.dsn", "pg-ca.crt",
             "tls-iori-api-to-postgres-client"),
            (migration, "migration-material", "/var/run/iori/migrate", "iori_migrate", "dsn", "ca.crt",
             "tls-iori-migrator-to-postgres-client"),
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
                    if source.get("configMap", {}).get("name") == "iori-api-postgres-connections"
                    or source.get("secret", {}).get("name") in {
                        "iori-postgres-ca", "tls-iori-api-to-postgres-client", "tls-iori-migrator-to-postgres-client",
                    }
                ]
                self.assertEqual(postgres_sources, [
                    {"configMap": {"name": "iori-api-postgres-connections", "items": [{"key": dsn, "path": dsn}]}},
                    {"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": ca}]}},
                    {"secret": {"name": certificate, "items": [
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
                            expected="cannot determine certificate authentication for the installed Kind PostgreSQL Cluster")
        del self.server.documents[CLUSTER_PATH]
        self.render(values, release="iori", expected="install the Kind database and publish WAL genesis")

    def test_certificate_sources_reject_inline_replacements_and_shared_keys(self):
        values = self.kind_values()
        values["api"]["materialFiles"] = {"config.json": '{"version":1}', "postgres-client.key": "test-placeholder"}
        self.render(values, release="iori", expected='API materials must omit "postgres-client.key"')
        del values["api"]["materialFiles"]["postgres-client.key"]
        for field, certificate in (("materialSecret", "tls-iori-migrator-to-postgres-client"),
                                   ("migrationSecret", "tls-iori-api-to-postgres-client"),
                                   ("migrationCASecret", "ioriforeign-ca")):
            with self.subTest(field=field):
                values["api"][field] = certificate
                self.render(values, release="iori", expected="does not accept legacy API or PostgreSQL Secret settings")
                del values["api"][field]
        for field in ("connectionSecret", "caSecret"):
            with self.subTest(field=field):
                values["api"]["database"][field] = "legacy-postgres"
                self.render(values, release="iori", expected="does not accept legacy API or PostgreSQL Secret settings")
                del values["api"]["database"][field]

    def test_kind_api_rejects_previous_password_profile(self):
        values = self.kind_values()
        spec = self.server.documents[CLUSTER_PATH]["spec"]
        spec["certificates"]["serverTLSSecret"] = "iori-postgres-server"
        spec["certificates"]["replicationTLSSecret"] = "iori-postgres-replication"
        spec["bootstrap"]["initdb"]["secret"] = {"name": "iori-db-migrate-login"}
        self.render(values, release="iori",
                    expected="cannot determine certificate authentication for the installed Kind PostgreSQL Cluster")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(APIPostgresRenderTests(name) for name in loader.getTestCaseNames(APIPostgresRenderTests)
                              if name in APIPostgresRenderTests.__dict__)


if __name__ == "__main__":
    unittest.main()
