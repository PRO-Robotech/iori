#!/usr/bin/env python3
"""Render the Kind CloudNativePG release with its complete public SQL bootstrap."""

from copy import deepcopy
from hashlib import sha256
import json
import re
import subprocess
import unittest

import yaml

import proxy as fixture
from cold_install_values import install_openbao_ca


PREREQUISITES = fixture.CHART.parent / "kind-mvp/prerequisites"
PROFILE = PREREQUISITES / "iori-postgres.yaml"
SQL = fixture.CHART.parent / "postgresql"
CONTRACTS = (
    ("walObservationSQL", "wal-observation-functions.sql", "iori-wal-observation-sql", "observation.sql"),
    ("walGenesisSQL", "wal-genesis.sql", "iori-wal-genesis-intake", "genesis.sql"),
    ("vaultRouteAttemptSQL", "20261207010000_vault_route_attempts.sql", "iori-vault-route-ledger-init", "attempts.sql"),
    ("vaultProjectionJournalSQL", "20261207030000_vault_projection_journal.sql",
     "iori-vault-projection-ledger-init", "journal.sql"),
    ("workloadFenceSQL", "20261205082600_workload_fence.sql", "iori-workload-fence-init", "contract.sql"),
    ("workloadPlansSQL", "20261205075400_workload_plans.sql", "iori-workload-plan-init", "contract.sql"),
    ("workloadReadbackSQL", "20261204090000_workload_readback.sql", "iori-workload-readback-init", "contract.sql"),
)
CERTIFICATES = {
    "serverCASecret": "iori-postgres-ca",
    "serverTLSSecret": "tls-iori-postgres-server",
    "clientCASecret": "iori-postgres-ca",
    "replicationTLSSecret": "tls-iori-postgres-replication-client",
}
RELEASE = "iori-postgres"
WAL = {"profile": "kind-single-node", "ownerWorkload": "iori-proxy"}
D5_PIN_ROLES = (
    "d5-lease-server", "d5-signer-wal",
    "iori-proxy-to-database-metadata-client", "iori-controller-database-provider-server",
    "iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client", "iori-proxy-server",
)
PUBLIC_PEM = "-----BEGIN CERTIFICATE-----\nZHVtbXk=\n-----END CERTIFICATE-----\n"

ORDER_LOGINS = fixture.POSTGRES_ORDER_LOGINS


class RequestLog(dict):
    def __init__(self, documents):
        super().__init__(documents)
        self.requests = []

    def get(self, path):
        self.requests.append(path)
        return super().get(path)


class CNPGMutualTLS(fixture.ProxyRenderTests):
    def setUp(self):
        super().setUp()
        self.server.documents["/apis/postgresql.cnpg.io/v1"]["resources"].extend(
            fixture.discovery("postgresql.cnpg.io/v1", [("databaseroles", "DatabaseRole", True)])["resources"])
        batch_version = {"groupVersion": "batch/v1", "version": "v1"}
        self.server.documents["/apis"]["groups"].append(
            {"name": "batch", "preferredVersion": batch_version, "versions": [batch_version]})
        self.server.documents["/apis/batch/v1"] = fixture.discovery("batch/v1", [("jobs", "Job", True)])

    def install_closed_wal_admission(self):
        records = self.render({"walAdmission": {**WAL, "enabled": True}, "postgresql": {"enabled": False}},
                              server=False, release="iori-wal-record")
        records["WALAdmission", "iori-mvp"]["metadata"].update(uid=fixture.UID, generation=1, resourceVersion="11")
        for (kind, _), resource in records.items():
            self.add_installed_resource(kind, resource, "iori-wal-record")

    def render_database(self, *extra_args, expected=None, contracts=CONTRACTS):
        command = [
            "helm", "template", RELEASE, str(fixture.CHART), "-n", fixture.NAMESPACE,
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation", "--skip-crds",
            "-f", str(PROFILE), "--set", "postgresql.vaultWorkloadGuardCredentials=true",
            "--set-string", "walAdmission.ownerWorkload=iori-proxy",
        ]
        for field, filename, _, _ in contracts:
            command.extend(("--set-file", f"postgresql.{field}={SQL / filename}"))
        proc = subprocess.run(command + list(extra_args), text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(expected, proc.stderr)
            return {}
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [resource for resource in yaml.safe_load_all(proc.stdout) if resource]
        result = {(resource["kind"], resource["metadata"]["name"]): resource for resource in docs}
        self.assertEqual(len(result), len(docs), "duplicate rendered object")
        return result

    def test_kind_install_uses_certificate_only_clients_and_external_cnpg_material(self):
        self.install_closed_wal_admission()
        self.server.documents = RequestLog(self.server.documents)
        docs = self.render_database()
        resources = [name for kind, name in docs if kind == "Secret"]
        self.assertEqual(resources, [])
        self.assertFalse([path for path in self.server.documents.requests if "/secrets" in path])
        cluster = docs["Cluster", RELEASE]
        spec = cluster["spec"]
        self.assertEqual(spec["certificates"], CERTIFICATES)
        self.assertFalse(spec["enableSuperuserAccess"])
        self.assertEqual(spec["bootstrap"]["initdb"]["secret"], {"name": "iori-cnpg-owner"})

        inventory_path = PREREQUISITES / "helm/bao-certificates/files/inventory.yaml"
        inventory = yaml.safe_load(inventory_path.read_text())[fixture.NAMESPACE]["certificates"]
        unified_only = {
            "iori-postgres-db-order-lease-manager": "iori_db_order_lease_manager",
            "iori-postgres-db-order-qualification": "iori_database_qualification",
            "iori-postgres-db-order-qualification-directory": "iori_database_qualification_directory",
            "iori-postgres-db-order-proxy-qualification": "iori_database_qualification_proxy",
            "iori-postgres-db-order-proxy-qualification-directory": "iori_database_qualification_proxy_directory",
        }
        self.assertEqual({role: (cert["authority"], cert["usage"], cert["commonName"])
                          for role, cert in inventory.items() if role in unified_only},
                         {role: (RELEASE, "client auth", subject) for role, subject in unified_only.items()})
        postgres_clients = {item["commonName"] for role, item in inventory.items()
                            if item["authority"] == RELEASE and item["usage"] == "client auth" and role not in unified_only}
        managed = {role["name"]: role for role in spec["managed"]["roles"]}
        component_subjects = {subject for subject, _ in fixture.POSTGRES_COMPONENT_LOGINS.values()}
        component_logins = {user for _, users in fixture.POSTGRES_COMPONENT_LOGINS.values() for user in users}
        # The journal uses the API peer via the exact iori_projection_api
        # map below. The ACL controller has no PostgreSQL certificate.
        component_logins.add("iori_vault_projection_reconcile")
        self.assertIn("iori_api", postgres_clients)
        self.assertNotIn("iori_vault_projection_reconcile", postgres_clients)
        separate_subjects = {"iori-postgres-replication", "iori_migrate", "iori_vault_projection_proof"} | ORDER_LOGINS
        self.assertTrue(component_logins <= managed.keys())
        self.assertEqual(postgres_clients, (managed.keys() - component_logins) | component_subjects | separate_subjects)
        for role in managed.values():
            self.assertIs(role["login"], True)
            self.assertIs(role["disablePassword"], True)
            self.assertNotIn("passwordSecret", role)

        postgres = spec["postgresql"]
        self.assertEqual(postgres["synchronous"], yaml.safe_load(PROFILE.read_text())["postgresql"]["synchronous"])
        self.assertEqual(spec["instances"], 2)
        self.assert_postgres_certificate_access(spec, ORDER_LOGINS)
        self.assertEqual(postgres["parameters"], {"log_connections": "authentication,authorization", "wal_level": "replica"})

    def test_kind_install_keeps_every_public_bootstrap_contract_and_wal_fence(self):
        self.install_closed_wal_admission()
        docs = self.render_database()
        cluster = docs["Cluster", RELEASE]
        init = cluster["spec"]["bootstrap"]["initdb"]
        self.assertEqual((init["database"], init["owner"], init["dataChecksums"]), ("iori", "iori_migrate", True))
        self.assertIn("GRANT iori_owner, iori_resolver TO iori_migrate", init["postInitApplicationSQL"])
        self.assertIn("REVOKE CONNECT, TEMPORARY ON DATABASE iori FROM PUBLIC", init["postInitApplicationSQL"])
        refs = init["postInitApplicationSQLRefs"]["configMapRefs"]
        self.assertEqual({(ref["name"], ref["key"]) for ref in refs},
                         {("iori-db-order-bootstrap", "application.sql")} | {(name, key) for _, _, name, key in CONTRACTS})
        for _, filename, name, key in CONTRACTS:
            with self.subTest(contract=filename):
                resource = docs["ConfigMap", name]
                self.assertTrue(resource["immutable"])
                source = (SQL / filename).read_text()
                if name == "iori-wal-observation-sql":
                    self.assertEqual(source.strip(), resource["data"][key].strip())
                else:
                    body = re.sub(r"(?m)^(BEGIN|COMMIT);[ \t]*\r?$", "", source).strip()
                    self.assertIn(body, resource["data"][key])

        fence = docs["NetworkPolicy", "iori-wal-genesis-fence"]
        intake = docs["ConfigMap", "iori-wal-genesis-intake"]
        self.assertIn(fixture.UID, intake["data"]["intake.json"])
        self.assertEqual(fence["metadata"]["annotations"]["iori.pro-robotech.io/wal-genesis-intake"],
                         cluster["metadata"]["annotations"]["iori.pro-robotech.io/wal-genesis-intake"])
        selectors = fence["spec"]["ingress"][0]["from"]
        self.assertEqual(selectors, [
            {"podSelector": {"matchLabels": {"cnpg.io/cluster": RELEASE}}},
            {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-proxy",
                                            "app.kubernetes.io/instance": "iori-proxy"}}},
        ])

    def test_certificate_profile_rejects_password_bootstrap_or_missing_wal_admission(self):
        self.render_database(expected="install the closed Kind WALAdmission before the genesis database")
        self.install_closed_wal_admission()
        self.render_database("--set", "postgresql.bootstrapCredentials=true",
                             expected="postgresql.bootstrapCredentials is unsupported")
        self.render_database("--set", "postgresql.bootstrapCredentials=false",
                             expected="postgresql.bootstrapCredentials is unsupported")
        self.render_database("--set", "postgresql.runtimePasswordSecret=old-login",
                             expected="postgresql.runtimePasswordSecret is unsupported")
        self.render_database("--set", "postgresql.certificateAuthentication=false",
                             expected="enabling postgresql requires postgresql.certificateAuthentication=true")
        self.render_database("--set-string", "postgresql.certificateAuthentication=true",
                             expected="postgresql.certificateAuthentication must be a boolean")
        self.render_database("--is-upgrade", "--set", "postgresql.vaultWorkloadGuardCredentials=false",
                             expected="WAL genesis requires a fresh Kind database install", contracts=CONTRACTS[:2])


    def install_kind_database(self):
        self.install_closed_wal_admission()
        resources = self.render_database()
        cluster = resources["Cluster", RELEASE]
        cluster["metadata"]["uid"] = "20000000-1234-4234-8234-000000000000"
        cluster["status"] = {"readyInstances": 2, "currentPrimary": f"{RELEASE}-1", "targetPrimary": f"{RELEASE}-1"}
        for kind, name in (("Cluster", RELEASE), ("ConfigMap", "iori-db-order-bootstrap"),
                           ("ConfigMap", "iori-wal-genesis-intake"), ("ConfigMap", "iori-wal-postgres-connections")):
            self.add_installed_resource(kind, resources[kind, name], RELEASE)
        return resources

    def test_wal_uses_public_dsns_and_confines_genesis_identity_to_controller(self):
        resources = self.install_kind_database()
        self.install_wal_placement(resources["Cluster", RELEASE])
        self.install_wal_trust()
        release = self.render({
            "proxy": {"enabled": True, "image": fixture.IMAGE},
            "postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False},
            "walOwner": {
                "enabled": True, "image": fixture.IMAGE, "sourceRevision": fixture.REVISION,
                "callerUri": "spiffe://fixture.test/api/wal", "kubernetes": {"apiServerIP": "10.96.0.1"},
            },
        })
        pod = release["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertFalse(pod.get("initContainers"))
        self.assert_local_wal_containers(pod, "iori-proxy", fixture.IMAGE)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        listener_sources = volumes["postgres-wal"]["projected"]["sources"]
        self.assertEqual(set(self.projected_files(listener_sources)), {"config.json", "client-ca.crt", "tls.crt", "tls.key"})
        self.assertFalse(any("serviceAccountToken" in source for source in listener_sources))
        connections = resources["ConfigMap", "iori-wal-postgres-connections"]
        self.assertTrue(connections["immutable"])
        for volume_name, phase, mount in (("wal-observer", "runtime", "wal-owner"),
                                          ("genesis-material", "genesis", "wal-genesis")):
            with self.subTest(phase=phase):
                sources = volumes[volume_name]["projected"]["sources"]
                secrets = {source["secret"]["name"]: source["secret"].get("items")
                           for source in sources if "secret" in source}
                self.assertNotIn("tls-iori-proxy-server", secrets)
                self.assertEqual(secrets["tls-iori-postgres-server"], [{"key": "tls.crt", "path": "postgres-server.crt"}])
                self.assertEqual(secrets["tls-iori-postgres-replication-client"], [
                    {"key": "tls.crt", "path": "postgres-replication.crt"},
                ])
                self.assertEqual(secrets["tls-iori-wal-observer-to-postgres-client"], [
                    {"key": "tls.crt", "path": "observer.crt"}, {"key": "tls.key", "path": "observer.key"},
                ])
                self.assertEqual("tls-iori-wal-genesis-to-postgres-client" in secrets, phase == "genesis")
                self.assertFalse(set(secrets) & {"iori-db-wal-connection", "iori-db-wal-genesis-connection"})
                uri_projection = next(source["configMap"] for source in sources
                                      if source.get("configMap", {}).get("name") == "iori-wal-postgres-connections")
                role_suffixes = {"primary": ("rw", "observer"), "standby": ("ro", "observer")}
                if phase == "genesis":
                    role_suffixes["consumer"] = ("rw", "genesis_consumer")
                self.assertEqual(uri_projection["items"], [{"key": f"{phase}-{name}.dsn", "path": f"{name}.dsn"}
                                                            for name in role_suffixes])
                for name, (service, role) in role_suffixes.items():
                    leaf = "consumer" if name == "consumer" else "observer"
                    identity = f"/var/run/iori/{mount}/{leaf}"
                    self.assertEqual(connections["data"][f"{phase}-{name}.dsn"],
                                     f"postgresql://iori_wal_{role}@{RELEASE}-{service}.{fixture.NAMESPACE}.svc:5432/iori"
                                     f"?sslmode=verify-full&sslcert={identity}.crt&sslkey={identity}.key")

    def install_d5_certificate_profile(self):
        install_openbao_ca(self)
        pins = {f"{role}.spki.sha256": sha256(role.encode()).hexdigest() for role in D5_PIN_ROLES}
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "iori-d5-certificates-public", "namespace": fixture.NAMESPACE, "uid": fixture.UID},
            "data": pins,
        }, "bao-certificates")
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "bao-certificates-trust", "namespace": fixture.NAMESPACE, "uid": fixture.UID},
            "data": {f"{authority}.ca.crt": PUBLIC_PEM for authority in (
                "backend-servers", "proxy-client",
            )},
        }, "bao-certificates")
        return pins

    def test_wal_workload_plan_has_its_own_ingress_and_identity(self):
        name = "iori-wal-owner"
        owner = "iori-workload-plan-owner"
        fixture_values, _, _, _ = self.install_wal_fixture(owner=name)
        values = {key: fixture_values[key] for key in ("walOwner", "walAdmission", "postgresql")}
        peer = {"podSelector": {"matchLabels": {"app.kubernetes.io/name": owner,
                                                "app.kubernetes.io/instance": owner}}}

        def ingress(docs):
            rule, = docs["NetworkPolicy", name]["spec"]["ingress"]
            self.assertEqual(rule["ports"], [{"protocol": "TCP", "port": 8443}])
            return rule["from"]

        self.assertNotIn(peer, ingress(self.render(values, release=name)))
        identity = {"uri": f"spiffe://iori-kind.local/ns/{fixture.NAMESPACE}/sa/{owner}",
                    "spkiSha256": sha256(owner.encode()).hexdigest()}
        callers = {"workloadPlan": identity}
        values["walOwner"]["allowedCallers"] = callers
        docs = self.render(values, release=name)
        config = next(doc for (kind, resource), doc in docs.items()
                      if kind == "ConfigMap" and resource.startswith(name + "-config-"))
        self.assertEqual(json.loads(config["data"]["config.json"])["allowedCallers"], callers)
        self.assertEqual(ingress(docs).count(peer), 1)
        for field, invalid in (("uri", identity["uri"].replace(owner, "iori-api")),
                               ("uri", identity["uri"].replace(fixture.NAMESPACE, "prt-another")),
                               ("spkiSha256", "0" * 64), ("spkiSha256", "bad-pin")):
            with self.subTest(field=field, invalid=invalid):
                changed = deepcopy(values)
                changed["walOwner"]["allowedCallers"]["workloadPlan"][field] = invalid
                self.render(changed, release=name, expected="walOwner.allowedCallers.workloadPlan requires its exact")

    def test_wal_accepts_only_published_d5_pins(self):
        name = "iori-wal-owner"
        fixture_values, _, _, _ = self.install_wal_fixture(owner=name)
        values = {key: fixture_values[key] for key in ("walOwner", "walAdmission", "postgresql")}
        pins = self.install_d5_certificate_profile()
        callers = {"leaseSigner": {
            "uri": f"spiffe://iori-kind.local/ns/{fixture.NAMESPACE}/sa/iori-openbao-binding-lease",
            "spkiSha256": pins["d5-signer-wal.spki.sha256"],
        }}
        values["walOwner"]["allowedCallers"] = callers
        docs = self.render(values, release=name)
        config = next(doc for (kind, resource), doc in docs.items()
                      if kind == "ConfigMap" and resource.startswith(name + "-config-"))
        self.assertEqual(json.loads(config["data"]["config.json"])["allowedCallers"], callers)
        pod = docs["Deployment", name]["spec"]["template"]["spec"]
        material = next(volume for volume in pod["volumes"] if volume["name"] == "material")
        files = self.projected_files(material["projected"]["sources"])
        self.assert_tls_aliases(files, "tls-iori-proxy-server", "tls")
        self.assertEqual(files["client-ca.crt"], ("configMap", "trust-proxy-client", "ca.crt"))
        for field, wrong_value in (("spkiSha256", "f" * 64),
                                   ("uri", callers["leaseSigner"]["uri"].replace("iori-kind.local", "fixture.test"))):
            with self.subTest(field=field):
                changed = deepcopy(values)
                changed["walOwner"]["allowedCallers"]["leaseSigner"][field] = wrong_value
                self.render(changed, release=name,
                            expected="WAL pin or SPIFFE URI differs from the installed D5 client for leaseSigner")
        retired = "d5-lease-client.spki.sha256"
        pins[retired] = sha256(retired.encode()).hexdigest()
        self.render(values, release=name, expected="unexpected number of certificate pins")
        del pins[retired]
        for role in ("leaseManager", "databaseReader"):
            with self.subTest(role=role):
                changed = deepcopy(values)
                changed["walOwner"]["allowedCallers"][role] = callers["leaseSigner"]
                self.render(changed, release=name, expected="walOwner.allowedCallers has an unsupported caller role")

    def test_separate_database_order_installation_is_retired(self):
        common = {"postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False}}
        reason = "the separate database order installation is retired; use databaseOrder.nativeRuntime"
        self.render({**common, "databaseOrder": {"enabled": True}}, release="iori-db-order", expected=reason)
        for field in ("scope", "schemaSQL", "effectsSQL", "qualificationSQL", "leaseSQL", "leaseManagerEnabled"):
            with self.subTest(field=field):
                self.render({**common, "databaseOrder": {field: "legacy-config"}}, release="iori-db-order",
                            expected=f"databaseOrder.{field} belongs to the retired separate installation")
        self.render({**common, "openBaoBindingLease": {"enabled": True, "databaseOrderReleaseName": "iori-db-order"}},
                    release="iori-api", expected="the standalone OpenBao lease signer is retired; use the unified Kind")

    def test_database_reference_profile_is_retired(self):
        common = {"postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False}}
        disabled = self.render({**common, "databaseReference": {"enabled": False}}, release="iori-api")
        self.assertFalse([name for _, name in disabled if name.startswith("iori-database-reference-owner")])
        for legacy in ({"enabled": True}, {"enabled": "true"}, {"materialFiles": {"tls.key": "forbidden sample"}}):
            with self.subTest(legacy=legacy):
                self.render({**common, "databaseReference": legacy}, release="iori-api",
                            expected="databaseReference is retired; use databaseOrder.nativeRuntime")

    def test_lease_signer_rejects_inline_material(self):
        common = {"postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False}}
        self.render({**common, "openBaoBindingLease": {"materialFiles": {"tls.key": "forbidden sample"}}},
                    release="iori-api", expected="openBaoBindingLease.materialFiles rejects inline material")
        self.render({**common, "openBaoBindingLease": {"enabled": True, "signingSeedBase64": "obsolete"}},
                    release="iori-api", expected="signingSeedBase64 is retired")

    def test_binding_enrollment_is_retired(self):
        common = {"postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False}}
        for action in ("activate", "drain", "retire"):
            with self.subTest(action=action):
                self.render({**common, "openBaoBindingEnrollment": {"action": action}},
                            release=f"iori-binding-{action}", expected="openBaoBindingEnrollment is retired")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(CNPGMutualTLS(name) for name in loader.getTestCaseNames(CNPGMutualTLS)
                              if name in CNPGMutualTLS.__dict__)


if __name__ == "__main__":
    unittest.main()
