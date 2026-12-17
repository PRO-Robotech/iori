#!/usr/bin/env python3
"""Render the Kind CloudNativePG release with its complete public SQL bootstrap."""

from base64 import b64encode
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
    "d5-reference-api-client", "d5-lease-server", "d5-lease-client",
    "d5-reference-wal", "d5-signer-wal", "d5-manager-wal",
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
        postgres_clients = {item["commonName"] for item in inventory.values()
                            if item["authority"] == RELEASE and item["usage"] == "client auth"}
        managed = {role["name"]: role for role in spec["managed"]["roles"]}
        component_subjects = {subject for subject, _ in fixture.POSTGRES_COMPONENT_LOGINS.values()}
        component_logins = {user for _, users in fixture.POSTGRES_COMPONENT_LOGINS.values() for user in users}
        separate_subjects = {"streaming_replica", "iori_migrate", "iori_vault_projection_proof"} | ORDER_LOGINS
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

    def test_wal_uses_public_dsns_and_confines_genesis_identity_to_init(self):
        resources = self.install_kind_database()
        cluster = resources["Cluster", RELEASE]
        for index in (1, 2):
            pod_name = f"{RELEASE}-{index}"
            self.add_installed_resource("Pod", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {
                    "name": pod_name, "namespace": fixture.NAMESPACE,
                    "uid": f"{index + 2}0000000-1234-4234-8234-000000000000", "labels": {"cnpg.io/cluster": RELEASE},
                    "ownerReferences": [{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "controller": True,
                                         "name": RELEASE, "uid": cluster["metadata"]["uid"]}],
                },
                "spec": {"nodeName": "iori-control-plane"},
                "status": {"phase": "Running", "podIP": f"10.244.0.{index + 1}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, None)
            self.add_installed_resource("PersistentVolumeClaim", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": pod_name, "namespace": fixture.NAMESPACE},
                "spec": {"volumeName": f"pvc-original-{index}"}, "status": {"phase": "Bound"},
            }, None)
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
        self.assertIn("genesis-material", [mount["name"] for mount in pod["initContainers"][0]["volumeMounts"]])
        self.assertNotIn("genesis-material", [mount["name"] for mount in pod["containers"][0]["volumeMounts"]])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        connections = resources["ConfigMap", "iori-wal-postgres-connections"]
        self.assertTrue(connections["immutable"])
        for volume_name, phase, mount in (("postgres-wal", "runtime", "wal-owner"),
                                          ("genesis-material", "genesis", "wal-genesis")):
            with self.subTest(phase=phase):
                sources = volumes[volume_name]["projected"]["sources"]
                secrets = {source["secret"]["name"]: source["secret"].get("items")
                           for source in sources if "secret" in source}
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

    def install_d5_certificate_profile(self, request_id):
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
                "backend-servers", "openbao-server", "kaname-server", "d5-reference-client",
                "d5-lease-client", "d5-binding-client", "proxy-client",
            )},
        }, "bao-certificates")
        scope = ["iori-mvp", "fixture", fixture.UID, "account-fixture", "project-fixture",
                 "iap-0123456789abcdefg", "ien-0123456789abcdefg", fixture.UID, request_id]
        suffix = sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest()[:24]
        roles = {purpose: f"d5-{stage}-{suffix}" for purpose, stage in
                 {"roleRead": "role-read", "policyRead": "policy-read", "issue": "issue"}.items()}
        ready = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
        bao_ca = self.server.documents["/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"]["data"]["ca.crt"]
        for role in ["d5-mount-read", *roles.values()]:
            name = "tls-iori-database-lease-to-openbao-client" if role == "d5-mount-read" else f"tls-{role}"
            issuer = f"bao-{role}"
            self.add_installed_resource("Certificate", {
                "apiVersion": "cert-manager.io/v1", "kind": "Certificate", "status": ready,
                "metadata": {"name": name, "namespace": fixture.NAMESPACE, "uid": fixture.UID, "generation": 1},
                "spec": {"secretName": name, "commonName": role, "usages": ["digital signature", "client auth"],
                         "privateKey": {"algorithm": "ECDSA", "encoding": "PKCS8", "size": 256, "rotationPolicy": "Never"},
                         "issuerRef": {"kind": "Issuer", "group": "cert-manager.io", "name": issuer}},
            }, "bao-certificates")
            self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{fixture.NAMESPACE}/issuers/{issuer}"] = {
                "apiVersion": "cert-manager.io/v1", "kind": "Issuer", "status": ready,
                "metadata": {"name": issuer, "namespace": fixture.NAMESPACE, "uid": fixture.UID, "generation": 1},
                "spec": {"vault": {
                    "server": "https://openbao.prt-openbao.svc.cluster.local:8200",
                    "path": f"pki-d5-binding-client/sign/{role}", "caBundle": b64encode(bao_ca.encode()).decode(),
                    "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-kind", "role": issuer,
                                            "serviceAccountRef": {"name": issuer}}},
                }},
            }
        return roles, pins

    def test_wal_accepts_only_published_d5_pins(self):
        name = "iori-wal-owner"
        fixture_values, _, _, _ = self.install_wal_fixture(owner=name)
        values = {key: fixture_values[key] for key in ("walOwner", "walAdmission", "postgresql")}
        _, pins = self.install_d5_certificate_profile("notes-db")
        callers = {}
        for role, leaf, service in (
            ("databaseReader", "d5-reference-wal", "iori-database-reference-owner"),
            ("leaseSigner", "d5-signer-wal", "iori-openbao-binding-lease"),
            ("leaseManager", "d5-manager-wal", "iori-openbao-binding-lease-manager"),
        ):
            callers[role] = {
                "uri": f"spiffe://iori-kind.local/ns/{fixture.NAMESPACE}/sa/{service}",
                "spkiSha256": pins[f"{leaf}.spki.sha256"],
            }
        values["walOwner"]["allowedCallers"] = callers
        docs = self.render(values, release=name)
        config = next(doc for (kind, resource), doc in docs.items()
                      if kind == "ConfigMap" and resource.startswith(name + "-config-"))
        self.assertEqual(json.loads(config["data"]["config.json"])["allowedCallers"], callers)
        pod = docs["Deployment", name]["spec"]["template"]["spec"]
        material = next(volume for volume in pod["volumes"] if volume["name"] == "material")
        files = self.projected_files(material["projected"]["sources"])
        self.assert_tls_aliases(files, "tls-iori-proxy-server", "tls")
        self.assertEqual(files["client-ca.crt"], ("configMap", "bao-certificates-trust", "proxy-client.ca.crt"))
        for field, wrong_value in (("spkiSha256", "f" * 64),
                                   ("uri", callers["leaseManager"]["uri"].replace("iori-kind.local", "fixture.test"))):
            with self.subTest(field=field):
                changed = deepcopy(values)
                changed["walOwner"]["allowedCallers"]["leaseManager"][field] = wrong_value
                self.render(changed, release=name,
                            expected="WAL pin or SPIFFE URI differs from the installed D5 client for leaseManager")

    def test_database_order_roles_installer_and_adapters_use_separate_certificates(self):
        resources = self.install_kind_database()
        cluster = resources["Cluster", RELEASE]
        admission_path = f"/apis/iori.pro-robotech.io/v1alpha1/namespaces/{fixture.NAMESPACE}/waladmissions/iori-mvp"
        admission = self.server.documents[admission_path]
        admission["metadata"].update(generation=2, resourceVersion="12")
        admission["spec"].update(generation="1", active=True, primary={"systemIdentifier": "8671234"},
                                 genesisIntakeIdentity=cluster["metadata"]["annotations"]["iori.pro-robotech.io/wal-genesis-intake"])

        common = {"postgresql": {"enabled": False}, "walAdmission": {**WAL, "enabled": False}}
        scope = {
            "accountId": "account-fixture", "projectId": "project-fixture",
            "applicationId": "iap-0123456789abcdefg", "environmentId": "ien-0123456789abcdefg",
        }
        order_sql = SQL.parent.parent / "internal/dborderowner"
        order = self.render({**common, "databaseOrder": {
            "enabled": True, "scope": scope, "leaseManagerEnabled": True, "signerReleaseName": "iori-api",
            "schemaSQL": (order_sql / "schema.sql").read_text(),
            "effectsSQL": (order_sql / "effects.sql").read_text(),
            "qualificationSQL": (order_sql / "qualification.sql").read_text(),
            "leaseSQL": (SQL / "openbao-binding-leases.sql").read_text(),
        }}, release="iori-db-order")
        self.assertFalse([name for kind, name in order if kind == "Secret"])
        roles = [resource["spec"] for (kind, _), resource in order.items()
                 if kind == "DatabaseRole" and resource["spec"]["login"]]
        self.assertEqual({role["name"] for role in roles}, ORDER_LOGINS)
        for role in roles:
            self.assertEqual(role["password"], {"mode": "setNull"})
        order_config = order["ConfigMap", "iori-db-order-install"]
        script = order_config["data"]["install.sh"]
        self.assertIn("PGUSER=iori_db_order_installer", script)
        self.assertIn("PGSSLKEY=/var/run/iori/db-order/installer/tls.key", script)
        self.assertIn("PGUSER=iori_db_order_reader", script)
        self.assertIn("PGSSLKEY=/var/run/iori/db-order/reader/tls.key", script)
        self.assertNotIn("PGPASSFILE", script)
        order_config["metadata"]["uid"] = "30000000-1234-4234-8234-000000000000"
        self.add_installed_resource("ConfigMap", order_config, "iori-db-order")

        self.server.documents = RequestLog(self.server.documents)
        roles, pins = self.install_d5_certificate_profile("notes-db")
        common_adapter = {"enabled": True, "image": fixture.IMAGE, "sourceRevision": fixture.REVISION}
        signer_values = {**common_adapter, "bootstrapKubernetes": {"apiServerIP": "10.96.0.1"}}
        for profile in ("databaseReference", "openBaoBindingLease", "openBaoBindingEnrollment"):
            self.render({**common, profile: {"materialFiles": {"tls.key": "forbidden sample"}}},
                        release="iori-api", expected=f"{profile}.materialFiles rejects inline material")
        self.render({**common, "openBaoBindingLease": {**signer_values, "signingSeedBase64": "obsolete"}},
                    release="iori-api", expected="signingSeedBase64 is retired")
        signer = self.render({**common, "openBaoBindingLease": signer_values}, release="iori-api")
        signer_pod = self.assert_adapter_certificate(signer, "Deployment", "iori-openbao-binding-lease", "lease")
        self.assertEqual([container["name"] for container in signer_pod["initContainers"]],
                         ["install-database-order", "openbao-d5-key-agent"])
        init_projected = next(volume for volume in signer_pod["volumes"] if volume["name"] == "database-order-material")
        self.assertEqual([source["secret"]["name"] for source in init_projected["projected"]["sources"]],
                         ["iori-postgres-ca", "tls-iori-database-installer-to-postgres-client", "tls-iori-database-reader-to-postgres-client"])
        self.assertEqual([mount["name"] for mount in signer_pod["containers"][0]["volumeMounts"]],
                         ["material", "d5-agent-output", "d5-key-receipt"])
        signer_cfg, signer_files = self.adapter_material(signer, signer_pod)
        self.assertEqual(signer_cfg["caller"], {
            "uri": "spiffe://iori-kind.local/database-reference/lease",
            "spkiSha256": pins["d5-lease-client.spki.sha256"],
        })
        self.assertEqual(signer_files["tls.key"], "tls-iori-database-lease-server")
        self.assertEqual(signer_files["wal.key"], "tls-iori-database-lease-to-proxy-client")
        signer_agent = next(volume for volume in signer_pod["volumes"] if volume["name"] == "d5-agent-config")["configMap"]
        hcl = signer["ConfigMap", signer_agent["name"]]["data"]["agent.hcl"]
        self.assertIn("d5-lease-signing-seed/v1", hcl)
        self.assertNotIn("d5-lease-signing-public/v1", hcl)
        receipt = signer["ConfigMap", "iori-d5-lease-key"]
        self.assertNotIn("data", receipt)
        boot = next(resource for (kind, _), resource in signer.items() if kind == "Job")["spec"]["template"]["spec"]
        self.assertEqual(boot["serviceAccountName"], "iori-d5-lease-key-initializer")
        self.assertEqual(boot["initContainers"][0]["restartPolicy"], "Always")
        self.assertEqual(signer["Role", "iori-d5-lease-key-initializer"]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["iori-d5-lease-key"], "verbs": ["get", "patch"],
        }])
        reader_values = {**common_adapter, "address": scope, "clusterId": "fixture", "namespaceUid": fixture.UID,
            "openBao": {
                "kvMount": "iori-d5-kv", "dataPathPrefix": "iori-d5-kv/data/notes", "authMount": "d5-certs",
                "mountAccessor": "kv-fixture", "generation": fixture.UID, "serverSpkiSha256": "b" * 64,
                "leaseSigner": {"servingCertificate": PUBLIC_PEM},
                "servingCertificate": PUBLIC_PEM,
                "mountRead": {"role": "mount-read", "policy": "mount-read", "entityId": fixture.UID},
            },
            "orders": [{
                "requestId": "notes-db", "role": "notes-role", "policy": "notes-policy", "policyVersion": 1,
                "tokenExplicitMaxTtl": "15s",
                "selectors": [{"componentId": "notes", "envName": "DATABASE_URL", "key": "dsn"}],
                **{purpose: {"role": "reader-" + purpose.lower(), "policy": "reader-" + purpose.lower(),
                             "entityId": fixture.UID[:-1] + str(index)}
                   for index, purpose in enumerate(("roleRead", "policyRead", "issue"), 1)},
            }],
        }
        reader = self.render({**common, "databaseReference": reader_values}, release="iori-api")
        reader_pod = self.assert_adapter_certificate(reader, "Deployment", "iori-database-reference-owner", "reader")
        reader_agent = next(volume for volume in reader_pod["volumes"] if volume["name"] == "d5-agent-config")["configMap"]
        reader_hcl = reader["ConfigMap", reader_agent["name"]]["data"]["agent.hcl"]
        self.assertIn("d5-lease-signing-public/v1", reader_hcl)
        self.assertNotIn("d5-lease-signing-seed/v1", reader_hcl)
        config, reader_files = self.adapter_material(reader, reader_pod)
        self.assertEqual(config["caller"]["spkiSha256"], pins["d5-reference-api-client.spki.sha256"])
        self.assertEqual(config["openBao"]["leaseSigner"]["peerSpkiSha256"], pins["d5-lease-server.spki.sha256"])
        self.assertEqual({key: value for key, value in reader_files.items() if key.endswith(".key")}, {
            "tls.key": "tls-iori-database-reference-server", "postgres-client.key": "tls-iori-database-reader-to-postgres-client",
            "wal.key": "tls-iori-database-reference-to-proxy-client", "kaname.key": "tls-iori-database-reference-to-kaname-client",
            "lease-client.key": "tls-iori-database-reference-to-lease-client", "mount-read.key": "tls-iori-database-lease-to-openbao-client",
            **{f"order-notes-db-{purpose}.key": f"tls-{role}" for purpose, role in roles.items()},
        })
        for purpose, role in roles.items():
            self.assertEqual(config["orders"][0][purpose]["certificateCommonName"], role)
        self.assertEqual(reader_files["d5-binding-client-ca.crt"], "bao-certificates-trust")
        self.assertEqual(reader_files["openbao-serving.crt"], reader_files["lease-serving.crt"])

        cert_path = f"/apis/cert-manager.io/v1/namespaces/{fixture.NAMESPACE}/certificates/tls-{roles['issue']}"
        cert = self.server.documents[cert_path]
        cert["spec"]["secretName"] = "tls-iori-database-reference-to-lease-client"
        self.render({**common, "databaseReference": reader_values}, release="iori-api",
                    expected=f"D5 requires its exact ClientAuth Certificate tls-{roles['issue']}")
        cert["spec"]["secretName"] = f"tls-{roles['issue']}"
        issuer_path = f"/apis/cert-manager.io/v1/namespaces/{fixture.NAMESPACE}/issuers/bao-{roles['issue']}"
        self.server.documents[issuer_path]["spec"]["vault"]["path"] = "pki-d5-binding-client/sign/d5-mount-read"
        self.render({**common, "databaseReference": reader_values}, release="iori-api",
                    expected=f"D5 requires its exact OpenBao Issuer bao-{roles['issue']}")

        for action in ("activate", "drain", "retire"):
            with self.subTest(action=action):
                order_data = {}
                if action == "activate":
                    order_data["enrollmentsJSON"] = '[{"challenge":[0],"scope":"public-render-fixture"}]'
                enrollment = self.render({**common, "openBaoBindingEnrollment": {
                    **common_adapter, "action": action, "generation": fixture.UID, **order_data,
                }}, release=f"iori-binding-{action}")
                job = next(name for kind, name in enrollment if kind == "Job")
                manager_pod = self.assert_adapter_certificate(enrollment, "Job", job, "lease-manager")
                self.assertNotIn("initContainers", manager_pod)
                config, files = self.adapter_material(enrollment, manager_pod)
                self.assertEqual(config["action"], action)
                self.assertEqual(files["wal.key"], "tls-iori-database-enrollment-to-proxy-client")
                self.assertEqual("enrollments.json" in files, action == "activate")
        self.assertFalse([path for path in self.server.documents.requests if "/secrets/" in path])

    def assert_adapter_certificate(self, docs, kind, name, role):
        pod = docs[kind, name]["spec"]["template"]["spec"]
        material = next(volume for volume in pod["volumes"] if volume["name"] == "material")
        self.assertFalse({volume["name"] for volume in pod["volumes"]} & {"database-login", "postgres-auth"})
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        sources = material["projected"]["sources"]
        self.assertEqual(sources[1]["secret"], {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "postgres-ca.crt"}]})
        self.assertEqual(sources[2]["secret"], {
            "name": f"tls-iori-database-{role}-to-postgres-client",
            "items": [{"key": "tls.crt", "path": "postgres-client.crt"},
                      {"key": "tls.key", "path": "postgres-client.key"}],
        })
        public = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertIs(public["immutable"], True)
        cert_path = json.loads(public["data"]["config.json"])["database"]["dsnFile"].removesuffix("/database.dsn")
        dsn = public["data"]["database.dsn"]
        user = f"iori_db_order_{role.replace('-', '_')}"
        self.assertEqual(dsn, f"postgresql://{user}@iori-postgres-rw.prt-iori.svc:5432/iori"
                              f"?sslmode=verify-full&connect_timeout=3&sslcert={cert_path}/postgres-client.crt"
                              f"&sslkey={cert_path}/postgres-client.key")
        return pod

    def adapter_material(self, docs, pod):
        material = next(volume for volume in pod["volumes"] if volume["name"] == "material")
        sources = material["projected"]["sources"]
        files = {item["path"]: source["name"] for projection in sources
                 for source in projection.values() for item in source["items"]}
        config = json.loads(docs["ConfigMap", files["config.json"]]["data"]["config.json"])
        self.assertEqual(config["wal"]["owner"]["origin"], "https://iori-wal-owner.prt-iori.svc.cluster.local")
        self.assertEqual(config["wal"]["owner"]["peerUri"], "spiffe://iori-kind.local/owners/iori-proxy")
        return config, files


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(CNPGMutualTLS(name) for name in loader.getTestCaseNames(CNPGMutualTLS)
                              if name in CNPGMutualTLS.__dict__)


if __name__ == "__main__":
    unittest.main()
