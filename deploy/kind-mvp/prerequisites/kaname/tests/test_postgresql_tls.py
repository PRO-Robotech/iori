# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from base64 import b64decode
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import parse_qs, urlsplit

import yaml


SOURCE = Path(__file__).resolve().parents[1]
PREREQUISITES = SOURCE.parent
PACKAGES = PREREQUISITES / "helm"
CERTIFICATES = {
    "serverCASecret": "kaname-postgres-ca",
    "serverTLSSecret": "kaname-postgres-server",
    "clientCASecret": "kaname-postgres-ca",
    "replicationTLSSecret": "kaname-postgres-replication",
}


def helm(release, chart, namespace, *args):
    return subprocess.run(["helm", "template", release, str(chart), "--namespace", namespace,
                           "--kube-version", "1.36.1", "--skip-crds", *args],
                          capture_output=True, text=True, timeout=15)


def resources(result):
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


class PostgreSQLTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory(prefix="kaname-cnpg-tls.")
        cls.addClassCleanup(scratch.cleanup)
        work = Path(scratch.name)
        # Render the current installation sources against the packaged patched Kaname dependency.
        cls.chart = work / "kaname-installation"
        packaged = (f"{cls.chart.name}/charts/kaname/", f"{cls.chart.name}/files/")
        package = Path(os.environ.get("KANAME_INSTALLATION_CHART") or PACKAGES / "kaname-installation-0.1.11.tgz")
        with tarfile.open(package) as archive:
            archive.extractall(work, members=(entry for entry in archive if entry.name.startswith(packaged)), filter="data")
        for name in ("Chart.yaml", "values.yaml"):
            shutil.copy(SOURCE / name, cls.chart)
        for name in ("files", "templates"):
            shutil.copytree(SOURCE / name, cls.chart / name, dirs_exist_ok=True)
        cls.values = work / "fixture-values.yaml"
        cls.values.write_text(yaml.safe_dump({
            "database": {"passwords": {"owner": "fixture-owner", "runtime": "fixture-runtime", "roleWriter": "fixture-writer"}},
            "kaname": {"image": "fixture.test/kaname@sha256:" + "a" * 64,
                       "inviteMail": {"relay": "fixture.test:465", "from": "kaname@fixture.test"},
                       "moduleManifests": {"configMaps": [{"name": "kaname-authority-delivery", "keys": ["test.iam.yaml"]}]}},
            "publication": {"manifests": {"test.iam.yaml": "fixture authority delivery"}},
            "tls": {role: {"certificate": "fixture-certificate", "privateKey": "fixture-key", "caCertificate": "fixture-ca"}
                    for role in ("client", "server")},
            "authnMaterial": {"bootstrapSigner": "fixture-signer", "bootstrapPublicKeySHA256": "a" * 64,
                              "jwksEncryptionKey": "fixture-jwks", "secondFactorEncryptionKey": "fixture-2fa"},
        }))

    def test_cluster_pins_tls_and_application_pod_projects_only_ca_crt(self):
        result = helm("kaname", self.chart, "prt-kaname", "--values", str(self.values))
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in resources(result)}
        self.assertEqual(docs["Cluster", "kaname-postgres"]["spec"]["certificates"], CERTIFICATES)
        for dsn in docs["Secret", "kaname-postgres-migration-dsn"]["data"].values():
            url = urlsplit(b64decode(dsn).decode())
            self.assertEqual(url.hostname, "kaname-postgres-rw.prt-kaname.svc")
            self.assertEqual(parse_qs(url.query), {"sslmode": ["verify-full"],
                                                 "sslrootcert": ["/etc/kaname/postgres-ca/ca.crt"]})
        api = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        self.assertIn({"name": "postgres-ca", "secret": {"secretName": "kaname-postgres-ca",
                                                       "items": [{"key": "ca.crt", "path": "ca.crt"}]}}, api["volumes"])
        for (kind, name), doc in docs.items():
            if kind in {"Role", "ClusterRole"}:
                for rule in doc.get("rules", []):
                    if (set(rule.get("apiGroups", [])) & {"", "*"} and set(rule.get("resources", [])) & {"secrets", "*"}
                            and set(rule["verbs"]) & {"get", "list", "watch", "*"}):
                        names = set(rule.get("resourceNames", []))
                        self.assertTrue(names and not names.intersection(CERTIFICATES.values()),
                                        f"{kind}/{name} grants an application access to PostgreSQL TLS Secrets")
            if kind not in {"Deployment", "StatefulSet", "Job"}:
                continue
            with self.subTest(workload=name):
                self.check_pod_tls_references(doc["spec"]["template"]["spec"])

    def check_pod_tls_references(self, pod):
        names = set(CERTIFICATES.values())
        for volume in pod.get("volumes", []):
            direct = volume.get("secret")
            sources = [(direct["secretName"], direct)] if direct else []
            sources.extend((source["secret"]["name"], source["secret"])
                           for source in volume.get("projected", {}).get("sources", []) if "secret" in source)
            for name, source in sources:
                if name in names:
                    self.assertEqual(name, "kaname-postgres-ca")
                    self.assertEqual(source.get("items"), [{"key": "ca.crt", "path": "ca.crt"}])
        for group in ("initContainers", "containers", "ephemeralContainers"):
            for container in pod.get(group, []):
                for source in container.get("envFrom", []):
                    self.assertNotIn(source.get("secretRef", {}).get("name"), names)
                for variable in container.get("env", []):
                    self.assertNotIn(variable.get("valueFrom", {}).get("secretKeyRef", {}).get("name"), names)

    def test_cannot_use_postgres_ca_private_key_or_change_kind_secret_names(self):
        for override, message in (
            ("kaname.db.caSecretKey=tls.key", "ca.crt trust anchor"),
            ("database.certificates.serverTLSSecret=another-server", "installed kaname-postgres cert-manager Secrets"),
        ):
            with self.subTest(override=override):
                result = helm("kaname", self.chart, "prt-kaname", "--values", str(self.values), "--set", override)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)


class CNPGOperatorTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory(prefix="cnpg-certificate-inventory.")
        cls.addClassCleanup(scratch.cleanup)
        cls.chart = Path(scratch.name)
        source = PACKAGES / "kind-certificates"
        for name in ("Chart.yaml", "values.yaml", "files/inventory.yaml", "templates/certificates.yaml"):
            path = cls.chart / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, path)

    def inventory(self, namespace):
        result = helm("iori-kind-certificates", self.chart, namespace)
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc["metadata"]["name"]: doc["spec"] for doc in resources(result) if doc["kind"] == "Certificate"}

    def test_postgres_inventory_serves_cnpg_and_the_wal_genesis_certificate_pins(self):
        for namespace, database in (("prt-iori", "iori-postgres"), ("prt-kaname", "kaname-postgres")):
            with self.subTest(database=database):
                certs = self.inventory(namespace)
                ca = certs[f"iori-kind-{database}-ca"]
                server = certs[f"iori-kind-{database}-server"]
                replica = certs[f"iori-kind-{database}-replication"]
                self.assertTrue(ca["isCA"])
                for role, cert in (("ca", ca), ("server", server), ("replication", replica)):
                    self.assertEqual(cert["secretName"], f"{database}-{role}")
                self.assertEqual(server["issuerRef"]["name"], replica["issuerRef"]["name"])
                self.assertEqual(server["issuerRef"]["name"], f"iori-kind-{database}-ca")
                self.assertEqual(server["usages"], ["digital signature", "server auth"])
                self.assertEqual(replica["usages"], ["digital signature", "client auth"])
                self.assertEqual(replica["commonName"], "streaming_replica")
                for leaf in (server, replica):
                    self.assertEqual(leaf["secretTemplate"]["labels"]["cnpg.io/reload"], "true")
                for service in ("rw", "ro", "r"):
                    self.assertIn(f"{database}-{service}.{namespace}.svc", server["dnsNames"])
                if namespace == "prt-iori":
                    self.assertEqual(ca["literalSubject"], "CN=iori-postgres,OU=prt-iori")
                    self.assertNotIn("commonName", ca)
                    self.assertEqual(server["commonName"], "iori-postgres-rw")

    def test_signed_webhook_key_and_ca_are_wired_to_the_pinned_operator(self):
        package = Path(os.environ.get("CNPG_CHART") or PACKAGES / "cloudnative-pg-0.30.0.tgz")
        result = helm("cnpg", package, "prt-cnpg", "--values", str(PREREQUISITES / "cloudnative-pg.yaml"))
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = {doc["kind"]: doc for doc in resources(result)}
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        manager, = pod["containers"]
        env = {var["name"]: var.get("value") for var in manager["env"]}
        self.assertEqual(env["MANAGE_WEBHOOK_CONFIGURATIONS"], "false")
        mount, = (item for item in manager["volumeMounts"] if item["mountPath"] == env["WEBHOOK_CERT_DIR"])
        self.assertTrue(mount["readOnly"])
        volume, = (item["secret"] for item in pod["volumes"] if item["name"] == mount["name"])
        self.assertEqual(volume["defaultMode"], 0o440)
        self.assertFalse(volume.get("optional", False))
        self.assertEqual(volume["items"], [{"key": "tls.crt", "path": "apiserver.crt"},
                                           {"key": "tls.key", "path": "apiserver.key"}])
        inject = "cert-manager.io/inject-ca-from"
        for kind in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"):
            config = docs[kind]
            self.assertEqual(config["metadata"]["annotations"][inject], "prt-cnpg/iori-kind-cnpg-webhook")
            self.assertTrue(config["webhooks"])
            for webhook in config["webhooks"]:
                self.assertEqual(webhook["failurePolicy"], "Fail")
                self.assertEqual(webhook["clientConfig"]["service"]["name"], "cnpg-webhook-service")

        issuer_namespace, cert_name = config["metadata"]["annotations"][inject].split("/")
        certificate = self.inventory(issuer_namespace)[cert_name]
        self.assertEqual(certificate["secretName"], volume["secretName"])
        self.assertIn("server auth", certificate["usages"])
        self.assertIn("cnpg-webhook-service.prt-cnpg.svc", certificate["dnsNames"])


if __name__ == "__main__":
    unittest.main()
