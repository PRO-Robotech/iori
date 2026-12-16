# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest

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
    def test_current_chart_has_no_inline_login_or_tls_generation(self):
        package = Path(os.environ.get("KANAME_INSTALLATION_CHART") or PACKAGES / "kaname-installation-0.1.12.tgz")
        with tarfile.open(package) as archive:
            names = archive.getnames()
            self.assertFalse([name for name in names if name.endswith((".sh", ".py"))])
            for name in ("templates/postgresql.yaml", "templates/material.yaml"):
                self.assertNotIn(b"kind: Secret", archive.extractfile("kaname-installation/" + name).read())
            values = yaml.safe_load(archive.extractfile("kaname-installation/values.yaml"))
            self.assertNotIn("passwords", values["database"])
            self.assertNotIn("tls", values)
            self.assertNotIn("authnMaterial", values)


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
