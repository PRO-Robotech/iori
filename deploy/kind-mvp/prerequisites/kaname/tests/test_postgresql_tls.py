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
        chart = yaml.safe_load((SOURCE / "Chart.yaml").read_text())
        package = Path(os.environ.get("KANAME_INSTALLATION_CHART")
                       or PACKAGES / f'{chart["name"]}-{chart["version"]}.tgz')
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


if __name__ == "__main__":
    unittest.main()
