# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import os
from pathlib import Path
import subprocess
import tarfile
import unittest

import yaml


SOURCE = Path(__file__).resolve().parents[1]
PREREQUISITES = SOURCE.parent
PACKAGES = PREREQUISITES / "helm"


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
    def test_postgres_inventory_serves_cnpg_and_the_wal_genesis_certificate_pins(self):
        inventory = yaml.safe_load((PACKAGES / "bao-certificates/files/inventory.yaml").read_text())
        for app, other in (("iori", "kaname"), ("kaname", "iori")):
            namespace, database = f"prt-{app}", f"{app}-postgres"
            with self.subTest(database=database):
                certs = inventory[namespace]["certificates"]
                server = certs[f"{database}-server"]
                replica = certs[f"{database}-replication"]
                for role, leaf in (("server", server), ("replication", replica)):
                    self.assertEqual(leaf["authority"], database)
                    self.assertNotIn(f"{other}-postgres-{role}", certs)
                    self.assertNotIn("operatorCertificate", leaf)
                    self.assertNotIn("persistent", leaf)
                self.assertEqual(server["usage"], "server auth")
                self.assertNotIn("commonName", server)
                self.assertEqual(replica["usage"], "client auth")
                self.assertEqual(replica["commonName"], f"{database}-replication")
                self.assertNotIn("dnsNames", replica)
                names = {f"{database}-{service}{suffix}" for service in ("rw", "ro", "r")
                         for suffix in ("", f".{namespace}", f".{namespace}.svc", f".{namespace}.svc.cluster.local")}
                self.assertCountEqual(server["dnsNames"], names)


if __name__ == "__main__":
    unittest.main()
