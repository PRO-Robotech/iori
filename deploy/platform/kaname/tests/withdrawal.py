#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the installed withdrawal profile with a locally assembled Kaname dependency."""

import argparse
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
import unittest

from render import KANAME_IMAGE, PUBLIC_PATH, native_publication_documents
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[4]


def load_namespace_fixture():
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "withdrawal_namespace_fixture", ROOT / "scripts/test-namespace-charts.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def suite(dependency):
    fixtures = load_namespace_fixture()
    charts = fixtures.charts
    pinned_package = charts.package

    def package(source, item):
        if item.domain != "kaname":
            return pinned_package(source, item)
        files = charts.members(source, replace(item, dependencies={}))
        charts._kaname_dependency(dependency.read_bytes(), files.__setitem__)
        return charts.package_members(item.chart, files)

    class InstalledWithdrawal(fixtures.NamespaceChartTests):
        def test_withdrawal_profiles(self):
            with patch.object(charts, "package", package):
                kaname = self.render("kaname", values={"kaname": {"image": KANAME_IMAGE}})
                values = self.iori_inputs()
                values.setdefault("api", {})["kanamePublicationImage"] = KANAME_IMAGE
                values.setdefault("kindApplication", {})["kanameImage"] = KANAME_IMAGE
                records = self.server.documents
                authority = records["/apis/postgresql.cnpg.io/v1"]["resources"]
                if not any(item["name"] == "clusters" for item in authority):
                    authority.append({"name": "clusters", "namespaced": True, "kind": "Cluster",
                                      "verbs": ["get"], "singularName": "cluster"})
                identity = records[PUBLIC_PATH + "iori-kind-identity"]["data"]
                bootstrap = records[PUBLIC_PATH + "bao-certificates-public"]["data"]["bootstrap-public.sha256"]
                native_records, _, _ = native_publication_documents(kaname, identity, bootstrap)
                records.update(native_records)
                iori = self.render("iori", values=values)
                self.render("kaname", values={"kaname": {"image": fixtures.IMAGE, "env": {
                    "KANAME_IORI_ENV_WITHDRAWAL_CONFIG_FILE": "/untrusted",
                }}}, error="Kind Kaname configures Iori environment withdrawal through its projected certificate profile")

            kaname_pod = kaname["Deployment", "kaname"]["spec"]["template"]["spec"]
            kaname_main, = kaname_pod["containers"]
            mount = "/var/run/kaname/iori-environment-withdrawal"
            self.assertIn({"name": "KANAME_IORI_ENV_WITHDRAWAL_CONFIG_FILE", "value": mount + "/config.json"},
                          kaname_main["env"])
            self.assertIn({"name": "iori-environment-withdrawal", "mountPath": mount, "readOnly": True},
                          kaname_main["volumeMounts"])
            projection, = [v["projected"] for v in kaname_pod["volumes"] if v["name"] == "iori-environment-withdrawal"]
            self.assertEqual(projection["defaultMode"], 0o440)
            self.assertIn({"secret": {"name": "tls-kaname-environment-withdrawal-receipt-signer", "items": [
                {"key": "tls.crt", "path": "receipt.crt"}, {"key": "tls.key", "path": "receipt.key"},
            ]}}, projection["sources"])
            self.assertEqual(json.loads(kaname["ConfigMap", "kaname-iori-environment-withdrawal"]["data"]["config.json"]), {
                "installation": "iori-mvp", "receiptCertificateFile": mount + "/receipt.crt",
                "receiptKeyFile": mount + "/receipt.key", "issuerCaFile": mount + "/issuer.crt",
            })
            self.assertEqual(kaname["ConfigMap", "kaname-publication-owner"]["data"]["migration-version"].strip(), "20261220130000")

            api = json.loads(iori["ConfigMap", "iori-api-config"]["data"]["config.json"])
            self.assertEqual(api["runtime"]["environmentWithdrawal"], {
                "permitCertificateFile": "/var/run/iori/api/withdrawal-permit.crt",
                "permitKeyFile": "/var/run/iori/api/withdrawal-permit.key",
                "issuerCaFile": "/var/run/iori/api/withdrawal-issuer.crt",
            })
            registration = api["cliLogin"]["registration"]["kaname"]
            self.assertTrue(registration["clientIdFile"])
            self.assertTrue(registration["enrollmentReceipt"])
            self.assertNotIn("clientId", registration)
            iori_pod = iori["Deployment", "iori-api"]["spec"]["template"]["spec"]
            iori_material, = [v["projected"] for v in iori_pod["volumes"] if v["name"] == "material"]
            self.assertIn({"secret": {"name": "tls-iori-environment-withdrawal-permit-signer", "items": [
                {"key": "tls.crt", "path": "withdrawal-permit.crt"}, {"key": "tls.key", "path": "withdrawal-permit.key"},
            ]}}, iori_material["sources"])
            self.assertNotIn("tls-kaname-environment-withdrawal-receipt", json.dumps(iori_pod))
            self.assertNotIn("tls-iori-environment-withdrawal-permit", json.dumps(kaname_pod))

            for docs, role in ((iori, "iori-environment-withdrawal-permit"), (kaname, "kaname-environment-withdrawal-receipt")):
                certificate = docs["Certificate", "tls-" + role + "-signer"]["spec"]
                self.assertEqual(certificate["commonName"], role)
                self.assertEqual(certificate["privateKey"]["algorithm"], "Ed25519")
                self.assertEqual(certificate["privateKey"]["rotationPolicy"], "Always")
                issuer = docs["Issuer", "bao-" + role]["spec"]["vault"]
                self.assertEqual(issuer["path"], "pki-iori-signing/sign/" + role)
                auth = issuer["auth"]["kubernetes"]
                self.assertEqual(auth["role"], "bao-" + role)
                self.assertEqual(auth["serviceAccountRef"], {"name": "bao-" + role})

    return unittest.TestSuite([InstalledWithdrawal("test_withdrawal_profiles")])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kaname_dependency", type=Path)
    args = parser.parse_args()
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite(args.kaname_dependency.resolve())).wasSuccessful())
