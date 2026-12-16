#!/usr/bin/env python3
"""Verify cold-install values and file-backed API runtime key configuration."""

from base64 import b64encode
import json
from pathlib import Path
import unittest

import yaml

import proxy as fixture


CHART = Path(__file__).resolve().parents[1]
KIND = CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml"
OPENBAO_CA_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
OPENBAO_CA = "-----BEGIN CERTIFICATE-----\nZml4dHVyZS1jYQ==\n-----END CERTIFICATE-----\n"
KEY_MOUNT = "/var/run/iori/openbao-keys"
RINGS = {
    "preconditionKeys": "preconditions-v1.key",
    "cursorKeys": "cursors-v1.key",
    "vaultDigestKeys": "vault-digests-v1.key",
}


def runtime_values(config=None):
    return {
        "postgresql": {"enabled": False},
        "walAdmission": {"enabled": False},
        "api": {
            "enabled": True,
            "image": "registry.example.test/iori-api@sha256:" + "a" * 64,
            "sourceRevision": "b" * 40,
            "generateRuntimeKeys": True,
            "baoCertificates": {"enabled": True},
            "database": {"kindGenesis": True},
            "materialFiles": {"config.json": json.dumps(config if config is not None else {"version": 1})},
        },
    }


def install_openbao_ca(test):
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "openbao-ca", "namespace": "prt-openbao",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"}},
        "data": {"ca.crt": OPENBAO_CA},
    }, "openbao-materials")


def install_api_issuer_trust(test):
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "bao-certificates-trust", "namespace": fixture.NAMESPACE},
        "data": {issuer + ".ca.crt": OPENBAO_CA for issuer in (
            "kaname-server", "public-gateway", "backend-servers", "candidate-client",
            "controller-client", "operator-client", "workload-status", "wal-client",
        )},
    }, "bao-certificates")


def install_api_runtime_fixture(test, config=None):
    wal, _, admission, intake = test.install_wal_fixture(owner="iori-wal-owner")
    wal["proxy"]["enabled"] = False
    wal["registryOwner"]["enabled"] = False
    docs = test.render(wal, release="iori-wal-owner")
    deployment = docs["Deployment", "iori-wal-owner"]
    deployment["metadata"]["generation"] = 1
    deployment["status"] = {"observedGeneration": 1, "replicas": 1, "readyReplicas": 1,
                            "updatedReplicas": 1, "availableReplicas": 1}
    test.add_installed_resource("Deployment", deployment, "iori-wal-owner")
    admission["metadata"].update(generation=2, resourceVersion="12")
    admission["spec"].update(active=True, generation="1",
                             genesisIntakeIdentity=json.loads(intake["data"]["intake.json"])["identity"])
    install_api_issuer_trust(test)
    return {**runtime_values(config), "walAdmission": wal["walAdmission"], "walOwner": wal["walOwner"]}


class ColdInstallValues(fixture.ProxyRenderTests):
    def test_combined_profile_starts_without_a_tenant_and_uses_admitted_database(self):
        values = yaml.safe_load(KIND.read_text(encoding="utf-8"))
        self.assertEqual(values["walAdmission"], {
            "enabled": False, "name": "iori-mvp", "profile": "kind-single-node", "ownerWorkload": "iori-proxy",
        })
        self.assertEqual(values["postgresql"], {"enabled": False, "name": "iori-postgres"})
        self.assertEqual(values.get("nativeWorkloadRuntimeClass"), {
            "name": "iori-native-workload", "handler": "runc",
        })
        for field in (
            "walOwner", "api", "assignmentController", "proxy", "registryOwner", "vaultRoute", "vaultProjection",
            "portalEdge", "admin",
        ):
            with self.subTest(profile=field):
                self.assertIs(values[field]["enabled"], True)
        self.assertEqual(values["api"]["replicas"], 2)
        self.assertEqual(values["api"]["cliLogin"], {"enabled": True, "postgres": {"enabled": True}})
        self.assertTrue(values["api"]["generateRuntimeKeys"])
        self.assertNotIn("generateBodyKey", values["vaultRoute"])
        self.assertEqual(values["api"]["database"], {
            "kindGenesis": True,
        })
        self.assertNotIn("emptyScopes", values["registryOwner"])
        self.assertEqual(values["registryOwner"]["applicationProfileId"], "amd64")
        self.assertEqual(values["registryOwner"]["scopes"], [])
        self.assertEqual(values["registryOwner"]["projectScopes"], [])

    def test_reads_the_three_key_rings_from_openbao_agent_files(self):
        values = install_api_runtime_fixture(self)
        install_openbao_ca(self)
        resources = self.render(values, release="iori")
        self.assertFalse([name for kind, name in resources if kind == "Secret"])
        material = resources["ConfigMap", "iori-api-config"]
        self.assertTrue(material["immutable"])
        files = material["data"]
        self.assertEqual(set(files), {"config.json"})
        cfg = json.loads(files["config.json"])
        for field, filename in RINGS.items():
            with self.subTest(field=field):
                self.assertEqual(cfg[field], {
                    "active": "v1", "files": {"v1": f"{KEY_MOUNT}/{filename}"},
                })

    def test_disallows_overwriting_existing_key_rings_files_or_upgrading(self):
        values = install_api_runtime_fixture(self, {"version": 1, "cursorKeys": {}})
        install_openbao_ca(self)
        files = values["api"]["materialFiles"]
        self.render(values, release="iori", expected="owns cursorKeys")
        files["config.json"] = '{"version":1}'
        files["preconditions-v1.key"] = "fixture"
        self.render(values, release="iori", expected="accepts only config.json and controller-profiles.json")
        del files["preconditions-v1.key"]
        self.render(values, release="iori", upgrade=True, expected="requires a fresh install")

    def test_binary_material_comes_from_the_chart(self):
        values = install_api_runtime_fixture(self)
        install_openbao_ca(self)
        descriptor = (CHART / "files/kind/kaname-registration.pb").read_bytes()
        pinned = b64encode(descriptor).decode()
        arbitrary = b64encode(b"synthetic-private-input").decode()
        for name, contents in (("preconditions-v1.key", arbitrary), ("other.pb", arbitrary),
                               ("kaname-api.pb", arbitrary), ("kaname-api.pb", pinned)):
            with self.subTest(name=name, matches_packaged_descriptor=contents == pinned):
                values["api"]["materialBinaryFiles"] = {name: contents}
                self.render(values, release="iori", expected="does not accept api.materialBinaryFiles")
        del values["api"]["materialBinaryFiles"]
        values["api"]["materialFiles"]["kaname-api.pb"] = "synthetic-private-input"
        self.render(values, release="iori", expected="accepts only config.json and controller-profiles.json")

    def test_disabled_api_rejects_private_material_in_release_values(self):
        values = runtime_values()
        values["api"].update(enabled=False, baoCertificates={"enabled": False}, database={"kindGenesis": False},
                             materialBinaryFiles={"other.pb": b64encode(b"fixture").decode()})
        self.render(values, release="iori", server=False, expected="does not accept api.materialBinaryFiles")
        del values["api"]["materialBinaryFiles"]
        values["api"]["materialFiles"]["config.json"] = '{"nested":{"clientSecret":"fixture"}}'
        self.render(values, release="iori", server=False, expected="inline credentials are forbidden")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(ColdInstallValues(name) for name in loader.getTestCaseNames(ColdInstallValues)
                              if name in ColdInstallValues.__dict__)


if __name__ == "__main__":
    unittest.main()
