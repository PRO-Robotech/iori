#!/usr/bin/env python3
"""Verify cold-install values and file-backed API runtime key configuration."""

import base64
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


def runtime_values(config=None, binary=None):
    return {
        "postgresql": {"enabled": False},
        "walAdmission": {"enabled": False},
        "api": {
            "enabled": True,
            "image": "registry.example.test/iori-api@sha256:" + "a" * 64,
            "sourceRevision": "b" * 40,
            "generateRuntimeKeys": True,
            "materialFiles": {"config.json": json.dumps(config if config is not None else {"version": 1})},
            "materialBinaryFiles": binary or {},
        },
    }


def install_openbao_ca(test):
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "openbao-ca", "namespace": "prt-openbao",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"}},
        "data": {"ca.crt": OPENBAO_CA},
    }, "openbao-materials")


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
        install_openbao_ca(self)
        resources = self.render(runtime_values(), release="iori")
        material = resources["Secret", "iori-api-material"]
        self.assertTrue(material["immutable"])
        files = material["data"]
        self.assertEqual(set(files), {"config.json"})
        cfg = json.loads(base64.b64decode(files["config.json"], validate=True))
        for field, filename in RINGS.items():
            with self.subTest(field=field):
                self.assertEqual(cfg[field], {
                    "active": "v1", "files": {"v1": f"{KEY_MOUNT}/{filename}"},
                })

    def test_disallows_overwriting_existing_key_rings_files_or_upgrading(self):
        install_openbao_ca(self)
        self.render(runtime_values(config={"version": 1, "cursorKeys": {}}), release="iori", expected="owns cursorKeys")
        values = runtime_values()
        values["api"]["materialFiles"]["preconditions-v1.key"] = "fixture"
        self.render(values, release="iori", expected="owns preconditionKeys")
        self.render(runtime_values(), release="iori", upgrade=True, expected="requires a fresh install")

    def test_binary_material_can_only_name_the_packaged_public_registration_descriptor(self):
        install_openbao_ca(self)
        descriptor = (CHART / "files/kind/kaname-registration.pb").read_bytes()
        encoded = base64.b64encode(descriptor).decode()
        docs = self.render(runtime_values(binary={"kaname-api.pb": encoded}), release="iori")
        data = docs["Secret", "iori-api-material"]["data"]
        self.assertEqual(base64.b64decode(data["kaname-api.pb"], validate=True), descriptor)
        arbitrary = base64.b64encode(b"synthetic-private-input").decode()
        for name in ("preconditions-v1.key", "other.pb", "kaname-api.pb"):
            with self.subTest(name=name):
                expected = "must match the public descriptor" if name == "kaname-api.pb" else "accepts only the packaged public"
                self.render(runtime_values(binary={name: arbitrary}), release="iori", expected=expected)
        disabled = runtime_values(binary={"other.pb": arbitrary})
        disabled["api"]["enabled"] = False
        self.render(disabled, release="iori", server=False, expected="accepts only the packaged public")
        inline_descriptor = runtime_values()
        inline_descriptor["api"]["materialFiles"]["kaname-api.pb"] = "synthetic-private-input"
        self.render(inline_descriptor, release="iori", expected="rejects an inline Kaname registration descriptor")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(ColdInstallValues(name) for name in loader.getTestCaseNames(ColdInstallValues)
                              if name in ColdInstallValues.__dict__)


if __name__ == "__main__":
    unittest.main()
