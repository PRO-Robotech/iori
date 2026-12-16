#!/usr/bin/env python3
"""Verify release values and the distinct startup-only API runtime keys."""

import base64
import json
from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
KIND = CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml"
RINGS = {
    "preconditionKeys": "preconditions-v1.key",
    "cursorKeys": "cursors-v1.key",
    "vaultDigestKeys": "vault-digests-v1.key",
}


def render_runtime_keys(config=None, binary=None, upgrade=False):
    values = {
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
    args = ["helm", "template", "iori", str(CHART), "-n", "prt-iori", "--skip-crds", "-f", "-"]
    if upgrade:
        args.append("--is-upgrade")
    return subprocess.run(args, input=json.dumps(values), capture_output=True, text=True, timeout=12)


class ColdInstallValues(unittest.TestCase):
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
        self.assertTrue(values["vaultRoute"]["generateBodyKey"])
        self.assertEqual(values["api"]["database"], {
            "kindGenesis": True, "connectionSecret": "iori-db-runtime-connection", "caSecret": "iori-postgres-ca",
        })
        self.assertNotIn("emptyScopes", values["registryOwner"])
        self.assertEqual(values["registryOwner"]["applicationProfileId"], "amd64")
        self.assertEqual(values["registryOwner"]["scopes"], [])
        self.assertEqual(values["registryOwner"]["projectScopes"], [])

    def test_generates_three_distinct_32_byte_keys_in_the_immutable_api_secret(self):
        outcome = render_runtime_keys()
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        manifests = [resource for resource in yaml.safe_load_all(outcome.stdout) if resource]
        material, = [r for r in manifests if r["kind"] == "Secret" and r["metadata"]["name"] == "iori-api-material"]
        self.assertTrue(material["immutable"])
        files = material["data"]
        keys = [base64.b64decode(files[name], validate=True) for name in RINGS.values()]
        self.assertEqual(len(set(keys)), 3)
        self.assertTrue(all(len(key) == 32 for key in keys))
        cfg = json.loads(base64.b64decode(files["config.json"], validate=True))
        for field, filename in RINGS.items():
            with self.subTest(field=field):
                self.assertEqual(cfg[field], {
                    "active": "v1", "files": {"v1": f"/var/run/iori/api/{filename}"},
                })
        api, = [r for r in manifests if r["kind"] == "Deployment" and r["metadata"]["name"] == "iori-api"]
        init = api["spec"]["template"]["spec"]["initContainers"]
        self.assertTrue(all(m["name"] != "material" for c in init for m in c["volumeMounts"]))

    def test_disallows_overwriting_existing_key_rings_files_or_upgrading(self):
        for result, message in (
            (render_runtime_keys(config={"version": 1, "cursorKeys": {}}), "owns cursorKeys"),
            (render_runtime_keys(binary={"preconditions-v1.key": base64.b64encode(bytes(32)).decode()}),
             "owns preconditionKeys"),
            (render_runtime_keys(upgrade=True), "requires a fresh install"),
        ):
            with self.subTest(message=message):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
