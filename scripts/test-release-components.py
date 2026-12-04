#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise release inventories and rendered Kubernetes resources with synthetic binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
REVISION = "a" * 40
OWNER = "iori-vault-role-owner"
COMPONENTS = ("iori", "iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", OWNER)


class ReleaseComponentsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        self.release = self.bundle / "release.json"
        binaries = self.root / "binaries"
        binaries.mkdir()
        (self.bundle / "evidence").mkdir(parents=True)
        (self.bundle / "contracts").mkdir()
        (self.bundle / "contracts/iori.pb").write_bytes(b"fixture descriptor\n")
        for name in COMPONENTS:
            (binaries / name).write_text(f"fixture executable for {name}\n", encoding="ascii")
            (self.bundle / "evidence" / f"{name}.go-version-m.txt").write_text("fixture build info\n", encoding="ascii")
        result = self.run_script("build-release-oci.py", SCRIPTS.parent, binaries, self.bundle,
                                 REVISION, "1796360000", "go1.26.8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.metadata = json.loads(self.release.read_bytes())

    def run_script(self, script, *arguments):
        return subprocess.run([sys.executable, "-IB", SCRIPTS / script, *arguments],
                              capture_output=True, text=True, check=False)

    def render(self, operation="vault-role-owner", *options):
        return self.run_script("render-release-components.py", operation, "--release", self.release,
                               "--namespace", "platform", "--image-repository", f"registry.example/{OWNER}", *options)

    def verify(self):
        return self.run_script("verify-release-components.py", self.bundle, "--revision", REVISION)

    def update_bundle(self):
        self.release.write_text(json.dumps(self.metadata), encoding="utf-8")
        checksums = self.bundle / "SHA256SUMS"
        checksums.unlink()
        entries = []
        for path in sorted(self.bundle.rglob("*")):
            if path.is_file():
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                entries.append(f"{digest}  {path.relative_to(self.bundle)}\n")
        checksums.write_text("".join(entries), encoding="ascii")

    def remove_component(self, name):
        del self.metadata["components"][name]
        shutil.rmtree(self.bundle / "oci" / name)
        (self.bundle / "evidence" / f"{name}.go-version-m.txt").unlink()

    def remove_kaname_contracts(self):
        for name in ("kanameCatalog", "kanameInstallation"):
            contract = self.metadata["contracts"].pop(name)
            (self.bundle / contract["path"]).unlink()

    def test_v4_includes_verified_vault_role_owner(self):
        self.assertEqual(self.metadata["version"], 4)
        self.assertEqual(set(self.metadata["components"]), set(COMPONENTS))
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{OWNER} {self.metadata['components'][OWNER]['digest']}", result.stdout)

    def test_v4_rejects_absent_owner(self):
        self.remove_component(OWNER)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render().returncode, 1)

    def test_v4_requires_both_kaname_contracts(self):
        self.remove_kaname_contracts()
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Kaname installation and catalog contracts must be present together", result.stderr)

    def test_v1_to_v3_keep_their_component_inventories(self):
        # Early v3 packages and their predecessors did not contain the Kaname contracts.
        self.remove_kaname_contracts()
        for version, absent in ((3, OWNER), (2, "iori-wal-owner"), (1, "iori-registry-owner")):
            with self.subTest(version=version):
                self.remove_component(absent)
                self.metadata["version"] = version
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.render("portal").returncode, 0)
                result = self.render()
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"{OWNER} is absent from component release metadata version {version}", result.stderr)

    def test_vault_role_owner_mounts_only_its_protected_secret(self):
        result = self.render()
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, service = json.loads(result.stdout)["items"]
        self.assertEqual((deployment["kind"], service["kind"]), ("Deployment", "Service"))
        self.assertEqual(deployment["metadata"]["name"], OWNER)
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(service["spec"]["ports"], [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{OWNER}-material", "defaultMode": 0o440,
        }}])
        container, = pod["containers"]
        digest = self.metadata["components"][OWNER]["digest"]
        self.assertEqual(container["image"], f"registry.example/{OWNER}@{digest}")
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        mount = "/var/run/iori/vault-role-owner"
        self.assertEqual(container["args"], ["--config", f"{mount}/vault-role-owner.json"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_v4_signed_evidence_requires_owner_sbom_and_provenance(self):
        prepare_index = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["prepare_index"]
        evidence = self.root / "release-evidence"
        (evidence / "sbom").mkdir(parents=True)
        (evidence / "provenance").mkdir()
        args = argparse.Namespace(bundle=self.bundle, evidence=evidence, revision=REVISION)
        for directory, suffix in (("sbom", ".spdx.json"), ("provenance", ".sigstore.json")):
            with self.subTest(directory=directory):
                for name in COMPONENTS[:-1]:
                    (evidence / directory / (name + suffix)).touch()
                with self.assertRaisesRegex(ValueError, f"unexpected {directory} inventory"):
                    prepare_index(args, None, None, [], self.root)
                (evidence / directory / (OWNER + suffix)).touch()


if __name__ == "__main__":
    unittest.main()
