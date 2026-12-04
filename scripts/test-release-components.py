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
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent
REVISION = "a" * 40
OWNER = "iori-vault-role-owner"
WORKLOAD = "iori-workload-readback"
ADMIN = "iori-admin"
ADMIN_PATH = "bin/iori-admin"
LAUNCH = "iori-launch"
LAUNCH_PATH = "bin/iori-launch"
WORKLOAD_CONTRACT = "contracts/workload-readback.sql"
V4_COMPONENTS = ("iori", "iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", OWNER)
V5_COMPONENTS = (*V4_COMPONENTS, WORKLOAD)
V6_COMPONENTS = (*V5_COMPONENTS, ADMIN)
COMPONENTS = (*V6_COMPONENTS, LAUNCH)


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
                               "--namespace", "platform", "--image-repository", f"registry.example/iori-{operation}", *options)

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
        component = self.metadata["components"].pop(name)
        artifact = self.bundle / component["path"]
        if "digest" in component:
            shutil.rmtree(artifact)
        else:
            artifact.unlink()
        (self.bundle / component["buildInfo"]["path"]).unlink()

    def remove_kaname_contracts(self):
        for name in ("kanameCatalog", "kanameInstallation"):
            contract = self.metadata["contracts"].pop(name)
            (self.bundle / contract["path"]).unlink()

    def downgrade_to_v6(self):
        self.remove_component(LAUNCH)
        self.metadata["version"] = 6
        self.update_bundle()

    def downgrade_to_v5(self):
        self.downgrade_to_v6()
        self.remove_component(ADMIN)
        self.metadata["version"] = 5
        self.update_bundle()

    def downgrade_to_v4(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        del self.metadata["contracts"]["workloadReadback"]
        (self.bundle / WORKLOAD_CONTRACT).unlink()
        self.metadata["version"] = 4
        self.update_bundle()

    def test_v7_includes_verified_native_launcher(self):
        self.assertEqual(self.metadata["version"], 7)
        self.assertEqual(set(self.metadata["components"]), set(COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN, LAUNCH})
        self.assertEqual({path.name for path in (self.bundle / "oci").iterdir()}, set(V5_COMPONENTS) - {"iori"})
        launcher = self.bundle / LAUNCH_PATH
        self.assertEqual(launcher.stat().st_mode & 0o777, 0o755)
        digest = hashlib.sha256(launcher.read_bytes()).hexdigest()
        build_info_path = f"evidence/{LAUNCH}.go-version-m.txt"
        build_info = (self.bundle / build_info_path).read_bytes()
        self.assertEqual(self.metadata["components"][LAUNCH], {
            "path": LAUNCH_PATH, "sha256": digest,
            "buildInfo": {"path": build_info_path, "sha256": hashlib.sha256(build_info).hexdigest()},
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{LAUNCH} sha256:{digest}", result.stdout)

        workload = self.render("workload-readback")
        self.assertEqual(workload.returncode, 0, workload.stderr)
        self.downgrade_to_v6()
        self.assertEqual(workload.stdout, self.render("workload-readback").stdout)

    def test_v7_requires_launcher_in_component_and_binary_inventories(self):
        launcher = self.bundle / LAUNCH_PATH
        original = self.root / LAUNCH
        launcher.rename(original)
        self.update_bundle()
        self.assertIn("unexpected native binary inventory", self.verify().stderr)
        original.rename(launcher)
        self.remove_component(LAUNCH)
        self.update_bundle()
        self.assertIn("unexpected release components", self.verify().stderr)
        self.assertIn("unexpected release components", self.render().stderr)

    def test_v7_rejects_launcher_without_executable_mode(self):
        (self.bundle / LAUNCH_PATH).chmod(0o644)
        self.assertIn(f"invalid CLI mode: {LAUNCH}", self.verify().stderr)

    def test_v7_rejects_changed_native_launcher_and_build_info(self):
        build_info_path = self.metadata["components"][LAUNCH]["buildInfo"]["path"]
        for name in (LAUNCH_PATH, build_info_path):
            with self.subTest(name=name):
                path = self.bundle / name
                original = path.read_bytes()
                path.write_bytes(b"different content\n")
                self.assertIn(f"checksum mismatch: {name}", self.verify().stderr)
                self.update_bundle()
                self.assertIn(f"release evidence does not match bundle: {name}", self.verify().stderr)
                path.write_bytes(original)
                self.update_bundle()

    def test_v7_rejects_mismatched_native_launcher_metadata(self):
        entry = self.metadata["components"][LAUNCH]
        for changed in ({**entry, "path": ADMIN_PATH},
                        {**entry, "buildInfo": self.metadata["components"][ADMIN]["buildInfo"]}):
            with self.subTest(changed=changed):
                self.metadata["components"][LAUNCH] = changed
                self.update_bundle()
                self.assertIn("release evidence does not match bundle", self.verify().stderr)

    def test_v6_includes_verified_native_admin(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        self.assertEqual(set(self.metadata["components"]), set(V6_COMPONENTS))
        self.assertEqual({path.name for path in (self.bundle / "bin").iterdir()}, {"iori", ADMIN})
        admin = self.bundle / ADMIN_PATH
        self.assertEqual(admin.stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.bundle / "oci" / ADMIN).exists())
        build_info = self.bundle / "evidence/iori-admin.go-version-m.txt"
        digest = hashlib.sha256(admin.read_bytes()).hexdigest()
        self.assertEqual(self.metadata["components"][ADMIN], {
            "path": ADMIN_PATH, "sha256": digest,
            "buildInfo": {
                "path": "evidence/iori-admin.go-version-m.txt", "sha256": hashlib.sha256(build_info.read_bytes()).hexdigest(),
            },
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{ADMIN} sha256:{digest}", result.stdout)
        self.assertEqual(self.render("workload-readback").returncode, 0)

    def test_v6_rejects_missing_native_admin(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        self.remove_component(ADMIN)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render().returncode, 1)

    def test_v6_rejects_tampered_native_admin_even_if_checksums_are_updated(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        admin = self.bundle / ADMIN_PATH
        admin.write_bytes(b"different native admin\n")
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("checksum mismatch: bin/iori-admin", result.stderr)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release evidence does not match bundle: bin/iori-admin", result.stderr)

    def test_v6_requires_the_exact_native_binary_inventory(self):
        self.downgrade_to_v6()
        admin = self.bundle / ADMIN_PATH
        original = self.root / ADMIN
        admin.rename(original)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected native binary inventory", result.stderr)
        original.rename(admin)
        (admin.parent / "other-cli").write_bytes(b"undeclared executable\n")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected native binary inventory", result.stderr)

    def test_v6_rejects_native_admin_without_executable_mode(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        (self.bundle / ADMIN_PATH).chmod(0o644)
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid CLI mode: iori-admin", result.stderr)

    def test_v6_rejects_mismatched_native_admin_metadata(self):
        self.downgrade_to_v6()
        self.assertEqual(self.metadata["version"], 6)
        exact = self.metadata["components"][ADMIN]
        for entry in ({**exact, "path": "bin/iori"}, {**exact, "sha256": "b" * 64},
                      {**exact, "digest": "sha256:" + exact["sha256"]},
                      {**exact, "buildInfo": self.metadata["components"]["iori"]["buildInfo"]}):
            with self.subTest(entry=entry):
                self.metadata["components"][ADMIN] = entry
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stderr, "invalid native component metadata|release evidence does not match bundle")

    def test_rejects_unknown_or_noninteger_versions(self):
        for version in (8, "7", 7.0, True):
            with self.subTest(version=version):
                self.metadata["version"] = version
                self.update_bundle()
                self.assertIn("release metadata does not match requested component profile", self.verify().stderr)
                self.assertIn("unsupported component release metadata", self.render().stderr)

    def test_v5_includes_verified_workload_reader_and_database_contract(self):
        self.downgrade_to_v5()
        self.assertEqual(set(self.metadata["components"]), set(V5_COMPONENTS))
        data = (self.bundle / WORKLOAD_CONTRACT).read_bytes()
        source = SCRIPTS.parent / "deploy/postgresql/20261204090000_workload_readback.sql"
        self.assertEqual(data, source.read_bytes())
        self.assertEqual(self.metadata["contracts"]["workloadReadback"], {
            "path": WORKLOAD_CONTRACT, "sha256": hashlib.sha256(data).hexdigest(),
        })
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{WORKLOAD} {self.metadata['components'][WORKLOAD]['digest']}", result.stdout)

    def test_v5_requires_exact_workload_reader_inventory(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render("workload-readback").returncode, 1)

    def test_v5_rejects_invalid_database_contract_metadata(self):
        self.downgrade_to_v5()
        contracts = self.metadata["contracts"]
        exact = contracts["workloadReadback"]
        for entry in (None, {**exact, "path": "contracts/other.sql"}, {**exact, "sha256": "b" * 64},
                      {**exact, "unrecognized": True}):
            with self.subTest(entry=entry):
                if entry is None:
                    del contracts["workloadReadback"]
                else:
                    contracts["workloadReadback"] = entry
                self.update_bundle()
                result = self.verify()
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stderr, "unexpected release contract|release evidence does not match bundle")

    def test_v5_rejects_unlisted_contract_and_changed_database_contract_contents(self):
        self.downgrade_to_v5()
        unexpected = self.bundle / "contracts/unlisted.sql"
        unexpected.write_text("unlisted\n", encoding="ascii")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release contract inventory", result.stderr)
        unexpected.unlink()
        with (self.bundle / WORKLOAD_CONTRACT).open("ab") as contract:
            contract.write(b"-- changed after release evidence was generated\n")
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release evidence does not match bundle", result.stderr)

    def test_v4_includes_verified_vault_role_owner(self):
        self.downgrade_to_v4()
        self.assertEqual(self.metadata["version"], 4)
        self.assertEqual(set(self.metadata["components"]), set(V4_COMPONENTS))
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{OWNER} {self.metadata['components'][OWNER]['digest']}", result.stdout)
        result = self.render("workload-readback")
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{WORKLOAD} is absent from component release metadata version 4", result.stderr)

    def test_v4_rejects_v5_database_contract(self):
        self.downgrade_to_v5()
        self.remove_component(WORKLOAD)
        self.metadata["version"] = 4
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release contract inventory", result.stderr)

    def test_v4_rejects_absent_owner(self):
        self.downgrade_to_v4()
        self.remove_component(OWNER)
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected release components", result.stderr)
        self.assertEqual(self.render().returncode, 1)

    def test_v4_requires_both_kaname_contracts(self):
        self.downgrade_to_v4()
        self.remove_kaname_contracts()
        self.update_bundle()
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Kaname installation and catalog contracts must be present together", result.stderr)

    def test_v1_to_v3_keep_their_component_inventories(self):
        # Early v3 packages and their predecessors did not contain the Kaname contracts.
        self.downgrade_to_v4()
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

    def test_workload_reader_renders_two_private_services_and_protected_material(self):
        result = self.render("workload-readback")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, reader, publisher = json.loads(result.stdout)["items"]
        self.assertEqual((deployment["kind"], reader["kind"], publisher["kind"]), ("Deployment", "Service", "Service"))
        self.assertEqual(deployment["metadata"]["name"], WORKLOAD)
        for service, name, port_name, port in ((reader, WORKLOAD, "reader", 8443),
                                                (publisher, f"{WORKLOAD}-publisher", "publisher", 9443)):
            self.assertEqual(service["metadata"]["name"], name)
            self.assertEqual(service["spec"]["type"], "ClusterIP")
            self.assertEqual(service["spec"]["selector"], deployment["spec"]["selector"]["matchLabels"])
            self.assertEqual(service["spec"]["ports"], [{"name": port_name, "port": port, "targetPort": port_name, "protocol": "TCP"}])
        pod = deployment["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        self.assertEqual(pod["volumes"], [{"name": "material", "secret": {
            "secretName": f"{WORKLOAD}-material", "defaultMode": 0o440,
        }}])
        container, = pod["containers"]
        digest = self.metadata["components"][WORKLOAD]["digest"]
        self.assertEqual(container["image"], f"registry.example/{WORKLOAD}@{digest}")
        self.assertEqual(container["ports"], [{"name": "reader", "containerPort": 8443, "protocol": "TCP"},
                                              {"name": "publisher", "containerPort": 9443, "protocol": "TCP"}])
        mount = "/var/run/iori/workload-readback"
        self.assertEqual(container["args"], ["--config", f"{mount}/config.json"])
        self.assertEqual(container["volumeMounts"], [{"name": "material", "mountPath": mount, "readOnly": True}])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_workload_reader_names_have_space_for_publisher_service(self):
        result = self.render("workload-readback", "--name", "a" * 53, "--secret", "owner-tls")
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment, reader, publisher = json.loads(result.stdout)["items"]
        self.assertEqual(reader["metadata"]["name"], "a" * 53)
        self.assertEqual(publisher["metadata"]["name"], "a" * 53 + "-publisher")
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["volumes"][0]["secret"]["secretName"], "owner-tls")
        self.assertEqual(self.render("workload-readback", "--name", "a" * 54).returncode, 2)

    def assert_signed_evidence_requires_component(self, components):
        prepare_index = runpy.run_path(str(SCRIPTS / "release-evidence.py"))["prepare_index"]
        evidence = self.root / "release-evidence"
        (evidence / "sbom").mkdir(parents=True)
        (evidence / "provenance").mkdir()
        args = argparse.Namespace(bundle=self.bundle, evidence=evidence, revision=REVISION)
        for directory, suffix in (("sbom", ".spdx.json"), ("provenance", ".sigstore.json")):
            with self.subTest(directory=directory):
                for name in components[:-1]:
                    (evidence / directory / (name + suffix)).touch()
                with self.assertRaisesRegex(ValueError, f"unexpected {directory} inventory"):
                    prepare_index(args, None, None, [], self.root)
                (evidence / directory / (components[-1] + suffix)).touch()

    def test_v4_signed_evidence_requires_owner_sbom_and_provenance(self):
        self.downgrade_to_v4()
        self.assert_signed_evidence_requires_component(V4_COMPONENTS)

    def test_v5_signed_evidence_requires_workload_reader_sbom_and_provenance(self):
        self.downgrade_to_v5()
        self.assert_signed_evidence_requires_component(V5_COMPONENTS)

    def test_v6_signed_evidence_requires_admin_sbom_and_provenance(self):
        self.downgrade_to_v6()
        self.assert_signed_evidence_requires_component(V6_COMPONENTS)

    def test_v7_signed_evidence_requires_launcher_sbom_and_provenance(self):
        self.assert_signed_evidence_requires_component(COMPONENTS)

    def assert_sbom_build_scans_every_component(self, components):
        build = runpy.run_path(str(SCRIPTS / "build-release-sbom.py"))["build"]
        output = self.root / "sbom-output"
        scanned = []

        def generate(_scanner, _config, _environment, _bundle, name, entry, revision, go_version, _timestamp):
            self.assertEqual(entry, self.metadata["components"][name])
            self.assertEqual(revision, REVISION)
            self.assertEqual(go_version, "go1.26.8")
            scanned.append(name)
            return json.dumps({"fixture": name})

        with patch.dict(build.__globals__, {"install_scanner": lambda *_: (None, None, None), "generate": generate}):
            self.assertEqual(build(self.bundle, REVISION, None, output), output)
        self.assertEqual(scanned, sorted(components))
        self.assertEqual({path.name for path in output.iterdir()}, {f"{name}.spdx.json" for name in components})

    def test_v5_sbom_build_scans_every_component(self):
        self.downgrade_to_v5()
        self.assert_sbom_build_scans_every_component(V5_COMPONENTS)

    def test_v6_sbom_build_scans_every_component(self):
        self.downgrade_to_v6()
        self.assert_sbom_build_scans_every_component(V6_COMPONENTS)

    def test_v7_sbom_build_scans_every_component(self):
        self.assert_sbom_build_scans_every_component(COMPONENTS)


if __name__ == "__main__":
    unittest.main()
