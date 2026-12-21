#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise unsigned builder inputs with a synthetic release bundle."""

import argparse
import base64
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPTS = Path(__file__).resolve().parent
SCRIPT = SCRIPTS / "release-evidence.py"
EVIDENCE = runpy.run_path(str(SCRIPT))
VERIFY = runpy.run_path(str(SCRIPTS / "verify-release-components.py"))["verify"]
WRITE_IMAGE = runpy.run_path(str(SCRIPTS / "build-release-oci.py"))["write_image"]
REVISION = "0123456789abcdef0123456789abcdef01234567"
SOURCE = "git+https://example.invalid/iori.git"
BUILD_TYPE = "urn:example:iori:build"
BUILDER = "urn:example:iori:builder"
IMAGES = ("iori-migrate", "iori-portal", "iori-registry-owner")


class ReleaseBuilderInputsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        self.output = self.root / "unsigned"
        self.policy_path = self.root / "policy.json"
        self.metadata_path = self.root / "run.json"
        self.policy = {
            "version": 1, "sourceUri": SOURCE, "buildType": BUILD_TYPE, "builderId": BUILDER,
            "externalParameters": {"release": True}, "signatureLog": "private",
            "buildKeyFile": str(self.root / "build.pub"), "releaseKeyFile": str(self.root / "release.pub"),
        }
        self.metadata = {
            "buildDefinition": {
                "buildType": BUILD_TYPE, "externalParameters": {"release": True},
                "internalParameters": {"goVersion": "go1.26.12"},
                "resolvedDependencies": [
                    {"uri": SOURCE, "digest": {"gitCommit": REVISION}},
                    {"uri": "pkg:golang/example.invalid/lib@v1.0.0", "digest": {"sha256": "f" * 64}},
                ],
            },
            "runDetails": {"builder": {"id": BUILDER}, "metadata": {"invocationId": "fixture-build-1"}},
        }
        self.policy_path.write_text(json.dumps(self.policy))
        self.metadata_path.write_text(json.dumps(self.metadata))
        self.release = self.make_bundle()

    def make_bundle(self):
        def evidence(path, content):
            destination = self.bundle / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
            return {"path": path, "sha256": hashlib.sha256(content).hexdigest()}

        platform = {"os": "linux", "architecture": "amd64"}
        components = {"iori": evidence("bin/iori", b"fixture executable\n")}
        (self.bundle / "bin/iori").chmod(0o755)
        for name in IMAGES:
            binary = self.root / name
            binary.write_bytes(f"fixture executable for {name}\n".encode())
            components[name] = WRITE_IMAGE(self.bundle, name, binary, REVISION, 0, "1970-01-01T00:00:00Z")
        for name, component in components.items():
            component["buildInfo"] = evidence(f"evidence/{name}.go-version-m.txt", b"fixture build information\n")
        migration = "19700101000000_initial.sql"
        entry = evidence(f"migrations/{migration}", b"SELECT 1;\n")
        release = {
            "version": 2, "artifact": "iori-release-components", "sourceRevision": REVISION,
            "goVersion": "go1.26.12", "platform": platform, "components": components,
            "contracts": {
                "protobuf": evidence("contracts/iori.pb", b"fixture"),
                "openapi": evidence("contracts/openapi-v1.yaml", b"fixture"),
            },
            "dependencies": {
                "goMod": evidence("evidence/go.mod", b"module example.invalid/iori\n"),
                "goSum": evidence("evidence/go.sum", b""),
            },
            "migrations": {
                "registry": evidence("evidence/store-migrate.go", f"//go:embed migrations/{migration}\n".encode()),
                "latestVersion": "19700101000000", "files": [{"version": "19700101000000", **entry}],
            },
        }
        evidence("release.json", json.dumps(release).encode())
        self.update_checksums()
        return release

    def update_checksums(self):
        sums = self.bundle / "SHA256SUMS"
        lines = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(self.bundle)}\n"
                 for path in sorted(self.bundle.rglob("*")) if path.is_file() and path != sums]
        sums.write_text("".join(lines), encoding="ascii")

    def invoke(self, output=None, *, revision=REVISION, pass_metadata=True):
        command = [sys.executable, "-IB", SCRIPT, "prepare-builder-inputs", self.bundle, output or self.output,
                   "--revision", revision, "--policy", self.policy_path]
        if pass_metadata:
            command.extend(["--build-metadata", self.metadata_path])
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def args(self):
        return argparse.Namespace(bundle=self.bundle, evidence=self.output, policy=self.policy_path,
                                  build_metadata=self.metadata_path, revision=REVISION)

    def assert_rejected(self, message, **options):
        result = self.invoke(**options)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".iori-builder-*")), [])

    def test_native_and_oci_statements_match_signed_evidence_contract(self):
        sums = (self.bundle / "SHA256SUMS").read_bytes()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        index_path = self.output / "builder-inputs.json"
        self.assertEqual(result.stdout.strip(), str(index_path))
        index = json.loads(index_path.read_bytes())
        self.assertEqual(index_path.read_bytes(), EVIDENCE["encode"](index))
        self.assertEqual(index["version"], 1)
        self.assertEqual(index["sourceRevision"], REVISION)
        self.assertEqual(index["components"].keys(), self.release["components"].keys())
        self.assertEqual({path.name for path in self.output.iterdir()},
                         {"builder-inputs.json", *(f"{name}.json" for name in index["components"])})
        for name, subject in index["components"].items():
            with self.subTest(name=name):
                component = self.release["components"][name]
                if name == "iori":
                    self.assertEqual(subject["path"], "bin/iori")
                    self.assertEqual(subject["sha256"], component["sha256"])
                else:
                    digest = component["digest"].removeprefix("sha256:")
                    self.assertEqual(subject["path"], f"oci/{name}/blobs/sha256/{digest}")
                    self.assertEqual(subject["sha256"], digest)
                self.assertEqual(subject["sha256"], hashlib.sha256((self.bundle / subject["path"]).read_bytes()).hexdigest())
                self.assertEqual(subject["statement"], name + ".json")
                raw = (self.output / subject["statement"]).read_bytes()
                statement = json.loads(raw)
                self.assertEqual(raw, EVIDENCE["encode"](statement))
                self.assertEqual(statement["predicate"], self.metadata)
                envelope = {"payloadType": EVIDENCE["DSSE_TYPE"], "signatures": [{}],
                            "payload": base64.b64encode(raw)}
                EVIDENCE["verify_statement"](envelope, name, subject["sha256"], REVISION, self.policy)
        self.assertEqual((self.bundle / "SHA256SUMS").read_bytes(), sums)
        self.assertFalse(Path(self.policy["buildKeyFile"]).exists())
        self.assertFalse(Path(self.policy["releaseKeyFile"]).exists())

    def test_existing_verifier_runs_once(self):
        namespace = EVIDENCE["prepare_builder_inputs"].__globals__
        verify = Mock(wraps=VERIFY)
        loader = SimpleNamespace(run_path=lambda path: {"verify": verify})
        with patch.dict(namespace, {"runpy": loader}), contextlib.redirect_stdout(io.StringIO()):
            EVIDENCE["prepare_builder_inputs"](self.args())
        verify.assert_called_once_with(self.bundle, REVISION)

    def test_rejects_missing_invalid_and_conflicting_metadata(self):
        self.assert_rejected("requires --build-metadata", pass_metadata=False)
        self.metadata_path.unlink()
        self.assert_rejected("run.json")
        for invalid in ({}, self.metadata["buildDefinition"], {**self.metadata, "subject": []}):
            with self.subTest(invalid=tuple(invalid)):
                self.metadata_path.write_text(json.dumps(invalid))
                self.assert_rejected("invalid builder run metadata fields")
        self.metadata_path.write_text('{"buildDefinition": {}, "buildDefinition": {}, "runDetails": {}}')
        self.assert_rejected("duplicate JSON member")
        metadata = copy.deepcopy(self.metadata)
        metadata["buildDefinition"]["resolvedDependencies"] = {SOURCE: REVISION}
        self.metadata_path.write_text(json.dumps(metadata))
        self.assert_rejected("invalid builder run metadata structure")
        metadata = copy.deepcopy(self.metadata)
        metadata["runDetails"]["metadata"] = "fixture-build-1"
        self.metadata_path.write_text(json.dumps(metadata))
        self.assert_rejected("invalid builder run metadata field: metadata")

    def test_rejects_untrusted_build_claims(self):
        for field in ("builder", "build type", "parameters", "source", "source digest", "duplicate source"):
            with self.subTest(field=field):
                metadata = copy.deepcopy(self.metadata)
                definition = metadata["buildDefinition"]
                dependencies = definition["resolvedDependencies"]
                match field:
                    case "builder":
                        metadata["runDetails"]["builder"]["id"] = "urn:example:unknown"
                    case "build type":
                        definition["buildType"] = "urn:example:other"
                    case "parameters":
                        definition["externalParameters"]["release"] = 1
                    case "source":
                        dependencies[0]["uri"] = "git+https://example.invalid/other.git"
                    case "source digest":
                        dependencies[0]["digest"]["gitCommit"] = "f" * 40
                    case "duplicate source":
                        dependencies.append(dependencies[0])
                self.metadata_path.write_text(json.dumps(metadata))
                reason = "source revision mismatch" if "source" in field else "builder or parameters mismatch"
                self.assert_rejected(reason)

    def test_rejects_invalid_policy(self):
        self.policy_path.write_text(json.dumps({**self.policy, "version": 2}))
        self.assert_rejected("invalid release policy version")
        self.policy_path.write_text(json.dumps({**self.policy, "sourceUri": "git+https://example.invalid/other.git"}))
        self.assert_rejected("source revision mismatch")
        self.policy_path.write_text(json.dumps({**self.policy, "signatureLog": "required"}))
        self.assert_rejected("signature log requires pinned Sigstore roots")

    def test_rejects_wrong_revision_and_component_digest(self):
        self.assert_rejected("expected a full Git commit SHA", revision="bad")
        revision = "a" * 40
        metadata = copy.deepcopy(self.metadata)
        metadata["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = revision
        self.metadata_path.write_text(json.dumps(metadata))
        self.assert_rejected("release metadata does not match", revision=revision)
        self.metadata_path.write_text(json.dumps(self.metadata))
        binary = self.bundle / "bin/iori"
        binary.write_bytes(b"changed native binary\n")
        self.assert_rejected("checksum mismatch: bin/iori")
        binary.write_bytes(b"fixture executable\n")
        component = self.release["components"][IMAGES[0]]
        manifest = self.bundle / component["path"] / "blobs/sha256" / component["digest"].removeprefix("sha256:")
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        self.update_checksums()
        self.assert_rejected(f"OCI blob digest mismatch: {IMAGES[0]}")

    def test_rejects_output_inside_bundle_and_existing_destination(self):
        inside = self.bundle / "unsigned"
        self.assert_rejected("must be outside the component bundle", output=inside)
        self.assertFalse(inside.exists())
        alias = self.root / "bundle-alias"
        alias.symlink_to(self.bundle, target_is_directory=True)
        self.assert_rejected("must be outside the component bundle", output=alias / "unsigned")
        self.output.mkdir()
        result = self.invoke()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("builder output already exists", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_failed_publication_exposes_no_partial_output(self):
        namespace = EVIDENCE["prepare_builder_inputs"].__globals__
        publish = EVIDENCE["publish_directory"]

        def collide(staging, destination):
            self.assertTrue((staging / "builder-inputs.json").is_file())
            destination.mkdir()
            publish(staging, destination)

        with patch.dict(namespace, {"publish_directory": collide}):
            with self.assertRaises(FileExistsError):
                EVIDENCE["prepare_builder_inputs"](self.args())
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(list(self.root.glob(".iori-builder-*")), [])

    def test_failure_during_statement_write_leaves_no_output(self):
        write = Path.write_bytes

        def fail_on_second_statement(path, content):
            if path.name == "iori-migrate.json":
                self.assertTrue((path.parent / "iori.json").is_file())
                raise OSError("fixture write failure")
            return write(path, content)

        with patch.object(Path, "write_bytes", fail_on_second_statement):
            with self.assertRaisesRegex(OSError, "fixture write failure"):
                EVIDENCE["prepare_builder_inputs"](self.args())
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".iori-builder-*")), [])


if __name__ == "__main__":
    unittest.main()
