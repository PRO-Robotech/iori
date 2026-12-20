#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Проверяет публикацию набора OCI через локальный дублёр regctl."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


PUBLISHER = Path(__file__).resolve().with_name("publish-dockerhub.py")
REVISION = "b13dea64d9b53780110cb03a11476fadee64a062"
REGISTRY = "docker.io/prorobotech"
DIGESTS = {
    "iori-adapter": "sha256:10e1558a91746b465a01fdacd8ea617ad3916b421fe8592968dad4e7b0d2e405",
    "iori-admin": "sha256:6504c13306be0e2b8dd01c8805d73bdab40dbc9954f10ae3985c6992eae9f3b2",
    "iori-controller": "sha256:54bbd1ee27dc2cf1345520e9de4d51558d15d097dca3f8de56497d526d8b4eb3",
    "iori-api": "sha256:44ffe09d486b0dd84348b70aa0ad8fb5500eecd7907e1832e9e9053ee904b0cc",
    "iori-launch-init": "sha256:7b935675ead85bbb38bcbd07cb69de4d1b105ab1e4aa56db45423ce91e59ca9d",
    "iori-vault-projection-owner": "sha256:d0eb1a9e8972474dfe706483db56437a1ee564ddbd9d827dfe79f0daf0b2d8cd",
    "iori-wal-owner": "sha256:c0532dafc389d9c4260d3b083e39e77a1d44523aa6e7e430748fd97d596e19fe",
    "iori-notes": "sha256:e0d2d4a18e921bb0065242d878cc96446f2947120e2a83b0fd9bf7c159cee722",
}
TAGS = {name: f"{REGISTRY}/{name}:{REVISION}" for name in DIGESTS}
DIGEST_REFS = {name: f"{REGISTRY}/{name}@{digest}" for name, digest in DIGESTS.items()}

REGCTL = r"""
import json
import os
from pathlib import Path
import sys

directory = Path(os.environ["IORI_TEST_REGISTRY"])
state = directory / "tags.json"
tags = json.loads(state.read_text(encoding="utf-8"))
args = sys.argv[1:]
with (directory / "calls.jsonl").open("a", encoding="utf-8") as log:
    print(json.dumps(args), file=log)

if len(args) == 4 and args[:2] == ["image", "copy"]:
    source, target = args[2:]
    layout, digest = source.removeprefix("ocidir://").rsplit("@sha256:", 1)
    blob = Path(layout) / "blobs" / "sha256" / digest
    if not source.startswith("ocidir://") or not blob.is_file():
        sys.exit(f"test regctl: invalid copy source {source}")
    tags[target] = str(blob)
    state.write_text(json.dumps(tags), encoding="utf-8")
elif len(args) == 5 and args[:4] == ["manifest", "get", "--format", "raw-body"]:
    ref = args[4]
    if ref == os.environ.get("IORI_TEST_DENIED_REF"):
        sys.exit(f"failed to get manifest {ref}: unauthorized")
    repo, separator, digest = ref.partition("@sha256:")
    if separator:
        manifests = [
            path for tag, path in tags.items()
            if tag.rsplit(":", 1)[0] == repo and Path(path).name == digest
        ]
        blob = manifests[0] if manifests else None
    else:
        blob = tags.get(ref)
    if blob is None:
        sys.exit(f'failed to get manifest {ref}: request failed: not found [http 404]: '
                 '{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}')
    if ref == os.environ.get("IORI_TEST_ALTER_REF"):
        blob = os.environ["IORI_TEST_ALTER_BLOB"]
    sys.stdout.buffer.write(Path(blob).read_bytes())
else:
    sys.exit(f"test regctl: unknown arguments {args}")
"""


class PublishTests(unittest.TestCase):
    oci_root: Path

    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="iori-dockerhub-test-")
        self.addCleanup(fixture.cleanup)
        self.directory = Path(fixture.name)
        self.state = self.directory / "tags.json"
        self.calls = self.directory / "calls.jsonl"
        self.state.write_text("{}", encoding="utf-8")
        regctl = self.directory / "regctl"
        regctl.write_text(f"#!{sys.executable} -IB\n{REGCTL}", encoding="utf-8")
        regctl.chmod(0o700)

    def manifest_blob(self, name):
        blob = DIGESTS[name].removeprefix("sha256:")
        return self.oci_root / name / "blobs" / "sha256" / blob

    def run_publisher(self, *, root=None, publish=True, altered_ref="", denied_ref=""):
        self.calls.unlink(missing_ok=True)
        command = [sys.executable, "-IB", str(PUBLISHER), str(root or self.oci_root)]
        if publish:
            command.append("--publish")
        result = subprocess.run(
            command,
            env={
                "HOME": str(self.directory),
                "PATH": str(self.directory),
                "IORI_TEST_REGISTRY": str(self.directory),
                "IORI_TEST_DENIED_REF": denied_ref,
                "IORI_TEST_ALTER_REF": altered_ref,
                "IORI_TEST_ALTER_BLOB": str(self.manifest_blob("iori-admin")),
            },
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        calls = []
        if self.calls.exists():
            calls = [
                json.loads(line)
                for line in self.calls.read_text(encoding="utf-8").splitlines()
            ]
        return result, calls

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual(result.stdout.splitlines(), DIGEST_REFS.values())

    def assert_failure(self, result, reason):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(reason, result.stderr)

    def test_local_validation(self):
        result, calls = self.run_publisher(publish=False)
        self.assert_success(result)
        self.assertEqual(calls, [])

    def test_publish_and_repeat(self):
        result, calls = self.run_publisher()
        self.assert_success(result)
        writes = [call for call in calls if call[:2] == ["image", "copy"]]
        self.assertCountEqual(writes, [
            ["image", "copy", f"ocidir://{self.oci_root / name}@{digest}", TAGS[name]]
            for name, digest in DIGESTS.items()
        ])
        expected_reads = {*TAGS.values(), *DIGEST_REFS.values()}
        reads = [call for call in calls if call[:4] == ["manifest", "get", "--format", "raw-body"]]
        self.assertEqual(len(calls), len(reads) + len(writes), calls)
        self.assertEqual({call[-1] for call in reads}, expected_reads)
        preflight = calls[:calls.index(writes[0])]
        self.assertEqual({call[-1] for call in preflight}, set(TAGS.values()))
        remote = self.state.read_text(encoding="utf-8")
        self.assertEqual(json.loads(remote), {
            TAGS[name]: str(self.manifest_blob(name)) for name in DIGESTS
        })

        result, calls = self.run_publisher()
        self.assert_success(result)
        self.assertTrue(
            all(call[:4] == ["manifest", "get", "--format", "raw-body"] for call in calls),
            calls,
        )
        self.assertEqual({call[4] for call in calls}, expected_reads)
        self.assertEqual(self.state.read_text(encoding="utf-8"), remote)

    def test_tag_collision_stops_before_any_copy(self):
        collision = TAGS["iori-wal-owner"]
        remote = json.dumps({collision: str(self.manifest_blob("iori-admin"))})
        self.state.write_text(remote, encoding="utf-8")

        result, calls = self.run_publisher()

        self.assert_failure(result, f"{collision} указывает на {DIGESTS['iori-admin']}")
        self.assertIn(["manifest", "get", "--format", "raw-body", collision], calls)
        self.assertFalse(any(call[:2] == ["image", "copy"] for call in calls), calls)
        self.assertEqual(self.state.read_text(encoding="utf-8"), remote)

    def test_unauthorized_is_not_an_empty_repository(self):
        denied = TAGS["iori-wal-owner"]
        result, calls = self.run_publisher(denied_ref=denied)
        self.assert_failure(result, "unauthorized")
        self.assertEqual(calls[-1], ["manifest", "get", "--format", "raw-body", denied])
        self.assertFalse(any(call[:2] == ["image", "copy"] for call in calls), calls)
        self.assertEqual(self.state.read_text(encoding="utf-8"), "{}")

    def test_changed_layer_stops_before_registry_access(self):
        root = self.directory / "oci"
        for name in DIGESTS:
            shutil.copytree(self.oci_root / name, root / name)
        manifest = json.loads(self.manifest_blob("iori-wal-owner").read_bytes())
        digest = manifest["layers"][0]["digest"]
        layer = root / "iori-wal-owner" / "blobs" / "sha256" / digest.removeprefix("sha256:")
        # Меняем один байт и сохраняем размер слоя из дескриптора.
        with layer.open("r+b") as stream:
            first_byte = stream.read(1)[0]
            stream.seek(0)
            stream.write(bytes([first_byte ^ 1]))

        result, calls = self.run_publisher(root=root)

        self.assert_failure(result, f"iori-wal-owner: контрольная сумма {layer.name}")
        self.assertEqual(calls, [])

    def test_changed_registry_response_after_copy(self):
        name = "iori-adapter"
        for ref in (TAGS[name], DIGEST_REFS[name]):
            with self.subTest(ref=ref):
                self.state.write_text("{}", encoding="utf-8")

                result, calls = self.run_publisher(altered_ref=ref)

                self.assert_failure(result, f"{ref} указывает на {DIGESTS['iori-admin']}")
                writes = [call for call in calls if call[:2] == ["image", "copy"]]
                self.assertTrue(writes, calls)
                self.assertEqual(writes[-1][-1], TAGS[name])
                self.assertEqual(calls[-1], ["manifest", "get", "--format", "raw-body", ref])

    def test_empty_layout_set_is_rejected(self):
        root = self.directory / "empty"
        root.mkdir()

        result, calls = self.run_publisher(root=root)

        self.assert_failure(result, "iori-adapter")
        self.assertEqual(calls, [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, metavar="ROOT")
    args = parser.parse_args()
    PublishTests.oci_root = args.root.resolve(strict=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PublishTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
