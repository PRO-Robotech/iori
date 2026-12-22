#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Проверяет публикацию набора OCI через локальный дублёр regctl."""

import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PUBLISHER = Path(__file__).resolve().with_name("publish-dockerhub.py")
REVISION = "7abd4aa6c2129bda9d5b12ffd1b374ec4f42b514"
REGISTRY = "docker.io/prorobotech"
DIGESTS = {
    "iori-adapter": "sha256:041f855c4474ad654c34f4940742ceef9ed58deff7424a0a66098f417efa0a69",
    "iori-admin": "sha256:9dfcb3c770d66338d2818dd64438c12f173b70a76695e9b924d6755b84b3036d",
    "iori-controller": "sha256:676185b4f31e0963b6e01a333ad0d8009ba49202474cc44c9b5010a99bfe81a7",
    "iori-api": "sha256:68e0cc470d45612151eb9707d9a5d6d0464fe9079130a68f97a969a46571b0af",
    "iori-launch-init": "sha256:f224aa02fc7cd2baf372cb1d2673be5e4616ae9a0167a89d64f03738c529bd41",
    "iori-vault-projection-owner": "sha256:b388a1c7b212b63764379c9e00ade135def7c7c254ccfe6d34b9604797a43752",
    "iori-wal-owner": "sha256:6de7c602add42d05914a8119520c3a7092c04b6ef366c60f7bc17a11f1f566b8",
    "iori-notes": "sha256:64c41a1fb8dc9ee74fb4b345477578636c23a0c1b53cede8f937963f9ca5bc83",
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
    if blob is not None and ref == os.environ.get("IORI_TEST_DELAYED_REF"):
        first_read = directory / "delayed"
        if not first_read.exists():
            first_read.touch()
            blob = None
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

    def run_publisher(self, *, root=None, publish=True, altered_ref="", denied_ref="", delayed_ref=""):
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
                "IORI_TEST_DELAYED_REF": delayed_ref,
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

    def test_transient_404_after_copy_retries_reads_only(self):
        name = "iori-wal-owner"
        for ref in (TAGS[name], DIGEST_REFS[name]):
            with self.subTest(ref=ref):
                self.state.write_text("{}", encoding="utf-8")
                (self.directory / "delayed").unlink(missing_ok=True)
                result, calls = self.run_publisher(delayed_ref=ref)
                self.assert_success(result)
                writes = [args[-1] for args in calls if args[:2] == ["image", "copy"]]
                self.assertCountEqual(writes, TAGS.values())
                start = next(i for i, args in enumerate(calls) if args[:2] == ["image", "copy"] and args[-1] == TAGS[name])
                reads = [args for args in calls[start + 1:] if args[-1] == ref]
                self.assertEqual(reads, [["manifest", "get", "--format", "raw-body", ref]] * 2)

    def test_verification_bounds_404_and_propagates_other_errors_immediately(self):
        verify = runpy.run_path(str(PUBLISHER))["verify_publication"]
        ref = TAGS["iori-wal-owner"]
        digest = DIGESTS["iori-wal-owner"]
        for copied, detail, attempts in (
            (True, "not found [http 404]", 5),
            (False, "not found [http 404]", 1),
            (True, "unauthorized", 1),
            (True, "request failed: internal error [http 500]", 1),
        ):
            failure = subprocess.CompletedProcess([], 1, b"", detail.encode())
            with self.subTest(detail=detail, copied=copied), mock.patch("time.sleep") as sleep, \
                    mock.patch("subprocess.run", return_value=failure) as read:
                with self.assertRaisesRegex(ValueError, "regctl manifest get"):
                    verify(ref, digest, just_copied=copied)
                self.assertEqual(read.call_count, attempts)
                self.assertEqual(sleep.call_args_list, [mock.call(i) for i in (1, 2, 4, 8)][:attempts - 1])
                self.assertTrue(all(c.args[0][1:3] == ["manifest", "get"] for c in read.call_args_list))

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
