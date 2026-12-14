#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).with_name("publish-project-image.sh")
REVISION = "a" * 40
IMAGE = "registry.example.org:5443/demo/application:build-123"
MANIFEST = b'{"schemaVersion":2}'
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
SUBJECT = IMAGE.rsplit(":", 1)[0] + "@" + DIGEST
FAKE_TOOL = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

tool, args = Path(sys.argv[0]).name, sys.argv[1:]
assert "COSIGN_REPOSITORY" not in os.environ or tool == "skopeo"
with Path(os.environ["PUBLISH_TEST_TRACE"]).open("a") as trace:
    trace.write(json.dumps([tool, *args]) + "\\n")
outcome = os.environ.get("PUBLISH_TEST_OUTCOME", "success")
if tool == "skopeo" and "inspect" in args:
    sys.stdout.buffer.write(b'wrong' if outcome == "wrong-archive" else b'{"schemaVersion":2}')
elif tool == "skopeo" and "copy" in args:
    if outcome == "copy-failed":
        sys.exit(1)
    digest = os.environ["PUBLISH_TEST_DIGEST"] if outcome != "wrong-copy" else "sha256:" + "0" * 64
    Path(args[args.index("--digestfile") + 1]).write_text(digest + "\\n")
    print("progress")
elif tool == "cosign" and args[0] == "sign":
    print("signature publication")
    sys.exit(1 if outcome == "sign-failed" else 0)
elif tool == "cosign" and args[0] == "verify":
    print("signature verification output")
    sys.exit(1 if outcome == "verify-failed" else 0)
else:
    sys.exit(1)
"""


class PublishImageTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.tools = self.root / "bin"
        self.tools.mkdir()
        for name in ("skopeo", "cosign"):
            tool = self.tools / name
            tool.write_text(FAKE_TOOL)
            tool.chmod(0o700)
        self.build = self.root / "build with spaces"
        self.build.mkdir()
        self.archive = self.build / "image.oci.tar"
        self.archive.write_bytes(MANIFEST)
        self.receipt = self.build / "receipt.json"
        self.receipt.write_text(json.dumps({
            "revision": REVISION, "image": IMAGE, "platform": "linux/amd64",
            "digest": DIGEST, "archive": "image.oci.tar",
        }))
        self.key = self.root / "verification key.pub"
        self.key.write_text("fixture")
        self.trace = self.root / "args.jsonl"

    def call(self, outcome="success", revision=REVISION, image=IMAGE, *, signing_config="", trusted_root=""):
        return subprocess.run(
            ["bash", str(SCRIPT), str(self.build), revision, image, "kms://build-key", str(self.key)],
            env={**os.environ, "PATH": f"{self.tools}:{os.environ['PATH']}",
                 "PUBLISH_TEST_TRACE": str(self.trace), "PUBLISH_TEST_DIGEST": DIGEST,
                 "PUBLISH_TEST_OUTCOME": outcome, "COSIGN_REPOSITORY": "foreign.example.org/signatures",
                 "IORI_IMAGE_SIGNING_CONFIG": signing_config, "IORI_IMAGE_TRUSTED_ROOT": trusted_root},
            capture_output=True, text=True, timeout=10,
        )

    def calls(self):
        if not self.trace.exists():
            return []
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_signs_and_verifies_the_exact_copied_digest(self):
        result = self.call()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SUBJECT + "\n")
        inspect, copy, sign, verify = self.calls()
        self.assertEqual(inspect[-3:], ["inspect", "--raw", f"oci-archive:{self.archive}"])
        self.assertIn("--preserve-digests", copy)
        self.assertEqual(copy[-2:], [f"oci-archive:{self.archive}", f"docker://{IMAGE}"])
        self.assertEqual(sign, ["cosign", "sign", "--yes", "--key", "kms://build-key", SUBJECT])
        self.assertEqual(verify, ["cosign", "verify", "--key", str(self.key), SUBJECT])

    def test_mismatched_commit_or_repository_refuses_any_registry_call(self):
        for arguments in ({"revision": "b" * 40}, {"image": "registry.example.org/demo/other:build-123"}):
            with self.subTest(arguments=arguments):
                result = self.call(**arguments)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [])

    def test_uses_the_same_private_trust_for_signing_and_read_back(self):
        config = self.root / "signing config.json"
        root = self.root / "trusted root.json"
        for file in (config, root):
            file.write_text("{}\n")

        # Refuse an incomplete profile before copying a tag into the registry.
        partial = self.call(signing_config=str(config))
        self.assertEqual(partial.returncode, 2)
        self.assertEqual(partial.stdout, "")
        self.assertEqual(self.calls(), [])

        complete = self.call(signing_config=str(config), trusted_root=str(root))
        self.assertEqual(complete.returncode, 0, complete.stderr)
        self.assertEqual(complete.stdout, SUBJECT + "\n")
        _, _, sign, verify = self.calls()
        self.assertEqual(sign[-5:], ["--signing-config", str(config), "--trusted-root", str(root), SUBJECT])
        self.assertEqual(verify[-3:], ["--trusted-root", str(root), SUBJECT])

    def test_failure_returns_no_reference_and_stops_at_the_failing_step(self):
        for outcome, status, calls in (
            ("wrong-archive", 3, 1), ("copy-failed", 4, 2), ("wrong-copy", 4, 2),
            ("sign-failed", 5, 3), ("verify-failed", 6, 4),
        ):
            with self.subTest(outcome=outcome):
                self.trace.unlink(missing_ok=True)
                result = self.call(outcome)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(self.calls()), calls)


if __name__ == "__main__":
    unittest.main()
