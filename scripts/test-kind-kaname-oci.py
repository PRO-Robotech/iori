#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify two built Kaname OCI layouts against each other and reference binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import tarfile
import unittest

REVISION = "f564026b1a9776b19a08a781a6ddbbd8fe239764"
ALPINE_DIFF_ID = "sha256:74d97c428c51a828f9051a7a40a53ff1fc99e54fc30323ce36760701b0b7f711"
PLATFORM = {"os": "linux", "architecture": "amd64"}


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class KanameImageTest(unittest.TestCase):
    def setUp(self):
        self.blobs = self.layout / "blobs/sha256"
        index = json.loads((self.layout / "index.json").read_bytes())
        self.descriptor, = index["manifests"]
        self.manifest = json.loads(self.blob(self.descriptor).read_bytes())
        self.config = json.loads(self.blob(self.manifest["config"]).read_bytes())

    def blob(self, descriptor):
        path = self.blobs / descriptor["digest"].removeprefix("sha256:")
        self.assertEqual(path.stat().st_size, descriptor["size"])
        self.assertEqual("sha256:" + digest(path), descriptor["digest"])
        return path

    def test_index_and_runtime_config(self):
        self.assertEqual(json.loads((self.layout / "oci-layout").read_bytes()), {"imageLayoutVersion": "1.0.0"})
        self.assertEqual(self.descriptor["platform"], PLATFORM)
        self.assertEqual(self.descriptor["annotations"]["org.opencontainers.image.ref.name"], "kaname")
        app_config = self.config["config"]
        self.assertEqual(app_config["User"], "65532:65532")
        self.assertEqual(app_config["Entrypoint"], ["/usr/local/bin/kaname"])
        self.assertEqual(app_config["Labels"]["org.opencontainers.image.revision"], REVISION)
        self.assertEqual(app_config["Labels"]["org.opencontainers.image.version"], REVISION[:8])
        self.assertEqual(app_config["Labels"], self.manifest["annotations"])
        self.assertEqual({key: self.config[key] for key in PLATFORM}, PLATFORM)

    def test_base_contains_shell_sleep_and_trusted_roots(self):
        base, app = self.manifest["layers"]
        self.assertEqual(base["digest"], ALPINE_DIFF_ID)
        self.assertEqual(self.config["rootfs"], {"type": "layers", "diff_ids": [ALPINE_DIFF_ID, app["digest"]]})
        with tarfile.open(self.blob(base), "r:") as layer:
            self.assertEqual(layer.extractfile("etc/alpine-release").read(), b"3.24.2\n")
            self.assertEqual(layer.getmember("bin/sh").linkname, "/bin/busybox")
            self.assertEqual(layer.getmember("bin/sleep").linkname, "/bin/busybox")
            self.assertIn(b"-----BEGIN CERTIFICATE-----", layer.extractfile("etc/ssl/certs/ca-certificates.crt").read())

    def test_app_contains_exact_binaries_and_revision_file(self):
        app = self.manifest["layers"][1]
        with tarfile.open(self.blob(app), "r:") as layer:
            marker = layer.getmember("etc/kacho/image-revision")
            self.assertEqual(marker.mode, 0o644)
            self.assertEqual(layer.extractfile(marker).read(), (REVISION + "\n").encode())
            for binary in ("kaname", "kaname-migrator"):
                with self.subTest(binary=binary):
                    item = layer.getmember(f"usr/local/bin/{binary}")
                    self.assertTrue(item.isfile())
                    self.assertEqual((item.uid, item.gid, item.mode), (0, 0, 0o755))
                    with layer.extractfile(item) as source:
                        self.assertEqual(hashlib.file_digest(source, "sha256").hexdigest(),
                                         digest(self.reference / binary))

    def test_repeat_build_is_byte_identical(self):
        def checksums(layout):
            return {path.relative_to(layout): digest(path) for path in layout.rglob("*") if path.is_file()}

        self.assertEqual(checksums(self.layout), checksums(self.repeat))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", type=Path)
    parser.add_argument("repeat", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    KanameImageTest.layout = args.layout
    KanameImageTest.repeat = args.repeat
    KanameImageTest.reference = args.reference
    unittest.main(argv=[parser.prog], verbosity=2)
