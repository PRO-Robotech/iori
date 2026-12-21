#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify the pinned Kaname source patch and compare two built OCI layouts."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "build_kind_kaname_oci", Path(__file__).with_name("build-kind-kaname-oci.py")
)
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)

REVISION = "f564026b1a9776b19a08a781a6ddbbd8fe239764"
PATCH_LABEL = "io.iori.kaname.patch.digest"
ALPINE_DIFF_ID = "sha256:74d97c428c51a828f9051a7a40a53ff1fc99e54fc30323ce36760701b0b7f711"
PLATFORM = {"os": "linux", "architecture": "amd64"}
ORIGINAL = 'package sample\n\nvar value = "before"\n'
UPDATED = ORIGINAL.replace('"before"', '"after"')
MODIFICATION = (
    b"diff --git a/internal/sample.go b/internal/sample.go\n"
    b"--- a/internal/sample.go\n"
    b"+++ b/internal/sample.go\n"
    b"@@ -1,3 +1,3 @@\n"
    b" package sample\n"
    b" \n"
    b'-var value = "before"\n'
    b'+var value = "after"\n'
)


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class KanameSourceTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="kaname-source-test-")))
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()

    def git(self, repository, *args):
        return subprocess.check_output(["git", "-C", str(repository), *args], env=BUILD.git_environment(self.root))

    def test_verified_patch_applies_to_linked_worktree_export(self):
        repository = self.root / "kaname"
        repository.mkdir()
        (repository / "internal").mkdir()
        (repository / "internal/sample.go").write_text(ORIGINAL)
        self.git(repository, "init", "--quiet", "--object-format=sha1", "--template=")
        self.git(repository, "add", "internal/sample.go")
        self.git(repository, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
        revision = self.git(repository, "rev-parse", "HEAD").decode().strip()
        epoch = int(self.git(repository, "show", "-s", "--format=%ct", revision))
        worktree = self.root / "linked"
        self.git(repository, "worktree", "add", "--quiet", "--detach", str(worktree), revision)
        (worktree / "internal/sample.go").write_text(UPDATED)
        (worktree / "internal/added.go").write_text("package sample\n")
        self.git(worktree, "add", "-N", "internal/added.go")
        patch = self.root / "fixture.patch"
        patch.write_bytes(self.git(worktree, "diff", "--binary", revision))

        (repository / ".git/info").mkdir(exist_ok=True)
        (repository / ".git/info/attributes").write_text("internal/sample.go export-ignore\n")
        (worktree / "internal/sample.go").write_text("dirty checkout\n")
        hostile_env = {
            "GIT_DIR": str(self.root / "incorrect.git"),
            "GIT_WORK_TREE": str(repository),
            "GIT_OBJECT_DIRECTORY": str(self.root / "incorrect-objects"),
            "PATH": str(self.root),
        }
        with (
            mock.patch.multiple(BUILD, REVISION=revision, PATCH=patch, PATCH_DIGEST="sha256:" + digest(patch)),
            mock.patch.dict(os.environ, hostile_env),
        ):
            source, actual_epoch = BUILD.prepare_source(worktree, self.scratch)
        self.assertEqual(actual_epoch, epoch)
        self.assertEqual((source / "internal/sample.go").read_text(), UPDATED)
        self.assertEqual((source / "internal/added.go").read_text(), "package sample\n")
        self.assertFalse((source / ".git").exists())
        self.assertEqual((worktree / "internal/sample.go").read_text(), "dirty checkout\n")

    def test_digest_mismatch_stops_before_export(self):
        patch = self.root / "changed.patch"
        patch.write_bytes(MODIFICATION)
        with mock.patch.object(BUILD, "PATCH", patch), mock.patch.object(BUILD, "export_source") as export:
            with self.assertRaisesRegex(ValueError, r"Unexpected digest for changed\.patch"):
                BUILD.prepare_source(self.root, self.scratch)
            export.assert_not_called()

    def test_rejects_a_shifted_hunk_and_diverged_context(self):
        source = self.scratch / "source"
        (source / "internal").mkdir(parents=True)
        sample = source / "internal/sample.go"
        sample.write_text(ORIGINAL)
        for patch in (MODIFICATION.replace(b"@@ -1,3 +1,3 @@", b"@@ -2,3 +2,3 @@"),
                      MODIFICATION.replace(b" package sample", b" package other")):
            with self.assertRaisesRegex(ValueError, "does not apply exactly"):
                BUILD.apply_source_patch(source, patch)
            self.assertEqual(sample.read_text(), ORIGINAL)

    def test_only_the_pinned_new_migrations_are_allowed(self):
        source = self.scratch / "source"
        source.mkdir()
        path = BUILD.TOTP_MIGRATION
        create = (b"diff --git a/" + path + b" b/" + path +
                  b"\nnew file mode 100644\n--- /dev/null\n+++ b/" + path + b"\n@@ -0,0 +1 @@\n+SELECT 1;\n")
        with self.assertRaisesRegex(ValueError, "may only touch"):
            BUILD.apply_source_patch(source, create.replace(path, b"internal/migrations/other.sql"))
        for migration in BUILD.PATCH_MIGRATIONS:
            with self.subTest(migration=migration):
                with self.assertRaisesRegex(ValueError, "may only be added once"):
                    BUILD.apply_source_patch(source, MODIFICATION.replace(b"internal/sample.go", migration))
                if migration == BUILD.GRANT_MIGRATION:
                    with self.assertRaisesRegex(ValueError, "incomplete Kaname Iori grant contract"):
                        BUILD.apply_source_patch(source, create.replace(path, migration))
                    continue
                if migration == BUILD.WITHDRAWAL_MIGRATION:
                    with self.assertRaisesRegex(ValueError, "incomplete Kaname Iori environment withdrawal contract"):
                        BUILD.apply_source_patch(source, create.replace(path, migration))
                    continue
                BUILD.apply_source_patch(source, create.replace(path, migration))
                self.assertEqual((source / migration.decode("ascii")).read_bytes(), b"SELECT 1;\n")

    def test_grant_contract_is_atomic_and_pinned_on_both_sides(self):
        source = self.scratch / "contract"
        source.mkdir()
        migration = BUILD.GRANT_MIGRATION
        create = (b"diff --git a/" + migration + b" b/" + migration +
                  b"\nnew file mode 100644\n--- /dev/null\n+++ b/" + migration + b"\n@@ -0,0 +1 @@\n+SELECT 1;\n")
        pins = {}
        edits = []
        self.assertEqual(len(BUILD.CHILD_REGISTRATION_CONTRACT), 5)
        for name in BUILD.CHILD_REGISTRATION_CONTRACT:
            path = source / name.decode()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(ORIGINAL)
            pins[name] = (digest(path), hashlib.sha256(UPDATED.encode()).hexdigest())
            edits.append(MODIFICATION.replace(b"internal/sample.go", name))
        complete = create + b"".join(edits)
        for partial in (create + b"".join(edits[:-1]), b"".join(edits)):
            with self.assertRaisesRegex(ValueError, "incomplete Kaname Iori grant contract"):
                BUILD.apply_source_patch(source, partial)
        with self.assertRaisesRegex(ValueError, "unexpected source"):
            BUILD.apply_source_patch(source, complete)
        with mock.patch.object(BUILD, "CHILD_REGISTRATION_CONTRACT", pins):
            with self.assertRaisesRegex(ValueError, "unexpected result"):
                BUILD.apply_source_patch(source, complete.replace(b'"after"', b'"changed"', 1))
            for name in pins:
                (source / name.decode()).write_text(ORIGINAL)
            (source / migration.decode()).unlink()
            BUILD.apply_source_patch(source, complete)
        for name in pins:
            self.assertEqual((source / name.decode()).read_text(), UPDATED)
        with self.assertRaisesRegex(ValueError, "may only touch Go files"):
            BUILD.apply_source_patch(source, MODIFICATION.replace(b"internal/sample.go", b"pkg/api/unrelated.pb.go"))

    def test_historical_migration_is_an_exact_in_place_transformation(self):
        source = self.scratch / "source"
        historical = source / BUILD.PROJECT_MIGRATION.decode("ascii")
        historical.parent.mkdir(parents=True)
        historical.write_text(ORIGINAL)
        edit = MODIFICATION.replace(b"internal/sample.go", BUILD.PROJECT_MIGRATION)
        with self.assertRaisesRegex(ValueError, "unexpected source"):
            BUILD.apply_source_patch(source, edit)
        before = digest(historical)
        with mock.patch.object(BUILD, "PROJECT_ORIGINAL", before):
            with self.assertRaisesRegex(ValueError, "unexpected result"):
                BUILD.apply_source_patch(source, edit)
        after = digest(historical)
        self.assertNotEqual(before, after)
        historical.write_text(ORIGINAL)
        with mock.patch.multiple(BUILD, PROJECT_ORIGINAL=before, PROJECT_RESULT=after):
            BUILD.apply_source_patch(source, edit)
            self.assertEqual(digest(historical), after)
            with self.assertRaisesRegex(ValueError, "unexpected source"):
                BUILD.apply_source_patch(source, edit)

    def test_deployment_roster_is_a_single_pinned_test_change(self):
        source = self.scratch / "source"
        path = source / BUILD.DEPLOY_ROSTER.decode("ascii")
        path.parent.mkdir(parents=True)
        path.write_text(ORIGINAL)
        patch = MODIFICATION.replace(b"internal/sample.go", BUILD.DEPLOY_ROSTER)
        with self.assertRaisesRegex(ValueError, "unexpected source"):
            BUILD.apply_source_patch(source, patch)
        with self.assertRaisesRegex(ValueError, "may only touch"):
            BUILD.apply_source_patch(source, MODIFICATION.replace(b"internal/sample.go", b"deploy/interactive_client_chart_test.go"))
        with mock.patch.object(BUILD, "ROSTER_ORIGINAL", digest(path)):
            with self.assertRaisesRegex(ValueError, "unexpected result"):
                BUILD.apply_source_patch(source, patch)
        expected = digest(path)
        path.write_text(ORIGINAL)
        with mock.patch.multiple(BUILD, ROSTER_ORIGINAL=digest(path), ROSTER_RESULT=expected):
            BUILD.apply_source_patch(source, patch)
            self.assertEqual(digest(path), expected)

    def test_rejects_outside_paths_and_nonregular_updates(self):
        source = self.scratch / "source"
        (source / "internal").mkdir(parents=True)
        sample = source / "internal/sample.go"
        sample.write_text(ORIGINAL)
        (source / "sample.go").write_text(ORIGINAL)
        (source / "internal/existing.go").symlink_to("../sample.go")
        symlink = b"""diff --git a/internal/link.go b/internal/link.go
new file mode 120000
--- /dev/null
+++ b/internal/link.go
@@ -0,0 +1 @@
+sample.go
"""
        for patch, error in (
            (MODIFICATION.replace(b"internal/sample.go", b"sample.go"), "may only touch Go files"),
            (MODIFICATION.replace(b"internal/sample.go", b"internal/../sample.go"), "may only touch Go files"),
            (MODIFICATION.replace(b"a/internal/sample.go", b"a/sample.go"), "does not apply exactly"),
            (MODIFICATION.replace(b"internal/sample.go", b"internal/existing.go"), "Symbolic link in Kaname patch path"),
            (symlink, "may only change regular files"),
        ):
            with self.subTest(patch=patch), self.assertRaisesRegex(ValueError, error):
                BUILD.apply_source_patch(source, patch)
            self.assertEqual(sample.read_text(), ORIGINAL)
            self.assertEqual((source / "sample.go").read_text(), ORIGINAL)
            self.assertFalse((source / "internal/link.go").is_symlink())

    def test_patch_digest_in_oci_config_and_manifest(self):
        base, app = self.root / "base", self.root / "app"
        base.write_bytes(b"base")
        app.write_bytes(b"app")
        layout = self.root / "oci"
        manifest_digest = BUILD.assemble(layout, base, app, 0)
        blobs = layout / "blobs/sha256"
        manifest = json.loads((blobs / manifest_digest.removeprefix("sha256:")).read_bytes())
        config = json.loads((blobs / manifest["config"]["digest"].removeprefix("sha256:")).read_bytes())
        self.assertRegex(BUILD.PATCH_DIGEST, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(manifest["annotations"][PATCH_LABEL], BUILD.PATCH_DIGEST)
        self.assertEqual(config["config"]["Labels"][PATCH_LABEL], BUILD.PATCH_DIGEST)


    def test_mail_key_is_consumed_only_by_mail_operations(self):
        # The pinned upstream has no baokeys package. Inspect all production
        # additions in the base patch and both native overlays in order.
        _, overlays = BUILD.native_runtime_patches()
        server, key = [], []
        for patch in [BUILD.PATCH.read_bytes(), *(raw for _, raw, _ in overlays)]:
            for change in patch.decode().split("diff --git ")[1:]:
                path = change.split(" b/", 1)[0].removeprefix("a/")
                additions = [line[1:] for line in change.splitlines() if line.startswith("+") and not line.startswith("+++ ")]
                if path.startswith("cmd/kaname/") and not path.endswith("_test.go"):
                    server.extend(additions)
                if path == "internal/baokeys/mail_code.go":
                    key.extend(additions)
        bootstrap = "\n".join(server)
        mail = "\n".join(key)
        self.assertIn("mailCodes := baokeys.NewMailCodeAgent()", bootstrap)
        self.assertIn("buildLoginLane(ctx, cfg, mailCodes,", bootstrap)
        self.assertNotIn(".ReadMailCodeKey(", bootstrap)
        self.assertNotIn(".WaitReady(", bootstrap)
        self.assertNotIn("WaitReady(", mail)
        self.assertIn("func (a *MailCodeAgent) ReadMailCodeKey(", mail)
        self.assertEqual(mail.count("a.transport.RoundTrip("), 1)
        self.assertIn("domain.ErrMailCodeUnavailable", mail)

    def test_native_runtime_manifest_is_pinned_in_config_and_manifest(self):
        _raw, patches = BUILD.native_runtime_patches()
        self.assertEqual([name for name, _, _ in patches],
                         ["native-wrapping-key-files.patch", "native-model-publication.patch"])
        base, app = self.root / "base", self.root / "app"
        base.write_bytes(b"base")
        app.write_bytes(b"app")
        layout = self.root / "native"
        manifest_digest = BUILD.assemble(layout, base, app, 0, native_publication=True)
        blobs = layout / "blobs/sha256"
        manifest = json.loads((blobs / manifest_digest.removeprefix("sha256:")).read_bytes())
        config = json.loads((blobs / manifest["config"]["digest"].removeprefix("sha256:")).read_bytes())
        expected = "sha256:" + digest(BUILD.NATIVE_RUNTIME)
        self.assertEqual(manifest["annotations"][BUILD.NATIVE_LABEL], expected)
        self.assertEqual(config["config"]["Labels"][BUILD.NATIVE_LABEL], expected)

    def test_native_patch_fails_if_it_changes_an_unapproved_file(self):
        source = self.scratch / "native-scope"
        (source / "internal").mkdir(parents=True)
        original = source / "internal/sample.go"
        original.write_text(ORIGINAL)
        with self.assertRaisesRegex(ValueError, "exact regular-file scope"):
            BUILD.apply_source_patch(source, MODIFICATION, expected_paths={b"cmd/migrator/model.go"})
        self.assertEqual(original.read_text(), ORIGINAL)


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
        self.assertEqual(app_config["Labels"][PATCH_LABEL], BUILD.PATCH_DIGEST)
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
    parser.add_argument("layout", type=Path, nargs="?")
    parser.add_argument("repeat", type=Path, nargs="?")
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("--source-only", action="store_true", help="run synthetic checks without built images")
    args = parser.parse_args()
    image_args = (args.layout, args.repeat, args.reference)
    selection = ["KanameSourceTest"]
    if args.source_only:
        if any(image_args):
            parser.error("--source-only takes no layout or reference directories")
    else:
        if not all(image_args):
            parser.error("layout, repeat, and reference are required without --source-only")
        KanameImageTest.layout, KanameImageTest.repeat, KanameImageTest.reference = image_args
        selection.append("KanameImageTest")
    unittest.main(argv=[parser.prog, *selection], verbosity=2)
