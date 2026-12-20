# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
from dataclasses import replace
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


VERIFIER = Path(__file__).with_name("verify_local.py")
VERIFY = runpy.run_path(str(VERIFIER))
PIN = VERIFY["BC521284"]


class LocalEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helpers = VERIFY["release_helpers"](VERIFY["HELPER_PATH"], PIN.helper_sha256)

    def test_current_helper_cannot_replace_archived_verifier(self):
        current = VERIFIER.resolve().parents[4] / "scripts/release-evidence.py"
        self.assertNotEqual(current, VERIFY["HELPER_PATH"])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            VERIFY["release_helpers"](current, PIN.helper_sha256)

    def test_each_local_candidate_binds_its_recorded_subjects(self):
        checked = set()
        for revision, pin in VERIFY["PINS"].items():
            with self.subTest(revision=revision):
                self.assertIs(VERIFY["select_pin"](revision), pin)
                self.assertNotIn(pin.request_sha256, checked)
                checked.add(pin.request_sha256)
                with VERIFY["open_directory"](VERIFIER.parent / pin.builder_dir) as directory:
                    components = self.helpers["COMPONENTS"][pin.package_version]
                    files = VERIFY["read_sidecars"](directory, components)
                spki = self.helpers["decode"](files["local-build.json"])["builderSPKISha256"]
                index, request, _ = VERIFY["verify_claims"](self.helpers, files, components, spki, pin)
                self.assertFalse(index["productionApproval"])
                self.assertFalse(index["trustedBuild"])
                self.assertEqual(len(request["subjects"]), pin.component_count)
                self.assertEqual({item["name"] for item in request["subjects"]}, set(components))
                for other in VERIFY["PINS"].values():
                    if other != pin:
                        with self.assertRaisesRegex(ValueError, "pinned build request digest mismatch"):
                            VERIFY["verify_claims"](self.helpers, files, components, spki, other)

    def test_missing_or_invalid_independent_fingerprint(self):
        for value in ("", "0" * 63, "F" * 64):
            with self.subTest(value=value), patch.dict(os.environ, {VERIFY["SPKI_ENV"]: value}):
                with self.assertRaisesRegex(ValueError, "independently obtained"):
                    VERIFY["fingerprint"]()

    def test_unsigned_helper_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "release-evidence.py"
            helper.write_text("raise RuntimeError('executed unchecked code')\n")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                VERIFY["release_helpers"](helper, PIN.helper_sha256)

    def test_cli_rejects_unpinned_revision_before_reading_evidence(self):
        self.assertIs(VERIFY["select_pin"](PIN.revision), PIN)
        with tempfile.TemporaryDirectory() as directory:
            for revision, reason in (
                (PIN.revision[:8], "expected a full lowercase source commit SHA"),
                (PIN.tree, "unknown candidate revision"),
            ):
                with self.subTest(revision=revision), patch.dict(os.environ, {VERIFY["SPKI_ENV"]: ""}):
                    result = subprocess.run(
                        [sys.executable, "-IB", str(VERIFIER), "--revision", revision,
                         "--directory", str(Path(directory) / "missing")],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(reason, result.stderr)

    def test_claims_reject_mixing_candidates(self):
        helpers = self.helpers
        sha256 = VERIFY["sha256"]
        components = helpers["COMPONENTS"][PIN.package_version]
        spki = sha256(b"fixture builder key")

        def claims(pin):
            request = helpers["encode"]({
                "kind": "IoriBuildReviewRequest", "package": pin.package, "productionApproval": False,
                "requestedVerification": {
                    "bundleMediaType": helpers["BUNDLE_TYPE"], "distinctBuildAndReleaseKeys": True,
                    "dssePayloadType": helpers["DSSE_TYPE"], "indexRequiresVerifiedProvenance": True,
                    "ownerApproval": None, "policy": None, "predicateType": helpers["PROVENANCE_TYPE"],
                    "signatureLog": "required", "statement": helpers["STATEMENT_TYPE"], "trustedRun": None,
                },
                "source": pin.source,
                "stand": {"acceptanceFile": pin.acceptance_file, "acceptanceSha256": pin.acceptance_sha256,
                          "runbookCommit": pin.runbook_commit, "bootstrapDigests": {}},
                "state": "PENDING_TRUSTED_BUILD", "subjects": [], "version": 1,
            })
            pin = replace(pin, request_sha256=sha256(request))
            bundle = b"fixture archive bundle"
            index = helpers["encode"]({
                "archiveSignatureSha256": sha256(bundle), "authority": "local-builder-only",
                "builderSPKISha256": spki, "components": dict.fromkeys(components),
                "kind": "IoriLocalBuilderEvidence",
                "observedBuild": {
                    "buildType": f"urn:iori:local:build-release-components:v{pin.package_version}",
                    "builderId": "urn:iori:local-build:ecdsa-p256:" + spki,
                    "externalParameters": {"entryPoint": "scripts/build-release-components.sh",
                                           "platform": "linux/amd64", "revision": pin.revision},
                    "sourceUri": pin.source["uri"],
                },
                "package": pin.package, "productionApproval": False, "releaseOwnerSignature": None,
                "requestSha256": pin.request_sha256, "signatureLog": "private", "source": pin.source,
                "trustedBuild": False, "version": 1,
            })
            return pin, {"archive.sigstore.json": bundle, "build-request.json": request, "local-build.json": index}

        first, first_files = claims(PIN)
        second, second_files = claims(replace(PIN, revision=PIN.runbook_commit, archive_bytes=PIN.archive_bytes + 1))
        verify_claims = VERIFY["verify_claims"]
        verify_claims(helpers, first_files, components, spki, first)
        verify_claims(helpers, second_files, components, spki, second)

        with self.assertRaisesRegex(ValueError, "pinned build request digest mismatch"):
            verify_claims(helpers, {**first_files, "build-request.json": second_files["build-request.json"]},
                          components, spki, first)

        second_index = helpers["decode"](second_files["local-build.json"])
        second_index["requestSha256"] = first.request_sha256
        with self.assertRaisesRegex(ValueError, "unexpected signed index metadata"):
            verify_claims(helpers, {**first_files, "local-build.json": helpers["encode"](second_index)},
                          components, spki, first)

    def test_filesystem_path_substitutions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            (root / "directory-link").symlink_to("target")
            (root / "target" / "file").write_bytes(b"content")
            (root / "file-link").symlink_to("target/file")
            for function, path in (("open_directory", "directory-link"), ("open_regular", "file-link")):
                with self.subTest(path=path), self.assertRaises(OSError), VERIFY[function](root / path):
                    self.fail(f"opened symbolic link: {path}")

    def test_duplicate_or_unsafe_checksums(self):
        digest = b"0" * 64
        for entries in (b"../escape", b"/absolute", b"a//b", b"a/./b", b"SHA256SUMS", b"a\n" + digest + b"  a"):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                VERIFY["checksums"](digest + b"  " + entries + b"\n")

    def test_duplicate_unsafe_or_uninventoried_tar_members(self):
        for names, reason in (
            (("a", "a"), "duplicate tar member"), (("a", "./a"), "duplicate tar member"),
            (("../escape",), "unsafe"), (("/absolute",), "unsafe"), (("other",), "inventory mismatch"),
            (("symlink",), "unsupported tar member"),
        ):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, reason):
                VERIFY["read_tar"](self.archive(names), {"SHA256SUMS"})

    def test_archive_member_content_must_match_checksums(self):
        with self.assertRaisesRegex(ValueError, "archive checksum mismatch: a"):
            VERIFY["read_tar"](self.archive(("a",), body=b"changed"), {"SHA256SUMS"})

    def test_archive_changed_after_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory, VERIFY["open_directory"](directory) as root:
            archive = Path(directory) / "archive"
            archive.write_bytes(b"first")
            with self.assertRaisesRegex(ValueError, "archive changed"), VERIFY["open_archive"](
                root, archive.name, VERIFY["sha256"](b"first")
            ):
                archive.write_bytes(b"other bytes")

    @staticmethod
    def archive(names, body=b"payload"):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            manifest = (VERIFY["sha256"](b"payload") + "  a\n").encode()
            for name, data in [("SHA256SUMS", manifest), *((name, body) for name in names)]:
                member = tarfile.TarInfo(name)
                if name == "symlink":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "../escape"
                    archive.addfile(member)
                else:
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        stream.seek(0)
        return stream

    def test_sigstore_bundle_requires_exact_key_digest_and_signature(self):
        spki = "0" * 64
        digest = "1" * 64
        signature = b"example signature"

        def b64(raw):
            return base64.b64encode(raw).decode()

        for material, message_digest, signed, reason in (
            ({"hint": b64(b"wrong key")}, digest, signature, "public key material"),
            ({"hint": b64(bytes.fromhex(spki))}, "2" * 64, signature, "bundle mismatch"),
            ({"hint": b64(bytes.fromhex(spki))}, digest, b"wrong signature", "bundle mismatch"),
        ):
            bundle = self.helpers["encode"]({
                "mediaType": self.helpers["BUNDLE_TYPE"], "verificationMaterial": {"publicKey": material},
                "messageSignature": {"messageDigest": {"algorithm": "SHA2_256",
                                                       "digest": b64(bytes.fromhex(message_digest))},
                                     "signature": b64(signed)},
            })
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                VERIFY["verify_message_bundle"](self.helpers, bundle, "test", spki, digest, signature)

    def test_dsse_checks_signature_over_original_payload(self):
        def openssl(*args, raw=None):
            return subprocess.run(["/usr/bin/openssl", *args], input=raw, check=True,
                                  capture_output=True, env={"OPENSSL_CONF": "/dev/null"}).stdout

        kind = self.helpers["DSSE_TYPE"].encode()
        original = b'{"x":1}'
        pae = b" ".join((b"DSSEv1", str(len(kind)).encode(), kind, b"7", original))
        private = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        pem = openssl("pkey", "-pubout", raw=private)
        with VERIFY["memory_file"]("test-key", private) as fd:
            signature = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", f"/proc/self/fd/{fd}"],
                                       input=pae, capture_output=True, check=True, pass_fds=(fd,),
                                       env={"OPENSSL_CONF": "/dev/null"}).stdout
        changed = {
            "payloadType": kind.decode(), "payload": base64.b64encode(b'{"x": 1}').decode(),
            "signatures": [{"sig": base64.b64encode(signature).decode()}],
        }
        with VERIFY["memory_file"]("test-public-key", pem) as key:
            VERIFY["verify_signature"](key, signature, "fixture", data=pae)
            with self.assertRaisesRegex(ValueError, "signature rejected"):
                VERIFY["verify_dsse"](self.helpers, key, changed, "fixture", "0" * 64, {}, PIN)


if __name__ == "__main__":
    unittest.main()
