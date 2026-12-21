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


SCRIPT = Path(__file__).resolve().with_name("publish-project-image.sh")
REVISION = "a" * 40
AUTHORITY = "registry.example.org:5443"
IMAGE = AUTHORITY + "/demo/application:build-123"
MANIFEST = b'{"schemaVersion":2}'
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
REPOSITORY = IMAGE.rsplit(":", 1)[0]
SUBJECT = REPOSITORY + "@" + DIGEST
SOURCE_URI = "git+https://git.example.org/team/application.git"
BUILDER_ID = "https://ci.example.org/builders/application"
BUILD_TYPE = "https://ci.example.org/build-types/oci/v1"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
REGISTRY_TLS_FILES = ("ca.crt", "client.cert", "client.key")
FAKE_TOOL = """#!/usr/bin/env python3
import hashlib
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
elif tool == "cosign" and args[0] in ("signing-config", "trusted-root"):
    assert len(args) == 4 and args[1:3] == ["create", "--out"]
    if outcome == args[0] + "-failed":
        sys.exit(1)
    Path(args[3]).write_text("{}")
elif tool == "cosign" and args[0] == "sign":
    print("signature publication")
    sys.exit(1 if outcome == "sign-failed" else 0)
elif tool == "cosign" and args[0] == "verify":
    print("signature verification output")
    sys.exit(1 if outcome == "verify-failed" else 0)
elif tool == "cosign" and args[0] == "attest-blob":
    if outcome == "attest-failed":
        sys.exit(1)
    Path(args[args.index("--bundle") + 1]).write_bytes(b"fixture bundle")
    assert Path(args[-1]).read_bytes() == b'{"schemaVersion":2}'
    proof = Path(args[args.index("--statement") + 1]).read_bytes()
    Path(os.environ["PUBLISH_TEST_TRACE"]).with_name("staged-statement.json").write_bytes(proof)
elif tool == "cosign" and args[0] == "verify-blob-attestation":
    bundle = Path(args[args.index("--bundle") + 1])
    assert bundle.read_bytes() == b"fixture bundle"
    assert Path(args[-1]).read_bytes() == b'{"schemaVersion":2}'
    invalid = (outcome == "local-bundle-rejected" and bundle.name == "provenance.bundle.json"
               or outcome == "remote-bundle-rejected" and bundle.name == "remote-provenance.bundle.json")
    sys.exit(int(invalid))
elif tool == "oras":
    if args[-1:] == ["--help"]:
        flags = "--ca-file --cert-file"
        if outcome != "unsupported-oras-" + " ".join(args[:-1]):
            flags += " --key-file"
        print(flags)
        sys.exit(0)

    def digest(value):
        return "sha256:" + hashlib.sha256(value).hexdigest()

    copied = os.environ["PUBLISH_TEST_DIGEST"]
    media = "application/vnd.dev.sigstore.bundle.v0.3+json"
    registry = Path(os.environ["PUBLISH_TEST_TRACE"]).with_name("registry-referrer.json")
    if args[0] == "attach":
        if outcome == "attach-failed":
            sys.exit(1)
        filename, layer_media = args[-1].split(":", 1)
        bundle_digest = digest(Path(filename).read_bytes())
        body = {
            "artifactType": media,
            "subject": {"digest": ("sha256:" + "f" * 64) if outcome == "foreign-subject" else copied},
            "layers": [{"digest": bundle_digest, "mediaType": layer_media}],
        }
        if outcome == "extra-layer":
            body["layers"].append(body["layers"][0])
        registry.write_text(json.dumps(body))
        Path(args[args.index("--export-manifest") + 1]).write_bytes(registry.read_bytes())
        print("attachment publication output")
    elif args[0] == "discover":
        referrers = [{
            "artifactType": media,
            "digest": digest(registry.read_bytes()),
        }] if outcome != "missing-referrer" else []
        print(json.dumps({"digest": copied, "referrers": referrers}))
    elif args[:2] == ["manifest", "fetch"]:
        assert args[-1].endswith("@" + digest(registry.read_bytes()))
        Path(args[args.index("--output") + 1]).write_bytes(
            b"changed" if outcome == "wrong-remote-manifest" else registry.read_bytes())
    elif args[:2] == ["blob", "fetch"]:
        assert args[-1].endswith("@" + digest(b"fixture bundle"))
        Path(args[args.index("--output") + 1]).write_bytes(
            b"changed" if outcome == "wrong-remote-bundle" else b"fixture bundle")
    else:
        sys.exit(1)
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
        for name in ("skopeo", "cosign", "oras"):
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

    def call(self, outcome="success", revision=REVISION, image=IMAGE, *,
             signing_config="", trusted_root="", profile=None, statement="", build_policy="",
             registry_tls_dir=None, registry_authority=None):
        env = {**os.environ, "PATH": f"{self.tools}:{os.environ['PATH']}",
               "PUBLISH_TEST_TRACE": str(self.trace), "PUBLISH_TEST_DIGEST": DIGEST,
               "PUBLISH_TEST_OUTCOME": outcome, "COSIGN_REPOSITORY": "foreign.example.org/signatures",
               "IORI_IMAGE_SIGNING_CONFIG": signing_config, "IORI_IMAGE_TRUSTED_ROOT": trusted_root,
               "IORI_IMAGE_BUILD_STATEMENT": statement, "IORI_IMAGE_BUILD_POLICY": build_policy}
        env.pop("IORI_IMAGE_ADMISSION_PROFILE", None)
        if profile is not None:
            env["IORI_IMAGE_ADMISSION_PROFILE"] = profile
        for name, value in (("IORI_BUILD_REGISTRY_TLS_DIR", registry_tls_dir),
                            ("IORI_BUILD_REGISTRY_AUTHORITY", registry_authority)):
            env.pop(name, None)
            if value is not None:
                env[name] = value
        return subprocess.run(
            ["bash", str(SCRIPT), str(self.build), revision, image, "kms://build-key", str(self.key)],
            cwd=self.root, env=env,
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
        inspect, create_config, create_root, copy, sign, verify = self.calls()
        self.assertEqual(inspect[-3:], ["inspect", "--raw", f"oci-archive:{self.archive}"])
        self.assertEqual(create_config[:4], ["cosign", "signing-config", "create", "--out"])
        self.assertEqual(create_root[:4], ["cosign", "trusted-root", "create", "--out"])
        self.assertIn("--preserve-digests", copy)
        self.assertNotIn("--dest-cert-dir", copy)
        self.assertNotIn("--dest-tls-verify=true", copy)
        self.assertEqual(copy[-2:], [f"oci-archive:{self.archive}", f"docker://{IMAGE}"])
        self.assertEqual(sign, ["cosign", "sign", "--yes", "--key", "kms://build-key",
                                "--signing-config", create_config[-1], "--trusted-root", create_root[-1], SUBJECT])
        self.assertEqual(verify, ["cosign", "verify", "--key", str(self.key), "--trusted-root", create_root[-1],
                                  "--insecure-ignore-tlog=true", "--insecure-ignore-sct=true", SUBJECT])

    def registry_tls_directory(self):
        directory = self.root / "registry TLS files"
        directory.mkdir(exist_ok=True)
        for name in REGISTRY_TLS_FILES:
            (directory / name).write_text("registry TLS fixture")
        return directory

    def test_registry_mtls_is_scoped_to_the_configured_kind_ip_and_registry_commands(self):
        authority = "172.18.0.1:30555"
        image = IMAGE.replace(AUTHORITY, authority)
        subject = SUBJECT.replace(AUTHORITY, authority)
        self.receipt.write_text(self.receipt.read_text().replace(IMAGE, image))
        directory = self.registry_tls_directory()
        result = self.call(image=image, registry_tls_dir=str(directory), registry_authority=authority)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, subject + "\n")
        self.assertNotIn("registry TLS fixture", result.stdout + result.stderr)
        inspect, create_config, create_root, copy, sign, verify = self.calls()
        for call in (inspect, create_config, create_root):
            self.assertFalse(any(str(directory) in argument for argument in call))
        self.assertEqual(copy[-5:], ["--dest-tls-verify=true", "--dest-cert-dir", str(directory),
                                    f"oci-archive:{self.archive}", f"docker://{image}"])
        for call in (sign, verify):
            self.assertEqual(call[-7:], ["--registry-cacert", str(directory / "ca.crt"),
                                        "--registry-client-cert", str(directory / "client.cert"),
                                        "--registry-client-key", str(directory / "client.key"), subject])

    def test_invalid_registry_mtls_configuration_stops_before_any_tool(self):
        directory = self.registry_tls_directory()
        for tls_dir, authority in ((None, AUTHORITY), (str(directory), None), ("", ""),
                                   (str(directory), ""), ("", AUTHORITY),
                                   (str(directory / "absent"), AUTHORITY),
                                   (str(directory), "other.example.org:5443"),
                                   (str(directory), "registry.example.org:5444"),
                                   (str(directory), "registry.example.org"),
                                   (str(directory), "https://" + AUTHORITY)):
            with self.subTest(tls_dir=tls_dir, authority=authority):
                result = self.call(registry_tls_dir=tls_dir, registry_authority=authority)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [])

    def test_registry_mtls_requires_all_three_regular_nonempty_files(self):
        for name in REGISTRY_TLS_FILES:
            with self.subTest(name=name):
                directory = self.registry_tls_directory()
                path = directory / name
                path.unlink()
                for contents in (None, ""):
                    if contents is not None:
                        path.write_text(contents)
                    result = self.call(registry_tls_dir=str(directory), registry_authority=AUTHORITY)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("ca.crt, client.cert, and client.key", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(self.calls(), [])

    def test_registry_mtls_refuses_destination_aliases_and_invalid_ports(self):
        directory = self.registry_tls_directory()
        for authority in ("docker.io", "index.docker.io", "registry.example.org:65536"):
            with self.subTest(authority=authority):
                result = self.call(image=IMAGE.replace(AUTHORITY, authority), registry_tls_dir=str(directory),
                                   registry_authority=authority)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Registry mTLS requires", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [])

    def test_registry_mtls_failure_does_not_retry_without_credentials(self):
        directory = self.registry_tls_directory()
        for outcome, status, calls in (("copy-failed", 4, 4), ("sign-failed", 5, 5), ("verify-failed", 6, 6)):
            with self.subTest(outcome=outcome):
                self.trace.unlink(missing_ok=True)
                result = self.call(outcome, registry_tls_dir=str(directory), registry_authority=AUTHORITY)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(self.calls()), calls)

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
        self.assertEqual(verify, ["cosign", "verify", "--key", str(self.key), "--trusted-root", str(root), SUBJECT])

    def trusted_inputs(self):
        config = self.root / "signing config.json"
        root = self.root / "trusted root.json"
        config.write_text("{}")
        root.write_text("{}")
        policy = self.root / "approved build.json"
        policy.write_text(json.dumps({
            "version": 1, "sourceUri": SOURCE_URI, "builderId": BUILDER_ID,
            "buildType": BUILD_TYPE, "externalParameters": {"flags": [True, "release"]},
        }))
        statement = self.root / "build statement.json"
        statement.write_text(json.dumps({
            "_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": REPOSITORY, "digest": {"sha256": DIGEST[7:]}}],
            "predicate": {
                "runDetails": {"builder": {"id": BUILDER_ID}},
                "buildDefinition": {
                    "buildType": BUILD_TYPE, "externalParameters": {"flags": [True, "release"]},
                    "resolvedDependencies": [{"uri": SOURCE_URI, "digest": {"gitCommit": REVISION}}],
                },
            },
        }))
        return {"profile": "trusted-build", "statement": str(statement), "build_policy": str(policy),
                "signing_config": str(config), "trusted_root": str(root)}

    def test_trusted_profile_preserves_and_reads_back_the_signed_statement(self):
        inputs = self.trusted_inputs()
        result = self.call(**inputs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SUBJECT + "\n")
        inspect, copy, sign, verify, attest, local_proof, attach, discover, manifest, blob, remote_proof = self.calls()
        self.assertEqual(sign[-1], SUBJECT)
        self.assertEqual(verify[-1], SUBJECT)
        self.assertEqual(attest[:2], ["cosign", "attest-blob"])
        self.assertNotEqual(sign[sign.index("--signing-config") + 1], inputs["signing_config"])
        self.assertNotEqual(sign[sign.index("--trusted-root") + 1], inputs["trusted_root"])
        self.assertNotEqual(verify[verify.index("--key") + 1], str(self.key))
        self.assertEqual(attest[attest.index("--key") + 1], sign[sign.index("--key") + 1])
        self.assertEqual(attest[attest.index("--signing-config") + 1], sign[sign.index("--signing-config") + 1])
        for call in (sign, attest, verify, local_proof, remote_proof):
            self.assertEqual(call[call.index("--trusted-root") + 1], attest[attest.index("--trusted-root") + 1])
        for call in (verify, local_proof, remote_proof):
            self.assertEqual(call[call.index("--key") + 1], verify[verify.index("--key") + 1])
        self.assertEqual(self.trace.with_name("staged-statement.json").read_bytes(),
                         Path(inputs["statement"]).read_bytes())
        self.assertIn("v1.1-referrers-api", attach)
        self.assertEqual(attach[-2:], [SUBJECT, f"provenance.bundle.json:{BUNDLE_TYPE}"])
        self.assertEqual(discover[-1], SUBJECT)
        self.assertEqual(manifest[:3], ["oras", "manifest", "fetch"])
        self.assertEqual(blob[:3], ["oras", "blob", "fetch"])
        self.assertTrue(remote_proof[remote_proof.index("--bundle") + 1].endswith("/remote-provenance.bundle.json"))

    def test_trusted_profile_accepts_key_only_signing_by_default(self):
        inputs = self.trusted_inputs()
        del inputs["signing_config"], inputs["trusted_root"]
        result = self.call(**inputs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SUBJECT + "\n")
        _, create_config, create_root, _, sign, verify, attest, local_proof, *_, remote_proof = self.calls()
        for call in (sign, attest):
            self.assertEqual(call[call.index("--signing-config") + 1], create_config[-1])
        for call in (sign, verify, attest, local_proof, remote_proof):
            self.assertEqual(call[call.index("--trusted-root") + 1], create_root[-1])
        staged_key = verify[verify.index("--key") + 1]
        self.assertNotEqual(staged_key, str(self.key))
        for call in (verify, local_proof, remote_proof):
            self.assertEqual(call[call.index("--key") + 1], staged_key)
            self.assertIn("--insecure-ignore-tlog=true", call)
            self.assertIn("--insecure-ignore-sct=true", call)
        self.assertEqual(self.trace.with_name("staged-statement.json").read_bytes(),
                         Path(inputs["statement"]).read_bytes())

    def test_trusted_profile_scopes_registry_mtls_to_remote_operations(self):
        directory = self.registry_tls_directory()
        result = self.call(**self.trusted_inputs(), registry_tls_dir=directory.name, registry_authority=AUTHORITY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SUBJECT + "\n")
        inspect, copy, sign, verify, attest, local_proof, attach, discover, manifest, blob, remote_proof = self.calls()[4:]
        for call in (attach, discover, manifest, blob):
            for flag, name in zip(("--ca-file", "--cert-file", "--key-file"), REGISTRY_TLS_FILES):
                self.assertEqual(call[call.index(flag) + 1], str(directory / name))
        for call in (inspect, attest, local_proof, remote_proof):
            self.assertFalse(any(str(directory) in argument for argument in call))

    def test_trusted_profile_requires_registry_mtls_in_all_oras_commands_before_copying(self):
        directory = self.registry_tls_directory()
        operations = (["attach"], ["discover"], ["manifest", "fetch"], ["blob", "fetch"])
        for index, operation in enumerate(operations):
            with self.subTest(operation=operation):
                self.trace.unlink(missing_ok=True)
                result = self.call("unsupported-oras-" + " ".join(operation), **self.trusted_inputs(),
                                   registry_tls_dir=str(directory), registry_authority=AUTHORITY)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f"ORAS {' '.join(operation)} must support", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [["oras", *command, "--help"] for command in operations[:index + 1]])

    def test_trusted_profile_rejects_input_conflicts_before_using_the_registry(self):
        for field, value in (("profile", ""), ("profile", "unknown"), ("statement", ""),
                             ("build_policy", ""), ("trusted_root", "")):
            with self.subTest(field=field, value=value):
                inputs = self.trusted_inputs()
                inputs[field] = value
                result = self.call(**inputs)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [])
        for before, after in (
            ("/Statement/v1", "/Statement/v0.1"),
            (SOURCE_URI, "git+https://other.example.org/application.git"),
            (BUILDER_ID, "https://other.example.org/other"),
            (BUILD_TYPE, "https://other.example.org/other"),
            (REVISION, "b" * 40),
            (DIGEST[7:], "b" * 64),
            (REPOSITORY, "registry.example.org/other"),
            ("true, \"release\"", "1, \"release\""),
            ('"predicateType":', '"_type":"https://in-toto.io/Statement/v1","predicateType":'),
        ):
            with self.subTest(before=before):
                inputs = self.trusted_inputs()
                statement = Path(inputs["statement"])
                text = statement.read_text()
                self.assertIn(before, text)
                statement.write_text(text.replace(before, after))
                result = self.call(**inputs)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.calls(), [])

    def test_trusted_profile_returns_no_reference_for_failed_provenance(self):
        for outcome, status, calls in (
            ("attest-failed", 5, 5), ("local-bundle-rejected", 6, 6), ("attach-failed", 5, 7),
            ("missing-referrer", 6, 9), ("foreign-subject", 6, 9), ("extra-layer", 6, 9),
            ("wrong-remote-manifest", 6, 9), ("wrong-remote-bundle", 6, 10),
            ("remote-bundle-rejected", 6, 11),
        ):
            with self.subTest(outcome=outcome):
                self.trace.unlink(missing_ok=True)
                result = self.call(outcome, **self.trusted_inputs())
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(self.calls()), calls)

    def test_failure_returns_no_reference_and_stops_at_the_failing_step(self):
        for outcome, status, calls in (
            ("wrong-archive", 3, 1), ("signing-config-failed", 2, 2), ("trusted-root-failed", 2, 3),
            ("copy-failed", 4, 4), ("wrong-copy", 4, 4), ("sign-failed", 5, 5), ("verify-failed", 6, 6),
        ):
            with self.subTest(outcome=outcome):
                self.trace.unlink(missing_ok=True)
                result = self.call(outcome)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(self.calls()), calls)


if __name__ == "__main__":
    unittest.main()
