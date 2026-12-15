# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest


PUBLISHER = runpy.run_path(str(Path(__file__).resolve().parents[1] / "files/publish-receipt.py"))
PUBLISH_SCRIPT = Path(__file__).resolve().parents[1] / "files/publish.sh"
NAMESPACE = "prt-kaname"
RELEASE = "kaname"
FINGERPRINT = "sha256:" + "a" * 64
DIGEST = "sha256:" + "b" * 64
CATALOG = "c" * 64
DATA = {"revision": "1", "digest": DIGEST, "catalogId": CATALOG, "deliveryFingerprint": FINGERPRINT}
BINDING = {"deliveryFingerprint": FINGERPRINT, "systemIdentifier": "7765162061729472642", "databaseOID": "16384"}
SEALED = {**BINDING, **DATA}
ORIGIN = {"revision": "1", "digest": DIGEST, "catalogId": CATALOG}
DATABASE = {"systemIdentifier": BINDING["systemIdentifier"], "databaseOID": BINDING["databaseOID"],
            "phase": "uninitialized", "head": 0, "origin": None}
RECEIPT_UID = "77409a67-8f2b-4859-acc4-e1717f89a629"


def pending_receipt():
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "kaname-publication-receipt",
            "namespace": NAMESPACE,
            "uid": RECEIPT_UID,
            "resourceVersion": "210",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {
                "kaname.cloud/publication-profile": "initial-full-pod-v1",
                "kaname.cloud/publication-delivery-fingerprint": FINGERPRINT,
                "meta.helm.sh/release-name": RELEASE,
                "meta.helm.sh/release-namespace": NAMESPACE,
            },
        },
    }


def claimed_receipt():
    return {**pending_receipt(), "data": deepcopy(BINDING)}


class FederationPublicationTest(unittest.TestCase):
    def test_checksum_is_checked_before_owner_commands(self):
        approved = b'{"module":"site-commission"}\n'
        pin = sha256(approved).hexdigest()
        cases = (
            ("disabled", "published", None, "", "plain"),
            ("matching", "published", approved, pin, "stage"),
            ("missing", "published", None, pin, "refuse"),
            ("changed", "published", approved + b"\n", pin, "refuse"),
            ("unpinned", "published", approved, "", "refuse"),
            ("sealed", "sealed", approved, pin, "verify"),
            ("sealed-changed", "sealed", approved + b"\n", pin, "refuse"),
        )
        for name, mode, content, expected_pin, outcome in cases:
            with self.subTest(name=name), TemporaryDirectory() as directory:
                root = Path(directory)
                owner = root / "owner"
                owner.mkdir()
                work = root / "work"
                work.mkdir()
                (work / "mode").write_text(mode)
                (work / "publication.json").write_text(json.dumps({
                    "action": "bootstrap-publication", "revision": 1, "digest": DIGEST, "catalog_id": CATALOG,
                }, separators=(",", ":")))
                intent = owner / "initial-federation.json"
                if content is not None:
                    intent.write_bytes(content)
                log = root / "migrator.log"
                migrator = root / "migrator"
                migrator.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$MIGRATOR_LOG"\n')
                migrator.chmod(0o700)
                script = root / "publish.sh"
                script.write_text(PUBLISH_SCRIPT.read_text()
                                  .replace("/usr/local/bin/kaname-migrator", str(migrator))
                                  .replace("/work/", str(work) + "/")
                                  .replace("/owner/", str(owner) + "/"))
                result = subprocess.run(
                    ["sh", str(script), "complete"], capture_output=True, text=True,
                    env=dict(os.environ, MIGRATOR_LOG=str(log), BOOTSTRAP_PUBLIC_KEY_SHA256="a" * 64,
                             DELIVERY="/fixture", INITIAL_FEDERATION_SHA256=expected_pin),
                )
                if outcome == "refuse":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(log.exists(), "the owner command was called before checking the digest")
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                commands = log.read_text().splitlines()
                if outcome == "verify":
                    self.assertEqual(commands, ["authority-bundle verify-full --publication"])
                else:
                    stage, = (command for command in commands if command.startswith("authority-bundle stage-module-seed "))
                    self.assertEqual(f"--initial-federation-file {intent}" in stage, outcome == "stage")


class PublisherTest(unittest.TestCase):
    def test_actual_tuple_required(self):
        bootstrap = {"action": "bootstrap-publication", "revision": 1, "digest": DIGEST, "catalog_id": CATALOG}
        verified = {"action": "verify-full", "revision": 1, "digest": DIGEST,
                    "identity": {"CatalogID": CATALOG, "ModelID": "model", "ProjectorVersion": "v1"}}
        publication_data = PUBLISHER["publication_data"]
        self.assertEqual(publication_data(bootstrap, verified, FINGERPRINT), DATA)
        for update in ({"revision": True}, {"revision": 2}, {"digest": FINGERPRINT},
                       {"identity": {"CatalogID": "0" * 64}}, {"action": "stage-full"}):
            with self.subTest(update=update), self.assertRaises(PUBLISHER["Failure"]):
                publication_data(bootstrap, {**verified, **update}, FINGERPRINT)
        with self.assertRaises(PUBLISHER["Failure"]):
            PUBLISHER["decode"](b'{"revision":1,"revision":2}')

    def test_lost_update_reply_and_idempotent_rerun(self):
        current = claimed_receipt()
        calls = []

        def request(method, body=None):
            calls.append(method)
            if method == "GET":
                return deepcopy(current)
            self.assertEqual(body["metadata"], current["metadata"])
            self.assertEqual(body["data"], SEALED)
            self.assertIs(body["immutable"], True)
            current.update(deepcopy(body))
            current["metadata"]["resourceVersion"] = "211"
            raise PUBLISHER["Retry"]()

        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, RECEIPT_UID, BINDING, SEALED)
        self.assertEqual(calls, ["GET", "PUT", "GET"])
        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, RECEIPT_UID, BINDING, SEALED)
        self.assertEqual(calls, ["GET", "PUT", "GET", "GET"])

    def test_update_conflict_retries_with_fresh_resource_version(self):
        current = claimed_receipt()
        versions = []

        def request(method, body=None):
            if method == "GET":
                return deepcopy(current)
            versions.append(body["metadata"]["resourceVersion"])
            if versions == ["210"]:
                current["metadata"]["resourceVersion"] = "211"
                raise PUBLISHER["Retry"]()
            current.update(deepcopy(body))

        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, RECEIPT_UID, BINDING, SEALED)
        self.assertEqual(versions, ["210", "211"])

    def test_replacement_uid_cannot_acknowledge_update(self):
        current = claimed_receipt()

        def request(method, body=None):
            if method == "GET":
                return deepcopy(current)
            current.update(deepcopy(body))
            current["metadata"]["uid"] = "4548aa96-d0b8-4f9b-8cbc-638dd81ab77b"
            raise PUBLISHER["Retry"]()

        with self.assertRaisesRegex(PUBLISHER["Failure"], "replaced during publication"):
            PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, RECEIPT_UID, BINDING, SEALED)

    def test_existing_conflicting_data_or_owner_cannot_be_overwritten(self):
        wrong_release = pending_receipt()
        wrong_release["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        wrong_fingerprint = pending_receipt()
        wrong_fingerprint["metadata"]["annotations"]["kaname.cloud/publication-delivery-fingerprint"] = DIGEST
        wrong_profile = pending_receipt()
        wrong_profile["metadata"]["annotations"]["kaname.cloud/publication-profile"] = "initial-full-v1"
        for current in (wrong_release, wrong_profile, wrong_fingerprint, {**pending_receipt(), "data": DATA},
                        {**pending_receipt(), "immutable": True, "data": {**SEALED, "catalogId": "0" * 64}}):
            def request(method, body=None):
                self.assertEqual(method, "GET")
                return current

            with self.subTest(current=current), self.assertRaises(PUBLISHER["Failure"]):
                PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, RECEIPT_UID, BINDING, SEALED)

    def test_claim_survives_a_lost_reply_and_reuses_publication(self):
        current = pending_receipt()
        calls = []

        def request(method, body=None):
            calls.append(method)
            if method == "GET":
                return deepcopy(current)
            self.assertEqual(body["data"], BINDING)
            self.assertEqual(body["metadata"], current["metadata"])
            self.assertNotIn("immutable", body)
            current.update(deepcopy(body))
            raise PUBLISHER["Retry"]()

        claim = PUBLISHER["claim_receipt"]
        self.assertEqual(claim(request, NAMESPACE, RELEASE, DATABASE, BINDING),
                         {"uid": RECEIPT_UID, "mode": "unpublished"})
        self.assertEqual(calls, ["GET", "PUT", "GET"])
        prepared = {**DATABASE, "phase": "prepared"}
        self.assertEqual(claim(request, NAMESPACE, RELEASE, prepared, BINDING)["mode"], "unpublished")
        published = {**DATABASE, "phase": "active", "head": 1, "origin": ORIGIN}
        self.assertEqual(claim(request, NAMESPACE, RELEASE, published, BINDING)["mode"], "published")
        self.assertEqual(calls, ["GET", "PUT", "GET", "GET", "GET"])

    def test_unclaimed_database_with_prior_authority_is_rejected(self):
        def request(method, body=None):
            self.assertEqual(method, "GET")
            return pending_receipt()

        for database in ({**DATABASE, "phase": "prepared"},
                         {**DATABASE, "phase": "active", "head": 1, "origin": ORIGIN},
                         {**DATABASE, "phase": "active", "head": 2, "origin": ORIGIN}):
            with self.subTest(database=database), self.assertRaises(PUBLISHER["Failure"]):
                PUBLISHER["claim_receipt"](request, NAMESPACE, RELEASE, database, BINDING)

    def test_sealed_origin_after_later_publication_is_read_only(self):
        def request(method, body=None):
            self.assertEqual(method, "GET")
            return {**claimed_receipt(), "immutable": True, "data": SEALED}

        later = {**DATABASE, "phase": "active", "head": 2, "origin": ORIGIN}
        later_result = {"action": "verify-full", "revision": 2, "digest": "sha256:" + "f" * 64,
                        "identity": {"CatalogID": "e" * 64}}
        claim = PUBLISHER["claim_receipt"]
        self.assertEqual(claim(request, NAMESPACE, RELEASE, later, BINDING)["mode"], "sealed")
        PUBLISHER["confirm_live"](later, later_result)
        PUBLISHER["confirm_live"]({**later, "head": 3}, later_result)
        for database, binding in ((later, {**BINDING, "databaseOID": "42"}),
                                  ({**later, "origin": {**ORIGIN, "digest": FINGERPRINT}}, BINDING)):
            with self.subTest(database=database), self.assertRaises(PUBLISHER["Failure"]):
                claim(request, NAMESPACE, RELEASE, database, binding)
        with self.assertRaises(PUBLISHER["Failure"]):
            PUBLISHER["confirm_live"](later, {**later_result, "revision": 1})
