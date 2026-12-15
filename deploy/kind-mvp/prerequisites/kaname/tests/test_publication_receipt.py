# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from pathlib import Path
import runpy
import unittest


PUBLISHER = runpy.run_path(str(Path(__file__).resolve().parents[1] / "files/publish-receipt.py"))
NAMESPACE = "prt-kaname"
RELEASE = "kaname"
FINGERPRINT = "sha256:" + "a" * 64
DIGEST = "sha256:" + "b" * 64
CATALOG = "c" * 64
DATA = {"revision": "1", "digest": DIGEST, "catalogId": CATALOG, "deliveryFingerprint": FINGERPRINT}


def pending_receipt():
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "kaname-publication-receipt",
            "namespace": NAMESPACE,
            "uid": "77409a67-8f2b-4859-acc4-e1717f89a629",
            "resourceVersion": "210",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {
                "kaname.cloud/publication-profile": "initial-full-v1",
                "kaname.cloud/publication-delivery-fingerprint": FINGERPRINT,
                "meta.helm.sh/release-name": RELEASE,
                "meta.helm.sh/release-namespace": NAMESPACE,
            },
        },
    }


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
        current = pending_receipt()
        calls = []

        def request(method, body=None):
            calls.append(method)
            if method == "GET":
                return deepcopy(current)
            self.assertEqual(body["metadata"], current["metadata"])
            self.assertEqual(body["data"], DATA)
            self.assertIs(body["immutable"], True)
            current.update(deepcopy(body))
            current["metadata"]["resourceVersion"] = "211"
            raise PUBLISHER["Retry"]()

        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, DATA)
        self.assertEqual(calls, ["GET", "PUT", "GET"])
        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, DATA)
        self.assertEqual(calls, ["GET", "PUT", "GET", "GET"])

    def test_update_conflict_retries_with_fresh_resource_version(self):
        current = pending_receipt()
        versions = []

        def request(method, body=None):
            if method == "GET":
                return deepcopy(current)
            versions.append(body["metadata"]["resourceVersion"])
            if versions == ["210"]:
                current["metadata"]["resourceVersion"] = "211"
                raise PUBLISHER["Retry"]()
            current.update(deepcopy(body))

        PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, DATA)
        self.assertEqual(versions, ["210", "211"])

    def test_replacement_uid_cannot_acknowledge_update(self):
        current = pending_receipt()

        def request(method, body=None):
            if method == "GET":
                return deepcopy(current)
            current.update(deepcopy(body))
            current["metadata"]["uid"] = "4548aa96-d0b8-4f9b-8cbc-638dd81ab77b"
            raise PUBLISHER["Retry"]()

        with self.assertRaisesRegex(PUBLISHER["Failure"], "replaced during publication"):
            PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, DATA)

    def test_existing_conflicting_data_or_owner_cannot_be_overwritten(self):
        wrong_release = pending_receipt()
        wrong_release["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        wrong_fingerprint = pending_receipt()
        wrong_fingerprint["metadata"]["annotations"]["kaname.cloud/publication-delivery-fingerprint"] = DIGEST
        for current in (wrong_release, wrong_fingerprint, {**pending_receipt(), "data": DATA},
                        {**pending_receipt(), "immutable": True, "data": {**DATA, "catalogId": "0" * 64}}):
            def request(method, body=None):
                self.assertEqual(method, "GET")
                return current

            with self.subTest(current=current), self.assertRaises(PUBLISHER["Failure"]):
                PUBLISHER["seal_receipt"](request, NAMESPACE, RELEASE, DATA)
