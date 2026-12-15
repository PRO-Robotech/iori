# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time


RECEIPT = "kaname-publication-receipt"
PROFILE = "kaname.cloud/publication-profile"
FINGERPRINT = "kaname.cloud/publication-delivery-fingerprint"
SHA256 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RETRIABLE_HTTP = {409, 429, 500, 502, 503, 504}
MAX_RESPONSE = 1 << 20


class Failure(Exception):
    pass


class Retry(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "JSON input contains a duplicate field")
        result[key] = value
    return result


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(value, dict), "expected a JSON object")
    return value


def publication_data(bootstrap, verified, fingerprint):
    identity = verified.get("identity")
    require(bootstrap.get("action") == "bootstrap-publication" and verified.get("action") == "verify-full"
            and isinstance(identity, dict), "expected bootstrap and full verification results")
    revision, digest, catalog = bootstrap.get("revision"), bootstrap.get("digest"), bootstrap.get("catalog_id")
    require(type(revision) is int and revision == 1 and isinstance(digest, str) and DIGEST.fullmatch(digest)
            and isinstance(catalog, str) and SHA256.fullmatch(catalog) and DIGEST.fullmatch(fingerprint),
            "bootstrap publication or delivery fingerprint is invalid")
    require(type(verified.get("revision")) is int
            and (verified["revision"], verified.get("digest"), identity.get("CatalogID")) == (revision, digest, catalog),
            "active publication differs from the bootstrap publication")
    return {"revision": str(revision), "digest": digest, "catalogId": catalog, "deliveryFingerprint": fingerprint}


def kube_request(namespace):
    host = str(ipaddress.ip_address(os.environ["KUBERNETES_SERVICE_HOST"]))
    port = int(os.environ["KUBERNETES_SERVICE_PORT"])
    trust = ssl.create_default_context(cafile="/kube/ca.crt")
    token = Path("/kube/token").read_text().strip()
    path = f"/api/v1/namespaces/{namespace}/configmaps/{RECEIPT}"
    headers = {"Accept": "application/json", "Authorization": "Bearer " + token, "Cache-Control": "no-store"}

    def request(method, body=None):
        connection = http.client.HTTPSConnection(host, port, context=trust, timeout=4)
        try:
            sent = headers
            if body is not None:
                sent = {**headers, "Content-Type": "application/json"}
                body = json.dumps(body, separators=(",", ":")).encode()
            connection.request(method, path, body=body, headers=sent)
            response = connection.getresponse()
            if response.status in RETRIABLE_HTTP:
                raise Retry()
            require(response.status == 200, f"receipt {method} returned HTTP {response.status}")
            if method == "GET":
                raw = response.read(MAX_RESPONSE + 1)
                require(len(raw) <= MAX_RESPONSE and not response.getheader("Content-Encoding")
                        and response.getheader("Content-Type", "").split(";", 1)[0] == "application/json",
                        "unexpected Kubernetes receipt response")
                return decode(raw)
        except ssl.SSLCertVerificationError as error:
            raise Failure("Kubernetes API TLS verification failed") from error
        except (OSError, http.client.HTTPException) as error:
            raise Retry() from error
        finally:
            connection.close()

    return request


def read_receipt(request, namespace, release, fingerprint):
    for delay in (0, 1, 2):
        if delay:
            time.sleep(delay)
        try:
            current = request("GET")
            break
        except Retry:
            continue
    else:
        raise Failure("Kubernetes receipt could not be read")

    metadata = current["metadata"]
    uid, version = metadata.get("uid", ""), metadata.get("resourceVersion")
    labels, annotations = metadata.get("labels", {}), metadata.get("annotations", {})
    require(current.get("kind") == "ConfigMap" and current.get("apiVersion") == "v1"
            and metadata.get("name") == RECEIPT and metadata.get("namespace") == namespace
            and UID.fullmatch(uid) and isinstance(version, str) and version and not metadata.get("deletionTimestamp")
            and labels.get("app.kubernetes.io/managed-by") == "Helm"
            and annotations.get("meta.helm.sh/release-name") == release
            and annotations.get("meta.helm.sh/release-namespace") == namespace
            and annotations.get(PROFILE) == "initial-full-v1" and annotations.get(FINGERPRINT) == fingerprint
            and current.get("binaryData") in (None, {}), "receipt target has unexpected identity or ownership")
    return current


def seal_receipt(request, namespace, release, data):
    uid = None
    # Re-read after success, a conflict, or a lost reply. A replaced object
    # cannot acknowledge the update of the original UID and resourceVersion.
    for attempt in range(4):
        current = read_receipt(request, namespace, release, data["deliveryFingerprint"])
        current_uid = current["metadata"]["uid"]
        if uid is None:
            uid = current_uid
        require(uid == current_uid, "receipt was replaced during publication")
        if current.get("immutable") is True:
            require(current.get("data") == data, "sealed publication receipt differs")
            return
        require(current.get("immutable") is None or current.get("immutable") is False, "invalid receipt immutability flag")
        require(current.get("data") in (None, {}), "unsealed publication receipt already contains data")
        if attempt == 3:
            break
        try:
            request("PUT", {**current, "immutable": True, "data": data})
        except Retry:
            continue
    raise Failure("publication receipt could not be sealed and confirmed")


def main():
    namespace, release = os.environ["RELEASE_NAMESPACE"], os.environ["RELEASE_NAME"]
    require(namespace == "prt-kaname" and release, "invalid Kaname release identity")
    work = Path("/work")
    data = publication_data(decode((work / "publication.json").read_bytes()),
                            decode((work / "verified-publication.json").read_bytes()), os.environ["DELIVERY_FINGERPRINT"])
    seal_receipt(kube_request(namespace), namespace, release, data)
    print("Verified and sealed the Kaname initial publication receipt")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(str(error))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        sys.exit("Kaname receipt publication could not read or validate its inputs")
