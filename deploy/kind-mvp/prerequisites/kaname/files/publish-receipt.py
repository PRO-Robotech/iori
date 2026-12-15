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
PROFILE_VALUE = "initial-full-pod-v1"
FINGERPRINT = "kaname.cloud/publication-delivery-fingerprint"
SHA256 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SYSTEM_ID = re.compile(r"-?[1-9][0-9]{0,18}")
DATABASE_OID = re.compile(r"[1-9][0-9]{0,9}")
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


def database_binding(database, fingerprint):
    require(DIGEST.fullmatch(fingerprint) and SYSTEM_ID.fullmatch(database["systemIdentifier"])
            and DATABASE_OID.fullmatch(database["databaseOID"])
            and database["phase"] in ("uninitialized", "prepared", "transition", "active")
            and type(database["head"]) is int and database["head"] >= 0,
            "invalid publication database witness")
    return {"deliveryFingerprint": fingerprint, "systemIdentifier": database["systemIdentifier"],
            "databaseOID": database["databaseOID"]}


def origin_data(database):
    origin = database["origin"]
    require(database["phase"] == "active" and database["head"] >= 1
            and isinstance(origin, dict) and set(origin) == {"revision", "digest", "catalogId"}
            and origin["revision"] == "1" and DIGEST.fullmatch(origin["digest"])
            and SHA256.fullmatch(origin["catalogId"]), "database has no confirmed publication origin")
    return origin


def confirm_live(database, verified):
    require(verified.get("action") == "verify-full" and type(verified.get("revision")) is int
            and 1 <= verified["revision"] <= database["head"] and DIGEST.fullmatch(verified["digest"])
            and SHA256.fullmatch(verified["identity"]["CatalogID"]), "cannot confirm the active publication")
    if verified["revision"] == 1:
        origin = origin_data(database)
        require((verified["digest"], verified["identity"]["CatalogID"]) == (origin["digest"], origin["catalogId"]),
                "active publication disagrees with the publication origin")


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
            and annotations.get(PROFILE) == PROFILE_VALUE and annotations.get(FINGERPRINT) == fingerprint
            and (current.get("immutable") is None or type(current["immutable"]) is bool)
            and current.get("binaryData") in (None, {}), "receipt target has unexpected identity or ownership")
    return current


def claim_receipt(request, namespace, release, database, binding):
    uid = None
    for attempt in range(4):
        current = read_receipt(request, namespace, release, binding["deliveryFingerprint"])
        current_uid = current["metadata"]["uid"]
        if uid is None:
            uid = current_uid
        require(uid == current_uid, "receipt was replaced during publication")
        data = current.get("data")
        if current.get("immutable") is True:
            require(data == {**binding, **origin_data(database)}, "sealed publication receipt differs from the database origin")
            return {"uid": uid, "mode": "sealed"}
        require(database["head"] <= 1, "unsealed installation cannot adopt a later publication")
        if data == binding:
            mode = "published" if database["head"] == 1 else "unpublished"
            return {"uid": uid, "mode": mode}
        require(data in (None, {}), "publication claim differs from the current database")
        require(database["head"] == 0 and database["phase"] == "uninitialized" and database["origin"] is None,
                "an unclaimed receipt requires a fresh authority database")
        if attempt == 3:
            break
        try:
            request("PUT", {**current, "data": binding})
        except Retry:
            continue
    raise Failure("publication claim could not be recorded and confirmed")


def seal_receipt(request, namespace, release, uid, binding, data):
    # Re-read after success, a conflict, or a lost reply. A replacement object
    # cannot confirm a write to the resourceVersion of the original UID.
    for attempt in range(4):
        current = read_receipt(request, namespace, release, binding["deliveryFingerprint"])
        require(current["metadata"]["uid"] == uid, "receipt was replaced during publication")
        if current.get("immutable") is True:
            require(current.get("data") == data, "sealed publication receipt differs")
            return
        require(current.get("data") == binding, "publication claim differs from the current database")
        if attempt == 3:
            break
        try:
            request("PUT", {**current, "immutable": True, "data": data})
        except Retry:
            continue
    raise Failure("publication receipt could not be sealed and confirmed")


def main():
    namespace, release = os.environ["RELEASE_NAMESPACE"], os.environ["RELEASE_NAME"]
    require(namespace == "prt-kaname" and release == "kaname", "invalid Kaname release identity")
    work = Path("/work")
    request = kube_request(namespace)
    fingerprint = os.environ["DELIVERY_FINGERPRINT"]
    if sys.argv[1:] == ["claim"]:
        database = decode((work / "inspect.json").read_bytes())
        binding = database_binding(database, fingerprint)
        intent = claim_receipt(request, namespace, release, database, binding)
        (work / "intent.json").write_text(json.dumps({**binding, **intent}))
        (work / "mode").write_text(intent["mode"] + "\n")
        return

    require(sys.argv[1:] == ["seal"], "expected the claim or seal phase")
    database = decode((work / "confirm.json").read_bytes())
    binding = database_binding(database, fingerprint)
    intent = decode((work / "intent.json").read_bytes())
    require(intent == {**binding, "uid": intent["uid"], "mode": intent["mode"]} and UID.fullmatch(intent["uid"]),
            "database identity changed during publication")
    verified = decode((work / "verified-publication.json").read_bytes())
    confirm_live(database, verified)
    data = {**binding, **origin_data(database)}
    if intent["mode"] == "sealed":
        current = read_receipt(request, namespace, release, fingerprint)
        require(current["metadata"]["uid"] == intent["uid"] and current.get("immutable") is True
                and current.get("data") == data, "sealed publication receipt changed during startup")
        return
    require(intent["mode"] in ("published", "unpublished"), "invalid publication mode")
    require(database["head"] == 1, "the initial publication advanced before its receipt was sealed")
    derived = publication_data(decode((work / "publication.json").read_bytes()), verified, fingerprint)
    require({**binding, **derived} == data, "verified publication disagrees with the database origin")
    seal_receipt(request, namespace, release, intent["uid"], binding, data)
    print("Verified and sealed the Kaname initial publication receipt")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(str(error))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        sys.exit("Kaname receipt publication could not read or validate its inputs")
