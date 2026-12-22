# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Read-only Kubernetes API documents for projected public CA tests."""

from base64 import b64encode
from hashlib import sha256
import json
from textwrap import wrap

SOURCE = "/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"
TARGETS = "/api/v1/namespaces/prt-openbao/configmaps/"


def pem(label):
    encoded = b64encode(label.encode()).decode()
    return "\n".join(("-----BEGIN CERTIFICATE-----", *wrap(encoded, 64), "-----END CERTIFICATE-----"))


def platform_anchors(inventory, active_iori_roles):
    """Model the base release, including peer CAs with no local leaf."""
    authorities = {"openbao-server", "zot-server"}
    for namespace, profile in inventory.items():
        authorities.update(profile.get("peerTrust", ()))
        certificates = profile["certificates"]
        roles = active_iori_roles if namespace == "prt-iori" else certificates
        authorities.update(certificates[role]["authority"] for role in roles)
    keys = {"root.crt"} | {f"{name}.ca.crt" for name in authorities - {"root"}}
    keys.update(f"{name}.anchor.crt" for name in authorities if name.endswith("-postgres"))
    return {key: pem(key) for key in sorted(keys)}


def install(documents, uid, anchors):
    namespace = "prt-trust-manager"
    raw = json.dumps(anchors, sort_keys=True, separators=(",", ":")).encode()
    source = documents[SOURCE] = {
        "kind": "ConfigMap", "apiVersion": "v1", "immutable": True, "data": anchors,
        "metadata": {"name": "openbao-trust-source", "namespace": namespace, "uid": uid, "resourceVersion": "7",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": "trust-manager",
                                     "meta.helm.sh/release-namespace": namespace,
                                     "iori.pro-robotech.io/openbao-pki-uid": uid,
                                     "iori.pro-robotech.io/openbao-pki-sha256": sha256(raw).hexdigest()}},
    }
    for key, pem in anchors.items():
        target_key = "ca.crt"
        if key == "kaname-postgres.ca.crt":
            name, target_key = "bao-certificates-trust", key
        elif key == "root.crt":
            name = "trust-openbao-root"
        elif key.endswith(".anchor.crt"):
            name = "trust-" + key.removesuffix(".anchor.crt") + "-anchor"
        else:
            name = "trust-" + key.removesuffix(".ca.crt")
        documents[TARGETS + name] = {
            "kind": "ConfigMap", "apiVersion": "v1", "data": {target_key: pem},
            "metadata": {"namespace": "prt-openbao", "name": name, "uid": uid, "resourceVersion": "12",
                         "labels": {"trust.cert-manager.io/bundle": name},
                         "annotations": {"trust.cert-manager.io/hash": sha256(pem.encode()).hexdigest()},
                         "ownerReferences": [{"apiVersion": "trust.cert-manager.io/v1alpha1",
                                              "kind": "Bundle", "name": name, "uid": uid,
                                              "controller": True, "blockOwnerDeletion": True}]},
        }
    return source
