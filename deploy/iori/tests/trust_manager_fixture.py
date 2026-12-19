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
        if key == "root.crt":
            name = "trust-openbao-root"
        elif key.endswith(".anchor.crt"):
            name = "trust-" + key.removesuffix(".anchor.crt") + "-anchor"
        else:
            name = "trust-" + key.removesuffix(".ca.crt")
        documents[TARGETS + name] = {
            "kind": "ConfigMap", "apiVersion": "v1", "data": {"ca.crt": pem},
            "metadata": {"namespace": "prt-openbao", "name": name, "uid": uid, "resourceVersion": "12",
                         "labels": {"trust.cert-manager.io/bundle": name},
                         "annotations": {"trust.cert-manager.io/hash": sha256(pem.encode()).hexdigest()},
                         "ownerReferences": [{"apiVersion": "trust.cert-manager.io/v1alpha1",
                                              "kind": "Bundle", "name": name, "uid": uid,
                                              "controller": True, "blockOwnerDeletion": True}]},
        }
    return source
