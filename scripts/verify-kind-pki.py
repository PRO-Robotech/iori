#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Read public Kind PKI, including the dedicated OpenBao serving CA, and verify live TLS."""

import argparse
import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import http.client
import json
import math
import os
from pathlib import Path
import re
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from urllib.parse import urlencode

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID, SignatureAlgorithmOID


KIND = runpy.run_path(str(Path(__file__).resolve().parents[1] / "deploy/iori/tests/accept_openbao_kind.py"))
require = KIND["require"]
output = KIND["output"]
ROLE = {
    frozenset(): "signer",
    frozenset({EKU.CODE_SIGNING}): "signer",
    frozenset({EKU.CLIENT_AUTH}): "client",
    frozenset({EKU.SERVER_AUTH}): "server",
    frozenset({EKU.SERVER_AUTH, EKU.CLIENT_AUTH}): "peer",
}
SAN_FIELDS = (
    ("dnsNames", x509.DNSName), ("uris", x509.UniformResourceIdentifier),
    ("ipAddresses", x509.IPAddress), ("emailAddresses", x509.RFC822Name),
)
INITIAL_SERVER = ("prt-openbao", KIND["OPENBAO_BOOTSTRAP_CERTIFICATE"])
TRUST_MANAGER = "trust-manager"
TRUST_NAMESPACE = "prt-trust-manager"
TRUST_SOURCE = "openbao-trust-source"
TRUST_PLAN = "openbao-trust-plan"
TRUST_PLAN_HASH = "iori.pro-robotech.io/distribution-sha256"
BUNDLE_OWNER_ROLE = "trust-manager-platform-owners"
RBAC_GROUP = "rbac.authorization.k8s.io"
BUNDLE_API = "trust.cert-manager.io/v1alpha1"
BUNDLE_LABEL = "trust.cert-manager.io/bundle"
BUNDLE_HASH = "trust.cert-manager.io/hash"
WEBHOOK_DNS = f"{TRUST_MANAGER}.{TRUST_NAMESPACE}.svc"
WEBHOOK_PATH = "/validate-trust-cert-manager-io-v1alpha1-bundle"
CERT_MANAGER = "system:serviceaccount:prt-cert-manager:cert-manager"
# Expected namespace projections, independently of the live Bundle specs. All
# authorities are also read centrally. The prt-openbao entry lists central-only issuers.
NAMESPACE_AUTHORITIES = {
    "prt-cnpg": "backend-servers native-admission-server proxy-client",
    "prt-kyverno": "zot-server",
    "prt-observability": "backend-servers",
    "prt-zot": "zot-server",
    "prt-oci-publish": "application-publisher-client backend-servers image-signing zot-server",
    "prt-iori": (
        "application-publisher-client backend-servers candidate-client "
        "controller-client d5-binding-client d5-lease-client iori-postgres iori-signing "
        "kaname-internal kaname-login-edge kaname-server native-admission-server operator-client "
        "proxy-client public-gateway zot-server"
    ),
    "prt-kaname": "iori-signing kaname-bootstrap-signer kaname-internal kaname-login-edge kaname-postgres kaname-server",
    "prt-openbao": "envoy-control",
}
OBSERVABILITY_NAMESPACE = "prt-observability"
VICTORIA_LOGS = ("vlsingle-iori-observability", 9428, "tls-victoria-logs-server")
VICTORIA_METRICS = ("vmsingle-iori-observability", 8428, "tls-victoria-metrics-server")
IORI_NAMESPACE = "prt-iori"
MANAGED_ISSUER_NAMESPACE = "prt-openbao"
MANAGED_ISSUER_SERVICE = "iori-managed-https-issuer-owner"
MANAGED_ISSUER_CERTIFICATE = "tls-iori-managed-https-issuer-client"
MANAGED_VAULT_ISSUER = "bao-managed-https-issuer-client"
OPENBAO_SERVING_CA = "openbao-serving-ca"
OPENBAO_CONTROLLER = "openbao-platform-controller"
IORI_LISTENERS = (
    ("iori-api", 2, (
        ("iori-api.prt-iori.svc.cluster.local", 8443),
        ("iori-api.prt-iori.svc.cluster.local", 18443),
        ("iori-api-private.prt-iori.svc.cluster.local", 9443),
        ("iori-api-projection.prt-iori.svc.cluster.local", 11443),
        ("iori-api-projection.prt-iori.svc.cluster.local", 11444),
        ("internal-gw.prt-envoy.svc.cluster.local", 10443),
    )),
    ("iori-proxy", 1, (
        ("iori-registry-owner.prt-iori.svc.cluster.local", 8443),
        ("iori-wal-owner.prt-iori.svc.cluster.local", 10443),
        ("iori-vault-projection-proof.prt-iori.svc.cluster.local", 12443),
        ("iori-vault-route.prt-iori.svc.cluster.local", 13443),
        ("iori-workload-fence-readback.prt-iori.svc.cluster.local", 14443),
        ("iori-vault-workload-route.prt-iori.svc.cluster.local", 15443),
        ("iori-workload-delivery-owner.prt-iori.svc.cluster.local", 16443),
        ("iori-workload-observer.prt-iori.svc.cluster.local", 17443),
        ("iori-workload-readback.prt-iori.svc.cluster.local", 18443),
    )),
    ("iori-gateway", 2, (
        ("iori-gateway.prt-iori.svc.cluster.local", 8443),
    )),
)
DATABASE_CERTIFICATE_ROLES = {"client": 47, "server": 23, "peer": 3, "signer": 13}
NATIVE_JOB_CERTIFICATE_ROLES = dict(DATABASE_CERTIFICATE_ROLES, client=48, signer=14)
SYSTEM_INTERMEDIATE_COUNT = 19
POD_FORWARD_READY = re.compile(rb"(?m)^Forwarding from 127\.0\.0\.1:([0-9]+) -> ([0-9]+)\r?\n")


def public_key(obj):
    return obj.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def extension(obj, typ, default=None):
    try:
        return obj.extensions.get_extension_for_class(typ).value
    except x509.ExtensionNotFound:
        return default


def role_of(leaf):
    ca = extension(leaf, x509.BasicConstraints)
    signing = extension(leaf, x509.KeyUsage)
    if ca and ca.ca:
        require(signing and signing.key_cert_sign, "CA cannot sign certificates")
        return "ca"
    require(signing and signing.digital_signature, "missing digital signature key usage")
    role = ROLE.get(frozenset(extension(leaf, x509.ExtendedKeyUsage, [])))
    require(role, "unexpected extended key usages")
    return role


def check_names(obj, spec):
    cn = [x.value for x in obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    require(cn == ([spec["commonName"]] if spec.get("commonName") else []), "common name differs")
    expected = Counter((kind, value) for field, kind in SAN_FIELDS for value in spec.get(field, []))
    actual = Counter((type(entry), str(entry.value)) for entry in extension(obj, x509.SubjectAlternativeName, []))
    require(actual == expected, "subject alternative names differ")


def current_requests(items):
    result = {}
    for req in items:
        if not any(c["type"] == "Ready" and c["status"] == "True" for c in req.get("status", {}).get("conditions", [])):
            continue
        for owner in req["metadata"].get("ownerReferences", []):
            if owner["kind"] == "Certificate" and owner.get("controller"):
                revision = int(req["metadata"]["annotations"]["cert-manager.io/certificate-revision"])
                key = owner["uid"], revision
                require(key not in result, "ambiguous signed request")
                result[key] = req
    return result


def current_ca(ca, root, now):
    ca.verify_directly_issued_by(root)
    require(ca.not_valid_before_utc <= now < ca.not_valid_after_utc and role_of(ca) == "ca", "invalid issuer")


def openbao_bundle_plan():
    plan = {
        "trust-openbao-root": ("root.crt", "ca.crt", {"prt-iori", "prt-kaname", "prt-oci-publish", "prt-openbao", "prt-zot"}),
        "trust-openbao-server": ("openbao-server.ca.crt", "ca.crt", {"prt-envoy", "prt-iori", "prt-kaname", "prt-openbao"}),
        "trust-iori-postgres-anchor": ("iori-postgres.anchor.crt", "ca.crt", {"prt-cnpg", "prt-iori", "prt-observability", "prt-openbao"}),
        "trust-kaname-postgres-anchor": ("kaname-postgres.anchor.crt", "ca.crt", {"prt-observability", "prt-openbao"}),
    }
    for namespace, authorities in NAMESPACE_AUTHORITIES.items():
        for authority in authorities.split():
            source = authority + ".ca.crt"
            # The pinned Kaname dependency mounts this specific ConfigMap and filename.
            name, key = ("bao-certificates-trust", source) if authority == "kaname-postgres" else (
                "trust-" + authority, "ca.crt")
            _, _, destinations = plan.setdefault(name, (source, key, {"prt-openbao"}))
            destinations.add(namespace)
    return plan


def live_object(obj, api_version, kind, namespace, name):
    meta = obj["metadata"]
    require(obj.get("apiVersion") == api_version and obj.get("kind") == kind and
            meta.get("name") == name and (meta.get("namespace") or None) == namespace and
            meta.get("uid") and meta.get("resourceVersion") and not meta.get("deletionTimestamp"),
            f"{namespace or 'cluster'}/{name}: unexpected live {kind} identity")
    return meta


def require_helm_owner(meta, release, namespace):
    annotations = meta.get("annotations", {})
    require(meta.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm" and
            annotations.get("meta.helm.sh/release-name") == release and
            annotations.get("meta.helm.sh/release-namespace") == namespace and not meta.get("ownerReferences"),
            f"{meta['name']}: unexpected Helm owner")


def current_condition(obj, name, reason=None):
    meta = obj["metadata"]
    generation = meta.get("generation")
    conditions = [condition for condition in obj.get("status", {}).get("conditions", [])
                  if condition.get("type") == name]
    require(type(generation) is int and generation > 0 and len(conditions) == 1 and
            conditions[0].get("observedGeneration") == generation and conditions[0].get("status") == "True" and
            (reason is None or conditions[0].get("reason") == reason),
            f"{meta['name']}: no current {name} condition")


def go_json_digest(data):
    # encoding/json uses UTF-8 but escapes HTML delimiters and the two JavaScript line separators.
    escaped = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).translate(
        str.maketrans({"<": r"\u003c", ">": r"\u003e", "&": r"\u0026", "\u2028": r"\u2028", "\u2029": r"\u2029"}))
    return sha256(escaped.encode()).hexdigest()


def single_pem_certificate(pem, name, *, trailing_lf=True):
    certs = x509.load_pem_x509_certificates(pem)
    message = f"{name}: expected one canonical PEM certificate"
    require(len(certs) == 1, message)
    canonical = certs[0].public_bytes(Encoding.PEM)
    if not trailing_lf:
        # trust-manager v0.26.0 omits the final LF from its single-certificate ConfigMap targets.
        canonical = canonical.removesuffix(b"\n")
    require(canonical == pem, message)
    return certs[0]


def verify_trust_catalogue(public, expected_keys):
    meta = live_object(public, "v1", "ConfigMap", TRUST_NAMESPACE, TRUST_SOURCE)
    require_helm_owner(meta, TRUST_MANAGER, TRUST_NAMESPACE)
    require(public.get("immutable") is True and not public.get("binaryData"), "mutable or binary OpenBao PKI")
    data = public["data"]
    require(data.keys() == expected_keys and all(isinstance(pem, str) for pem in data.values()),
            "unexpected OpenBao trust source keys")
    annotations = meta["annotations"]
    require(annotations.get("iori.pro-robotech.io/certificate-profile") == "iori-database",
            "unexpected OpenBao certificate profile")
    require(annotations.get("iori.pro-robotech.io/openbao-pki-uid") == meta["uid"] and
            annotations.get("iori.pro-robotech.io/openbao-pki-sha256") == go_json_digest(data),
            "OpenBao trust source UID or digest differs")
    certs = {name: single_pem_certificate(pem.encode(), name, trailing_lf=False) for name, pem in data.items()}
    now = datetime.now(timezone.utc)
    root = certs["root.crt"]
    current_ca(root, root, now)
    check_names(root, {"commonName": "Iori Kind Root CA"})
    keys = {public_key(root)}
    for name, cert in certs.items():
        if name.endswith(".anchor.crt"):
            current_ca(cert, cert, now)
            issuer = certs[name.removesuffix(".anchor.crt") + ".ca.crt"]
            require(cert.subject == issuer.subject and public_key(cert) == public_key(issuer) and
                    extension(cert, x509.SubjectKeyIdentifier) == extension(issuer, x509.SubjectKeyIdentifier) and
                    issuer.not_valid_before_utc <= cert.not_valid_before_utc < cert.not_valid_after_utc
                    < issuer.not_valid_after_utc, f"{name}: unexpected PostgreSQL anchor")
        elif name != "root.crt":
            current_ca(cert, root, now)
            check_names(cert, {"commonName": f"Iori Kind {name.removesuffix('.ca.crt')} CA"})
            key = public_key(cert)
            require(key not in keys, f"{name}: OpenBao issuing key is shared")
            keys.add(key)
    return data


def require_inventory(found, expected, name):
    require(found == expected, f"{name} inventory differs: missing {sorted(expected - found)}, "
            f"unexpected {sorted(found - expected)}")


def verify_openbao_trust_plan(read, plan):
    namespace = MANAGED_ISSUER_NAMESPACE
    config = read("configmap", TRUST_PLAN, "-n", namespace)
    meta = live_object(config, "v1", "ConfigMap", namespace, TRUST_PLAN)
    require_helm_owner(meta, "openbao", namespace)
    data = config.get("data", {})
    raw = data.get("distribution.json")
    require(config.get("immutable") is True and not config.get("binaryData") and
            data.keys() == {"distribution.json"} and isinstance(raw, str),
            f"{TRUST_PLAN}: expected immutable Helm plan with distribution.json")
    require(meta["annotations"].get(TRUST_PLAN_HASH) == sha256(raw.encode()).hexdigest(),
            f"{TRUST_PLAN}: distribution digest differs")
    expected = {source: sorted(destinations) for source, _, destinations in plan.values()}
    # Helm emits a compact, key-sorted JSON map. Comparing the complete JSON
    # also detects duplicate keys that a decoder could silently discard.
    require(raw == json.dumps(expected, sort_keys=True, separators=(",", ":")),
            f"{TRUST_PLAN}: distribution differs from the trust inventory")


def read_openbao_bundle_owner(read, plan):
    name = BUNDLE_OWNER_ROLE
    api = f"{RBAC_GROUP}/v1"
    role = read("clusterrole", name)
    meta = live_object(role, api, "ClusterRole", None, name)
    require_helm_owner(meta, "openbao", MANAGED_ISSUER_NAMESPACE)
    require(not role.get("aggregationRule") and role.get("rules") == [{
        "apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/finalizers"],
        "verbs": ["update"], "resourceNames": sorted(plan),
    }], f"{name}: unexpected Bundle finalizers permissions")

    binding = read("clusterrolebinding", name)
    binding_meta = live_object(binding, api, "ClusterRoleBinding", None, name)
    require_helm_owner(binding_meta, "openbao", MANAGED_ISSUER_NAMESPACE)
    require(binding.get("roleRef") == {"apiGroup": RBAC_GROUP, "kind": "ClusterRole", "name": name} and
            binding.get("subjects") == [{"kind": "ServiceAccount", "name": TRUST_MANAGER,
                                         "namespace": TRUST_NAMESPACE}],
            f"{name}: unexpected Bundle finalizers binding")
    return {"apiVersion": api, "kind": "ClusterRole", "name": name, "uid": meta["uid"],
            "controller": True, "blockOwnerDeletion": False}


def verify_trust_distribution(read):
    plan = openbao_bundle_plan()
    public = read("configmap", TRUST_SOURCE, "-n", TRUST_NAMESPACE)
    data = verify_trust_catalogue(public, {source for source, _, _ in plan.values()})
    verify_openbao_trust_plan(read, plan)
    bundle_owner = read_openbao_bundle_owner(read, plan)
    bundles = {}
    for obj in read("bundles.trust.cert-manager.io")["items"]:
        name = obj["metadata"]["name"]
        require(name not in bundles, f"{name}: duplicate Bundle")
        bundles[name] = obj
    require_inventory(bundles.keys(), plan.keys(), "Bundle")
    targets = {}
    for name, (source, key, destinations) in plan.items():
        obj = bundles[name]
        meta = live_object(obj, BUNDLE_API, "Bundle", None, name)
        owners = meta.get("ownerReferences", [])
        require(owners == [bundle_owner] and owners[0]["controller"] is True and
                owners[0]["blockOwnerDeletion"] is False and
                meta.get("labels") == {"app.kubernetes.io/managed-by": "iori-openbao-platform-controller"} and
                not meta.get("annotations"),
                f"{name}: unexpected OpenBao Bundle owner or management metadata")
        require(obj["spec"] == {
            "sources": [{"configMap": {"name": TRUST_SOURCE, "key": source}}],
            "target": {"configMap": {"key": key}, "namespaceSelector": {"matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "In", "values": sorted(destinations)},
            ]}},
        }, f"{name}: unexpected Bundle source or destination spec")
        current_condition(obj, "Synced", "Synced")
        owner = {"apiVersion": BUNDLE_API, "kind": "Bundle", "name": name, "uid": meta["uid"],
                 "controller": True, "blockOwnerDeletion": True}
        for namespace in destinations:
            targets[namespace, name] = (owner, key, data[source])

    seen = set()
    for obj in read("configmaps", "-A")["items"]:
        meta = obj["metadata"]
        namespace, name = meta["namespace"], meta["name"]
        address = namespace, name
        require(address not in {("prt-openbao", "openbao-pki"), ("prt-openbao", "openbao-ca")},
                f"{namespace}/{name}: legacy OpenBao CA ConfigMap still exists")
        owners = meta.get("ownerReferences", [])
        labels = meta.get("labels", {})
        if not (name in plan or name.startswith("trust-") or BUNDLE_LABEL in labels or any(
                owner.get("kind") == "Bundle" and owner.get("apiVersion", "").startswith("trust.cert-manager.io/")
                for owner in owners)):
            continue
        require(address in targets and address not in seen, f"{namespace}/{name}: unexpected or duplicate Bundle target")
        owner, key, pem = targets[address]
        live_object(obj, "v1", "ConfigMap", namespace, name)
        target_data = obj.get("data")
        require(not obj.get("immutable") and not obj.get("binaryData") and owners == [owner] and
                labels.get(BUNDLE_LABEL) == name and target_data == {key: pem} and
                meta.get("annotations", {}).get(BUNDLE_HASH) == sha256(target_data[key].encode()).hexdigest(),
                f"{namespace}/{name}: Bundle target owner, key, bytes or digest differs")
        seen.add(address)
    require_inventory(seen, targets.keys(), "Bundle ConfigMap")
    print(f"PASS sealed OpenBao trust catalogue and Helm trust plan, {len(bundles)} Bundles and {len(seen)} exact ConfigMaps")
    return public


def verify_openbao_serving_ca_access(read):
    rbac = RBAC_GROUP
    subject = {"kind": "ServiceAccount", "name": OPENBAO_CONTROLLER, "namespace": MANAGED_ISSUER_NAMESPACE}
    grants = (
        ("ClusterRole", "openbao-public-ca-namespaces", None, "namespaces",
         ["prt-cnpg", "prt-envoy", "prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"], ["get"]),
        ("ClusterRole", "openbao-certificate-publication-namespaces", None, "namespaces",
         ["prt-oci-publish"], ["get"]),
        ("Role", OPENBAO_SERVING_CA, MANAGED_ISSUER_NAMESPACE, "secrets",
         [OPENBAO_SERVING_CA], ["create", "get", "patch"]),
    )
    for kind, name, namespace, resource, names, verbs in grants:
        scope = ("-n", namespace) if namespace else ()
        role = read(kind.lower(), name, *scope)
        meta = live_object(role, f"{rbac}/v1", kind, namespace, name)
        require_helm_owner(meta, "openbao", MANAGED_ISSUER_NAMESPACE)
        rules = role.get("rules", [])
        require(not role.get("aggregationRule") and len(rules) == 1 and
                rules[0].keys() == {"apiGroups", "resources", "resourceNames", "verbs"} and
                rules[0]["apiGroups"] == [""] and rules[0]["resources"] == [resource] and
                sorted(rules[0]["resourceNames"]) == names and sorted(rules[0]["verbs"]) == verbs,
                f"{name}: unexpected OpenBao controller permissions")

        binding_kind = kind + "Binding"
        binding = read(binding_kind.lower(), name, *scope)
        meta = live_object(binding, f"{rbac}/v1", binding_kind, namespace, name)
        require_helm_owner(meta, "openbao", MANAGED_ISSUER_NAMESPACE)
        require(binding.get("roleRef") == {"apiGroup": rbac, "kind": kind, "name": name} and
                binding.get("subjects") == [subject], f"{name}: unexpected OpenBao controller binding")


def verify_openbao_serving_ca(read, objects, public):
    namespace, name = MANAGED_ISSUER_NAMESPACE, MANAGED_VAULT_ISSUER
    issuers = [obj for obj in objects if obj.get("kind") == "Issuer" and
               obj["metadata"].get("namespace") == namespace and obj["metadata"].get("name") == name]
    require(len(issuers) == 1, f"{namespace}/{name}: expected one managed HTTPS Vault Issuer")
    issuer = issuers[0]
    meta = live_object(issuer, "cert-manager.io/v1", "Issuer", namespace, name)
    require_helm_owner(meta, "openbao", namespace)
    vault = issuer.get("spec", {}).get("vault", {})
    require(vault.get("server") == "https://openbao.prt-openbao.svc.cluster.local:8200" and
            vault.get("caBundleSecretRef") == {"name": OPENBAO_SERVING_CA, "key": "ca.crt"} and
            "caBundle" not in vault, f"{namespace}/{name}: unexpected OpenBao serving CA reference")

    verify_openbao_serving_ca_access(read)
    # The source and trust-manager projection were already checked byte for byte.
    pem = public["data"]["openbao-server.ca.crt"].encode()
    secret = read("secret", OPENBAO_SERVING_CA, "-n", namespace)
    meta = live_object(secret, "v1", "Secret", namespace, OPENBAO_SERVING_CA)
    require(meta.get("labels") == {"app.kubernetes.io/managed-by": OPENBAO_CONTROLLER} and
            not any(meta.get(field) for field in ("annotations", "ownerReferences", "finalizers", "generateName")) and
            secret.get("immutable") is True and secret.get("type") == "Opaque" and not secret.get("stringData") and
            secret.get("data") == {"ca.crt": base64.b64encode(pem).decode("ascii")},
            f"{namespace}/{OPENBAO_SERVING_CA}: expected the controller's immutable public CA")
    print(f"PASS {namespace}/{name} uses {OPENBAO_SERVING_CA} with the projected CA and named controller permissions")


def verify_issuer_connections(issuers, data):
    endpoint = "https://openbao.prt-openbao.svc.cluster.local"
    transport = base64.b64encode(data["openbao-server.ca.crt"].encode("ascii")).decode("ascii")
    bootstrap_issuer = (MANAGED_ISSUER_NAMESPACE, KIND["OPENBAO_BOOTSTRAP_ISSUER"])
    count = 0
    for address, issuer in sorted(issuers.items()):
        namespace, name = address
        spec = issuer["spec"]
        if address == bootstrap_issuer:
            require(spec == {"selfSigned": {}}, f"{namespace}/{name}: unexpected bootstrap Issuer")
            continue
        # Only the OpenBao server renews over the bootstrap listener and pins its TLS leaf.
        # The other Vault Issuers use the OpenBao serving CA.
        trust = {"caBundle": transport}
        server = f"{endpoint}:8200"
        if namespace == MANAGED_ISSUER_NAMESPACE:
            trust = {"caBundleSecretRef": {"name": OPENBAO_SERVING_CA, "key": "ca.crt"}}
            if name == "bao-openbao-server":
                server = KIND["OPENBAO_BOOTSTRAP_URL"]
                trust = {"caBundleSecretRef": KIND["OPENBAO_BOOTSTRAP_TRUST"]}
        vault = spec.get("vault", {})
        auth = {"kubernetes": {"mountPath": "/v1/auth/k8s-kind", "role": name, "serviceAccountRef": {"name": name}}}
        # The profile digest binds path and certificate subjects, including
        # on-demand database issuers that have no current Certificate.
        require(set(spec) == {"vault"} and "path" in vault and
                vault == {"path": vault["path"], "server": server, "auth": auth, **trust},
                f"{namespace}/{name}: unexpected Vault Issuer transport or identity")
        count += 1
    print(f"PASS {count} system Vault Issuer endpoints, TLS trust bindings and Kubernetes identities")


def bootstrap_server_certificate(pem):
    name = INITIAL_SERVER[1]
    leaf = single_pem_certificate(pem, name)
    key = leaf.public_key()
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
            f"{name}: expected an ECDSA P-256 key")
    expected_use = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                 data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                 crl_sign=False, encipher_only=False, decipher_only=False)
    constraints = extension(leaf, x509.BasicConstraints)
    require(leaf.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256,
            f"{name}: expected an ECDSA SHA-256 signature")
    require(timedelta(0) < leaf.not_valid_after_utc - leaf.not_valid_before_utc <= timedelta(hours=2160),
            f"{name}: bootstrap lifetime must be at most 90 days")
    require(not any(ext.critical and isinstance(ext.value, x509.UnrecognizedExtension) for ext in leaf.extensions),
            f"{name}: unrecognized critical extension")
    require(constraints is not None and not constraints.ca and extension(leaf, x509.KeyUsage) == expected_use and
            extension(leaf, x509.ExtendedKeyUsage) == x509.ExtendedKeyUsage([EKU.SERVER_AUTH]),
            f"{name}: expected a non-CA certificate for TLS servers")
    try:
        leaf.verify_directly_issued_by(leaf)
    except (InvalidSignature, ValueError) as error:
        raise KIND["AcceptanceFailure"](f"{name}: expected a self-signed certificate") from error
    return leaf


def verify_openbao_bootstrap_secret(kube, leaf):
    trust = KIND["OPENBAO_BOOTSTRAP_TRUST"]
    pem = output(*kube, "get", "secret", trust["name"], "-n", INITIAL_SERVER[0],
                 "-o", r"jsonpath={.data.tls\.crt}", timeout=40)
    require(base64.b64decode(pem, validate=True) == leaf.public_bytes(Encoding.PEM),
            f"{INITIAL_SERVER[0]}/{trust['name']}: {trust['key']} differs from the issued bootstrap certificate")


def root_webhook_leaf(pem, ca, root, name):
    # cert-manager excludes the self-signed root from tls.crt. Kyverno
    # also requires exactly one PEM block in the serving Secret.
    leaf = single_pem_certificate(pem, name, trailing_lf=pem.endswith(b"\n"))
    require(ca.removesuffix(b"\n") == root.public_bytes(Encoding.PEM).removesuffix(b"\n"),
            f"{name}: expected the system root as the webhook CA")
    try:
        leaf.verify_directly_issued_by(root)
    except (InvalidSignature, ValueError) as error:
        raise KIND["AcceptanceFailure"](f"{name}: webhook leaf is not signed by the system root") from error
    constraints = extension(leaf, x509.BasicConstraints)
    usage = extension(leaf, x509.KeyUsage)
    require((not constraints or not constraints.ca) and usage and usage.digital_signature and not usage.key_cert_sign
            and extension(leaf, x509.ExtendedKeyUsage) == x509.ExtendedKeyUsage([EKU.SERVER_AUTH]),
            f"{name}: expected a non-CA leaf with only TLS server EKU")
    return leaf


def verify(objects, requests, public, managed=None):
    system = KIND["verify_installed_certificates"](objects, managed, database=True)
    require(public.get("immutable") is True, "mutable OpenBao PKI")
    catalogue = {name: x509.load_pem_x509_certificate(pem.encode()) for name, pem in public["data"].items()}
    now = datetime.now(timezone.utc)
    root = catalogue["root.crt"]
    current_ca(root, root, now)
    certs, issuers = {}, {}
    for obj in system:
        m = obj["metadata"]
        (certs if obj["kind"] == "Certificate" else issuers)[m["namespace"], m["name"]] = obj
    verify_issuer_connections(issuers, public["data"])
    signed = current_requests(requests)
    leaves, authorities, direct_root, key_set, count = {}, {}, set(), set(), Counter()
    ca_keys = {public_key(ca) for ca in catalogue.values()}
    root_webhooks = KIND["ROOT_WEBHOOK_CERTIFICATES"]
    for (ns, name), cert in sorted(certs.items()):
        spec = cert["spec"]
        bootstrap = (ns, name) == INITIAL_SERVER
        mount = None
        if not bootstrap:
            issuer_name = spec["issuerRef"]["name"]
            vault = issuers[ns, issuer_name]["spec"]["vault"]
            mount, operation, subject = vault["path"].split("/")
            require(mount.startswith("pki-") and operation == "sign" and
                    issuer_name == "bao-" + subject == vault["auth"]["kubernetes"]["role"],
                    "unexpected issuer or Kubernetes authentication role")
        req = signed[cert["metadata"]["uid"], int(cert["status"]["revision"])]
        require(req["metadata"]["namespace"] == ns and req["spec"]["issuerRef"]["name"] == spec["issuerRef"]["name"],
                "certificate request belongs to another issuer")
        csr = x509.load_pem_x509_csr(base64.b64decode(req["spec"]["request"], validate=True))
        pem = base64.b64decode(req["status"]["certificate"], validate=True)
        if bootstrap:
            require(req["spec"]["issuerRef"] == spec["issuerRef"], "unexpected OpenBao bootstrap request Issuer")
            leaf = bootstrap_server_certificate(pem)
        elif mount == "pki-root":
            address = ns, subject
            ref = {"group": "cert-manager.io", "kind": "Issuer", "name": issuer_name}
            require(root_webhooks.get(address) == name and address not in direct_root and
                    req["spec"]["issuerRef"] == ref and req["spec"].get("username") == CERT_MANAGER and
                    not req["spec"].get("isCA"),
                    f"{ns}/{name}: unexpected system-root webhook identity or request Issuer")
            ca = base64.b64decode(req["status"].get("ca", ""), validate=True)
            leaf = root_webhook_leaf(pem, ca, root, name)
            direct_root.add(address)
        else:
            leaf = x509.load_pem_x509_certificates(pem)[0]
            issuer = catalogue[mount[4:] + ".ca.crt"]
            current_ca(issuer, root, now)
            leaf.verify_directly_issued_by(issuer)
            authorities[mount] = public_key(issuer)
        require(csr.is_signature_valid and public_key(csr) == public_key(leaf), "invalid CSR or key mismatch")
        require(leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc, "leaf is outside validity period")
        check_names(csr, spec)
        check_names(leaf, spec)
        key = public_key(leaf)
        require(key not in key_set and key not in ca_keys, "public key assigned twice")
        key_set.add(key)
        role = role_of(leaf)
        require(name.endswith("-" + role), "certificate name conflicts with actual key usage")
        leaves[ns, name] = leaf
        count[role] += 1
        print(ns, name, role, spec["secretName"])
    require_inventory(direct_root, root_webhooks.keys(), "direct system-root webhook leaf")
    require(len(authorities) == len(set(authorities.values())) == SYSTEM_INTERMEDIATE_COUNT,
            "intermediate key reuse or unexpected issuer count")
    require(count == NATIVE_JOB_CERTIFICATE_ROLES, "unexpected certificate roles")
    print(f"PASS {len(certs)} signed requests, {len(leaves)} distinct keys, {len(authorities)} intermediates, "
          f"{len(direct_root)} direct system-root webhook leaves, {len(leaves) - len(direct_root) - 1} "
          "intermediate-issued leaves and 1 self-signed bootstrap server")
    return leaves, root


def trust_manager_certificate(objects, requests):
    profile = {}
    for obj in objects:
        if obj["metadata"].get("namespace") != TRUST_NAMESPACE:
            continue
        kind = obj.get("kind")
        require(kind in {"Issuer", "Certificate"} and kind not in profile, "unexpected trust-manager PKI inventory")
        meta = live_object(obj, "cert-manager.io/v1", kind, TRUST_NAMESPACE, TRUST_MANAGER)
        require_helm_owner(meta, TRUST_MANAGER, TRUST_NAMESPACE)
        current_condition(obj, "Ready")
        profile[kind] = obj
    require(profile.keys() == {"Issuer", "Certificate"}, "expected one trust-manager Issuer and Certificate")
    certificate = profile["Certificate"]
    ref = {"name": TRUST_MANAGER, "kind": "Issuer", "group": "cert-manager.io"}
    status = certificate["status"]
    revision = status.get("revision")
    require(type(revision) is int and revision > 0, "missing current trust-manager Certificate revision")
    uid = certificate["metadata"]["uid"]
    candidates = [
        req for req in requests if req["metadata"].get("namespace") == TRUST_NAMESPACE and
        req["metadata"].get("annotations", {}).get("cert-manager.io/certificate-revision") == str(revision) and
        any(owner.get("uid") == uid for owner in req["metadata"].get("ownerReferences", []))
    ]
    require(len(candidates) == 1, "missing or duplicate current trust-manager CertificateRequest")
    request = candidates[0]
    meta = live_object(request, "cert-manager.io/v1", "CertificateRequest", TRUST_NAMESPACE, request["metadata"]["name"])
    require(meta["ownerReferences"] == [{"apiVersion": "cert-manager.io/v1", "kind": "Certificate",
                                       "name": TRUST_MANAGER, "uid": uid, "controller": True, "blockOwnerDeletion": True}]
            and meta["annotations"].get("cert-manager.io/certificate-name") == TRUST_MANAGER and
            request["spec"].get("issuerRef") == ref and request["spec"].get("username") == CERT_MANAGER and
            not request["spec"].get("isCA"), "trust-manager CertificateRequest owner, issuer or requester differs")
    request_status = request["status"]
    conditions = request_status.get("conditions", [])
    by_type = {condition["type"]: condition for condition in conditions}
    require(len(by_type) == len(conditions) and by_type.get("Approved", {}).get("status") == "True" and
            by_type.get("Ready", {}).get("status") == "True" and by_type["Ready"].get("reason") == "Issued" and
            not {"Denied", "InvalidRequest"}.intersection(by_type),
            "trust-manager CertificateRequest is not approved and issued")
    pem = base64.b64decode(request_status["certificate"], validate=True)
    require(base64.b64decode(request_status["ca"], validate=True) == pem,
            "trust-manager self-signed CertificateRequest CA differs from its leaf")
    leaf = single_pem_certificate(pem, TRUST_MANAGER)
    csr = x509.load_pem_x509_csr(base64.b64decode(request["spec"]["request"], validate=True))
    require(csr.is_signature_valid and public_key(csr) == public_key(leaf), "invalid trust-manager CSR or key mismatch")
    names = {"commonName": WEBHOOK_DNS, "dnsNames": [WEBHOOK_DNS]}
    check_names(csr, names)
    check_names(leaf, names)
    leaf.verify_directly_issued_by(leaf)
    now = datetime.now(timezone.utc)
    constraints = extension(leaf, x509.BasicConstraints)
    usage = extension(leaf, x509.KeyUsage)
    eku = extension(leaf, x509.ExtendedKeyUsage, [])
    require((not constraints or not constraints.ca) and usage and usage.digital_signature and not usage.key_cert_sign and
            (not eku or set(eku) == {EKU.SERVER_AUTH}) and leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc and
            leaf.not_valid_before_utc == datetime.fromisoformat(status["notBefore"].replace("Z", "+00:00")) and
            leaf.not_valid_after_utc == datetime.fromisoformat(status["notAfter"].replace("Z", "+00:00")),
            "trust-manager leaf usages, validity or Certificate status differ")
    return leaf


def verify_trust_manager_webhook(kube, read, objects, requests, public, leaves):
    leaf = trust_manager_certificate(objects, requests)
    key = public_key(leaf)
    require(all(key != public_key(cert) for cert in leaves.values()) and
            all(key != public_key(x509.load_pem_x509_certificate(pem.encode())) for pem in public["data"].values()),
            "trust-manager webhook key is shared with OpenBao PKI")
    service = read("service", TRUST_MANAGER, "-n", TRUST_NAMESPACE)
    meta = live_object(service, "v1", "Service", TRUST_NAMESPACE, TRUST_MANAGER)
    require_helm_owner(meta, TRUST_MANAGER, TRUST_NAMESPACE)
    spec = service["spec"]
    require(spec.get("type") == "ClusterIP" and spec.get("clusterIP") not in (None, "", "None") and
            not spec.get("externalIPs") and not spec.get("externalName") and spec.get("selector") == {"app": TRUST_MANAGER} and
            spec.get("ports") == [{"name": "webhook", "port": 443, "targetPort": 6443, "protocol": "TCP"}],
            "unexpected trust-manager webhook Service")
    config = read("validatingwebhookconfigurations.admissionregistration.k8s.io", TRUST_MANAGER)
    meta = live_object(config, "admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", None, TRUST_MANAGER)
    require_helm_owner(meta, TRUST_MANAGER, TRUST_NAMESPACE)
    require(meta["annotations"].get("cert-manager.io/inject-ca-from-secret") == f"{TRUST_NAMESPACE}/trust-manager-tls" and
            "cert-manager.io/inject-ca-from" not in meta["annotations"] and
            "cert-manager.io/inject-apiserver-ca" not in meta["annotations"] and
            len(config.get("webhooks", [])) == 1, "unexpected trust-manager webhook CA source or inventory")
    hook = config["webhooks"][0]
    client = hook["clientConfig"]
    target = client.get("service", {})
    rule = {"apiGroups": ["trust.cert-manager.io"], "apiVersions": ["v1alpha1"], "resources": ["bundles"],
            "operations": ["CREATE", "UPDATE"]}
    actual_rules = [{name: value for name, value in entry.items() if (name, value) != ("scope", "*")}
                    for entry in hook.get("rules", [])]
    require(hook.get("name") == "trust.cert-manager.io" and hook.get("failurePolicy") == "Fail" and
            hook.get("sideEffects") == "None" and hook.get("admissionReviewVersions") == ["v1"] and actual_rules == [rule] and
            not any(hook.get(field) for field in ("namespaceSelector", "objectSelector", "matchConditions")) and
            client.keys() == {"service", "caBundle"} and {"port": 443, **target} ==
            {"namespace": TRUST_NAMESPACE, "name": TRUST_MANAGER, "path": WEBHOOK_PATH, "port": 443},
            "unexpected trust-manager validating webhook policy or service reference")
    pem = leaf.public_bytes(Encoding.PEM)
    require(base64.b64decode(client["caBundle"], validate=True) == pem,
            "trust-manager webhook caBundle differs from its current self-signed certificate")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=pem.decode("ascii"))
    with KIND["port_forward"](kube, TRUST_NAMESPACE, f"svc/{TRUST_MANAGER}", 443) as port, \
            socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
            context.wrap_socket(tcp, server_hostname=WEBHOOK_DNS) as conn:
        require(conn.getpeercert(binary_form=True) == leaf.public_bytes(Encoding.DER),
                "trust-manager webhook did not serve its current self-signed certificate")
    print("PASS trust-manager Ready Issuer and Certificate, validating webhook CA and live Service TLS")


def probe(kube, root, leaf, ns, name, remote, path, status):
    context = ssl.create_default_context(cadata=root.public_bytes(Encoding.PEM).decode("ascii"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    dns = f"{name}.{ns}.svc.cluster.local"
    with KIND["port_forward"](kube, ns, "svc/" + name, remote) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
                context.wrap_socket(tcp, server_hostname=dns) as conn:
            require(conn.getpeercert(binary_form=True) == leaf.public_bytes(Encoding.DER),
                    "service presented a different certificate")
            conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {dns}\r\nConnection: close\r\n\r\n".encode("ascii"))
            response = http.client.HTTPResponse(conn)
            response.begin()
            require(response.status == status, "unexpected HTTP response")
            if status == 401:
                require(response.getheader("WWW-Authenticate", "").lower().startswith("bearer "), "missing bearer challenge")
            if name == "openbao":
                health = json.loads(response.read(65536))
                require(health["initialized"] and not health["sealed"] and not health["standby"], "OpenBao not active")
            print("PASS", f"{dns}:{remote}", conn.version(), path, status)


def ready_pod_names(read, component, expected):
    selector = f"app.kubernetes.io/name={component},app.kubernetes.io/instance={component}"
    pods = read("pods", "-n", IORI_NAMESPACE, "-l", selector)["items"]
    require(len(pods) == expected, f"{component}: expected {expected} pods, found {len(pods)}")
    names = set()
    for pod in pods:
        name = pod["metadata"]["name"]
        status = pod.get("status", {})
        require(name not in names, f"{component}: duplicate pod {name}")
        require(not pod["metadata"].get("deletionTimestamp") and status.get("phase") == "Running" and
                any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", [])),
                f"{name}: pod is not ready")
        names.add(name)
    return sorted(names)


@contextmanager
def forward_pod_ports(kube, pod, remote_ports):
    command = (*kube, "port-forward", "-n", IORI_NAMESPACE, "--address=127.0.0.1", f"pod/{pod}",
               *(f":{port}" for port in remote_ports))
    with tempfile.TemporaryFile() as messages, KIND["running"](
        command, stdin=subprocess.DEVNULL, stdout=messages, stderr=subprocess.DEVNULL,
    ) as process:
        deadline = time.monotonic() + 25
        while True:
            require(process.poll() is None, f"{pod}: local port-forward exited during startup")
            ports = {int(remote): int(local) for local, remote in POD_FORWARD_READY.findall(
                os.pread(messages.fileno(), 4096, 0)
            )}
            missing = sorted(set(remote_ports) - ports.keys())
            if not missing:
                yield ports
                return
            message = f"{pod}: local port-forward did not become ready for remote ports {missing}"
            time.sleep(min(0.1, KIND["seconds_left"](deadline, message)))


def pinned_tls13_context(root):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=root.public_bytes(Encoding.PEM).decode("ascii"))
    return context


def verify_managed_issuer_client(read, leaves):
    namespace, name = MANAGED_ISSUER_NAMESPACE, MANAGED_ISSUER_SERVICE
    leaf = leaves[namespace, MANAGED_ISSUER_CERTIFICATE]
    require(role_of(leaf) == "client", "managed HTTPS requires a client-only certificate")
    check_names(leaf, {"uris": ["spiffe://iori-kind.local/owners/iori-managed-https-issuer"]})
    selector = f"app.kubernetes.io/name={name},app.kubernetes.io/instance={name}"
    pods = read("pods", "-n", namespace, "-l", selector)["items"]
    require(len(pods) == 1, "expected one managed HTTPS issuer Pod")
    pod = pods[0]
    labels = pod["metadata"]["labels"]
    spec = pod["spec"]
    require(not pod["metadata"].get("deletionTimestamp") and spec["serviceAccountName"] == name and
            any(c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]),
            "managed HTTPS issuer Pod is not ready")
    services = read("services", "-n", namespace)["items"]
    for service in services:
        selected = service["spec"].get("selector", {})
        require(service["metadata"]["name"] != name and
                not (selected and all(labels.get(key) == value for key, value in selected.items())),
                "a Service exposes the managed HTTPS issuer")
    volumes = [v["name"] for v in spec["volumes"]
               if v.get("secret", {}).get("secretName") == MANAGED_ISSUER_CERTIFICATE]
    require(volumes == ["issuer-tls"], "unexpected managed HTTPS credential volume")
    issuer = [c for c in spec["containers"] if c["name"] == "issuer"]
    require(len(issuer) == 1 and not issuer[0].get("ports") and
            issuer[0]["readinessProbe"].get("exec", {}).get("command") ==
            ["/iori-adapter", "managed-https-issuer-ready", "--config", "/etc/iori/managed-https/config.json"],
            "managed HTTPS issuer must reconcile as an outbound client")
    mounts = [(c["name"], m["mountPath"], m.get("readOnly")) for c in
              spec.get("initContainers", []) + spec["containers"] + spec.get("ephemeralContainers", [])
              for m in c.get("volumeMounts", []) if m["name"] in volumes]
    require(mounts == [("issuer", "/etc/iori/managed-https-tls", True)],
            "managed HTTPS credential must be private to the issuer")
    print("PASS managed HTTPS issuer client identity and private credential mount")


def cnpg_metrics_targets(read):
    targets = {}
    for app, replicas in (("iori", 2), ("kaname", 1)):
        ns, cluster = "prt-" + app, app + "-postgres"
        obj = read("clusters.postgresql.cnpg.io", cluster, "-n", ns)
        meta = live_object(obj, "postgresql.cnpg.io/v1", "Cluster", ns, cluster)
        require(obj["spec"]["instances"] == replicas and obj["spec"]["monitoring"] == {
            "disableDefaultQueries": False, "enablePodMonitor": False, "tls": {"enabled": True},
            "customQueriesConfigMap": [{"key": "queries", "name": "cnpg-default-monitoring"}],
        }, f"{cluster}: expected the native CNPG HTTPS exporter and default query set")
        selector = f"cnpg.io/cluster={cluster},cnpg.io/podRole=instance"
        pods = read("pods", "-n", ns, "-l", selector)["items"]
        require(len(pods) == replicas, f"{cluster}: unexpected number of instances")
        roles = []
        for pod in pods:
            name = pod["metadata"]["name"]
            pm = live_object(pod, "v1", "Pod", ns, name)
            uid, role = pm["uid"], pm["labels"]["cnpg.io/instanceRole"]
            require(uid not in targets and pm["labels"]["cnpg.io/cluster"] == cluster and
                    pm["labels"]["cnpg.io/podRole"] == "instance" and
                    any(o.get("controller") and o.get("kind") == "Cluster" and o.get("uid") == meta["uid"]
                        for o in pm.get("ownerReferences", [])) and pod["status"]["phase"] == "Running" and
                    any(c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]),
                    f"{name}: expected a live Ready instance owned by {cluster}")
            roles.append(role)
            targets[uid] = (ns, cluster, name, role)
        require(sorted(roles) == ["primary"] + ["replica"] * (replicas - 1), f"{cluster}: unexpected primary or replicas")
    return targets


def cnpg_metrics_observed(raw, targets, start, end):
    # A stale sample from an earlier Pod with a reused name must never pass.
    samples = {}
    for line in raw.splitlines():
        row = json.loads(line)
        labels = row["metric"]
        uid, metric = labels["pod_uid"], labels["__name__"]
        identity = (labels["namespace"], labels["cnpg_cluster"], labels["pod"], labels["cnpg_role"])
        require(targets.get(uid) == identity and labels["cluster_id"] == "iori-kind" and
                labels["container"] == "postgres" and metric in ("up", "cnpg_pg_replication_in_recovery"),
                "metrics do not match the exact live CNPG instance")
        for stamp, value in zip(row["timestamps"], row["values"], strict=True):
            require(type(stamp) is int and type(value) in (int, float) and start <= stamp <= end,
                    "invalid or stale CNPG metrics sample")
            key = (uid, metric)
            old = samples.get(key)
            if old is None or old[0] < stamp:
                samples[key] = (stamp, value)
            elif old[0] == stamp:
                require(old[1] == value, "conflicting CNPG samples")
    for uid, (_, _, _, role) in targets.items():
        stamp, up = samples.get((uid, "up"), (None, 0))
        recovery = samples.get((uid, "cnpg_pg_replication_in_recovery"))
        if up != 1 or recovery != (stamp, int(role == "replica")):
            return False
    return bool(targets)


def kind_kubelet_target(read):
    nodes = read("nodes")["items"]
    require(len(nodes) == 1, "expected the pinned Kind control plane")
    node, = nodes
    meta, status = node["metadata"], node["status"]
    addresses = [a["address"] for a in status["addresses"] if a["type"] == "InternalIP"]
    require(len(addresses) == 1 and len(status["addresses"]) == 2 and
            {"type": "Hostname", "address": meta["name"]} in status["addresses"] and
            status["daemonEndpoints"]["kubeletEndpoint"]["Port"] == 10250 and not meta.get("deletionTimestamp"),
            "unexpected kubelet address")
    agent = read("vmagents.operator.victoriametrics.com", "iori-observability", "-n", "prt-observability")["spec"]
    require(agent["podMetadata"]["annotations"]["iori.pro-robotech.io/kubelet-node-uid"] == meta["uid"] and
            agent["nodeSelector"].get("kubernetes.io/hostname") == meta["name"],
            "kubelet differs from the Node pinned at installation")
    pem = "/etc/iori/kubelet.crt"
    require([v["hostPath"] for v in agent["volumes"] if "hostPath" in v] == [
                {"path": "/var/lib/kubelet/pki/kubelet.crt", "type": "File"}] and
            [v["name"] for v in agent["volumes"] if "hostPath" in v] == ["kubelet-serving-public"] and
            [m for m in agent["volumeMounts"] if m["name"] == "kubelet-serving-public"] == [
                {"name": "kubelet-serving-public", "mountPath": pem, "readOnly": True}],
            "vmagent must mount only the public kubelet certificate read-only")
    scrape = read("vmnodescrapes.operator.victoriametrics.com", "iori-kubelet-workload-usage",
                  "-n", "prt-observability")["spec"]
    tls = scrape["tlsConfig"]
    require(scrape.get("scheme") == "https" and scrape.get("path") == "/metrics/cadvisor" and
            tls.get("caFile") == pem and not tls.get("insecureSkipVerify") and tls.get("serverName") == meta["name"] and
            scrape.get("bearerTokenFile") == "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "vmagent must verify the serving certificate at the kubelet address")
    return meta["name"], meta["uid"], addresses[0] + ":10250"


CADVISOR_SERIES = ("iori_cadvisor_pod_cpu_usage_seconds_total", "iori_cadvisor_pod_memory_working_set_bytes",
                   "iori_cadvisor_pod_start_time_seconds")


def cadvisor_observed(raw, target, pods, start, end):
    node, _, endpoint = target
    samples, roots = {}, {}
    for line in raw.splitlines():
        row = json.loads(line)
        labels = row["metric"]
        uid, metric, cg = labels.get("pod_uid"), labels["__name__"], labels.get("id")
        require(uid in pods and metric in CADVISOR_SERIES and
                (labels.get("cluster_id"), labels.get("node_name"), labels.get("kubelet_endpoint")) ==
                ("iori-kind", node, endpoint), "cAdvisor returned an unexpected metric source")
        parent = "/kubelet.slice/kubelet-kubepods.slice/"
        suffix = "-pod" + uid.replace("-", "_") + ".slice"
        require(cg in {parent + "kubelet-kubepods" + suffix,
                       parent + "kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable" + suffix,
                       parent + "kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort" + suffix}
                and roots.setdefault(uid, cg) == cg, "expected the exact Kind Pod cgroup root")
        for stamp, value in zip(row["timestamps"], row["values"], strict=True):
            require(type(stamp) is int and start <= stamp <= end and type(value) in (float, int) and
                    math.isfinite(value) and 0 <= value < 2**53 and
                    (metric == CADVISOR_SERIES[0] or int(value) == value) and
                    (metric != CADVISOR_SERIES[2] or 0 < value <= stamp // 1000),
                    "invalid cAdvisor sample")
            series = samples.setdefault(uid, {}).setdefault(stamp, {})
            require(series.setdefault(metric, value) == value, "conflicting cAdvisor samples")
    cpu, memory, started = CADVISOR_SERIES
    for uid in pods:
        series = samples.get(uid, {})
        if len(series) < 2:
            return False
        before, after = sorted(series)[-2:]
        first, last = series[before], series[after]
        if (len(first) != 3 or len(last) != 3 or first[started] != last[started] or last[cpu] < first[cpu] or
                last[memory] <= 0 or not 5000 <= after - before <= 25000 or end - after > 25000):
            return False
    return bool(pods)


def victoria_tls_context(public):
    # verify_trust_distribution matches this CA to trust-backend-servers in prt-observability.
    ca = x509.load_pem_x509_certificate(public["data"]["backend-servers.ca.crt"].encode("ascii"))
    context = pinned_tls13_context(ca)
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def victoria_get(port, service, context, leaves, path, limit):
    name, remote, certificate = service
    dns = f"{name}.{OBSERVABILITY_NAMESPACE}.svc"
    authority = f"{dns}:{remote}"
    leaf = leaves[OBSERVABILITY_NAMESPACE, certificate].public_bytes(Encoding.DER)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
            context.wrap_socket(tcp, server_hostname=dns) as conn:
        require(conn.getpeercert(binary_form=True) == leaf, f"{authority}: expected the issued {certificate}")
        conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode("ascii"))
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            endpoint = f"{authority}{path.partition('?')[0]}"
            require(response.status == 200, f"{endpoint}: unexpected HTTPS status {response.status}")
            body = response.read(limit + 1)
            require(len(body) <= limit, f"{endpoint}: HTTPS response exceeds {limit} bytes")
            return body


def verify_victoria_services(kube, read, leaves, public):
    namespace = OBSERVABILITY_NAMESPACE
    context = victoria_tls_context(public)
    for service in (VICTORIA_LOGS, VICTORIA_METRICS):
        name, remote, certificate = service
        obj = read("service", name, "-n", namespace)
        live_object(obj, "v1", "Service", namespace, name)
        spec = obj["spec"]
        ports = [port for port in spec["ports"] if port["port"] == remote]
        require(spec.get("type") == "ClusterIP" and spec.get("clusterIP") not in (None, "", "None")
                and not spec.get("externalIPs") and not spec.get("externalName") and spec.get("selector")
                and len(ports) == 1 and ports[0].get("protocol") == "TCP",
                f"{name}: expected a private ClusterIP Service on TCP {remote}")
        with KIND["port_forward"](kube, namespace, f"svc/{name}", remote) as port:
            victoria_get(port, service, context, leaves, "/health", 4096)
        print(f"PASS {name}.{namespace}.svc:{remote} TLSv1.3 /health 200, issued {certificate}")


def victoria_export(port, selector, start, end, context, leaves):
    query = urlencode({"match[]": selector, "start": start, "end": end})
    return victoria_get(port, VICTORIA_METRICS, context, leaves, f"/api/v1/export?{query}", 262144)


def verify_cnpg_metrics(kube, read, leaves, public):
    targets = cnpg_metrics_targets(read)
    kubelet = kind_kubelet_target(read)
    require(all(KIND["MANAGED_HTTPS_UID"].fullmatch(uid) for uid in targets), "unexpected CNPG instance UID")
    usage = ('{__name__=~"' + "|".join(CADVISOR_SERIES) + '",cluster_id="iori-kind",pod_uid=~"' +
             "|".join(sorted(targets)) + '"}')
    for ns, cluster, pod, role in targets.values():
        dns = f"{cluster}-rw.{ns}.svc"
        tls = ssl.create_default_context(cadata=public["data"][cluster + ".anchor.crt"])
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        with KIND["port_forward"](kube, ns, "pod/" + pod, 9187) as port, \
                socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
                tls.wrap_socket(tcp, server_hostname=dns) as conn:
            require(conn.getpeercert(binary_form=True) == leaves[ns, f"tls-{cluster}-server"].public_bytes(Encoding.DER),
                    f"{pod}: exporter presented an unexpected leaf")
            conn.sendall(f"GET /metrics HTTP/1.1\r\nHost: {dns}\r\nConnection: close\r\n\r\n".encode("ascii"))
            response = http.client.HTTPResponse(conn)
            response.begin()
            body = response.read((4 << 20) + 1)
            expected = f"cnpg_pg_replication_in_recovery {int(role == 'replica')}".encode()
            require(response.status == 200 and len(body) <= 4 << 20 and expected in body.splitlines(),
                    f"{pod}: missing live PostgreSQL replication state over HTTPS")

    # Read only samples taken after the exporter probes. No stale last-value
    # fallback, synthetic writes or cluster configuration during acceptance.
    start = time.time_ns() // 1_000_000
    deadline = time.monotonic() + 100
    selector = ('{__name__=~"up|cnpg_pg_replication_in_recovery",cluster_id="iori-kind",'
                'cnpg_cluster=~"iori-postgres|kaname-postgres"}')
    name, remote, _ = VICTORIA_METRICS
    context = victoria_tls_context(public)
    with KIND["port_forward"](kube, OBSERVABILITY_NAMESPACE, f"svc/{name}", remote) as port:
        while True:
            end = time.time_ns() // 1_000_000
            cnpg = victoria_export(port, selector, start, end, context, leaves)
            cgroups = victoria_export(port, usage, start, end, context, leaves)
            if cnpg_metrics_observed(cnpg, targets, start, end) and cadvisor_observed(cgroups, kubelet, targets, start, end):
                break
            require(time.monotonic() < deadline, "missing fresh exporter, replication or native cAdvisor samples")
            time.sleep(3)
    require(kind_kubelet_target(read) == kubelet, "kubelet identity changed during measurement")
    print(f"PASS kubelet TLS and cAdvisor CPU, working memory and start times for {len(targets)} current Pods")
    require(cnpg_metrics_targets(read) == targets, "CNPG changed during the metrics check")
    print(f"PASS {len(targets)} CNPG HTTPS exporters, fresh vmagent scrapes and primary/replica metrics in VMSingle")


def verify_native_admission_bundles(read, root):
    service = KIND["ADMISSION_SERVICE"]
    configs = [read(kind.lower() + "s.admissionregistration.k8s.io", service) for kind in KIND["ADMISSION_PATHS"]]
    KIND["verify_admission_bundles"](configs, root.public_bytes(Encoding.PEM).decode("ascii"),
                                     native_cnpg_ingress=KIND["installed_cnpg_ingress_policy"](read))
    KIND["verify_cnpg_admission"](read, root.public_bytes(Encoding.PEM).decode("ascii"))
    count = sum(len(paths) for paths in KIND["ADMISSION_PATHS"].values())
    print(f"PASS OpenBao CA injected into all {count} Iori admission routes and verified for CNPG")


def verify_iori_listeners(kube, read, leaves, root):
    context = pinned_tls13_context(root)

    verified = 0
    for component, replicas, listeners in IORI_LISTENERS:
        certificate_name = f"tls-{component}-server"
        expected_leaf = leaves[IORI_NAMESPACE, certificate_name].public_bytes(Encoding.DER)
        remote_ports = tuple(port for _, port in listeners)
        for pod in ready_pod_names(read, component, replicas):
            with forward_pod_ports(kube, pod, remote_ports) as ports:
                for dns, remote in listeners:
                    endpoint = f"{pod} {dns}:{remote}"
                    try:
                        with socket.create_connection(("127.0.0.1", ports[remote]), timeout=10) as tcp, \
                                context.wrap_socket(tcp, server_hostname=dns) as conn:
                            # Verify server identity only. Some listeners require mTLS for application traffic.
                            require(conn.getpeercert(binary_form=True) == expected_leaf,
                                    f"{endpoint}: expected the issued {certificate_name}")
                            print("PASS", endpoint, conn.version(), certificate_name)
                    except OSError as error:
                        raise KIND["AcceptanceFailure"](f"{endpoint}: TLS connection failed: {error}") from error
                    verified += 1
    print(f"PASS {verified} Iori pod TLS listeners")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--managed-https-route", action="append", default=[],
                        metavar="ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT",
                        help="explicitly expected existing Kind managed HTTPS route, repeatable")
    args = parser.parse_args()
    for route in args.managed_https_route:
        KIND["managed_https_address"](route)
    context = args.context
    require(context.startswith("kind-") and output("kubectl", "config", "current-context").decode().strip() == context,
            "expected current Kind context")
    kube = ("kubectl", "--context", context)

    def read(*args):
        return json.loads(output(*kube, "get", *args, "-o", "json", timeout=40))

    objects = read("certificates.cert-manager.io,issuers.cert-manager.io", "-A")["items"]
    requests = read("certificaterequests.cert-manager.io", "-A")["items"]
    public = verify_trust_distribution(read)
    if args.managed_https_route:
        managed = KIND["expected_managed_https_certificates"](read, args.managed_https_route)
        leaves, root = verify(objects, requests, public, managed)
        print(f"PASS {len(managed)} managed HTTPS Issuer and Certificate bindings")
    else:
        leaves, root = verify(objects, requests, public)
    KIND["verify_openbao_bootstrap_ca_absent"](kube)
    bootstrap = leaves[INITIAL_SERVER]
    verify_openbao_bootstrap_secret(kube, bootstrap)
    verify_openbao_serving_ca(read, objects, public)
    verify_trust_manager_webhook(kube, read, objects, requests, public, leaves)
    probe(kube, root, leaves["prt-openbao", "tls-openbao-server"], "prt-openbao", "openbao", 8200, "/v1/sys/health", 200)
    probe(kube, bootstrap, bootstrap, "prt-openbao", "openbao", 8215, "/v1/sys/health", 200)
    for path, status in (("/readyz", 200), ("/v2/_catalog", 401), ("/v2/", 401)):
        probe(kube, root, leaves["prt-zot", "tls-zot-server"], "prt-zot", "zot", 5000, path, status)
    verify_iori_listeners(kube, read, leaves, root)
    verify_native_admission_bundles(read, root)
    KIND["verify_kyverno_webhook_ca_secrets"](read, public["data"]["root.crt"])
    verify_managed_issuer_client(read, leaves)
    verify_victoria_services(kube, read, leaves, public)
    verify_cnpg_metrics(kube, read, leaves, public)


if __name__ == "__main__":
    try:
        main()
    except (KIND["AcceptanceFailure"], KeyError, ValueError, OSError, http.client.HTTPException, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {type(error).__name__}: {error}")
