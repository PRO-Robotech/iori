#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Read the public Kind PKI and verify the live TLS endpoints without fetching Secrets."""

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import http.client
import json
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID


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
BOOTSTRAP = ("prt-openbao", "tls-openbao-bootstrap-ca")
INITIAL_SERVER = ("prt-openbao", "tls-openbao-bootstrap-server")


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


def verify(objects, requests, public):
    KIND["verify_installed_certificates"](objects)
    require(public.get("immutable") is True, "mutable OpenBao PKI")
    data = public["data"]
    now = datetime.now(timezone.utc)
    root = x509.load_pem_x509_certificate(data["root.crt"].encode())
    current_ca(root, root, now)
    certs, issuers = {}, {}
    for obj in objects:
        m = obj["metadata"]
        (certs if obj["kind"] == "Certificate" else issuers)[m["namespace"], m["name"]] = obj
    signed = current_requests(requests)
    leaves, authorities, key_set, count = {}, {}, {public_key(root)}, Counter()
    for (ns, name), cert in sorted(certs.items()):
        spec = cert["spec"]
        req = signed[cert["metadata"]["uid"], int(cert["status"]["revision"])]
        require(req["metadata"]["namespace"] == ns and req["spec"]["issuerRef"]["name"] == spec["issuerRef"]["name"],
                "certificate request belongs to another issuer")
        csr = x509.load_pem_x509_csr(base64.b64decode(req["spec"]["request"], validate=True))
        leaf = x509.load_pem_x509_certificates(base64.b64decode(req["status"]["certificate"], validate=True))[0]
        require(csr.is_signature_valid and public_key(csr) == public_key(leaf), "invalid CSR or key mismatch")
        require(leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc, "leaf is outside validity period")
        check_names(csr, spec)
        check_names(leaf, spec)
        key = public_key(leaf)
        require(key not in key_set, "public key assigned twice")
        key_set.add(key)
        role = role_of(leaf)
        require(name.endswith("-" + role), "certificate name conflicts with actual key usage")
        leaves[ns, name] = leaf
        count[role] += 1
        if (ns, name) not in (BOOTSTRAP, INITIAL_SERVER):
            vault = issuers[ns, spec["issuerRef"]["name"]]["spec"]["vault"]
            mount, operation, subject = vault["path"].split("/")
            require(mount.startswith("pki-") and operation == "sign" and
                    spec["issuerRef"]["name"] == "bao-" + subject == vault["auth"]["kubernetes"]["role"],
                    "unexpected issuer or Kubernetes authentication role")
            issuer = x509.load_pem_x509_certificate(data[mount[4:] + ".ca.crt"].encode())
            current_ca(issuer, root, now)
            leaf.verify_directly_issued_by(issuer)
            authorities[mount] = public_key(issuer)
        print(ns, name, role, spec["secretName"])
    current_ca(leaves[BOOTSTRAP], leaves[BOOTSTRAP], now)
    leaves[INITIAL_SERVER].verify_directly_issued_by(leaves[BOOTSTRAP])
    require(len(authorities) == len(set(authorities.values())) == 25 and
            not key_set.intersection(authorities.values()), "intermediate key reuse or unexpected issuer count")
    require(count == {"client": 32, "server": 16, "peer": 3, "signer": 7, "ca": 1}, "unexpected certificate roles")
    print("PASS 59 signed requests, 59 distinct keys, 25 intermediates, 57 OpenBao leaves and 2 bootstrap certificates")
    return leaves, root


def probe(kube, leaves, root, ns, name, remote, path, status):
    context = ssl.create_default_context(cadata=root.public_bytes(Encoding.PEM).decode("ascii"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    dns = f"{name}.{ns}.svc.cluster.local"
    with KIND["port_forward"](kube, ns, "svc/" + name, remote) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
                context.wrap_socket(tcp, server_hostname=dns) as conn:
            require(conn.getpeercert(binary_form=True) == leaves[ns, f"tls-{name}-server"].public_bytes(Encoding.DER),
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
            print("PASS", dns, conn.version(), path, status)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    context = parser.parse_args().context
    require(context.startswith("kind-") and output("kubectl", "config", "current-context").decode().strip() == context,
            "expected current Kind context")
    kube = ("kubectl", "--context", context)

    def read(*args):
        return json.loads(output(*kube, "get", *args, "-o", "json", timeout=40))

    leaves, root = verify(read("certificates.cert-manager.io,issuers.cert-manager.io", "-A")["items"],
                          read("certificaterequests.cert-manager.io", "-A")["items"],
                          read("configmap", "openbao-pki", "-n", "prt-openbao"))
    probe(kube, leaves, root, "prt-openbao", "openbao", 8200, "/v1/sys/health", 200)
    for path, status in (("/readyz", 200), ("/v2/_catalog", 401), ("/v2/", 401)):
        probe(kube, leaves, root, "prt-zot", "zot", 5000, path, status)


if __name__ == "__main__":
    try:
        main()
    except (KIND["AcceptanceFailure"], KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {type(error).__name__}: {error}")
