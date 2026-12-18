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
IORI_NAMESPACE = "prt-iori"
MANAGED_ISSUER_NAMESPACE = "prt-openbao"
MANAGED_ISSUER_SERVICE = "iori-managed-https-issuer-owner"
MANAGED_ISSUER_CERTIFICATE = "tls-iori-managed-https-issuer-server"
IORI_LISTENERS = (
    ("iori-api", 2, (
        ("iori-api.prt-iori.svc.cluster.local", 8443),
        ("iori-api-private.prt-iori.svc.cluster.local", 9443),
        ("iori-api-projection.prt-iori.svc.cluster.local", 11443),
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


def verify(objects, requests, public, managed=None):
    system = KIND["verify_installed_certificates"](objects, managed)
    require(public.get("immutable") is True, "mutable OpenBao PKI")
    data = public["data"]
    now = datetime.now(timezone.utc)
    root = x509.load_pem_x509_certificate(data["root.crt"].encode())
    current_ca(root, root, now)
    certs, issuers = {}, {}
    for obj in system:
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
    require(len(authorities) == len(set(authorities.values())) == 24 and
            not key_set.intersection(authorities.values()), "intermediate key reuse or unexpected issuer count")
    require(count == {"client": 32, "server": 18, "peer": 3, "signer": 7, "ca": 1}, "unexpected certificate roles")
    print("PASS 61 signed requests, 61 distinct keys, 24 intermediates, 59 OpenBao leaves and 2 bootstrap certificates")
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


def verify_managed_issuer_listener(kube, read, leaves, root):
    namespace, name = MANAGED_ISSUER_NAMESPACE, MANAGED_ISSUER_SERVICE
    service = read("service", name, "-n", namespace)
    meta, spec = service["metadata"], service["spec"]
    require(service.get("apiVersion") == "v1" and service.get("kind") == "Service"
            and meta.get("name") == name and meta.get("namespace") == namespace and not meta.get("deletionTimestamp")
            and spec.get("type") == "ClusterIP" and spec.get("clusterIP") not in (None, "", "None")
            and not spec.get("externalIPs") and not spec.get("externalName")
            and spec.get("selector") == {"app.kubernetes.io/name": name, "app.kubernetes.io/instance": name}
            and spec.get("ports") == [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}],
            "managed HTTPS issuer requires the exact private ClusterIP Service")
    dns = f"{name}.{namespace}.svc.cluster.local"
    leaf = leaves[namespace, MANAGED_ISSUER_CERTIFICATE].public_bytes(Encoding.DER)
    context = pinned_tls13_context(root)
    context.set_alpn_protocols(["h2"])
    with KIND["port_forward"](kube, namespace, f"svc/{name}", 443) as port, \
            socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
            context.wrap_socket(tcp, server_hostname=dns) as conn:
        require(conn.getpeercert(binary_form=True) == leaf and conn.version() == "TLSv1.3"
                and conn.selected_alpn_protocol() == "h2", "managed HTTPS issuer did not present its issued TLS identity over h2")
        # With TLS 1.3 the peer alert can arrive after the client verifies the server.
        try:
            conn.recv(1)
        except ssl.SSLError as error:
            require(error.reason == "TLSV13_ALERT_CERTIFICATE_REQUIRED", "managed HTTPS issuer returned an unexpected TLS alert")
        else:
            raise KIND["AcceptanceFailure"]("managed HTTPS issuer did not reject a missing client certificate")
    print("PASS", dns, "TLSv1.3 h2, issued serving certificate, missing client certificate rejected")


def verify_native_admission_bundles(read, root):
    service = KIND["ADMISSION_SERVICE"]
    configs = [read(kind.lower() + "s.admissionregistration.k8s.io", service) for kind in KIND["ADMISSION_PATHS"]]
    KIND["verify_admission_bundles"](configs, root.public_bytes(Encoding.PEM).decode("ascii"))
    print("PASS OpenBao CA injected into all six Iori admission routes")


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
    public = read("configmap", "openbao-pki", "-n", "prt-openbao")
    if args.managed_https_route:
        managed = KIND["expected_managed_https_certificates"](read, args.managed_https_route)
        leaves, root = verify(objects, requests, public, managed)
        print(f"PASS {len(managed)} managed HTTPS Issuer and Certificate bindings")
    else:
        leaves, root = verify(objects, requests, public)
    probe(kube, leaves, root, "prt-openbao", "openbao", 8200, "/v1/sys/health", 200)
    for path, status in (("/readyz", 200), ("/v2/_catalog", 401), ("/v2/", 401)):
        probe(kube, leaves, root, "prt-zot", "zot", 5000, path, status)
    verify_iori_listeners(kube, read, leaves, root)
    verify_native_admission_bundles(read, root)
    verify_managed_issuer_listener(kube, read, leaves, root)


if __name__ == "__main__":
    try:
        main()
    except (KIND["AcceptanceFailure"], KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {type(error).__name__}: {error}")
