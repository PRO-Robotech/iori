#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Test Kind PKI and listener acceptance without Kubernetes or network access."""

import base64
from contextlib import contextmanager, nullcontext, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import ssl
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SPEC = importlib.util.spec_from_file_location("verify_kind_pki", Path(__file__).with_name("verify-kind-pki.py"))
PKI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PKI)

FAILURE = PKI.KIND["AcceptanceFailure"]
KUBE = ("kubectl", "--context", "kind-example")
NAMESPACE = "prt-iori"
API = (
    ("iori-api.prt-iori.svc.cluster.local", 8443),
    ("iori-api.prt-iori.svc.cluster.local", 18443),
    ("iori-api-private.prt-iori.svc.cluster.local", 9443),
    ("iori-api-projection.prt-iori.svc.cluster.local", 11443),
    ("iori-api-projection.prt-iori.svc.cluster.local", 11444),
    ("internal-gw.prt-envoy.svc.cluster.local", 10443),
)
PROXY = (
    ("iori-registry-owner.prt-iori.svc.cluster.local", 8443),
    ("iori-wal-owner.prt-iori.svc.cluster.local", 10443),
    ("iori-vault-projection-proof.prt-iori.svc.cluster.local", 12443),
    ("iori-vault-route.prt-iori.svc.cluster.local", 13443),
    ("iori-workload-fence-readback.prt-iori.svc.cluster.local", 14443),
    ("iori-vault-workload-route.prt-iori.svc.cluster.local", 15443),
    ("iori-workload-delivery-owner.prt-iori.svc.cluster.local", 16443),
    ("iori-workload-observer.prt-iori.svc.cluster.local", 17443),
    ("iori-workload-readback.prt-iori.svc.cluster.local", 18443),
)
GATEWAY = (("iori-gateway.prt-iori.svc.cluster.local", 8443),)


def pod(name, *, ready=True, phase="Running"):
    return {
        "metadata": {"name": name},
        "status": {"phase": phase, "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]},
    }


class ListenerTest(unittest.TestCase):
    def setUp(self):
        self.api_pods = [pod("api-b"), pod("api-a")]
        self.proxy_pods = [pod("proxy-a")]
        self.gateway_pods = [pod("gateway-b"), pod("gateway-a")]
        self.api_leaf = b"issued-api-der"
        self.proxy_leaf = b"issued-proxy-der"
        self.gateway_leaf = b"issued-gateway-der"
        self.leaves = {
            (NAMESPACE, "tls-iori-api-server"): mock.Mock(public_bytes=mock.Mock(return_value=self.api_leaf)),
            (NAMESPACE, "tls-iori-proxy-server"): mock.Mock(public_bytes=mock.Mock(return_value=self.proxy_leaf)),
            (NAMESPACE, "tls-iori-gateway-server"): mock.Mock(public_bytes=mock.Mock(return_value=self.gateway_leaf)),
        }
        self.root = mock.Mock(public_bytes=mock.Mock(return_value=b"root-pem"))
        pods = {"iori-api": self.api_pods, "iori-proxy": self.proxy_pods, "iori-gateway": self.gateway_pods}
        self.read = mock.Mock(side_effect=lambda *args: {"items": pods[args[-1].rsplit("=", 1)[1]]})
        self.context = self.enterContext(mock.patch.object(PKI.ssl, "SSLContext")).return_value
        self.connect = self.enterContext(mock.patch.object(PKI.socket, "create_connection"))
        self.forward = self.enterContext(mock.patch.object(PKI, "forward_pod_ports"))
        self.local_ports = {}
        self.forward.side_effect = self.forward_ports
        self.connect.side_effect = lambda address, **_: nullcontext(self.local_ports[address[1]])
        self.context.wrap_socket.side_effect = self.wrap_socket
        self.wrong_leaf_at = None
        self.log = self.enterContext(redirect_stdout(io.StringIO()))

    def forward_ports(self, kube, name, remote_ports):
        base_port = {"api-a": 20000, "api-b": 30000, "proxy-a": 40000, "gateway-a": 50000, "gateway-b": 60000}[name]
        ports = {remote: base_port + index for index, remote in enumerate(remote_ports)}
        self.local_ports.update({local: (name, remote) for remote, local in ports.items()})
        return nullcontext(ports)

    def wrap_socket(self, tcp, *, server_hostname):
        if tcp == self.wrong_leaf_at:
            presented = b"another-issued-leaf-der"
        else:
            presented = {"api": self.api_leaf, "proxy": self.proxy_leaf, "gateway": self.gateway_leaf}[tcp[0].split("-", 1)[0]]
        conn = mock.Mock(version=mock.Mock(return_value="TLSv1.3"))
        conn.getpeercert = mock.Mock(return_value=presented)
        return nullcontext(conn)

    def run_probe(self):
        PKI.verify_iori_listeners(KUBE, self.read, self.leaves, self.root)

    def test_checks_every_pod_listener_with_public_root_and_dns(self):
        self.run_probe()
        self.read.assert_has_calls([
            mock.call("pods", "-n", NAMESPACE, "-l",
                      f"app.kubernetes.io/name={component},app.kubernetes.io/instance={component}")
            for component in ("iori-api", "iori-proxy", "iori-gateway")
        ])
        pods = (("api-a", API), ("api-b", API), ("proxy-a", PROXY), ("gateway-a", GATEWAY), ("gateway-b", GATEWAY))
        self.assertEqual(self.forward.call_args_list, [
            mock.call(KUBE, name, tuple(remote for _, remote in listeners))
            for name, listeners in pods
        ])
        self.assertEqual(self.context.wrap_socket.call_args_list, [
            mock.call((name, remote), server_hostname=dns)
            for name, listeners in pods
            for dns, remote in listeners
        ])
        self.assertEqual(self.connect.call_args_list, [
            mock.call(("127.0.0.1", local), timeout=10) for local in self.local_ports
        ])
        PKI.ssl.SSLContext.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations.assert_called_once_with(cadata="root-pem")
        self.context.load_default_certs.assert_not_called()
        self.context.load_cert_chain.assert_not_called()
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(self.context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertIs(self.context.hostname_checks_common_name, False)
        self.assertIn("PASS 23 Iori pod TLS listeners", self.log.getvalue())

    def test_rejects_different_leaf_on_second_api_pod(self):
        self.wrong_leaf_at = ("api-b", 9443)
        with self.assertRaisesRegex(FAILURE, r"api-b iori-api-private.*:9443: expected the issued tls-iori-api-server"):
            self.run_probe()
        self.assertNotIn("PASS 23", self.log.getvalue())

    def test_rejects_different_leaf_on_acl_api_listener(self):
        self.wrong_leaf_at = ("api-b", 11444)
        with self.assertRaisesRegex(FAILURE, r"api-b iori-api-projection.*:11444: expected the issued tls-iori-api-server"):
            self.run_probe()
        self.assertNotIn("PASS 23", self.log.getvalue())

    def test_rejects_different_leaf_on_second_gateway_pod(self):
        self.wrong_leaf_at = ("gateway-b", 8443)
        with self.assertRaisesRegex(FAILURE, r"gateway-b iori-gateway.*:8443: expected the issued tls-iori-gateway-server"):
            self.run_probe()
        self.assertNotIn("PASS 23", self.log.getvalue())

    def test_rejects_extra_api_pod_even_if_it_is_unready(self):
        self.api_pods.append(pod("api-c", ready=False))
        with self.assertRaisesRegex(FAILURE, r"iori-api: expected 2 pods, found 3"):
            self.run_probe()
        self.forward.assert_not_called()

    def test_rejects_unready_or_terminating_api_pod(self):
        terminating = pod("api-b")
        terminating["metadata"]["deletionTimestamp"] = "2026-12-17T00:00:00Z"
        for unavailable in (pod("api-b", ready=False), pod("api-b", phase="Pending"), terminating):
            with self.subTest(pod=unavailable):
                self.api_pods[0] = unavailable
                with self.assertRaisesRegex(FAILURE, r"api-b: pod is not ready"):
                    self.run_probe()
                self.forward.assert_not_called()

    def test_rejects_one_wrong_remote_port_after_other_listeners_pass(self):
        def connect(address, **_):
            listener = self.local_ports[address[1]]
            if listener == ("proxy-a", 18443):
                raise ConnectionRefusedError("connection refused")
            return nullcontext(listener)

        self.connect.side_effect = connect
        with self.assertRaisesRegex(FAILURE, r"proxy-a iori-workload-readback.*:18443: TLS connection failed"):
            self.run_probe()
        self.assertEqual(self.connect.call_count, 21)
        self.assertEqual(self.context.wrap_socket.call_count, 20)
        self.assertNotIn("PASS 23", self.log.getvalue())


class PortForwardTest(unittest.TestCase):
    def test_uses_one_loopback_process_and_maps_the_reported_remote_ports(self):
        @contextmanager
        def running(command, *, stdin, stdout, stderr):
            self.assertEqual(command, (*KUBE, "port-forward", "-n", NAMESPACE, "--address=127.0.0.1",
                                       "pod/api-a", ":8443", ":9443"))
            self.assertEqual(stdin, PKI.subprocess.DEVNULL)
            self.assertEqual(stderr, PKI.subprocess.DEVNULL)
            stdout.write(b"Forwarding from 127.0.0.1:50000 -> 9443\nForwarding from 127.0.0.1:60000 -> 8443\n")
            stdout.flush()
            yield mock.Mock(poll=mock.Mock(return_value=None))

        with mock.patch.dict(PKI.KIND, running=running), PKI.forward_pod_ports(KUBE, "api-a", (8443, 9443)) as ports:
            self.assertEqual(ports, {8443: 60000, 9443: 50000})

    def test_rejects_wrong_reported_remote_port(self):
        @contextmanager
        def running(command, *, stdin, stdout, stderr):
            stdout.write(b"Forwarding from 127.0.0.1:60000 -> 8443\nForwarding from 127.0.0.1:50000 -> 9444\n")
            stdout.flush()
            yield mock.Mock(poll=mock.Mock(return_value=None))

        def expired(deadline, message):
            raise FAILURE(message)

        with mock.patch.dict(PKI.KIND, running=running, seconds_left=expired):
            with self.assertRaisesRegex(FAILURE, r"api-a: .* remote ports \[9443\]"):
                with PKI.forward_pod_ports(KUBE, "api-a", (8443, 9443)):
                    self.fail("missing port was accepted")


class ManagedIssuerClientTest(unittest.TestCase):
    def test_private_outbound_identity_and_mount(self):
        name = PKI.MANAGED_ISSUER_SERVICE
        leaf = mock.Mock()
        leaves = {("prt-openbao", PKI.MANAGED_ISSUER_CERTIFICATE): leaf}
        mount = {"name": "issuer-tls", "mountPath": "/etc/iori/managed-https-tls", "readOnly": True}
        issuer = {"name": "issuer", "volumeMounts": [mount], "readinessProbe": {"exec": {"command": [
            "/iori-adapter", "managed-https-issuer-ready", "--config", "/etc/iori/managed-https/config.json",
        ]}}}
        pod = {"metadata": {"labels": {"app.kubernetes.io/name": name}}, "status": {"conditions": [{"type": "Ready", "status": "True"}]},
               "spec": {"containers": [issuer], "serviceAccountName": name,
                        "volumes": [{"name": "issuer-tls", "secret": {"secretName": PKI.MANAGED_ISSUER_CERTIFICATE}}]}}
        services = []
        def read(resource, *args):
            self.assertIn(resource, ("pods", "services"))
            return {"items": [pod] if resource == "pods" else services}
        with mock.patch.object(PKI, "role_of", return_value="client") as role, mock.patch.object(PKI, "check_names") as check:
            PKI.verify_managed_issuer_client(read, leaves)
            check.assert_called_once_with(leaf, {"uris": ["spiffe://iori-kind.local/owners/iori-managed-https-issuer"]})
            role.return_value = "server"
            with self.assertRaisesRegex(FAILURE, "client-only"):
                PKI.verify_managed_issuer_client(read, leaves)
            role.return_value = "client"
            services.append({"metadata": {"name": "other"}, "spec": {"selector": pod["metadata"]["labels"]}})
            with self.assertRaisesRegex(FAILURE, "Service exposes"):
                PKI.verify_managed_issuer_client(read, leaves)
            services.clear()
            pod["spec"]["initContainers"] = [{"name": "reader", "volumeMounts": [mount]}]
            with self.assertRaisesRegex(FAILURE, "private to the issuer"):
                PKI.verify_managed_issuer_client(read, leaves)


class VictoriaServicesTest(unittest.TestCase):
    namespace = "prt-observability"
    logs = "vlsingle-iori-observability"
    metrics = "vmsingle-iori-observability"

    def setUp(self):
        backends = ((self.logs, 9428, 58200, "tls-victoria-logs-server"),
                    (self.metrics, 8428, 58201, "tls-victoria-metrics-server"))
        self.objects, self.leaves, self.conns = {}, {}, {}
        self.responses, forwards = {}, {}
        for name, remote, local, leaf in backends:
            self.objects[name] = {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": name, "namespace": self.namespace, "uid": f"{name}-uid", "resourceVersion": "1"},
                "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.10", "selector": {"app": name},
                         "ports": [{"name": "http", "port": remote, "targetPort": "http", "protocol": "TCP"}]},
            }
            der = leaf.encode("ascii")
            self.leaves[self.namespace, leaf] = mock.Mock(public_bytes=mock.Mock(return_value=der))
            conn = mock.Mock(getpeercert=mock.Mock(return_value=der))
            self.conns[local] = conn
            response = mock.MagicMock(status=200, read=mock.Mock(return_value=b"OK"))
            response.__enter__.return_value = response
            self.responses[conn] = response
            forwards[remote] = local

        self.read = mock.Mock(side_effect=lambda resource, name, *args: self.objects[name])
        authority = certificate(ec.generate_private_key(ec.SECP256R1()), "backend-servers")
        self.ca = authority.public_bytes(Encoding.PEM).decode("ascii")
        self.public = {"data": {"backend-servers.ca.crt": self.ca.rstrip("\n"),
                                "root.crt": "root", "proxy-client.ca.crt": "proxy-client"}}
        self.forward = mock.Mock(side_effect=lambda kube, ns, service, remote: nullcontext(forwards[remote]))
        self.enterContext(mock.patch.dict(PKI.KIND, port_forward=self.forward))
        self.connect = self.enterContext(mock.patch.object(
            PKI.socket, "create_connection", side_effect=lambda address, timeout: nullcontext(address)))
        self.new_context = self.enterContext(mock.patch.object(PKI.ssl, "SSLContext"))
        self.context = self.new_context.return_value
        self.context.verify_flags = ssl.VERIFY_X509_TRUSTED_FIRST
        self.context.wrap_socket.side_effect = lambda tcp, server_hostname: nullcontext(self.conns[tcp[1]])
        self.http_response = self.enterContext(mock.patch.object(
            PKI.http.client, "HTTPResponse", side_effect=self.responses.__getitem__))

    def test_both_native_health_routes_use_their_service_dns_leaf_and_ca_only_tls(self):
        with redirect_stdout(io.StringIO()) as log:
            PKI.verify_victoria_services(KUBE, self.read, self.leaves, self.public)

        self.new_context.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(self.context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertIs(self.context.hostname_checks_common_name, False)
        self.assertTrue(self.context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN)
        self.context.load_verify_locations.assert_called_once_with(cadata=self.ca)
        self.context.load_default_certs.assert_not_called()
        self.context.set_default_verify_paths.assert_not_called()
        self.context.load_cert_chain.assert_not_called()
        self.assertEqual(self.read.call_args_list, [
            mock.call("service", self.logs, "-n", self.namespace), mock.call("service", self.metrics, "-n", self.namespace)])
        self.assertEqual(self.forward.call_args_list, [
            mock.call(KUBE, self.namespace, f"svc/{self.logs}", 9428), mock.call(KUBE, self.namespace, f"svc/{self.metrics}", 8428)])
        self.assertEqual(self.connect.call_args_list, [
            mock.call(("127.0.0.1", 58200), timeout=10), mock.call(("127.0.0.1", 58201), timeout=10)])
        for name, remote, local in ((self.logs, 9428, 58200), (self.metrics, 8428, 58201)):
            with self.subTest(service=name):
                dns = f"{name}.{self.namespace}.svc"
                conn = self.conns[local]
                self.context.wrap_socket.assert_any_call(("127.0.0.1", local), server_hostname=dns)
                conn.getpeercert.assert_called_once_with(binary_form=True)
                conn.sendall.assert_called_once_with(
                    f"GET /health HTTP/1.1\r\nHost: {dns}:{remote}\r\nConnection: close\r\n\r\n".encode("ascii"))
                self.responses[conn].begin.assert_called_once()
                self.assertIn(f"{dns}:{remote} TLSv1.3 /health 200", log.getvalue())

    def test_rejects_non_private_or_wrong_port_service_before_connecting(self):
        spec = self.objects[self.logs]["spec"]
        for change in ({"type": "NodePort"}, {"clusterIP": "None"}, {"externalIPs": ["192.0.2.30"]},
                       {"ports": [{"port": 443, "protocol": "TCP"}]}, {"ports": [{"port": 9428, "protocol": "UDP"}]}):
            with self.subTest(change=change), mock.patch.dict(spec, change):
                with self.assertRaisesRegex(FAILURE, "private ClusterIP Service on TCP 9428"):
                    PKI.verify_victoria_services(KUBE, self.read, self.leaves, self.public)
        self.forward.assert_not_called()
        self.connect.assert_not_called()

    def test_rejects_the_other_serving_leaf_before_sending_http(self):
        self.conns[58200].getpeercert.return_value = b"tls-victoria-metrics-server"
        with self.assertRaisesRegex(FAILURE, "expected the issued tls-victoria-logs-server"):
            PKI.verify_victoria_services(KUBE, self.read, self.leaves, self.public)
        self.conns[58200].sendall.assert_not_called()
        self.http_response.assert_not_called()

    def test_requires_healthy_metrics_even_when_logs_pass(self):
        response = self.responses[self.conns[58201]]
        response.status = 503
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(FAILURE, "8428/health: unexpected HTTPS status 503"):
            PKI.verify_victoria_services(KUBE, self.read, self.leaves, self.public)
        response.read.assert_not_called()

    def test_export_reuses_the_metrics_tls_identity_and_preserves_selector_and_bound(self):
        context = PKI.victoria_tls_context(self.public)
        selector = '{__name__=~"up|cnpg_pg_replication_in_recovery",cluster_id="iori-kind"}'
        conn = self.conns[58201]
        response = self.responses[conn]
        response.read.return_value = b"[]"
        self.assertEqual(PKI.victoria_export(58201, selector, 100, 210, context, self.leaves), b"[]")
        dns = f"{self.metrics}.{self.namespace}.svc"
        context.wrap_socket.assert_called_once_with(("127.0.0.1", 58201), server_hostname=dns)
        request, host, *_ = conn.sendall.call_args.args[0].decode("ascii").split("\r\n")
        method, target, version = request.split()
        self.assertEqual((method, version, host), ("GET", "HTTP/1.1", f"Host: {dns}:8428"))
        url = urlsplit(target)
        self.assertEqual(url.path, "/api/v1/export")
        self.assertEqual(parse_qs(url.query), {"match[]": [selector], "start": ["100"], "end": ["210"]})
        response.read.assert_called_once_with(262145)
        response.read.return_value = b"x" * 262145
        with self.assertRaisesRegex(FAILURE, "/api/v1/export: HTTPS response exceeds 262144 bytes"):
            PKI.victoria_export(58201, selector, 100, 210, context, self.leaves)
        conn.sendall.reset_mock()
        conn.getpeercert.return_value = b"other"
        with self.assertRaisesRegex(FAILURE, "expected the issued tls-victoria-metrics-server"):
            PKI.victoria_export(58201, selector, 100, 210, context, self.leaves)
        conn.sendall.assert_not_called()

    def test_live_cnpg_and_cadvisor_checks_both_use_the_pinned_metrics_service(self):
        uid = "48196554-2356-4a2f-abcd-07ead103ed94"
        targets = {uid: ("prt-iori", "iori-postgres", "iori-postgres-1", "primary")}
        kubelet = ("kind-control-plane", "node-uid", "192.0.2.10:10250")
        self.public["data"]["iori-postgres.anchor.crt"] = "postgres-ca"
        self.leaves["prt-iori", "tls-iori-postgres-server"] = mock.Mock(
            public_bytes=mock.Mock(return_value=b"postgres-leaf"))
        exporter = mock.Mock(getpeercert=mock.Mock(return_value=b"postgres-leaf"))
        self.responses[exporter] = mock.Mock(status=200, read=mock.Mock(return_value=b"cnpg_pg_replication_in_recovery 0\n"))
        self.forward.side_effect = [nullcontext(58187), nullcontext(58201)]
        metrics = self.conns[58201]
        self.responses[metrics].read.side_effect = [b"cnpg-series", b"cadvisor-series"]
        with (
            mock.patch.object(PKI, "cnpg_metrics_targets", return_value=targets) as read_targets,
            mock.patch.object(PKI, "kind_kubelet_target", return_value=kubelet) as read_kubelet,
            mock.patch.object(PKI, "cnpg_metrics_observed", return_value=True) as cnpg,
            mock.patch.object(PKI, "cadvisor_observed", return_value=True) as cadvisor,
            mock.patch.object(PKI.ssl, "create_default_context") as postgres_tls,
            mock.patch.object(PKI.time, "time_ns", side_effect=[100_000_000, 210_000_000]),
            redirect_stdout(io.StringIO()),
        ):
            postgres_tls.return_value.wrap_socket.return_value = nullcontext(exporter)
            PKI.verify_cnpg_metrics(KUBE, self.read, self.leaves, self.public)

        postgres_tls.assert_called_once_with(cadata="postgres-ca")
        self.assertEqual(self.forward.call_args_list, [
            mock.call(KUBE, "prt-iori", "pod/iori-postgres-1", 9187),
            mock.call(KUBE, self.namespace, f"svc/{self.metrics}", 8428),
        ])
        metrics_dns = f"{self.metrics}.{self.namespace}.svc"
        self.assertEqual(self.context.wrap_socket.call_args_list,
                         [mock.call(("127.0.0.1", 58201), server_hostname=metrics_dns)] * 2)
        cnpg.assert_called_once_with(b"cnpg-series", targets, 100, 210)
        cadvisor.assert_called_once_with(b"cadvisor-series", kubelet, targets, 100, 210)
        self.assertEqual(read_targets.call_args_list, [mock.call(self.read)] * 2)
        self.assertEqual(read_kubelet.call_args_list, [mock.call(self.read)] * 2)


class NativeAdmissionBundleTest(unittest.TestCase):
    def test_checks_all_three_live_registrations_against_the_verified_root(self):
        configurations = [object(), object()]
        read = mock.Mock(side_effect=[*configurations, {"items": [{"metadata": {"name": "iori-cnpg-workload-ingress"}}]}])
        root = mock.Mock(public_bytes=mock.Mock(return_value=b"root-pem"))
        verify = mock.Mock()
        verify_cnpg = mock.Mock()
        with mock.patch.dict(PKI.KIND, verify_admission_bundles=verify, verify_cnpg_admission=verify_cnpg), redirect_stdout(io.StringIO()) as log:
            PKI.verify_native_admission_bundles(read, root)
        self.assertEqual(read.call_args_list, [
            mock.call("mutatingwebhookconfigurations.admissionregistration.k8s.io", "iori-controller-native-create"),
            mock.call("validatingwebhookconfigurations.admissionregistration.k8s.io", "iori-controller-native-create"),
            mock.call("validatingadmissionpolicies.admissionregistration.k8s.io",
                      "--field-selector=metadata.name=iori-cnpg-workload-ingress"),
        ])
        verify.assert_called_once_with(configurations, "root-pem", native_cnpg_ingress=True)
        verify_cnpg.assert_called_once_with(read, "root-pem")
        self.assertIn("all 10 Iori admission routes and verified for CNPG", log.getvalue())


def helm_resource(kind, api_version, name, namespace, release, release_namespace):
    return {"kind": kind, "apiVersion": api_version, "metadata": {
        "name": name, "uid": f"{name}-uid", "resourceVersion": "1", "generation": 1,
        **({"namespace": namespace} if namespace else {}),
        "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": release_namespace},
        "labels": {"app.kubernetes.io/managed-by": "Helm"},
    }}


def certificate(key, name, *, ca=True, issuer=None, issuer_key=None, lifetime=24):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer.subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(hours=lifetime))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                            key_encipherment=not ca, data_encipherment=False, key_agreement=False,
                                            key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),
                              critical=True))
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    return builder.sign(issuer_key or key, hashes.SHA256())


class RootWebhookIssuanceTest(unittest.TestCase):
    profiles = {
        ("prt-cnpg", "cnpg-webhook"): ("tls-cnpg-webhook-server", "cnpg-webhook-service"),
        ("prt-observability", "victoria-webhook"): ("tls-victoria-operator-webhook-server", "iori-victoria-operator"),
        ("prt-kyverno", "kyverno-admission"): ("tls-kyverno-admission-server", "iori-kyverno-svc"),
        ("prt-kyverno", "kyverno-cleanup"): ("tls-kyverno-cleanup-server", "kyverno-cleanup-controller"),
    }

    def setUp(self):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = certificate(self.root_key, "Iori Kind Root CA")
        self.intermediate_key = ec.generate_private_key(ec.SECP256R1())
        self.intermediate = certificate(self.intermediate_key, "Iori Kind openbao-server CA", issuer=self.root,
                                        issuer_key=self.root_key)
        self.public = {"immutable": True, "data": {
            "root.crt": self.root.public_bytes(Encoding.PEM).decode(),
            "openbao-server.ca.crt": self.intermediate.public_bytes(Encoding.PEM).decode(),
        }}
        self.objects, self.requests, self.keys = {}, {}, {}
        for address, (name, service) in self.profiles.items():
            ns, role = address
            dns = [f"{service}.{ns}.svc", f"{service}.{ns}.svc.cluster.local"]
            if ns != "prt-cnpg":
                dns.extend([service, f"{service}.{ns}"])
            issuer = "bao-" + role
            ref = {"group": "cert-manager.io", "kind": "Issuer", "name": issuer}
            vault = {"path": f"pki-root/sign/{role}", "server": "https://openbao.prt-openbao.svc.cluster.local:8200",
                     "caBundle": base64.b64encode(self.public["data"]["openbao-server.ca.crt"].encode()).decode(),
                     "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-kind", "role": issuer,
                                             "serviceAccountRef": {"name": issuer}}}}
            uid = f"{name}-uid"
            self.objects[address] = [
                {"kind": "Issuer", "metadata": {"name": issuer, "namespace": ns}, "spec": {"vault": vault}},
                {"kind": "Certificate", "metadata": {"uid": uid, "name": name, "namespace": ns},
                 "spec": {"dnsNames": dns, "issuerRef": ref, "secretName": name}, "status": {"revision": 1}},
            ]
            self.requests[address] = {
                "metadata": {"namespace": ns, "annotations": {"cert-manager.io/certificate-revision": "1"},
                             "ownerReferences": [{"kind": "Certificate", "uid": uid, "controller": True}]},
                "spec": {"issuerRef": ref.copy(), "username": PKI.CERT_MANAGER},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            }
            self.keys[address] = (rsa.generate_private_key(public_exponent=65537, key_size=2048)
                                  if role == "victoria-webhook" else ec.generate_private_key(ec.SECP256R1()))
            self.sign(address)

    def sign(self, address, *, key=None, dns=None, eku=(ExtendedKeyUsageOID.SERVER_AUTH,), intermediate=False):
        key = key or self.keys[address]
        request = self.requests[address]
        if dns is None:
            dns = self.objects[address][1]["spec"]["dnsNames"]
        subject, sans = x509.Name([]), x509.SubjectAlternativeName([x509.DNSName(entry) for entry in dns])
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).add_extension(sans, critical=True)
        request["spec"]["request"] = base64.b64encode(csr.sign(key, hashes.SHA256()).public_bytes(Encoding.PEM)).decode()
        issuer, signer = (self.intermediate, self.intermediate_key) if intermediate else (self.root, self.root_key)
        now = datetime.now(timezone.utc)
        leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                .add_extension(sans, critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage(eku), critical=False).sign(signer, hashes.SHA256()))
        request["status"]["certificate"] = base64.b64encode(leaf.public_bytes(Encoding.PEM)).decode()
        request["status"]["ca"] = base64.b64encode(self.root.public_bytes(Encoding.PEM)).decode()

    def verify(self):
        objects = [obj for pair in self.objects.values() for obj in pair]
        with (mock.patch.dict(PKI.KIND, {"verify_installed_certificates": mock.Mock(return_value=objects)}),
              mock.patch.object(PKI, "SYSTEM_INTERMEDIATE_COUNT", 0),
              mock.patch.object(PKI, "NATIVE_JOB_CERTIFICATE_ROLES", {"server": len(self.profiles)}),
              redirect_stdout(io.StringIO())):
            return PKI.verify(objects, list(self.requests.values()), self.public)

    def test_checks_four_distinct_dns_only_leaves_and_their_current_csrs(self):
        leaves, root = self.verify()
        self.assertEqual(root, self.root)
        self.assertEqual(leaves.keys(), {(ns, values[0]) for (ns, _), values in self.profiles.items()})
        self.assertEqual(len({PKI.public_key(leaf) for leaf in leaves.values()}), 4)

    def test_rejects_an_embedded_root_in_every_webhook_serving_pair(self):
        for address, request in self.requests.items():
            pem = base64.b64decode(request["status"]["certificate"])
            encoded_chain = base64.b64encode(pem + self.root.public_bytes(Encoding.PEM)).decode()
            with self.subTest(address=address), mock.patch.dict(request["status"], {"certificate": encoded_chain}), \
                    self.assertRaisesRegex(FAILURE, "one canonical PEM certificate"):
                self.verify()

    def test_checks_each_webhook_dns_name_and_server_eku(self):
        for address, (_, leaf) in self.objects.items():
            dns = leaf["spec"]["dnsNames"]
            for omitted in dns:
                self.sign(address, dns=[name for name in dns if name != omitted])
                with self.subTest(address=address, dns=omitted), self.assertRaisesRegex(FAILURE, "names differ"):
                    self.verify()
            self.sign(address, eku=(ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH))
            with self.subTest(address=address), self.assertRaisesRegex(FAILURE, "only TLS server EKU"):
                self.verify()
            self.sign(address)

    def test_rejects_intermediates_and_key_reuse(self):
        first, second, *_ = self.profiles
        request = self.requests[first]
        self.sign(first, intermediate=True)
        with self.assertRaisesRegex(FAILURE, "not signed by the system root"):
            self.verify()
        self.sign(first)
        intermediate = self.intermediate.public_bytes(Encoding.PEM)
        pem = base64.b64decode(request["status"]["certificate"])
        for change, message in (({"certificate": base64.b64encode(pem + intermediate).decode()}, "one canonical PEM"),
                                ({"ca": base64.b64encode(intermediate).decode()}, "expected the system root")):
            with mock.patch.dict(request["status"], change), self.assertRaisesRegex(FAILURE, message):
                self.verify()
        for key in (self.keys[second], self.root_key, self.intermediate_key):
            self.sign(first, key=key)
            with self.assertRaisesRegex(FAILURE, "public key assigned twice"):
                self.verify()

    def test_rejects_missing_leaf_and_wrong_request_scope(self):
        address = next(iter(self.profiles))
        request = self.requests[address]
        for target, change, message in (
            (request["metadata"], {"namespace": "prt-kyverno"}, "request belongs to another issuer"),
            (request["spec"], {"username": "system:serviceaccount:prt-kyverno:other"}, "unexpected system-root webhook"),
            (request["spec"]["issuerRef"], {"kind": "ClusterIssuer"}, "unexpected system-root webhook"),
            (self.objects[address][1]["metadata"], {"name": "tls-other-server"}, "unexpected system-root webhook"),
        ):
            with self.subTest(change=change), mock.patch.dict(target, change), self.assertRaisesRegex(FAILURE, message):
                self.verify()
        del self.objects[address]
        with self.assertRaisesRegex(FAILURE, "direct system-root webhook leaf inventory"):
            self.verify()


class TrustDistributionTest(unittest.TestCase):
    namespace = "prt-openbao"
    source_query = ("configmap", PKI.TRUST_SOURCE, "-n", PKI.TRUST_NAMESPACE)
    plan_query = ("configmap", PKI.TRUST_PLAN, "-n", namespace)
    role_query = ("clusterrole", PKI.BUNDLE_OWNER_ROLE)
    binding_query = ("clusterrolebinding", PKI.BUNDLE_OWNER_ROLE)
    bundles_query = ("bundles.trust.cert-manager.io",)
    targets_query = ("configmaps", "-A")

    @classmethod
    def setUpClass(cls):
        plan = PKI.openbao_bundle_plan()
        public = helm_resource("ConfigMap", "v1", PKI.TRUST_SOURCE, PKI.TRUST_NAMESPACE, PKI.TRUST_MANAGER, PKI.TRUST_NAMESPACE)
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = certificate(root_key, "Iori Kind Root CA", lifetime=72)
        data = {"root.crt": root.public_bytes(Encoding.PEM).decode()}
        for source in sorted({source for source, _, _ in plan.values() if source.endswith(".ca.crt")}):
            key = ec.generate_private_key(ec.SECP256R1())
            authority = source.removesuffix(".ca.crt")
            name = f"Iori Kind {authority} CA"
            data[source] = certificate(key, name, issuer=root, issuer_key=root_key, lifetime=48).public_bytes(Encoding.PEM).decode()
            if authority.endswith("-postgres"):
                data[f"{authority}.anchor.crt"] = certificate(key, name).public_bytes(Encoding.PEM).decode()
        data = {key: pem.removesuffix("\n") for key, pem in data.items()}
        public.update(immutable=True, data=data)
        public["metadata"]["annotations"].update({
            "iori.pro-robotech.io/openbao-pki-uid": public["metadata"]["uid"],
            "iori.pro-robotech.io/certificate-profile": "iori-database",
            "iori.pro-robotech.io/openbao-pki-sha256": PKI.go_json_digest(data),
        })
        config = helm_resource("ConfigMap", "v1", PKI.TRUST_PLAN, cls.namespace, "openbao", cls.namespace)
        distribution = {source: sorted(destinations) for source, _, destinations in plan.values()}
        raw = json.dumps(distribution, sort_keys=True, separators=(",", ":"))
        config.update(immutable=True, data={"distribution.json": raw})
        config["metadata"]["annotations"][PKI.TRUST_PLAN_HASH] = sha256(raw.encode()).hexdigest()
        role_name = PKI.BUNDLE_OWNER_ROLE
        rbac_api = "rbac.authorization.k8s.io/v1"
        role = helm_resource("ClusterRole", rbac_api, role_name, None, "openbao", cls.namespace)
        role["rules"] = [{"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/finalizers"],
                          "resourceNames": sorted(plan), "verbs": ["update"]}]
        binding = helm_resource("ClusterRoleBinding", rbac_api, role_name, None, "openbao", cls.namespace)
        binding["roleRef"] = {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role_name}
        binding["subjects"] = [{"kind": "ServiceAccount", "name": PKI.TRUST_MANAGER, "namespace": PKI.TRUST_NAMESPACE}]
        cls.documents = {cls.source_query: public, cls.plan_query: config, cls.role_query: role, cls.binding_query: binding,
                         cls.bundles_query: {"items": []}, cls.targets_query: {"items": [public]}}
        for name, (source, key, destinations) in sorted(plan.items()):
            bundle = {"kind": "Bundle", "apiVersion": PKI.BUNDLE_API, "metadata": {
                "name": name, "uid": f"{name}-uid", "resourceVersion": "1", "generation": 1,
                "labels": {"app.kubernetes.io/managed-by": "iori-openbao-platform-controller"},
                "ownerReferences": [{"apiVersion": rbac_api, "kind": "ClusterRole", "name": role_name,
                                     "uid": role["metadata"]["uid"], "controller": True, "blockOwnerDeletion": False}],
            }}
            bundle.update(spec={"sources": [{"configMap": {"name": PKI.TRUST_SOURCE, "key": source}}],
                                "target": {"configMap": {"key": key}, "namespaceSelector": {"matchExpressions": [
                                    {"key": "kubernetes.io/metadata.name", "operator": "In", "values": sorted(destinations)},
                                ]}}},
                          status={"conditions": [{"type": "Synced", "status": "True", "reason": "Synced", "observedGeneration": 1}]})
            cls.documents[cls.bundles_query]["items"].append(bundle)
            for namespace in sorted(destinations):
                cls.documents[cls.targets_query]["items"].append({
                    "apiVersion": "v1", "kind": "ConfigMap", "data": {key: data[source]},
                    "metadata": {"name": name, "namespace": namespace, "uid": f"{name}-{namespace}-uid", "resourceVersion": "2",
                                 "ownerReferences": [{"apiVersion": PKI.BUNDLE_API, "kind": "Bundle", "name": name,
                                                      "uid": bundle["metadata"]["uid"], "controller": True,
                                                      "blockOwnerDeletion": True}],
                                 "labels": {PKI.BUNDLE_LABEL: name},
                                 "annotations": {PKI.BUNDLE_HASH: sha256(data[source].encode()).hexdigest()}},
                })
        cls.documents[cls.targets_query]["items"].append(config)

    def test_bundle_plan_matches_the_packaged_inventory(self):
        import yaml

        path = Path(__file__).resolve().parents[1] / "deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml"
        inventory = yaml.safe_load(path.read_text())
        base = yaml.safe_load(path.with_name("iori-base.yaml").read_text())
        self.assertEqual(len(base), len(set(base)))
        self.assertEqual(len(base), 29)
        lease_clients = ("iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client")
        authorities = {inventory["prt-iori"]["certificates"][role]["authority"] for role in lease_clients}
        self.assertEqual(authorities, {"d5-lease-client"})
        for namespace, profile in inventory.items():
            certificates = profile["certificates"]
            roles = base if namespace == "prt-iori" else certificates
            authorities.update(profile.get("peerTrust", ()))
            authorities.update(certificates[role]["authority"] for role in roles)
        authorities.remove("root")
        keys = {"root.crt", *(authority + ".ca.crt" for authority in authorities)}
        keys.update(authority + ".anchor.crt" for authority in authorities if authority.endswith("-postgres"))
        plan = PKI.openbao_bundle_plan()
        self.assertEqual({source for source, _, _ in plan.values()}, keys)
        self.assertEqual(len(plan), len(keys))
        self.assertTrue(all("prt-openbao" in consumers for _, _, consumers in plan.values()))
        self.assertEqual(plan["bao-certificates-trust"], (
            "kaname-postgres.ca.crt", "kaname-postgres.ca.crt", {"prt-kaname", "prt-openbao"}))
        self.assertNotIn("trust-kaname-postgres", plan)
        self.assertNotIn("trust-projection-client", plan)
        self.assertEqual(plan["trust-openbao-root"], (
            "root.crt", "ca.crt", {"prt-iori", "prt-kaname", "prt-oci-publish", "prt-openbao", "prt-zot"}))
        for _, role in PKI.KIND["ROOT_WEBHOOK_CERTIFICATES"]:
            self.assertNotIn("trust-" + role, plan)
        self.assertEqual({name for name, (_, _, targets) in plan.items() if "prt-cnpg" in targets},
                         {"trust-native-admission-server", "trust-iori-postgres-anchor",
                          "trust-backend-servers", "trust-proxy-client"})
        self.assertEqual({name for name, (_, _, targets) in plan.items() if "prt-observability" in targets},
                         {"trust-backend-servers", "trust-iori-postgres-anchor", "trust-kaname-postgres-anchor"})
        self.assertEqual(plan["trust-d5-lease-client"], (
            "d5-lease-client.ca.crt", "ca.crt", {"prt-iori", "prt-openbao"}))
        self.assertEqual(plan["trust-d5-binding-client"], (
            "d5-binding-client.ca.crt", "ca.crt", {"prt-iori", "prt-openbao"}))

    def test_matches_go_json_encoding(self):
        expected = b'{"a":"' + "é".encode() + br'\u2028\u2029","z":"\u003c\u0026\u003e\n"}'
        self.assertEqual(PKI.go_json_digest({"z": "<&>\n", "a": "é\u2028\u2029"}), sha256(expected).hexdigest())

    def test_verifies_all_bundles_and_targets_without_secret_reads(self):
        read = mock.Mock(side_effect=lambda *args: self.documents[args])
        with redirect_stdout(io.StringIO()) as log:
            result = PKI.verify_trust_distribution(read)
        self.assertEqual(read.call_args_list, [mock.call(*query) for query in (
            self.source_query, self.plan_query, self.role_query, self.binding_query, self.bundles_query, self.targets_query,
        )])
        self.assertIs(result, self.documents[self.source_query])
        self.assertIn("24 Bundles and 67 exact ConfigMaps", log.getvalue())

    def test_rejects_retired_webhook_trust_material(self):
        for _, role in PKI.KIND["ROOT_WEBHOOK_CERTIFICATES"]:
            name = "trust-" + role
            for query, kind, message in ((self.bundles_query, "Bundle", "unexpected"),
                                         (self.targets_query, "ConfigMap", "unexpected or duplicate Bundle target")):
                documents = deepcopy(self.documents)
                collection = documents[query]["items"]
                legacy = deepcopy(next(item for item in collection if item["metadata"]["name"] == "trust-openbao-root"))
                legacy["metadata"]["name"] = name
                collection.append(legacy)
                with self.subTest(name=name, kind=kind), self.assertRaisesRegex(FAILURE, message):
                    PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_the_base_profile_with_database_trust(self):
        documents = deepcopy(self.documents)
        public = documents[self.source_query]
        del public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"]
        with self.assertRaisesRegex(FAILURE, "unexpected OpenBao certificate profile"):
            PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_stale_projection_in_a_former_destination(self):
        documents = deepcopy(self.documents)
        targets = documents[self.targets_query]["items"]
        stale = deepcopy(next(target for target in targets if target["metadata"]["name"] == "trust-openbao-server"))
        stale["metadata"].update(namespace="prt-cnpg", uid="trust-openbao-server-prt-cnpg-uid")
        targets.append(stale)
        with self.assertRaisesRegex(FAILURE, "prt-cnpg/trust-openbao-server: unexpected or duplicate Bundle target"):
            PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_noncanonical_catalogue_pem_with_matching_source_digest(self):
        public = self.documents[self.source_query]
        key = "root.crt"
        pem = public["data"][key]
        for case, text in (("garbage", pem + "\ntrailing garbage"), ("final LF", pem + "\n"),
                           ("repeated block", pem + "\n" + pem), ("CRLF", pem.replace("\n", "\r\n"))):
            with self.subTest(case=case), self.assertRaisesRegex(FAILURE, "expected one canonical PEM certificate"):
                changed = deepcopy(public)
                changed["data"][key] = text
                changed["metadata"]["annotations"]["iori.pro-robotech.io/openbao-pki-sha256"] = PKI.go_json_digest(changed["data"])
                PKI.verify_trust_catalogue(changed, public["data"].keys())

    def test_rejects_openbao_trust_plan_drift(self):
        documents = deepcopy(self.documents)
        config = documents[self.plan_query]
        config["metadata"]["annotations"][PKI.TRUST_PLAN_HASH] = "0" * 64
        with self.assertRaisesRegex(FAILURE, "distribution digest differs"):
            PKI.verify_trust_distribution(lambda *args: documents[args])

        raw = config["data"]["distribution.json"]
        changes = {
            "key": raw.replace('"root.crt"', '"bogus.crt"'),
            "namespace": raw.replace('"prt-envoy"', '"default"'),
            "duplicate key": '{"root.crt":[],' + raw[1:],
        }
        for case, drift in changes.items():
            with self.subTest(case=case), self.assertRaisesRegex(FAILURE, "distribution differs from the trust inventory"):
                config["data"]["distribution.json"] = drift
                config["metadata"]["annotations"][PKI.TRUST_PLAN_HASH] = sha256(drift.encode()).hexdigest()
                PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_bundle_owner_or_helm_metadata_drift(self):
        for case in ("replaced role UID", "other owner", "extra owner", "block deletion", "Helm label", "Helm annotation"):
            with self.subTest(case=case), self.assertRaisesRegex(FAILURE, "unexpected OpenBao Bundle owner or management metadata"):
                documents = deepcopy(self.documents)
                bundle = documents[self.bundles_query]["items"][0]["metadata"]
                owner = bundle["ownerReferences"][0]
                if case == "replaced role UID":
                    documents[self.role_query]["metadata"]["uid"] = "recreated-role"
                elif case == "other owner":
                    owner["name"] = "other-role"
                elif case == "extra owner":
                    bundle["ownerReferences"].append(deepcopy(owner))
                elif case == "block deletion":
                    owner["blockOwnerDeletion"] = True
                elif case == "Helm label":
                    bundle["labels"]["helm.sh/chart"] = "openbao"
                else:
                    bundle["annotations"] = {"meta.helm.sh/release-name": "openbao"}
                PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_drift_in_finalizers_role_ownership_or_grant(self):
        for case, message in (("owner", "unexpected Helm owner"), ("rule", "unexpected Bundle finalizers permissions"),
                              ("binding", "unexpected Bundle finalizers binding")):
            with self.subTest(case=case), self.assertRaisesRegex(FAILURE, message):
                documents = deepcopy(self.documents)
                role = documents[self.role_query]
                if case == "owner":
                    role["metadata"]["annotations"]["meta.helm.sh/release-name"] = PKI.TRUST_MANAGER
                elif case == "rule":
                    role["rules"][0]["resourceNames"].pop()
                else:
                    documents[self.binding_query]["subjects"][0]["namespace"] = self.namespace
                PKI.verify_trust_distribution(lambda *args: documents[args])

    def test_rejects_stale_or_broadened_config(self):
        for case in ("source UID", "source digest", "extra source", "legacy source", "stale Synced",
                     "different selector", "extra Bundle", "other owner", "other bytes", "target LF", "target LF digest",
                     "extra key", "other namespace", "missing ConfigMap", "unrecognized target"):
            with self.subTest(case=case), self.assertRaises(FAILURE):
                documents = deepcopy(self.documents)
                public, bundles, targets = (documents[query] for query in (
                    self.source_query, self.bundles_query, self.targets_query,
                ))
                bundle, target = bundles["items"][0], targets["items"][1]
                if case == "source UID":
                    public["metadata"]["annotations"]["iori.pro-robotech.io/openbao-pki-uid"] = "old"
                elif case == "source digest":
                    public["metadata"]["annotations"]["iori.pro-robotech.io/openbao-pki-sha256"] = "0" * 64
                elif case == "extra source":
                    public["data"]["extra.ca.crt"] = public["data"]["root.crt"]
                elif case == "legacy source":
                    targets["items"].append({"metadata": {"name": "openbao-pki", "namespace": "prt-openbao"}})
                elif case == "stale Synced":
                    bundle["metadata"]["generation"] += 1
                elif case == "different selector":
                    bundle["spec"]["target"]["namespaceSelector"]["matchExpressions"][0]["values"].append("default")
                elif case == "extra Bundle":
                    bundles["items"].append({"metadata": {"name": "foreign"}})
                elif case == "other owner":
                    target["metadata"]["ownerReferences"][0]["uid"] = "different"
                elif case == "other bytes":
                    pem = public["data"]["root.crt"]
                    target["data"] = dict.fromkeys(target["data"], pem)
                    target["metadata"]["annotations"][PKI.BUNDLE_HASH] = sha256(pem.encode()).hexdigest()
                elif case in {"target LF", "target LF digest"}:
                    key, = target["data"]
                    pem = target["data"][key] + "\n"
                    if case == "target LF":
                        target["data"][key] = pem
                    target["metadata"]["annotations"][PKI.BUNDLE_HASH] = sha256(pem.encode()).hexdigest()
                elif case == "extra key":
                    target["data"]["surplus"] = "any"
                elif case == "other namespace":
                    target["metadata"]["namespace"] = "default"
                elif case == "missing ConfigMap":
                    targets["items"].pop(1)
                else:
                    target["metadata"]["name"] = "foreign-label-target"
                PKI.verify_trust_distribution(lambda *args: documents[args])


class IssuerConnectionTest(unittest.TestCase):
    def setUp(self):
        self.data = {"openbao-server.ca.crt": "test-public-chain"}
        self.issuers = {
            ("prt-openbao", "iori-kind-selfsigned"): {"spec": {"selfSigned": {}}},
        }
        self.vaults = {}
        for namespace, name, port, trust in (
            ("prt-openbao", "bao-openbao-server", 8215, ("openbao-tls", "tls.crt")),
            ("prt-openbao", "bao-managed-https-issuer-client", 8200, ("openbao-serving-ca", "ca.crt")),
            ("prt-cnpg", "bao-iori-cnpg-tenant-server", 8200, None),
        ):
            vault = {
                "server": f"https://openbao.prt-openbao.svc.cluster.local:{port}",
                "path": "pki-platform/sign/" + name.removeprefix("bao-"),
                "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-kind", "role": name,
                                        "serviceAccountRef": {"name": name}}},
            }
            if trust:
                vault["caBundleSecretRef"] = {"name": trust[0], "key": trust[1]}
            else:
                vault["caBundle"] = base64.b64encode(b"test-public-chain").decode()
            self.issuers[namespace, name] = {"spec": {"vault": vault}}
            self.vaults[name] = vault

    def test_checks_inline_and_referenced_cas_including_unbound_tenant_issuer(self):
        with redirect_stdout(io.StringIO()) as log:
            PKI.verify_issuer_connections(self.issuers, self.data)
        self.assertIn("3 system Vault Issuer endpoints", log.getvalue())

    def test_rejects_changed_ca_source_listener_credential_or_principal(self):
        server = self.vaults["bao-openbao-server"]
        local = self.vaults["bao-managed-https-issuer-client"]
        tenant = self.vaults["bao-iori-cnpg-tenant-server"]
        for vault, field, value in (
            (tenant, "server", server["server"]),
            (tenant, "caBundle", "Zm9yZWlnbg=="),
            (tenant, "caBundleSecretRef", local["caBundleSecretRef"]),
            (tenant, "auth", local["auth"]),
            (tenant, "clientKeySecretRef", {"name": "other", "key": "tls.key"}),
            (server, "caBundleSecretRef", local["caBundleSecretRef"]),
            (server, "caBundleSecretRef", {"name": "openbao-tls", "key": "ca.crt"}),
            (server, "caBundle", tenant["caBundle"]),
            (server, "server", local["server"]),
            (local, "caBundleSecretRef", server["caBundleSecretRef"]),
            (local, "server", server["server"]),
            (local, "caBundle", tenant["caBundle"]),
        ):
            with self.subTest(name=vault["path"], field=field), mock.patch.dict(vault, {field: value}):
                with self.assertRaisesRegex(FAILURE, "unexpected Vault Issuer"):
                    PKI.verify_issuer_connections(self.issuers, self.data)

    def test_rejects_changed_bootstrap_signer(self):
        issuer = self.issuers["prt-openbao", "iori-kind-selfsigned"]
        legacy = {"spec": {"ca": {"secretName": "iori-kind-openbao-ca"}}}
        with mock.patch.dict(issuer, legacy), self.assertRaisesRegex(FAILURE, "unexpected bootstrap Issuer"):
            PKI.verify_issuer_connections(self.issuers, self.data)
        self.issuers["prt-openbao", "iori-kind-openbao-ca"] = legacy
        with self.assertRaisesRegex(FAILURE, "unexpected Vault Issuer"):
            PKI.verify_issuer_connections(self.issuers, self.data)


class OpenBaoBootstrapServerTest(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.foreign_key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "openbao.prt-openbao.svc.cluster.local")])
        self.leaf = self.issue()

    def issue(self, *, key=None, signer=None, issuer=None, ca=False, extra_usage=None, key_cert_sign=False,
              algorithm=None, lifetime=timedelta(days=90), constraints=True, unknown_critical=False):
        key = key or self.key
        now = datetime.now(timezone.utc)
        usages = [ExtendedKeyUsageOID.SERVER_AUTH]
        if extra_usage is not None:
            usages.append(extra_usage)
        start = now - timedelta(minutes=2)
        cert = (x509.CertificateBuilder()
                .subject_name(self.name).issuer_name(issuer or self.name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(start).not_valid_after(start + lifetime)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=key_cert_sign,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage(usages), critical=False))
        if constraints:
            cert = cert.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        if unknown_critical:
            cert = cert.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"test"),
                                      critical=True)
        return cert.sign(signer or key, algorithm or hashes.SHA256())

    def test_certificate_requires_a_self_signed_p256_server_without_ca_permissions(self):
        pem = self.leaf.public_bytes(Encoding.PEM)
        self.assertEqual(PKI.bootstrap_server_certificate(pem), self.leaf)
        foreign_ca = certificate(self.foreign_key, "foreign CA")
        for leaf, failure in (
            (self.issue(ca=True, key_cert_sign=True), "non-CA certificate"),
            (self.issue(constraints=False), "non-CA certificate"),
            (self.issue(algorithm=hashes.SHA384()), "ECDSA SHA-256"),
            (self.issue(lifetime=timedelta(days=90, seconds=1)), "at most 90 days"),
            (self.issue(unknown_critical=True), "unrecognized critical extension"),
            (self.issue(key_cert_sign=True), "non-CA certificate"),
            (self.issue(extra_usage=ExtendedKeyUsageOID.CLIENT_AUTH), "non-CA certificate"),
            (self.issue(key=ec.generate_private_key(ec.SECP384R1())), "P-256"),
            (self.issue(signer=self.foreign_key), "self-signed certificate"),
            (self.issue(signer=self.foreign_key, issuer=foreign_ca.subject), "self-signed certificate"),
        ):
            with self.subTest(failure=failure), self.assertRaisesRegex(FAILURE, failure):
                PKI.bootstrap_server_certificate(leaf.public_bytes(Encoding.PEM))
        with self.assertRaisesRegex(FAILURE, "one canonical PEM certificate"):
            PKI.bootstrap_server_certificate(pem + foreign_ca.public_bytes(Encoding.PEM))

    def test_tls_secret_must_contain_exactly_the_issued_certificate(self):
        pem = self.leaf.public_bytes(Encoding.PEM)
        different = self.issue(key=self.foreign_key).public_bytes(Encoding.PEM)
        with mock.patch.object(PKI, "output", return_value=base64.b64encode(pem)) as read:
            PKI.verify_openbao_bootstrap_secret(KUBE, self.leaf)
        read.assert_called_once_with(*KUBE, "get", "secret", "openbao-tls", "-n", "prt-openbao",
                                     "-o", r"jsonpath={.data.tls\.crt}", timeout=40)
        for contents in (b"", different, pem + different):
            with self.subTest(pem=contents), mock.patch.object(PKI, "output", return_value=base64.b64encode(contents)), \
                    self.assertRaisesRegex(FAILURE, "tls.crt differs from the issued bootstrap certificate"):
                PKI.verify_openbao_bootstrap_secret(KUBE, self.leaf)


class OpenBaoServingCATest(unittest.TestCase):
    namespace = "prt-openbao"
    issuer_name = "bao-managed-https-issuer-client"
    secret_name = "openbao-serving-ca"
    cluster_role = "openbao-public-ca-namespaces"
    publication_role = "openbao-certificate-publication-namespaces"
    secret_query = ("secret", secret_name, "-n", namespace)
    rbac_api = "rbac.authorization.k8s.io"

    def setUp(self):
        self.issuer = helm_resource("Issuer", "cert-manager.io/v1", self.issuer_name,
                                    self.namespace, "openbao", self.namespace)
        self.vault = {
            "server": "https://openbao.prt-openbao.svc.cluster.local:8200",
            "caBundleSecretRef": {"name": self.secret_name, "key": "ca.crt"},
        }
        self.issuer["spec"] = {"vault": self.vault}
        ca = certificate(ec.generate_private_key(ec.SECP256R1()), "Iori Kind openbao-server CA")
        pem = ca.public_bytes(Encoding.PEM).removesuffix(b"\n")
        self.public = {"data": {"openbao-server.ca.crt": pem.decode("ascii")}}
        self.secret = {
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": True,
            "metadata": {"name": self.secret_name, "namespace": self.namespace, "uid": "ca-uid",
                         "resourceVersion": "1",
                         "labels": {"app.kubernetes.io/managed-by": "openbao-platform-controller"}},
            "data": {"ca.crt": base64.b64encode(pem).decode("ascii")},
        }
        self.documents = {self.secret_query: self.secret}
        subject = {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": self.namespace}
        self.rules = {}
        self.bindings = {}
        for kind, name, namespace, resource, names, verbs in (
            ("ClusterRole", self.cluster_role, None, "namespaces",
             ["prt-cnpg", "prt-envoy", "prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"], ["get"]),
            ("ClusterRole", self.publication_role, None, "namespaces", ["prt-oci-publish"], ["get"]),
            ("Role", self.secret_name, self.namespace, "secrets", [self.secret_name], ["get", "patch", "create"]),
        ):
            scope = ("-n", namespace) if namespace else ()
            role = helm_resource(kind, f"{self.rbac_api}/v1", name, namespace, "openbao", self.namespace)
            rule = {"apiGroups": [""], "resources": [resource], "resourceNames": names, "verbs": verbs}
            role["rules"] = [rule]
            self.rules[name] = rule
            self.documents[kind.lower(), name, *scope] = role
            binding_kind = kind + "Binding"
            binding = helm_resource(binding_kind, f"{self.rbac_api}/v1", name, namespace, "openbao", self.namespace)
            binding["roleRef"] = {"apiGroup": self.rbac_api, "kind": kind, "name": name}
            binding["subjects"] = [dict(subject)]
            self.bindings[name] = binding
            self.documents[binding_kind.lower(), name, *scope] = binding
        self.read = mock.Mock(side_effect=lambda *args: self.documents[args])

    def verify(self):
        return PKI.verify_openbao_serving_ca(self.read, [self.issuer], self.public)

    def test_verifies_the_single_named_public_secret_after_the_access_and_issuer_checks(self):
        with redirect_stdout(io.StringIO()) as log:
            self.verify()
        self.assertEqual(self.read.call_args_list, [
            mock.call("clusterrole", self.cluster_role),
            mock.call("clusterrolebinding", self.cluster_role),
            mock.call("clusterrole", self.publication_role),
            mock.call("clusterrolebinding", self.publication_role),
            mock.call("role", self.secret_name, "-n", self.namespace),
            mock.call("rolebinding", self.secret_name, "-n", self.namespace),
            mock.call(*self.secret_query),
        ])
        self.assertIn("with the projected CA and named controller permissions", log.getvalue())
        self.assertNotIn(self.secret["data"]["ca.crt"], log.getvalue())

    def test_refuses_legacy_or_incorrect_issuer_transport_before_reading_a_secret(self):
        for field, value in (
            ("caBundleSecretRef", {"name": "tls-openbao-server", "key": "tls.crt"}),
            ("caBundleSecretRef", {"name": self.secret_name, "key": "tls.crt"}),
            ("caBundle", "dW5leHBlY3RlZA=="),
            ("server", "https://openbao.prt-openbao.svc.cluster.local:8215"),
        ):
            with self.subTest(field=field, value=value), mock.patch.dict(self.vault, {field: value}):
                with self.assertRaisesRegex(FAILURE, "unexpected OpenBao serving CA reference"):
                    self.verify()
                self.read.assert_not_called()

    def test_refuses_a_substituted_or_unsealed_public_secret(self):
        for field, value in (
            ("immutable", False),
            ("type", "kubernetes.io/tls"),
            ("data", {**self.secret["data"], "tls.key": "c2Vuc2l0aXZl"}),
            ("data", {"ca.crt": "Zm9yZWlnbiBDQQ=="}),
            ("data", {"tls.crt": self.secret["data"]["ca.crt"]}),
        ):
            with self.subTest(field=field), mock.patch.dict(self.secret, {field: value}):
                with self.assertRaisesRegex(FAILURE, "expected the controller's immutable public CA"):
                    self.verify()
        with mock.patch.dict(self.secret["metadata"], {"labels": {"app.kubernetes.io/managed-by": "Helm"}}):
            with self.assertRaisesRegex(FAILURE, "expected the controller's immutable public CA"):
                self.verify()

    def test_refuses_missing_or_broadened_grants_before_reading_the_public_secret(self):
        for name, field, value in (
            (self.cluster_role, "resourceNames", ["prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"]),
            (self.cluster_role, "resourceNames", [n for n in self.rules[self.cluster_role]["resourceNames"] if n != "prt-cnpg"]),
            (self.cluster_role, "resourceNames", [n for n in self.rules[self.cluster_role]["resourceNames"] if n != "prt-envoy"]),
            (self.cluster_role, "resourceNames", [*self.rules[self.cluster_role]["resourceNames"], "prt-zot"]),
            (self.cluster_role, "verbs", ["get", "list"]),
            (self.publication_role, "resourceNames", []),
            (self.publication_role, "resourceNames", ["prt-oci-publish", "prt-zot"]),
            (self.publication_role, "verbs", ["list"]),
            (self.secret_name, "resourceNames", [self.secret_name, "tls-openbao-server"]),
            (self.secret_name, "verbs", ["get", "patch"]),
            (self.secret_name, "verbs", ["get", "patch", "create", "delete"]),
        ):
            with self.subTest(name=name, field=field, value=value), mock.patch.dict(self.rules[name], {field: value}):
                with self.assertRaisesRegex(FAILURE, "unexpected OpenBao controller permissions"):
                    self.verify()
        binding = self.bindings[self.secret_name]
        with mock.patch.dict(binding["subjects"][0], {"name": "default"}):
            with self.assertRaisesRegex(FAILURE, "unexpected OpenBao controller binding"):
                self.verify()
        self.assertNotIn(mock.call(*self.secret_query), self.read.call_args_list)


class TrustManagerWebhookTest(unittest.TestCase):
    def setUp(self):
        name, namespace = PKI.TRUST_MANAGER, PKI.TRUST_NAMESPACE
        key = ec.generate_private_key(ec.SECP256R1())
        self.leaf = certificate(key, PKI.WEBHOOK_DNS, ca=False)
        csr = (x509.CertificateSigningRequestBuilder().subject_name(self.leaf.subject)
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(PKI.WEBHOOK_DNS)]), critical=False)
               .sign(key, hashes.SHA256()))
        ref = {"name": name, "kind": "Issuer", "group": "cert-manager.io"}
        status = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
        self.issuer = helm_resource("Issuer", "cert-manager.io/v1", name, namespace, name, namespace)
        self.issuer.update(spec={"selfSigned": {}}, status=deepcopy(status))
        self.certificate = helm_resource("Certificate", "cert-manager.io/v1", name, namespace, name, namespace)
        self.certificate.update(spec={"commonName": PKI.WEBHOOK_DNS, "dnsNames": [PKI.WEBHOOK_DNS],
                                      "secretName": "trust-manager-tls", "issuerRef": ref},
                                status={**status, "revision": 2, "notBefore": self.leaf.not_valid_before_utc.isoformat(),
                                        "notAfter": self.leaf.not_valid_after_utc.isoformat()})
        pem = base64.b64encode(self.leaf.public_bytes(Encoding.PEM)).decode()
        self.request = {
            "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
            "metadata": {"name": "trust-manager-2", "namespace": namespace, "uid": "request-uid", "resourceVersion": "2",
                         "annotations": {"cert-manager.io/certificate-name": name, "cert-manager.io/certificate-revision": "2"},
                         "ownerReferences": [{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": name,
                                              "uid": self.certificate["metadata"]["uid"], "controller": True,
                                              "blockOwnerDeletion": True}]},
            "spec": {"issuerRef": dict(ref), "username": PKI.CERT_MANAGER,
                     "request": base64.b64encode(csr.public_bytes(Encoding.PEM)).decode()},
            "status": {"certificate": pem, "ca": pem, "conditions": [
                {"type": "Ready", "status": "True", "reason": "Issued"}, {"type": "Approved", "status": "True"},
            ]},
        }
        self.service = helm_resource("Service", "v1", name, namespace, name, namespace)
        self.service["spec"] = {"type": "ClusterIP", "clusterIP": "10.96.0.53", "selector": {"app": name},
                                "ports": [{"name": "webhook", "port": 443, "targetPort": 6443, "protocol": "TCP"}]}
        self.config = helm_resource("ValidatingWebhookConfiguration", "admissionregistration.k8s.io/v1",
                                    name, None, name, namespace)
        self.config["metadata"]["annotations"]["cert-manager.io/inject-ca-from-secret"] = f"{namespace}/trust-manager-tls"
        self.hook = {"name": "trust.cert-manager.io", "failurePolicy": "Fail", "sideEffects": "None",
                     "admissionReviewVersions": ["v1"], "rules": [{"apiGroups": ["trust.cert-manager.io"],
                                                                 "apiVersions": ["v1alpha1"], "resources": ["bundles"],
                                                                 "operations": ["CREATE", "UPDATE"], "scope": "*"}],
                     "clientConfig": {"caBundle": pem, "service": {"name": name, "namespace": namespace,
                                                                  "path": PKI.WEBHOOK_PATH, "port": 443}}}
        self.config["webhooks"] = [self.hook]
        self.read = mock.Mock(side_effect=lambda resource, *_: self.service if resource == "service" else self.config)
        self.forward = mock.Mock(return_value=nullcontext(58200))
        self.enterContext(mock.patch.dict(PKI.KIND, port_forward=self.forward))
        self.connect = self.enterContext(mock.patch.object(PKI.socket, "create_connection", return_value=nullcontext("tcp")))
        self.context = self.enterContext(mock.patch.object(PKI.ssl, "SSLContext")).return_value
        self.conn = mock.Mock(getpeercert=mock.Mock(return_value=self.leaf.public_bytes(Encoding.DER)))
        self.context.wrap_socket.return_value = nullcontext(self.conn)
        self.log = self.enterContext(redirect_stdout(io.StringIO()))

    def verify(self, *, requests=None, leaves=None):
        PKI.verify_trust_manager_webhook(KUBE, self.read, [self.issuer, self.certificate],
                                         [self.request] if requests is None else requests, {"data": {}}, leaves or {})

    def test_verifies_ready_certificates_ca_bundle_and_serving_tls(self):
        self.verify()
        self.read.assert_has_calls([mock.call("service", PKI.TRUST_MANAGER, "-n", PKI.TRUST_NAMESPACE),
                                    mock.call("validatingwebhookconfigurations.admissionregistration.k8s.io", PKI.TRUST_MANAGER)])
        self.assertEqual(self.read.call_count, 2)
        self.forward.assert_called_once_with(KUBE, PKI.TRUST_NAMESPACE, "svc/trust-manager", 443)
        self.connect.assert_called_once_with(("127.0.0.1", 58200), timeout=10)
        self.context.wrap_socket.assert_called_once_with("tcp", server_hostname=PKI.WEBHOOK_DNS)
        self.context.load_verify_locations.assert_called_once_with(cadata=self.leaf.public_bytes(Encoding.PEM).decode())
        self.assertIn("live Service TLS", self.log.getvalue())

    def test_rejects_duplicate_current_request(self):
        with self.assertRaisesRegex(FAILURE, "duplicate current trust-manager CertificateRequest"):
            self.verify(requests=[self.request, deepcopy(self.request)])
        self.read.assert_not_called()

    def test_rejects_wrong_issuer_binding_or_stale_certificate(self):
        self.request["spec"]["issuerRef"]["name"] = "foreign"
        with self.assertRaisesRegex(FAILURE, "CertificateRequest owner, issuer or requester differs"):
            self.verify()
        self.request["spec"]["issuerRef"]["name"] = PKI.TRUST_MANAGER
        self.certificate["metadata"]["generation"] += 1
        with self.assertRaisesRegex(FAILURE, "no current Ready condition"):
            self.verify()
        self.read.assert_not_called()

    def test_rejects_shared_openbao_key(self):
        with self.assertRaisesRegex(FAILURE, "key is shared with OpenBao PKI"):
            self.verify(leaves={("prt-openbao", "server"): self.leaf})
        self.read.assert_not_called()

    def test_rejects_other_service_or_webhook_ca(self):
        self.service["spec"]["selector"]["app"] = "foreign"
        with self.assertRaisesRegex(FAILURE, "unexpected trust-manager webhook Service"):
            self.verify()
        self.service["spec"]["selector"]["app"] = PKI.TRUST_MANAGER
        self.hook["clientConfig"]["caBundle"] = base64.b64encode(b"foreign certificate").decode()
        with self.assertRaisesRegex(FAILURE, "caBundle differs"):
            self.verify()
        self.forward.assert_not_called()

    def test_rejects_unexpected_live_leaf(self):
        self.conn.getpeercert.return_value = b"foreign certificate"
        with self.assertRaisesRegex(FAILURE, "did not serve its current self-signed certificate"):
            self.verify()


class KubeletMetricsTest(unittest.TestCase):
    def setUp(self):
        self.uid = "12345678-abcd-4234-abcd-123456789abc"
        self.target = ("test-control-plane", "node-uid", "172.18.0.2:10250")
        self.cgroup = ("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/"
                       "kubelet-kubepods-burstable-pod" + self.uid.replace("-", "_") + ".slice")
        labels = {"id": self.cgroup, "pod_uid": self.uid, "node_name": self.target[0],
                  "cluster_id": "iori-kind", "kubelet_endpoint": self.target[2]}
        self.rows = [{"metric": dict(labels, __name__=name), "timestamps": [55000, 65000], "values": values}
                     for name, values in zip(PKI.CADVISOR_SERIES, ([2.3, 3.1], [4096, 8192], [25, 25]), strict=True)]

    def observed(self, rows, end=70000):
        raw = b"\n".join(json.dumps(row).encode() for row in rows)
        return PKI.cadvisor_observed(raw, self.target, {self.uid}, 50000, end)

    def test_requires_two_fresh_complete_scrapes_without_counter_or_start_reset(self):
        self.assertTrue(self.observed(self.rows))
        self.assertFalse(self.observed(self.rows[1:]))
        self.assertFalse(self.observed(self.rows, 100000))
        for i, values in enumerate(([4, 2], [4096, 0], [25, 26])):
            changed = deepcopy(self.rows)
            changed[i]["values"] = values
            self.assertFalse(self.observed(changed))

    def test_rejects_a_different_identity_leaf_container_and_ambiguous_sample(self):
        for field, value in (("id", self.cgroup + "/cri-containerd-id.scope"), ("pod_uid", "other"),
                             ("kubelet_endpoint", "172.18.0.3:10250"), ("node_name", "other"), ("cluster_id", "other")):
            changed = deepcopy(self.rows)
            changed[0]["metric"][field] = value
            with self.assertRaises(FAILURE):
                self.observed(changed)
        with self.assertRaises(FAILURE):
            self.observed(self.rows + [dict(self.rows[0], values=[0, 3])])

    def test_requires_the_installed_node_and_verified_https(self):
        name, uid, _ = self.target
        meta = {"name": name, "uid": uid}
        pem = "/etc/iori/kubelet.crt"
        host = {"path": "/var/lib/kubelet/pki/kubelet.crt", "type": "File"}
        mount = {"name": "kubelet-serving-public", "mountPath": pem, "readOnly": True}
        agent = {"nodeSelector": {"kubernetes.io/hostname": name},
                 "podMetadata": {"annotations": {"iori.pro-robotech.io/kubelet-node-uid": uid}},
                 "volumes": [{"name": "kubelet-serving-public", "hostPath": host}], "volumeMounts": [mount]}
        tls = {"caFile": pem, "serverName": name}
        node = {"metadata": meta, "status": {"addresses": [{"type": "InternalIP", "address": "172.18.0.2"},
                {"type": "Hostname", "address": name}], "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}}}}
        rows = {
            ("nodes",): {"items": [node]},
            ("vmagents.operator.victoriametrics.com", "iori-observability", "-n", "prt-observability"): {"spec": agent},
            ("vmnodescrapes.operator.victoriametrics.com", "iori-kubelet-workload-usage", "-n", "prt-observability"): {
                "spec": {"scheme": "https", "path": "/metrics/cadvisor", "tlsConfig": tls,
                         "bearerTokenFile": "/var/run/secrets/kubernetes.io/serviceaccount/token"}},
        }
        def read(*args):
            return rows[args]
        self.assertEqual(PKI.kind_kubelet_target(read), self.target)
        with mock.patch.dict(meta, uid="replacement"), self.assertRaises(FAILURE):
            PKI.kind_kubelet_target(read)
        for obj, change in [(tls, {"insecureSkipVerify": True}), (tls, {"serverName": "another-node"}),
                            (host, {"path": "/var/lib/kubelet/pki"}), (host, {"type": "Directory"}),
                            (mount, {"readOnly": False}), (tls, {"caFile": "wrong.crt"})]:
            with self.subTest(change=change), mock.patch.dict(obj, change), self.assertRaises(FAILURE):
                PKI.kind_kubelet_target(read)


class CNPGMetricsTest(unittest.TestCase):
    def setUp(self):
        self.targets = {
            "uid-1": ("prt-iori", "iori-postgres", "iori-postgres-1", "primary"),
            "uid-2": ("prt-iori", "iori-postgres", "iori-postgres-2", "replica"),
            "uid-3": ("prt-kaname", "kaname-postgres", "kaname-postgres-1", "primary"),
        }
        self.rows = []
        for uid, (ns, cluster, name, role) in self.targets.items():
            meta = {"namespace": ns, "cnpg_cluster": cluster, "pod": name, "pod_uid": uid,
                    "cnpg_role": role, "cluster_id": "iori-kind", "container": "postgres"}
            for key, value in (("up", 1), ("cnpg_pg_replication_in_recovery", int(role == "replica"))):
                self.rows.append({"metric": dict(meta, __name__=key), "values": [value], "timestamps": [101]})

    def observed(self, rows):
        raw = b"\n".join(json.dumps(row).encode() for row in rows)
        return PKI.cnpg_metrics_observed(raw, self.targets, 100, 155)

    def test_needs_a_paired_scrape_for_every_live_instance(self):
        self.assertTrue(self.observed(self.rows[::-1]))
        self.assertFalse(self.observed([]))
        for i in range(len(self.rows)):
            with self.subTest(row=i):
                self.assertFalse(self.observed(self.rows[:i] + self.rows[i + 1:]))
                changed = deepcopy(self.rows)
                changed[i]["values"][0] ^= 1
                self.assertFalse(self.observed(changed))
        self.assertFalse(self.observed(self.rows + [dict(self.rows[0], timestamps=[132], values=[0])]))
        self.assertFalse(self.observed(self.rows + [dict(self.rows[0], timestamps=[132])]))

    def test_rejects_foreign_or_conflicting_or_stale_data(self):
        for key in self.rows[0]["metric"]:
            changed = deepcopy(self.rows)
            changed[0]["metric"][key] = "other"
            with self.subTest(key=key), self.assertRaises(FAILURE):
                self.observed(changed)
        for row in (dict(self.rows[0], timestamps=[99]), dict(self.rows[0], timestamps=[200]),
                    dict(self.rows[0], values=[0])):
            with self.assertRaises(FAILURE):
                self.observed(self.rows + [row])

    def test_postgres_owner_and_current_roles_are_required(self):
        objects = {}
        for uid, (ns, cluster, name, role) in self.targets.items():
            cm = {"name": cluster, "namespace": ns, "uid": "id-" + cluster, "resourceVersion": "9"}
            objects["clusters.postgresql.cnpg.io", cluster, "-n", ns] = {
                "kind": "Cluster", "apiVersion": "postgresql.cnpg.io/v1", "metadata": cm,
                "spec": {"instances": 2 if ns == "prt-iori" else 1, "monitoring": {
                    "disableDefaultQueries": False, "enablePodMonitor": False, "tls": {"enabled": True},
                    "customQueriesConfigMap": [{"key": "queries", "name": "cnpg-default-monitoring"}]}}}
            selector = f"cnpg.io/cluster={cluster},cnpg.io/podRole=instance"
            pm = {"name": name, "namespace": ns, "uid": uid, "resourceVersion": "22",
                  "ownerReferences": [{"controller": True, "kind": "Cluster", "uid": cm["uid"]}],
                  "labels": {"cnpg.io/cluster": cluster, "cnpg.io/instanceRole": role, "cnpg.io/podRole": "instance"}}
            objects.setdefault(("pods", "-n", ns, "-l", selector), {"items": []})["items"].append({
                "kind": "Pod", "apiVersion": "v1", "metadata": pm,
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}})
        def read(*args):
            return objects[args]
        self.assertEqual(PKI.cnpg_metrics_targets(read), self.targets)
        pm["ownerReferences"][0]["uid"] = "previous-cluster"
        with self.assertRaises(FAILURE):
            PKI.cnpg_metrics_targets(read)
        pm["ownerReferences"][0]["uid"] = cm["uid"]
        pm["labels"]["cnpg.io/instanceRole"] = "replica"
        with self.assertRaises(FAILURE):
            PKI.cnpg_metrics_targets(read)


class MainTest(unittest.TestCase):
    def test_default_run_keeps_public_certificate_and_service_checks(self):
        bootstrap, openbao, zot, root = object(), object(), object(), object()
        leaves = {("prt-openbao", "tls-openbao-bootstrap-server"): bootstrap,
                  ("prt-openbao", "tls-openbao-server"): openbao, ("prt-zot", "tls-zot-server"): zot}
        retired_secret = mock.Mock()
        kyverno = mock.Mock()
        public = {"data": {"root.crt": "root"}}
        with (
            mock.patch.object(PKI.sys, "argv", ["verify-kind-pki.py", "--context", "kind-example"]),
            mock.patch.object(PKI, "output", side_effect=[b"kind-example\n", b'{"items": []}', b'{"items": []}',
                                                         json.dumps({"items": [pod("api-a")]}).encode()]) as output,
            mock.patch.object(PKI, "verify_trust_distribution", return_value=public) as distribution,
            mock.patch.dict(PKI.KIND, {"verify_openbao_bootstrap_ca_absent": retired_secret,
                                      "verify_kyverno_webhook_ca_secrets": kyverno}),
            mock.patch.object(PKI, "verify_openbao_bootstrap_secret") as bootstrap_secret,
            mock.patch.object(PKI, "verify_openbao_serving_ca") as serving_ca,
            mock.patch.object(PKI, "verify_trust_manager_webhook") as webhook,
            mock.patch.object(PKI, "verify", return_value=(leaves, root)) as verify,
            mock.patch.object(PKI, "probe") as services,
            mock.patch.object(PKI, "verify_iori_listeners") as listeners,
            mock.patch.object(PKI, "verify_native_admission_bundles") as admission,
            mock.patch.object(PKI, "verify_managed_issuer_client") as issuer,
            mock.patch.object(PKI, "verify_victoria_services") as victoria,
            mock.patch.object(PKI, "verify_cnpg_metrics") as metrics,
        ):
            listeners.side_effect = lambda kube, read, leaves, root: read("pods", "-n", NAMESPACE)
            PKI.main()

        verify.assert_called_once_with([], [], public)
        distribution.assert_called_once_with(mock.ANY)
        retired_secret.assert_called_once_with(KUBE)
        bootstrap_secret.assert_called_once_with(KUBE, bootstrap)
        serving_ca.assert_called_once_with(mock.ANY, [], public)
        webhook.assert_called_once_with(KUBE, mock.ANY, [], [], public, leaves)
        self.assertEqual(services.call_args_list, [
            mock.call(KUBE, root, openbao, "prt-openbao", "openbao", 8200, "/v1/sys/health", 200),
            mock.call(KUBE, bootstrap, bootstrap, "prt-openbao", "openbao", 8215, "/v1/sys/health", 200),
            mock.call(KUBE, root, zot, "prt-zot", "zot", 5000, "/readyz", 200),
            mock.call(KUBE, root, zot, "prt-zot", "zot", 5000, "/v2/_catalog", 401),
            mock.call(KUBE, root, zot, "prt-zot", "zot", 5000, "/v2/", 401),
        ])
        listeners.assert_called_once_with(KUBE, mock.ANY, leaves, root)
        admission.assert_called_once_with(mock.ANY, root)
        kyverno.assert_called_once_with(mock.ANY, "root")
        issuer.assert_called_once_with(mock.ANY, leaves)
        victoria.assert_called_once_with(KUBE, mock.ANY, leaves, public)
        metrics.assert_called_once_with(KUBE, mock.ANY, leaves, public)
        self.assertEqual(output.call_args_list, [
            mock.call("kubectl", "config", "current-context"),
            mock.call(*KUBE, "get", "certificates.cert-manager.io,issuers.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "certificaterequests.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "pods", "-n", NAMESPACE, "-o", "json", timeout=40),
        ])

    def test_passes_explicit_managed_route_bindings_to_the_system_verifier(self):
        target = "/".join(("acc" + "1" * 17, "prj" + "2" * 17, "iap-" + "3" * 17, "ien-" + "4" * 17))
        managed = {("account", "route"): object()}
        root = object()
        public = {"data": {"root.crt": "root"}}
        leaves = {("prt-openbao", "tls-openbao-bootstrap-server"): object(),
                  ("prt-openbao", "tls-openbao-server"): object(), ("prt-zot", "tls-zot-server"): object()}
        argv = ["verify-kind-pki.py", "--context", "kind-example", "--managed-https-route", target]
        with (
            mock.patch.object(PKI.sys, "argv", argv),
            mock.patch.object(PKI, "output", side_effect=[b"kind-example\n", b'{"items": []}', b'{"items": []}']),
            mock.patch.object(PKI, "verify_trust_distribution", return_value=public),
            mock.patch.object(PKI, "verify_openbao_serving_ca") as serving_ca,
            mock.patch.object(PKI, "verify_trust_manager_webhook"),
            mock.patch.dict(PKI.KIND, {"expected_managed_https_certificates": mock.Mock(return_value=managed),
                                      "verify_openbao_bootstrap_ca_absent": mock.Mock(),
                                      "verify_kyverno_webhook_ca_secrets": mock.Mock()}),
            mock.patch.object(PKI, "verify", return_value=(leaves, root)) as verify,
            mock.patch.object(PKI, "verify_openbao_bootstrap_secret"),
            mock.patch.object(PKI, "probe"),
            mock.patch.object(PKI, "verify_iori_listeners"),
            mock.patch.object(PKI, "verify_native_admission_bundles"),
            mock.patch.object(PKI, "verify_managed_issuer_client"),
            mock.patch.object(PKI, "verify_victoria_services"),
            mock.patch.object(PKI, "verify_cnpg_metrics"),
            redirect_stdout(io.StringIO()) as log,
        ):
            PKI.main()
            PKI.KIND["expected_managed_https_certificates"].assert_called_once_with(mock.ANY, [target])
        verify.assert_called_once_with([], [], public, managed)
        serving_ca.assert_called_once_with(mock.ANY, [], public)
        self.assertIn("PASS 1 managed HTTPS Issuer and Certificate bindings", log.getvalue())

    def test_rejects_malformed_managed_route_before_reading_resources(self):
        argv = ["verify-kind-pki.py", "--context", "kind-example", "--managed-https-route", "acc-example"]
        with mock.patch.object(PKI.sys, "argv", argv), mock.patch.object(PKI, "output") as output:
            with self.assertRaisesRegex(FAILURE, "expected --managed-https-route"):
                PKI.main()
        output.assert_not_called()

    def test_rejects_wrong_current_kind_context_before_reading_resources(self):
        with (
            mock.patch.object(PKI.sys, "argv", ["verify-kind-pki.py", "--context", "kind-example"]),
            mock.patch.object(PKI, "output", return_value=b"kind-other\n") as output,
        ):
            with self.assertRaisesRegex(FAILURE, "expected current Kind context"):
                PKI.main()
        output.assert_called_once_with("kubectl", "config", "current-context")


if __name__ == "__main__":
    unittest.main()
