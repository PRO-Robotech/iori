#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Test the Kind listener acceptance without Kubernetes or network access."""

from contextlib import contextmanager, nullcontext, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import ssl
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("verify_kind_pki", Path(__file__).with_name("verify-kind-pki.py"))
PKI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PKI)

FAILURE = PKI.KIND["AcceptanceFailure"]
KUBE = ("kubectl", "--context", "kind-example")
NAMESPACE = "prt-iori"
API = (
    ("iori-api.prt-iori.svc.cluster.local", 8443),
    ("iori-api-private.prt-iori.svc.cluster.local", 9443),
    ("iori-api-projection.prt-iori.svc.cluster.local", 11443),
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
        self.assertIn("PASS 19 Iori pod TLS listeners", self.log.getvalue())

    def test_rejects_different_leaf_on_second_api_pod(self):
        self.wrong_leaf_at = ("api-b", 9443)
        with self.assertRaisesRegex(FAILURE, r"api-b iori-api-private.*:9443: expected the issued tls-iori-api-server"):
            self.run_probe()
        self.assertNotIn("PASS 19", self.log.getvalue())

    def test_rejects_different_leaf_on_second_gateway_pod(self):
        self.wrong_leaf_at = ("gateway-b", 8443)
        with self.assertRaisesRegex(FAILURE, r"gateway-b iori-gateway.*:8443: expected the issued tls-iori-gateway-server"):
            self.run_probe()
        self.assertNotIn("PASS 19", self.log.getvalue())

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
        self.assertEqual(self.connect.call_count, 17)
        self.assertEqual(self.context.wrap_socket.call_count, 16)
        self.assertNotIn("PASS 19", self.log.getvalue())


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


class ManagedIssuerListenerTest(unittest.TestCase):
    def setUp(self):
        self.name = "iori-managed-https-issuer-owner"
        self.lookup = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": self.name, "namespace": "prt-openbao"},
                       "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.10",
                                "selector": {"app.kubernetes.io/name": self.name, "app.kubernetes.io/instance": self.name},
                                "ports": [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}]}}
        self.read = mock.Mock(return_value=self.lookup)
        self.root = mock.Mock(public_bytes=mock.Mock(return_value=b"root-pem"))
        self.leaves = {("prt-openbao", "tls-iori-managed-https-issuer-server"):
                       mock.Mock(public_bytes=mock.Mock(return_value=b"issued-leaf"))}
        self.enterContext(mock.patch.dict(PKI.KIND, port_forward=mock.Mock(return_value=nullcontext(58200))))
        self.forward = PKI.KIND["port_forward"]
        self.connect = self.enterContext(mock.patch.object(PKI.socket, "create_connection", return_value=nullcontext("socket")))
        self.context = self.enterContext(mock.patch.object(PKI.ssl, "SSLContext")).return_value
        self.conn = mock.Mock(getpeercert=mock.Mock(return_value=b"issued-leaf"), version=mock.Mock(return_value="TLSv1.3"),
                              selected_alpn_protocol=mock.Mock(return_value="h2"))
        self.context.wrap_socket.return_value = nullcontext(self.conn)
        alert = ssl.SSLError("certificate required")
        alert.reason = "TLSV13_ALERT_CERTIFICATE_REQUIRED"
        self.conn.recv.side_effect = alert

    def test_checks_service_tls_identity_and_requires_a_client_certificate(self):
        with redirect_stdout(io.StringIO()) as log:
            PKI.verify_managed_issuer_listener(KUBE, self.read, self.leaves, self.root)
        self.read.assert_called_once_with("service", self.name, "-n", "prt-openbao")
        self.forward.assert_called_once_with(KUBE, "prt-openbao", "svc/" + self.name, 443)
        self.connect.assert_called_once_with(("127.0.0.1", 58200), timeout=10)
        self.context.wrap_socket.assert_called_once_with("socket", server_hostname=f"{self.name}.prt-openbao.svc.cluster.local")
        self.context.set_alpn_protocols.assert_called_once_with(["h2"])
        self.context.load_verify_locations.assert_called_once_with(cadata="root-pem")
        self.context.load_cert_chain.assert_not_called()
        self.conn.recv.assert_called_once_with(1)
        self.conn.sendall.assert_not_called()
        self.assertIn("missing client certificate rejected", log.getvalue())

    def test_rejects_public_service_before_connecting(self):
        self.lookup["spec"].update(type="NodePort")
        with self.assertRaisesRegex(FAILURE, "exact private ClusterIP"):
            PKI.verify_managed_issuer_listener(KUBE, self.read, self.leaves, self.root)
        self.connect.assert_not_called()

    def test_rejects_wrong_leaf_or_missing_h2(self):
        for leaf, alpn in ((b"foreign", "h2"), (b"issued-leaf", None)):
            self.conn.getpeercert.return_value = leaf
            self.conn.selected_alpn_protocol.return_value = alpn
            with self.subTest(alpn=alpn), self.assertRaisesRegex(FAILURE, "issued TLS identity"):
                PKI.verify_managed_issuer_listener(KUBE, self.read, self.leaves, self.root)
        self.conn.recv.assert_not_called()

    def test_other_alerts_or_eof_do_not_prove_client_auth(self):
        alert = ssl.SSLError("unexpected eof")
        alert.reason = "UNEXPECTED_EOF_WHILE_READING"
        for incoming in (alert, b"", b"x"):
            self.conn.recv.side_effect = [incoming]
            with self.subTest(incoming=incoming), self.assertRaisesRegex(FAILURE, "unexpected TLS alert|missing client certificate"):
                PKI.verify_managed_issuer_listener(KUBE, self.read, self.leaves, self.root)


class NativeAdmissionBundleTest(unittest.TestCase):
    def test_checks_both_live_registrations_against_the_verified_root(self):
        configurations = [object(), object()]
        read = mock.Mock(side_effect=configurations)
        root = mock.Mock(public_bytes=mock.Mock(return_value=b"root-pem"))
        verify = mock.Mock()
        with mock.patch.dict(PKI.KIND, verify_admission_bundles=verify), redirect_stdout(io.StringIO()) as log:
            PKI.verify_native_admission_bundles(read, root)
        self.assertEqual(read.call_args_list, [
            mock.call("mutatingwebhookconfigurations.admissionregistration.k8s.io", "iori-controller-native-create"),
            mock.call("validatingwebhookconfigurations.admissionregistration.k8s.io", "iori-controller-native-create"),
        ])
        verify.assert_called_once_with(configurations, "root-pem")
        self.assertIn("all six Iori admission routes", log.getvalue())


class MainTest(unittest.TestCase):
    def test_default_run_keeps_public_certificate_and_service_checks(self):
        leaves, root = object(), object()
        with (
            mock.patch.object(PKI.sys, "argv", ["verify-kind-pki.py", "--context", "kind-example"]),
            mock.patch.object(PKI, "output", side_effect=[b"kind-example\n", b'{"items": []}', b'{"items": []}', b'{}',
                                                         json.dumps({"items": [pod("api-a")]}).encode()]) as output,
            mock.patch.object(PKI, "verify", return_value=(leaves, root)) as verify,
            mock.patch.object(PKI, "probe") as services,
            mock.patch.object(PKI, "verify_iori_listeners") as listeners,
            mock.patch.object(PKI, "verify_native_admission_bundles") as admission,
            mock.patch.object(PKI, "verify_managed_issuer_listener") as issuer,
        ):
            listeners.side_effect = lambda kube, read, leaves, root: read("pods", "-n", NAMESPACE)
            PKI.main()

        verify.assert_called_once_with([], [], {})
        self.assertEqual(services.call_args_list, [
            mock.call(KUBE, leaves, root, "prt-openbao", "openbao", 8200, "/v1/sys/health", 200),
            mock.call(KUBE, leaves, root, "prt-zot", "zot", 5000, "/readyz", 200),
            mock.call(KUBE, leaves, root, "prt-zot", "zot", 5000, "/v2/_catalog", 401),
            mock.call(KUBE, leaves, root, "prt-zot", "zot", 5000, "/v2/", 401),
        ])
        listeners.assert_called_once_with(KUBE, mock.ANY, leaves, root)
        admission.assert_called_once_with(mock.ANY, root)
        issuer.assert_called_once_with(KUBE, mock.ANY, leaves, root)
        self.assertEqual(output.call_args_list, [
            mock.call("kubectl", "config", "current-context"),
            mock.call(*KUBE, "get", "certificates.cert-manager.io,issuers.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "certificaterequests.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "configmap", "openbao-pki", "-n", "prt-openbao", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "pods", "-n", NAMESPACE, "-o", "json", timeout=40),
        ])

    def test_passes_explicit_managed_route_bindings_to_the_system_verifier(self):
        target = "/".join(("acc" + "1" * 17, "prj" + "2" * 17, "iap-" + "3" * 17, "ien-" + "4" * 17))
        managed = {("account", "route"): object()}
        leaves, root = {}, object()
        argv = ["verify-kind-pki.py", "--context", "kind-example", "--managed-https-route", target]
        with (
            mock.patch.object(PKI.sys, "argv", argv),
            mock.patch.object(PKI, "output", side_effect=[b"kind-example\n", b'{"items": []}', b'{"items": []}', b'{}']),
            mock.patch.dict(PKI.KIND, {"expected_managed_https_certificates": mock.Mock(return_value=managed)}),
            mock.patch.object(PKI, "verify", return_value=(leaves, root)) as verify,
            mock.patch.object(PKI, "probe"),
            mock.patch.object(PKI, "verify_iori_listeners"),
            mock.patch.object(PKI, "verify_native_admission_bundles"),
            mock.patch.object(PKI, "verify_managed_issuer_listener"),
            redirect_stdout(io.StringIO()) as log,
        ):
            PKI.main()
            PKI.KIND["expected_managed_https_certificates"].assert_called_once_with(mock.ANY, [target])
        verify.assert_called_once_with([], [], {}, managed)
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
