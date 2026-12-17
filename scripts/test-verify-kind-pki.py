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


def pod(name, *, ready=True, phase="Running"):
    return {
        "metadata": {"name": name},
        "status": {"phase": phase, "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]},
    }


class ListenerTest(unittest.TestCase):
    def setUp(self):
        self.api_pods = [pod("api-b"), pod("api-a")]
        self.proxy_pods = [pod("proxy-a")]
        self.api_leaf = b"issued-api-der"
        self.proxy_leaf = b"issued-proxy-der"
        self.leaves = {
            (NAMESPACE, "tls-iori-api-server"): mock.Mock(public_bytes=mock.Mock(return_value=self.api_leaf)),
            (NAMESPACE, "tls-iori-proxy-server"): mock.Mock(public_bytes=mock.Mock(return_value=self.proxy_leaf)),
        }
        self.root = mock.Mock(public_bytes=mock.Mock(return_value=b"root-pem"))
        self.read = mock.Mock(side_effect=lambda *args: {
            "items": self.api_pods if args[-1].endswith("=iori-api") else self.proxy_pods,
        })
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
        base_port = {"api-a": 20000, "api-b": 30000, "proxy-a": 40000}[name]
        ports = {remote: base_port + index for index, remote in enumerate(remote_ports)}
        self.local_ports.update({local: (name, remote) for remote, local in ports.items()})
        return nullcontext(ports)

    def wrap_socket(self, tcp, *, server_hostname):
        if tcp == self.wrong_leaf_at:
            presented = b"another-issued-leaf-der"
        else:
            presented = self.proxy_leaf if tcp[0] == "proxy-a" else self.api_leaf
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
            for component in ("iori-api", "iori-proxy")
        ])
        self.assertEqual(self.forward.call_args_list, [
            mock.call(KUBE, name, tuple(remote for _, remote in listeners))
            for name, listeners in (("api-a", API), ("api-b", API), ("proxy-a", PROXY))
        ])
        self.assertEqual(self.context.wrap_socket.call_args_list, [
            mock.call((name, remote), server_hostname=dns)
            for name, listeners in (("api-a", API), ("api-b", API), ("proxy-a", PROXY))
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
        self.assertIn("PASS 17 Iori pod TLS listeners", self.log.getvalue())

    def test_rejects_different_leaf_on_second_api_pod(self):
        self.wrong_leaf_at = ("api-b", 9443)
        with self.assertRaisesRegex(FAILURE, r"api-b iori-api-private.*:9443: expected the issued tls-iori-api-server"):
            self.run_probe()
        self.assertNotIn("PASS 17", self.log.getvalue())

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
        self.assertNotIn("PASS 17", self.log.getvalue())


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
        self.assertEqual(output.call_args_list, [
            mock.call("kubectl", "config", "current-context"),
            mock.call(*KUBE, "get", "certificates.cert-manager.io,issuers.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "certificaterequests.cert-manager.io", "-A", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "configmap", "openbao-pki", "-n", "prt-openbao", "-o", "json", timeout=40),
            mock.call(*KUBE, "get", "pods", "-n", NAMESPACE, "-o", "json", timeout=40),
        ])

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
