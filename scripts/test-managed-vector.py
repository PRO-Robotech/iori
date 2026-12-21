# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the distributable chart and exercise native Vector parsing locally."""

from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import runpy
from shutil import which
import subprocess
from threading import Thread
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(ROOT / "scripts/test-namespace-charts.py"))
RENDER = FIXTURE["NamespaceChartTests"]
NAME = "iori-observability-managed-vector"
IMAGE = "docker.io/timberio/vector:0.63.0-debian@sha256:66a72f7c2ba5e0a8a188cf8d5ea50eb7f9802b24150190fed33e577eb60bba54"
VECTOR = os.environ.get("VECTOR_BIN") or which("vector")
ROUTE = {
    "accountId": "account", "projectId": "project", "applicationId": "application", "environmentId": "env",
    "gatewayName": "gateway", "routeName": "route", "routeRevision": 1,
    "logsTenant": {"accountId": 1, "projectId": 1},
}
WORKLOAD = {
    **{key: ROUTE[key] for key in ("accountId", "projectId", "applicationId", "environmentId", "logsTenant")},
    "podNamespace": "account", "podName": "pod", "podUid": "bd2c1f26-7da3-43de-8bdf-6738eb76807a",
    "containerName": "workload", "source": "iori_app",
}
RECORD = {
    "schema": "iori.gateway.access.v2", "route_resource_count": "1", "route_kind": "HTTPRoute",
    "route_namespace": "account", "route_name": "route", "route_binding": "c" * 64,
    "request_start": "1797717460.123456789", "method": "GET", "status": 200, "duration_ms": "5", "bytes_received": 0, "bytes_sent": 128,
}
EVENT = {
    "message": json.dumps(RECORD),
    "fixture_time": "2026-12-19T21:57:45.123456789Z",
    "stream": "stdout",
    "kubernetes": {
        "pod_namespace": "prt-envoy",
        "pod_uid": "3bbdaf3f-ccc1-4c59-a193-c41221fafab0",
        "container_name": "envoy",
        "pod_labels": {
            "app.kubernetes.io/name": "envoy",
            "app.kubernetes.io/component": "proxy",
            "app.kubernetes.io/managed-by": "envoy-gateway",
            "gateway.envoyproxy.io/owning-gateway-namespace": "account",
            "gateway.envoyproxy.io/owning-gateway-name": "gateway",
            "private-label": "drop",
        },
    },
}


class ManagedVectorTests(unittest.TestCase):
    setUpClass = classmethod(RENDER.setUpClass.__func__)
    setUp = RENDER.setUp
    render = RENDER.render
    assert_trust_target_writer = RENDER.assert_trust_target_writer
    assert_rbac_binding = RENDER.assert_rbac_binding

    def managed_resources(self):
        return self.render("observability", values={"managedObservations": True})

    def test_cadvisor_collects_without_a_second_resource_reader_or_node_mount(self):
        docs = self.render("observability", values={"managedObservations": True, "kubeletWorkloadUsage": {"enabled": True}})
        pod = docs["DaemonSet", NAME]["spec"]["template"]["spec"]
        self.assertEqual([c["name"] for c in pod["containers"]], ["vector"])
        self.assertNotIn("cgroups", {v["name"] for v in pod["volumes"]})
        self.assertFalse(any(v.get("hostPath", {}).get("path", "").startswith("/sys") for v in pod["volumes"]))
        self.assertIn({"name": "registry", "mountPath": "/etc/iori-observations", "readOnly": True},
                      pod["containers"][0]["volumeMounts"])
        self.assertNotIn("initContainers", pod)

    def test_release_renders_one_scoped_vector(self):
        docs = self.managed_resources()
        daemonset, = [doc for (kind, _), doc in docs.items() if kind == "DaemonSet"]
        self.assertEqual(daemonset["metadata"]["name"], NAME)
        pod = daemonset["spec"]["template"]
        labels = pod["metadata"]["labels"]
        self.assertTrue(daemonset["spec"]["selector"]["matchLabels"].items() <= labels.items())
        for component in ("logs",):
            policy = docs["NetworkPolicy", f"iori-observability-{component}"]
            self.assertIn({"podSelector": {"matchLabels": {
                "app.kubernetes.io/instance": "iori-observability",
                "app.kubernetes.io/part-of": "iori-observability",
                "app.kubernetes.io/component": "collector",
            }}}, policy["spec"]["ingress"][0]["from"])
            peer = policy["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]
            self.assertTrue(peer.items() <= labels.items())

        spec = pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["serviceAccountName"], NAME)
        self.assertFalse(docs["ServiceAccount", NAME]["automountServiceAccountToken"])
        self.assertEqual(docs["ClusterRole", NAME]["rules"], [
            {"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["list", "watch"]},
        ])
        self.assertEqual(docs["ClusterRoleBinding", NAME]["subjects"], [
            {"kind": "ServiceAccount", "name": NAME, "namespace": "prt-observability"},
        ])
        self.assertEqual(docs["ClusterRoleBinding", NAME]["roleRef"]["name"], NAME)
        volumes = {value["name"]: value for value in spec["volumes"]}
        vector, = spec["containers"]
        self.assertEqual(vector["name"], "vector")
        self.assertEqual(vector["image"], IMAGE)
        self.assertEqual(vector["args"], ["--config", "/etc/iori/vector.yaml"])
        self.assertEqual(vector["env"][0]["valueFrom"]["fieldRef"]["fieldPath"], "spec.nodeName")
        mounts = {mount["name"]: mount for mount in vector["volumeMounts"]}
        self.assertEqual(set(mounts), {"vector-config", "pod-logs", "state", "vector-kube-api", "registry", "victoria-ca"})
        self.assertTrue(mounts["pod-logs"]["readOnly"])
        self.assertEqual(mounts["pod-logs"]["mountPath"], "/var/log/pods")
        self.assertEqual(volumes["pod-logs"]["hostPath"], {"path": "/var/log/pods", "type": "Directory"})
        self.assertEqual(mounts["vector-kube-api"]["mountPath"], "/var/run/secrets/kubernetes.io/serviceaccount")
        self.assertTrue(mounts["vector-kube-api"]["readOnly"])
        self.assertEqual(volumes["vector-kube-api"]["projected"]["sources"][0],
                         {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}})
        self.assertNotIn("cgroups", volumes)
        self.assertEqual(volumes["victoria-ca"]["configMap"]["name"], "trust-backend-servers")
        self.assertTrue(mounts["registry"]["readOnly"])
        self.assertEqual(volumes["registry"]["configMap"], {
            "name": "iori-observation-registry", "defaultMode": 0o444,
            "items": [{"key": "registry.json", "path": "registry.json"}],
        })
        self.assertNotIn("hostNetwork", spec)
        self.assertNotIn("ports", vector)

        config = yaml.safe_load(docs["ConfigMap", NAME]["data"]["vector.yaml"])
        source = config["sources"]["envoy_stdout"]
        self.assertEqual(source["extra_field_selector"], "metadata.namespace=prt-envoy")
        self.assertEqual(source["include_paths_glob_patterns"], ["/var/log/pods/prt-envoy_*/envoy/*.log*"])
        self.assertFalse(source["insert_namespace_fields"])
        self.assertEqual(set(config["sinks"]), {"workload_logs"})
        sink = config["sinks"]["workload_logs"]
        self.assertTrue(sink["uri"].split("?")[0].endswith(".prt-observability.svc:9428/insert/jsonline"))
        self.assertEqual(sink["request"]["headers"]["Content-Type"], "application/x-ndjson")
        self.assertEqual(sink["compression"], "gzip")
        self.assertLessEqual(sink["batch"]["max_events"], 128)
        self.assertLessEqual(sink["batch"]["max_bytes"], 256 * 1024)
        self.assertNotIn("127.0.0.1", yaml.safe_dump(config))
        self.assertEqual(set(source["extra_label_selector"].split(",")), {
            "app.kubernetes.io/name=envoy", "app.kubernetes.io/component=proxy",
            "app.kubernetes.io/managed-by=envoy-gateway"})

    def test_disabled_and_legacy_modes(self):
        docs = self.render("observability", values={"managedObservations": False})
        self.assertNotIn(("DaemonSet", NAME), docs)
        self.assertFalse(any(kind == "DaemonSet" for kind, _ in docs))
        docs = self.render("observability", values={"managedObservations": False, "routeBindings": [ROUTE]})
        self.assertIn(("DaemonSet", "iori-observability-vector"), docs)
        self.assertNotIn(("DaemonSet", NAME), docs)

    def test_managed_mode_rejects_legacy_bindings_and_other_namespaces(self):
        for field, value in (("routeBindings", [ROUTE]), ("workloadBindings", [WORKLOAD])):
            with self.subTest(field=field):
                self.render("observability", values={"managedObservations": True, field: value},
                            error="managedObservations cannot be combined with routeBindings or workloadBindings")
        self.render("observability", values={"managedObservations": True, "envoyNamespace": "wrong"},
                    error="managedObservations requires envoyNamespace prt-envoy")

    @unittest.skipUnless(VECTOR, "set VECTOR_BIN to the pinned Vector 0.63.0 executable")
    def test_vector_normalizes_request_time_and_drops_untrusted_fields(self):
        docs = self.managed_resources()
        work = Path(self.work.name)
        path = work / "managed-vector.yaml"
        path.write_text(docs["ConfigMap", NAME]["data"]["vector.yaml"])
        env = {**os.environ, "VECTOR_SELF_NODE_NAME": "fixture-node", "VECTOR_LOG": "error"}
        version = subprocess.run([VECTOR, "--version"], capture_output=True, text=True, check=True)
        self.assertTrue(version.stdout.startswith("vector 0.63.0 "), version.stdout)
        validate = subprocess.run([VECTOR, "validate", "--no-environment", str(path)], env=env,
                                  capture_output=True, text=True, timeout=10)
        self.assertEqual(validate.returncode, 0, validate.stdout + validate.stderr)

        config = yaml.safe_load(path.read_text())
        self.assertEqual(config["sources"]["envoy_stdout"]["glob_minimum_cooldown_ms"], 1000)
        received = Queue()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.put((self.path, self.headers["Content-Type"], self.headers["Content-Encoding"], body))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                config["data_dir"] = str(work)
                config.pop("enrichment_tables")
                config["sources"] = {"envoy_stdout": {"type": "stdin", "decoding": {"codec": "json"}}}
                config["transforms"] = {"managed_edge": config["transforms"]["managed_edge"]}
                config["sinks"] = {"edge_probe": {
                    "type": "http", "inputs": ["managed_edge"], "encoding": {"codec": "json"},
                    "framing": {"method": "newline_delimited"}, "healthcheck": {"enabled": False},
                    "batch": config["sinks"]["workload_logs"]["batch"],
                    "compression": "none", "request": {"headers": {"Content-Type": "application/x-ndjson"}},
                }}
                config["transforms"]["managed_edge"]["source"] = (
                    '.timestamp = parse_timestamp!(string!(.fixture_time), format: "%+")\n'
                    + config["transforms"]["managed_edge"]["source"]
                )
                config["sinks"]["edge_probe"]["uri"] = f"http://127.0.0.1:{server.server_port}/edge"
                path.write_text(yaml.safe_dump(config))
                fixtures = [EVENT] * 129
                for key, wrong in (("pod_namespace", "account"), ("container_name", "sidecar"), ("pod_uid", "bad")):
                    fixture = deepcopy(EVENT)
                    fixture["kubernetes"][key] = wrong
                    fixtures.append(fixture)
                for label in EVENT["kubernetes"]["pod_labels"]:
                    if label != "private-label":
                        fixture = deepcopy(EVENT)
                        fixture["kubernetes"]["pod_labels"][label] = ""
                        fixtures.append(fixture)
                fixtures.extend((
                    {**EVENT, "stream": "stderr"},
                    *({**EVENT, "message": json.dumps({**RECORD, key: value})} for key, value in [
                        ("request_start", "1999999999.000000000"), ("status", 99), ("status", 601),
                        ("method", "SECRET"), ("route_binding", "g" * 64), ("bytes_received", "9223372036854775808"),
                        ("duration_ms", "1e4"), ("bytes_sent", -1), ("route_namespace", "NOT-DNS")]),
                    {**EVENT, "message": json.dumps({**RECORD, "request_start": "1797717460.123"})},
                    {**EVENT, "message": json.dumps({**RECORD, "schema": "iori.gateway.access.v1"})},
                    {**EVENT, "message": json.dumps({k: v for k, v in RECORD.items() if k != "request_start"})},
                    {**EVENT, "message": EVENT["message"].replace('"status":', '"status": 500, "status":')},
                    {**EVENT, "message": EVENT["message"].replace('"status":', '"path":')},
                    {**EVENT, "message": EVENT["message"].replace('200', '2e2')},
                    {**EVENT, "message": json.dumps({**RECORD, "route_resource_count": 2})},
                ))
                result = subprocess.run([VECTOR, "--config", str(path)], env=env, capture_output=True,
                                        input="".join(json.dumps(f) + "\n" for f in fixtures), text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            finally:
                server.shutdown()
                thread.join()

        expected = {
            "timestamp": "2026-12-19T21:57:40.123456789Z", "instance": EVENT["kubernetes"]["pod_uid"],
            "gateway_namespace": "account", "gateway_name": "gateway", "source": "envoy_access",
            "route_namespace": "account", "route_name": "route", "route_binding": "c" * 64, "method": "GET",
            "message": "envoy gateway request", "duration_ms": 5, "bytes_received": 0, "bytes_sent": 128,
            "status": 200, "status_class": "2xx",
        }
        total = 0
        batches = 0
        while not received.empty():
            path, content_type, encoding, body = received.get_nowait()
            self.assertEqual((path, content_type, encoding), ("/edge", "application/x-ndjson", None))
            self.assertLessEqual(len(body), 256 * 1024)
            records = [json.loads(line) for line in body.splitlines()]
            self.assertLessEqual(len(records), 128)
            self.assertTrue(all(record == expected for record in records), records[:1])
            total += len(records)
            batches += 1
        self.assertEqual(total, 129)
        self.assertGreaterEqual(batches, 2)


del RENDER

if __name__ == "__main__":
    unittest.main()
