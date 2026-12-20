# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise the installed Vector workload path using local synthetic records."""

from gzip import decompress
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Empty, Queue
import runpy
import socket
import subprocess
from threading import Thread
import time
import unittest
from urllib.parse import urlencode, urlsplit

import yaml


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(ROOT / "scripts/test-managed-observation-collector.py"))
RENDER = FIXTURE["ManagedObservationCollectorTests"]
VECTOR = FIXTURE["VECTOR"]
VLOGS = os.environ.get("VICTORIALOGS_BIN")
NAME = FIXTURE["NAME"]
UIDS = [f"00000000-0000-4000-a000-{i:012d}" for i in range(1, 3)]
ACCOUNTS = [f"acc{i:017d}" for i in range(1, 3)]
NUMBERS = [(1, 8), (4294967295, 4294967295)]


def event(index, message, *, stream="stdout", event_time=None, pod="application-worker-0", uid=None, namespace=None):
    uid = uid or UIDS[index]
    ns = namespace or ACCOUNTS[index]
    return {
        "fixture_time": event_time or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2)),
        "kubernetes": {"pod_uid": uid, "pod_namespace": ns, "pod_name": pod, "container_name": "app",
                       "container_image": "test-image", "pod_labels": {"account_number": "900"}},
        "file": f"/var/log/pods/{ns}_{pod}_{uid}/app/0.log", "stream": stream,
        "message": message, "tenant_account": 900, "account_id": "spoofed",
    }


def snapshot():
    now = time.time_ns() // 1_000_000
    return {
        uid: {"cluster_id": "iori-kind", "pod_name": "application-worker-0", "account_id": ACCOUNTS[i],
              "project_id": f"project-{i}", "application_id": f"iap-{i:017d}", "environment_id": f"ien-{i:017d}",
              "created_at": now - 30_000, "expires_at": now + 60_000,
              "account_number": NUMBERS[i][0], "project_number": NUMBERS[i][1]}
        for i, uid in enumerate(UIDS)
    }


def exchange(port, method, path, body=None, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


class ManagedWorkloadLogsTests(unittest.TestCase):
    setUpClass = classmethod(RENDER.setUpClass.__func__)
    setUp = RENDER.setUp
    render = RENDER.render
    assert_trust_target_writer = RENDER.assert_trust_target_writer
    assert_rbac_binding = RENDER.assert_rbac_binding

    def test_workload_config_uses_existing_pod_network_and_api_peer(self):
        docs = self.render("observability", values={"managedObservations": True})
        daemon, = [doc for (kind, _), doc in docs.items() if kind == "DaemonSet"]
        self.assertEqual(daemon["metadata"]["name"], NAME)
        self.assertEqual(len(daemon["spec"]["template"]["spec"]["containers"]), 2)
        self.assertEqual(docs["ClusterRole", NAME]["rules"], [
            {"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["list", "watch"]},
        ])
        config = yaml.safe_load(docs["ConfigMap", NAME]["data"]["vector.yaml"])
        source = config["sources"]["workload_stdout"]
        self.assertEqual(source["type"], "kubernetes_logs")
        self.assertFalse(source["insert_namespace_fields"])
        self.assertEqual(source["include_paths_glob_patterns"], ["/var/log/pods/acc?????????????????_*/app/*.log*"])
        self.assertEqual(source["pod_annotation_fields"], {"pod_annotations": "", "pod_labels": ""})
        self.assertEqual(config["sources"]["workload_binding_feed"]["endpoint"], "http://127.0.0.1:8787/workload-bindings")
        self.assertLessEqual(config["enrichment_tables"]["early_workload_logs"]["max_byte_size"], 8 << 20)
        sink = config["sinks"]["workload_logs"]
        endpoint = urlsplit(sink["uri"])
        self.assertEqual((endpoint.hostname, endpoint.port, endpoint.path),
                         ("vlsingle-iori-observability.prt-observability.svc", 9428, "/insert/jsonline"))
        self.assertTrue(endpoint.query.endswith("_stream_fields=cluster_id,account_id,project_id,application_id,environment_id,source"))
        self.assertNotIn("dangerously_allow_unconfined_template_resolution", sink)
        api = yaml.safe_load((ROOT / "deploy/iori/files/kind/api.yaml").read_text())["runtime"]
        self.assertEqual(api["workloadLogs"], api["ingressLogs"])

    def start_victoria(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        log = (Path(self.work.name) / "victoria.log").open("w+")
        self.addCleanup(log.close)
        server = subprocess.Popen([VLOGS, f"-httpListenAddr=127.0.0.1:{port}",
                                   f"-storageDataPath={self.work.name}/victoria"], stdout=log, stderr=log)
        self.addCleanup(self.stop_process, server)
        for _ in range(50):
            try:
                if exchange(port, "GET", "/health")[0] == 200:
                    return port
            except OSError:
                pass
            if server.poll() is not None:
                break
            time.sleep(0.1)
        log.seek(0)
        self.fail(log.read())

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    @unittest.skipUnless(VECTOR, "set VECTOR_BIN to the pinned Vector 0.63.0 executable")
    def test_vector_replays_early_logs_and_partitions_adjacent_tenants(self):
        docs = self.render("observability", values={"managedObservations": True})
        path = Path(self.work.name) / "vector-workload.yaml"
        path.write_text(docs["ConfigMap", NAME]["data"]["vector.yaml"])
        env = {**os.environ, "VECTOR_SELF_NODE_NAME": "fixture-node", "VECTOR_LOG": os.environ.get("VECTOR_LOG", "error")}
        self.assertTrue(subprocess.check_output([VECTOR, "--version"], text=True).startswith("vector 0.63.0 "))
        validation = subprocess.run([VECTOR, "validate", "--no-environment", str(path)], env=env,
                                    capture_output=True, timeout=10, text=True)
        self.assertEqual(validation.returncode, 0, validation.stdout + validation.stderr)
        victoria = self.start_victoria() if VLOGS else None
        config = yaml.safe_load(path.read_text())
        config["data_dir"] = self.work.name
        del config["sources"]["envoy_stdout"], config["transforms"]["managed_edge"], config["sinks"]["managed_collector"]
        config["sources"]["workload_stdout"] = {"type": "stdin", "decoding": {"codec": "json"}}
        config["sources"]["workload_binding_feed"]["scrape_interval_secs"] = 1
        config["transforms"]["managed_workload"]["source"] = (
            '.timestamp = parse_timestamp!(string!(.fixture_time), format: "%+")\n' + config["transforms"]["managed_workload"]["source"]
        )
        config["enrichment_tables"]["early_workload_logs"]["ttl"] = 4
        latest, plan = {}, snapshot()
        polled, held, received = Queue(), Queue(), Queue()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/workload-bindings":
                    self.send_error(404)
                    return
                current = latest
                data = json.dumps({"snapshot": current}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)
                polled.put(current)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/held":
                    held.put(body)
                    self.send_response(204)
                else:
                    headers = {name: self.headers[name] for name in ("AccountID", "ProjectID", "Content-Type", "Content-Encoding")}
                    status = exchange(victoria, "POST", self.path, body, headers)[0] if victoria else 204
                    received.put((self.path, headers, body, status))
                    self.send_response(status)
                self.end_headers()

            def log_message(self, *args):
                pass

        early = event(0, "early stderr before binding", stream="stderr")
        a = event(0, '{"account_number":4294967295,"source":"envoy_access","query":"must stay opaque"}')
        b = event(1, "界" * 1500, stream="stderr")
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                config["sources"]["workload_binding_feed"]["endpoint"] = origin + "/workload-bindings"
                endpoint = urlsplit(config["sinks"]["workload_logs"]["uri"])
                config["sinks"]["workload_logs"]["uri"] = f"{origin}{endpoint.path}?{endpoint.query}"
                config["sinks"]["held_probe"] = {"type": "http", "inputs": ["hold_workload_logs"], "uri": origin + "/held",
                                                 "encoding": {"codec": "json"}, "healthcheck": {"enabled": False}}
                path.write_text(yaml.safe_dump(config))
                trace = (Path(self.work.name) / "vector.log").open("w+")
                self.addCleanup(trace.close)
                vector = subprocess.Popen([VECTOR, "--config", str(path)], env=env, text=True,
                                          stdin=subprocess.PIPE, stdout=trace, stderr=trace)
                try:
                    self.assertEqual(polled.get(timeout=6), {})

                    def send(*events):
                        vector.stdin.write("".join(json.dumps(item) + "\n" for item in events))
                        vector.stdin.flush()

                    send(early)
                    self.assertIn(b"early stderr before binding", held.get(timeout=4))
                    self.assertTrue(received.empty())
                    latest = plan
                    while not polled.get(timeout=5):
                        pass
                    invalid = [event(0, "operator secret", namespace="prt-iori"),
                               event(1, "UID belongs to other namespace", uid=UIDS[0]),
                               event(0, "wrong Pod name", pod="reused-name"),
                               event(0, "before scope", event_time="2001-01-01T01:00:00Z"),
                               event(0, "unknown Pod", uid="00000000-0000-4000-a000-000000000099")]
                    invalid.append({**event(0, "UID and file disagree"), "file": b["file"]})
                    no_image = event(0, "init image must not pass")
                    del no_image["kubernetes"]["container_image"]
                    send(a, b, *invalid, no_image)
                    deliveries = []
                    while sum(len(rows) for _, rows in deliveries) < 3:
                        try:
                            sent_path, headers, body, status = received.get(timeout=10)
                        except Empty:
                            trace.seek(0)
                            self.fail(f"workload delivery timed out after {len(deliveries)} batches\n{trace.read()[-5000:]}")
                        self.assertEqual(sent_path, endpoint.path + "?" + endpoint.query)
                        self.assertIn(status, (200, 204), headers)
                        self.assertEqual(headers["Content-Type"], "application/x-ndjson")
                        self.assertEqual(headers["Content-Encoding"], "gzip")
                        rows = [json.loads(line) for line in decompress(body).splitlines()]
                        deliveries.append(((int(headers["AccountID"]), int(headers["ProjectID"])), rows))
                    latest = {}
                    for _ in range(2):
                        while polled.get(timeout=5):
                            pass
                    send(event(0, "removed from current snapshot"))
                    time.sleep(5)
                    self.assertTrue(received.empty(), "a rejected record reached VictoriaLogs")
                finally:
                    self.stop_process(vector)
                    vector.stdin.close()
                    trace.seek(0)
                    if vector.returncode != 0:
                        print(trace.read())
            finally:
                server.shutdown()
                thread.join()

        truncated = "界" * 1364 + "…"
        timestamps = {record["message"]: record["fixture_time"] for record in (a, early)}
        timestamps[truncated] = b["fixture_time"]
        messages = {tenant: [] for tenant in NUMBERS}
        for tenant, rows in deliveries:
            for row in rows:
                i = NUMBERS.index(tenant)
                self.assertEqual(row["account_id"], ACCOUNTS[i])
                self.assertEqual(row["pod_uid"], UIDS[i])
                self.assertEqual(row["source"], "iori_app")
                self.assertEqual(row["timestamp"], timestamps[row["message"]])
                self.assertNotIn("tenant_account", row)
                self.assertNotIn("tenant_project", row)
                self.assertNotIn("kubernetes", row)
                messages[tenant].append(row["message"])
        self.assertCountEqual(messages[NUMBERS[0]], [a["message"], early["message"]])
        self.assertEqual(messages[NUMBERS[1]], [truncated])
        if victoria:
            for tenant in NUMBERS + [(0, 0)]:
                params = urlencode({"query": 'source:="iori_app" | fields _msg, account_id', "limit": "10"})
                status, body = exchange(victoria, "POST", "/select/logsql/query", params,
                                        {"Content-Type": "application/x-www-form-urlencoded", "AccountID": str(tenant[0]), "ProjectID": str(tenant[1])})
                self.assertEqual(status, 200, body)
                self.assertCountEqual([json.loads(line)["_msg"] for line in body.splitlines()], messages.get(tenant, []))


del RENDER

if __name__ == "__main__":
    unittest.main()
