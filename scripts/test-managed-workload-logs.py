# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise the installed Vector workload path using local synthetic records."""

from copy import deepcopy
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
FIXTURE = runpy.run_path(str(ROOT / "scripts/test-managed-vector.py"))
RENDER = FIXTURE["ManagedVectorTests"]
VECTOR = FIXTURE["VECTOR"]
VLOGS = os.environ.get("VICTORIALOGS_BIN")
NAME = FIXTURE["NAME"]
UIDS = [f"00000000-0000-4000-a000-{i:012d}" for i in range(1, 3)]
ACCOUNTS = [f"acc{i:017d}" for i in range(1, 3)]
NUMBERS = [(1, 8), (4294967295, 4294967295)]
JOB_ENVIRONMENT = "ien-00000000000000003"
JOB_POD = "application-job-0"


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
    doc = {"version": 1, "tenants": {}, "routes": {}, "revoked": {}, "workloads": {}, "database_logs": {}}
    for i, uid in enumerate(UIDS):
        account, project, app, env = ACCOUNTS[i], f"project-{i}", f"iap-{i:017d}", f"ien-{i:017d}"
        a = {"accountId": account, "projectId": project, "applicationId": app, "environmentId": env}
        doc["tenants"][account + "/" + app] = {
            "project_id": project, "account_number": NUMBERS[i][0], "project_number": NUMBERS[i][1]}
        doc["workloads"][uid] = {
            "cluster_id": "iori-kind", "address": a if i == 0 else {**a, "environmentId": JOB_ENVIRONMENT},
            "pod_name": "application-worker-0" if i == 0 else JOB_POD, "pod_uid": uid,
            "namespace_uid": f"00000000-0000-4000-a000-{i+3:012d}",
            ("deployment_uid" if i == 0 else "job_uid"): f"00000000-0000-4000-a000-{i+5:012d}",
            "created_at": now - 60_000, "observed_at": now - 1000}
        doc["routes"][str(i + 1) * 64] = {
            "cluster_id": "iori-kind", "account_id": account, "project_id": project, "application_id": app,
            "environment_id": env, "gateway_namespace": account, "gateway_name": "gateway",
            "route_namespace": account, "route_name": "route"}
        db_uid = f"00000000-0000-4000-b000-{i+1:012d}"
        cluster = f"iori-{i+1:024x}-pg"
        doc["database_logs"][db_uid] = {
            "cluster_id": "iori-kind", "pod_name": cluster + "-1", "pod_uid": db_uid, "address": a,
            "since": now - 30_000, "observed_through": now - 1000, "cnpg_cluster": cluster,
            "request_id": f"req-{i}", "cnpg_cluster_uid": f"00000000-0000-4000-8000-{i+7:012d}",
            "cnpg_database_uid": f"00000000-0000-4000-8000-{i+11:012d}"}
    return doc


def gateway(i, status, digest=None):
    raw = deepcopy(FIXTURE["EVENT"])
    raw["fixture_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    labels = raw["kubernetes"]["pod_labels"]
    labels["gateway.envoyproxy.io/owning-gateway-namespace"] = ACCOUNTS[i]
    raw["message"] = json.dumps({**FIXTURE["RECORD"], "route_binding": digest or str(i + 1) * 64,
                                 "request_start": f"{int(time.time())-4}.123456789",
                                 "route_namespace": ACCOUNTS[i], "status": status})
    return raw


def database(i, plan, code, **fields):
    uid, entry = list(plan["database_logs"].items())[i]
    pod = entry["pod_name"]
    payload = {"database_name": "application", "user_name": "iori_example_app", "backend_type": "client backend",
               "error_severity": "ERROR", "sql_state_code": code, "query": "SQL_MARKER", "message": "SECRET_MARKER",
               "detail": "postgres://test:synthetic@invalid/db", "audit": {"statement": "AUDIT_MARKER"}, **fields}
    return {
        "fixture_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time()-6)),
        "file": f"/var/log/pods/prt-cnpg_{pod}_{uid}/postgres/0.log", "stream": "stdout",
        "message": json.dumps({"logger": "postgres", "msg": "record", "logging_pod": pod, "record": payload}),
        "kubernetes": {"pod_namespace": "prt-cnpg", "container_name": "postgres", "pod_uid": uid, "pod_name": pod,
                       "pod_labels": {"cnpg.io/podRole": "instance", "cnpg.io/cluster": entry["cnpg_cluster"]}},
    }


def project(path, document):
    # Kubelet switches ..data to a fresh directory, keeping the outer symlink.
    target = path.parent / str(time.time_ns())
    target.mkdir()
    (target / path.name).write_text(json.dumps(document, separators=(",", ":")) + "\n")
    marker = path.parent / "..next"
    marker.symlink_to(target.name)
    marker.replace(path.parent / "..data")
    if not path.is_symlink():
        path.symlink_to("..data/" + path.name)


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
        self.assertEqual([c["name"] for c in daemon["spec"]["template"]["spec"]["containers"]], ["vector"])
        self.assertEqual(docs["ClusterRole", NAME]["rules"], [
            {"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["list", "watch"]},
        ])
        config = yaml.safe_load(docs["ConfigMap", NAME]["data"]["vector.yaml"])
        source = config["sources"]["workload_stdout"]
        self.assertEqual(source["type"], "kubernetes_logs")
        self.assertFalse(source["insert_namespace_fields"])
        self.assertEqual(source["extra_label_selector"], "iori.pro-robotech.io/environment-id")
        self.assertEqual(source["include_paths_glob_patterns"], ["/var/log/pods/acc?????????????????_*/app/*.log*"])
        self.assertEqual(source["pod_annotation_fields"], {"pod_annotations": "", "pod_labels": ""})
        registry = config["sources"]["registry_file"]
        self.assertEqual(registry["type"], "file")
        self.assertEqual(registry["include"], ["/etc/iori-observations/registry.json"])
        self.assertTrue(registry["ignore_checkpoints"])
        self.assertFalse(any(s["type"] == "http_client" for s in config["sources"].values()))
        self.assertLessEqual(config["enrichment_tables"]["early_workload_logs"]["max_byte_size"], 8 << 20)
        sink = config["sinks"]["workload_logs"]
        endpoint = urlsplit(sink["uri"])
        self.assertEqual((endpoint.hostname, endpoint.port, endpoint.path),
                         ("vlsingle-iori-observability.prt-observability.svc", 9428, "/insert/jsonline"))
        self.assertTrue(endpoint.query.endswith("_stream_fields=cluster_id,account_id,project_id,application_id,environment_id,source"))
        self.assertNotIn("dangerously_allow_unconfined_template_resolution", sink)
        api = yaml.safe_load((ROOT / "deploy/iori/files/kind/api.yaml").read_text())["runtime"]
        self.assertEqual(api["victoria"]["clusterId"], "iori-kind")
        self.assertEqual(endpoint.scheme, "https")
        self.assertEqual(sink["tls"], {"ca_file": "/etc/iori-victoria/ca.crt",
                                       "verify_certificate": True, "verify_hostname": True})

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
        projection = Path(self.work.name) / "registry.json"
        config["sources"] = {
            "registry_file": {**config["sources"]["registry_file"], "include": [str(projection)]},
            "events": {"type": "stdin", "decoding": {"codec": "json"}},
        }
        for key in ("managed_workload", "managed_edge", "managed_database"):
            transform = config["transforms"][key]
            transform["inputs"] = ["events"]
            transform["source"] = '.timestamp = parse_timestamp!(string!(.fixture_time), format: "%+")\n' + transform["source"]
        config["enrichment_tables"]["early_workload_logs"]["ttl"] = 4
        plan = snapshot()
        project(projection, {"version": 1, "tenants": {}, "routes": {}, "revoked": {}})
        polled, held, received = Queue(), Queue(), Queue()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/projected":
                    polled.put(body)
                    self.send_response(204)
                elif self.path == "/held":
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
        b = event(1, "界" * 1500, stream="stderr", pod=JOB_POD)
        b["kubernetes"]["pod_labels"]["iori.pro-robotech.io/environment-id"] = "ien-00000000000000001"
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                config["sinks"]["registry_probe"] = {"type": "http", "inputs": ["install_workload_bindings", "reject_registry"],
                                                    "uri": origin + "/projected", "batch": {"max_events": 1},
                                                    "encoding": {"codec": "json"}, "healthcheck": {"enabled": False}}
                endpoint = urlsplit(config["sinks"]["workload_logs"]["uri"])
                del config["sinks"]["workload_logs"]["tls"]  # Test interception is loopback-only.
                config["sinks"]["workload_logs"]["uri"] = f"{origin}{endpoint.path}?{endpoint.query}"
                config["sinks"]["held_probe"] = {"type": "http", "inputs": ["hold_workload_logs"], "uri": origin + "/held",
                                                 "encoding": {"codec": "json"}, "healthcheck": {"enabled": False}}
                path.write_text(yaml.safe_dump(config))
                trace = (Path(self.work.name) / "vector.log").open("w+")
                self.addCleanup(trace.close)
                vector = subprocess.Popen([VECTOR, "--config", str(path)], env=env, text=True,
                                          stdin=subprocess.PIPE, stdout=trace, stderr=trace)
                try:
                    self.assertIn(b'"current"', polled.get(timeout=6))

                    def send(*events):
                        vector.stdin.write("".join(json.dumps(item) + "\n" for item in events))
                        vector.stdin.flush()

                    send(early)
                    self.assertIn(b"early stderr before binding", held.get(timeout=4))
                    self.assertTrue(received.empty())
                    project(projection, plan)
                    self.assertIn(UIDS[0].encode(), polled.get(timeout=6))
                    invalid = [event(0, "operator secret", namespace="prt-iori"),
                               event(1, "UID belongs to other namespace", uid=UIDS[0]),
                               event(0, "Job UID belongs to other namespace", uid=UIDS[1], pod=JOB_POD),
                               event(1, "wrong Job Pod name"),
                               event(0, "wrong Pod name", pod="reused-name"),
                               event(0, "before scope", event_time="2001-01-01T01:00:00Z"),
                               event(0, "unknown Pod", uid="00000000-0000-4000-a000-000000000099")]
                    invalid.append({**event(0, "UID and file disagree"), "file": b["file"]})
                    no_image = event(0, "init image must not pass")
                    del no_image["kubernetes"]["container_image"]
                    invalid.extend([gateway(0, 403, "2" * 64), gateway(1, 200, "f" * 64),
                                    database(0, plan, "23505", user_name="operator"),
                                    database(1, plan, "23505", database_name="kaname"),
                                    database(1, plan, "XX000")])
                    send(a, b, gateway(0, 202), gateway(1, 503), database(0, plan, "22P02"),
                         database(1, plan, "23505"), *invalid, no_image)
                    deliveries = []
                    while sum(len(rows) for _, rows in deliveries) < 7:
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
                    for deployment_uid in (None, "00000000-0000-4000-a000-000000000008"):
                        ambiguous = deepcopy(plan)
                        ambiguous["workloads"][UIDS[1]]["deployment_uid"] = deployment_uid
                        project(projection, ambiguous)
                        entries = polled.get(timeout=6)
                        self.assertIn(b'"current"', entries)
                        self.assertNotIn(UIDS[1].encode(), entries)
                        send(event(1, "ambiguous binding must not reach VictoriaLogs", pod=JOB_POD))
                    removed = {**plan, "routes": {}, "workloads": {}, "database_logs": {}, "revoked": plan["routes"]}
                    project(projection, removed)
                    self.assertNotIn(UIDS[0].encode(), polled.get(timeout=6))
                    send(event(0, "removed from current snapshot"), gateway(0, 401), database(1, plan, "23505"))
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
                self.assertEqual(row["application_id"], f"iap-{i:017d}")
                environment = JOB_ENVIRONMENT if i == 1 and row["source"] == "iori_app" else f"ien-{i:017d}"
                self.assertEqual(row["environment_id"], environment)
                self.assertEqual(row["project_id"], f"project-{i}")
                self.assertNotIn("tenant_account", row)
                self.assertNotIn("tenant_project", row)
                self.assertNotIn("kubernetes", row)
                if row["source"] == "envoy_access":
                    self.assertEqual(row["status"], (202, 503)[i])
                    self.assertEqual(row["status_class"], ("2xx", "5xx")[i])
                    self.assertEqual(row["route_binding"], str(i+1) * 64)
                    self.assertTrue(row["timestamp"].endswith(".123456789Z"))
                    continue
                if row["source"] == "iori_database":
                    self.assertEqual(row["sqlstate"], ("22P02", "23505")[i])
                    self.assertEqual(row["database_id"], f"req-{i}")
                    self.assertEqual(row["message"], "PostgreSQL diagnostic")
                    self.assertNotRegex(json.dumps(row), "MARKER|postgres://|test:synthetic")
                    continue
                self.assertEqual(row["pod_uid"], UIDS[i])
                self.assertEqual(row["pod_name"], ("application-worker-0", JOB_POD)[i])
                self.assertEqual(row["source"], "iori_app")
                self.assertEqual(row["timestamp"], timestamps[row["message"]])
                messages[tenant].append(row["message"])
        for i, tenant in enumerate(NUMBERS):
            self.assertCountEqual([r["source"] for target, rows in deliveries if target == tenant for r in rows],
                                  ["iori_app"] * (2-i) + ["envoy_access", "iori_database"])
        self.assertCountEqual(messages[NUMBERS[0]], [a["message"], early["message"]])
        self.assertEqual(messages[NUMBERS[1]], [truncated])
        if victoria:
            for tenant in NUMBERS + [(0, 0)]:
                params = urlencode({"query": 'source:="iori_app" | fields _msg, account_id', "limit": "10"})
                status, body = exchange(victoria, "POST", "/select/logsql/query", params,
                                        {"Content-Type": "application/x-www-form-urlencoded", "AccountID": str(tenant[0]), "ProjectID": str(tenant[1])})
                self.assertEqual(status, 200, body)
                self.assertCountEqual([json.loads(line)["_msg"] for line in body.splitlines()], messages.get(tenant, []))
                params = urlencode({"query": 'source:in("iori_database","envoy_access") | fields account_id, source, sqlstate, status'})
                status, results = exchange(victoria, "POST", "/select/logsql/query", params, {
                    "Content-Type": "application/x-www-form-urlencoded", "AccountID": str(tenant[0]), "ProjectID": str(tenant[1])})
                self.assertEqual(status, 200, results)
                rows = [json.loads(line) for line in results.splitlines()]
                if tenant == (0, 0):
                    self.assertEqual(rows, [])
                    continue
                i = NUMBERS.index(tenant)
                self.assertEqual({r["account_id"] for r in rows}, {ACCOUNTS[i]})
                self.assertCountEqual([r["source"] for r in rows], ["envoy_access", "iori_database"])
                self.assertEqual(next(r["sqlstate"] for r in rows if r["source"] == "iori_database"), ("22P02", "23505")[i])
                self.assertEqual(next(r["status"] for r in rows if r["source"] == "envoy_access"), ("202", "503")[i])
            for tenant, env, expected in ((NUMBERS[0], JOB_ENVIRONMENT, []), (NUMBERS[1], JOB_ENVIRONMENT, [truncated]),
                                          (NUMBERS[1], "ien-00000000000000001", [])):
                params = urlencode({"query": f'source:="iori_app" environment_id:="{env}" | fields _msg'})
                status, body = exchange(victoria, "POST", "/select/logsql/query", params,
                                        {"Content-Type": "application/x-www-form-urlencoded", "AccountID": str(tenant[0]), "ProjectID": str(tenant[1])})
                self.assertEqual(status, 200, body)
                self.assertEqual([json.loads(line)["_msg"] for line in body.splitlines()], expected)


del RENDER

if __name__ == "__main__":
    unittest.main()
