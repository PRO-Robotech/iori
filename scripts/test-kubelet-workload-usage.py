# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Exercise the Helm Node scrape with the pinned vmagent over local TLS."""

from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
from threading import Thread
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import yaml


ROOT = Path(__file__).resolve().parents[1]
AGENT = os.environ.get("VMAGENT_BIN")
VICTORIA = os.environ.get("VICTORIAMETRICS_BIN")
QUERY_TEST = os.environ.get("IORI_WORKLOAD_QUERY_TEST_BIN")
SCRAPE = "iori-kubelet-workload-usage"
UID = "12345678-abcd-4234-abcd-123456789abc"
OTHER = "12345678-abcd-4234-abcd-123456789abd"
CGROUP = ("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/"
          f"kubelet-kubepods-burstable-pod{UID.replace('-', '_')}.slice")
SANDBOX = f"{CGROUP}/cri-containerd-{'a' * 64}.scope"
CORE_METRICS = ("cpu_usage_seconds_total", "memory_working_set_bytes", "start_time_seconds")
DISK_METRICS = ("fs_reads_bytes_total", "fs_writes_bytes_total")
NETWORK_COUNTERS = ("network_receive_bytes_total", "network_transmit_bytes_total")
NETWORK_START = "network_sandbox_start_time_seconds"
NAMES = (*CORE_METRICS, *DISK_METRICS, *NETWORK_COUNTERS, NETWORK_START)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_payload(self, payload, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def ca(name):
    key = ec.generate_private_key(ec.SECP256R1())
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .sign(key, hashes.SHA256()))
    return key, cert


@contextmanager
def tls_server(directory, name, address, port, parent, handler, ip_san=True):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name_dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    san = x509.IPAddress(ipaddress.ip_address(address)) if ip_san else x509.DNSName(name)
    cert = (x509.CertificateBuilder().subject_name(name_dn).issuer_name(parent[1].subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1)).add_extension(x509.SubjectAlternativeName([san]), False)
            .sign(parent[0], hashes.SHA256()))
    cert_file, key_file = directory / f"{name}.crt", directory / f"{name}.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    with ThreadingHTTPServer((address, port), handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=5)


def ephemeral_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def get(port, path, params):
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", path + "?" + urlencode(params))
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


def common_sample_times(rows):
    if not rows:
        return []
    return sorted(set.intersection(*(set(row["timestamps"]) for row in rows)))


class KubeletWorkloadUsageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chart_fixture = runpy.run_path(str(ROOT / "scripts/test-namespace-charts.py"))["NamespaceChartTests"]
        cls.addClassCleanup(cls.chart_fixture.doClassCleanups)
        cls.chart_fixture.setUpClass()

    def setUp(self):
        self.charts = self.chart_fixture()
        self.addCleanup(self.charts.doCleanups)
        self.charts.setUp()

    def kind_observability(self, error=None):
        name = "test-control-plane"
        node = {"kind": "Node", "apiVersion": "v1", "metadata": {
            "uid": UID, "name": name, "labels": {"node-role.kubernetes.io/control-plane": "",
                                                   "kubernetes.io/hostname": name}},
            "status": {"addresses": [{"type": "InternalIP", "address": "127.0.0.2"},
                                     {"type": "Hostname", "address": name}],
                       "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}}}}
        self.charts.server.documents["/api/v1/nodes"] = {
            "apiVersion": "v1", "kind": "NodeList", "metadata": {"resourceVersion": "3"},
            "items": [node, node] if error else [node]}
        return self.charts.render("observability", values={"kubeletWorkloadUsage": {
            "enabled": True, "kindNodeCertificate": True}}, error=error)

    def test_kind_reuses_only_the_public_node_file_without_csr_authority(self):
        docs = self.kind_observability()
        vm = docs["VMAgent", "iori-observability"]["spec"]
        self.assertEqual(vm["nodeSelector"], {"kubernetes.io/hostname": "test-control-plane"})
        self.assertEqual(vm["podMetadata"]["annotations"]["iori.pro-robotech.io/kubelet-node-uid"], UID)
        self.assertEqual([v for v in vm["volumes"] if "hostPath" in v], [
            {"name": "kubelet-serving-public", "hostPath": {"path": "/var/lib/kubelet/pki/kubelet.crt", "type": "File"}}])
        self.assertEqual([v for v in vm["volumeMounts"] if v["name"] == "kubelet-serving-public"], [
            {"name": "kubelet-serving-public", "mountPath": "/etc/iori/kubelet.crt", "readOnly": True}])
        scrape = docs["VMNodeScrape", SCRAPE]["spec"]
        self.assertEqual(scrape["tlsConfig"], {"serverName": "test-control-plane", "caFile": "/etc/iori/kubelet.crt"})
        self.assertEqual(scrape["relabelConfigs"][:2], [
            {"action": "keep", "sourceLabels": ["__meta_kubernetes_node_name"], "regex": "test-control-plane"},
            {"action": "keep", "sourceLabels": ["__meta_kubernetes_node_address_InternalIP"], "regex": r"127\.0\.0\.2"}])
        self.kind_observability(error="kindNodeCertificate requires one installed Kind node")
        self.assertNotIn("serverTLSBootstrap", (ROOT / "deploy/kind-mvp/prerequisites/kind-openbao.yaml").read_text())
        for domain in ("openbao", "observability"):
            for template in (ROOT / "deploy/platform" / domain / "templates").rglob("*"):
                if template.is_file():
                    self.assertNotRegex(template.read_text(), r"certificatesigningrequests|kubernetes\.io/kubelet-serving|nodes/proxy")

    @unittest.skipUnless(AGENT, "set VMAGENT_BIN to the pinned local binary")
    def test_real_kind_vmagent_checks_dns_and_issuer_before_sending_the_token(self):
        spec = self.kind_observability()["VMNodeScrape", SCRAPE]["spec"]
        work = Path(self.charts.work.name)
        authority = ca("kind-local")
        hostname = spec["tlsConfig"]["serverName"]
        hits = []
        token = work / "kind-token"
        token.write_text("local-kubelet-fixture")

        class Kubelet(QuietHandler):
            def do_GET(self):
                hits.append((self.server.server_address[0], self.path, self.headers.get("Authorization")))
                self.send_payload(b"test_value 2\n", "text/plain; version=0.0.4")

        with ExitStack() as stack:
            # Kubelet's public PEM contains its leaf followed by its local CA.
            public = work / "kubelet.crt"
            stack.enter_context(tls_server(work, hostname, "127.0.0.2", 10250, authority, Kubelet, ip_san=False))
            public.write_bytes((work / f"{hostname}.crt").read_bytes() + authority[1].public_bytes(serialization.Encoding.PEM))
            stack.enter_context(tls_server(work, "wrong-dns", "127.0.0.3", 10250, authority, Kubelet, ip_san=False))
            stack.enter_context(tls_server(work, hostname, "127.0.0.4", 10250, ca("foreign"), Kubelet, ip_san=False))
            job = {"job_name": "kind-kubelet", "scheme": spec["scheme"], "metrics_path": spec["path"],
                   "follow_redirects": spec["follow_redirects"], "scrape_interval": "1s", "scrape_timeout": "900ms",
                   "bearer_token_file": str(token), "tls_config": {"ca_file": str(public), "server_name": hostname},
                   "static_configs": [{"targets": [f"127.0.0.{i}:10250" for i in (2, 3, 4)]}]}
            config = work / "kind-scrape.yaml"
            config.write_text(yaml.safe_dump({"scrape_configs": [job]}))
            port = ephemeral_port()
            trace = work / "kind-vmagent.log"
            log = stack.enter_context(trace.open("wb"))
            agent = subprocess.Popen([AGENT, f"-httpListenAddr=127.0.0.1:{port}", f"-promscrape.config={config}",
                                      f"-remoteWrite.url=http://127.0.0.1:{ephemeral_port()}/api/v1/write",
                                      "-remoteWrite.tmpDataPath=queue", "-memory.allowedBytes=80MiB"],
                                     cwd=work, stdout=log, stderr=log, env={**os.environ, "GOMAXPROCS": "2"})
            stack.callback(stop, agent)
            states = {}
            for _ in range(50):
                try:
                    status, raw = get(port, "/api/v1/targets", {})
                    if status == 200:
                        active = json.loads(raw)["data"]["activeTargets"]
                        states = {t["labels"]["instance"]: t["health"] for t in active if t.get("lastScrape")}
                        if states == {"127.0.0.2:10250": "up", "127.0.0.3:10250": "down", "127.0.0.4:10250": "down"}:
                            break
                except OSError:
                    pass
                time.sleep(0.2)
            self.assertEqual(states, {"127.0.0.2:10250": "up", "127.0.0.3:10250": "down", "127.0.0.4:10250": "down"},
                             trace.read_text()[-1400:])
            self.assertEqual(set(hits), {("127.0.0.2", "/metrics/cadvisor", "Bearer local-kubelet-fixture")})

    def test_helm_enables_only_the_kubelet_metrics_boundary(self):
        default = self.charts.render("observability")
        self.assertNotIn(("VMNodeScrape", SCRAPE), default)
        docs = self.charts.render("observability", values={"kubeletWorkloadUsage": {"enabled": True}})
        role = "iori-observability-vmagent-kubelet"
        self.assertEqual(docs["ClusterRole", role]["rules"], [
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["list", "watch"]},
            {"apiGroups": [""], "resources": ["nodes/metrics"], "verbs": ["get"]},
        ])
        self.assertEqual(docs["ClusterRoleBinding", role]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-observability-vmagent", "namespace": "prt-observability"},
        ])
        node_scrape = docs["VMNodeScrape", SCRAPE]
        self.assertEqual(node_scrape["metadata"]["annotations"]["helm.sh/hook"], "post-install")
        config = docs["VMAgent", "iori-observability"]["spec"]
        self.assertEqual(config["nodeScrapeSelector"]["matchLabels"]["iori.pro-robotech.io/scrape"],
                         node_scrape["metadata"]["labels"]["iori.pro-robotech.io/scrape"])
        self.assertEqual(config["podScrapeSelector"], default["VMAgent", "iori-observability"]["spec"]["podScrapeSelector"])
        self.assertEqual(node_scrape["spec"]["tlsConfig"], {"caFile": "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"})
        self.assertEqual(node_scrape["spec"]["bearerTokenFile"], "/var/run/secrets/kubernetes.io/serviceaccount/token")
        self.assertEqual(node_scrape["spec"]["sampleLimit"], 4000)
        self.assertEqual(node_scrape["spec"]["max_scrape_size"], "16MiB")

    def test_helm_selects_the_cadvisor_reader_without_replacing_api_trust(self):
        values = self.charts.iori_inputs()

        def workload_config(rendered):
            config = rendered["ConfigMap", "iori-api-config"]["data"]["config.json"]
            return json.loads(config)["runtime"]["workloadUsage"]

        default = workload_config(self.charts.render("iori", values=values))
        self.assertNotIn("source", default)
        for source in ("cadvisor", "arbitrary"):
            with self.subTest(source=source):
                profile = values["kindApplication"] | {"workloadUsageSource": source}
                selected = values | {"kindApplication": profile}
                if source == "cadvisor":
                    self.assertEqual(workload_config(self.charts.render("iori", values=selected)), default | {"source": source})
                else:
                    self.charts.render("iori", values=selected, error="kindApplication.workloadUsageSource must be empty or cadvisor")

    @unittest.skipUnless(AGENT and VICTORIA, "set VMAGENT_BIN and VICTORIAMETRICS_BIN to the pinned local binaries")
    def test_real_vmagent_discovers_only_trusted_kubelet_and_exact_pod_cgroups(self):
        self.assertIn("tags-v1.158.0", subprocess.check_output([AGENT, "--version"], text=True))
        self.assertIn("tags-v1.158.0", subprocess.check_output([VICTORIA, "--version"], text=True))
        docs = self.charts.render("observability", values={"kubeletWorkloadUsage": {"enabled": True}})
        spec = docs["VMNodeScrape", SCRAPE]["spec"]
        work = Path(self.charts.work.name)
        authority = ca("fixture-kubernetes")
        roots, token = work / "ca.crt", work / "token"
        roots.write_bytes(authority[1].public_bytes(serialization.Encoding.PEM))
        token.write_text("local-kubelet-fixture")
        hits = []
        nodes = [
            {"metadata": {"name": name}, "status": {"addresses": [{"type": typ, "address": address}],
             "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}}}}
            for name, address, typ in [("verified", "127.0.0.2", "InternalIP"), ("foreign-ca", "127.0.0.3", "InternalIP"),
                                       ("dns-only", "127.0.0.4", "InternalIP"), ("external-only", "127.0.0.5", "ExternalIP")]
        ]
        node_list = json.dumps({"apiVersion": "v1", "kind": "NodeList", "metadata": {"resourceVersion": "3"}, "items": nodes}).encode()

        class Kubernetes(QuietHandler):
            def do_GET(self):
                request = urlsplit(self.path)
                if request.path != "/api/v1/nodes" or self.headers.get("Authorization") != "Bearer local-kubelet-fixture":
                    self.send_error(403)
                    return
                if parse_qs(request.query).get("watch") == ["true"]:
                    self.send_payload(b'{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"3"}}}\n', "application/json")
                    return
                self.send_payload(node_list, "application/json")

        class Kubelet(QuietHandler):
            def do_GET(self):
                hits.append((self.server.server_address[0], self.path, self.headers.get("Authorization") == "Bearer local-kubelet-fixture"))
                if self.path != "/metrics/cadvisor" or not hits[-1][2]:
                    self.send_error(403)
                    return
                count = len(hits)
                a = f'id="{CGROUP}",container="",pod_uid="{OTHER}",pod="fake-selector",namespace="spoof",image=""'
                b = f'id="{SANDBOX}",container="app"'
                infra = f'id="{SANDBOX}",container="POD"'
                foreign = CGROUP.replace("/kubelet.slice/", "/another.slice/", 1)
                data = (
                    f'container_cpu_usage_seconds_total{{cpu="total",{a},device="/dev/spoof",interface="eth0"}} {count / 8}\n'
                    f'container_memory_working_set_bytes{{{a}}} 8192\n'
                    f'container_start_time_seconds{{{a}}} 1797700000\n'
                    f'container_fs_reads_bytes_total{{{a},device="/dev/vda"}} {count * 16}\n'
                    f'container_fs_writes_bytes_total{{{a},device="/dev/vda"}} {count * 32}\n'
                    f'container_network_receive_bytes_total{{{infra},interface="eth0"}} {count * 64}\n'
                    f'container_network_transmit_bytes_total{{{infra},interface="eth0"}} {count * 128}\n'
                    f'container_start_time_seconds{{{infra}}} 1797700001\n'
                    f'container_cpu_usage_seconds_total{{cpu="cpu00",{a}}} 999\n'
                    f'container_memory_working_set_bytes{{{b}}} 999\n'
                    f'container_memory_working_set_bytes{{id="{foreign}",container=""}} 999\n'
                    'container_memory_working_set_bytes{id="/",container=""} 999\n'
                    f'container_fs_reads_bytes_total{{{b},device="/dev/vda"}} 999\n'
                    f'container_fs_writes_bytes_total{{{a},device=""}} 999\n'
                    f'container_fs_usage_bytes{{{a},device="/dev/vda"}} 999\n'
                    f'container_network_receive_bytes_total{{{b},interface="eth0"}} 999\n'
                    f'container_network_receive_bytes_total{{{a},interface="eth0"}} 999\n'
                    f'container_network_transmit_bytes_total{{{infra},interface="net1"}} 999\n'
                    'container_network_receive_bytes_total{id="/cri-containerd-deadbeef.scope",container="POD",interface="eth0"} 999\n'
                )
                self.send_payload(data.encode(), "text/plain; version=0.0.4")

        with ExitStack() as stack:
            api = stack.enter_context(tls_server(work, "kubernetes", "127.0.0.1", 0, authority, Kubernetes))
            stack.enter_context(tls_server(work, "verified", "127.0.0.2", 10250, authority, Kubelet))
            stack.enter_context(tls_server(work, "foreign-ca", "127.0.0.3", 10250, ca("foreign-ca"), Kubelet))
            stack.enter_context(tls_server(work, "dns-only", "127.0.0.4", 10250, authority, Kubelet, ip_san=False))
            tls = {"ca_file": str(roots)}
            camel = {"sourceLabels": "source_labels", "targetLabel": "target_label"}

            def relabel(rules):
                return [{camel.get(k, k): v for k, v in r.items()} for r in rules]

            job = {"job_name": SCRAPE, "scheme": spec["scheme"], "metrics_path": spec["path"],
                   "follow_redirects": spec["follow_redirects"], "honor_labels": spec["honorLabels"],
                   "honor_timestamps": spec["honorTimestamps"], "sample_limit": spec["sampleLimit"],
                   "max_scrape_size": spec["max_scrape_size"], "scrape_interval": "6s" if QUERY_TEST else "1s", "scrape_timeout": "900ms",
                   "tls_config": tls, "bearer_token_file": str(token),
                   "kubernetes_sd_configs": [{"role": "node", "api_server": f"https://127.0.0.1:{api}",
                                               "tls_config": tls, "bearer_token_file": str(token)}],
                   "relabel_configs": relabel(spec["relabelConfigs"]),
                   "metric_relabel_configs": relabel(spec["metricRelabelConfigs"])}
            config_file = work / "vmagent.yaml"
            config_file.write_text(yaml.safe_dump({"scrape_configs": [job]}))
            storage, agent = ephemeral_port(), ephemeral_port()

            def launch(name, *cmd):
                log_file = work / f"{name}.log"
                trace = stack.enter_context(log_file.open("wb"))
                proc = subprocess.Popen(cmd, cwd=work, stdout=trace, stderr=trace, env={**os.environ, "GOMAXPROCS": "2"})
                stack.callback(stop, proc)
                return proc, log_file

            vm, vm_log = launch("victoria", VICTORIA, f"-httpListenAddr=127.0.0.1:{storage}", "-storageDataPath=metrics",
                                "-storage.minFreeDiskSpaceBytes=50MB", "-memory.allowedBytes=160MiB", "-search.latencyOffset=0s")
            daemon, agent_log = launch("vmagent", AGENT, f"-httpListenAddr=127.0.0.1:{agent}", f"-promscrape.config={config_file}",
                                       f"-remoteWrite.url=http://127.0.0.1:{storage}/api/v1/write", "-remoteWrite.tmpDataPath=queue",
                                       "-memory.allowedBytes=80MiB", "-remoteWrite.flushInterval=1s")
            rows, up = [], {}
            for _ in range(80 if QUERY_TEST else 40):
                if vm.poll() is not None or daemon.poll() is not None:
                    break
                try:
                    status, data = get(storage, "/api/v1/export", {"match[]": '{__name__=~"iori_cadvisor_pod_.+"}'})
                    if status == 200:
                        rows = [json.loads(line) for line in data.splitlines()]
                    status, data = get(storage, "/api/v1/query", {"query": "up", "nocache": "1", "latency_offset": "1ms"})
                    if status == 200:
                        up = {entry["metric"]["node_name"]: int(entry["value"][1]) for entry in json.loads(data)["data"]["result"]}
                    if len(rows) == len(NAMES) and len(common_sample_times(rows)) >= 2 and len(up) == 3:
                        break
                except OSError:
                    pass
                time.sleep(0.5)
            self.assertEqual(up, {"verified": 1, "foreign-ca": 0, "dns-only": 0}, agent_log.read_text()[-4000:])
            self.assertEqual({row["metric"]["__name__"] for row in rows}, {"iori_cadvisor_pod_" + name for name in NAMES},
                             vm_log.read_text()[-2000:])
            self.assertEqual(len(rows), len(NAMES))
            self.assertGreaterEqual(len(common_sample_times(rows)), 2)
            first, last = common_sample_times(rows)[-2:]
            fixed = {"memory_working_set_bytes": 8192, "start_time_seconds": 1797700000, NETWORK_START: 1797700001}
            scales = {"cpu_usage_seconds_total": 0.125, DISK_METRICS[0]: 16, DISK_METRICS[1]: 32,
                      NETWORK_COUNTERS[0]: 64, NETWORK_COUNTERS[1]: 128}
            steps = set()
            for row in rows:
                metric = dict(row["metric"])
                name = metric.pop("__name__").removeprefix("iori_cadvisor_pod_")
                expected = {"cluster_id": "iori-kind", "node_name": "verified", "kubelet_endpoint": "127.0.0.2:10250",
                            "pod_uid": UID, "id": CGROUP}
                if name in DISK_METRICS:
                    expected["device"] = "/dev/vda"
                if name in NETWORK_COUNTERS or name == NETWORK_START:
                    expected["id"] = SANDBOX
                if name in NETWORK_COUNTERS:
                    expected["interface"] = "eth0"
                self.assertEqual(metric, expected)
                if name in fixed:
                    self.assertEqual(set(row["values"]), {fixed[name]})
                else:
                    scale = scales[name]
                    self.assertEqual(row["values"], sorted(set(row["values"])))
                    self.assertTrue(all(value % scale == 0 for value in row["values"]))
                    samples = dict(zip(row["timestamps"], row["values"], strict=True))
                    steps.add((samples[last] - samples[first]) / scale)
            self.assertEqual(len(steps), 1)
            self.assertGreater(steps.pop(), 0)
            self.assertTrue(hits and set(hits) == {("127.0.0.2", "/metrics/cadvisor", True)})
            if QUERY_TEST:
                subprocess.run([QUERY_TEST, "-test.run=^TestNativeCADvisorIOThroughQueryOwner$", "-test.v"], cwd=work,
                               env={**os.environ, "IORI_TEST_WORKLOAD_VICTORIA_LISTENER": f"127.0.0.1:{storage}",
                                    "IORI_TEST_WORKLOAD_SAMPLE_FROM": str(first), "IORI_TEST_WORKLOAD_SAMPLE_THROUGH": str(last)},
                               check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
