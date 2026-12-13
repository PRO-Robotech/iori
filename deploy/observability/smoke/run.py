#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Render or qualify Iori observability on a newly owned Kind cluster."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

import yaml

sys.dont_write_bytecode = True

from fixture import BINDING_ANNOTATION, QUERY_DNS, READER_URI, SCOPES, render


NODE_IMAGE = "kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5"
ENVOY_CHART = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
OPERATOR_CHART = "d411a8557b0319c1392cf08cd74b45fe9bd539854e4c57674f1ed2d640cb2adb"
ENVOY_GATEWAY_IMAGE = "docker.io/envoyproxy/gateway:v1.10.1@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
OPERATOR_TAG = "v0.76.0@sha256:c0655485e33b4bcac00839f4842778fa807a9344d33729684a14f26e5a1e2755"
CANARY = "iori-observability-private-probe"


def run(*args, timeout=125, **kwargs):
    return subprocess.check_output(args, text=True, timeout=timeout, **kwargs).strip()


def verify_package(path, digest):
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != digest:
            raise ValueError(f"unexpected release package digest for {path.name}")


def poll(check, label, seconds=75):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError(f"timed out waiting for {label}")


def log_query(port, scope, expression):
    tenant = scope["logsTenant"]
    data = urllib.parse.urlencode({"query": expression, "limit": 50}).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}/select/logsql/query", data=data, headers={
        "AccountID": str(tenant["accountId"]), "ProjectID": str(tenant["projectId"]),
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        return [json.loads(line) for line in response if line.strip()]


def metric_query(port, metric, labels):
    query = metric + "{" + ",".join(f'{key}="{value}"' for key, value in labels.items()) + "}"
    params = urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/query?{params}", timeout=8) as response:
        return json.load(response)["data"]["result"]


def scope_labels(scope):
    return {label: scope[key] for label, key in (
        ("account_id", "accountId"), ("project_id", "projectId"),
        ("application_id", "applicationId"), ("environment_id", "environmentId"),
    )}


def port_forward(pids, command, resource, port):
    process = subprocess.Popen((*command, "port-forward", "--address", "127.0.0.1", resource, f":{port}"),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    pids.append(process)
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        if ready.select(20):
            line = process.stdout.readline()
            match = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) -> ", line)
            if match:
                return int(match.group(1))
            raise RuntimeError(f"port-forward failed for {resource}: {line}")
    raise RuntimeError(f"port-forward timed out for {resource}")


def verify_network(kube, namespace, include_query=False):
    check = """
import socket
import sys
targets = [("vlsingle-iori-observability", 9428), ("vmsingle-iori-observability", 8428)]
if len(sys.argv) > 1:
    targets.append(("iori-observability-query", 443))
for name, port in targets:
    host = socket.gethostbyname(name + ".iori-observability.svc")
    try:
        connection = socket.create_connection((host, port), timeout=2)
    except (TimeoutError, ConnectionRefusedError):
        continue
    connection.close()
    raise RuntimeError("client reached " + name)
"""
    run(*kube, "-n", namespace, "exec", "deploy/fixture", "--", "python3", "-c", check,
        *(["--include-query"] if include_query else []))


def verify_admission(kube, scope):
    client = f"system:serviceaccount:{scope['accountId']}:fixture"
    namespace = (*kube, "-n", scope["accountId"], f"--as={client}")
    if run(*namespace, "auth", "can-i", "patch", "httproutes") != "yes":
        raise RuntimeError("wrong fixture RBAC for admission probe")
    result = subprocess.run((*namespace, "patch", "httproute", scope["routeName"], "--type", "merge",
                             "--dry-run=server", "-p", json.dumps({"metadata": {"annotations": {
                                 BINDING_ANNOTATION: "0" * 64,
                             }}})), capture_output=True, text=True, timeout=20)
    if result.returncode == 0 or "reserved Iori observability binding requires the edge operator" not in result.stderr:
        raise RuntimeError(f"expected binding admission denial: {result.stderr}")


def reader_material(private, obs):
    for name, subject, extension in (
        ("query-server", QUERY_DNS, f"subjectAltName=DNS:{QUERY_DNS}"),
        ("reader-ca", "Iori smoke reader CA", "basicConstraints=critical,CA:TRUE"),
    ):
        run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", f"/CN={subject}", "-addext", extension, "-keyout", str(private / f"{name}.key"),
            "-out", str(private / f"{name}.crt"), stderr=subprocess.DEVNULL)
    for name, uri in (("reader", READER_URI), ("wrong-reader", READER_URI + "-wrong")):
        extensions = private / f"{name}.ext"
        extensions.write_text(f"subjectAltName=URI:{uri}\nextendedKeyUsage=clientAuth\n")
        run("openssl", "req", "-nodes", "-newkey", "rsa:2048", "-subj", f"/CN={name}",
            "-keyout", str(private / f"{name}.key"), "-out", str(private / f"{name}.csr"), stderr=subprocess.DEVNULL)
        run("openssl", "x509", "-req", "-days", "1", "-CA", str(private / "reader-ca.crt"),
            "-CAkey", str(private / "reader-ca.key"), "-CAcreateserial", "-extfile", str(extensions),
            "-in", str(private / f"{name}.csr"), "-out", str(private / f"{name}.crt"), stderr=subprocess.DEVNULL)
    run(*obs, "create", "secret", "tls", "query-server", "--key", str(private / "query-server.key"),
        "--cert", str(private / "query-server.crt"))
    run(*obs, "create", "secret", "generic", "reader-ca", f"--from-file=ca.crt={private / 'reader-ca.crt'}")


def verify_query_proxy(port, private):
    base = ("curl", "--silent", "--show-error", "--max-time", "8", "--cacert", str(private / "query-server.crt"),
            "--resolve", f"{QUERY_DNS}:{port}:127.0.0.1")
    url = f"https://{QUERY_DNS}:{port}"
    client = ("--cert", str(private / "reader.crt"), "--key", str(private / "reader.key"))
    wrong = ("--cert", str(private / "wrong-reader.crt"), "--key", str(private / "wrong-reader.key"))
    for identity in ((), wrong):
        result = subprocess.run((*base, *identity, "--data", "query=1", url + "/api/v1/query_range"),
                                capture_output=True, text=True, timeout=10)
        if result.returncode not in (35, 55, 56):
            raise RuntimeError(f"TLS must reject a missing or wrong reader identity: {result.returncode}")

    for method, path in (("GET", "/api/v1/query_range"), ("POST", "/api/v1/admin/tsdb/delete_series"),
                         ("POST", "/select/logsql/query")):
        status = run(*base, *client, "-X", method, "--write-out", "%{http_code}", "--output", "/dev/null", url + path)
        if status != "404":
            raise RuntimeError(f"query proxy unexpectedly exposes {method} {path}: {status}")

    status = run(*base, *client, "--data", "query=*",
                 "--header", "X-Iori-Account-Id: acc-not-enrolled",
                 "--header", f"X-Iori-Application-Id: {SCOPES['a']['applicationId']}",
                 "--write-out", "%{http_code}", "--output", "/dev/null", url + "/select/logsql/query")
    if status != "404":
        raise RuntimeError("query proxy accepted an unknown account/application pair")

    start = str(int(time.time()) - 100)
    end = str(int(time.time()))
    for scope in SCOPES.values():
        names = scope_labels(scope)
        account = scope["accountId"]
        expression = "iori_gateway_http_requests_total{" + ",".join(f'{k}="{v}"' for k, v in names.items()) + "}"
        metrics = json.loads(run(*base, *client, "--fail-with-body", "--data-urlencode", f"query={expression}",
                                 "--data-urlencode", f"start={start}", "--data-urlencode", f"end={end}",
                                 "--data-urlencode", "step=5", url + "/api/v1/query_range"))
        if not metrics["data"]["result"]:
            raise RuntimeError(f"mTLS metrics proxy returned no series for {account}")
        other = SCOPES["b" if account == SCOPES["a"]["accountId"] else "a"]["logsTenant"]
        raw = run(*base, *client, "--fail-with-body", "--header", f"X-Iori-Account-Id: {account}",
                  "--header", f"X-Iori-Application-Id: {scope['applicationId']}",
                  "--header", f"AccountID: {other['accountId']}", "--header", f"ProjectID: {other['projectId']}",
                  "--data-urlencode", 'query=source:="envoy_access"', url + "/select/logsql/query")
        rows = [json.loads(line) for line in raw.splitlines()]
        if not rows or any(any(row.get(key) != value for key, value in names.items()) for row in rows):
            raise RuntimeError(f"numerical tenant headers were not overwritten for {account}")
    print("PASS mTLS queries: both apps, foreign SAN and absent cert rejected, write paths and wrong methods closed")


def deploy_and_probe(kube, helm, args, output, private, pids):
    print("Install the pinned controllers and the binding admission policy", flush=True)
    run(*helm, "install", "victoria-metrics-operator", str(args.operator_package),
        "-n", "vm-operator", "--create-namespace", "--set-string", f"image.tag={OPERATOR_TAG}",
        "--wait", "--timeout", "120s", timeout=140)
    run(*helm, "install", "eg", str(args.envoy_package), "-n", "envoy-gateway-system",
        "--create-namespace", "--set-string", f"global.images.envoyGateway.image={ENVOY_GATEWAY_IMAGE}",
        "--wait", "--timeout", "120s", timeout=140)
    run(*kube, "create", "namespace", "iori-observability")
    obs = (*kube, "-n", "iori-observability")
    reader_material(private, obs)
    run(*kube, "apply", "--server-side", "-f", str(output / "bootstrap.yaml"))
    run(*kube, "apply", "--server-side", "-f", str(output / "fixtures.yaml"))
    for suffix, scope in SCOPES.items():
        cert = private / f"{suffix}.crt"
        key = private / f"{suffix}.key"
        hostname = f"{suffix}.iori.test"
        run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}", "-keyout", str(key), "-out", str(cert),
            stderr=subprocess.DEVNULL)
        run(*kube, "-n", scope["accountId"], "create", "secret", "tls", "fixture-tls", "--key", str(key), "--cert", str(cert))
        run(*kube, "apply", "--server-side", "-f", str(output / f"edge-{suffix}.yaml"))
        poll(lambda: admission_enabled(kube, scope), f"admission for {scope['accountId']}", seconds=30)
        run(*kube, "-n", scope["accountId"], "rollout", "status", "deploy/fixture", "--timeout=90s")
        run(*kube, "-n", scope["accountId"], "wait", f"gateway/{scope['gatewayName']}",
            "--for=condition=Programmed", "--timeout=90s")

    print("Verify the live backend and the collected records", flush=True)
    run(*kube, "apply", "--server-side", "-f", str(output / "observability.yaml"))
    run(*obs, "rollout", "status", "daemonset/iori-observability-vector", "--timeout=110s")
    run(*obs, "rollout", "status", "deploy/iori-observability-query", "--timeout=110s")
    for db in ("vlsingle", "vmsingle"):
        run(*obs, "rollout", "status", f"deploy/{db}-iori-observability", "--timeout=110s")
    log_port = port_forward(pids, obs, "svc/vlsingle-iori-observability", 9428)
    metric_port = port_forward(pids, obs, "svc/vmsingle-iori-observability", 8428)
    for suffix, scope in SCOPES.items():
        verify_network(kube, scope["accountId"], include_query=suffix == "b")
        verify_admission(kube, scope)
        proxy = (*kube, "-n", "envoy-gateway-system")
        selector = (f"gateway.envoyproxy.io/owning-gateway-name={scope['gatewayName']},"
                    f"gateway.envoyproxy.io/owning-gateway-namespace={scope['accountId']}")
        svc = run(*proxy, "get", "service", "-l", selector, "-o", "jsonpath={.items[0].metadata.name}")
        port = port_forward(pids, proxy, f"svc/{svc}", 443)
        for attempt in range(3):
            body = run("curl", "--silent", "--show-error", "--max-time", "10", "--cacert", str(private / f"{suffix}.crt"),
                       "--resolve", f"{suffix}.iori.test:{port}:127.0.0.1", "--header", f"X-Request-ID: {CANARY}",
                       "--header", f"Authorization: Bearer {CANARY}", "--header", f"Cookie: canary={CANARY}",
                       "--write-out", " %{http_code}", f"https://{suffix}.iori.test:{port}/?token={CANARY}")
            expected = f"{scope['accountId']} {200 if suffix == 'a' else 503}"
            if body != expected:
                raise RuntimeError(f"wrong fixture response for {scope['accountId']}: {body}")
            if attempt < 2:
                time.sleep(5)
        deployment = run(*proxy, "get", "deploy", "-l", selector, "-o", "jsonpath={.items[0].metadata.name}")
        stdout = run(*proxy, "logs", f"deploy/{deployment}", "-c", "envoy")
        if CANARY in stdout or "iori.gateway.access.v1" not in stdout:
            raise RuntimeError("unsafe or missing Envoy stdout")

    for suffix, scope in SCOPES.items():
        labels = scope_labels(scope)
        expected_status = 200 if suffix == "a" else 503
        rows = poll(lambda: log_query(log_port, scope, 'source:="envoy_access"'), f"logs for {scope['accountId']}")
        for row in rows:
            if not all(row.get(key) == value for key, value in labels.items()):
                raise RuntimeError("log row belongs to a different scope")
            if (CANARY in json.dumps(row) or row.get("method") != "GET" or
                    int(row["status"]) != expected_status or any(
                        forbidden in row for forbidden in ("request_id", "upstream_address", "uri", "headers")
                    )):
                raise RuntimeError("unexpected or unsafe access log row")
        other = SCOPES["b" if suffix == "a" else "a"]
        if log_query(log_port, scope, f'application_id:="{other["applicationId"]}"'):
            raise RuntimeError("wrong application is visible through this numerical tenant")
        labels["status_class"] = "2xx" if suffix == "a" else "5xx"
        samples = poll(lambda: metric_query(metric_port, "iori_gateway_http_requests_total", labels),
                       f"request counter for {scope['accountId']}")
        histogram = poll(lambda: metric_query(metric_port, "iori_gateway_http_request_duration_seconds_count", labels),
                         f"request histogram for {scope['accountId']}")
        if any(float(sample["value"][1]) < 1 for sample in samples + histogram):
            raise RuntimeError("expected positive metrics from the probed request")
        print(f"PASS {scope['accountId']}: {len(rows)} scoped logs, request counter and duration histogram")
    query_port = port_forward(pids, obs, "svc/iori-observability-query", 443)
    verify_query_proxy(query_port, private)


def admission_enabled(kube, scope):
    try:
        verify_admission(kube, scope)
        return True
    except RuntimeError:
        return False


def standalone(args, output):
    verify_package(args.operator_package, OPERATOR_CHART)
    verify_package(args.envoy_package, ENVOY_CHART)
    if not run("kind", "version").startswith("kind v0.32.0 "):
        raise RuntimeError("the smoke node is tested with Kind v0.32.0")
    if shutil.disk_usage("/dev/shm").free < 3 * 1024**3:
        raise RuntimeError("three GiB of available tmpfs are needed for the private Kind node")
    os.environ["DOCKER_HOST"] = "unix:///run/docker.sock"
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    if not run("docker", "image", "inspect", "--format={{.Id}}", NODE_IMAGE):
        raise RuntimeError("the pinned official Kind node image must be cached")
    cluster = "iori-observability-" + secrets.token_hex(6)
    if cluster in run("kind", "get", "clusters").splitlines():
        raise RuntimeError("the generated cluster name is already in use")
    os.environ["KIND_EXPERIMENTAL_DOCKER_NETWORK"] = cluster
    pids = []
    with tempfile.TemporaryDirectory(dir="/dev/shm", prefix="iori-observability-stand.") as directory:
        private = Path(directory)
        keyfile = private / "kubeconfig"
        os.environ["KUBECONFIG"] = str(keyfile)
        context = f"kind-{cluster}"
        kube = ("kubectl", "--kubeconfig", str(keyfile), "--context", context)
        helm = ("helm", "--kubeconfig", str(keyfile), "--kube-context", context)
        data = private / "node-data"
        data.mkdir()
        for subdir in ("containerd", "volumes"):
            (data / subdir).mkdir()
        mount = f"type=bind,source={data},target=/iori-smoke-data"
        helper = ("docker", "run", "--rm", "--network=none", "--memory=768m", "--cpus=1",
                  "--mount", mount, "--entrypoint=/bin/sh", NODE_IMAGE, "-ec")
        config = private / "kind.yaml"
        config.write_text(yaml.safe_dump({
            "apiVersion": "kind.x-k8s.io/v1alpha4", "kind": "Cluster",
            "networking": {"apiServerAddress": "127.0.0.1"},
            "nodes": [{"role": "control-plane", "extraMounts": [
                {"hostPath": str(data / src), "containerPath": dest}
                for src, dest in (("containerd", "/var/lib/containerd"), ("volumes", "/var/local-path-provisioner"))
            ]}],
            "kubeadmConfigPatches": [
                'kind: KubeletConfiguration\nevictionHard:\n  nodefs.available: 128Mi\n'
                '  nodefs.inodesFree: 5%\n  imagefs.available: 12%\n  memory.available: 256Mi',
            ],
        }))
        network_id = None
        attempted = False
        try:
            run(*helper, "cp -a /var/lib/containerd/. /iori-smoke-data/containerd/", timeout=120)
            network_id = run("docker", "network", "create", "--label", f"iori.observability.owner={cluster}", cluster)
            attempted = True
            print(f"Create disposable Kind cluster {cluster}", flush=True)
            run("kind", "create", "cluster", "--name", cluster, "--kubeconfig", str(keyfile),
                "--image", NODE_IMAGE, "--config", str(config), "--wait", "120s", timeout=155)
            deploy_and_probe(kube, helm, args, output, private, pids)
        finally:
            for process in pids:
                process.terminate()
                process.wait(timeout=10)
            if attempted:
                if keyfile.exists():
                    for name, extra in (("workloads", ("get", "pods,svc,pvc", "-A", "-o", "wide")),
                                        ("events", ("get", "events", "-A"))):
                        try:
                            (output / f"{name}.txt").write_text(run(*kube, *extra, timeout=15))
                        except subprocess.SubprocessError:
                            pass
                run("kind", "delete", "cluster", "--name", cluster, "--kubeconfig", str(keyfile), timeout=45)
                if run("docker", "ps", "-aq", "--filter", f"label=io.x-k8s.kind.cluster={cluster}"):
                    raise RuntimeError(f"unexpected retained Kind node for {cluster}")
            if network_id:
                run("docker", "network", "rm", network_id, timeout=20)
            run(*helper, "rm -rf -- /iori-smoke-data/containerd /iori-smoke-data/volumes", timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--envoy-chart", required=True, type=Path, help="Iori route chart")
    parser.add_argument("--output", required=True, type=Path, help="dedicated render and evidence directory")
    parser.add_argument("--run", action="store_true", help="create and remove a private Kind cluster")
    parser.add_argument("--operator-package", type=Path)
    parser.add_argument("--envoy-package", type=Path, help="pinned upstream Envoy Gateway chart archive")
    args = parser.parse_args()
    if args.run and not (args.operator_package and args.envoy_package):
        parser.error("--run requires both pinned controller packages")
    render(args.envoy_chart, args.output)
    if args.run:
        standalone(args, args.output)


if __name__ == "__main__":
    main()
