# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Render two deliberately distinct Iori accounts for the disposable stand."""

from pathlib import Path
import subprocess

import yaml


CHART = Path(__file__).resolve().parents[1]
FIXTURE_IMAGE = "docker.io/library/python:3.13-alpine@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"
QUERY_DNS = "iori-observability-query.iori-observability.svc"
READER_URI = "spiffe://iori.test/acc-smoke-a/fixture"
BINDING_ANNOTATION = "gateway.envoyproxy.io/iori-observability-binding"
SCOPES = {
    suffix: {
        "accountId": f"acc-smoke-{suffix}",
        "projectId": f"ipr-smoke-{suffix}",
        "applicationId": f"iap-smoke-{suffix}",
        "environmentId": f"ien-smoke-{suffix}",
        "gatewayName": f"edge-{suffix}",
        "routeName": "example",
        "routeRevision": 1,
        "logsTenant": {"accountId": n, "projectId": n + 1},
    }
    for suffix, n in (("a", 100), ("b", 200))
}
FIXTURE = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import os

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200 if self.path == "/ready" else int(os.environ["FIXTURE_STATUS"])
        payload = os.environ["POD_NAMESPACE"].encode("ascii")
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, path, *args):
        pass

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


def write(data, path):
    path.write_text(yaml.safe_dump_all(data, explicit_start=True, sort_keys=False))


def resource(api, kind, name, **body):
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name}} | body


def apps():
    result = [resource("gateway.networking.k8s.io/v1", "GatewayClass", "eg",
                       spec={"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"})]
    for suffix, scope in SCOPES.items():
        namespace = scope["accountId"]
        labels = {"app": "fixture", "app.kubernetes.io/name": "fixture"}
        result.append(resource("v1", "Namespace", namespace))
        namespaced = [
            resource("v1", "ServiceAccount", "fixture",
                     automountServiceAccountToken=False),
            resource("v1", "Service", "fixture",
                     spec={"selector": labels, "ports": [{"port": 8080}]}),
            resource("apps/v1", "Deployment", "fixture",
                     spec={"replicas": 1, "selector": {"matchLabels": labels},
                           "template": {"metadata": {"labels": labels}, "spec": {
                               "serviceAccountName": "fixture",
                               "containers": [{
                                   "name": "fixture", "image": FIXTURE_IMAGE,
                                   "command": ["python3", "-c", FIXTURE],
                                   "env": [{"name": "FIXTURE_STATUS", "value": "200" if suffix == "a" else "503"},
                                           {"name": "POD_NAMESPACE", "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}}}],
                                   "resources": {"requests": {"cpu": "25m", "memory": "32Mi"},
                                                 "limits": {"cpu": "100m", "memory": "64Mi"}},
                                   "readinessProbe": {"httpGet": {"path": "/ready", "port": 8080}},
                               }],
                           }}}),
            resource("rbac.authorization.k8s.io/v1", "Role", "fixture",
                     rules=[{"apiGroups": ["gateway.networking.k8s.io"], "resources": ["httproutes"], "verbs": ["patch"]}]),
            resource("rbac.authorization.k8s.io/v1", "RoleBinding", "fixture",
                     roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "fixture"},
                     subjects=[{"kind": "ServiceAccount", "name": "fixture", "namespace": namespace}]),
        ]
        for doc in namespaced:
            doc["metadata"]["namespace"] = namespace
        result.extend(namespaced)
    return result


def render(gateway_chart, output):
    output.mkdir(parents=True, exist_ok=True)
    observations = output / "observer-values.yaml"
    observations.write_text(yaml.safe_dump({
        "clusterId": "iori-smoke",
        "routeBindings": list(SCOPES.values()),
        "queryProxy": {
            "enabled": True,
            "clientNamespace": SCOPES["a"]["accountId"],
            "clientAppLabel": "fixture",
            "serverCertificateSecret": "query-server",
            "clientCASecret": "reader-ca",
            "clientIdentityURI": READER_URI,
        },
    }))
    write(apps(), output / "fixtures.yaml")
    for suffix, scope in SCOPES.items():
        hostname = f"{suffix}.iori.test"
        values = output / f"edge-{suffix}-values.yaml"
        values.write_text(yaml.safe_dump({"accountId": scope["accountId"], "gatewayClassName": "eg", "routes": [{
            "name": scope["routeName"], "applicationId": scope["applicationId"],
            "hostname": hostname, "publicCertificateSecret": "fixture-tls",
            "backend": {"serviceName": "fixture", "port": 8080, "mode": "http"},
        }]}))
        stock = subprocess.check_output([
            "helm", "template", scope["gatewayName"], str(gateway_chart), "-n", scope["accountId"],
            "--kube-version", "1.36.1", "-f", str(values),
        ], text=True)
        sealed = subprocess.check_output([str(CHART / "render-envoy.py"), "--values", str(observations)],
                                         input=stock, text=True)
        docs = list(yaml.safe_load_all(sealed))
        proxy = next(obj for obj in docs if obj["kind"] == "EnvoyProxy")
        proxy["spec"]["provider"] = {"type": "Kubernetes", "kubernetes": {
            "envoyService": {"type": "ClusterIP"},
            "envoyDeployment": {"container": {"resources": {
                "requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"},
            }}},
        }}
        write(docs, output / f"edge-{suffix}.yaml")
    for name, values in (("bootstrap", ["--set", "clusterId=iori-smoke"]), ("observability", ["-f", str(observations)])):
        rendered = subprocess.check_output(["helm", "template", "iori-observability", str(CHART),
                                            "--kube-version", "1.36.1", "-n", "iori-observability", *values], text=True)
        (output / f"{name}.yaml").write_text(rendered)
