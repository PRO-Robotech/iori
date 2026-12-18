#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the packaged service hooks or run the selected hooks on an installed Kind release."""

import argparse
from base64 import b64encode
from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

import yaml

REPO = Path(__file__).resolve().parents[3]
CHECKS = {
    "openbao": {"iori-openbao-https-health": "https-health.yaml"},
    "zot": {"iori-zot-anonymous-authentication": "authenticated-registry.yaml",
            "iori-zot-carrier-read": "authenticated-registry.yaml"},
}
VENDOR = {"openbao": {"openbao-server-test"}, "zot": {"zot-test-connection", "zot-test-connection-fails"}}
AUDIENCE = "https://zot.prt-zot.svc.cluster.local:5000/acceptance"

sys.path.insert(0, str(REPO / "deploy/iori/tests"))
sys.path.insert(0, str(REPO / "scripts"))
import proxy as fixture  # noqa: E402
import release_namespace_charts as charts  # noqa: E402


def test_hook_state(status, release):
    if (status["name"] != release or status["namespace"] != "prt-" + release
            or status["info"]["status"] != "deployed"):
        raise ValueError(f"expected a deployed {release} release in prt-{release}")
    hooks = {}
    for hook in status.get("hooks", []):
        if "test" in hook["events"]:
            name = hook["name"]
            if name in hooks:
                raise ValueError(f"duplicate Helm test {name}")
            hooks[name] = hook
    for name, template in CHECKS[release].items():
        hook = hooks.get(name, {})
        if hook.get("path") != f"iori-{release}/templates/tests/{template}" or hook.get("kind") != "Pod":
            raise ValueError(f"missing parent Helm test {name} in prt-{release}")
    return {name: hook.get("last_run") or {} for name, hook in hooks.items()}


def verify_test_run(release, before, after):
    previous = test_hook_state(before, release)
    observed = test_hook_state(after, release)
    if (before["version"] != after["version"] or before["info"].get("last_deployed") != after["info"].get("last_deployed")
            or previous.keys() != observed.keys()):
        raise ValueError(f"the {release} release changed during acceptance")
    changed = {name for name in observed if observed[name] != previous[name]}
    if changed != CHECKS[release].keys():
        raise ValueError(f"Helm did not run exactly the selected {release} tests")
    for name in changed:
        last_run = observed[name]
        if (last_run.get("phase") != "Succeeded" or not last_run.get("started_at") or not last_run.get("completed_at")
                or last_run["started_at"] == previous[name].get("started_at")):
            raise ValueError(f"missing fresh successful Helm result for {name}")


def run_acceptance(kubeconfig, context):
    kubernetes = ["--kubeconfig", kubeconfig, "--kube-context", context]
    for release, checks in CHECKS.items():
        target = [release, "--namespace", "prt-" + release, *kubernetes]
        status = ["helm", "status", *target, "--output", "json"]
        before = json.loads(subprocess.run(status, capture_output=True, check=True).stdout)
        test_hook_state(before, release)
        for name in checks:
            subprocess.run(["helm", "test", *target, "--filter", f"name={name}"], capture_output=True, check=True)
        after = json.loads(subprocess.run(status, capture_output=True, check=True).stdout)
        verify_test_run(release, before, after)
        for name in checks:
            print(f"prt-{release}/{release} {name} Succeeded")


def configmap(name, data):
    return {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
            "metadata": {"name": name, "namespace": "prt-openbao", "uid": fixture.UID, "resourceVersion": "1",
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": "openbao", "meta.helm.sh/release-namespace": "prt-openbao"}}}


def pem(label):
    return f"-----BEGIN CERTIFICATE-----\n{b64encode(label.encode()).decode()}\n-----END CERTIFICATE-----\n"


class ServiceHooksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        docs = cls.server.documents
        docs.pop("/api/v1/namespaces/prt-zot/configmaps/zot-ca", None)
        for group, members in {
            "apps/v1": [("daemonsets", "DaemonSet", True)],
            "batch/v1": [("jobs", "Job", True)],
            "discovery.k8s.io/v1": [("endpointslices", "EndpointSlice", True)],
            "gateway.networking.k8s.io/v1": [("gatewayclasses", "GatewayClass", False)],
            "apiextensions.k8s.io/v1": [("customresourcedefinitions", "CustomResourceDefinition", False)],
        }.items():
            path = f"/apis/{group}"
            if path in docs:
                docs[path]["resources"].extend(fixture.discovery(group, members)["resources"])
            else:
                name, version = group.split("/")
                version_doc = {"groupVersion": group, "version": version}
                docs["/apis"]["groups"].append({"name": name, "versions": [version_doc], "preferredVersion": version_doc})
                docs[path] = fixture.discovery(group, members)
        docs["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.1",
                     "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        slice_path = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
        endpoint = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
                    "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
                    "endpoints": [{"addresses": ["172.18.0.2"], "conditions": {"ready": True}}],
                    "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]}
        docs[slice_path + "/kubernetes"] = endpoint
        docs[slice_path] = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList", "items": [endpoint]}
        docs["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"name": "cert-manager", "namespace": "prt-cert-manager", "uid": fixture.UID},
        }
        docs["/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy"] = {
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
            "metadata": {"name": "envoy", "uid": fixture.UID, "generation": 2},
            "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"},
            "status": {"conditions": [{"type": "Accepted", "status": "True", "observedGeneration": 2}]},
        }
        inventory = REPO / charts.VENDOR / "bao-certificates/files/inventory.yaml"
        authorities = {entry["authority"] for profile in yaml.safe_load(inventory.read_text()).values()
                       for entry in profile["certificates"].values()}
        keys = {"root.crt", "operator-client.ca.crt"} | {f"{authority}.ca.crt" for authority in authorities}
        keys |= {f"{authority}.anchor.crt" for authority in authorities if authority.endswith("-postgres")}
        pki = {key: pem(key) for key in keys}
        public = "/api/v1/namespaces/prt-openbao/configmaps/"
        docs[public + "openbao-pki"] = configmap("openbao-pki", pki)
        docs[public + "openbao-ca"] = configmap("openbao-ca", {"ca.crt": pki["openbao-server.ca.crt"]})

        cls.rendered = {}
        cls.digest = "sha256:" + "b" * 64
        source_ca = Path(cls.work.name) / "source-ca.crt"
        source_ca.write_text(pem("source"))
        overrides = {
            "openbao": ["--set-string", f"openbao.ioriAdapterImage={fixture.IMAGE}",
                        "--set-string", f"runtime.image={fixture.IMAGE}", "--set-string", f"runtime.controllerImage={fixture.IMAGE}"],
            "zot": ["--set-string", f"source.image=source.test:5443/iori/iori-launch-init@{cls.digest}",
                    "--set-string", "source.ip=172.18.0.10", "--set-file", f"source.caPEM={source_ca}",
                    "--set-string", f"toolingImage={fixture.IMAGE}"],
        }
        for item in charts.installations(REPO):
            if item.release not in CHECKS:
                continue
            data = charts.package(REPO, item)
            with tarfile.open(fileobj=BytesIO(data)) as archive:
                for vendor in item.dependencies:
                    if archive.extractfile(f"{item.chart}/charts/{vendor}").read() != (REPO / charts.VENDOR / vendor).read_bytes():
                        raise AssertionError(f"the packaged {vendor} dependency changed")
            chart = Path(cls.work.name) / item.archive
            chart.write_bytes(data)
            result = subprocess.run(["helm", "template", item.release, str(chart), "--namespace", item.namespace,
                                     "--dry-run=server", "--disable-openapi-validation", "--kubeconfig", str(cls.kubeconfig),
                                     "--set-string", f"adapterImage={fixture.IMAGE}", *overrides[item.release]],
                                    env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
                                    text=True, capture_output=True, timeout=30, check=False)
            if result.returncode:
                raise RuntimeError(result.stderr)
            cls.rendered[item.release] = [resource for resource in yaml.safe_load_all(result.stdout) if resource]

    def test_pins_test_hooks_and_limits_inputs_and_network(self):
        expected_args = {"iori-openbao-https-health": ["openbao"], "iori-zot-anonymous-authentication": ["zot-anonymous"],
                         "iori-zot-carrier-read": ["zot-reader", self.digest]}
        for release, docs in self.rendered.items():
            namespace = "prt-" + release
            hooks = {doc["metadata"]["name"]: doc for doc in docs
                     if doc["metadata"].get("annotations", {}).get("helm.sh/hook") == "test"}
            self.assertEqual(hooks.keys(), CHECKS[release].keys() | VENDOR[release])
            for name in CHECKS[release]:
                with self.subTest(name=name):
                    doc = hooks[name]
                    pod, labels = doc["spec"], doc["metadata"]["labels"]
                    (container,) = pod["containers"]
                    self.assertEqual(doc["kind"], "Pod")
                    self.assertEqual(doc["metadata"]["namespace"], namespace)
                    self.assertIs(pod["automountServiceAccountToken"], False)
                    self.assertFalse(set(pod) & {"hostNetwork", "hostPID", "initContainers"})
                    self.assertEqual(container["args"], ["kind-service-check", *expected_args[name]])
                    self.assertEqual(container["image"], fixture.IMAGE)
                    self.assertFalse(set(container) & {"env", "envFrom", "command"})
                    self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                                   "capabilities": {"drop": ["ALL"]}})
                    reader = name == "iori-zot-carrier-read"
                    trust, key = ("openbao-pki", "root.crt") if release == "openbao" else ("zot-ca", "ca.crt")
                    volumes = [{"name": "ca", "configMap": {"name": trust, "items": [{"key": key, "path": "ca.crt"}]}}]
                    if reader:
                        volumes.append({"name": "identity", "projected": {"defaultMode": 0o440, "sources": [{"serviceAccountToken": {
                            "audience": AUDIENCE, "expirationSeconds": 600, "path": "token"}}]}})
                    self.assertEqual(pod["volumes"], volumes)
                    self.assertEqual(pod.get("serviceAccountName"), "zot-acceptance" if reader else None)
                    self.assertEqual(container["volumeMounts"], [
                        {"name": volume["name"], "mountPath": "/trust" if volume["name"] == "ca" else "/identity", "readOnly": True}
                        for volume in volumes
                    ])
                    policies = [resource["spec"] for resource in docs if resource["kind"] == "NetworkPolicy"
                                and resource["spec"]["podSelector"].get("matchLabels") == labels]
                    self.assertEqual(len(policies), 1)
                    self.assertEqual(policies[0]["ingress"], [])
                    server = {"app.kubernetes.io/name": release, "app.kubernetes.io/instance": release}
                    port = 5000
                    if release == "openbao":
                        server["component"], port = "server", 8200
                        ingress = next(resource["spec"]["ingress"] for resource in docs
                                       if resource["kind"] == "NetworkPolicy" and resource["metadata"]["name"] == "openbao-iori-ingress")
                        self.assertEqual([rule["ports"] for rule in ingress for client in rule.get("from", [])
                                          if client.keys() == {"podSelector"} and client["podSelector"]["matchLabels"].items() <= labels.items()],
                                         [[{"protocol": "TCP", "port": port}]])
                    self.assertEqual(policies[0]["egress"], [
                        {"to": [{"podSelector": {"matchLabels": server}}], "ports": [{"protocol": "TCP", "port": port}]},
                        {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                 "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                         "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                    ])
                    for service in (resource for resource in docs if resource["kind"] == "Service"):
                        selector = service["spec"].get("selector")
                        if selector:
                            self.assertFalse(selector.items() <= labels.items())

    def test_noop_stale_or_vendor_runs_cannot_pass_acceptance(self):
        release = "zot"
        hooks = [{"name": name, "path": f"iori-zot/templates/tests/{template}", "kind": "Pod", "events": ["test"]}
                 for name, template in CHECKS[release].items()]
        hooks.append({"name": "zot-test-connection", "events": ["test"]})
        before = {"name": release, "namespace": "prt-zot", "info": {"status": "deployed"}, "version": 1, "hooks": hooks}
        after = deepcopy(before)
        success = {"phase": "Succeeded", "started_at": "2026-12-18T18:00:00Z", "completed_at": "2026-12-18T18:00:01Z"}
        for hook in after["hooks"][:2]:
            hook["last_run"] = success.copy()
        verify_test_run(release, before, after)
        with self.assertRaisesRegex(ValueError, "exactly the selected"):
            verify_test_run(release, after, after)
        wrong = deepcopy(after)
        wrong["hooks"][0]["last_run"]["phase"] = "Failed"
        with self.assertRaisesRegex(ValueError, "fresh successful"):
            verify_test_run(release, before, wrong)
        wrong = deepcopy(after)
        wrong["hooks"][-1]["last_run"] = success.copy()
        with self.assertRaisesRegex(ValueError, "exactly the selected"):
            verify_test_run(release, before, wrong)
        wrong = deepcopy(after)
        wrong["hooks"][0]["path"] = "iori-zot/charts/zot/templates/tests/test-connection.yaml"
        with self.assertRaisesRegex(ValueError, "missing parent Helm test"):
            verify_test_run(release, before, wrong)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--accept"]:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--accept", action="store_true")
        parser.add_argument("--kubeconfig", required=True)
        parser.add_argument("--kube-context", required=True)
        args = parser.parse_args()
        try:
            run_acceptance(args.kubeconfig, args.kube_context)
        except (ValueError, KeyError, subprocess.CalledProcessError) as err:
            sys.exit(str(err))
    else:
        unittest.main()
