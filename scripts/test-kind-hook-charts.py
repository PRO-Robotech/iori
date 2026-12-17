#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Offline invariants for the three test Pods shipped with the Kind package."""

from pathlib import Path
import runpy
import subprocess
import tarfile
import unittest

import yaml


BUILD = runpy.run_path(str(Path(__file__).with_name("build-kind-hook-charts.py")))
HELM = BUILD["HELM"]
ADAPTER = "example.test/iori/iori-adapter@sha256:" + "a" * 64
CARRIER = "example.test/iori/iori-launch-init@sha256:" + "b" * 64
AUDIENCE = "https://zot.prt-zot.svc.cluster.local:5000/acceptance"


def members(path):
    with tarfile.open(path, "r:gz") as archive:
        items = archive.getmembers()
        result = {item.name: (item.mode, archive.extractfile(item).read()) for item in items}
        if len(result) != len(items):
            raise ValueError("duplicate archive member")
        return result


def install(service, *, adapter=ADAPTER, carrier=CARRIER, namespace=None):
    chart, = (HELM / "acceptance").glob(service + "-*.tgz")
    values = ["openbao.yaml", "openbao-kind.yaml"] if service == "openbao" else ["zot-workload-identity.yaml"]
    args = ["helm", "install", "--create-namespace", "--wait", "--dry-run=client",
            service, chart, "-n", namespace or "prt-" + service, "--set-string", "ioriAdapterImage=" + adapter]
    for name in values:
        args.extend(["-f", HELM.parent / name])
    if service == "zot":
        args.extend(["--set-string", "ioriCarrierImage=" + carrier])
    return subprocess.run(args, text=True, capture_output=True, timeout=30)


def manifests(service):
    result = install(service)
    if result.returncode:
        raise ValueError(result.stderr)
    hooks, resources = result.stdout.split("\nHOOKS:\n", 1)[1].split("\nMANIFEST:\n", 1)
    return (list(yaml.safe_load_all(hooks)),
            [m for m in yaml.safe_load_all(resources.split("\nNOTES:", 1)[0]) if m])


class TestKindHooks(unittest.TestCase):
    def test_upstream_except_for_exactly_three_hooks(self):
        changes = set()
        for name, (checksum, hooks) in BUILD["SOURCES"].items():
            source = HELM / name
            target = HELM / "acceptance" / name
            self.assertEqual(BUILD["build"](source, checksum, hooks), target.read_bytes())
            before, after = members(source), members(target)
            self.assertEqual(before.keys(), after.keys())
            changes.update(path for path in before if before[path] != after[path])
            with self.assertRaisesRegex(ValueError, "unexpected upstream"):
                BUILD["build"](source, "0" * 64, hooks)
        self.assertEqual(changes, {"openbao/templates/tests/server-test.yaml",
                                   "zot/templates/tests/test-connection-fails.yaml",
                                   "zot/templates/tests/test-connection.yaml"})

    def test_only_public_trust_and_one_dedicated_projected_identity(self):
        expected = {"openbao-server-test": ["openbao"], "zot-test-connection-fails": ["zot-anonymous"],
                    "zot-test-connection": ["zot-reader", CARRIER.split("@")[1]]}
        for service in ("openbao", "zot"):
            hooks, resources = manifests(service)
            self.assertFalse(any(item["kind"] == "Secret" for item in resources))
            for hook in hooks:
                meta, spec = hook["metadata"], hook["spec"]
                args = expected.pop(meta["name"])
                reader = args[0] == "zot-reader"
                self.assertEqual(hook["kind"], "Pod")
                self.assertEqual(meta["namespace"], "prt-" + service)
                self.assertEqual(meta["annotations"]["helm.sh/hook"], "test")
                self.assertIs(spec["automountServiceAccountToken"], False)
                self.assertEqual(spec.get("serviceAccountName"), "zot-acceptance" if reader else None)
                self.assertIs(spec["securityContext"]["runAsNonRoot"], True)
                self.assertFalse(set(spec) & {"hostNetwork", "hostPID", "initContainers", "imagePullSecrets"})
                container, = spec["containers"]
                self.assertEqual(container["image"], ADAPTER)
                self.assertEqual(container["args"], ["kind-service-check", *args])
                self.assertFalse(set(container) & {"env", "envFrom", "command"})
                self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False,
                                 "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}})
                trust, key = ("openbao-pki", "root.crt") if service == "openbao" else ("zot-ca", "ca.crt")
                mounts = [{"name": "ca", "mountPath": "/trust", "readOnly": True}]
                volumes = [{"name": "ca", "configMap": {"name": trust, "items": [{"key": key, "path": "ca.crt"}]}}]
                if reader:
                    mounts.append({"name": "identity", "mountPath": "/identity", "readOnly": True})
                    token = {"audience": AUDIENCE, "expirationSeconds": 600, "path": "token"}
                    volumes.append({"name": "identity", "projected": {"defaultMode": 0o440,
                                    "sources": [{"serviceAccountToken": token}]}})
                self.assertEqual(container["volumeMounts"], mounts)
                self.assertEqual(spec["volumes"], volumes)
        self.assertFalse(expected)

    def test_openbao_test_reaches_only_the_https_port(self):
        (hook,), resources = manifests("openbao")
        labels = hook["metadata"]["labels"]
        self.assertEqual(labels, {"app.kubernetes.io/name": "openbao-server-test", "app.kubernetes.io/instance": "openbao"})
        rules = [rule for resource in resources if resource["kind"] == "NetworkPolicy"
                 for rule in resource["spec"]["ingress"]
                 if {"podSelector": {"matchLabels": labels}} in rule.get("from", [])]
        self.assertEqual([rule["ports"] for rule in rules], [[{"protocol": "TCP", "port": 8200}]])
        for service in (res for res in resources if res["kind"] == "Service"):
            selector = service["spec"].get("selector")
            if selector:
                self.assertFalse(selector.items() <= labels.items())

    def test_refuse_unpinned_or_wrong_namespace(self):
        for service in ("openbao", "zot"):
            for override, reason in [({"adapter": "example.test/iori-adapter:latest"}, "pinned by digest"),
                                     ({"namespace": "default"}, "pinned service and namespace")]:
                result = install(service, **override)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
        result = install("zot", carrier="example.test/iori-launch-init:latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned by digest", result.stderr)


if __name__ == "__main__":
    unittest.main()
