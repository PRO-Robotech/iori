#!/usr/bin/env python3
"""Check the installation controller's two protected status connections."""

import base64
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

import controller_installation_workload as installation
from controller_installation_workload import (
    CHART,
    CONTROLLER,
    IMAGE,
    MATERIAL,
    NAMESPACE,
    NATIVE_MATERIAL,
    NATIVE_VALUES,
    REVISION,
)


def status_peer(service):
    return {
        "origin": f"https://iori-workload-{service}.{NAMESPACE}.svc.cluster.local",
        "peerUri": f"spiffe://iori/workload-{service}/server",
        "tls": {
            "caFile": f"{MATERIAL}/workload-status-ca.crt",
            "certificateFile": f"{MATERIAL}/workload-{service}-client.crt",
            "keyFile": f"{MATERIAL}/workload-{service}-client.key",
        },
    }


def status_values():
    config = installation.InstallationWorkloadTests.native_config()
    account = config["accountTemplate"]
    workload = account["installationWorkload"]
    workload["ordinaryStatus"] = {
        "observer": status_peer("observer"),
        "readback": status_peer("readback"),
    }
    files = {
        **NATIVE_MATERIAL,
        "workload-status-ca.crt": "fixture status CA",
        "workload-observer-client.crt": "fixture observer certificate",
        "workload-observer-client.key": "fixture observer key",
        "workload-readback-client.crt": "fixture readback certificate",
        "workload-readback-client.key": "fixture readback key",
    }
    return {
        "assignmentController": {
            "enabled": True,
            "image": IMAGE,
            "sourceRevision": REVISION,
            "federationAPIServer": {"cidr": "192.0.2.4/32", "port": 6443},
            "nativeAdmission": NATIVE_VALUES,
            "materialFiles": {**files, "config.json": json.dumps(config)},
            "egressPeers": [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9096}],
        },
        "proxy": {
            "enabled": True,
            "workloadObservation": {"enabled": True},
            "fence": {
                "enabled": True,
                "targetId": account["owners"][0]["targetId"],
                "clusterId": workload["clusterId"],
                "controllerId": config["iori"]["controllerId"],
                "systemAccountId": config["iori"]["accountId"],
            },
        },
        "postgresql": {"enabled": False},
        "walAdmission": {"enabled": False},
    }


def edit_config(values, edit):
    files = values["assignmentController"]["materialFiles"]
    config = json.loads(files["config.json"])
    edit(config, config["accountTemplate"]["installationWorkload"].get("ordinaryStatus"))
    files["config.json"] = json.dumps(config)


class AssignmentControllerStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Render the real controller template with the chart defaults. The
        # combined-install tests own the proxy's separate provider inputs.
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.chart = Path(directory.name)
        templates = cls.chart / "templates"
        templates.mkdir()
        for name in ("Chart.yaml", "values.yaml"):
            shutil.copyfile(CHART / name, cls.chart / name)
        for template in (CHART / "templates").glob("*.tpl"):
            shutil.copyfile(template, templates / template.name)
        template = "assignment-controller.yaml"
        shutil.copyfile(CHART / "templates" / template, templates / template)

    def render(self, values, error=None):
        result = subprocess.run([
            "helm", "template", "iori", str(self.chart), "--namespace", NAMESPACE, "--values", "-",
            "--skip-crds", "--disable-openapi-validation", "--dry-run=client",
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_status_only_extends_controller_egress_to_the_two_proxy_ports(self):
        values = status_values()
        baseline = deepcopy(values)
        edit_config(baseline, lambda config, _: config["accountTemplate"]["installationWorkload"].pop("ordinaryStatus"))
        previous = self.render(baseline)
        current = self.render(values)

        old_policy = previous["NetworkPolicy", CONTROLLER]["spec"]
        new_policy = current["NetworkPolicy", CONTROLLER]["spec"]
        status_egress = {
            "to": [{"podSelector": {"matchLabels": {
                "app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
            }}}],
            "ports": [{"protocol": "TCP", "port": 17443}, {"protocol": "TCP", "port": 18443}],
        }
        self.assertEqual(new_policy["egress"].count(status_egress), 1)
        self.assertEqual({**new_policy, "egress": [rule for rule in new_policy["egress"] if rule != status_egress]}, old_policy)
        rbac = {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"}
        self.assertEqual({k: v for k, v in current.items() if k[0] in rbac},
                         {k: v for k, v in previous.items() if k[0] in rbac})

        material, = [resource for (kind, name), resource in current.items()
                     if kind == "Secret" and name.startswith(f"{CONTROLLER}-material-")]
        profile = json.loads(base64.b64decode(material["data"]["config.json"]))["accountTemplate"]
        self.assertEqual(profile["installationWorkload"]["ordinaryStatus"], {
            "observer": status_peer("observer"), "readback": status_peer("readback"),
        })
        self.assertTrue(material["immutable"])

    def test_status_requires_an_enabled_proxy_observer_and_reader(self):
        for section in ("proxy", "workloadObservation"):
            with self.subTest(section=section):
                values = status_values()
                profile = values["proxy"] if section == "proxy" else values["proxy"][section]
                profile["enabled"] = False
                self.render(values, error="requires the installed proxy.workloadObservation listeners")

    def test_status_requires_the_current_installation_fence_pins(self):
        for field in ("targetId", "clusterId", "controllerId", "systemAccountId"):
            with self.subTest(field=field):
                values = status_values()
                values["proxy"]["fence"][field] = "other-installation"
                self.render(values, error="requires the same proxy.fence target, cluster, controller and system Account")

    def test_status_rejects_unpinned_services_and_incomplete_connections(self):
        cases = (
            ("missing reader", lambda status: status.pop("readback"), "requires one observer and one readback"),
            ("other origin", lambda status: status["observer"].update(origin="https://other.invalid"), "exact HTTPS Service origin"),
            ("direct proxy port", lambda status: status["readback"].update(origin=status["readback"]["origin"] + ":18443"),
             "exact HTTPS Service origin on port 443"),
            ("wildcard peer", lambda status: status["observer"].update(peerUri="spiffe://iori/workload-observer/*"), "canonical SPIFFE peerUri"),
            ("proxy for both roles", lambda status: status["readback"].update(peerUri=status["observer"]["peerUri"]), "distinct endpoints, SPIFFE peers"),
            ("unmounted key", lambda status: status["observer"]["tls"].update(keyFile="/var/run/foreign/key"), "read-only controller materials"),
        )
        for name, modify, error in cases:
            with self.subTest(case=name):
                values = status_values()
                edit_config(values, lambda _, status: modify(status))
                self.render(values, error=error)

    def test_status_rejects_reused_client_material_under_different_filenames(self):
        for filename, duplicate in (("workload-observer-client.crt", "wal.crt"),
                                    ("workload-readback-client.key", "workload-observer-client.key")):
            with self.subTest(filename=filename):
                values = status_values()
                files = values["assignmentController"]["materialFiles"]
                files[filename] = files[duplicate]
                self.render(values, error="distinct endpoints, SPIFFE peers and client certificates and keys")


if __name__ == "__main__":
    unittest.main()
