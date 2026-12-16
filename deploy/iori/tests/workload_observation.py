#!/usr/bin/env python3
"""Verify that the installation observer uses two listeners on the native proxy."""

from base64 import b64decode, b64encode
from copy import deepcopy
import json
import unittest

import proxy as fixture


DSN = "iori-workload-readback-connection"
MOUNT = "/var/run/iori/workload-observation"
SAMPLE_URI = "spiffe://fixture.test/controller/sample"
CONTROLLER_URI = "spiffe://fixture.test/controller/evidence"
API_URI = "spiffe://fixture.test/api/evidence"


class WorkloadObservationRenderTests(fixture.ProxyRenderTests):
    def observation_values(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        self.enable_workload_guard(values)
        configs = {
            "version": 1,
            "sampler": {"callerUris": [SAMPLE_URI]},
            "readback": {"callerUris": [API_URI, CONTROLLER_URI]},
        }
        values["proxy"]["workloadObservation"] = {
            "enabled": True,
            "configurationJSON": json.dumps(configs),
            "database": {"connectionSecret": DSN, "caSecret": "iori-postgres-ca"},
            "materialFiles": {name: f"observation certificate fixture {name}" for name in (
                "sampler.crt", "sampler.key", "sampler-client-ca.crt",
                "readback.crt", "readback.key", "readback-client-ca.crt",
            )},
            "materialBinaryFiles": {"example.bin": b64encode(bytes((0, 255))).decode()},
        }
        self.server.documents[f"/api/v1/namespaces/{fixture.NAMESPACE}/secrets/{DSN}"] = {
            "apiVersion": "v1", "kind": "Secret", "immutable": True,
            "metadata": {"name": DSN, "namespace": fixture.NAMESPACE},
            "data": {"dsn": b64encode(b"fixture-workload-readback-dsn").decode()},
        }
        return values

    def test_observer_mounts_both_listeners_on_the_existing_proxy(self):
        docs = self.render(self.observation_values(), release="iori")
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual([container["name"] for container in spec["containers"]], ["iori-proxy"])
        self.assertEqual(spec["containers"][0]["args"], ["proxy", "--config", "/var/run/iori/proxy/config.json"])
        volume = next(volume for volume in spec["volumes"] if volume["name"] == "installation-observation")
        profile, dsn, ca = volume["projected"]["sources"]
        self.assertEqual(dsn["secret"], {"name": DSN, "items": [{"key": "dsn", "path": "readback.dsn"}]})
        self.assertEqual(ca["secret"], {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "postgres-ca.crt"}]})
        material = docs["Secret", profile["secret"]["name"]]["data"]
        self.assertEqual(b64decode(material["example.bin"]), bytes((0, 255)))
        self.assertNotIn("readback.dsn", material)
        installed = json.loads(b64decode(material["config.json"]))
        self.assertEqual(installed["database"], {"dsnFile": f"{MOUNT}/readback.dsn", "caFile": f"{MOUNT}/postgres-ca.crt"})
        self.assertEqual(installed["fenceConfigFile"], "/var/run/iori/workload-fence-readback/config.json")
        self.assertEqual(installed["workloadGuardConfigFile"], "/var/run/iori/vault-workload-route/config.json")
        for role, service, port, port_name, peers in (
            ("sampler", "iori-workload-observer", 17443, "workload-sample", [SAMPLE_URI]),
            ("readback", "iori-workload-readback", 18443, "workload-status", [API_URI, CONTROLLER_URI]),
        ):
            listener = installed[role]
            self.assertEqual(listener["callerUris"], peers)
            self.assertEqual(listener["listen"], {
                "address": f":{port}", "certificateFile": f"{MOUNT}/{role}.crt",
                "keyFile": f"{MOUNT}/{role}.key", "clientCAFile": f"{MOUNT}/{role}-client-ca.crt",
            })
            self.assertIn({"name": port_name, "containerPort": port, "protocol": "TCP"}, spec["containers"][0]["ports"])
            self.assertEqual(docs["Service", service]["spec"]["ports"], [
                {"name": "https", "port": 443, "targetPort": port_name, "protocol": "TCP"},
            ])
        main_config = next(volume["configMap"]["name"] for volume in spec["volumes"] if volume["name"] == "proxy-config")
        listeners = json.loads(docs["ConfigMap", main_config]["data"]["config.json"])["listeners"]
        self.assertEqual([listener for listener in listeners if listener["mode"] == "installation-observation"], [
            {"name": "installation-observation", "mode": "installation-observation", "configFile": f"{MOUNT}/config.json"},
        ])
        net = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        identities = {port["port"]: {peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for peer in rule["from"]}
                      for rule in net for port in rule["ports"] if port["port"] in {"workload-sample", "workload-status"}}
        self.assertEqual(identities, {"workload-sample": {"iori-controller"},
                                      "workload-status": {"iori-controller", "iori-api"}})
        role = docs["ClusterRole", "iori-workload-observer"]
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]},
            {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
        ])
        binding = docs["ClusterRoleBinding", "iori-workload-observer"]
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "iori-proxy", "namespace": fixture.NAMESPACE}])

    def test_observer_requires_installed_fence_guard_db_and_distinct_peers(self):
        values = self.observation_values()
        missing_guard = deepcopy(values)
        missing_guard["proxy"]["workloadGuard"]["enabled"] = False
        del missing_guard["walOwner"]["allowedCallers"]["vaultWorkloadGuard"]
        del missing_guard["proxy"]["fence"]["readers"]["workloadGuard"]
        self.render(missing_guard, release="iori", expected="requires the native workload guard and installation fence")

        wrong_db = deepcopy(values)
        wrong_db["proxy"]["workloadObservation"]["database"]["connectionSecret"] = "iori-workload-fence-reader-connection"
        self.render(wrong_db, release="iori", expected="requires the installation workload readback connection Secret")

        reused = deepcopy(values)
        observer = reused["proxy"]["workloadObservation"]
        cfg = json.loads(observer["configurationJSON"])
        cfg["readback"]["callerUris"][0] = SAMPLE_URI
        observer["configurationJSON"] = json.dumps(cfg)
        self.render(reused, release="iori", expected="requires distinct sampler and readback identities")

        self.server.documents.pop(f"/api/v1/namespaces/{fixture.NAMESPACE}/secrets/{DSN}")
        self.render(values, release="iori", expected="requires the installed immutable readback DSN")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(
        WorkloadObservationRenderTests(method)
        for method in loader.getTestCaseNames(WorkloadObservationRenderTests)
        if method in WorkloadObservationRenderTests.__dict__
    )


if __name__ == "__main__":
    unittest.main()
