#!/usr/bin/env python3
"""Verify that the installation observer uses two listeners on the native proxy."""

from copy import deepcopy
import json
import unittest

import proxy as fixture


MOUNT = "/var/run/iori/workload-observation"
CONTROLLER_URI = fixture.CONTROLLER_TO_PROXY_URI
API_URI = fixture.API_TO_PROXY_URI


class WorkloadObservationRenderTests(fixture.ProxyRenderTests):
    def observation_values(self):
        values = self.install_vault_fixture(workload_contracts=True, workload_guard=True)
        self.enable_workload_guard(values)
        configs = {
            "version": 1,
            "sampler": {"callerUris": [CONTROLLER_URI]},
            "readback": {"callerUris": [API_URI, CONTROLLER_URI]},
        }
        values["proxy"]["workloadObservation"] = {
            "enabled": True,
            "configurationJSON": json.dumps(configs),
        }
        return values

    def test_observer_mounts_both_listeners_on_the_existing_proxy(self):
        values = self.observation_values()
        docs = self.render(values, release="iori")
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assert_local_wal_containers(spec, "iori-proxy", values["walOwner"]["image"], database_clients=True)
        self.assert_local_workload_profile(docs, values, guard=True, collection=True)
        volume = next(volume for volume in spec["volumes"] if volume["name"] == "installation-observation")
        profile, *sources = volume["projected"]["sources"]
        material = docs["ConfigMap", profile["configMap"]["name"]]["data"]
        self.assert_no_kubernetes_credentials(volume["projected"]["sources"])
        self.assert_installed_postgres(material, sources, "workload-readback", "readback.dsn", MOUNT)
        files = self.projected_files(sources)
        self.assert_tls_aliases(files, "tls-iori-proxy-server", "sampler", "readback")
        self.assertEqual({name for kind, name, _ in files.values() if kind == "secret"}, {
            "tls-iori-proxy-server", fixture.PROXY_POSTGRES_CERTIFICATE,
        })
        installed = json.loads(material["config.json"])
        self.assertEqual(installed["database"], {"dsnFile": f"{MOUNT}/readback.dsn", "caFile": f"{MOUNT}/postgres-ca.crt"})
        self.assertEqual(installed["fenceConfigFile"], "/var/run/iori/workload-fence-readback/config.json")
        self.assertEqual(installed["workloadGuardConfigFile"], "/var/run/iori/vault-workload-route/config.json")
        fence = next(v["projected"]["sources"] for v in spec["volumes"] if v["name"] == "kubernetes")
        fence_config = json.loads(docs["ConfigMap", fence[0]["configMap"]["name"]]["data"]["config.json"])
        self.assertNotIn("kubernetes", fence_config)
        self.assertEqual(fence_config["controllerObservations"], {"localController": True, "nodeName": fixture.WAL_NODE})
        self.assert_no_kubernetes_credentials(fence)
        self.assertNotIn(("ClusterRole", "iori-workload-fence-observations"), docs)
        self.assertNotIn(("ClusterRoleBinding", "iori-workload-fence-observations"), docs)
        api = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertNotIn("workloadObservations", api)
        self.assertIs(api["vaultProjectionAuthority"]["controllerProof"], True)
        for role, service, port, port_name, peers in (
            ("sampler", "iori-workload-observer", 17443, "workload-sample", [CONTROLLER_URI]),
            ("readback", "iori-workload-readback", 18443, "workload-status", [API_URI, CONTROLLER_URI]),
        ):
            self.assertEqual(files[role + "-client-ca.crt"], ("configMap", "trust-proxy-client", "ca.crt"))
            self.assertNotIn(role + ".key", material)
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
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]},
            {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
        ])
        binding = docs["ClusterRoleBinding", "iori-workload-observer"]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                                              "name": "iori-workload-observer"})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "iori-proxy", "namespace": fixture.NAMESPACE}])
        wal_role = docs["ClusterRole", "iori-wal-owner"]
        self.assertEqual([rule for rule in wal_role["rules"] if "nodes" in rule["resources"]], [
            {"apiGroups": [""], "resources": ["nodes"], "resourceNames": [fixture.WAL_NODE], "verbs": ["get"]},
        ])
        self.assertEqual(docs["ClusterRoleBinding", "iori-wal-owner"]["subjects"], binding["subjects"])

    def test_observer_requires_installed_fence_guard_db_and_exact_peers(self):
        values = self.observation_values()
        missing_guard = deepcopy(values)
        missing_guard["proxy"]["workloadGuard"]["enabled"] = False
        self.render(missing_guard, release="iori", expected="requires the native workload guard and installation fence")

        wrong_db = deepcopy(values)
        wrong_db["proxy"]["workloadObservation"]["database"] = {"connectionSecret": "iori-workload-fence-reader-connection"}
        self.render(wrong_db, release="iori", expected="uses installed PostgreSQL certificates")

        for listener, callers in (
            ("sampler", [API_URI]),
            ("readback", [CONTROLLER_URI, CONTROLLER_URI]),
            ("readback", [API_URI, CONTROLLER_URI.replace("iori-kind.local", "fixture.test")]),
        ):
            with self.subTest(listener=listener, callers=callers):
                wrong_peer = deepcopy(values)
                observer = wrong_peer["proxy"]["workloadObservation"]
                cfg = json.loads(observer["configurationJSON"])
                cfg[listener]["callerUris"] = callers
                observer["configurationJSON"] = json.dumps(cfg)
                self.render(wrong_peer, release="iori",
                            expected="requires the installed controller sampler and API and controller readback callers")

        inline = deepcopy(values)
        inline["proxy"]["workloadObservation"]["materialFiles"] = {"sampler.key": "fixture-private-key"}
        self.render(inline, release="iori", expected="accepts only installed cert-manager identities")

        cluster = self.server.documents["/apis/postgresql.cnpg.io/v1/namespaces/prt-iori/clusters/iori-postgres"]
        reader = next(role for role in cluster["spec"]["managed"]["roles"] if role["name"] == "iori_workload_readback")
        reader["inRoles"] = ["iori_workload_fence_runtime"]
        self.render(values, release="iori", expected="expected the installed certificate-only CNPG role and grants")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(
        WorkloadObservationRenderTests(method)
        for method in loader.getTestCaseNames(WorkloadObservationRenderTests)
        if method in WorkloadObservationRenderTests.__dict__
    )


if __name__ == "__main__":
    unittest.main()
