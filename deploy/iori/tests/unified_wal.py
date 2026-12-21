#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
import json
import unittest

import proxy


class UnifiedWALRender(proxy.ProxyRenderTests):
    def test_unified_wal_and_proxy_without_api(self):
        self.assert_unified_wal_graph(api=False)

    def test_unified_wal_proxy_and_migration(self):
        self.assert_unified_wal_graph(api=True)

    def test_unified_wal_uses_existing_assignment_controller(self):
        self.assert_unified_wal_graph(api=True, assignment_controller=True)

    def assert_unified_wal_graph(self, api, assignment_controller=False):
        from bao_materials import install_bao_adapter_materials
        from cold_install_values import runtime_values

        values = proxy.provider_values()
        values["kindApplication"] = {"unifiedInstallation": True, "nodeName": proxy.WAL_NODE}
        values["registryOwner"]["enabled"] = False
        values["routeReference"]["enabled"] = False
        values["proxy"]["image"] = proxy.IMAGE
        if api:
            values["api"] = runtime_values()["api"]
        values["walAdmission"] = {"enabled": True, "profile": "kind-single-node", "ownerWorkload": "iori-proxy"}
        values["walOwner"] = {
            "enabled": True, "image": "fixture.test/iori-wal-owner@sha256:" + "d" * 64,
            "sourceRevision": proxy.REVISION, "callerUri": proxy.API_TO_PROXY_URI,
            "kubernetes": {"apiServerIP": "10.96.0.1"},
        }
        values["postgresql"] = {
            "enabled": True, "certificateAuthentication": True, "instances": 2, "storageClass": "standard",
            "walObservationSQL": (proxy.CHART.parent / "postgresql/wal-observation-functions.sql").read_text(),
            "walGenesisSQL": (proxy.CHART.parent / "postgresql/wal-genesis.sql").read_text(),
        }
        self.install_wal_trust()
        pins = install_bao_adapter_materials(self, values)
        if assignment_controller:
            self.enable_cold_controller_fixture(values)
            values["walOwner"]["allowedCallers"] = {"assignmentController": {
                "uri": proxy.CONTROLLER_TO_PROXY_URI,
                "spkiSha256": pins["iori-controller-to-proxy-client.spki.sha256"],
            }}
            values["walOwner"]["kubernetes"]["apiServerEndpoints"] = [{"ip": "192.0.2.10", "port": 6443}]
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        # Server dry-run makes one ownership GET per rendered resource. Extra
        # reads of these objects would mean the renderer also queried them.
        expected_gets = [
            "/api/v1/namespaces/prt-iori/serviceaccounts/iori-proxy",
            "/api/v1/namespaces/prt-iori/configmaps/iori-wal-genesis-intake",
            "/apis/postgresql.cnpg.io/v1/namespaces/prt-iori/clusters/iori-postgres",
            "/apis/iori.pro-robotech.io/v1alpha1/namespaces/prt-iori/waladmissions/iori-mvp",
        ]
        inventory_paths = ("/persistentvolumeclaims", "/persistentvolumes", "/nodes/")
        observed_gets = [path for path in self.server.requests
                         if path in expected_gets or any(part in path for part in inventory_paths)]
        self.assertCountEqual(observed_gets, expected_gets)
        self.assertEqual([name for kind, name in docs if kind == "Cluster"], ["iori-postgres"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})

        admission = docs["WALAdmission", "iori-mvp"]
        self.assertEqual(admission["spec"], {"version": 1, "installationId": "iori-mvp",
                                             "profile": "kind-single-node", "generation": "0", "active": False})
        intake = docs["ConfigMap", "iori-wal-genesis-intake"]
        contract = docs["ConfigMap", "iori-wal-genesis-sql"]
        self.assertFalse(intake.get("data"))
        self.assertFalse(intake.get("immutable"))
        self.assertTrue(contract["immutable"])
        self.assertIn("pg_catalog.pg_read_file('/projected/iori-wal-genesis/intake.json'", contract["data"]["genesis.sql"])

        cluster = docs["Cluster", "iori-postgres"]
        self.assertEqual(cluster["spec"]["projectedVolumeTemplate"]["sources"], [{"configMap": {
            "name": "iori-wal-genesis-intake", "items": [{"key": "intake.json", "path": "iori-wal-genesis/intake.json"}]}}])
        refs = cluster["spec"]["bootstrap"]["initdb"]["postInitApplicationSQLRefs"]["configMapRefs"]
        self.assertEqual(refs[-1], {"name": "iori-wal-genesis-sql", "key": "genesis.sql"})
        identity_key = "iori.pro-robotech.io/wal-genesis-intake"
        identity = admission["metadata"]["annotations"][identity_key]
        for resource in cluster, intake, docs["NetworkPolicy", "iori-wal-genesis-fence"]:
            self.assertEqual(resource["metadata"]["annotations"][identity_key], identity)
        if api:
            closed_policy = docs["NetworkPolicy", "iori-postgres-clients"]
            self.assertEqual(closed_policy["spec"]["ingress"], [])
            self.assertEqual(closed_policy["metadata"]["annotations"][identity_key], identity)
            api_pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
            self.assertEqual([container["name"] for container in api_pod["initContainers"]],
                             ["openbao-agent", "iori-migrate"])

        proxy_pod = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertFalse(proxy_pod.get("initContainers"))
        if assignment_controller:
            proxy_container, = proxy_pod["containers"]
            wal_pod = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
            wal_controller, = wal_pod["containers"]
            self.assertIn("--wal-controller", wal_controller["args"])
            self.assertNotIn("--wal-clients", proxy_container["args"])
        else:
            wal_pod = proxy_pod
            proxy_container, wal_controller = self.assert_local_wal_containers(
                proxy_pod, "iori-proxy", values["walOwner"]["image"], database_clients=api)
        self.assertEqual("database-clients" in [m["name"] for m in wal_controller["volumeMounts"]], api)
        if api:
            migration = api_pod["initContainers"][-1]
            self.assertNotIn("--require-wal", migration["args"])
            self.assertNotIn("database-clients", {v["name"] for v in api_pod["volumes"]})
            self.assertNotIn("restartPolicy", migration)
            self.assertNotIn("--authorize-clients", migration["args"])
        material = next(volume for volume in wal_pod["volumes"] if volume["name"] == "genesis-material")
        if api:
            clients_volume = next(volume for volume in wal_pod["volumes"] if volume["name"] == "database-clients")
            intake_source, = [source["configMap"] for source in clients_volume["projected"]["sources"]
                              if source.get("configMap", {}).get("name") == "iori-wal-genesis-intake"]
            self.assertIs(intake_source.get("optional"), True, "WAL startup must precede intake projection")
        configs = [source["configMap"]["name"] for source in material["projected"]["sources"] if "configMap" in source]
        config_name, = [name for name in configs if name.startswith("iori-wal-genesis-config-")]
        config = json.loads(docs["ConfigMap", config_name]["data"]["config.json"])
        self.assertEqual(config["templateIdentity"], identity)
        self.assertEqual(config["nodeName"], proxy.WAL_NODE)
        self.assertNotIn("localWorkload", config)
        service = docs["Service", "iori-wal-owner"]["spec"]
        self.assertEqual(bool(service.get("publishNotReadyAddresses")), assignment_controller)
        wal_volume = next(v for v in proxy_pod["volumes"] if v["name"] == "postgres-wal")
        listener_sources = wal_volume["projected"]["sources"]
        listener_files = self.projected_files(listener_sources)
        material_name = listener_sources[0]["configMap"]["name"]
        listener = json.loads(docs["ConfigMap", material_name]["data"]["config.json"])
        self.assertEqual(listener["timeout"], "3s")
        self.assertEqual(listener["listen"]["address"], ":10443")
        if assignment_controller:
            self.assertEqual(listener["allowedCallers"], values["walOwner"]["allowedCallers"])
            self.assertIs(listener["controllerObservations"], True)
            self.assertFalse({"kubernetes", "postgres", "kindInstallation", "quorum"} & listener.keys())
            self.assertEqual(set(listener_files), {"config.json", "client-ca.crt", "tls.crt", "tls.key"})
            self.assertFalse(any("serviceAccountToken" in s for s in listener_sources))
            self.assertEqual(proxy_container["args"], ["proxy", "--config", "/var/run/iori/proxy/config.json"])
            self.assertFalse({"genesis-material", "database-clients", "wal-control", "wal-observer"}
                             & {v["name"] for v in proxy_pod["volumes"]})
            self.assertEqual(docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"], [])
            self.assertEqual(service["ports"], [{"name": "https", "port": 443, "targetPort": "postgres-wal", "protocol": "TCP"}])
            controller_egress = docs["NetworkPolicy", "iori-controller"]["spec"]["egress"]
            self.assertIn({"to": [{"podSelector": {"matchLabels": service["selector"]}}],
                           "ports": [{"protocol": "TCP", "port": 10443}]}, controller_egress)
            self.assertIn({"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
                           "ports": [{"protocol": "TCP", "port": 6443}]}, controller_egress)
            genesis_files = self.projected_files(material["projected"]["sources"])
            self.assertEqual(genesis_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "genesis-primary.dsn"))
            self.assertEqual(genesis_files["standby.dsn"], ("configMap", "iori-wal-postgres-connections", "genesis-standby.dsn"))
            self.assert_tls_aliases(genesis_files, "tls-iori-wal-observer-to-postgres-client", "observer")
            controller_material = next(v for v in wal_pod["volumes"] if v["name"] == "material")
            controller_files = self.projected_files(controller_material["projected"]["sources"])
            self.assertEqual(controller_files["backend-servers-ca.crt"], ("configMap", "trust-backend-servers", "ca.crt"))
            self.assert_tls_aliases(controller_files, "tls-iori-controller-to-proxy-client", "controller-wal")
            proxy_leaf, = [s["secret"]["items"] for s in controller_material["projected"]["sources"]
                           if s.get("secret", {}).get("name") == "tls-iori-proxy-server"]
            self.assertEqual(proxy_leaf, [{"key": "tls.crt", "path": "proxy-server.crt"}])
            self.assertNotIn("iori-proxy-server.spki.sha256", controller_files)
            for kind in ("RoleBinding", "ClusterRoleBinding"):
                self.assertEqual(docs[kind, "iori-wal-owner"]["subjects"], [
                    {"kind": "ServiceAccount", "name": "iori-controller", "namespace": proxy.NAMESPACE}])
            for kind in ("Role", "RoleBinding"):
                self.assertNotIn((kind, "iori-wal-admission-reader"), docs)
        else:
            self.assertIs(listener["localController"], True)
            self.assertEqual(set(listener), {"version", "installationId", "profile", "callerUri", "timeout", "listen",
                                             "allowedCallers", "localController"})
            self.assertEqual(set(listener_files), {"config.json", "client-ca.crt", "tls.crt", "tls.key"})
            self.assertFalse(any("serviceAccountToken" in s for s in listener_sources))
            observer_sources = next(v for v in wal_pod["volumes"] if v["name"] == "wal-observer")["projected"]["sources"]
            observer_files = self.projected_files(observer_sources)
            observer_kind, observer_name, observer_key = observer_files["observer.json"]
            self.assertEqual((observer_kind, observer_key), ("configMap", "observer.json"))
            observer_map = docs["ConfigMap", observer_name]
            self.assertIs(observer_map["immutable"], True)
            self.assertEqual(set(observer_map["data"]), {"observer.json"})
            observer = json.loads(observer_map["data"][observer_key])
            self.assertEqual(set(observer), {"version", "installationId", "profile", "timeout", "kindInstallation", "kubernetes", "postgres"})
            self.assertEqual(observer["kindInstallation"], {
                "cluster": "iori-postgres", "nodeName": proxy.WAL_NODE, "templateIdentity": identity,
            })
            self.assertEqual(observer_files["primary.dsn"], ("configMap", "iori-wal-postgres-connections", "runtime-primary.dsn"))
            self.assert_tls_aliases(observer_files, "tls-iori-wal-observer-to-postgres-client", "observer")
            self.assertFalse({"tls.key", "tls.crt", "consumer.key"} & observer_files.keys())
            self.assertEqual(docs["RoleBinding", "iori-wal-admission-reader"]["subjects"][0]["name"], "iori-proxy")

        intake_role = docs["Role", "iori-wal-genesis-intake"]["rules"]
        self.assertEqual(intake_role, [{"apiGroups": [""], "resources": ["configmaps"],
                                       "resourceNames": ["iori-wal-genesis-intake"], "verbs": ["get", "update"]}])
        guards = ["iori-kind-wal-genesis", "iori-kind-wal-genesis-intake"]
        if api:
            guards.append("iori-kind-database-clients")
        # A missing required parameter must never block an unrelated update.
        # Kubernetes selects the policy and binding before loading parameters
        # and only then evaluates CEL matchConditions.
        guarded = {
            "iori-kind-wal-genesis": ("waladmissions", "iori-mvp"),
            "iori-kind-wal-genesis-intake": ("configmaps", "iori-wal-genesis-intake"),
            "iori-kind-database-clients": ("networkpolicies", "iori-postgres-clients"),
        }
        for guard in guards:
            policy = docs["ValidatingAdmissionPolicy", guard]["spec"]
            binding = docs["ValidatingAdmissionPolicyBinding", guard]["spec"]
            self.assertEqual(policy["failurePolicy"], "Fail")
            self.assertEqual(binding["validationActions"], ["Deny"])
            self.assertEqual(binding["paramRef"]["parameterNotFoundAction"], "Deny")
            constraints = policy["matchConstraints"]
            self.assertEqual(constraints["namespaceSelector"], {
                "matchLabels": {"kubernetes.io/metadata.name": proxy.NAMESPACE},
            })
            rule, = constraints["resourceRules"]
            resource, name = guarded[guard]
            self.assertEqual(rule["resources"], [resource])
            self.assertEqual(rule["resourceNames"], [name])
            self.assertEqual(rule["operations"], ["UPDATE"])
        if assignment_controller:
            without_observations = deepcopy(values)
            self.enable_fence_profile(without_observations)
            self.render(without_observations, release="iori",
                        expected="proxy.fence requires API workload observations or the local WAL controller")
            values["walOwner"]["allowedCallers"].clear()
            self.render(values, release="iori", expected="requires the installed WAL owner and issued controller-to-proxy caller pin")


if __name__ == "__main__":
    unittest.main(defaultTest=("UnifiedWALRender.test_unified_wal_and_proxy_without_api",
                               "UnifiedWALRender.test_unified_wal_proxy_and_migration",
                               "UnifiedWALRender.test_unified_wal_uses_existing_assignment_controller"))
