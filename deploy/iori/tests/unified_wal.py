#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import json
import unittest

import proxy


class UnifiedWALRender(proxy.ProxyRenderTests):
    def test_unified_wal_and_proxy_without_api(self):
        self.assert_unified_wal_graph(api=False)

    def test_unified_wal_proxy_and_migration(self):
        self.assert_unified_wal_graph(api=True)

    def assert_unified_wal_graph(self, api):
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
        install_bao_adapter_materials(self, values)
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
        bootstrap, = proxy_pod["containers"]
        self.assertIn("--wal-controller", bootstrap["args"])
        self.assertEqual("--wal-clients" in bootstrap["args"], api)
        self.assertEqual("database-clients" in [m["name"] for m in bootstrap["volumeMounts"]], api)
        if api:
            migration = api_pod["initContainers"][-1]
            self.assertNotIn("--require-wal", migration["args"])
            self.assertNotIn("database-clients", {v["name"] for v in api_pod["volumes"]})
            self.assertNotIn("restartPolicy", migration)
            self.assertNotIn("--authorize-clients", migration["args"])
        for volume in proxy_pod["volumes"]:
            sources = volume.get("projected", {}).get("sources", [])
            for source in sources:
                config_map = source.get("configMap", {})
                if config_map.get("name") == "iori-wal-genesis-intake":
                    self.assertTrue(config_map.get("optional"), "proxy startup must precede intake projection")
        material = next(volume for volume in proxy_pod["volumes"] if volume["name"] == "genesis-material")
        configs = [source["configMap"]["name"] for source in material["projected"]["sources"] if "configMap" in source]
        config_name, = [name for name in configs if name.startswith("iori-wal-genesis-config-")]
        config = json.loads(docs["ConfigMap", config_name]["data"]["config.json"])
        self.assertEqual(config["templateIdentity"], identity)
        self.assertEqual(config["nodeName"], proxy.WAL_NODE)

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


if __name__ == "__main__":
    unittest.main(defaultTest=("UnifiedWALRender.test_unified_wal_and_proxy_without_api",
                               "UnifiedWALRender.test_unified_wal_proxy_and_migration"))
