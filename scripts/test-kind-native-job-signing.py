# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render Job signing with the existing OpenBao server and Iori controller."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest


spec = spec_from_file_location("native_database_render", Path(__file__).with_name("test-kind-native-database-render.py"))
database = module_from_spec(spec)
spec.loader.exec_module(database)


class KindNativeJobSigningTests(database.KindNativeDatabaseRenderTests):
    def test_openbao_only_reserves_the_public_job_key_when_enabled(self):
        name = "openbao-native-job-public"
        baseline = self.render_openbao()
        self.assertNotIn(("ConfigMap", name), baseline)
        enabled = self.render_openbao(openbao={"ioriAdapterImage": database.fixture.IMAGE, "server": {
            "extraEnvironmentVars": {"IORI_CERTIFICATE_PROFILE": "iori-base", "IORI_NATIVE_JOBS": "true"},
        }})
        key = ("Role", "openbao-login-profile")
        self.assertEqual(enabled[key]["rules"], baseline[key]["rules"])
        self.assertNotIn(("Role", name), baseline)
        self.assertEqual(enabled["Role", name]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": [name], "verbs": ["get", "patch"],
        }])
        self.assertEqual(enabled["RoleBinding", name]["subjects"], [{
            "kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao",
        }])
        public = enabled["ConfigMap", name]
        self.assertEqual(public.get("data", {}), {})
        self.assertEqual({key for key in baseline if key[0] in {"Job", "Deployment", "StatefulSet"}},
                         {key for key in enabled if key[0] in {"Job", "Deployment", "StatefulSet"}})
        flag = {"name": "IORI_NATIVE_JOBS", "value": "true"}
        for objects, active in ((baseline, False), (enabled, True)):
            server, = [c for c in objects["StatefulSet", "openbao"]["spec"]["template"]["spec"]["containers"]
                       if c["name"] == "openbao"]
            auditor, = [c for c in objects["Deployment", "openbao-platform-controller"]["spec"]["template"]["spec"]["containers"]
                        if c["name"] == "controller"]
            self.assertEqual(server["lifecycle"]["postStart"]["exec"]["command"][-1], "openbao-post-start")
            self.assertEqual(flag in server["env"], active)
            self.assertEqual(flag in auditor["env"], active)
            self.assertNotIn("migration-stage", {p["name"] for p in auditor.get("ports", [])})
            self.assertFalse(any(v["name"] == "IORI_CNPG_MIGRATION_STAGE_PROFILE" for v in auditor["env"]))
        self.render_openbao(error="IORI_NATIVE_JOBS must be the string true or false", openbao={
            "ioriAdapterImage": database.fixture.IMAGE, "server": {"extraEnvironmentVars": {
                "IORI_CERTIFICATE_PROFILE": "iori-base", "IORI_NATIVE_JOBS": True,
            }},
        })

    def test_existing_controller_agent_loads_independent_job_seed(self):
        self.pki = database.fixture.install_pki(self.server.documents, self.inventory)
        values = self.iori_inputs()
        baseline = self.render("iori", values=values)
        values["nativeJobs"] = {"enabled": True}
        name = "openbao-native-job-public"
        self.render("iori", values=values, error="Job controller ServiceAccount with a confirmed UID")
        self.install_job_controller()
        self.render("iori", values=values, error=f"sealed OpenBao ConfigMap prt-openbao/{name}")
        public = {"job-owner.ed25519": database.proof_key("native-job-owner")}
        self.publish("prt-openbao", "openbao", name, public)
        active = self.render("iori", values=values)
        self.assertEqual({key for key in baseline if key[0] in {"Job", "Deployment", "StatefulSet"}},
                         {key for key in active if key[0] in {"Job", "Deployment", "StatefulSet"}})
        self.assert_controller_agent(active, public, "iori-job-owner-material", with_database=False)

    def test_combined_controller_agent_loads_job_seed_without_another_agent(self):
        values = self.iori_inputs()
        values["nativeJobs"] = {"enabled": True}
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}
        self.install_cnpg()
        self.install_openbao()
        public = {"job-owner.ed25519": database.proof_key("native-job-owner")}
        self.publish_native_job_key()
        active = self.render_database_qualification(values)
        self.assert_controller_agent(active, public, "iori-database-v2-runtime-material", with_database=True)

    def assert_controller_agent(self, resources, public, role, *, with_database):
        self.assertEqual(resources["ConfigMap", "iori-native-job-public"]["data"], public)
        api = json.loads(resources["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(api["platform"]["placement"]["initialWorkload"]["jobTargetId"], "native-jobs")
        self.assertEqual(api["vaultProjectionAuthority"]["nativeWorkloads"]["jobTargetId"], "native-jobs")
        self.assertEqual(api["platform"]["evidence"]["nativeJobOutcome"], {
            "dsnFile": "/var/run/iori/api/job-outcome.dsn", "caFile": "/var/run/iori/api/pg-ca.crt",
        })
        proof, = [key for key in api["runtime"]["assignmentProof"]["keys"] if key["issuer"] == "iori-job-owner"]
        self.assertEqual(proof, {"issuer": "iori-job-owner", "keyId": "v1", "publicKey": "@iori-public:job-owner.ed25519",
                                 "scopes": [{"kind": "jobs", "targetId": "native-jobs", "mechanism": "fenced_at_owner"}]})
        api_pod = resources["Deployment", "iori-api"]["spec"]["template"]["spec"]
        pins, = [v["projected"]["sources"] for v in api_pod["volumes"] if v["name"] == "iori-public-pins"]
        self.assertIn({"configMap": {"name": "iori-native-job-public", "items": [
            {"key": "job-owner.ed25519", "path": "job-owner.ed25519"}]}}, pins)
        self.assertNotIn("job-owner.seed", str(api_pod))
        pod = resources["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in resources.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        self.assertEqual(controller["proofs"]["audience"], api["runtime"]["assignmentProof"]["audience"])
        self.assertEqual([key for key in controller["proofs"]["keys"] if key["issuer"] == "iori-job-owner"], [proof])
        controller_pins, = [v["projected"]["sources"] for v in pod["volumes"] if v["name"] == "iori-public-pins"]
        self.assertEqual([s for s in controller_pins if s["configMap"]["name"] == "iori-native-job-public"],
                         [{"configMap": {"name": "iori-native-job-public", "items": [
                             {"key": "job-owner.ed25519", "path": "job-owner.ed25519"}]}}])
        agent, = [c for c in pod["initContainers"] if c["name"].endswith("-agent")]
        volume, = [v for v in pod["volumes"] if v["name"] == "openbao-agent"]
        agent_cfg, = [
            source["configMap"]["name"] for source in volume["projected"]["sources"]
            if {"key": "agent.hcl", "path": "agent.hcl"} in source.get("configMap", {}).get("items", [])
        ]
        hcl = resources["ConfigMap", agent_cfg]["data"]["agent.hcl"]
        self.assertIn(f'role = "{role}"', hcl)
        self.assertIn("platform-secrets/data/prt-iori/native-jobs/job-owner-seed/v1", hcl)
        self.assertIn("invalid native Job signing material version", hcl)
        self.assertIn('destination = "/var/run/iori/openbao-keys/job-owner.seed"', hcl)
        self.assertEqual("database-v2/issuance-seed" in hcl, with_database)
        self.assertEqual(agent["command"], ["/usr/bin/bao"])
        mount, = [m for m in pod["containers"][0]["volumeMounts"] if m["name"] == "openbao-keys"]
        self.assertEqual(mount, {"name": "openbao-keys", "mountPath": "/var/run/iori/openbao-keys", "readOnly": True})
        rules = resources["NetworkPolicy", "iori-controller"]["spec"]["egress"]
        permitted = [r for r in rules if r.get("ports") == [{"protocol": "TCP", "port": 8200}]]
        self.assertEqual(len(permitted), 1)
        self.assertIn("prt-openbao", str(permitted[0]))


if __name__ == "__main__":
    unittest.main(defaultTest=[
        "KindNativeJobSigningTests.test_openbao_only_reserves_the_public_job_key_when_enabled",
        "KindNativeJobSigningTests.test_existing_controller_agent_loads_independent_job_seed",
        "KindNativeJobSigningTests.test_combined_controller_agent_loads_job_seed_without_another_agent",
    ])
