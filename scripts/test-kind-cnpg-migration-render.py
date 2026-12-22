# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the CNPG V3 installation against locally enrolled public objects."""

from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import unittest


spec = spec_from_file_location("native_database", Path(__file__).with_name("test-kind-native-database-render.py"))
database = module_from_spec(spec)
spec.loader.exec_module(database)
NAMESPACE = "prt-cnpg"
BOOTSTRAP = "iori-cnpg-migration-bootstrap-v1"
ISSUERS = {
    "replicationIssuer": ("bao-iori-cnpg-replication-client", "155812d8-30e6-4d6c-8ade-cd1292702031"),
    "brokerIssuer": ("bao-iori-cnpg-migration-broker-client", "4de80ec9-c584-4d26-961a-b764f9647efb"),
}


class KindCNPGMigrationRenderTests(database.KindNativeDatabaseRenderTests):
    def test_v3_enrolls_public_issuers_and_installs_guarded_metadata(self):
        self.publish_native_job_key()
        cnpg = self.render_kind_mode()
        bao = self.render_migration_openbao()
        self.install_cnpg()
        self.install_openbao()
        values = self.iori_inputs()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        values["nativeJobs"] = {"enabled": True}

        old = self.render_database_qualification(values)
        runtime_name = ("ConfigMap", "iori-cnpg-qualification-runtime")
        self.assertNotIn("migration", json.loads(old[runtime_name]["data"]["cnpg.json"]))
        readers = ("Role", "iori-managed-cnpg-qualification-reader-tls")
        self.assertNotIn(("NetworkPolicy", "iori-cnpg-migration-broker"), old)

        boot = cnpg["ConfigMap", NAMESPACE, BOOTSTRAP]
        bootstrap_uid = "a933948e-38c2-416f-9e1d-8666d25518d2"
        boot["metadata"].update(uid=bootstrap_uid, resourceVersion="121")
        self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/{BOOTSTRAP}"] = boot
        expected = {"bootstrapUid": bootstrap_uid}
        for field, (name, uid) in ISSUERS.items():
            issuer = cnpg["Issuer", NAMESPACE, name]
            issuer["metadata"].update(uid=uid, generation=1, resourceVersion="122",
                                      labels={"app.kubernetes.io/managed-by": "Helm"},
                                      annotations={"meta.helm.sh/release-name": "cnpg",
                                                   "meta.helm.sh/release-namespace": NAMESPACE})
            self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}/issuers/{name}"] = issuer
            expected[field] = {"uid": uid, "specSha256": "sha256:" + sha256(
                json.dumps(issuer["spec"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()}

        self.install_migration_custody_policies(cnpg, bao)
        partial = values | {"databaseOrder": values["databaseOrder"] | {"kindWriterFence": False}}
        self.render_database_qualification(partial, error="migrationBrokerCustody requires the installed central API projection")
        active = self.render_database_qualification(values)
        cnpg_config = [json.loads(doc["data"]["cnpg.json"]) for (kind, _), doc in active.items()
                       if kind == "ConfigMap" and "cnpg.json" in doc.get("data", {})]
        self.assertEqual(len(cnpg_config), 3)
        self.assertTrue(all(p["migration"] == expected for p in cnpg_config))
        self.assert_migration_proof(old, active)
        peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-openbao"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "openbao-platform-controller",
                                                 "app.kubernetes.io/instance": "openbao-platform-controller"}}}
        for objects, enabled in ((old, False), (active, True)):
            policy = objects["NetworkPolicy", "iori-proxy"]["spec"]
            stage = [rule for rule in policy["egress"] if any(port["port"] == 21444 for port in rule["ports"])]
            self.assertEqual(stage, [{"to": [peer], "ports": [{"protocol": "TCP", "port": 21444}]}] if enabled else [])
            wal, = [rule for rule in policy["ingress"] if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}]]
            self.assertEqual(peer in wal["from"], enabled)
            callers = [row for (kind, _), doc in objects.items() if kind == "ConfigMap"
                       for config in (json.loads(doc.get("data", {}).get("config.json", "{}")),)
                       for row in [config.get("allowedCallers", {}).get("migrationStageIssuer")] if row]
            self.assertEqual(callers, [{"uri": "spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-database",
                                        "spkiSha256": database.pin("openbao-platform-database-client")}] if enabled else [])
        self.assert_api_migration_approval(old, active)
        grant_role = ("Role", "iori-cnpg-material-grants")
        slots = [f"iori-cnpg-material-slot-{i:x}" for i in range(16)]
        expected_rules = [
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"],
             "resourceNames": slots, "verbs": ["get", "create", "patch", "delete"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"],
             "resourceNames": slots, "verbs": ["escalate", "bind"]},
        ]
        self.assertEqual(old[grant_role]["rules"], expected_rules)
        self.assertEqual(active[grant_role]["rules"], expected_rules)
        self.assertEqual({k for k in old if k[0] in {"Deployment", "Job", "Pod"}},
                         {k for k in active if k[0] in {"Deployment", "Job", "Pod"}})
        common = ("Role", "iori-managed-cnpg-qualification-reader")
        self.assertEqual(active[common]["rules"], old[common]["rules"])
        self.assertEqual(active[readers]["rules"], old[readers]["rules"] + [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [BOOTSTRAP], "verbs": ["get"]},
            {"apiGroups": ["cert-manager.io"], "resources": ["issuers"],
             "resourceNames": [v[0] for v in ISSUERS.values()], "verbs": ["get"]}])
        broker = ("NetworkPolicy", "iori-cnpg-migration-broker")
        self.assertNotIn(broker, active)
        holder = cnpg["NetworkPolicy", NAMESPACE, "iori-cnpg-migration-holder"]["spec"]
        egress, = [rule for rule in holder["egress"] if rule["ports"] == [{"protocol": "TCP", "port": 5432}]]
        ingress, = cnpg[broker[0], NAMESPACE, broker[1]]["spec"]["ingress"]
        self.assertEqual(egress, {"to": [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
             "podSelector": {"matchLabels": {"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}}}],
            "ports": [{"protocol": "TCP", "port": 5432}]})
        self.assertEqual(ingress, {"from": [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
             "podSelector": {"matchLabels": holder["podSelector"]["matchLabels"]}}],
            "ports": [{"protocol": "TCP", "port": 5432}]})
        sig = deepcopy(self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}/issuers/{ISSUERS['brokerIssuer'][0]}"])
        sig["spec"]["vault"]["path"] = "pki-iori-postgres/sign/iori-cnpg-replication-client"
        bad = self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}/issuers/{ISSUERS['brokerIssuer'][0]}"]
        self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}/issuers/{ISSUERS['brokerIssuer'][0]}"] = sig
        self.render_database_qualification(values, error="missing CNPG migration Issuer")
        self.server.documents[f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}/issuers/{ISSUERS['brokerIssuer'][0]}"] = bad
        if directory := os.getenv("IORI_TEST_RENDERED_CNPG_MIGRATION"):
            names = ("iori-cnpg-tenant-certificates", "iori-cnpg-tenant-certificaterequests",
                     "iori-cnpg-tenant-secrets", "iori-cnpg-material-grants")
            guards = [active[kind, name] for name in names
                      for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")]
            (Path(directory) / "migration-guards.json").write_text(json.dumps(guards))

    def assert_api_migration_approval(self, old, active):
        config_key = "ConfigMap", "iori-api-config"
        deploy_key = "Deployment", "iori-api"
        mount = "/var/run/iori/database-migration-approval"
        volume = "database-migration-approval"
        signer = "tls-iori-api-migration-approval-signer"
        public_key = "iori-api-migration-approval.ed25519"
        proxy_pin = "iori-proxy-server.spki.sha256"
        old_runtime = json.loads(old[config_key]["data"]["config.json"])["runtime"]
        api_runtime = json.loads(active[config_key]["data"]["config.json"])["runtime"]
        self.assertNotIn("databaseMigration", old_runtime)
        self.assertEqual(api_runtime["databaseMigration"], {
            "signingSeedFile": f"{mount}/migration-approval.seed",
            "approvalPeerSpkiSha256File": f"{mount}/{proxy_pin}",
        })
        old_pod = old[deploy_key]["spec"]["template"]["spec"]
        pod = active[deploy_key]["spec"]["template"]["spec"]
        self.assertNotIn(signer, json.dumps(old_pod))
        volumes = {doc["name"]: doc for doc in pod["volumes"]}
        self.assertEqual(volumes[volume], {"name": volume, "projected": {
            "defaultMode": 288,
            "sources": [
                {"secret": {"name": signer, "items": [{"key": "tls.key", "path": "migration-approval.seed"}]}},
                {"configMap": {"name": "iori-certificates-public", "items": [{"key": public_key, "path": public_key}]}},
                {"configMap": {"name": "iori-d5-certificates-public", "items": [{"key": proxy_pin, "path": proxy_pin}]}},
            ],
        }})
        self.assertEqual([v["name"] for v in pod["volumes"] if signer in json.dumps(v)], [volume])
        api, = [c for c in pod["containers"] if c["name"] == "iori-api"]
        self.assertIn({"name": volume, "mountPath": mount, "readOnly": True}, api["volumeMounts"])
        self.assertTrue(pod["initContainers"])
        for container in pod["initContainers"] + [c for c in pod["containers"] if c != api]:
            with self.subTest(container=container["name"]):
                for item in container.get("volumeMounts", []):
                    self.assertNotEqual(item["mountPath"], mount)
                    self.assertNotIn(signer, json.dumps(volumes[item["name"]]))
        pin_paths = [item["path"] for source in volumes["iori-public-pins"]["projected"]["sources"]
                     for item in source["configMap"]["items"]]
        self.assertNotIn(public_key, pin_paths)
        self.assertNotIn(proxy_pin, pin_paths)

    def assert_migration_proof(self, old, active):
        def controller_directory(resources):
            raw, = [doc["data"]["config.json"] for (kind, name), doc in resources.items()
                    if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
            return json.loads(raw)["databaseOrderDirectory"]

        before, after = controller_directory(old), controller_directory(active)
        self.assertNotIn("migrationProof", before)
        proof = after.pop("migrationProof")
        self.assertEqual(before, after)
        mount = "/var/run/iori/controller"
        self.assertEqual(proof["peer"], {
            "peerUri": before["peerUri"],
            "peerSpkiSha256File": "/var/run/iori/public-pins/iori-proxy-internal-client.spki.sha256",
        })
        self.assertEqual(proof["approvalPeer"], {
            "peerUri": before["statusPeer"]["peerUri"],
            "peerSpkiSha256File": "/var/run/iori/public-pins/iori-api-to-proxy-client.spki.sha256",
        })
        self.assertEqual(proof["kaname"]["descriptorFile"], f"{mount}/migration-kaname-api.pb")
        for config, role in ((proof["kaname"]["registration"], "registration"), (proof["iam"], "iam")):
            self.assertEqual(config, {
                "address": "kaname-internal.prt-kaname.svc.cluster.local:9091",
                "peerUri": "spiffe://kaname.local/ns/prt-kaname/sa/kaname",
                "tls": {"caFile": f"{mount}/migration-kaname-ca.crt", "certificateFile": f"{mount}/migration-{role}.crt",
                        "keyFile": f"{mount}/migration-{role}.key"},
            })
        api_config = json.loads(active["ConfigMap", "iori-api-config"]["data"]["config.json"])
        authority = api_config["runtime"]["kanameAuthorities"]
        self.assertEqual(proof["kaname"]["descriptorSha256"], authority["descriptorSha256"])
        self.assertEqual(proof["kaname"]["sourceRevision"], authority["sourceRevision"])
        receipt = self.server.documents["/api/v1/namespaces/prt-kaname/configmaps/kaname-publication-receipt"]
        origin = json.loads(receipt["data"]["receipt.json"])["origin"]
        self.assertEqual(proof["model"], {"Revision": str(origin["revision"]), "Digest": origin["digest"]})
        old_deploy = old["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        new_deploy = active["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        def projected_material(pod):
            volume, = [v for v in pod["volumes"] if v["name"] == "material"]
            return volume["projected"]["sources"]

        previous_material = projected_material(old_deploy)
        sources = [s for s in projected_material(new_deploy) if s not in previous_material]
        self.assertCountEqual([s["secret"] for s in sources if "secret" in s], [
            {"name": "tls-iori-database-reference-to-kaname-client", "items": [
                {"key": "tls.crt", "path": "migration-iam.crt"}, {"key": "tls.key", "path": "migration-iam.key"}]},
            {"name": "tls-iori-registration-to-kaname-client", "items": [{"key": "tls.crt", "path": "migration-registration.crt"},
                                                                       {"key": "tls.key", "path": "migration-registration.key"}]},
        ])
        self.assertIn({"configMap": {"name": "trust-kaname-server", "items": [
            {"key": "ca.crt", "path": "migration-kaname-ca.crt"}]}}, sources)
        self.assertIn({"configMap": {"name": "iori-api-config", "items": [
            {"key": "kaname-api.pb", "path": "migration-kaname-api.pb"}]}}, sources)
        # Native Jobs add their public verification key alongside the TLS
        # pins. Only the certificate catalogue can supply the migration pins.
        pins, = [v for v in new_deploy["volumes"] if v["name"] == "iori-public-pins"]
        old_pins, = [v for v in old_deploy["volumes"] if v["name"] == pins["name"]]
        self.assertEqual(pins, old_pins)
        catalogue, jobs = pins["projected"]["sources"]
        self.assertEqual(jobs, {"configMap": {"name": "iori-native-job-public", "items": [
            {"key": "job-owner.ed25519", "path": "job-owner.ed25519"}]}})
        self.assertEqual(set(catalogue), {"configMap"})
        pin_volume = catalogue["configMap"]
        self.assertEqual(pin_volume["name"], "iori-certificates-public")
        self.assertIs(pin_volume["optional"], False)
        paths = [item["path"] for item in pin_volume["items"]]
        self.assertEqual(len(set(paths)), len(paths))
        self.assertNotIn("job-owner.ed25519", paths)
        for role in ("peer", "approvalPeer"):
            name = Path(proof[role]["peerSpkiSha256File"]).name
            self.assertIn({"key": name, "path": name}, pin_volume["items"])
        mounts = [mount for mount in new_deploy["containers"][0]["volumeMounts"] if mount["name"] == pins["name"]]
        self.assertEqual(mounts, [{"name": pins["name"], "mountPath": "/var/run/iori/public-pins", "readOnly": True}])
        self.assertEqual(new_deploy["containers"][0]["ports"], old_deploy["containers"][0]["ports"])
        self.assertEqual(new_deploy["initContainers"], old_deploy["initContainers"])
        self.assertEqual(new_deploy["serviceAccountName"], old_deploy["serviceAccountName"])
        self.assertEqual(new_deploy["automountServiceAccountToken"], False)
        old_np = old["NetworkPolicy", "iori-controller"]["spec"]
        new_np = active["NetworkPolicy", "iori-controller"]["spec"]
        self.assertEqual(new_np["ingress"], old_np["ingress"])
        self.assertEqual([p for p in new_np["egress"] if p not in old_np["egress"]], [{
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                    "podSelector": {"matchLabels": {"app": "kaname"}}}],
            "ports": [{"protocol": "TCP", "port": 9091}],
        }])


if __name__ == "__main__":
    unittest.main()
