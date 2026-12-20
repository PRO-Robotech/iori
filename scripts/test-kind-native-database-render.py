# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the opt-in Kind database order against the installed public authorities."""

import base64
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlsplit


spec = spec_from_file_location("namespace_chart_tests", Path(__file__).with_name("test-namespace-charts.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)


def pin(purpose):
    return sha256(purpose.encode()).hexdigest()


def proof_key(purpose):
    return base64.urlsafe_b64encode(sha256(purpose.encode()).digest()).decode().rstrip("=")


class KindNativeDatabaseRenderTests(fixture.NamespaceChartTests):
    def publish(self, namespace, release, name, data):
        record = fixture.publication(namespace, release, name, data)
        self.server.documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = record
        return record

    def install_cnpg(self):
        public = fixture.install_pki(self.server.documents, self.database_inventory)
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        managed = {"enabled": True, "orderPlan": {
            "postgresImage": fixture.REGISTRY + "/postgresql:18.6-system-trixie@sha256:" + pin("postgres"),
            "storageClass": "standard", "storageGiB": 1, "cpuRequestMilli": 50, "cpuLimitMilli": 300,
            "memoryRequestMiB": 64, "memoryLimitMiB": 256,
        }}
        cnpg = self.render("cnpg", values={"managedQualification": managed, "cnpgNativeAudit": {
            "enabled": True, "controlPlaneNode": "iori-rollout-control-plane", "apiserverCIDR": "172.18.0.2/32",
            "lifecycleCIDR": "172.18.0.1/32",
        }})
        documents = self.server.documents
        documents[fixture.CNPG_NAMESPACE_PATH]["metadata"]["labels"] = {"kubernetes.io/metadata.name": "prt-cnpg"}
        base = "/api/v1/namespaces/prt-cnpg/"
        actor = "iori-cnpg-qualification-capture"
        profile = "iori-cnpg-qualification-profile"
        actor_uid = "781e605e-29ae-4e16-bd8d-b3cadbedde83"
        profile_uid = "8b3ed855-d8be-4858-a989-68b56cc9c38a"
        for kind, resource, name, uid in (("ServiceAccount", "serviceaccounts", actor, actor_uid),
                                            ("ConfigMap", "configmaps", profile, profile_uid)):
            installed = deepcopy(cnpg[kind, name])
            installed["metadata"].update(uid=uid, resourceVersion="900")
            documents[base + resource + "/" + name] = installed
        item_reader = deepcopy(documents[base + "serviceaccounts/" + actor])
        item_reader["metadata"].update(name="iori-cnpg-item-reader", uid="67280e3d-9ee4-4bdc-a067-d79289346a5c")
        documents[base + "serviceaccounts/iori-cnpg-item-reader"] = item_reader
        node = {"name": "iori-rollout-control-plane", "uid": "6e10d381-be99-4300-9e7b-2bd7acda5232"}
        api = {"origin": f"https://{fixture.applications.API_BACKEND}:6443", "uid": "9357e202-59a3-4fbc-be29-c1fa293cbea9",
               "spkiSha256": pin("kube-api")}
        epoch = {"version": 1, "apiServer": api, "createWebhookName": "cnpg-create.iori.pro-robotech.io",
                 "configurationSha256": pin("cnpg-native-audit"), "node": node,
                 "namespace": {"name": "prt-cnpg", "uid": fixture.CNPG_NAMESPACE_UID, "installationId": "iori-mvp", "clusterId": "iori-kind"}}
        authority = self.publish("prt-cnpg", "cnpg", "iori-cnpg-native-audit-epoch", {"authority.json": json.dumps(epoch)})
        verification = {"capture.ed25519": proof_key("capture"), "approval.ed25519": proof_key("approval"),
                        "cut.ed25519": proof_key("cut"), "reader-server.spki.sha256": pin("capture-server"),
                        "audit.ed25519": proof_key("control-plane-audit"), "lease.ed25519": proof_key("writer-guard-lease"),
                        "wal-client.spki.sha256": pin("capture-wal"), "target-client.spki.sha256": pin("capture-target")}
        self.publish("prt-cnpg", "cnpg", "iori-cnpg-qualification-public", verification)
        return authority, verification, actor_uid, profile_uid, cnpg["ConfigMap", "iori-cnpg-qualification-sql"]["data"]

    def install_openbao(self):
        endpoints = {f"{role}.spki.sha256": pin(role) for role in (
            "openbao-server", "openbao-platform-database-client", "openbao-platform-database-server", "openbao-native-audit-server",
        )}
        endpoints["cnpg-operator-fence.ed25519"] = proof_key("operator-fence")
        self.publish("prt-openbao", "openbao", "openbao-database-v2-endpoints", endpoints)
        public = {f"{role}.ed25519": proof_key(role) for role in (
            "issuance", "grant", "enrollment-lease", "permit", "outcome", "resources", "publication", "admission", "approval", "close",
        )}
        self.publish("prt-openbao", "openbao", "openbao-database-v2-public", {
            **public, "auditEpoch": "2b304cd8-53f6-46c2-97c5-d03e711151b7", "auditEpochHmac": "hmac-sha256:" + pin("openbao-epoch"),
        })
        return public

    def test_kind_native_database_owner_profiles(self):
        capture_key = "ConfigMap", "iori-cnpg-qualification-runtime"
        values = self.iori_inputs()
        inactive = self.render_database_qualification(values)
        self.assertNotIn(capture_key, inactive)
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}
        authority, verification, actor_uid, profile_uid, capture_connections = self.install_cnpg()
        public = self.install_openbao()
        epoch_path = "/api/v1/namespaces/prt-cnpg/configmaps/iori-cnpg-native-audit-epoch"
        del self.server.documents[epoch_path]
        self.render_database_qualification(values, error="requires the immutable enrollment ConfigMap prt-cnpg/iori-cnpg-native-audit-epoch")
        self.server.documents[epoch_path] = authority
        active = self.render_database_qualification(values)

        self.assertEqual({key for key in active if key[0] in ("Deployment", "Job", "Pod")},
                         {key for key in inactive if key[0] in ("Deployment", "Job", "Pod")})
        controller, = [doc["data"]["config.json"] for (kind, name), doc in active.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        api = active["ConfigMap", "iori-api-config"]["data"]["config.json"]
        api_config = json.loads(api)
        proxy, = [doc["data"] for (kind, name), doc in active.items()
                  if kind == "ConfigMap" and name.startswith("iori-database-workload-material-")]
        controller_config, proxy_config = json.loads(controller), json.loads(proxy["config.json"])
        native = controller_config["databaseOrderRuntime"]
        qualification = proxy_config["qualificationIssuer"]
        controller_material = active["ConfigMap", "iori-controller-qualification-postgres"]["data"]
        capture = active[capture_key]
        self.assertTrue(capture["immutable"])
        capture_profile, capture_cnpg = json.loads(capture["data"]["capture.json"]), json.loads(capture["data"]["cnpg.json"])
        controller_cnpg, proxy_cnpg = json.loads(controller_material["cnpg.json"]), json.loads(proxy["cnpg.json"])
        self.assertEqual(native["admission"]["proof"], proxy_config["orderAdmission"]["proof"])
        self.assertEqual(qualification["controllerId"], controller_config["iori"]["controllerId"])
        self.assertEqual(qualification["homeAccountId"], controller_config["iori"]["accountId"])
        self.assertEqual(qualification["capture"]["peerSpkiSha256"], verification["reader-server.spki.sha256"])
        self.assertEqual(qualification["capture"]["owner"]["tls"], proxy_config["metadataVerifier"]["tls"])
        self.assertEqual(controller_material["capture.ed25519"], verification["capture.ed25519"])
        self.assertEqual(controller_cnpg["kubernetes"]["qualifierUid"], actor_uid)
        self.assertEqual(proxy_cnpg["kubernetes"]["profileConfigMapUid"], profile_uid)
        self.assertEqual(controller_cnpg["qualificationActivation"]["writerTokenFile"], "/var/run/iori/kubernetes/effect-token")
        self.assertNotIn("qualificationActivation", proxy_cnpg)
        self.assertNotIn("qualificationActivation", capture_cnpg)
        self.assertEqual(capture_cnpg["kubernetes"]["profileConfigMapUid"], profile_uid)
        self.assertEqual(capture_cnpg["kubernetes"]["qualifierUid"], actor_uid)
        self.assertEqual(capture_profile["controllerId"], qualification["controllerId"])
        self.assertEqual(capture_profile["homeAccountId"], qualification["homeAccountId"])
        self.assertEqual(capture_profile["caller"]["peerUri"], "spiffe://iori-kind.local/database-workload/verifier")
        self.assertEqual(capture_profile["target"]["peerSpkiSha256"], "@iori-public:target-server.spki.sha256")
        self.assertEqual(capture_profile["walPeerSpkiSha256"], "@iori-public:wal-server.spki.sha256")
        self.assertEqual(capture_profile["vaultProfileDigest"], api_config["platform"]["vault"]["profileDigest"])
        self.assertEqual(capture_profile["targetTimeout"], api_config["vaultProjectionAuthority"]["timeout"])
        self.assertNotEqual(capture_cnpg["kubernetes"]["readTokenFile"], capture_profile["dryRunTokenFile"])
        self.assertEqual(api_config["vaultProjectionAuthority"]["nativeWorkloads"]["qualificationCallerUri"],
                         "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture")
        capture_pod = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
                       "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-cnpg-qualification-capture",
                                                    "app.kubernetes.io/instance": "cnpg"}}}
        self.assertEqual([rule["ports"] for rule in active["NetworkPolicy", "iori-api"]["spec"]["ingress"]
                          if capture_pod in rule["from"]], [[{"port": 11443, "protocol": "TCP"}]])
        for side, leaf, role_name in (("connection", "postgres", "iori_db_order_qualification"),
                                      ("directory", "directory", "iori_db_order_scope_directory")):
            self.assertTrue(capture_profile["read"]["sql"][side]["dsnFile"].endswith(f"/qualification/{leaf}.dsn"))
            dsn = urlsplit(capture_connections[f"{leaf}.dsn"])
            self.assertEqual(dsn.username, role_name)
            self.assertIsNone(dsn.password)
            self.assertEqual(parse_qs(dsn.query), {"sslmode": ["verify-full"],
                                                  "sslcert": [f"/var/run/iori/cnpg-native-audit/tls/{leaf}.crt"],
                                                  "sslkey": [f"/var/run/iori/cnpg-native-audit/tls/{leaf}.key"]})
        controller_pod = active["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        qualification_mount, = [v["projected"]["sources"] for v in controller_pod["volumes"] if v["name"] == "database-qualification"]
        activation, = [source["secret"] for source in qualification_mount
                       if source.get("secret", {}).get("name") == "tls-iori-controller-admission-server"]
        self.assertEqual({item["key"] for item in activation["items"]}, {"ca.crt", "tls.crt"})
        proxy_pod = active["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        workload, = [v["projected"]["sources"] for v in proxy_pod["volumes"] if v["name"] == "openbao-database-workload"]
        self.assertIn({"configMap": {"name": "iori-controller-qualification-postgres",
                                    "items": [{"key": "capture.ed25519", "path": "capture.ed25519"}]}}, workload)
        self.assertTrue({"tls-iori-proxy-qualification-to-postgres-client", "tls-iori-proxy-qualification-directory-to-postgres-client"}
                        <= {source.get("secret", {}).get("name") for source in workload})
        self.assertIn("openbao-v2-proof-keys", {volume["name"] for volume in proxy_pod["volumes"]})
        postgres = active["Cluster", "iori-postgres"]["spec"]["postgresql"]
        self.assertIn("hostssl iori +iori_db_order_qualification ${podselector:iori-proxy} cert map=iori_database_qualification_proxy", postgres["pg_hba"])
        self.assertIn("iori_database_qualification_proxy_directory iori_database_qualification_proxy_directory iori_db_order_scope_directory", postgres["pg_ident"])
        self.assertIn("iori_q_capture iori_database_qualification_capture /^iori_dbo_q_[0-9a-f]{48}$", postgres["pg_ident"])
        self.assertIn("iori_q_capture_directory iori_database_qualification_capture_directory iori_db_order_scope_directory", postgres["pg_ident"])
        role = active["Role", "iori-managed-cnpg-qualification-reader"]
        self.assertTrue(all(rule.get("resourceNames") and rule["verbs"] == ["get"] for rule in role["rules"]))

        original_epoch = authority["data"]["authority.json"]
        epoch = json.loads(original_epoch)
        epoch["namespace"]["uid"] = fixture.fixture.UID
        authority["data"]["authority.json"] = json.dumps(epoch)
        self.render_database_qualification(values, error="audit enrollment differs from the installed Kind API server or CREATE webhook")
        authority["data"]["authority.json"] = original_epoch
        verification["approval.ed25519"] = proof_key("wrong-approval")
        self.render_database_qualification(values, error="approval key differs from the installed OpenBao approval signer")

        if directory := os.getenv("IORI_TEST_RENDERED_DB_CONFIG_DIR"):
            for name, data in {
                "api.json": api, "controller.json": controller, "proxy.json": proxy["config.json"],
                "controller-cnpg.json": controller_material["cnpg.json"],
                "capture.json": capture["data"]["capture.json"], "capture-cnpg.json": capture["data"]["cnpg.json"],
                "proxy-cnpg.json": proxy["cnpg.json"], "capture.ed25519": controller_material["capture.ed25519"], **public,
            }.items():
                (Path(directory) / name).write_text(data)


if __name__ == "__main__":
    unittest.main(defaultTest="KindNativeDatabaseRenderTests.test_kind_native_database_owner_profiles")
