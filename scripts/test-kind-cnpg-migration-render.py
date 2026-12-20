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
        self.publish("prt-openbao", "openbao", "openbao-native-job-public",
                     {"job-owner.ed25519": database.proof_key("native-job-owner")})
        cnpg = self.render_kind_mode()
        self.install_cnpg()
        self.install_openbao()
        values = self.iori_inputs()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}
        values["nativeJobs"] = {"enabled": True}

        old = self.render_database_qualification(values)
        runtime_name = ("ConfigMap", "iori-cnpg-qualification-runtime")
        self.assertNotIn("migration", json.loads(old[runtime_name]["data"]["cnpg.json"]))
        readers = ("Role", "iori-managed-cnpg-qualification-reader")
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

        active = self.render_database_qualification(values)
        cnpg_config = [json.loads(doc["data"]["cnpg.json"]) for (kind, _), doc in active.items()
                       if kind == "ConfigMap" and "cnpg.json" in doc.get("data", {})]
        self.assertEqual(len(cnpg_config), 3)
        self.assertTrue(all(p["migration"] == expected for p in cnpg_config))
        self.assertEqual({k for k in old if k[0] in {"Deployment", "Job", "Pod"}},
                         {k for k in active if k[0] in {"Deployment", "Job", "Pod"}})
        self.assertEqual(active[readers]["rules"], old[readers]["rules"] + [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [BOOTSTRAP], "verbs": ["get"]},
            {"apiGroups": ["cert-manager.io"], "resources": ["issuers"],
             "resourceNames": [v[0] for v in ISSUERS.values()], "verbs": ["get"]}])
        broker = ("NetworkPolicy", "iori-cnpg-migration-broker")
        egress, = active[broker]["spec"]["egress"]
        ingress, = cnpg[broker[0], NAMESPACE, broker[1]]["spec"]["ingress"]
        self.assertEqual(egress, {"to": [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
             "podSelector": {"matchLabels": {"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}}}],
            "ports": [{"protocol": "TCP", "port": 5432}]})
        self.assertEqual(ingress, {"from": [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
             "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy"}}}],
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


if __name__ == "__main__":
    unittest.main()
